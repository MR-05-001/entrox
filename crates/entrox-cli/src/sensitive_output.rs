use std::collections::hash_map::RandomState;
use std::ffi::OsStr;
use std::fs::File;
use std::hash::BuildHasher;
use std::io;
use std::path::{Component, Path};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::file_output::{invalid_destination, require_file_spelling};

static STAGE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Stage and publish a new sensitive file relative to verified directory handles.
///
/// Never follows links or reparse points, never overwrites existing entries,
/// and has no path-based fallback.
pub fn publish_sensitive_new(
    path: &Path,
    write_output: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    require_file_spelling(path)?;
    let destination = resolve_uncollapsed(path)?;
    let leaf = destination.file_name().ok_or_else(invalid_destination)?;
    let parent = destination.parent().ok_or_else(invalid_destination)?;
    publish_rel(parent, leaf, write_output)
}

/// Anchor relative/drive-relative paths without collapsing `..` across symlinks or junctions.
fn resolve_uncollapsed(path: &Path) -> io::Result<std::path::PathBuf> {
    #[cfg(not(windows))]
    {
        if path.is_absolute() {
            Ok(path.to_path_buf())
        } else {
            Ok(std::env::current_dir()?.join(path))
        }
    }
    #[cfg(windows)]
    {
        use std::path::{PathBuf, Prefix};

        let mut components = path.components();
        match (components.next(), components.next()) {
            (Some(Component::Prefix(_)), Some(Component::RootDir)) => Ok(path.to_path_buf()),
            (Some(Component::Prefix(prefix)), rest) => {
                if !matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) {
                    return Err(invalid_destination());
                }
                let mut base = PathBuf::new();
                base.push(prefix.as_os_str());
                base.push(".");
                let mut resolved = std::path::absolute(base)?;
                for component in rest.into_iter().chain(components) {
                    resolved.push(component);
                }
                Ok(resolved)
            }
            (Some(Component::RootDir), rest) => {
                let mut resolved = std::path::absolute(Path::new(r"\"))?;
                for component in rest.into_iter().chain(components) {
                    resolved.push(component);
                }
                Ok(resolved)
            }
            _ => Ok(std::env::current_dir()?.join(path)),
        }
    }
}

fn next_stage_name() -> String {
    let seq = STAGE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let entropy = RandomState::new().hash_one((std::process::id(), seq));
    format!(
        ".entrox-stage-{}-{seq}-{entropy:016x}.tmp",
        std::process::id()
    )
}

#[cfg(unix)]
fn publish_rel(
    parent: &Path,
    leaf: &OsStr,
    write_output: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    use std::io::ErrorKind;
    use std::os::fd::OwnedFd;

    use rustix::fs::{self, AtFlags, FileType, Mode, OFlags};
    use rustix::io::Errno;

    struct StageGuard<'a> {
        parent: &'a OwnedFd,
        name: String,
        active: bool,
    }

    impl Drop for StageGuard<'_> {
        fn drop(&mut self) {
            if self.active {
                let _ = fs::unlinkat(self.parent, &self.name, AtFlags::empty());
            }
        }
    }

    let parent_fd = open_unix_parent_dir(parent)?;
    match fs::statat(&parent_fd, leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => {
            return Err(if FileType::from_raw_mode(stat.st_mode).is_file() {
                io::Error::from(ErrorKind::AlreadyExists)
            } else {
                invalid_destination()
            });
        }
        Err(Errno::NOENT) => {}
        Err(error) => return Err(error.into()),
    }

    let (mut stage_file, mut guard) = {
        let mut created = None;
        for _ in 0..64 {
            let name = next_stage_name();
            match fs::openat(
                &parent_fd,
                &name,
                OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            ) {
                Ok(fd) => {
                    created = Some((
                        File::from(fd),
                        StageGuard {
                            parent: &parent_fd,
                            name,
                            active: true,
                        },
                    ));
                    break;
                }
                Err(Errno::EXIST) => continue,
                Err(error) => return Err(error.into()),
            }
        }
        created.ok_or_else(|| io::Error::from(ErrorKind::AlreadyExists))?
    };

    write_output(&mut stage_file)?;
    stage_file.sync_all()?;

    commit_unix_noreplace(&parent_fd, &guard.name, leaf)?;
    guard.active = false;
    let _ = fs::fsync(&parent_fd);
    Ok(())
}

#[cfg(unix)]
fn open_unix_parent_dir(parent: &Path) -> io::Result<std::os::fd::OwnedFd> {
    use rustix::fs::{self, Mode, OFlags};

    let root = fs::open(
        "/",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let mut stack = vec![root];
    for component in parent.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                if stack.len() > 1 {
                    stack.pop();
                }
            }
            Component::Normal(name) => {
                let current = stack.last().expect("root directory handle");
                let next = fs::openat(
                    current,
                    name,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )?;
                stack.push(next);
            }
            Component::Prefix(_) => return Err(invalid_destination()),
        }
    }
    Ok(stack.pop().expect("parent directory handle"))
}

#[cfg(unix)]
fn commit_unix_noreplace(
    parent_fd: &std::os::fd::OwnedFd,
    stage_name: &str,
    leaf: &OsStr,
) -> io::Result<()> {
    use rustix::fs::{self, AtFlags};

    #[cfg(any(
        target_os = "android",
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "visionos",
        target_os = "watchos",
        target_os = "redox",
    ))]
    {
        use rustix::fs::RenameFlags;
        use rustix::io::Errno;

        match fs::renameat_with(
            parent_fd,
            stage_name,
            parent_fd,
            leaf,
            RenameFlags::NOREPLACE,
        ) {
            Ok(()) => return Ok(()),
            Err(Errno::NOSYS | Errno::INVAL | Errno::NOTSUP) => {}
            Err(error) => return Err(error.into()),
        }
    }

    fs::linkat(parent_fd, stage_name, parent_fd, leaf, AtFlags::empty())?;
    let _ = fs::unlinkat(parent_fd, stage_name, AtFlags::empty());
    Ok(())
}

#[cfg(windows)]
fn publish_rel(
    parent: &Path,
    leaf: &OsStr,
    write_output: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    use std::io::ErrorKind;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    use std::path::Prefix;

    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::{
        FileRenameInformation, NtCreateFile, NtSetInformationFile, FILE_CREATE,
        FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
        FILE_RENAME_INFORMATION, FILE_RENAME_INFORMATION_0, FILE_SYNCHRONOUS_IO_NONALERT,
    };
    use windows_sys::Win32::Foundation::{
        RtlNtStatusToDosError, HANDLE, INVALID_HANDLE_VALUE, NTSTATUS, OBJ_CASE_INSENSITIVE,
        STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS, UNICODE_STRING,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FileDispositionInfo, SetFileInformationByHandle, DELETE,
        FILE_ATTRIBUTE_NORMAL, FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, OPEN_EXISTING,
        SYNCHRONIZE,
    };
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

    use crate::file_output::is_link;

    struct StageGuard {
        file: Option<File>,
        committed: bool,
    }

    impl StageGuard {
        fn file_mut(&mut self) -> &mut File {
            self.file.as_mut().expect("staging file open")
        }

        fn commit_handle(&self) -> HANDLE {
            self.file
                .as_ref()
                .expect("staging file open")
                .as_raw_handle() as HANDLE
        }
    }

    impl Drop for StageGuard {
        fn drop(&mut self) {
            if !self.committed {
                if let Some(file) = &self.file {
                    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
                    // SAFETY: `file` holds a valid open handle with `DELETE` access.
                    unsafe {
                        let _ = SetFileInformationByHandle(
                            file.as_raw_handle() as HANDLE,
                            FileDispositionInfo,
                            (&raw const info).cast(),
                            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
                        );
                    }
                }
            }
            drop(self.file.take());
        }
    }

    fn nt_status_error(status: NTSTATUS) -> io::Error {
        // SAFETY: `RtlNtStatusToDosError` accepts any `NTSTATUS` and returns a Win32 error code.
        let win32 = unsafe { RtlNtStatusToDosError(status) };
        io::Error::from_raw_os_error(win32 as i32)
    }

    fn encode_component_utf16(component: &OsStr) -> io::Result<Vec<u16>> {
        let wide: Vec<u16> = component.encode_wide().collect();
        if wide.is_empty()
            || wide.len() * 2 > usize::from(u16::MAX)
            || wide.iter().any(|&unit| {
                unit == 0
                    || unit == u16::from(b'\\')
                    || unit == u16::from(b'/')
                    || unit == u16::from(b':')
            })
        {
            return Err(invalid_destination());
        }
        Ok(wide)
    }

    fn nt_open_relative(
        parent: &File,
        name: &[u16],
        desired_access: u32,
        file_attributes: u32,
        share_access: u32,
        disposition: u32,
        options: u32,
    ) -> Result<File, NTSTATUS> {
        let byte_len = (name.len() * 2) as u16;
        let unicode = UNICODE_STRING {
            Length: byte_len,
            MaximumLength: byte_len,
            Buffer: name.as_ptr().cast_mut(),
        };
        let oa = OBJECT_ATTRIBUTES {
            Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: parent.as_raw_handle() as HANDLE,
            ObjectName: &raw const unicode,
            Attributes: OBJ_CASE_INSENSITIVE,
            SecurityDescriptor: std::ptr::null(),
            SecurityQualityOfService: std::ptr::null(),
        };
        let mut handle: HANDLE = std::ptr::null_mut();
        let mut iosb = IO_STATUS_BLOCK::default();
        // SAFETY: `oa`, `unicode`, `name`, `handle`, and `iosb` are valid for the call duration.
        let status = unsafe {
            NtCreateFile(
                &raw mut handle,
                desired_access,
                &raw const oa,
                &raw mut iosb,
                std::ptr::null(),
                file_attributes,
                share_access,
                disposition,
                options,
                std::ptr::null(),
                0,
            )
        };
        if status != STATUS_SUCCESS {
            return Err(status);
        }
        // SAFETY: `NtCreateFile` succeeded and returned an owned kernel file handle.
        let owned = unsafe { OwnedHandle::from_raw_handle(handle as RawHandle) };
        Ok(File::from(owned))
    }

    fn open_windows_root(prefix: Prefix<'_>) -> io::Result<File> {
        let mut root_wide: Vec<u16> = match prefix {
            Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => {
                vec![
                    u16::from(b'\\'),
                    u16::from(b'\\'),
                    u16::from(b'?'),
                    u16::from(b'\\'),
                    u16::from(drive),
                    u16::from(b':'),
                    u16::from(b'\\'),
                    0,
                ]
            }
            Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
                let mut wide: Vec<u16> = r"\\?\UNC\".encode_utf16().collect();
                wide.extend(server.encode_wide());
                wide.push(u16::from(b'\\'));
                wide.extend(share.encode_wide());
                wide.push(u16::from(b'\\'));
                wide.push(0);
                if wide[..wide.len() - 1].contains(&0) {
                    return Err(invalid_destination());
                }
                wide
            }
            _ => return Err(invalid_destination()),
        };

        // SAFETY: `root_wide` is NUL-terminated UTF-16 and all optional pointers are null.
        let handle = unsafe {
            CreateFileW(
                root_wide.as_mut_ptr(),
                FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `CreateFileW` succeeded and returned a fresh directory handle.
        let owned = unsafe { OwnedHandle::from_raw_handle(handle as RawHandle) };
        let root = File::from(owned);
        let meta = root.metadata()?;
        if !meta.is_dir() || is_link(&meta) {
            return Err(invalid_destination());
        }
        Ok(root)
    }

    let mut stack: Vec<File> = Vec::new();
    for component in parent.components() {
        match component {
            Component::Prefix(prefix) => {
                if !stack.is_empty() {
                    return Err(invalid_destination());
                }
                stack.push(open_windows_root(prefix.kind())?);
            }
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                if stack.len() > 1 {
                    stack.pop();
                }
            }
            Component::Normal(name) => {
                let current = stack.last().ok_or_else(invalid_destination)?;
                let wide = encode_component_utf16(name)?;
                let dir = nt_open_relative(
                    current,
                    &wide,
                    FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE,
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    FILE_OPEN,
                    FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
                )
                .map_err(nt_status_error)?;
                let meta = dir.metadata()?;
                if !meta.is_dir() || is_link(&meta) {
                    return Err(invalid_destination());
                }
                stack.push(dir);
            }
        }
    }

    let parent_dir = stack.pop().ok_or_else(invalid_destination)?;
    drop(stack);

    let leaf_wide = encode_component_utf16(leaf)?;
    match nt_open_relative(
        &parent_dir,
        &leaf_wide,
        FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN,
        FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
    ) {
        Ok(existing) => {
            let meta = existing.metadata()?;
            return Err(if !meta.is_file() || is_link(&meta) {
                invalid_destination()
            } else {
                io::Error::from(ErrorKind::AlreadyExists)
            });
        }
        Err(STATUS_OBJECT_NAME_NOT_FOUND) => {}
        Err(status) => return Err(nt_status_error(status)),
    }

    let mut guard = {
        let mut created = None;
        for _ in 0..64 {
            let name = next_stage_name();
            let stage_wide = encode_component_utf16(OsStr::new(&name))?;
            match nt_open_relative(
                &parent_dir,
                &stage_wide,
                FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE | SYNCHRONIZE,
                FILE_ATTRIBUTE_NORMAL,
                0,
                FILE_CREATE,
                FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            ) {
                Ok(file) => {
                    created = Some(StageGuard {
                        file: Some(file),
                        committed: false,
                    });
                    break;
                }
                Err(STATUS_OBJECT_NAME_COLLISION) => continue,
                Err(status) => return Err(nt_status_error(status)),
            }
        }
        created.ok_or_else(|| io::Error::from(ErrorKind::AlreadyExists))?
    };

    write_output(guard.file_mut())?;
    guard.file_mut().sync_all()?;

    let header_size = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
    let byte_len = leaf_wide.len() * 2;
    let payload_bytes = header_size + byte_len;
    let info_bytes = payload_bytes.max(std::mem::size_of::<FILE_RENAME_INFORMATION>());
    let mut storage = vec![0u64; info_bytes.div_ceil(std::mem::size_of::<u64>())];
    let ptr = storage.as_mut_ptr().cast::<u8>();
    // SAFETY: `storage` is `u64`-aligned and sized for `FILE_RENAME_INFORMATION` plus `leaf_wide`.
    unsafe {
        let info = ptr.cast::<FILE_RENAME_INFORMATION>();
        (*info).Anonymous = FILE_RENAME_INFORMATION_0 {
            ReplaceIfExists: false,
        };
        (*info).RootDirectory = parent_dir.as_raw_handle() as HANDLE;
        (*info).FileNameLength = byte_len as u32;
        std::ptr::copy_nonoverlapping(
            leaf_wide.as_ptr(),
            std::ptr::addr_of_mut!((*info).FileName).cast::<u16>(),
            leaf_wide.len(),
        );
    }

    let mut iosb = IO_STATUS_BLOCK::default();
    // SAFETY: `guard.commit_handle()` is open with `DELETE`, `ptr` holds `info_bytes` bytes.
    let status = unsafe {
        NtSetInformationFile(
            guard.commit_handle(),
            &raw mut iosb,
            ptr.cast(),
            info_bytes as u32,
            FileRenameInformation,
        )
    };
    if status != STATUS_SUCCESS {
        return Err(nt_status_error(status));
    }

    guard.committed = true;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{ErrorKind, Write};

    use super::*;

    #[test]
    fn publishes_fresh_new_files_including_single_char_names_and_dotdot() {
        let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let sub = directory.path().join("sub");
        fs::create_dir(&sub).unwrap();

        for rel in ["a", "sub/../secret.key"] {
            let target = directory.path().join(rel);
            publish_sensitive_new(&target, |file| file.write_all(b"secret")).unwrap();
        }
        assert_eq!(fs::read(directory.path().join("a")).unwrap(), b"secret");
        assert_eq!(
            fs::read(directory.path().join("secret.key")).unwrap(),
            b"secret"
        );
    }

    #[test]
    fn refuses_existing_files_and_cleans_up_on_write_or_concurrent_collision() {
        let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let existing = directory.path().join("existing.key");
        fs::write(&existing, b"original").unwrap();

        let err = publish_sensitive_new(&existing, |_| panic!("should not stage")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&existing).unwrap(), b"original");

        let failed = directory.path().join("failed.key");
        let err = publish_sensitive_new(&failed, |file| {
            file.write_all(b"partial")?;
            Err(io::Error::new(ErrorKind::InvalidData, "boom"))
        })
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert!(!failed.exists());

        let raced = directory.path().join("raced.key");
        let raced_clone = raced.clone();
        let err = publish_sensitive_new(&raced, |file| {
            file.write_all(b"staged")?;
            fs::write(&raced_clone, b"winner")?;
            Ok(())
        })
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&raced).unwrap(), b"winner");
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);
    }

    #[cfg(windows)]
    #[test]
    fn refuses_windows_junction_ancestors_and_leaves() {
        use std::process::Command;

        let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let physical = directory.path().join("physical");
        let linked = directory.path().join("linked");
        fs::create_dir(&physical).unwrap();

        let junction = Command::new("cmd.exe")
            .current_dir(directory.path())
            .args(["/d", "/v:off", "/c", "mklink", "/j", "linked", "physical"])
            .output()
            .unwrap();
        assert!(junction.status.success(), "{:?}", junction.stderr);

        for target in [
            linked.join("secret.key"),
            linked.join("..").join("escaped.key"),
            linked,
        ] {
            let err = publish_sensitive_new(&target, |file| file.write_all(b"secret")).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
        assert_eq!(fs::read_dir(&physical).unwrap().count(), 0);
        assert!(!directory.path().join("escaped.key").exists());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_unix_symlinks_and_sets_private_permissions() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let physical = directory.path().join("physical");
        let linked = directory.path().join("linked");
        let missing = directory.path().join("missing");
        let dangling = directory.path().join("dangling");
        fs::create_dir(&physical).unwrap();
        symlink(&physical, &linked).unwrap();
        symlink(&missing, &dangling).unwrap();

        for target in [
            linked.join("secret.key"),
            linked.join("..").join("escaped.key"),
            dangling,
        ] {
            assert!(publish_sensitive_new(&target, |file| file.write_all(b"secret")).is_err());
        }
        assert_eq!(fs::read_dir(&physical).unwrap().count(), 0);
        assert!(!missing.exists());
        assert!(!directory.path().join("escaped.key").exists());

        let created = physical.join("ok.key");
        publish_sensitive_new(&created, |file| file.write_all(b"secret")).unwrap();
        let mode = fs::metadata(&created).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
