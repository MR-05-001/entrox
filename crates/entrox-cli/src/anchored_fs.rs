use std::collections::hash_map::RandomState;
#[cfg(unix)]
use std::ffi::OsStr;
use std::fs::File;
use std::hash::BuildHasher;
use std::io;
#[cfg(unix)]
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(windows)]
use crate::file_output::is_supported_windows_prefix;
use crate::file_output::{invalid_destination, require_file_spelling};

static STAGE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Publication semantics shared across general and sensitive file destinations.
#[derive(Clone, Copy)]
pub(super) enum PublishPolicy<'a> {
    /// Private create-new destination (`keygen`, named sensitive `decrypt`). Never overwrites.
    CreateNewPrivate,
    /// General output destination supporting optional `--force` atomic replacement.
    Atomic {
        input: Option<&'a File>,
        force: bool,
    },
}

/// Verify parent directories, absence of links/junctions, and leaf rules without staging a file.
pub(super) fn preflight(path: &Path, policy: PublishPolicy<'_>) -> io::Result<()> {
    let (parent, leaf) = prepare_parent_and_leaf(path)?;
    preflight_rel(&parent, &leaf, policy)
}

/// Stage and publish `path` relative to verified non-link directory handles without collapsing `..`.
pub(super) fn publish(
    path: &Path,
    policy: PublishPolicy<'_>,
    write_output: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let (parent, leaf) = prepare_parent_and_leaf(path)?;
    publish_rel(&parent, &leaf, policy, write_output)
}

fn prepare_parent_and_leaf(path: &Path) -> io::Result<(PathBuf, std::ffi::OsString)> {
    require_file_spelling(path)?;
    let destination = resolve_uncollapsed(path)?;
    let leaf = destination
        .file_name()
        .ok_or_else(invalid_destination)?
        .to_os_string();
    let parent = destination
        .parent()
        .ok_or_else(invalid_destination)?
        .to_path_buf();
    Ok((parent, leaf))
}

/// Anchor relative/drive-relative paths without collapsing `..` across symlinks or junctions.
fn resolve_uncollapsed(path: &Path) -> io::Result<PathBuf> {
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
        use std::path::Prefix;

        let mut components = path.components();
        match (components.next(), components.next()) {
            (Some(Component::Prefix(prefix)), Some(Component::RootDir)) => {
                if !is_supported_windows_prefix(prefix.kind()) {
                    return Err(invalid_destination());
                }
                Ok(path.to_path_buf())
            }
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
fn preflight_rel(parent: &Path, leaf: &OsStr, policy: PublishPolicy<'_>) -> io::Result<()> {
    let parent_fd = open_unix_parent_dir(parent)?;
    validate_unix_leaf(&parent_fd, leaf, policy)
}

#[cfg(unix)]
fn validate_unix_leaf(
    parent_fd: &std::os::fd::OwnedFd,
    leaf: &OsStr,
    policy: PublishPolicy<'_>,
) -> io::Result<()> {
    use rustix::fs::{self, AtFlags, FileType};
    use rustix::io::Errno;

    match fs::statat(parent_fd, leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => {
            if !FileType::from_raw_mode(stat.st_mode).is_file() {
                return Err(invalid_destination());
            }
            match policy {
                PublishPolicy::CreateNewPrivate | PublishPolicy::Atomic { force: false, .. } => {
                    Err(io::Error::from(ErrorKind::AlreadyExists))
                }
                PublishPolicy::Atomic {
                    input: Some(input_file),
                    force: true,
                } => {
                    let in_stat = fs::fstat(input_file)?;
                    if stat.st_dev == in_stat.st_dev && stat.st_ino == in_stat.st_ino {
                        Err(invalid_destination())
                    } else {
                        Ok(())
                    }
                }
                PublishPolicy::Atomic {
                    input: None,
                    force: true,
                } => Ok(()),
            }
        }
        Err(Errno::NOENT) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(unix)]
const STAGE_FILE: &str = "data";

#[cfg(unix)]
struct StageDirectory<'a> {
    parent: &'a std::os::fd::OwnedFd,
    name: String,
    fd: std::os::fd::OwnedFd,
    identity: rustix::fs::Stat,
}

#[cfg(unix)]
impl<'a> StageDirectory<'a> {
    fn create(parent: &'a std::os::fd::OwnedFd) -> io::Result<Self> {
        use rustix::fs::{self, Mode, OFlags};
        use rustix::io::Errno;

        for _ in 0..64 {
            let name = next_stage_name();
            match fs::mkdirat(parent, &name, Mode::RWXU) {
                Ok(()) => {}
                Err(Errno::EXIST) => continue,
                Err(error) => return Err(error.into()),
            }
            let fd = fs::openat(
                parent,
                &name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            let identity = fs::fstat(&fd)?;
            if identity.st_uid != rustix::process::geteuid().as_raw()
                || identity.st_mode & 0o077 != 0
            {
                return Err(invalid_destination());
            }
            return Ok(Self {
                parent,
                name,
                fd,
                identity,
            });
        }
        Err(io::Error::from(ErrorKind::AlreadyExists))
    }
}

#[cfg(unix)]
impl Drop for StageDirectory<'_> {
    fn drop(&mut self) {
        use rustix::fs::{self, AtFlags};

        let _ = fs::unlinkat(&self.fd, STAGE_FILE, AtFlags::empty());
        if fs::statat(self.parent, &self.name, AtFlags::SYMLINK_NOFOLLOW).is_ok_and(|entry| {
            entry.st_dev == self.identity.st_dev && entry.st_ino == self.identity.st_ino
        }) {
            let _ = fs::unlinkat(self.parent, &self.name, AtFlags::REMOVEDIR);
        }
    }
}

#[cfg(unix)]
fn publish_rel(
    parent: &Path,
    leaf: &OsStr,
    policy: PublishPolicy<'_>,
    write_output: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    use rustix::fs::{self, Mode, OFlags};

    let parent_fd = open_unix_parent_dir(parent)?;
    validate_unix_leaf(&parent_fd, leaf, policy)?;

    // A private directory keeps the staging entry stable even when other users can change the
    // destination directory. Source operations always use the pinned staging directory handle.
    let stage = StageDirectory::create(&parent_fd)?;
    let mut stage_file = File::from(fs::openat(
        &stage.fd,
        STAGE_FILE,
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?);
    write_output(&mut stage_file)?;
    stage_file.sync_all()?;

    // Re-check destination under the pinned parent FD immediately before atomic rename.
    validate_unix_leaf(&parent_fd, leaf, policy)?;

    let replace = matches!(policy, PublishPolicy::Atomic { force: true, .. });
    if replace {
        fs::renameat(&stage.fd, STAGE_FILE, &parent_fd, leaf)?;
    } else {
        commit_unix_noreplace(&stage.fd, &parent_fd, leaf)?;
    }
    drop(stage);
    let _ = fs::fsync(&parent_fd);
    Ok(())
}

#[cfg(unix)]
fn open_unix_parent_dir(parent: &Path) -> io::Result<std::os::fd::OwnedFd> {
    use rustix::fs::{self, Mode, OFlags};
    use rustix::io::Errno;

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
                )
                .map_err(|err| {
                    if matches!(err, Errno::LOOP | Errno::MLINK | Errno::NOTDIR) {
                        invalid_destination()
                    } else {
                        io::Error::from(err)
                    }
                })?;
                stack.push(next);
            }
            Component::Prefix(_) => return Err(invalid_destination()),
        }
    }
    Ok(stack.pop().expect("parent directory handle"))
}

#[cfg(unix)]
fn commit_unix_noreplace(
    stage_fd: &std::os::fd::OwnedFd,
    parent_fd: &std::os::fd::OwnedFd,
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
            stage_fd,
            STAGE_FILE,
            parent_fd,
            leaf,
            RenameFlags::NOREPLACE,
        ) {
            Ok(()) => return Ok(()),
            Err(Errno::NOSYS | Errno::INVAL | Errno::NOTSUP) => {}
            Err(error) => return Err(error.into()),
        }
    }

    fs::linkat(stage_fd, STAGE_FILE, parent_fd, leaf, AtFlags::empty())?;
    Ok(())
}

#[cfg(windows)]
mod windows_io {
    use std::ffi::OsStr;
    use std::fs::{File, Metadata};
    use std::io::{self, ErrorKind};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::MetadataExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    use std::path::{Component, Path, Prefix};

    use same_file::Handle;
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
    use windows_sys::Win32::Security::{
        AddAccessAllowedAce, GetTokenInformation, InitializeAcl, InitializeSecurityDescriptor,
        SetSecurityDescriptorControl, SetSecurityDescriptorDacl, TokenUser, ACCESS_ALLOWED_ACE,
        ACL, ACL_REVISION, SECURITY_DESCRIPTOR, SECURITY_MAX_SID_SIZE, SE_DACL_PROTECTED,
        TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FileDispositionInfo, GetFileType, GetVolumeInformationByHandleW,
        SetFileInformationByHandle, DELETE, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL,
        FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, FILE_TYPE_DISK, OPEN_EXISTING,
        SYNCHRONIZE,
    };
    use windows_sys::Win32::System::SystemServices::{
        FILE_PERSISTENT_ACLS, SECURITY_DESCRIPTOR_REVISION,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

    use super::{next_stage_name, PublishPolicy};
    use crate::file_output::invalid_destination;

    fn is_link(metadata: &Metadata) -> bool {
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }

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

    const TOKEN_USER_WORDS: usize = (std::mem::size_of::<TOKEN_USER>()
        + SECURITY_MAX_SID_SIZE as usize)
        .div_ceil(std::mem::size_of::<usize>());
    const PRIVATE_ACL_WORDS: usize = (std::mem::size_of::<ACL>()
        + std::mem::size_of::<ACCESS_ALLOWED_ACE>()
        - std::mem::size_of::<u32>()
        + SECURITY_MAX_SID_SIZE as usize)
        .div_ceil(std::mem::size_of::<usize>());

    fn private_acl() -> io::Result<[usize; PRIVATE_ACL_WORDS]> {
        let mut token = std::ptr::null_mut();
        // SAFETY: `token` receives an owned handle on success; the process handle is a pseudohandle.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful `OpenProcessToken` returned an owned kernel handle.
        let token = unsafe { OwnedHandle::from_raw_handle(token as RawHandle) };
        let mut user = [0usize; TOKEN_USER_WORDS];
        let mut written = 0;
        let mut acl = [0usize; PRIVATE_ACL_WORDS];
        let acl_ptr = acl.as_mut_ptr().cast::<ACL>();
        // SAFETY: both aligned arrays hold the corresponding structure plus a maximum-sized SID.
        // `GetTokenInformation` sets the user SID pointer into the local `user` buffer on success.
        // `AddAccessAllowedAce` copies that SID into `acl` without retaining the original pointer.
        unsafe {
            if GetTokenInformation(
                token.as_raw_handle() as HANDLE,
                TokenUser,
                user.as_mut_ptr().cast(),
                std::mem::size_of_val(&user) as u32,
                &mut written,
            ) == 0
                || InitializeAcl(acl_ptr, std::mem::size_of_val(&acl) as u32, ACL_REVISION) == 0
                || AddAccessAllowedAce(
                    acl_ptr,
                    ACL_REVISION,
                    FILE_ALL_ACCESS,
                    (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid,
                ) == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(acl)
    }

    fn private_descriptor(acl: &[usize; PRIVATE_ACL_WORDS]) -> io::Result<SECURITY_DESCRIPTOR> {
        let mut descriptor = SECURITY_DESCRIPTOR::default();
        let raw = std::ptr::from_mut(&mut descriptor).cast();
        // SAFETY: both pointers are aligned, valid for their respective structures and live
        // through descriptor initialization. The caller keeps the ACL alive for the open call.
        unsafe {
            if InitializeSecurityDescriptor(raw, SECURITY_DESCRIPTOR_REVISION) == 0
                || SetSecurityDescriptorDacl(raw, 1, acl.as_ptr().cast(), 0) == 0
                || SetSecurityDescriptorControl(raw, SE_DACL_PROTECTED, SE_DACL_PROTECTED) == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(descriptor)
    }

    fn require_persistent_acls(file: &File) -> io::Result<()> {
        let mut flags = 0;
        // SAFETY: `file` owns a live handle. Optional outputs other than `flags` are null.
        if unsafe {
            GetVolumeInformationByHandleW(
                file.as_raw_handle() as HANDLE,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut flags,
                std::ptr::null_mut(),
                0,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if flags & FILE_PERSISTENT_ACLS == 0 {
            return Err(io::Error::new(
                ErrorKind::Unsupported,
                "sensitive output requires a file system with persistent ACLs",
            ));
        }
        Ok(())
    }

    fn nt_open_relative(
        parent: &File,
        name: &[u16],
        desired_access: u32,
        security_descriptor: *const SECURITY_DESCRIPTOR,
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
            SecurityDescriptor: security_descriptor,
            SecurityQualityOfService: std::ptr::null(),
        };
        let mut handle: HANDLE = std::ptr::null_mut();
        let mut iosb = IO_STATUS_BLOCK::default();
        // SAFETY: `oa`, `unicode`, `name`, `handle`, and `iosb` are valid for the call duration.
        // The optional descriptor and its ACL storage live in the caller through this call.
        let status = unsafe {
            NtCreateFile(
                &raw mut handle,
                desired_access,
                &raw const oa,
                &raw mut iosb,
                std::ptr::null(),
                if disposition == FILE_CREATE {
                    FILE_ATTRIBUTE_NORMAL
                } else {
                    0
                },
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

    fn open_windows_parent_dir(parent: &Path) -> io::Result<File> {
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
                        std::ptr::null(),
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        FILE_OPEN,
                        FILE_DIRECTORY_FILE
                            | FILE_OPEN_REPARSE_POINT
                            | FILE_SYNCHRONOUS_IO_NONALERT,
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
        stack.pop().ok_or_else(invalid_destination)
    }

    fn validate_windows_leaf(
        parent_dir: &File,
        leaf_wide: &[u16],
        policy: PublishPolicy<'_>,
    ) -> io::Result<()> {
        match nt_open_relative(
            parent_dir,
            leaf_wide,
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            std::ptr::null(),
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN,
            FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
        ) {
            Ok(existing) => {
                let meta = existing.metadata()?;
                // SAFETY: `existing` is an open handle valid for `GetFileType`.
                let ftype = unsafe { GetFileType(existing.as_raw_handle() as HANDLE) };
                if !meta.is_file() || is_link(&meta) || ftype != FILE_TYPE_DISK {
                    return Err(invalid_destination());
                }
                match policy {
                    PublishPolicy::CreateNewPrivate
                    | PublishPolicy::Atomic { force: false, .. } => {
                        Err(io::Error::from(ErrorKind::AlreadyExists))
                    }
                    PublishPolicy::Atomic {
                        input: Some(input_file),
                        force: true,
                    } => {
                        if Handle::from_file(existing)?
                            == Handle::from_file(input_file.try_clone()?)?
                        {
                            Err(invalid_destination())
                        } else {
                            Ok(())
                        }
                    }
                    PublishPolicy::Atomic {
                        input: None,
                        force: true,
                    } => Ok(()),
                }
            }
            Err(STATUS_OBJECT_NAME_NOT_FOUND) => Ok(()),
            Err(status) => Err(nt_status_error(status)),
        }
    }

    pub(super) fn preflight_rel(
        parent: &Path,
        leaf: &OsStr,
        policy: PublishPolicy<'_>,
    ) -> io::Result<()> {
        let parent_dir = open_windows_parent_dir(parent)?;
        let leaf_wide = encode_component_utf16(leaf)?;
        validate_windows_leaf(&parent_dir, &leaf_wide, policy)?;
        if matches!(policy, PublishPolicy::CreateNewPrivate) {
            require_persistent_acls(&parent_dir)?;
        }
        Ok(())
    }

    pub(super) fn publish_rel(
        parent: &Path,
        leaf: &OsStr,
        policy: PublishPolicy<'_>,
        write_output: impl FnOnce(&mut File) -> io::Result<()>,
    ) -> io::Result<()> {
        let parent_dir = open_windows_parent_dir(parent)?;
        let leaf_wide = encode_component_utf16(leaf)?;
        validate_windows_leaf(&parent_dir, &leaf_wide, policy)?;

        let acl = if matches!(policy, PublishPolicy::CreateNewPrivate) {
            require_persistent_acls(&parent_dir)?;
            Some(private_acl()?)
        } else {
            None
        };
        let descriptor = acl.as_ref().map(private_descriptor).transpose()?;
        let descriptor_ptr = descriptor
            .as_ref()
            .map_or(std::ptr::null(), std::ptr::from_ref);

        let mut guard = {
            let mut created = None;
            for _ in 0..64 {
                let name = next_stage_name();
                let stage_wide = encode_component_utf16(OsStr::new(&name))?;
                match nt_open_relative(
                    &parent_dir,
                    &stage_wide,
                    FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE | SYNCHRONIZE,
                    descriptor_ptr,
                    0,
                    FILE_CREATE,
                    FILE_NON_DIRECTORY_FILE
                        | FILE_OPEN_REPARSE_POINT
                        | FILE_SYNCHRONOUS_IO_NONALERT,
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

        // Re-check leaf via pinned parent handle immediately before rename.
        validate_windows_leaf(&parent_dir, &leaf_wide, policy)?;

        let replace = matches!(policy, PublishPolicy::Atomic { force: true, .. });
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
                ReplaceIfExists: replace,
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
        // SAFETY: `guard.commit_handle()` is open with `DELETE`, `parent_dir` stays open, and `ptr` holds `info_bytes` bytes.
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
        use std::io::Write;

        use super::*;
        use windows_sys::Win32::Security::{
            EqualSid, GetAce, GetFileSecurityW, GetSecurityDescriptorControl,
            GetSecurityDescriptorDacl, DACL_SECURITY_INFORMATION,
        };
        use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;

        #[test]
        fn sensitive_output_has_only_the_current_users_protected_ace() {
            let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
            let path = directory.path().join("private-output");
            publish_rel(
                directory.path(),
                OsStr::new("private-output"),
                PublishPolicy::CreateNewPrivate,
                |file| file.write_all(b"test data"),
            )
            .unwrap();

            let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
            let mut descriptor = [0usize; 64];
            let actual = descriptor.as_mut_ptr().cast();
            let mut needed = 0;
            let mut control = 0;
            let mut revision = 0;
            let mut present = 0;
            let mut acl = std::ptr::null_mut();
            let mut defaulted = 0;
            let mut actual_ace = std::ptr::null_mut();
            let mut expected_ace = std::ptr::null_mut();
            let expected_acl = private_acl().unwrap();
            // SAFETY: Windows writes into the aligned descriptor storage and returns pointers
            // into that storage. Every result is checked before its output is used.
            unsafe {
                assert_ne!(
                    GetFileSecurityW(
                        wide.as_ptr(),
                        DACL_SECURITY_INFORMATION,
                        actual,
                        std::mem::size_of_val(&descriptor) as u32,
                        &mut needed
                    ),
                    0
                );
                assert_ne!(
                    GetSecurityDescriptorControl(actual, &mut control, &mut revision),
                    0
                );
                assert_ne!(control & SE_DACL_PROTECTED, 0);
                assert_ne!(
                    GetSecurityDescriptorDacl(actual, &mut present, &mut acl, &mut defaulted),
                    0
                );
                assert_ne!(present, 0);
                assert!(!acl.is_null());
                assert_eq!((*acl).AceCount, 1);
                assert_ne!(GetAce(acl, 0, &mut actual_ace), 0);
                assert_ne!(
                    GetAce(expected_acl.as_ptr().cast(), 0, &mut expected_ace),
                    0
                );
                let actual_ace = actual_ace.cast::<ACCESS_ALLOWED_ACE>();
                let expected_ace = expected_ace.cast::<ACCESS_ALLOWED_ACE>();
                assert_eq!(
                    u32::from((*actual_ace).Header.AceType),
                    ACCESS_ALLOWED_ACE_TYPE
                );
                assert_eq!((*actual_ace).Mask, FILE_ALL_ACCESS);
                assert_ne!(
                    EqualSid(
                        std::ptr::addr_of_mut!((*actual_ace).SidStart).cast(),
                        std::ptr::addr_of_mut!((*expected_ace).SidStart).cast()
                    ),
                    0
                );
            }
        }
    }
}

#[cfg(windows)]
use windows_io::{preflight_rel, publish_rel};
