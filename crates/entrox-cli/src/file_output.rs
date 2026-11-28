use std::fs::{self, File, Metadata};
use std::io::{self, ErrorKind};
use std::path::Path;

use same_file::Handle;
use tempfile::NamedTempFile;

pub fn publish(
    path: &Path,
    input: Option<&File>,
    force: bool,
    write_output: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    require_file_spelling(path)?;
    let destination = std::path::absolute(path)?;
    let parent = destination.parent().ok_or_else(invalid_destination)?;
    for ancestor in parent.ancestors() {
        let metadata = fs::symlink_metadata(ancestor)?;
        if !metadata.is_dir() || is_link(&metadata) {
            return Err(invalid_destination());
        }
    }
    #[cfg(windows)]
    let (parent_pin, parent_handle) = open_windows_dir_pin(parent)?;

    validate_destination(&destination, input, force)?;

    let mut staged = NamedTempFile::new_in(parent)?;
    write_output(staged.as_file_mut())?;
    staged.as_file().sync_all()?;

    // Re-check destination and pinned parent right before publish to narrow the race window.
    #[cfg(windows)]
    {
        if Handle::from_path(parent)? != parent_handle {
            return Err(invalid_destination());
        }
        drop(parent_pin);
    }
    validate_destination(&destination, input, force)?;

    if force {
        staged.persist(&destination)?;
    } else {
        staged.persist_noclobber(&destination)?;
    }
    Ok(())
}

fn validate_destination(destination: &Path, input: Option<&File>, force: bool) -> io::Result<()> {
    match fs::symlink_metadata(destination) {
        Ok(metadata) if !metadata.is_file() || is_link(&metadata) => Err(invalid_destination()),
        Ok(_) if !force => Err(io::Error::from(ErrorKind::AlreadyExists)),
        Ok(_) => ensure_distinct_input(destination, input),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(windows)]
fn open_windows_dir_pin(parent: &Path) -> io::Result<(File, Handle)> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;

    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

    let dir = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(parent)?;
    let meta = dir.metadata()?;
    if !meta.is_dir() || is_link(&meta) {
        return Err(invalid_destination());
    }
    let handle = Handle::from_file(dir.try_clone()?)?;
    Ok((dir, handle))
}

pub(super) fn require_file_spelling(path: &Path) -> io::Result<()> {
    // Path components can erase an explicit directory suffix before publication.
    let leaf = path
        .as_os_str()
        .as_encoded_bytes()
        .rsplit(|&byte| std::path::is_separator(char::from(byte)))
        .next()
        .unwrap_or_default();
    if matches!(leaf, b"" | b"." | b"..") || path.file_name().is_none() {
        return Err(invalid_destination());
    }
    // Win32 can resolve trailing suffixes, ADS streams, or DOS device names specially.
    #[cfg(windows)]
    {
        if leaf.ends_with(b".") || leaf.ends_with(b" ") {
            return Err(invalid_destination());
        }
        if let Some(name) = path.file_name() {
            let bytes = name.as_encoded_bytes();
            if bytes.contains(&b':') || is_windows_device_name(bytes) {
                return Err(invalid_destination());
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn is_windows_device_name(name: &[u8]) -> bool {
    let stem = name.split(|&byte| byte == b'.').next().unwrap_or(name);
    let stem = stem
        .iter()
        .rposition(|&byte| byte != b' ')
        .map_or(&[][..], |last| &stem[..=last]);
    stem.eq_ignore_ascii_case(b"CON")
        || stem.eq_ignore_ascii_case(b"PRN")
        || stem.eq_ignore_ascii_case(b"AUX")
        || stem.eq_ignore_ascii_case(b"NUL")
        || (stem.len() == 4
            && (stem[..3].eq_ignore_ascii_case(b"COM") || stem[..3].eq_ignore_ascii_case(b"LPT"))
            && (b'1'..=b'9').contains(&stem[3]))
}

fn ensure_distinct_input(destination: &Path, input: Option<&File>) -> io::Result<()> {
    if let Some(input) = input {
        let output = Handle::from_path(destination)?;
        if output == Handle::from_file(input.try_clone()?)? {
            return Err(invalid_destination());
        }
    }
    Ok(())
}

pub(super) fn invalid_destination() -> io::Error {
    io::Error::new(
        ErrorKind::InvalidInput,
        "output must be a distinct regular file in an ordinary directory",
    )
}

#[cfg(windows)]
pub(super) fn is_link(metadata: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
pub(super) fn is_link(metadata: &Metadata) -> bool {
    metadata.file_type().is_symlink()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_directory_only_output_spellings() {
        for path in ["", ".", "..", "/", "folder/", "folder/.", "folder/.."] {
            assert_eq!(
                require_file_spelling(Path::new(path)).unwrap_err().kind(),
                ErrorKind::InvalidInput
            );
        }
        for path in ["file", "./file", "folder/../file", "folder/file.ext", "./-"] {
            assert!(require_file_spelling(Path::new(path)).is_ok());
        }
    }

    #[cfg(windows)]
    #[test]
    fn rejects_win32_suffix_aliases() {
        for path in [
            r"folder\",
            r"folder\.",
            "file.",
            "file ",
            "file:ads",
            r"folder\file:stream",
            "C:file:ads",
            "NUL",
            "nul.txt",
            "con .log",
            "COM1",
            "lpt9.bin",
            r"folder\PRN",
        ] {
            assert_eq!(
                require_file_spelling(Path::new(path)).unwrap_err().kind(),
                ErrorKind::InvalidInput,
                "accepted {path}"
            );
        }
        for path in ["C:file", "nulled.txt", "console.log", "COM0", "COM10"] {
            assert!(
                require_file_spelling(Path::new(path)).is_ok(),
                "rejected {path}"
            );
        }
    }
}
