use std::fs::{File, Metadata};
use std::io::{self, ErrorKind};
#[cfg(windows)]
use std::path::Component;
use std::path::Path;

use crate::anchored_fs::{self, PublishPolicy};

/// Stage and atomically publish a general CLI output file via verified directory handles.
pub fn publish(
    path: &Path,
    input: Option<&File>,
    force: bool,
    write_output: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    anchored_fs::publish(path, PublishPolicy::Atomic { input, force }, write_output)
}

/// Fail-fast check for general outputs before expensive input reading or KDF work.
pub(super) fn preflight_output(path: &Path, input: Option<&File>, force: bool) -> io::Result<()> {
    anchored_fs::preflight(path, PublishPolicy::Atomic { input, force })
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
    #[cfg(windows)]
    validate_windows_path_components(path)?;
    Ok(())
}

#[cfg(windows)]
pub(super) fn is_supported_windows_prefix(kind: std::path::Prefix<'_>) -> bool {
    use std::path::Prefix;

    matches!(
        kind,
        Prefix::Disk(_) | Prefix::VerbatimDisk(_) | Prefix::UNC(_, _) | Prefix::VerbatimUNC(_, _)
    )
}

#[cfg(windows)]
pub(super) fn validate_windows_path_components(path: &Path) -> io::Result<()> {
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => {
                if !is_supported_windows_prefix(prefix.kind()) {
                    return Err(invalid_destination());
                }
            }
            Component::Normal(name) => {
                let bytes = name.as_encoded_bytes();
                if bytes.ends_with(b".")
                    || bytes.ends_with(b" ")
                    || bytes.contains(&b':')
                    || is_windows_device_name(bytes)
                {
                    return Err(invalid_destination());
                }
            }
            Component::RootDir | Component::CurDir | Component::ParentDir => {}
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
        || stem.eq_ignore_ascii_case(b"CONIN$")
        || stem.eq_ignore_ascii_case(b"CONOUT$")
        || (stem.len() == 4
            && (stem[..3].eq_ignore_ascii_case(b"COM") || stem[..3].eq_ignore_ascii_case(b"LPT"))
            && (b'1'..=b'9').contains(&stem[3]))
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
    fn rejects_win32_suffix_aliases_and_device_names() {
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
            "CONIN$",
            "conout$.txt",
            r"CON\out.txt",
            r"\\.\NUL",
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

    #[test]
    fn publish_anchored_blocks_dotdot_through_linked_parent() {
        let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let physical = dir.path().join("physical");
        let linked = dir.path().join("linked");
        std::fs::create_dir(&physical).unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(&physical, &linked).unwrap();
        #[cfg(windows)]
        {
            let junction = std::process::Command::new("cmd.exe")
                .current_dir(dir.path())
                .args(["/d", "/v:off", "/c", "mklink", "/j", "linked", "physical"])
                .output()
                .unwrap();
            assert!(junction.status.success());
        }

        let target = linked.join("..").join("escaped.txt");
        let err = publish(&target, None, true, |f| {
            use std::io::Write;
            f.write_all(b"evil")
        })
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(!dir.path().join("escaped.txt").exists());
    }
}
