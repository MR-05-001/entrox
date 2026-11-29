use std::fs::File;
use std::io;
use std::path::Path;

use crate::anchored_fs::{self, PublishPolicy};

/// Fail-fast check for sensitive outputs before prompting or KDF execution.
pub(super) fn preflight_sensitive_new(path: &Path) -> io::Result<()> {
    anchored_fs::preflight(path, PublishPolicy::CreateNewPrivate)
}

/// Stage and publish a new sensitive file relative to verified directory handles.
///
/// Never follows links or reparse points, never overwrites existing entries,
/// and has no path-based fallback.
pub fn publish_sensitive_new(
    path: &Path,
    write_output: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    anchored_fs::publish(path, PublishPolicy::CreateNewPrivate, write_output)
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
        publish_sensitive_new(&created, |file| {
            let mut entries = fs::read_dir(&physical)?;
            let staged = entries.next().expect("staging directory is present")?;
            let metadata = staged.metadata()?;
            assert!(metadata.is_dir());
            assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
            assert!(entries.next().is_none());
            file.write_all(b"secret")
        })
        .unwrap();
        let mode = fs::metadata(&created).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(fs::read_dir(&physical).unwrap().count(), 1);
    }
}
