use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use base64::{engine::general_purpose::STANDARD, Engine};
use flate2::{write::GzEncoder, Compression};

const ABC_DIGEST: &[u8] = b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n";
const RECIPE: &str = "b64:decode | gunzip | sha256";

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

fn entrox() -> Command {
    Command::new(env!("CARGO_BIN_EXE_entrox"))
}

fn run_with_stdin(args: &[&str], data: &[u8]) -> Output {
    let mut child = entrox()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(data).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn hashes_raw_stdin_and_a_concatenated_gzip_stream() {
    let raw = run_with_stdin(&["hash", "-a", "sha256", "-i", "-", "-o", "-"], b"abc");
    assert!(raw.status.success(), "{:?}", raw.stderr);
    assert_eq!(raw.stdout, ABC_DIGEST);

    let mut compressed = gzip(b"a");
    compressed.extend(gzip(b"bc"));
    let encoded = STANDARD.encode(compressed);
    for recipe in [RECIPE, "base64:decode | gzip:decompress | sha256"] {
        let result = run_with_stdin(
            &["pipe", recipe, "--max-expanded-bytes", "3"],
            encoded.as_bytes(),
        );
        assert!(result.status.success(), "{:?}", result.stderr);
        assert_eq!(result.stdout, ABC_DIGEST);
    }
}

#[test]
fn rejects_corrupt_truncated_or_trailing_data_without_a_digest() {
    let mut corrupt = gzip(b"abc");
    let checksum = corrupt.len() - 8;
    corrupt[checksum] ^= 1;
    let mut truncated = gzip(b"abc");
    truncated.pop();
    let mut trailing = gzip(b"abc");
    trailing.extend_from_slice(b"trailing");
    for invalid in [corrupt, truncated, trailing] {
        let input = STANDARD.encode(invalid);
        let result = run_with_stdin(&["pipe", RECIPE], input.as_bytes());
        assert_eq!(result.status.code(), Some(1), "{:?}", result.stderr);
        assert!(result.stdout.is_empty());
    }

    let mut input = STANDARD.encode(gzip(b"abc"));
    input.push('!');
    let result = run_with_stdin(&["pipe", RECIPE], input.as_bytes());
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());
}

#[test]
fn caps_cumulative_expansion_and_rejects_invalid_recipes() {
    let inner = gzip(b"abc");
    let encoded = STANDARD.encode(gzip(&inner));
    let recipe = "b64:decode | gunzip | gunzip | sha256";
    let exact = (inner.len() + b"abc".len()).to_string();
    let result = run_with_stdin(
        &["pipe", recipe, "--max-expanded-bytes", &exact],
        encoded.as_bytes(),
    );
    assert!(result.status.success(), "{:?}", result.stderr);
    assert_eq!(result.stdout, ABC_DIGEST);

    let below = (inner.len() + b"abc".len() - 1).to_string();
    let result = run_with_stdin(
        &["pipe", recipe, "--max-expanded-bytes", &below],
        encoded.as_bytes(),
    );
    assert_eq!(result.status.code(), Some(6), "{:?}", result.stderr);
    assert!(result.stdout.is_empty());

    let bad_recipe = run_with_stdin(&["pipe", "b64:decode | sha256 | gunzip"], b"");
    assert_eq!(bad_recipe.status.code(), Some(2));
    assert!(bad_recipe.stdout.is_empty());
}

#[test]
fn caps_pipeline_source_before_any_decoding() {
    let encoded = STANDARD.encode(gzip(b"abc"));
    let exact = encoded.len().to_string();
    let result = run_with_stdin(
        &["pipe", RECIPE, "--max-input-bytes", &exact],
        encoded.as_bytes(),
    );
    assert!(result.status.success(), "{:?}", result.stderr);
    assert_eq!(result.stdout, ABC_DIGEST);

    let below = (encoded.len() - 1).to_string();
    let result = run_with_stdin(
        &["pipe", RECIPE, "--max-input-bytes", &below],
        encoded.as_bytes(),
    );
    assert_eq!(result.status.code(), Some(6), "{:?}", result.stderr);
    assert_eq!(
        result.stderr,
        b"entrox: source input byte budget exceeded\n"
    );
    assert!(result.stdout.is_empty());

    let empty = run_with_stdin(&["pipe", "sha256", "--max-input-bytes", "0"], b"");
    assert!(empty.status.success(), "{:?}", empty.stderr);
    assert_eq!(
        empty.stdout,
        b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n"
    );
}

#[test]
fn reads_and_writes_a_file_named_dash_with_an_explicit_path() {
    let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let path = directory.path().join("-");
    let written = entrox()
        .current_dir(directory.path())
        .args(["decode", "-a", "hex", "-o", "./-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child.stdin.take().unwrap().write_all(b"616263")?;
            child.wait_with_output()
        })
        .unwrap();
    assert!(written.status.success(), "{:?}", written.stderr);
    assert!(written.stdout.is_empty());
    assert_eq!(fs::read(path).unwrap(), b"abc");

    let read = entrox()
        .current_dir(directory.path())
        .args(["hash", "-i", "./-"])
        .output()
        .unwrap();
    assert!(read.status.success(), "{:?}", read.stderr);
    assert_eq!(read.stdout, ABC_DIGEST);
}

#[test]
fn refuses_directory_input_and_output_without_staging_files() {
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    fs::write(dir.path().join("input.bin"), b"abc").unwrap();
    fs::create_dir(dir.path().join("directory")).unwrap();
    for (input, output) in [("directory", "out.txt"), ("input.bin", "directory/")] {
        let result = entrox()
            .current_dir(dir.path())
            .args(["hash", "--force", "-i", input, "-o", output])
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stdout.is_empty());
    }
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
}

#[cfg(any(unix, windows))]
fn hash_to_guarded_path(input: &Path, output: &Path) -> Output {
    entrox()
        .args(["hash", "--force", "-i"])
        .arg(input)
        .arg("-o")
        .arg(output)
        .output()
        .unwrap()
}

#[cfg(unix)]
#[test]
fn refuses_symlink_destination_even_with_force() {
    use std::os::unix::fs::symlink;

    let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let input = directory.path().join("source.bin");
    let existing = directory.path().join("existing.txt");
    let missing = directory.path().join("missing.txt");
    let link = directory.path().join("linked.txt");
    let dangling = directory.path().join("dangling.txt");
    fs::write(&input, b"abc").unwrap();
    fs::write(&existing, b"previous").unwrap();
    symlink(&existing, &link).unwrap();
    symlink(&missing, &dangling).unwrap();

    for path in [&link, &dangling] {
        let result = hash_to_guarded_path(&input, path);
        assert_eq!(result.status.code(), Some(1), "{:?}", result.stderr);
        assert!(result.stdout.is_empty());
        assert!(fs::symlink_metadata(path).unwrap().file_type().is_symlink());
    }
    assert_eq!(fs::read(existing).unwrap(), b"previous");
    assert!(!missing.exists());
}

#[cfg(any(unix, windows))]
#[test]
fn refuses_linked_output_directories_even_with_force() {
    let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let input = directory.path().join("source.bin");
    let physical = directory.path().join("physical");
    let linked = directory.path().join("linked");
    let existing = physical.join("digest.txt");
    fs::create_dir(&physical).unwrap();
    fs::write(&input, b"abc").unwrap();
    fs::write(&existing, b"previous").unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(&physical, &linked).unwrap();
    #[cfg(windows)]
    {
        let junction = Command::new("cmd.exe")
            .current_dir(directory.path())
            .args(["/d", "/v:off", "/c", "mklink", "/j", "linked", "physical"])
            .output()
            .unwrap();
        assert!(junction.status.success(), "{:?}", junction.stderr);
    }

    let output = linked.join("digest.txt");
    assert_eq!(fs::read(&output).unwrap(), b"previous");
    let result = hash_to_guarded_path(&input, &output);
    assert_eq!(result.status.code(), Some(1), "{:?}", result.stderr);
    assert!(result.stdout.is_empty());
    assert_eq!(fs::read(existing).unwrap(), b"previous");
    assert_eq!(fs::read_dir(physical).unwrap().count(), 1);
}

#[test]
fn publishes_only_on_success_and_respects_file_identity() {
    let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let input = directory.path().join("input.b64");
    let output = directory.path().join("digest.txt");
    let alias = directory.path().join("alias.b64");
    fs::write(&input, b"invalid input").unwrap();
    fs::write(&output, b"previous").unwrap();

    let run = |path: &Path, force: bool| {
        let mut command = entrox();
        command
            .args(["pipe", RECIPE, "-i"])
            .arg(&input)
            .arg("-o")
            .arg(path);
        if force {
            command.arg("-f");
        }
        command.output().unwrap()
    };
    assert_eq!(run(&output, true).status.code(), Some(1));
    assert_eq!(fs::read(&output).unwrap(), b"previous");
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);

    let valid_input = STANDARD.encode(gzip(b"abc"));
    fs::write(&input, &valid_input).unwrap();
    assert_eq!(run(&output, false).status.code(), Some(1));
    assert_eq!(fs::read(&output).unwrap(), b"previous");
    let replaced = run(&output, true);
    assert!(replaced.status.success(), "{:?}", replaced.stderr);
    assert_eq!(fs::read(&output).unwrap(), ABC_DIGEST);

    fs::hard_link(&input, &alias).unwrap();
    assert_eq!(run(&alias, true).status.code(), Some(1));
    assert_eq!(fs::read(&input).unwrap(), valid_input.as_bytes());
    assert_eq!(fs::read(&alias).unwrap(), valid_input.as_bytes());
}
