use std::fs;
use std::io::Write;
use std::process::{Command, Output, Stdio};

const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const SHA512_ABC: &str = concat!(
    "ddaf35a193617abacc417349ae204131",
    "12e6fa4e89a97ea20a9eeee64b55d39a",
    "2192992a274fc1a836ba3c23a3feebbd",
    "454d4423643ce80e2a9ac94fa54ca49f",
);
const SHA512_EMPTY: &str = concat!(
    "cf83e1357eefb8bdf1542850d66d8007",
    "d620e4050b5715dc83f4a921d36ce9ce",
    "47d0d13c5d85f2b0ff8318d2877eec2f",
    "63b931bd47417a81a538327af927da3e",
);

fn entrox() -> Command {
    Command::new(env!("CARGO_BIN_EXE_entrox"))
}

fn run(args: &[&str], input: &[u8]) -> Output {
    let mut child = entrox()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn computes_and_verifies_blake3_known_answers() {
    for (input, expected) in [
        (
            b"".as_slice(),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        ),
        (
            b"abc",
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
        ),
    ] {
        let result = run(&["hash", "-a", "blake3"], input);
        assert!(result.status.success(), "{:?}", result.stderr);
        assert_eq!(result.stdout, format!("{expected}\n").as_bytes());
        assert!(result.stderr.is_empty());
        let result = run(&["verify", "-a", "blake3", "--expected", expected], input);
        assert!(result.status.success(), "{:?}", result.stderr);
        assert!(result.stdout.is_empty() && result.stderr.is_empty());
    }
    let result = entrox().args(["pipe", "blake3"]).output().unwrap();
    assert_eq!(result.status.code(), Some(2));
}

#[test]
fn computes_and_verifies_md5_with_a_compatibility_warning() {
    const MD5_ABC: &str = "900150983cd24fb0d6963f7d28e17f72";
    const WARNING: &[u8] = b"entrox: warning: MD5 is broken and for compatibility only; use SHA-256 or BLAKE3 for new digests\n";
    for (input, expected) in [
        (b"".as_slice(), "d41d8cd98f00b204e9800998ecf8427e"),
        (b"abc", MD5_ABC),
    ] {
        let result = run(&["hash", "-a", "md5"], input);
        assert!(result.status.success(), "{:?}", result.stderr);
        assert_eq!(result.stdout, format!("{expected}\n").as_bytes());
        assert_eq!(result.stderr, WARNING);
    }
    let result = run(&["verify", "-a", "md5", "--expected", MD5_ABC], b"abc");
    assert!(result.status.success(), "{:?}", result.stderr);
    assert!(result.stdout.is_empty());
    assert_eq!(result.stderr, WARNING);

    let result = run(&["verify", "-a", "md5", "--expected", MD5_ABC], b"abd");
    assert_eq!(result.status.code(), Some(8));
    assert!(result.stdout.is_empty());
    assert!(result.stderr.starts_with(WARNING));
    assert!(result.stderr.ends_with(b"entrox: digest mismatch\n"));
}

#[test]
fn hashes_sha512_known_answers() {
    for (input, expected) in [(b"".as_slice(), SHA512_EMPTY), (b"abc", SHA512_ABC)] {
        let result = run(&["hash", "-a", "sha512"], input);
        assert!(result.status.success(), "{:?}", result.stderr);
        assert_eq!(result.stdout, format!("{expected}\n").as_bytes());
    }
    let result = entrox().args(["pipe", "sha512"]).output().unwrap();
    assert_eq!(result.status.code(), Some(2));
}

#[test]
fn computes_and_verifies_crc32_iso_hdlc() {
    for (input, expected) in [(b"".as_slice(), "00000000"), (b"123456789", "cbf43926")] {
        let result = run(&["hash", "-a", "crc32"], input);
        assert!(result.status.success(), "{:?}", result.stderr);
        assert_eq!(result.stdout, format!("{expected}\n").as_bytes());
    }
    let result = run(
        &["verify", "-a", "crc32", "--expected", "CBF43926"],
        b"123456789",
    );
    assert!(result.status.success(), "{:?}", result.stderr);
    assert!(result.stdout.is_empty() && result.stderr.is_empty());
    let result = run(
        &["verify", "-a", "crc32", "--expected", "CBF43927"],
        b"123456789",
    );
    assert_eq!(result.status.code(), Some(8));
}

#[test]
fn verifies_both_hashes_without_payload() {
    let result = run(&["verify", "--expected", SHA256_ABC], b"abc");
    assert!(result.status.success(), "{:?}", result.stderr);
    assert!(result.stdout.is_empty() && result.stderr.is_empty());

    let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let path = directory.path().join("input.bin");
    fs::write(&path, b"abc").unwrap();
    let result = entrox()
        .args([
            "verify",
            "-a",
            "sha512",
            "--expected",
            &SHA512_ABC.to_ascii_uppercase(),
            "-i",
        ])
        .arg(path)
        .output()
        .unwrap();
    assert!(result.status.success(), "{:?}", result.stderr);
    assert!(result.stdout.is_empty() && result.stderr.is_empty());
}

#[test]
fn distinguishes_mismatch_malformed_expected_and_input_errors() {
    let result = run(
        &["verify", "-a", "sha512", "--expected", SHA512_ABC],
        b"abd",
    );
    assert_eq!(result.status.code(), Some(8));
    assert_eq!(result.stderr, b"entrox: digest mismatch\n");
    assert!(result.stdout.is_empty());

    let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let missing = directory.path().join("missing.bin");
    let invalid_digit = "g".repeat(SHA512_ABC.len());
    for (expected, code) in [
        (SHA256_ABC, 2),
        ("", 2),
        ("\x1b]52", 2),
        (invalid_digit.as_str(), 2),
        (SHA512_ABC, 1),
    ] {
        let result = entrox()
            .args(["verify", "-a", "sha512", "--expected", expected, "-i"])
            .arg(&missing)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(code), "{:?}", result.stderr);
        assert!(result.stdout.is_empty());
        assert!(!result.stderr.contains(&0x1b));
    }
}
