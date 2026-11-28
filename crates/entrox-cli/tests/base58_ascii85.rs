use std::fs;
use std::io::Write;
use std::process::{Command, Output, Stdio};

fn entrox() -> Command {
    Command::new(env!("CARGO_BIN_EXE_entrox"))
}

fn run(direction: &str, algorithm: &str, input: &[u8]) -> Output {
    let mut child = entrox()
        .args([direction, "-a", algorithm])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn base58_matches_bitcoin_vectors_including_leading_zero_bytes() {
    for (raw, encoded) in [
        (b"".as_slice(), b"".as_slice()),
        (b"\0", b"1"),
        (b"\0\0\x01", b"112"),
        (b"Hello World", b"JxF12TrwUP45BMd"),
    ] {
        let result = run("encode", "base58", raw);
        assert!(result.status.success(), "{:?}", result.stderr);
        assert_eq!(result.stdout, encoded);
        let result = run("decode", "b58", encoded);
        assert!(result.status.success(), "{:?}", result.stderr);
        assert_eq!(result.stdout, raw);
    }
    for invalid in [b"0".as_slice(), b"O", b"I", b"l", b"1\n", b" 1", b"\xff"] {
        let result = run("decode", "base58", invalid);
        assert_eq!(result.status.code(), Some(1), "accepted {invalid:x?}");
    }
}

#[test]
fn base58_caps_input_and_decoded_output_without_publishing() {
    for (direction, bytes) in [
        ("encode", vec![0; 4097]),
        ("decode", vec![b'1'; 4097]),
        ("decode", vec![b'1'; 5654]),
    ] {
        let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let input = directory.path().join("input");
        let output = directory.path().join("output");
        fs::write(&output, b"previous").unwrap();
        fs::write(&input, bytes).unwrap();
        let result = entrox()
            .args([direction, "-a", "base58", "--force", "-i"])
            .arg(&input)
            .arg("-o")
            .arg(&output)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(6), "{:?}", result.stderr);
        assert!(result.stdout.is_empty());
        assert_eq!(fs::read(&output).unwrap(), b"previous");
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);
    }
}

#[test]
fn ascii85_matches_bare_adobe_vectors_and_handles_zero_blocks() {
    for (raw, encoded) in [
        (b"".as_slice(), b"".as_slice()),
        (b"Man ", b"9jqo^"),
        (b"Hello", b"87cURDZ"),
        (b"\0", b"!!"),
        (b"\0\0", b"!!!"),
        (b"\0\0\0", b"!!!!"),
        (b"\0\0\0\0", b"z"),
    ] {
        let result = run("encode", "ascii85", raw);
        assert!(result.status.success(), "{:?}", result.stderr);
        assert_eq!(result.stdout, encoded);
        let result = run("decode", "a85", encoded);
        assert!(result.status.success(), "{:?}", result.stderr);
        assert_eq!(result.stdout, raw);
    }
    let zeros = run("decode", "ascii85", b"!!!!!z");
    assert!(zeros.status.success(), "{:?}", zeros.stderr);
    assert_eq!(zeros.stdout, [0; 8]);
}

#[test]
fn ascii85_rejects_noncanonical_groups_and_unsupported_framing() {
    for invalid in [
        b"!".as_slice(),
        b"!\"",
        b"!z",
        b"uuuuu",
        b"zz\n",
        b"<~z~>",
        b" v",
        b"\xff",
    ] {
        let result = run("decode", "ascii85", invalid);
        assert_eq!(result.status.code(), Some(1), "accepted {invalid:x?}");
    }
    let result = entrox().args(["decode", "-a", "base85"]).output().unwrap();
    assert_eq!(result.status.code(), Some(2));
}
