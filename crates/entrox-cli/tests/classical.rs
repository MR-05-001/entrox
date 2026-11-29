use std::fs;
use std::io::Write;
use std::process::{Command, Output, Stdio};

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
    if let Err(err) = child.stdin.take().unwrap().write_all(input) {
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe, "{err}");
    }
    child.wait_with_output().unwrap()
}

#[test]
fn transforms_and_reverses_known_ascii_vectors() {
    for (algorithm, input, expected) in [
        ("atbash", "Abc XYZ 019!", "Zyx CBA 019!"),
        ("rot5", "0123456789 Az", "5678901234 Az"),
        ("rot13", "Hello, World! 123", "Uryyb, Jbeyq! 123"),
        ("rot18", "Abc xyz 019", "Nop klm 564"),
        ("rot47", "Hello, World!", "w6==@[ (@C=5P"),
    ] {
        let encoded = run(&["encode", "-a", algorithm], input.as_bytes());
        assert!(
            encoded.status.success(),
            "{algorithm}: {:?}",
            encoded.stderr
        );
        assert_eq!(encoded.stdout, expected.as_bytes());
        let decoded = run(&["decode", "-a", algorithm], &encoded.stdout);
        assert!(
            decoded.status.success(),
            "{algorithm}: {:?}",
            decoded.stderr
        );
        assert_eq!(decoded.stdout, input.as_bytes());
    }
}

#[test]
fn applies_caesar_shift_in_opposite_directions() {
    let input = b"Abc XYZ 019!\xc3\xa9";
    let encoded = run(&["encode", "-a", "caesar", "-p", "shift=3"], input);
    assert!(encoded.status.success(), "{:?}", encoded.stderr);
    assert_eq!(encoded.stdout, b"Def ABC 019!\xc3\xa9");
    let decoded = run(
        &["decode", "-a", "caesar", "--param", "shift=3"],
        &encoded.stdout,
    );
    assert!(decoded.status.success(), "{:?}", decoded.stderr);
    assert_eq!(decoded.stdout, input);
}

#[test]
fn xors_every_byte_and_accepts_hex_and_decimal_keys() {
    let input = b"\x00\xff\x5a";
    let encoded = run(&["encode", "-a", "xor", "-p", "key=0x5a"], input);
    assert!(encoded.status.success(), "{:?}", encoded.stderr);
    assert_eq!(encoded.stdout, b"\x5a\xa5\x00");
    let decoded = run(&["decode", "-a", "xor", "-p", "key=90"], &encoded.stdout);
    assert!(decoded.status.success(), "{:?}", decoded.stderr);
    assert_eq!(decoded.stdout, input);
}

#[test]
fn rejects_bad_parameters_before_input_and_does_not_echo_values() {
    let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let missing = directory.path().join("missing.bin");
    for args in [
        ["encode", "-a", "caesar"].as_slice(),
        ["encode", "-a", "caesar", "-p", "shift=26"].as_slice(),
        ["encode", "-a", "caesar", "-p", "shift=-1"].as_slice(),
        ["encode", "-a", "caesar", "-p", "key=3"].as_slice(),
        ["encode", "-a", "xor"].as_slice(),
        ["encode", "-a", "xor", "-p", "key=256"].as_slice(),
        ["encode", "-a", "xor", "-p", "key=0xF"].as_slice(),
        ["encode", "-a", "xor", "-p", "key=\x1b]52"].as_slice(),
        ["encode", "-a", "xor", "-p", "key=0", "-p", "key=1"].as_slice(),
        ["encode", "-a", "reverse", "-p", "shift=3"].as_slice(),
    ] {
        let result = entrox()
            .args(args)
            .arg("-i")
            .arg(&missing)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2), "{:?}", result.stderr);
        assert!(result.stdout.is_empty());
        assert!(!result.stderr.contains(&0x1b));
    }
}

#[test]
fn reverses_the_entire_input_as_bytes() {
    let input = b"abc\n\xc3\xa9\x00\xff";
    let encoded = run(&["encode", "-a", "reverse"], input);
    assert!(encoded.status.success(), "{:?}", encoded.stderr);
    assert_eq!(encoded.stdout, b"\xff\x00\xa9\xc3\ncba");
    let decoded = run(&["decode", "-a", "reverse"], &encoded.stdout);
    assert!(decoded.status.success(), "{:?}", decoded.stderr);
    assert_eq!(decoded.stdout, input);
}

#[test]
fn reverse_budget_overrun_does_not_replace_an_existing_output() {
    let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let input = directory.path().join("large.bin");
    let output = directory.path().join("output.bin");
    fs::File::create(&input)
        .unwrap()
        .set_len(16 * 1024 * 1024 + 1)
        .unwrap();
    fs::write(&output, b"previous").unwrap();
    let result = entrox()
        .args(["encode", "-a", "reverse", "--force", "-i"])
        .arg(input)
        .arg("-o")
        .arg(&output)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(6), "{:?}", result.stderr);
    assert!(result.stdout.is_empty());
    assert_eq!(fs::read(output).unwrap(), b"previous");
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);
}

#[test]
fn preserves_binary_bytes_when_transforming_a_named_file() {
    let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let input = directory.path().join("input.bin");
    let output = directory.path().join("output.bin");
    fs::write(&input, b"A9\0\x1b\xc3\xa9\n").unwrap();
    let result = entrox()
        .args(["encode", "-a", "atbash", "-i"])
        .arg(input)
        .arg("-o")
        .arg(&output)
        .output()
        .unwrap();
    assert!(result.status.success(), "{:?}", result.stderr);
    assert!(result.stdout.is_empty());
    assert_eq!(fs::read(output).unwrap(), b"Z9\0\x1b\xc3\xa9\n");
}

#[test]
fn rejects_classical_recipe_stages_until_supported() {
    let result = entrox()
        .args(["pipe", "rot13:decode | sha256"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
}

#[test]
fn cli_tier2_classical_round_trips_and_rejects_bad_params() {
    let sample = b"Classical ciphers preserve framing while scrambling symbols 123!";
    for (algo, param) in [
        ("repeating-xor", "key=ICE"),
        ("repeating-xor", "key=hex:494345"),
        ("vigenere", "key=LEMON"),
        ("beaufort", "key=SECRET"),
        ("affine", "key=5,8"),
        ("railfence", "rails=4"),
        ("bitrotate", "bits=3"),
        ("substitution", "key=QWERTYUIOPASDFGHJKLZXCVBNM"),
    ] {
        let enc = run(&["encode", "-a", algo, "-p", param], sample);
        assert!(enc.status.success(), "{algo} ({param}): {:?}", enc.stderr);
        let dec = run(&["decode", "-a", algo, "-p", param], &enc.stdout);
        assert!(dec.status.success(), "{algo} ({param}): {:?}", dec.stderr);
        assert_eq!(dec.stdout, sample, "{algo} ({param})");
    }

    for bad in [
        ["encode", "-a", "affine", "-p", "key=2,3"].as_slice(),
        ["encode", "-a", "vigenere", "-p", "key=123"].as_slice(),
        ["encode", "-a", "beaufort", "-p", "key="].as_slice(),
        ["encode", "-a", "railfence", "-p", "rails=1"].as_slice(),
        ["encode", "-a", "railfence", "-p", "rails=65"].as_slice(),
        ["encode", "-a", "bitrotate", "-p", "bits=8"].as_slice(),
        ["encode", "-a", "substitution", "-p", "key=ABC"].as_slice(),
        [
            "encode",
            "-a",
            "substitution",
            "-p",
            "key=AAAAAAAAAAAAAAAAAAAAAAAAAA",
        ]
        .as_slice(),
    ] {
        let res = run(bad, b"hello");
        assert_eq!(res.status.code(), Some(2), "{bad:?}");
        assert!(res.stdout.is_empty());
    }
}
