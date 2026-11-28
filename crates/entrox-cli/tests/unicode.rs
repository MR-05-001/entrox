use std::fs;
use std::io::Write;
use std::process::{Command, Output, Stdio};

const TEXT: &str = "\u{feff}Aé😀\0";
const VECTORS: [(&str, &str, usize, &[u8]); 4] = [
    (
        "utf16le",
        "utf-16le",
        2,
        b"\xff\xfeA\0\xe9\0\x3d\xd8\0\xde\0\0",
    ),
    (
        "utf16be",
        "utf-16be",
        2,
        b"\xfe\xff\0A\0\xe9\xd8\x3d\xde\0\0\0",
    ),
    (
        "utf32le",
        "utf-32le",
        4,
        b"\xff\xfe\0\0A\0\0\0\xe9\0\0\0\0\xf6\x01\0\0\0\0\0",
    ),
    (
        "utf32be",
        "utf-32be",
        4,
        b"\0\0\xfe\xff\0\0\0A\0\0\0\xe9\0\x01\xf6\0\0\0\0\0",
    ),
];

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
fn encodes_and_decodes_explicit_byte_orders_without_implicit_bom_handling() {
    let without_bom = TEXT.strip_prefix('\u{feff}').unwrap();
    for (name, alias, bom_width, expected) in VECTORS {
        for (text, bytes) in [
            (TEXT, expected),
            (without_bom, &expected[bom_width..]),
            ("", b"".as_slice()),
        ] {
            let encoded = run("encode", name, text.as_bytes());
            assert!(encoded.status.success(), "{name}: {:?}", encoded.stderr);
            assert_eq!(encoded.stdout, bytes, "{name}");
            let decoded = run("decode", alias, bytes);
            assert!(decoded.status.success(), "{name}: {:?}", decoded.stderr);
            assert_eq!(decoded.stdout, text.as_bytes(), "{name}");
        }
    }
    for name in ["utf16", "utf32"] {
        let result = entrox().args(["decode", "-a", name]).output().unwrap();
        assert_eq!(result.status.code(), Some(2));
    }
}

#[test]
fn rejects_invalid_utf8_surrogates_and_out_of_range_or_incomplete_units() {
    for (name, _, _, _) in VECTORS {
        for invalid in [b"\xc0\xaf".as_slice(), b"\xf0\x9f\x98"] {
            let result = run("encode", name, invalid);
            assert_eq!(
                result.status.code(),
                Some(1),
                "{name} accepted {invalid:x?}"
            );
        }
        let result = run("decode", name, b"\0");
        assert_eq!(
            result.status.code(),
            Some(1),
            "{name} accepted an incomplete code unit"
        );
    }
    for (name, invalid) in [
        ("utf16le", b"\0\xdc".as_slice()),
        ("utf16be", b"\xd8\0"),
        ("utf16be", b"\xd8\0\0A"),
        ("utf32le", b"\0\xd8\0\0"),
        ("utf32be", b"\0\x11\0\0"),
        ("utf32be", b"\0\0A"),
    ] {
        let result = run("decode", name, invalid);
        assert_eq!(
            result.status.code(),
            Some(1),
            "{name} accepted {invalid:x?}"
        );
    }
}

#[test]
fn late_unicode_failure_does_not_publish_output() {
    let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let input = directory.path().join("wide.txt");
    let output = directory.path().join("output.txt");
    let mut invalid = b"A\0".repeat(16 * 1024);
    invalid.extend_from_slice(b"\0\xd8");
    fs::write(&input, invalid).unwrap();
    fs::write(&output, b"previous").unwrap();
    let result = entrox()
        .args(["decode", "-a", "utf16le", "--force", "-i"])
        .arg(input)
        .arg("-o")
        .arg(&output)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1), "{:?}", result.stderr);
    assert!(result.stdout.is_empty());
    assert_eq!(fs::read(output).unwrap(), b"previous");
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);
}
