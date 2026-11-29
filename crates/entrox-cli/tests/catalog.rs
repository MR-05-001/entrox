use std::fs;
use std::io::ErrorKind;
use std::process::{Command, Output};
use std::time::Duration;

fn entrox(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_entrox"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn lists_only_available_operations_in_order() {
    let result = entrox(&["list"]);
    assert!(result.status.success(), "{:?}", result.stderr);
    assert!(result.stderr.is_empty());
    let output = String::from_utf8(result.stdout).unwrap();
    let ids: Vec<_> = output
        .lines()
        .map(|line| line.split_once('\t').unwrap().0)
        .collect();
    assert_eq!(
        ids,
        [
            "affine",
            "age",
            "ascii",
            "ascii85",
            "atbash",
            "base32",
            "base32hex",
            "base58",
            "base64",
            "base64url",
            "beaufort",
            "binary",
            "bitrotate",
            "blake3",
            "caesar",
            "crc32",
            "decimal",
            "deflate",
            "entx",
            "fernet",
            "gzip",
            "hex",
            "html",
            "md5",
            "morse",
            "railfence",
            "repeating-xor",
            "reverse",
            "rot13",
            "rot18",
            "rot47",
            "rot5",
            "sha256",
            "sha512",
            "substitution",
            "url",
            "utf16be",
            "utf16le",
            "utf32be",
            "utf32le",
            "utf8",
            "vigenere",
            "xor",
            "zlib",
        ]
    );
}

#[test]
fn catalogs_classical_substitutions_as_reversible_not_encryption() {
    for name in [
        "affine",
        "atbash",
        "beaufort",
        "bitrotate",
        "caesar",
        "railfence",
        "repeating-xor",
        "reverse",
        "rot5",
        "rot13",
        "rot18",
        "rot47",
        "substitution",
        "vigenere",
        "xor",
    ] {
        let result = entrox(&["explain", name]);
        assert!(result.status.success(), "{:?}", result.stderr);
        let text = std::str::from_utf8(&result.stdout).unwrap();
        assert!(text.starts_with(&format!("{name} (classical):")));
        assert!(text.contains("Not secure encryption."));
        let access = if matches!(name, "reverse" | "railfence") {
            "non-streaming"
        } else {
            "streaming"
        };
        assert!(text.contains(&format!("encode: bytes -> bytes ({access}, neutral)")));
        assert!(text.contains(&format!("decode: bytes -> bytes ({access}, neutral)")));
        match name {
            "affine" => assert!(text.contains("-p key=A,B")),
            "beaufort" | "vigenere" => assert!(text.contains("-p key=LETTERS")),
            "bitrotate" => assert!(text.contains("-p bits=N")),
            "caesar" => assert!(text.contains("-p shift=N (0 to 25)")),
            "railfence" => assert!(text.contains("-p rails=N")),
            "repeating-xor" => assert!(text.contains("-p key=TEXT")),
            "substitution" => assert!(text.contains("-p key=26_UNIQUE_LETTERS")),
            "xor" => assert!(text.contains("-p key=N")),
            "reverse" => assert!(text.contains("16 MiB")),
            _ => {}
        }
        assert!(!text.contains("Recipe:"));
    }
}

#[test]
fn explains_canonical_names_and_aliases() {
    for (name, aliases, details) in [
        (
            "ascii",
            ["us-ascii"].as_slice(),
            ["7-bit ASCII", "copy them unchanged", "decode: ASCII text"],
        ),
        (
            "html",
            ["html-entities"].as_slice(),
            [
                "requires semicolons",
                "Not an HTML parser or sanitizer",
                "decode: HTML reference text",
            ],
        ),
        (
            "morse",
            ["morse-code"].as_slice(),
            [
                "Lowercase becomes uppercase",
                "/ between words",
                "decode: Morse text",
            ],
        ),
        (
            "ascii85",
            ["a85"].as_slice(),
            [
                "Adobe-alphabet",
                "canonical final groups",
                "decode: ASCII85 text",
            ],
        ),
        (
            "base58",
            ["b58"].as_slice(),
            ["Bitcoin-alphabet", "4096 bytes", "non-streaming"],
        ),
        (
            "decimal",
            ["dec"].as_slice(),
            ["0 to 255", "single ASCII spaces", "decode: decimal text"],
        ),
        (
            "utf16be",
            ["utf-16be"].as_slice(),
            [
                "big-endian",
                "UTF-8 text -> UTF-16BE text",
                "never adds or strips a BOM",
            ],
        ),
        (
            "utf16le",
            ["utf-16le"].as_slice(),
            [
                "little-endian",
                "UTF-8 text -> UTF-16LE text",
                "never adds or strips a BOM",
            ],
        ),
        (
            "utf32be",
            ["utf-32be"].as_slice(),
            [
                "big-endian",
                "UTF-32BE text -> UTF-8 text",
                "never adds or strips a BOM",
            ],
        ),
        (
            "utf32le",
            ["utf-32le"].as_slice(),
            [
                "little-endian",
                "UTF-32LE text -> UTF-8 text",
                "never adds or strips a BOM",
            ],
        ),
        (
            "utf8",
            ["utf-8"].as_slice(),
            ["UTF-8 text", "without normalization", "decode: UTF-8 text"],
        ),
        (
            "base32",
            ["b32"].as_slice(),
            ["A-Z and 2-7", "canonical padding", "decode: Base32 text"],
        ),
        (
            "base32hex",
            ["b32hex"].as_slice(),
            ["0-9 and A-V", "canonical padding", "decode: Base32hex text"],
        ),
        (
            "base64",
            ["b64", "b64:decode"].as_slice(),
            ["base64:decode", "canonical padding", "encode: bytes"],
        ),
        (
            "base64url",
            ["b64url"].as_slice(),
            ["unpadded", "noncanonical trailing bits", "encode: bytes"],
        ),
        (
            "binary",
            ["bin"].as_slice(),
            [
                "eight bits per byte",
                "most significant bit first",
                "decode: binary text",
            ],
        ),
        (
            "url",
            ["percent"].as_slice(),
            ["uppercase %HH", "'+' unchanged", "decode: URI text"],
        ),
        (
            "deflate",
            ["raw-deflate"].as_slice(),
            [
                "RFC 1951",
                "no wrapper or checksum",
                "decompress: raw DEFLATE bytes",
            ],
        ),
        (
            "gzip",
            ["gunzip", "gzip:decompress"].as_slice(),
            ["gzip:decompress", "concatenated", "compress: bytes"],
        ),
        (
            "hex",
            ["base16"].as_slice(),
            [
                "lowercase ASCII",
                "even number of digits",
                "decode: hex text",
            ],
        ),
    ] {
        let canonical = entrox(&["explain", name]);
        assert!(canonical.status.success(), "{:?}", canonical.stderr);
        let text = std::str::from_utf8(&canonical.stdout).unwrap();
        for detail in details {
            assert!(text.contains(detail), "missing {detail:?} in {text:?}");
        }
        for alias in aliases {
            let result = entrox(&["explain", alias]);
            assert!(result.status.success(), "{:?}", result.stderr);
            assert_eq!(result.stdout, canonical.stdout);
        }
    }
    let zlib = entrox(&["explain", "zlib"]);
    assert!(zlib.status.success());
    let text = std::str::from_utf8(&zlib.stdout).unwrap();
    assert!(text.contains("compress: bytes -> zlib bytes"));
    assert!(text.contains("decompress: zlib bytes -> bytes"));
    assert!(!text.contains("Recipe:"));

    let checksum = entrox(&["explain", "crc32"]);
    assert!(checksum.status.success());
    let text = std::str::from_utf8(&checksum.stdout).unwrap();
    assert!(text.contains("(checksum)"));
    assert!(text.contains("accidental corruption, not tampering"));

    let md5 = entrox(&["explain", "md5"]);
    assert!(md5.status.success());
    let text = std::str::from_utf8(&md5.stdout).unwrap();
    assert!(text.contains("compatibility only"));
    assert!(text.contains("Verify expects 32 hex digits"));
    assert!(text.contains("(streaming, broken)"));

    for (name, hex_len) in [("blake3", 64), ("sha256", 64), ("sha512", 128)] {
        let hash = entrox(&["explain", name]);
        assert!(hash.status.success());
        let text = std::str::from_utf8(&hash.stdout).unwrap();
        assert!(text.contains("recommended"));
        assert!(text.contains(&format!("Verify expects {hex_len} hex digits")));
        assert!(text.contains("verify: bytes and expected digest -> match status"));
    }

    let age = entrox(&["explain", "age"]);
    assert!(age.status.success());
    let text = std::str::from_utf8(&age.stdout).unwrap();
    assert!(text.contains("(envelope)"));
    assert!(text.contains("encrypt: bytes -> age ciphertext (streaming, recommended)"));
    assert!(text.contains("decrypt: age ciphertext -> bytes (streaming, recommended)"));

    let entx = entrox(&["explain", "entx"]);
    assert!(entx.status.success());
    let text = std::str::from_utf8(&entx.stdout).unwrap();
    assert!(text.contains("(envelope)"));
    assert!(text.contains("Experimental"));
    assert!(text.contains("encrypt: bytes -> ENTX ciphertext (streaming, recommended)"));
    let entx_alias = entrox(&["explain", "entx-v1"]);
    assert_eq!(entx_alias.stdout, entx.stdout);

    let fernet = entrox(&["explain", "fernet"]);
    assert!(fernet.status.success());
    let text = std::str::from_utf8(&fernet.stdout).unwrap();
    assert!(text.contains("(envelope)"));
    assert!(text.contains("HMAC-SHA256"));
    assert!(text.contains("encrypt: bytes -> Fernet token (non-streaming, recommended)"));
    assert!(text.contains("decrypt: Fernet token -> bytes (non-streaming, recommended)"));
}

#[test]
fn help_does_not_echo_a_renamed_executable_with_bidi_controls() {
    let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let binary = directory.path().join("\u{202e}renamed-entrox.exe");
    let original = env!("CARGO_BIN_EXE_entrox");
    #[cfg(unix)]
    std::os::unix::fs::symlink(original, &binary).unwrap();
    #[cfg(not(unix))]
    fs::copy(original, &binary).unwrap();

    let mut help_command = Command::new(&binary);
    help_command.args(["decode", "--help"]);
    let mut result = help_command.output();
    // A concurrent fork may briefly hold the copied executable open for writing before exec.
    for _ in 0..10 {
        if !matches!(&result, Err(error) if error.kind() == ErrorKind::ExecutableFileBusy) {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
        result = help_command.output();
    }
    let result = result.unwrap();
    assert!(result.status.success());
    assert!(result.stderr.is_empty());
    let help = std::str::from_utf8(&result.stdout).unwrap();
    assert!(help
        .lines()
        .any(|line| line.starts_with("Usage: entrox decode ")));
    assert!(!help.contains("renamed-entrox"));
    assert!(!help.contains('\u{202e}'));
}

#[test]
fn rejects_unknown_operations_without_echoing_input() {
    let result = entrox(&["explain", "unknown\x1b]52"]);
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
    assert_eq!(result.stderr, b"entrox: unknown operation; see list\n");

    let result = entrox(&["hash", "--algo", "base64"]);
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
    assert_eq!(result.stderr, b"entrox: unknown hash algorithm; see list\n");
}
