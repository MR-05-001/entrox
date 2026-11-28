use std::fs;
use std::io::Write;
use std::process::{Command, Output, Stdio};

fn entrox() -> Command {
    Command::new(env!("CARGO_BIN_EXE_entrox"))
}

fn run_codec(command: &str, algorithm: &str, input: &[u8]) -> Output {
    let mut child = entrox()
        .args([command, "--algo", algorithm])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn encodes_and_decodes_rfc4648_vectors_without_a_newline() {
    for (plain, encoded) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ] {
        let result = run_codec("encode", "base64", plain.as_bytes());
        assert!(result.status.success(), "{:?}", result.stderr);
        assert_eq!(result.stdout, encoded.as_bytes());
        let result = run_codec("decode", "b64", encoded.as_bytes());
        assert!(result.status.success(), "{:?}", result.stderr);
        assert_eq!(result.stdout, plain.as_bytes());
    }
    let result = run_codec("decode", "base64", b"AP/7");
    assert!(result.status.success(), "{:?}", result.stderr);
    assert_eq!(result.stdout, b"\x00\xff\xfb");
}

#[test]
fn encodes_and_decodes_rfc4648_base32_vectors() {
    for (plain, standard, extended_hex) in [
        ("", "", ""),
        ("f", "MY======", "CO======"),
        ("fo", "MZXQ====", "CPNG===="),
        ("foo", "MZXW6===", "CPNMU==="),
        ("foob", "MZXW6YQ=", "CPNMUOG="),
        ("fooba", "MZXW6YTB", "CPNMUOJ1"),
        ("foobar", "MZXW6YTBOI======", "CPNMUOJ1E8======"),
    ] {
        for (algorithm, alias, encoded) in [
            ("base32", "b32", standard),
            ("base32hex", "b32hex", extended_hex),
        ] {
            let result = run_codec("encode", algorithm, plain.as_bytes());
            assert!(result.status.success(), "{:?}", result.stderr);
            assert_eq!(result.stdout, encoded.as_bytes());
            let result = run_codec("decode", alias, encoded.as_bytes());
            assert!(result.status.success(), "{:?}", result.stderr);
            assert_eq!(result.stdout, plain.as_bytes());
        }
    }
}

#[test]
fn rejects_noncanonical_base32_variants() {
    for (algorithm, inputs) in [
        (
            "base32",
            [
                "MY",
                "MZ======",
                "A=======",
                "MZX=====",
                "MZXW6Y==",
                "MY=====A",
                "my======",
                "MY=====\n",
                "1Y======",
                "MY======MY======",
            ],
        ),
        (
            "base32hex",
            [
                "CO",
                "CP======",
                "C=======",
                "CPN=====",
                "CPNMUO==",
                "CO=====0",
                "co======",
                "CO=====\n",
                "WO======",
                "CO======CO======",
            ],
        ),
    ] {
        for input in inputs {
            let result = run_codec("decode", algorithm, input.as_bytes());
            assert_eq!(
                result.status.code(),
                Some(1),
                "{algorithm} accepted {input:?}"
            );
        }
    }
}

#[test]
fn encodes_and_decodes_unpadded_base64url() {
    for (raw, text) in [
        (b"".as_slice(), b"".as_slice()),
        (b"\xff", b"_w"),
        (b"\xfb\xff", b"-_8"),
        (b"\xfb\xff\xff", b"-___"),
    ] {
        let result = run_codec("encode", "base64url", raw);
        assert!(result.status.success(), "{:?}", result.stderr);
        assert_eq!(result.stdout, text);
        let result = run_codec("decode", "b64url", text);
        assert!(result.status.success(), "{:?}", result.stderr);
        assert_eq!(result.stdout, raw);
    }
    for input in ["_w==", "/w", "+w", "_x", "A", "_w\n"] {
        let result = run_codec("decode", "base64url", input.as_bytes());
        assert_eq!(result.status.code(), Some(1), "accepted {input:?}");
    }
}

#[test]
fn url_percent_codec_uses_uri_component_encoding_not_form_encoding() {
    let raw = b"Hello, world! +/~\xc3\xa9\0\xff";
    let encoded = run_codec("encode", "url", raw);
    assert!(encoded.status.success(), "{:?}", encoded.stderr);
    assert_eq!(encoded.stdout, b"Hello%2C%20world%21%20%2B%2F~%C3%A9%00%FF");
    let decoded = run_codec("decode", "percent", &encoded.stdout);
    assert!(decoded.status.success(), "{:?}", decoded.stderr);
    assert_eq!(decoded.stdout, raw);

    let uri = run_codec("decode", "url", b"a+b/%2b?q=x%26y#%252F");
    assert!(uri.status.success(), "{:?}", uri.stderr);
    assert_eq!(uri.stdout, b"a+b/+?q=x&y#%2F");
    for invalid in [
        b"%".as_slice(),
        b"%2",
        b"%GG",
        b"a b",
        b"a\\b",
        b"a\n",
        b"\xff",
    ] {
        let result = run_codec("decode", "url", invalid);
        assert_eq!(result.status.code(), Some(1), "accepted {invalid:x?}");
    }
}

#[test]
fn binary_codec_uses_eight_most_significant_bit_first_digits_per_byte() {
    let raw = b"\x00\x41\x80\xff";
    let encoded = run_codec("encode", "binary", raw);
    assert!(encoded.status.success(), "{:?}", encoded.stderr);
    assert_eq!(encoded.stdout, b"00000000010000011000000011111111");
    let decoded = run_codec("decode", "bin", &encoded.stdout);
    assert!(decoded.status.success(), "{:?}", decoded.stderr);
    assert_eq!(decoded.stdout, raw);
    for invalid in [
        b"0".as_slice(),
        b"00000002",
        b"0000 000",
        b"00000000\n",
        b"0000000\xff",
    ] {
        let result = run_codec("decode", "binary", invalid);
        assert_eq!(result.status.code(), Some(1), "accepted {invalid:x?}");
    }
}

#[test]
fn decimal_codec_uses_canonical_space_separated_bytes() {
    let raw = b"\x00\x09\x0a\x63\x64\xff";
    let encoded = run_codec("encode", "decimal", raw);
    assert!(encoded.status.success(), "{:?}", encoded.stderr);
    assert_eq!(encoded.stdout, b"0 9 10 99 100 255");
    let decoded = run_codec("decode", "dec", &encoded.stdout);
    assert!(decoded.status.success(), "{:?}", decoded.stderr);
    assert_eq!(decoded.stdout, raw);
    for command in ["encode", "decode"] {
        let empty = run_codec(command, "decimal", b"");
        assert!(empty.status.success());
        assert!(empty.stdout.is_empty());
    }
    for invalid in [
        b" 1".as_slice(),
        b"1 ",
        b"0  1",
        b"01",
        b"256",
        b"1\n2",
        b"+1",
        b"0xff",
        b"1\xff",
    ] {
        let result = run_codec("decode", "decimal", invalid);
        assert_eq!(result.status.code(), Some(1), "accepted {invalid:x?}");
    }
}

#[test]
fn ascii_and_utf8_preserve_valid_bytes_and_reject_invalid_text() {
    let ascii = b"ASCII\0\r\n\x7f";
    let utf8 = "\u{feff}Cafe\u{301}\n\0🙂".as_bytes();
    for command in ["encode", "decode"] {
        for (name, text) in [("us-ascii", ascii.as_slice()), ("utf-8", utf8)] {
            let result = run_codec(command, name, text);
            assert!(result.status.success(), "{:?}", result.stderr);
            assert_eq!(result.stdout, text);
        }
        let result = run_codec(command, "ascii", b"a\x80");
        assert_eq!(result.status.code(), Some(1));
        for invalid in [
            b"\xff".as_slice(),
            b"\xc0\xaf",
            b"\xed\xa0\x80",
            b"\xf4\x90\x80\x80",
            b"\xf0\x9f\x99",
        ] {
            let result = run_codec(command, "utf8", invalid);
            assert_eq!(result.status.code(), Some(1), "accepted {invalid:x?}");
        }
    }
}

#[test]
fn encodes_lowercase_hex_and_decodes_either_case() {
    for (raw, text) in [
        (b"".as_slice(), b"".as_slice()),
        (b"foobar", b"666f6f626172"),
        (b"\x00\xab\xcd\xef", b"00abcdef"),
    ] {
        let result = run_codec("encode", "hex", raw);
        assert!(result.status.success(), "{:?}", result.stderr);
        assert_eq!(result.stdout, text);
        let result = run_codec("decode", "base16", &text.to_ascii_uppercase());
        assert!(result.status.success(), "{:?}", result.stderr);
        assert_eq!(result.stdout, raw);
    }
    let mixed = run_codec("decode", "hex", b"00aBcDeF");
    assert!(mixed.status.success(), "{:?}", mixed.stderr);
    assert_eq!(mixed.stdout, b"\x00\xab\xcd\xef");

    for input in [b"a".as_slice(), b"0x12", b"ab cd", b"ab\n", b"0g", b"\xff0"] {
        let result = run_codec("decode", "hex", input);
        assert_eq!(result.status.code(), Some(1), "accepted {input:x?}");
    }
}

#[test]
fn rejects_noncanonical_base64_and_unsupported_selections() {
    for input in ["Zg", "Zg===", "Zh==", "Zg==\n", "Zg==Zg==", "____"] {
        let result = run_codec("decode", "base64", input.as_bytes());
        assert_eq!(result.status.code(), Some(1), "accepted {input:?}");
    }

    for args in [
        ["encode", "--algo", "sha256"].as_slice(),
        ["pipe", "ascii:decode | sha256"].as_slice(),
        ["pipe", "base32:decode | sha256"].as_slice(),
        ["pipe", "base32hex:decode | sha256"].as_slice(),
        ["pipe", "base64:encode | sha256"].as_slice(),
        ["pipe", "base64url:decode | sha256"].as_slice(),
        ["pipe", "binary:decode | sha256"].as_slice(),
        ["pipe", "decimal:decode | sha256"].as_slice(),
        ["pipe", "hex:decode | sha256"].as_slice(),
        ["pipe", "url:decode | sha256"].as_slice(),
        ["pipe", "utf8:decode | sha256"].as_slice(),
    ] {
        let result = entrox().args(args).output().unwrap();
        assert_eq!(result.status.code(), Some(2), "{:?}", result.stderr);
        assert!(result.stdout.is_empty());
    }
}

#[test]
fn file_decode_never_publishes_a_partial_result() {
    let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let input = directory.path().join("input.txt");
    let output = directory.path().join("output.bin");
    let run = |algorithm, force| {
        let mut command = entrox();
        command
            .args(["decode", "-a", algorithm, "-i"])
            .arg(&input)
            .arg("-o")
            .arg(&output);
        if force {
            command.arg("--force");
        }
        command.output().unwrap()
    };

    for (algorithm, prefix, invalid_tail, valid) in [
        ("ascii", b"A".as_slice(), 0x80, b"A\0\x7f".as_slice()),
        ("ascii85", b"z", b'~', b"z"),
        ("base32", b"A", b'!', b"AD77W==="),
        ("base32hex", b"A", b'!', b"03VVM==="),
        ("base64", b"A", b'!', b"AP/7"),
        ("base64url", b"A", b'=', b"AP_7"),
        ("binary", b"0", b'1', b"000000001111111111111011"),
        ("decimal", b"0 ", b'!', b"0 255 251"),
        ("hex", b"A", b'F', b"00fffb"),
        ("url", b"A", b'%', b"%00%FF%FB"),
        ("utf8", b"A", 0xc3, b"A\0\xc3\xa9"),
    ] {
        let mut invalid = prefix.repeat(64 * 1024 / prefix.len());
        invalid.push(invalid_tail);
        fs::write(&input, invalid).unwrap();
        assert_eq!(run(algorithm, false).status.code(), Some(1));
        assert!(!output.exists());
        fs::write(&output, b"previous").unwrap();
        assert_eq!(run(algorithm, true).status.code(), Some(1));
        assert_eq!(fs::read(&output).unwrap(), b"previous");
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);

        fs::write(&input, valid).unwrap();
        assert_eq!(run(algorithm, false).status.code(), Some(1));
        assert_eq!(fs::read(&output).unwrap(), b"previous");
        assert!(run(algorithm, true).status.success());
        let expected = match algorithm {
            "ascii" | "utf8" => valid,
            "ascii85" => b"\0\0\0\0",
            _ => b"\x00\xff\xfb",
        };
        assert_eq!(fs::read(&output).unwrap(), expected);
        fs::remove_file(&output).unwrap();
    }
}
