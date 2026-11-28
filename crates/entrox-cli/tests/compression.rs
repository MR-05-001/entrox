use std::fs;
use std::io::Write;
use std::process::{Command, Output, Stdio};

const DEFLATE_ABC: &[u8] = b"\x4b\x4c\x4a\x06\x00";
const GZIP_ABC: &[u8] =
    b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\x03\x4b\x4c\x4a\x06\x00\xc2\x41\x24\x35\x03\x00\x00\x00";
const ZLIB_ABC: &[u8] = b"\x78\x9c\x4b\x4c\x4a\x06\x00\x02\x4d\x01\x27";
const FIXTURES: [(&str, &[u8]); 3] = [
    ("deflate", DEFLATE_ABC),
    ("gzip", GZIP_ABC),
    ("zlib", ZLIB_ABC),
];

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
fn compresses_and_restores_empty_and_binary_streams() {
    for (format, _) in FIXTURES {
        for raw in [b"".as_slice(), b"\0\xff\x80\nabc"] {
            let encoded = run(&["compress", "-a", format], raw);
            assert!(encoded.status.success(), "{:?}", encoded.stderr);
            let limit = raw.len().to_string();
            let decoded = run(
                &["decompress", "-a", format, "--max-expanded-bytes", &limit],
                &encoded.stdout,
            );
            assert!(decoded.status.success(), "{format}: {:?}", decoded.stderr);
            assert_eq!(decoded.stdout, raw);
        }
    }
}

#[test]
fn validates_fixtures_and_charges_all_gzip_members() {
    for (format, fixture) in FIXTURES {
        let decoded = run(
            &["decompress", "-a", format, "--max-expanded-bytes", "3"],
            fixture,
        );
        assert!(decoded.status.success(), "{:?}", decoded.stderr);
        assert_eq!(decoded.stdout, b"abc");
        let limited = run(
            &["decompress", "-a", format, "--max-expanded-bytes", "2"],
            fixture,
        );
        assert_eq!(limited.status.code(), Some(6));
        assert_eq!(limited.stderr, b"entrox: decompression budget exceeded\n");
    }

    let members = [GZIP_ABC, GZIP_ABC].concat();
    let decoded = run(
        &["decompress", "-a", "gzip", "--max-expanded-bytes", "6"],
        &members,
    );
    assert!(decoded.status.success(), "{:?}", decoded.stderr);
    assert_eq!(decoded.stdout, b"abcabc");
    let limited = run(
        &["decompress", "-a", "gzip", "--max-expanded-bytes", "5"],
        &members,
    );
    assert_eq!(limited.status.code(), Some(6));
}

#[test]
fn source_caps_accept_exact_size_and_reject_short_budgets() {
    for (format, fixture) in FIXTURES {
        let exact = fixture.len().to_string();
        let result = run(
            &["decompress", "-a", format, "--max-input-bytes", &exact],
            fixture,
        );
        assert!(result.status.success(), "{format}: {:?}", result.stderr);
        assert_eq!(result.stdout, b"abc");

        for limit in [0, fixture.len() - 1] {
            let result = run(
                &[
                    "decompress",
                    "-a",
                    format,
                    "--max-input-bytes",
                    &limit.to_string(),
                ],
                fixture,
            );
            assert_eq!(
                result.status.code(),
                Some(6),
                "{format}: {:?}",
                result.stderr
            );
            assert_eq!(
                result.stderr,
                b"entrox: source input byte budget exceeded\n"
            );
        }
    }
}

#[test]
fn rejects_incomplete_trailing_or_corrupt_streams() {
    for (format, fixture) in FIXTURES {
        let mut corrupt = fixture.to_vec();
        match format {
            "deflate" => corrupt[0] = 0x07, // Reserved BTYPE.
            "gzip" => corrupt[fixture.len() - 5] ^= 0x01,
            "zlib" => corrupt[fixture.len() - 1] ^= 0x01,
            _ => unreachable!(),
        }
        let trailing = [fixture, b"\0"].concat();
        for bad in [
            b"".as_slice(),
            &fixture[..1],
            &fixture[..fixture.len() - 4],
            &fixture[..fixture.len() - 1],
            &corrupt,
            &trailing,
        ] {
            let result = run(&["decompress", "-a", format], bad);
            assert_eq!(result.status.code(), Some(1), "{format}: {bad:x?}");
        }
    }

    let double_zlib = [ZLIB_ABC, ZLIB_ABC].concat();
    assert_eq!(
        run(&["decompress", "-a", "zlib"], &double_zlib)
            .status
            .code(),
        Some(1)
    );
    let result = entrox()
        .args(["compress", "-a", "base64"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
}

#[test]
fn raw_deflate_is_distinct_from_wrapped_streams() {
    let stored = b"\x01\x03\x00\xfc\xffabc";
    let result = run(&["decompress", "-a", "deflate"], stored);
    assert!(result.status.success(), "{:?}", result.stderr);
    assert_eq!(result.stdout, b"abc");
    for end in 0..stored.len() {
        let result = run(&["decompress", "-a", "deflate"], &stored[..end]);
        assert_eq!(result.status.code(), Some(1), "accepted {end} bytes");
    }
    let concatenated = [DEFLATE_ABC, DEFLATE_ABC].concat();
    for invalid in [GZIP_ABC, ZLIB_ABC, concatenated.as_slice()] {
        let result = run(&["decompress", "-a", "deflate"], invalid);
        assert_eq!(result.status.code(), Some(1), "accepted {invalid:x?}");
    }
    let result = entrox()
        .args(["pipe", "deflate:decompress | sha256"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
}

#[test]
fn failed_decompression_keeps_existing_files() {
    let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let input = directory.path().join("input");
    let output = directory.path().join("output");
    fs::write(&output, b"previous").unwrap();
    for (format, fixture) in FIXTURES {
        fs::write(&input, [fixture, b"!"].concat()).unwrap();
        let result = entrox()
            .args(["decompress", "-a", format, "--force", "-i"])
            .arg(&input)
            .arg("-o")
            .arg(&output)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(1));
        assert_eq!(fs::read(&output).unwrap(), b"previous");
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);

        fs::write(&input, fixture).unwrap();
        let result = entrox()
            .args([
                "decompress",
                "-a",
                format,
                "--max-input-bytes",
                "1",
                "--force",
                "-i",
            ])
            .arg(&input)
            .arg("-o")
            .arg(&output)
            .output()
            .unwrap();
        assert_eq!(
            result.status.code(),
            Some(6),
            "{format}: {:?}",
            result.stderr
        );
        assert_eq!(fs::read(&output).unwrap(), b"previous");
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);
    }
}

#[test]
fn rejects_excessive_consecutive_empty_gzip_members_without_publishing() {
    let empty = run(&["compress", "-a", "gzip"], b"");
    assert!(empty.status.success(), "{:?}", empty.stderr);
    let empty_member = empty.stdout;

    let mut allowed = empty_member.repeat(8);
    allowed.extend_from_slice(GZIP_ABC);
    let ok = run(
        &["decompress", "-a", "gzip", "--max-expanded-bytes", "3"],
        &allowed,
    );
    assert!(ok.status.success(), "{:?}", ok.stderr);
    assert_eq!(ok.stdout, b"abc");

    let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let input = directory.path().join("empty_chain.gz");
    let output = directory.path().join("output");
    fs::write(&input, empty_member.repeat(1025)).unwrap();
    fs::write(&output, b"previous").unwrap();
    let blocked = entrox()
        .args(["decompress", "-a", "gzip", "--force", "-i"])
        .arg(&input)
        .arg("-o")
        .arg(&output)
        .output()
        .unwrap();
    assert_eq!(blocked.status.code(), Some(6), "{:?}", blocked.stderr);
    assert_eq!(blocked.stderr, b"entrox: decompression budget exceeded\n");
    assert!(blocked.stdout.is_empty());
    assert_eq!(fs::read(&output).unwrap(), b"previous");
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);
}
