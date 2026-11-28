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
fn html_escapes_five_specials_and_decodes_named_and_numeric_references() {
    let text = "<A & \"B\" 'é'>\n";
    let escaped = run("encode", "html", text.as_bytes());
    assert!(escaped.status.success(), "{:?}", escaped.stderr);
    assert_eq!(
        escaped.stdout,
        "&lt;A &amp; &quot;B&quot; &#39;é&#39;&gt;\n".as_bytes()
    );
    let decoded = run("decode", "html-entities", &escaped.stdout);
    assert!(decoded.status.success(), "{:?}", decoded.stderr);
    assert_eq!(decoded.stdout, text.as_bytes());

    let decoded = run(
        "decode",
        "html",
        b"&copy; &NotEqualTilde; &#169; &#X1F600; &amp;lt;",
    );
    assert!(decoded.status.success(), "{:?}", decoded.stderr);
    assert_eq!(decoded.stdout, "© \u{2242}\u{338} © 😀 &lt;".as_bytes());
}

#[test]
fn html_rejects_missing_semicolons_invalid_scalars_and_malformed_utf8() {
    for input in [
        b"&".as_slice(),
        b"&lt",
        b"&unknown;",
        b"&;",
        b"A & B",
        b"&#;",
        b"&#x;",
        b"&#0;",
        b"&#xD800;",
        b"&#x110000;",
        b"&#999999999999999999999;",
        b"\xff",
    ] {
        let result = run("decode", "html", input);
        assert_eq!(result.status.code(), Some(1), "accepted {input:x?}");
    }
    let result = run("encode", "html", b"\xc0\xaf");
    assert_eq!(result.status.code(), Some(1));
}

#[test]
fn morse_normalizes_ascii_case_and_distinguishes_slashes_from_word_breaks() {
    let encoded = run("encode", "morse", b"sOs / 9?");
    assert!(encoded.status.success(), "{:?}", encoded.stderr);
    assert_eq!(encoded.stdout, b"... --- ... / -..-. / ----. ..--..");
    let decoded = run("decode", "morse", &encoded.stdout);
    assert!(decoded.status.success(), "{:?}", decoded.stderr);
    assert_eq!(decoded.stdout, b"SOS / 9?");
    for direction in ["encode", "decode"] {
        let empty = run(direction, "morse", b"");
        assert!(empty.status.success());
        assert!(empty.stdout.is_empty());
    }
}

#[test]
fn morse_rejects_invalid_tokens_and_separators() {
    for input in [
        b" SOS".as_slice(),
        b"SOS ",
        b"S  O",
        b"S\nO",
        "é".as_bytes(),
    ] {
        let result = run("encode", "morse", input);
        assert_eq!(result.status.code(), Some(1), "accepted {input:x?}");
    }
    for input in [
        b" / .".as_slice(),
        b". ",
        b".  -",
        b". // -",
        b". / / -",
        b". /",
        b".......",
        b"......",
        b".\n-",
    ] {
        let result = run("decode", "morse", input);
        assert_eq!(result.status.code(), Some(1), "accepted {input:x?}");
    }
}

#[test]
fn late_html_and_morse_errors_keep_existing_outputs() {
    let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let input = directory.path().join("input.txt");
    let output = directory.path().join("output.txt");
    fs::write(&output, b"previous").unwrap();
    for (algorithm, prefix, suffix) in [
        ("html", b"A &lt; B ".as_slice(), b"&amp".as_slice()),
        ("morse", b". - ", b"/"),
    ] {
        let mut invalid = prefix.repeat(8192);
        invalid.extend_from_slice(suffix);
        fs::write(&input, invalid).unwrap();
        let result = entrox()
            .args(["decode", "-a", algorithm, "--force", "-i"])
            .arg(&input)
            .arg("-o")
            .arg(&output)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(1), "{:?}", result.stderr);
        assert!(result.stdout.is_empty());
        assert_eq!(fs::read(&output).unwrap(), b"previous");
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);
    }
}
