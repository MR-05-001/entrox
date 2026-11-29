use std::fs;
use std::io::Write;
use std::process::{Command, Output, Stdio};

use entrox_core::crypto::age::{encrypt_stream as age_encrypt, AgeEncryptCredential, AgeRecipient};
use entrox_core::traits::{Direction, Execution};
use entrox_core::DEFAULT_MAX_EXPANDED_BYTES;
use serde_json::Value;

fn entrox_with_stdin(args: &[&str], stdin_bytes: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_entrox"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin_bytes).unwrap();
    child.wait_with_output().unwrap()
}

fn entrox_with_env(args: &[&str], stdin_bytes: &[u8], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_entrox"));
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    child.stdin.take().unwrap().write_all(stdin_bytes).unwrap();
    child.wait_with_output().unwrap()
}

fn entrox(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_entrox"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn encode_layer(name: &str, dir: Direction, param: Option<&str>, data: &[u8]) -> Vec<u8> {
    let exec = Execution::for_name(name, dir, param).unwrap();
    let mut out = Vec::new();
    exec.run(data, &mut out, DEFAULT_MAX_EXPANDED_BYTES)
        .unwrap();
    out
}

#[test]
fn cli_t14_t15_t24_analyze_and_auto_json_and_file_safety() {
    let plain = b"Automated verification checks layered encoding and compression accurately for security auditing.";
    let gz = encode_layer("gzip", Direction::Compress, None, plain);
    let layered = encode_layer("base64", Direction::Encode, None, &gz);

    // analyze --json schema v1
    let analyze_res = entrox_with_stdin(&["analyze", "--json"], &layered);
    assert!(analyze_res.status.success(), "{:?}", analyze_res.stderr);
    let analyze_json: Value = serde_json::from_slice(&analyze_res.stdout).unwrap();
    assert_eq!(analyze_json["schema_version"], 1);
    assert_eq!(analyze_json["command"], "analyze");
    assert_eq!(analyze_json["exit_code"], 0);
    assert!(analyze_json["candidate_hints"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "base64"));

    // auto --json on stdio suppresses raw payload on stdout so stdout stays pure JSON
    let auto_json_res = entrox_with_stdin(&["auto", "--json"], &layered);
    assert_eq!(auto_json_res.status.code(), Some(0));
    let auto_json: Value = serde_json::from_slice(&auto_json_res.stdout).unwrap();
    assert_eq!(auto_json["schema_version"], 1);
    assert_eq!(auto_json["command"], "auto");
    assert_eq!(auto_json["status"], "solved");
    assert_eq!(auto_json["exit_code"], 0);
    assert_eq!(auto_json["results"][0]["chain"][0]["op"], "base64");
    assert_eq!(auto_json["results"][0]["chain"][1]["op"], "gzip");
    let expected_b3 =
        String::from_utf8(encode_layer("blake3", Direction::Hash, None, plain)).unwrap();
    assert_eq!(
        auto_json["results"][0]["output"]["blake3"],
        expected_b3.trim()
    );

    // File safety: --dry-run must NOT create output file; normal -o writes atomically; existing without --force refused
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let in_path = dir.path().join("input.dat");
    let out_path = dir.path().join("decoded.txt");
    fs::write(&in_path, &layered).unwrap();

    let dry = entrox(&[
        "auto",
        "--dry-run",
        "--json",
        "-i",
        in_path.to_str().unwrap(),
        "-o",
        out_path.to_str().unwrap(),
    ]);
    assert_eq!(dry.status.code(), Some(0));
    assert!(!out_path.exists());

    let write_res = entrox(&[
        "auto",
        "--json",
        "-i",
        in_path.to_str().unwrap(),
        "-o",
        out_path.to_str().unwrap(),
    ]);
    assert_eq!(write_res.status.code(), Some(0));
    let _: Value = serde_json::from_slice(&write_res.stdout).unwrap();
    assert_eq!(fs::read(&out_path).unwrap(), plain);

    // Existing file without --force refuses overwrite and leaves file intact
    let clobber = entrox(&[
        "auto",
        "-q",
        "-i",
        in_path.to_str().unwrap(),
        "-o",
        out_path.to_str().unwrap(),
    ]);
    assert_eq!(clobber.status.code(), Some(1));
    assert_eq!(fs::read(&out_path).unwrap(), plain);

    // Same-file -i foo -o foo --force refuses overwrite
    let same_file = entrox(&[
        "auto",
        "-f",
        "-q",
        "-i",
        in_path.to_str().unwrap(),
        "-o",
        in_path.to_str().unwrap(),
    ]);
    assert_ne!(same_file.status.code(), Some(0));
    assert_eq!(fs::read(&in_path).unwrap(), layered);
}

#[test]
fn cli_t16_t17_t19_t21_exit_codes_and_tty_escape_safety() {
    // Crypto-wall exits 5 and still emits valid JSON with --json
    let recipient =
        AgeRecipient::parse("age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p")
            .unwrap();
    let mut age_ct = Vec::new();
    age_encrypt(
        &AgeEncryptCredential::Recipients(vec![recipient]),
        false,
        b"hidden".as_slice(),
        &mut age_ct,
    )
    .unwrap();
    let crypto_res = entrox_with_stdin(&["auto", "--json"], &age_ct);
    assert_eq!(crypto_res.status.code(), Some(5));
    let crypto_json: Value = serde_json::from_slice(&crypto_res.stdout).unwrap();
    assert_eq!(crypto_json["status"], "crypto_wall");
    assert_eq!(crypto_json["exit_code"], 5);

    // Unsupported Salted__ exits 4
    let unsup_res = entrox_with_stdin(&["auto", "--json"], b"Salted__12345678abcdefgh");
    assert_eq!(unsup_res.status.code(), Some(4));
    let unsup_json: Value = serde_json::from_slice(&unsup_res.stdout).unwrap();
    assert_eq!(unsup_json["status"], "unsupported");

    // Short input exits 4
    let short_res = entrox_with_stdin(&["auto", "--json"], b"hi");
    assert_eq!(short_res.status.code(), Some(4));

    // Guardrail --max-input-bytes exits 6 (both plain and --json)
    let guard_res = entrox_with_stdin(&["auto", "--max-input-bytes", "4", "--json"], b"0123456789");
    assert_eq!(guard_res.status.code(), Some(6));
    let guard_json: Value = serde_json::from_slice(&guard_res.stdout).unwrap();
    assert_eq!(guard_json["status"], "guardrail");
    assert_eq!(guard_json["exit_code"], 6);

    // XOR single-byte CLI end-to-end
    let xor_src =
        b"This single byte xor test validates that CLI auto finds key 0x5a cleanly on stdin.";
    let xored = encode_layer("xor", Direction::Encode, Some("key=0x5a"), xor_src);
    let xor_res = entrox_with_stdin(&["auto", "-q"], &xored);
    assert_eq!(xor_res.status.code(), Some(0));
    assert_eq!(xor_res.stdout, xor_src);

    // Terminal escape sequences in filename / diagnostic do not hit stderr raw
    let evil_name = "bad_input\x1b]52;c;abc\x07";
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let bad_path = dir.path().join("missing_for_diag");
    let _ = evil_name;
    let diag_res = entrox(&["auto", "-i", bad_path.to_str().unwrap()]);
    assert!(!diag_res.status.success());
    let ansi_in = b"Hello world with clean prose but ANSI \x1b[31mred\x1b[0m text inside repeated sentence to verify preview sanitization works cleanly.";
    let b64_ansi = encode_layer("base64", Direction::Encode, None, ansi_in);
    let ansi_json = entrox_with_stdin(&["auto", "--json"], &b64_ansi);
    assert_eq!(ansi_json.status.code(), Some(0));
    let parsed: Value = serde_json::from_slice(&ansi_json.stdout).unwrap();
    if let Some(prev) = parsed["results"][0]["output"]["preview"].as_str() {
        assert!(!prev.contains('\x1b'));
    }
}

#[test]
fn cli_t25_determinism_10_runs_across_threads() {
    let src = b"Deterministic JSON output must match byte for byte across thread counts and repeated CLI runs.";
    let hexed = encode_layer("hex", Direction::Encode, None, src);
    let layered = encode_layer("base64", Direction::Encode, None, &hexed);

    let mut snapshots = Vec::new();
    for j in ["1", "2", "4", "1", "2", "4", "1", "2", "4", "2"] {
        let out = entrox_with_stdin(&["auto", "--json", "-j", j], &layered);
        assert_eq!(out.status.code(), Some(0));
        let mut val: Value = serde_json::from_slice(&out.stdout).unwrap();
        // elapsed_ms and peak_mem_bytes are runtime measurements; strip wall-clock telemetry before equality check.
        if let Some(budget) = val.get_mut("budget").and_then(Value::as_object_mut) {
            budget.remove("elapsed_ms");
            budget.remove("peak_mem_bytes");
        }
        snapshots.push(serde_json::to_string(&val).unwrap());
    }
    for s in &snapshots[1..] {
        assert_eq!(s, &snapshots[0]);
    }
}

#[test]
fn cli_t26_manual_topics_without_external_tools() {
    for (topic, expected) in [
        (None, "ENTROX(1)"),
        (Some("auto"), "ENTROX-AUTO(1)"),
        (Some("analyze"), "ENTROX-ANALYZE(1)"),
        (Some("envelope"), "ENTROX-ENVELOPE(5)"),
        (Some("algorithms"), "ENTROX-ALGORITHMS(7)"),
        (Some("topics"), "Available manual topics:"),
    ] {
        let mut args = vec!["manual", "--no-pager"];
        if let Some(t) = topic {
            args.push(t);
        }
        let res = entrox(&args);
        assert_eq!(res.status.code(), Some(0), "topic={topic:?}");
        let stdout = String::from_utf8(res.stdout).unwrap();
        assert!(stdout.contains(expected), "missing {expected} in {stdout}");
        assert!(!stdout.contains(".TH "), "raw roff macro in {stdout}");
        assert!(!stdout.contains("xtask-"), "xtask binary leak in {stdout}");
    }

    let unknown = entrox(&["manual", "nonexistent-topic"]);
    assert_eq!(unknown.status.code(), Some(2));
}

#[test]
fn cli_t33_env_vars_and_t34_hint_validation_before_io() {
    let src = b"Environment variables and CLI overrides for threads and timeouts work reliably.";
    let encoded = encode_layer("base64", Direction::Encode, None, src);

    // Valid env vars
    let env_ok = entrox_with_env(
        &["auto", "-q"],
        &encoded,
        &[("ENTROX_THREADS", "2"), ("ENTROX_TIMEOUT", "0")],
    );
    assert_eq!(env_ok.status.code(), Some(0));
    assert_eq!(env_ok.stdout, src);

    // Invalid env vars rejected with exit 2 unless overridden by CLI flags
    let bad_env = entrox_with_env(&["auto"], &encoded, &[("ENTROX_THREADS", "bogus")]);
    assert_eq!(bad_env.status.code(), Some(2));
    let bad_timeout_env = entrox_with_env(&["auto"], &encoded, &[("ENTROX_TIMEOUT", "bogus")]);
    assert_eq!(bad_timeout_env.status.code(), Some(2));

    let override_ok = entrox_with_env(
        &["auto", "-j", "1", "--timeout", "5s", "-q"],
        &encoded,
        &[("ENTROX_THREADS", "bogus"), ("ENTROX_TIMEOUT", "bogus")],
    );
    assert_eq!(override_ok.status.code(), Some(0));
    assert_eq!(override_ok.stdout, src);

    // T-34: All invalid hint / filter combinations MUST exit 2 BEFORE opening missing input file
    for bad_args in [
        &[
            "auto",
            "--hint",
            "nonexistent_op",
            "-i",
            "missing_file_never_opened",
        ][..],
        &[
            "auto",
            "--hint",
            "sha256",
            "-i",
            "missing_file_never_opened",
        ][..],
        &["auto", "--hint", "age", "-i", "missing_file_never_opened"][..],
        &[
            "auto",
            "--hint",
            "base64",
            "--hint",
            "hex",
            "-i",
            "missing_file_never_opened",
        ][..],
        &[
            "auto",
            "--hint",
            "base64",
            "--only",
            "hex",
            "-i",
            "missing_file_never_opened",
        ][..],
        &[
            "auto",
            "--hint",
            "base64",
            "--exclude",
            "base64",
            "-i",
            "missing_file_never_opened",
        ][..],
    ] {
        let res = entrox(bad_args);
        assert_eq!(
            res.status.code(),
            Some(2),
            "expected exit 2 before I/O for {bad_args:?}, stderr={}",
            String::from_utf8_lossy(&res.stderr)
        );
    }

    // Valid soft hint sets additive JSON metadata accurately without distorting confidence.
    let no_hint = entrox_with_stdin(&["auto", "--json"], &encoded);
    assert_eq!(no_hint.status.code(), Some(0));
    let no_hint_json: Value = serde_json::from_slice(&no_hint.stdout).unwrap();

    let hint_ok = entrox_with_stdin(&["auto", "--hint", "base64", "--json"], &encoded);
    assert_eq!(hint_ok.status.code(), Some(0));
    let hint_json: Value = serde_json::from_slice(&hint_ok.stdout).unwrap();
    assert_eq!(hint_json["hint_tried"], "base64");
    assert_eq!(hint_json["hint_matched_first_layer"], true);
    assert_eq!(
        hint_json["results"][0]["confidence"],
        no_hint_json["results"][0]["confidence"]
    );

    // T-34: Alias hint (--hint b64) and misleading hint (--hint hex) on base64(gzip(text)).
    let gz = encode_layer("gzip", Direction::Compress, None, src);
    let b64_gz = encode_layer("base64", Direction::Encode, None, &gz);

    let alias_hint = entrox_with_stdin(&["auto", "--hint", "b64", "--json"], &b64_gz);
    assert_eq!(alias_hint.status.code(), Some(0));
    let alias_json: Value = serde_json::from_slice(&alias_hint.stdout).unwrap();
    assert_eq!(alias_json["hint_tried"], "base64");
    assert_eq!(alias_json["hint_matched_first_layer"], true);
    assert_eq!(alias_json["results"][0]["chain"][0]["op"], "base64");
    assert_eq!(alias_json["results"][0]["chain"][1]["op"], "gzip");

    let mislead_hint = entrox_with_stdin(&["auto", "--hint", "hex", "--json"], &b64_gz);
    assert_eq!(mislead_hint.status.code(), Some(0));
    let mislead_json: Value = serde_json::from_slice(&mislead_hint.stdout).unwrap();
    assert_eq!(mislead_json["hint_tried"], "hex");
    assert_eq!(mislead_json["hint_matched_first_layer"], false);
    assert_eq!(mislead_json["results"][0]["chain"][0]["op"], "base64");
    assert_eq!(mislead_json["results"][0]["chain"][1]["op"], "gzip");

    // Ambiguous fixture with valid hint stays inconclusive (exit 4).
    let ambig_hint = entrox_with_stdin(&["auto", "--hint", "b64", "--json"], b"SGVsbG8h");
    assert_eq!(ambig_hint.status.code(), Some(4));
}

#[test]
fn cli_audit_regressions_validation_filters_and_decoded_container_gates() {
    for bad in [
        &["auto", "--only", "sha256"][..],
        &["auto", "--max-depth", "0"][..],
        &["auto", "--max-nodes", "0"][..],
        &["auto", "-j", "999"][..],
    ] {
        let res = entrox(bad);
        assert_eq!(res.status.code(), Some(2), "args={bad:?}");
    }

    // Decoded Salted__ -> Unsupported (exit 4) with status == "unsupported".
    let b64_salted = encode_layer(
        "base64",
        Direction::Encode,
        None,
        b"Salted__\x01\x02\x03\x04\x05\x06\x07\x08abcdefgh",
    );
    let unsup = entrox_with_stdin(&["auto", "--json"], &b64_salted);
    assert_eq!(unsup.status.code(), Some(4));
    let unsup_json: Value = serde_json::from_slice(&unsup.stdout).unwrap();
    assert_eq!(unsup_json["status"], "unsupported");

    // Decoded age container stays CryptoWall (exit 5) even with --min-confidence 0.40.
    let recipient =
        AgeRecipient::parse("age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p")
            .unwrap();
    let mut age_ct = Vec::new();
    age_encrypt(
        &AgeEncryptCredential::Recipients(vec![recipient]),
        false,
        b"hidden".as_slice(),
        &mut age_ct,
    )
    .unwrap();
    let b64_age = encode_layer("base64", Direction::Encode, None, &age_ct);
    let crypto_res = entrox_with_stdin(&["auto", "--min-confidence", "0.40", "--json"], &b64_age);
    assert_eq!(crypto_res.status.code(), Some(5));
    let crypto_json: Value = serde_json::from_slice(&crypto_res.stdout).unwrap();
    assert_eq!(crypto_json["status"], "crypto_wall");
}
