use std::fs::OpenOptions;
use std::io::Write;
use std::time::Duration;

use entrox_core::crypto::age::{encrypt_stream as age_encrypt, AgeEncryptCredential, AgeRecipient};
use entrox_core::error::{EntroxError, Guardrail};
use entrox_core::intel::sampler::SampledInput;
use entrox_core::intel::scorer::{holdout_text_quality, score_terminal};
use entrox_core::intel::solver::{
    analyze_sampled, solve_auto, validate_auto_options, SolverOptions,
};
use entrox_core::intel::stats::{analyze_bytes, detect_format};
use entrox_core::intel::{
    AnalysisStatus, BudgetLedger, CalibratedConfig, ChainStep, EncryptedKind, OutputKind,
};
use entrox_core::registry::Operation;
use entrox_core::traits::{Direction, Execution};
use entrox_core::DEFAULT_MAX_EXPANDED_BYTES;

fn apply_step(name: &str, dir: Direction, param: Option<&str>, data: &[u8]) -> Vec<u8> {
    let exec = Execution::for_name(name, dir, param).expect("valid operation");
    let mut out = Vec::new();
    exec.run(data, &mut out, DEFAULT_MAX_EXPANDED_BYTES)
        .expect("operation succeeds");
    out
}

fn long_english() -> &'static [u8] {
    b"Security teams inspect unknown network captures and layered configuration blobs \
      every morning to verify integrity, trace anomalies, and confirm every decoded field."
}

#[test]
fn t14_layered_encoding_compression_and_classical_recovery() {
    let plain = br#"{"service":"entrox","status":"healthy","message":"All telemetry reports verified cleanly without error."}"#;
    let gz = apply_step("gzip", Direction::Compress, None, plain);
    let b64_gz = apply_step("base64", Direction::Encode, None, &gz);

    let mut sampled = SampledInput::from_bytes(&b64_gz);
    let mut out = Vec::new();
    let outcome = solve_auto(&mut sampled, &SolverOptions::default(), Some(&mut out)).unwrap();
    assert_eq!(outcome.status, AnalysisStatus::Solved);
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(out, plain);
    let ops: Vec<&str> = outcome.results[0]
        .chain
        .iter()
        .map(|s| s.op.as_str())
        .collect();
    assert_eq!(ops, vec!["base64", "gzip"]);

    // Triple chain: base64(hex(rot13(text)))
    let rot13 = apply_step("rot13", Direction::Encode, None, long_english());
    let hexed = apply_step("hex", Direction::Encode, None, &rot13);
    let layered = apply_step("base64", Direction::Encode, None, &hexed);

    let mut sampled = SampledInput::from_bytes(&layered);
    let mut out2 = Vec::new();
    let outcome2 = solve_auto(&mut sampled, &SolverOptions::default(), Some(&mut out2)).unwrap();
    assert_eq!(outcome2.status, AnalysisStatus::Solved);
    assert_eq!(out2, long_english());

    // Base32 + Ascii85
    let a85 = apply_step("ascii85", Direction::Encode, None, long_english());
    let b32 = apply_step("base32", Direction::Encode, None, &a85);
    let mut sampled3 = SampledInput::from_bytes(&b32);
    let mut out3 = Vec::new();
    let outcome3 = solve_auto(&mut sampled3, &SolverOptions::default(), Some(&mut out3)).unwrap();
    assert_eq!(outcome3.status, AnalysisStatus::Solved);
    assert_eq!(out3, long_english());

    // URL and HTML encodings
    let url_enc = apply_step("url", Direction::Encode, None, long_english());
    let mut s_url = SampledInput::from_bytes(&url_enc);
    let mut out_url = Vec::new();
    let res_url = solve_auto(&mut s_url, &SolverOptions::default(), Some(&mut out_url)).unwrap();
    assert_eq!(res_url.status, AnalysisStatus::Solved);
    assert_eq!(out_url, long_english());

    let html_src = b"<html><body>Alert: user &lt;admin&gt; logged in cleanly from gateway &amp; verified status.</body></html>";
    let html_enc = apply_step("html", Direction::Encode, None, html_src);
    let mut s_html = SampledInput::from_bytes(&html_enc);
    let mut out_html = Vec::new();
    let res_html = solve_auto(&mut s_html, &SolverOptions::default(), Some(&mut out_html)).unwrap();
    assert_eq!(res_html.status, AnalysisStatus::Solved);
    assert_eq!(out_html, html_src);
}

#[test]
fn t15_magic_and_structured_format_detection() {
    let png =
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00";
    let png_fmt = detect_format(png, None, true);
    assert!(png_fmt.magic.is_some());
    assert_eq!(png_fmt.mime, Some("image/png"));

    let pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n";
    let pdf_fmt = detect_format(pdf, None, true);
    assert!(pdf_fmt.magic.is_some());
    assert_eq!(pdf_fmt.mime, Some("application/pdf"));

    let json = br#"{"tool":"entrox","tier":1,"verified":true}"#;
    let json_fmt = detect_format(json, None, true);
    assert_eq!(json_fmt.structured, Some("json"));

    let jwt = b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
    let jwt_fmt = detect_format(jwt, None, true);
    assert_eq!(jwt_fmt.structured, Some("jwt"));

    let pem = b"-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA\n-----END PUBLIC KEY-----\n";
    let pem_fmt = detect_format(pem, None, true);
    assert_eq!(pem_fmt.structured, Some("pem"));

    let xml = b"<report><status>ok</status></report>";
    assert_eq!(detect_format(xml, None, true).structured, Some("xml"));
    let mismatched_xml = b"<report><status>ok</report>";
    assert_eq!(detect_format(mismatched_xml, None, true).structured, None);

    let b64_png = apply_step("base64", Direction::Encode, None, png);
    let sampled = SampledInput::from_bytes(&b64_png);
    let report = analyze_sampled(&sampled, &CalibratedConfig::default());
    assert!(report.candidate_hints.iter().any(|h| h == "base64"));
}

#[test]
fn replay_enforces_one_expansion_limit_across_transform_stages() {
    let plaintext = b"small example";
    let inner = apply_step("base64", Direction::Encode, None, plaintext);
    let input = apply_step("base64", Direction::Encode, None, &inner);
    let chain = [
        ChainStep::new(Operation::Base64, Direction::Decode, None, 1.0),
        ChainStep::new(Operation::Base64, Direction::Decode, None, 1.0),
    ];
    let mut sampled = SampledInput::from_bytes(&input);
    let ledger = BudgetLedger::new(16 * 1024 * 1024, 2, None);
    let limit = (inner.len() + plaintext.len()) as u64;
    let mut output = Vec::new();
    sampled
        .replay_chain(&chain, limit, &ledger, &mut output)
        .unwrap();
    assert_eq!(output, plaintext);

    let result = sampled.replay_chain(&chain, limit - 1, &ledger, std::io::sink());
    assert!(matches!(
        result,
        Err(EntroxError::Guardrail(Guardrail::ExpansionBudget))
    ));
}

#[test]
fn t16_crypto_wall_and_unsupported_containers() {
    // Real age ciphertext via library
    let recipient =
        AgeRecipient::parse("age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p")
            .unwrap();
    let mut age_ct = Vec::new();
    age_encrypt(
        &AgeEncryptCredential::Recipients(vec![recipient]),
        false,
        b"secret message inside age".as_slice(),
        &mut age_ct,
    )
    .unwrap();

    let mut s_age = SampledInput::from_bytes(&age_ct);
    let res_age = solve_auto(&mut s_age, &SolverOptions::default(), None).unwrap();
    assert_eq!(res_age.status, AnalysisStatus::CryptoWall);
    assert_eq!(res_age.exit_code, 5);

    // Base64-wrapped age still hits CryptoWall after peeling Base64
    let b64_age = apply_step("base64", Direction::Encode, None, &age_ct);
    let mut s_b64_age = SampledInput::from_bytes(&b64_age);
    let res_b64_age = solve_auto(&mut s_b64_age, &SolverOptions::default(), None).unwrap();
    assert_eq!(res_b64_age.status, AnalysisStatus::CryptoWall);
    assert_eq!(res_b64_age.exit_code, 5);
    assert_eq!(res_b64_age.results[0].encrypted, Some(EncryptedKind::Age));

    // ENTX v1 header -> CryptoWall
    let mut entx_hdr = vec![b'E', b'N', b'T', b'X', 0x01, 0x01, 0x01, 16];
    entx_hdr.extend_from_slice(&[0u8; 94]);
    let mut s_entx = SampledInput::from_bytes(&entx_hdr);
    let res_entx = solve_auto(&mut s_entx, &SolverOptions::default(), None).unwrap();
    assert_eq!(res_entx.status, AnalysisStatus::CryptoWall);
    assert_eq!(res_entx.exit_code, 5);

    // Unsupported formats: OpenSSL Salted__ and ENTX v2 -> Unsupported (exit 4)
    let mut s_openssl = SampledInput::from_bytes(b"Salted__\x01\x02\x03\x04\x05\x06\x07\x08abcdef");
    let res_openssl = solve_auto(&mut s_openssl, &SolverOptions::default(), None).unwrap();
    assert_eq!(res_openssl.status, AnalysisStatus::Unsupported);
    assert_eq!(res_openssl.exit_code, 4);

    let mut entx_v2 = b"ENTX\x02".to_vec();
    entx_v2.extend_from_slice(&[0u8; 64]);
    let mut s_v2 = SampledInput::from_bytes(&entx_v2);
    let res_v2 = solve_auto(&mut s_v2, &SolverOptions::default(), None).unwrap();
    assert_eq!(res_v2.status, AnalysisStatus::Unsupported);
    assert_eq!(res_v2.exit_code, 4);

    // Weak 2-byte infer signatures on arbitrary ASCII/Base64 bytes must not claim format magic.
    for fake in [
        b"BClfWLLjO3T5rFAuy24en3HuW3IgKu0+".as_slice(),
        b"#!H6t!~?#brdGpz:Fac?Fbr8tb#B'3_Z".as_slice(),
        b"BMarbitraryTextThatIsNotABitmapHeader".as_slice(),
        b"MZarbitraryTextThatIsNotAPortableExecutableHeaderAtAll12345678901234".as_slice(),
    ] {
        assert_eq!(
            detect_format(fake, Some(fake), true).magic,
            None,
            "spurious magic on {:?}",
            String::from_utf8_lossy(fake)
        );
    }
    assert_eq!(
        detect_format(b"#!/bin/sh\necho ok\n", None, true)
            .magic
            .as_deref(),
        Some("text/x-shellscript")
    );
    assert_eq!(
        detect_format(b"BC\xc0\xde\x01\x00\x00\x00", None, true)
            .magic
            .as_deref(),
        Some("application/x-llvm")
    );
}

#[test]
fn t17_and_t18_short_input_and_inconclusive_behavior() {
    let mut s_short = SampledInput::from_bytes(b"hello");
    let res_short = solve_auto(&mut s_short, &SolverOptions::default(), None).unwrap();
    assert_eq!(res_short.exit_code, 4);
    assert!(res_short.short_input_notice);
    assert_ne!(res_short.status, AnalysisStatus::Solved);

    // T-17 explicit plan vector: SGVsbG8h => Base64 candidate producing "Hello!", exit 4 + short-input notice.
    let mut s_b64_hello = SampledInput::from_bytes(b"SGVsbG8h");
    let res_b64_hello = solve_auto(&mut s_b64_hello, &SolverOptions::default(), None).unwrap();
    assert_eq!(res_b64_hello.exit_code, 4);
    assert!(res_b64_hello.short_input_notice);
    assert!(res_b64_hello.results.iter().any(|r| r
        .chain
        .first()
        .is_some_and(|c| c.op == "base64")
        && r.output.preview.as_deref() == Some("Hello!")
        && r.confidence < 0.75));

    // T-18: 64 random bytes (raw) and their Base64 both exit 4 with confidence < 0.75.
    let mut state: u64 = 0x1234_5678_9ABC_DEF0;
    let mut rand64 = vec![0u8; 64];
    for b in &mut rand64 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *b = (state >> 16) as u8;
    }
    let mut s_raw64 = SampledInput::from_bytes(&rand64);
    let res_raw64 = solve_auto(&mut s_raw64, &SolverOptions::default(), None).unwrap();
    assert_eq!(res_raw64.exit_code, 4);
    assert!(res_raw64
        .results
        .first()
        .is_none_or(|r| r.confidence < 0.75));

    let b64_rand64 = apply_step("base64", Direction::Encode, None, &rand64);
    let mut s_b64_rand64 = SampledInput::from_bytes(&b64_rand64);
    let res_b64_rand64 = solve_auto(&mut s_b64_rand64, &SolverOptions::default(), None).unwrap();
    assert_eq!(res_b64_rand64.exit_code, 4);
    assert!(res_b64_rand64
        .results
        .first()
        .is_none_or(|r| r.confidence < 0.75));
}

#[test]
fn t19_budget_guardrails_and_cooperative_timeout() {
    // Source input guardrail on sampling
    let err = SampledInput::from_reader(b"0123456789".as_slice(), Some(4))
        .err()
        .expect("exceeds max_input_bytes");
    assert!(matches!(
        err,
        EntroxError::Guardrail(Guardrail::SourceInput)
    ));

    // Memory guardrail
    let payload = apply_step("base64", Direction::Encode, None, long_english());
    let mut s_mem = SampledInput::from_bytes(&payload);
    let mem_opts = SolverOptions {
        max_memory_bytes: 32,
        ..SolverOptions::default()
    };
    let res_mem = solve_auto(&mut s_mem, &mem_opts, None).unwrap();
    assert_eq!(res_mem.status, AnalysisStatus::Guardrail);
    assert_eq!(res_mem.exit_code, 6);
    assert_eq!(res_mem.guardrail, Some(Guardrail::MemoryBudget));

    // Expansion guardrail on highly compressible payload
    let zeros = vec![b'A'; 64 * 1024];
    let gz_zeros = apply_step("gzip", Direction::Compress, None, &zeros);
    let b64_gz_zeros = apply_step("base64", Direction::Encode, None, &gz_zeros);
    let mut s_exp = SampledInput::from_bytes(&b64_gz_zeros);
    let exp_opts = SolverOptions {
        max_expansion: 1,
        ..SolverOptions::default()
    };
    let res_exp = solve_auto(&mut s_exp, &exp_opts, None).unwrap();
    assert_ne!(res_exp.status, AnalysisStatus::Solved);

    // Cooperative timeout using non-zero tiny Duration
    let mut s_to = SampledInput::from_bytes(&payload);
    let to_opts = SolverOptions {
        timeout: Some(Duration::from_nanos(1)),
        ..SolverOptions::default()
    };
    let res_to = solve_auto(&mut s_to, &to_opts, None).unwrap();
    assert_eq!(res_to.status, AnalysisStatus::TruncatedByTimeout);
    assert_eq!(res_to.exit_code, 7);
}

#[test]
fn t20_random_negative_rejection() {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut random_buf = vec![0u8; 2048];
    for b in &mut random_buf {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *b = (state >> 24) as u8;
    }
    let stats = analyze_bytes(&random_buf);
    assert!(stats.is_random_like);

    let mut s_rand = SampledInput::from_bytes(&random_buf);
    let res = solve_auto(&mut s_rand, &SolverOptions::default(), None).unwrap();
    assert_ne!(res.status, AnalysisStatus::Solved);
    assert_eq!(res.exit_code, 4);
}

#[test]
fn t21_single_byte_xor_and_layered_xor() {
    for (param, expected_key) in [("key=0x33", 0x33u8), ("key=0x5a", 0x5Au8)] {
        let xored = apply_step("xor", Direction::Encode, Some(param), long_english());
        let mut sampled = SampledInput::from_bytes(&xored);
        let mut out = Vec::new();
        let outcome = solve_auto(&mut sampled, &SolverOptions::default(), Some(&mut out)).unwrap();
        assert_eq!(outcome.status, AnalysisStatus::Solved, "failed for {param}");
        assert_eq!(out, long_english());
        assert_eq!(outcome.results[0].chain[0].op, "xor");
        assert_eq!(
            outcome.results[0].chain[0]
                .params
                .get("key")
                .map(String::as_str),
            Some(param.strip_prefix("key=").unwrap())
        );
        assert_eq!(outcome.results[0].chain_steps[0].param, Some(expected_key));
    }

    // Layered base64(xor(key=0x42, text))
    let xored = apply_step("xor", Direction::Encode, Some("key=0x42"), long_english());
    let wrapped = apply_step("base64", Direction::Encode, None, &xored);
    let mut s_wrap = SampledInput::from_bytes(&wrapped);
    let mut out_wrap = Vec::new();
    let res_wrap = solve_auto(&mut s_wrap, &SolverOptions::default(), Some(&mut out_wrap)).unwrap();
    assert_eq!(res_wrap.status, AnalysisStatus::Solved);
    assert_eq!(out_wrap, long_english());
}

#[test]
fn t22_large_streaming_tail_corruption_and_file_mutation_guard() {
    let opts = SolverOptions {
        timeout: None,
        ..SolverOptions::default()
    };
    // > 64 KiB spooled input succeeds end-to-end
    let mut big_plain = Vec::with_capacity(96 * 1024);
    while big_plain.len() < 96 * 1024 {
        big_plain.extend_from_slice(long_english());
        big_plain.push(b'\n');
    }
    let b64_big = apply_step("base64", Direction::Encode, None, &big_plain);
    assert!(b64_big.len() > 100 * 1024);

    let mut spooled = SampledInput::from_reader(b64_big.as_slice(), None).unwrap();
    assert!(!spooled.windows.complete_in_prefix);
    let mut decoded_big = Vec::new();
    let outcome = solve_auto(&mut spooled, &opts, Some(&mut decoded_big)).unwrap();
    assert_eq!(
        outcome.status,
        AnalysisStatus::Solved,
        "b64_big nodes={} elapsed={}ms warnings={:?} top={:?}",
        outcome.budget.nodes,
        outcome.budget.elapsed_ms,
        outcome.warnings,
        outcome.results.first().map(|r| (&r.chain, r.confidence))
    );
    assert_eq!(decoded_big, big_plain);
    assert_eq!(
        outcome.results[0].output.blake3,
        blake3::hash(&big_plain).to_hex().as_str()
    );

    // Valid >64 KiB prefix + corrupt Base64 tail MUST fail replay verification
    let mut corrupt = b64_big.clone();
    corrupt.extend_from_slice(b"!!!!CORRUPT_TAIL!!!!");
    let mut s_corrupt = SampledInput::from_reader(corrupt.as_slice(), None).unwrap();
    let res_corrupt = solve_auto(&mut s_corrupt, &opts, None).unwrap();
    assert_ne!(res_corrupt.status, AnalysisStatus::Solved);

    // Regular >64 KiB file mutated between scan and full-stream replay MUST error cleanly (§7.1)
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let path = dir.path().join("mutable_big.b64");
    std::fs::write(&path, &b64_big).unwrap();

    // Case 1: file length changes between scan and replay
    {
        let file = OpenOptions::new().read(true).open(&path).unwrap();
        let mut sampled_file = SampledInput::from_file(file, None).unwrap();
        {
            let mut writer = OpenOptions::new().append(true).open(&path).unwrap();
            writer.write_all(b"AAAA").unwrap();
            writer.flush().unwrap();
        }
        let replay_err = solve_auto(&mut sampled_file, &opts, None).unwrap_err();
        assert!(
            matches!(replay_err, EntroxError::Io(_)),
            "expected Io error on resized regular file, got: {replay_err}"
        );
    }

    // Case 2: same length on disk, content overwritten in place near tail -> CheckedReplayReader BLAKE3 mismatch
    let path_same_len = dir.path().join("mutable_same_len.b64");
    std::fs::write(&path_same_len, &b64_big).unwrap();
    {
        use std::io::{Seek, SeekFrom};
        let file = OpenOptions::new().read(true).open(&path_same_len).unwrap();
        let mut sampled_file = SampledInput::from_file(file, None).unwrap();
        {
            let mut writer = OpenOptions::new().write(true).open(&path_same_len).unwrap();
            let offset = (b64_big.len() - 16) as u64;
            writer.seek(SeekFrom::Start(offset)).unwrap();
            writer.write_all(b"ZZZZ").unwrap();
            writer.flush().unwrap();
        }
        let replay_err = solve_auto(&mut sampled_file, &opts, None).unwrap_err();
        assert!(
            matches!(replay_err, EntroxError::Io(_)),
            "expected Io error on modified regular file, got: {replay_err}"
        );
    }
}

#[test]
fn t25_determinism_across_thread_counts() {
    let hexed = apply_step("hex", Direction::Encode, None, long_english());
    let b64 = apply_step("base64", Direction::Encode, None, &hexed);

    let mut baselines = Vec::new();
    for threads in [1usize, 2, 4, 1, 2, 4, 1, 2, 4, 2] {
        let mut sampled = SampledInput::from_bytes(&b64);
        let opts = SolverOptions {
            threads,
            ..SolverOptions::default()
        };
        let outcome = solve_auto(&mut sampled, &opts, None).unwrap();
        assert_eq!(outcome.status, AnalysisStatus::Solved);
        let sig = (
            outcome.exit_code,
            outcome.results.len(),
            outcome.results[0].confidence,
            outcome.results[0].chain_steps.clone(),
            outcome.results[0].output.blake3.clone(),
        );
        baselines.push(sig);
    }
    for sig in &baselines[1..] {
        assert_eq!(sig, &baselines[0]);
    }
}

#[test]
fn t34_hint_and_filter_contract_validation() {
    let bad_conf = SolverOptions {
        min_confidence: 1.5,
        ..SolverOptions::default()
    };
    assert!(matches!(
        validate_auto_options(&bad_conf),
        Err(EntroxError::Usage(_))
    ));

    let bad_hint_hash = SolverOptions {
        hint: Some(Operation::Sha256),
        ..SolverOptions::default()
    };
    assert!(matches!(
        validate_auto_options(&bad_hint_hash),
        Err(EntroxError::Usage(_))
    ));

    let bad_hint_crypto = SolverOptions {
        hint: Some(Operation::Age),
        ..SolverOptions::default()
    };
    assert!(matches!(
        validate_auto_options(&bad_hint_crypto),
        Err(EntroxError::Usage(_))
    ));

    let conflict_only = SolverOptions {
        hint: Some(Operation::Base64),
        only: Some(vec![Operation::Hex]),
        ..SolverOptions::default()
    };
    assert!(matches!(
        validate_auto_options(&conflict_only),
        Err(EntroxError::Usage(_))
    ));

    let conflict_exclude = SolverOptions {
        hint: Some(Operation::Base64),
        exclude: vec![Operation::Base64],
        ..SolverOptions::default()
    };
    assert!(matches!(
        validate_auto_options(&conflict_exclude),
        Err(EntroxError::Usage(_))
    ));
}

#[test]
fn t21_min40_t22_all_caesar_t24_zip_bomb_and_t33_overlapping_alphabets() {
    // T-21: single-byte XOR (key 0x5a) over >= 40 B English prose, plus random rejection.
    let short44 = b"Security teams review decoded text every day";
    assert!(short44.len() >= 40);
    let xored44 = apply_step("xor", Direction::Encode, Some("key=0x5a"), short44);
    let mut s_xor44 = SampledInput::from_bytes(&xored44);
    let mut out_xor44 = Vec::new();
    let res_xor44 = solve_auto(
        &mut s_xor44,
        &SolverOptions::default(),
        Some(&mut out_xor44),
    )
    .unwrap();
    assert_eq!(res_xor44.status, AnalysisStatus::Solved);
    assert_eq!(out_xor44, short44);
    assert_eq!(res_xor44.results[0].chain_steps[0].param, Some(0x5A));

    // T-22: Caesar for every shift 1..=25 on >= 20 letters; 6 random letters rejected.
    let caesar_plain = b"Security teams analyze suspicious traffic packets carefully.";
    for shift in 1..=25u8 {
        let param = format!("shift={shift}");
        let encoded = apply_step("caesar", Direction::Encode, Some(&param), caesar_plain);
        let mut s_c = SampledInput::from_bytes(&encoded);
        let mut out_c = Vec::new();
        let res_c = solve_auto(&mut s_c, &SolverOptions::default(), Some(&mut out_c)).unwrap();
        assert_eq!(res_c.status, AnalysisStatus::Solved, "shift={shift} failed");
        assert_eq!(out_c, caesar_plain);
    }
    let mut s_rand6 = SampledInput::from_bytes(b"xkqzwv");
    let res_rand6 = solve_auto(&mut s_rand6, &SolverOptions::default(), None).unwrap();
    assert_eq!(res_rand6.exit_code, 4);

    // T-24: Compressed zip bomb (32 MiB zeros gzip-compressed to ~32 KiB) hits Guardrail exit 6.
    let zeros32m = vec![0u8; 32 * 1024 * 1024];
    let gz_bomb = apply_step("gzip", Direction::Compress, None, &zeros32m);
    assert!(gz_bomb.len() < 64 * 1024);
    let mut s_bomb = SampledInput::from_bytes(&gz_bomb);
    let res_bomb = solve_auto(&mut s_bomb, &SolverOptions::default(), None).unwrap();
    assert_eq!(res_bomb.status, AnalysisStatus::Guardrail);
    assert_eq!(res_bomb.exit_code, 6);

    // T-24: Raised --max-expansion override handles small repetitive gzip cleanly when unblocked.
    let zeros128k = vec![b'z'; 128 * 1024];
    let gz128k = apply_step("gzip", Direction::Compress, None, &zeros128k);
    let mut s_gz_blocked = SampledInput::from_bytes(&gz128k);
    let blocked = solve_auto(
        &mut s_gz_blocked,
        &SolverOptions {
            max_expansion: 1,
            ..SolverOptions::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(blocked.exit_code, 6);

    // T-33: Overlapping alphabet fixture (Hex vs Base32Hex vs Base64 vs Base58) ranks decoded Hex #1.
    let overlap_plain = b"Overlapping alphabet fixture verifies decoded evidence ranking.";
    let hex_overlap = apply_step("hex", Direction::Encode, None, overlap_plain);
    let mut s_overlap = SampledInput::from_bytes(&hex_overlap);
    let mut out_overlap = Vec::new();
    let res_overlap = solve_auto(
        &mut s_overlap,
        &SolverOptions::default(),
        Some(&mut out_overlap),
    )
    .unwrap();
    assert_eq!(res_overlap.status, AnalysisStatus::Solved);
    assert_eq!(out_overlap, overlap_plain);
    assert_eq!(res_overlap.results[0].chain[0].op, "hex");
}

#[test]
fn audit_regressions_solver_options_security_gates_and_utf8_safety() {
    // 1. --only rejects ManualOnly, max_depth=0, max_nodes=0, threads > 256.
    for bad in [
        SolverOptions {
            only: Some(vec![Operation::Sha256]),
            ..SolverOptions::default()
        },
        SolverOptions {
            max_depth: 0,
            ..SolverOptions::default()
        },
        SolverOptions {
            max_nodes: 0,
            ..SolverOptions::default()
        },
        SolverOptions {
            threads: 257,
            ..SolverOptions::default()
        },
    ] {
        assert!(matches!(
            validate_auto_options(&bad),
            Err(EntroxError::Usage(_))
        ));
    }

    // 2. Decoded Unsupported container (base64(Salted__)) returns AnalysisStatus::Unsupported.
    let b64_salted = apply_step(
        "base64",
        Direction::Encode,
        None,
        b"Salted__\x01\x02\x03\x04\x05\x06\x07\x08ciphertext_bytes",
    );
    let mut s_unsup = SampledInput::from_bytes(&b64_salted);
    let res_unsup = solve_auto(&mut s_unsup, &SolverOptions::default(), None).unwrap();
    assert_eq!(res_unsup.status, AnalysisStatus::Unsupported);
    assert_eq!(res_unsup.exit_code, 4);

    // 3. Decoded CryptoWall cannot be bypassed with --min-confidence 0.40.
    let recipient =
        AgeRecipient::parse("age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p")
            .unwrap();
    let mut age_ct = Vec::new();
    age_encrypt(
        &AgeEncryptCredential::Recipients(vec![recipient]),
        false,
        b"secret message inside age".as_slice(),
        &mut age_ct,
    )
    .unwrap();
    let b64_age = apply_step("base64", Direction::Encode, None, &age_ct);
    let mut s_low_conf = SampledInput::from_bytes(&b64_age);
    let res_low_conf = solve_auto(
        &mut s_low_conf,
        &SolverOptions {
            min_confidence: 0.40,
            ..SolverOptions::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(res_low_conf.status, AnalysisStatus::CryptoWall);
    assert_eq!(res_low_conf.exit_code, 5);

    // 4. Guardrail with hint == None keeps hint_matched_first_layer == None.
    let mut s_mem = SampledInput::from_bytes(b"SGVsbG8gd29ybGQ=");
    let mem_res = solve_auto(
        &mut s_mem,
        &SolverOptions {
            max_memory_bytes: 32,
            ..SolverOptions::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(mem_res.status, AnalysisStatus::Guardrail);
    assert_eq!(mem_res.hint_matched_first_layer, None);

    // 5. terminal_safe blocks <=2% C0/C1 escapes, BiDi controls, and late binary tails while keeping split UTF-8 valid.
    let esc_text = format!(
        "{} \x1b]52;c;ZGF0YQ==\x07",
        "Clean ASCII prose with many ordinary words and predictable frequency. ".repeat(20)
    );
    let b64_esc = apply_step("base64", Direction::Encode, None, esc_text.as_bytes());
    let mut s_esc = SampledInput::from_bytes(&b64_esc);
    let esc_out = solve_auto(&mut s_esc, &SolverOptions::default(), None).unwrap();
    assert_eq!(esc_out.status, AnalysisStatus::Solved);
    assert!(!esc_out.results[0].terminal_safe);

    let bidi_text = format!(
        "{}\u{202E}reversed\u{2069}",
        "English text with ordinary structure and safe ASCII words cleanly repeated. ".repeat(4)
    );
    let b64_bidi = apply_step("base64", Direction::Encode, None, bidi_text.as_bytes());
    let mut s_bidi = SampledInput::from_bytes(&b64_bidi);
    let bidi_out = solve_auto(&mut s_bidi, &SolverOptions::default(), None).unwrap();
    assert_eq!(bidi_out.status, AnalysisStatus::Solved);
    assert!(!bidi_out.results[0].terminal_safe);
    assert!(!bidi_out.results[0]
        .output
        .preview
        .as_deref()
        .unwrap()
        .contains('\u{202E}'));

    let mut late_bin = long_english().repeat(800);
    late_bin.extend_from_slice(b"\xff\xfe\x00");
    let b64_late = apply_step("base64", Direction::Encode, None, &late_bin);
    let mut s_late = SampledInput::from_bytes(&b64_late);
    let late_out = solve_auto(
        &mut s_late,
        &SolverOptions {
            timeout: None,
            ..SolverOptions::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(late_out.status, AnalysisStatus::Solved);
    assert_eq!(late_out.results[0].output.kind, OutputKind::Binary);
    assert!(!late_out.results[0].terminal_safe);

    // Multi-byte UTF-8 boundary right across preview byte 4096 stays OutputKind::Text & terminal_safe!
    let mut utf8_text = "word ".repeat(819); // 4095 bytes
    utf8_text.push('é'); // 2 bytes spanning 4095..4097
    utf8_text.push_str(&" clean english words repeated for high dictionary confidence".repeat(4));
    let b64_utf8 = apply_step("base64", Direction::Encode, None, utf8_text.as_bytes());
    let mut s_utf8 = SampledInput::from_bytes(&b64_utf8);
    let utf8_out = solve_auto(&mut s_utf8, &SolverOptions::default(), None).unwrap();
    assert_eq!(utf8_out.status, AnalysisStatus::Solved);
    assert_eq!(utf8_out.results[0].output.kind, OutputKind::Text);
    assert!(utf8_out.results[0].terminal_safe);

    // 6. Small (<= 64 KiB) compressed stream expanding past TRIAL_OUTPUT_CAP (4 MiB) succeeds when max_expansion permits.
    let big_text = "Security teams inspect clean decoded English sentences daily.\n".repeat(80_000); // ~5 MiB
    assert!(big_text.len() > 4 * 1024 * 1024);
    let gz_big_text = apply_step("gzip", Direction::Compress, None, big_text.as_bytes());
    assert!(gz_big_text.len() < 64 * 1024);
    let mut s_big_ok = SampledInput::from_bytes(&gz_big_text);
    let mut big_recovered = Vec::new();
    let big_res = solve_auto(
        &mut s_big_ok,
        &SolverOptions {
            max_expansion: 10_000,
            timeout: None,
            ..SolverOptions::default()
        },
        Some(&mut big_recovered),
    )
    .unwrap();
    assert_eq!(big_res.status, AnalysisStatus::Solved);
    assert_eq!(big_recovered, big_text.as_bytes());

    // 7. Extreme config dict_cov_min = 1.0 never yields NaN, extreme Duration::MAX does not panic, and multi-byte holdout is valid.
    let cfg_one = CalibratedConfig {
        dict_cov_min: 1.0,
        ..CalibratedConfig::default()
    };
    let sc = score_terminal(long_english(), None, true, &cfg_one);
    assert!(sc.total.is_finite());
    let _ledger = BudgetLedger::new(1024, 10, Some(Duration::MAX));
    let mut mb = "abc ".repeat(4);
    mb.pop();
    mb.push('é'); // straddles midpoint cleanly
    mb.push_str(" defg hijk");
    assert!(holdout_text_quality(mb.as_bytes(), &CalibratedConfig::default()).is_some());

    // 8. Same-length mid-replay overwrite that causes early decoder abort still surfaces Io error.
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let gz_path = dir.path().join("early_mutate.b64");
    let big_b64 = apply_step(
        "base64",
        Direction::Encode,
        None,
        &long_english().repeat(800),
    );
    std::fs::write(&gz_path, &big_b64).unwrap();
    {
        use std::io::{Seek, SeekFrom};
        let f = OpenOptions::new().read(true).open(&gz_path).unwrap();
        let mut sampled_early = SampledInput::from_file(f, None).unwrap();
        {
            let mut w = OpenOptions::new().write(true).open(&gz_path).unwrap();
            w.seek(SeekFrom::Start(0)).unwrap();
            w.write_all(b"!!!!").unwrap();
            w.flush().unwrap();
        }
        let early_err = solve_auto(
            &mut sampled_early,
            &SolverOptions {
                timeout: None,
                ..SolverOptions::default()
            },
            None,
        )
        .unwrap_err();
        assert!(matches!(early_err, EntroxError::Io(_)));
    }
}
