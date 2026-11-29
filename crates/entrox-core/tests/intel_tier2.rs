use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use entrox_core::crypto::fernet::{decrypt_stream, encrypt_stream, generate_key_base64, parse_key};
use entrox_core::error::{EntroxError, Guardrail};
use entrox_core::formats::inspect_prefix;
#[cfg(feature = "lang-packs")]
use entrox_core::intel::langs::AVAILABLE_LANG_CODES;
use entrox_core::intel::langs::{evaluate_text, TextKind};
use entrox_core::intel::sampler::SampledInput;
use entrox_core::intel::scanner::{scan_and_peel, scan_sampled_and_peel, ScanTokenKind};
use entrox_core::intel::scorer::score_terminal_with_langs;
#[cfg(feature = "lang-packs")]
use entrox_core::intel::solver::analyze_sampled_with_langs;
use entrox_core::intel::solver::{solve_auto, SolverOptions};
use entrox_core::intel::{AnalysisStatus, BudgetLedger, CalibratedConfig, EncryptedKind};
use entrox_core::traits::{Direction, Execution};
use entrox_core::DEFAULT_MAX_EXPANDED_BYTES;

fn run_op(name: &str, dir: Direction, param: Option<&str>, data: &[u8]) -> Vec<u8> {
    let exec = Execution::for_name(name, dir, param).unwrap();
    let mut out = Vec::new();
    exec.run(data, &mut out, DEFAULT_MAX_EXPANDED_BYTES)
        .unwrap();
    out
}

fn solve_bytes(
    input: &[u8],
    opts: SolverOptions,
) -> (entrox_core::intel::solver::AutoOutcome, Vec<u8>) {
    let mut sampled = SampledInput::from_bytes(input);
    let mut recovered = Vec::new();
    let outcome = solve_auto(&mut sampled, &opts, Some(&mut recovered)).unwrap();
    (outcome, recovered)
}

#[test]
fn t21_repeating_xor_key_recovery_layered_and_min_data_guard() {
    let plain = b"Burning 'em, if you ain't quick and nimble I go crazy when I hear a cymbal and the rhythm keeps moving through every layer cleanly.";
    let encrypted = run_op("repeating-xor", Direction::Encode, Some("key=ICE"), plain);

    let (outcome, recovered) = solve_bytes(
        &encrypted,
        SolverOptions {
            threads: 1,
            timeout: None,
            ..SolverOptions::default()
        },
    );
    assert_eq!(outcome.status, AnalysisStatus::Solved);
    assert_eq!(recovered, plain);
    assert_eq!(outcome.results[0].chain[0].op, "repeating-xor");
    assert_eq!(
        outcome.results[0].chain[0]
            .params
            .get("key")
            .map(String::as_str),
        Some("ICE")
    );

    // Layered base64 -> repeating-xor("ICE")
    let layered = run_op("base64", Direction::Encode, None, &encrypted);
    let (layered_outcome, layered_recovered) = solve_bytes(
        &layered,
        SolverOptions {
            threads: 1,
            timeout: None,
            ..SolverOptions::default()
        },
    );
    assert_eq!(layered_outcome.status, AnalysisStatus::Solved);
    assert_eq!(layered_recovered, plain);
    let ops: Vec<&str> = layered_outcome.results[0]
        .chain
        .iter()
        .map(|s| s.op.as_str())
        .collect();
    assert_eq!(ops, ["base64", "repeating-xor"]);

    // §7.4 rule 2: 3-byte repeating key on <75B must NOT produce an overfitted repeating-xor solution.
    let too_short = b"Quick signal with ICE key is intentionally below seventy five bytes.";
    assert!(too_short.len() < 75);
    let short_enc = run_op(
        "repeating-xor",
        Direction::Encode,
        Some("key=ICE"),
        too_short,
    );
    let (short_outcome, _) = solve_bytes(
        &short_enc,
        SolverOptions {
            threads: 1,
            timeout: None,
            ..SolverOptions::default()
        },
    );
    assert_ne!(short_outcome.status, AnalysisStatus::Solved);
}

#[test]
fn tier2_classical_crackers_vigenere_beaufort_affine_railfence_bitrotate_and_deep_substitution() {
    let vig_plain = b"Attack at dawn near the northern bridge once every lookout reports clear visibility across the frozen river valley before sunrise arrives.";
    let vig_enc = run_op("vigenere", Direction::Encode, Some("key=LEMON"), vig_plain);
    let (vig_out, vig_rec) = solve_bytes(
        &vig_enc,
        SolverOptions {
            threads: 1,
            timeout: None,
            ..SolverOptions::default()
        },
    );
    assert_eq!(
        vig_out.status,
        AnalysisStatus::Solved,
        "vigenere status={:?} results={:?} warnings={:?}",
        vig_out.status,
        vig_out.results,
        vig_out.warnings
    );
    assert_eq!(vig_rec, vig_plain);
    assert_eq!(vig_out.results[0].chain[0].op, "vigenere");

    let beau_plain = b"Attack at dawn near the northern bridge once every lookout reports clear visibility across the frozen river valley before sunrise arrives and every ship enters the harbor safely.";
    let beau_enc = run_op(
        "beaufort",
        Direction::Encode,
        Some("key=SECRET"),
        beau_plain,
    );
    let (beau_out, beau_rec) = solve_bytes(
        &beau_enc,
        SolverOptions {
            threads: 1,
            timeout: None,
            ..SolverOptions::default()
        },
    );
    assert_eq!(
        beau_out.status,
        AnalysisStatus::Solved,
        "beaufort status={:?} results={:?} warnings={:?}",
        beau_out.status,
        beau_out.results,
        beau_out.warnings
    );
    assert_eq!(beau_rec, beau_plain);
    assert_eq!(beau_out.results[0].chain[0].op, "beaufort");

    let affine_plain =
        b"Affine cipher transformation over ordinary English words should invert cleanly back to plaintext.";
    let affine_enc = run_op("affine", Direction::Encode, Some("key=5,8"), affine_plain);
    let (aff_out, aff_rec) = solve_bytes(
        &affine_enc,
        SolverOptions {
            threads: 1,
            timeout: None,
            ..SolverOptions::default()
        },
    );
    assert_eq!(
        aff_out.status,
        AnalysisStatus::Solved,
        "affine status={:?} results={:?} warnings={:?}",
        aff_out.status,
        aff_out.results,
        aff_out.warnings
    );
    assert_eq!(aff_rec, affine_plain);
    assert_eq!(aff_out.results[0].chain[0].op, "affine");

    let rail_plain =
        b"Railfence transposition scatters letters across zig-zag rails while preserving English character distribution.";
    let rail_enc = run_op("railfence", Direction::Encode, Some("rails=4"), rail_plain);
    let (rail_out, rail_rec) = solve_bytes(
        &rail_enc,
        SolverOptions {
            threads: 1,
            timeout: None,
            ..SolverOptions::default()
        },
    );
    assert_eq!(
        rail_out.status,
        AnalysisStatus::Solved,
        "railfence status={:?} results={:?} warnings={:?}",
        rail_out.status,
        rail_out.results,
        rail_out.warnings
    );
    assert_eq!(rail_rec, rail_plain);
    assert_eq!(rail_out.results[0].chain[0].op, "railfence");

    let rot_plain =
        b"Bitwise byte rotation hides structured ASCII strings behind a single uniform bit shift.";
    let rot_enc = run_op("bitrotate", Direction::Encode, Some("bits=3"), rot_plain);
    let (rot_out, rot_rec) = solve_bytes(
        &rot_enc,
        SolverOptions {
            threads: 1,
            timeout: None,
            ..SolverOptions::default()
        },
    );
    assert_eq!(
        rot_out.status,
        AnalysisStatus::Solved,
        "bitrotate status={:?} results={:?} warnings={:?}",
        rot_out.status,
        rot_out.results,
        rot_out.warnings
    );
    assert_eq!(rot_rec, rot_plain);
    assert_eq!(rot_out.results[0].chain[0].op, "bitrotate");

    // Monoalphabetic substitution requires `--deep` (or `--hint substitution`) and needs long prose.
    let sub_plain = b"When security teams inspect suspicious payloads inside archived logs they carefully check statistical patterns, language structure, and deterministic file signatures before concluding whether hidden prose lies underneath the obfuscated symbols and repeated words of the message.";
    let sub_enc = run_op(
        "substitution",
        Direction::Encode,
        Some("key=QWERTYUIOPASDFGHJKLZXCVBNM"),
        sub_plain,
    );
    let (sub_no_deep, _) = solve_bytes(
        &sub_enc,
        SolverOptions {
            deep: false,
            threads: 1,
            timeout: None,
            ..SolverOptions::default()
        },
    );
    assert_ne!(sub_no_deep.status, AnalysisStatus::Solved);

    let (sub_deep, sub_rec) = solve_bytes(
        &sub_enc,
        SolverOptions {
            deep: true,
            threads: 1,
            timeout: None,
            ..SolverOptions::default()
        },
    );
    assert_eq!(
        sub_deep.status,
        AnalysisStatus::Solved,
        "sub_deep status={:?} results={:?} warnings={:?}",
        sub_deep.status,
        sub_deep.results,
        sub_deep.warnings
    );
    assert_eq!(sub_rec, sub_plain);
    assert_eq!(sub_deep.results[0].chain[0].op, "substitution");
}

#[test]
fn t23_non_latin_script_acceptance_and_b64_utf16_cjk_rejection() {
    let samples = [
        (
            "Tamil",
            "தமிழ் மொழியில் எழுதப்பட்ட இந்த சோதனை வாக்கியம் சரியான குறியீட்டு அமைப்பை உறுதி செய்கிறது.",
        ),
        (
            "Devanagari",
            "हिन्दी भाषा में लिखा गया यह परीक्षण वाक्य सही अक्षर संरचना और पठनीयता की पुष्टि करता है।",
        ),
        (
            "Cyrillic",
            "Этот тестовый текст на русском языке проверяет корректное распознавание кириллицы без ложных срабатываний.",
        ),
        (
            "Arabic",
            "هذا النص العربي التجريبي يتحقق من سلامة ترميز الحروف العربية وتمييزها عن الضوضاء العشوائية.",
        ),
        (
            "Han/Kana",
            "この日本語のテスト文は、漢字と仮名の自然な混在と句読点の構造を正しく認識することを確認します。",
        ),
    ];

    let cfg = CalibratedConfig::default();
    for (script_name, text) in samples {
        let eval = evaluate_text(text.as_bytes(), &[], false);
        assert!(
            matches!(eval.kind, TextKind::NonLatinScript { .. }),
            "{script_name} got {:?}",
            eval.kind
        );
        let term = score_terminal_with_langs(text.as_bytes(), None, true, &cfg, &[]);
        assert!(
            term.total >= 0.70,
            "{script_name} terminal score too low: {} ({:?})",
            term.total,
            term.text_reason
        );

        // Layered base64 -> utf16le on non-Latin UTF-8 recovers original text cleanly.
        let utf16 = run_op("utf16le", Direction::Encode, None, text.as_bytes());
        let b64 = run_op("base64", Direction::Encode, None, &utf16);
        let (out, rec) = solve_bytes(
            &b64,
            SolverOptions {
                threads: 1,
                timeout: None,
                ..SolverOptions::default()
            },
        );
        assert_eq!(
            out.status,
            AnalysisStatus::Solved,
            "failed solving base64(utf16le({script_name})): status={:?} results={:?} warnings={:?}",
            out.status,
            out.results,
            out.warnings
        );
        assert_eq!(rec, text.as_bytes());
    }

    // Random Base64 characters reinterpreted as UTF-16LE/BE fall into U+2B2B..U+7A7A Han/Ext-A/Yijing
    // and MUST be rejected both by `evaluate_text` and by `solve_auto`!
    let fake_b64 = b"K3x9Q2pL8mR5vT1wY7zB4nM6sD0fG2hJ4kL6pQ8rS0tU2vW4xY6zA8bC0dE2fG4=";
    let mut fake_utf16le = Vec::new();
    for pair in fake_b64.as_chunks::<2>().0 {
        let cp = u16::from_le_bytes([pair[0], pair[1]]);
        if let Some(ch) = char::from_u32(u32::from(cp)) {
            let mut tmp = [0u8; 4];
            fake_utf16le.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
        }
    }
    let fake_term = score_terminal_with_langs(&fake_utf16le, None, true, &cfg, &[]);
    assert!(
        fake_term.s_det < 0.70,
        "Base64->UTF-16 CJK artifact escaped rejection: s_det={} ({:?})",
        fake_term.s_det,
        fake_term.text_reason
    );

    let (fake_auto, _) = solve_bytes(
        fake_b64,
        SolverOptions {
            threads: 1,
            timeout: None,
            ..SolverOptions::default()
        },
    );
    assert_ne!(fake_auto.status, AnalysisStatus::Solved);
}

#[test]
#[cfg(feature = "lang-packs")]
fn t31_non_english_latin_language_profiles() {
    let lang_samples = [
        ("es", "El análisis automático de archivos permite detectar mensajes ocultos en español sin falsos positivos ni errores de codificación."),
        ("fr", "L'analyse automatique des données permet de reconnaître les textes français avec une grande précision et sans ambiguïté."),
        ("de", "Die automatische Analyse von Dateien erkennt deutsche Texte zuverlässig durch charakteristische Buchstaben und Wörter."),
        ("pt", "A análise automática de mensagens identifica textos em português com precisão usando perfis estatísticos calibrados."),
        ("it", "L'analisi automatica dei dati riconosce i testi in lingua italiana con elevata precisione e senza falsi positivi."),
        ("tr", "Otomatik veri analizi, Türkçe metinleri doğru dil profilleriyle güvenilir biçimde tespit eder ve çözer."),
        ("pl", "Automatyczna analiza danych rozpoznaje polskie teksty na podstawie charakterystycznych liter oraz częstotliwości wyrazów."),
        ("nl", "Automatische gegevensanalyse herkent Nederlandse teksten betrouwbaar op basis van letterfrequenties en normale woordstructuur."),
    ];

    for (code, text) in lang_samples {
        assert!(AVAILABLE_LANG_CODES.contains(&code));
        let sampled = SampledInput::from_bytes(text.as_bytes());
        let report =
            analyze_sampled_with_langs(&sampled, &CalibratedConfig::default(), &[code.to_owned()]);
        assert_eq!(
            report.terminal.language,
            Some(code),
            "expected lang {code}, got {:?}",
            report.terminal.language
        );
        assert!(report.terminal.total >= 0.70);

        // Layered caesar + base64 on non-English Latin with `--lang <code>` solves cleanly.
        let caesar = run_op(
            "caesar",
            Direction::Encode,
            Some("shift=9"),
            text.as_bytes(),
        );
        let b64 = run_op("base64", Direction::Encode, None, &caesar);
        let (out, rec) = solve_bytes(
            &b64,
            SolverOptions {
                langs: vec![code.to_owned()],
                threads: 1,
                timeout: None,
                ..SolverOptions::default()
            },
        );
        assert_eq!(out.status, AnalysisStatus::Solved, "lang={code}");
        assert_eq!(rec, text.as_bytes());
    }
}

#[test]
fn t31_unknown_latin_guard() {
    // Pronounceable Latin text in an unsupported language (e.g. Finnish) with `--lang unknown`
    // is reported as `UnknownLatin` (`s_det >= 0.60`), while uniform gibberish letters are rejected.
    let finnish = "Tämä suomenkielinen testilause sisältää tavallisia sanoja, vokaaleja ja välimerkkejä ilman satunnaista kohinaa.";
    let unk_eval = evaluate_text(finnish.as_bytes(), &["unknown".to_owned()], false);
    assert_eq!(unk_eval.kind, TextKind::UnknownLatin);
    assert!(unk_eval.det_score >= 0.60);

    let gibberish =
        b"xkqzmw vbtjrh plfngd cswyvk btrqzx mnhjkp fdlwvc qrstyz xkqzmw vbtjrh plfngd cswyvk.";
    let gib_eval = evaluate_text(gibberish, &["unknown".to_owned()], false);
    assert_eq!(gib_eval.kind, TextKind::None);
}

#[test]
fn fernet_round_trip_tamper_rejection_and_memory_guardrail() {
    let key_b64 = generate_key_base64().unwrap();
    let key = parse_key(&key_b64).unwrap();
    let payload = b"secret-fernet-payload-phase-0.2";

    let mut token = Vec::new();
    encrypt_stream(&key, &payload[..], &mut token, 1024 * 1024).unwrap();
    assert!(token.starts_with(b"gAAAAAB"));

    // Hex form of same 32-byte key must decrypt equivalently.
    let hex_key: String = key.expose().iter().map(|b| format!("{b:02x}")).collect();
    let parsed_hex = parse_key(&hex_key).unwrap();
    let mut recovered = Vec::new();
    decrypt_stream(&parsed_hex, &token[..], &mut recovered, 1024 * 1024).unwrap();
    assert_eq!(recovered, payload);

    // Structural inspection & auto CryptoWall detection (exit 5 / EncryptedKind::Fernet).
    let inspected = inspect_prefix(&token, token.len() as u64, true);
    let fmeta = inspected.fernet.expect("fernet metadata present");
    assert_eq!(fmeta.version, 0x80);
    assert!(fmeta.verified_decrypt_supported);

    let (auto_out, _) = solve_bytes(&token, SolverOptions::default());
    assert_eq!(auto_out.status, AnalysisStatus::CryptoWall);
    assert_eq!(auto_out.exit_code, 5);
    assert!(auto_out.warnings.iter().any(|w| w.contains("fernet")));

    let b64_fernet = run_op("base64", Direction::Encode, None, &token);
    let (layered_fernet, _) = solve_bytes(&b64_fernet, SolverOptions::default());
    assert_eq!(layered_fernet.status, AnalysisStatus::CryptoWall);
    assert_eq!(layered_fernet.exit_code, 5);
    assert_eq!(
        layered_fernet.results[0].encrypted,
        Some(EncryptedKind::Fernet)
    );

    // Flip 1 character inside Base64 MAC area -> constant-time AuthenticationFailed before writing output.
    let mut tampered = token.clone();
    let last_payload = tampered.len() - 4;
    tampered[last_payload] = if tampered[last_payload] == b'A' {
        b'B'
    } else {
        b'A'
    };
    let mut leaked = Vec::new();
    let err = decrypt_stream(&key, &tampered[..], &mut leaked, 1024 * 1024).unwrap_err();
    assert!(matches!(err, EntroxError::AuthenticationFailed));
    assert!(leaked.is_empty());

    // Memory guardrail triggers before unbounded allocation.
    let mut tiny_out = Vec::new();
    let guard_err = encrypt_stream(&key, &[b'A'; 512][..], &mut tiny_out, 128).unwrap_err();
    assert!(matches!(
        guard_err,
        EntroxError::Guardrail(Guardrail::MemoryBudget)
    ));
}

#[test]
fn formats_inspector_handles_openssl_jwt_jwe_pem_and_png_edge_cases() {
    // OpenSSL Salted__ raw & base64
    let mut raw_ossl = b"Salted__".to_vec();
    raw_ossl.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
    raw_ossl.extend_from_slice(&[0xAA; 16]);
    let raw_rep = inspect_prefix(&raw_ossl, raw_ossl.len() as u64, true);
    let raw_info = raw_rep.openssl.expect("openssl raw");
    assert_eq!(raw_info.encoding, "raw");
    assert_eq!(raw_info.salt_hex, "1122334455667788");
    assert!(!raw_info.verified_decrypt_supported);

    let b64_ossl = STANDARD.encode(&raw_ossl);
    let b64_rep = inspect_prefix(b64_ossl.as_bytes(), b64_ossl.len() as u64, true);
    assert_eq!(b64_rep.openssl.expect("openssl b64").encoding, "base64");

    // JWT with alg=none warning
    let hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
    let clm = URL_SAFE_NO_PAD.encode(br#"{"sub":"alice"}"#);
    let jwt_str = format!("{hdr}.{clm}.");
    let jwt_rep = inspect_prefix(jwt_str.as_bytes(), jwt_str.len() as u64, true);
    let jwt = jwt_rep.jwt.expect("jwt");
    assert_eq!(jwt.kind, "jws");
    assert_eq!(jwt.alg.as_deref(), Some("none"));
    assert!(!jwt.warnings.is_empty());

    // Encrypted PEM block
    let pem = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\nYWJjZGVmZ2hpamtsbW5vcA==\n-----END RSA PRIVATE KEY-----\n";
    let pem_rep = inspect_prefix(pem.as_bytes(), pem.len() as u64, true);
    assert_eq!(pem_rep.pem_blocks.len(), 1);
    assert!(pem_rep.pem_blocks[0].encrypted);
    assert!(pem_rep.pem_blocks[0].base64_valid);

    // PNG with IHDR + IEND + 5 trailing bytes
    let mut png = Vec::new();
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    png.extend_from_slice(&13u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&64u32.to_be_bytes());
    ihdr[4..8].copy_from_slice(&32u32.to_be_bytes());
    png.extend_from_slice(&ihdr);
    png.extend_from_slice(&[0u8; 4]);
    png.extend_from_slice(&0u32.to_be_bytes());
    png.extend_from_slice(b"IEND");
    png.extend_from_slice(&[0u8; 4]);
    png.extend_from_slice(b"EXTRA");
    let png_rep = inspect_prefix(&png, png.len() as u64, true);
    let png_info = png_rep.png.expect("png");
    assert_eq!(png_info.width, Some(64));
    assert_eq!(png_info.height, Some(32));
    assert!(png_info.has_iend);
    assert_eq!(png_info.trailing_bytes, 5);
}

#[test]
fn scanner_extracts_jwt_flags_pem_fernet_hashes_and_peels_embedded_blobs() {
    let fernet_key = parse_key(&generate_key_base64().unwrap()).unwrap();
    let mut fernet_tok = Vec::new();
    encrypt_stream(
        &fernet_key,
        &b"token-secret"[..],
        &mut fernet_tok,
        1024 * 1024,
    )
    .unwrap();

    let hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let clm = URL_SAFE_NO_PAD.encode(br#"{"sub":"user-1"}"#);
    let jwt_str = format!("{hdr}.{clm}.c2lnbmF0dXJl");

    let inner_msg = b"This embedded message was Base64 encoded inside a noisy log line!";
    let inner_b64 = STANDARD.encode(inner_msg);
    let digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    let log_blob = format!(
        "2026-11-30 INFO Authorization: Bearer {jwt_str}\n\
         artifact=flag{{{inner_b64}}}\n\
         digest={digest}\n\
         tok={}\n\
         -----BEGIN PUBLIC KEY-----\n\
         MCowBQYDK2VwAyEAfW9rX0d3y6B2j3l4m5n6p7q8r9s0t1u2v3w4x5y6z78=\n\
         -----END PUBLIC KEY-----\n\
         note=\x1b[31mdanger\n",
        std::str::from_utf8(&fernet_tok).unwrap()
    );

    let report = scan_and_peel(log_blob.as_bytes(), &SolverOptions::default()).unwrap();
    assert!(!report.truncated);
    assert!(report.findings.iter().any(|f| f.kind == ScanTokenKind::Jwt));
    assert!(report
        .findings
        .iter()
        .any(|f| f.kind == ScanTokenKind::PemBlock));
    let fernet_finding = report
        .findings
        .iter()
        .find(|f| f.kind == ScanTokenKind::FernetToken)
        .unwrap();
    assert_eq!(
        &log_blob.as_bytes()[fernet_finding.offset..][..fernet_finding.length],
        fernet_tok
    );
    assert!(report
        .findings
        .iter()
        .any(|f| f.kind == ScanTokenKind::HashHex
            && f.details.as_deref() == Some("SHA-256/BLAKE3 hex")));

    let flag_finding = report
        .findings
        .iter()
        .find(|f| f.kind == ScanTokenKind::CtfFlag)
        .expect("ctf flag finding");
    assert_eq!(flag_finding.peeled_status, Some(AnalysisStatus::Solved));
    assert_eq!(flag_finding.peeled_results[0].chain[0].op, "base64");
    assert!(!report.findings.iter().any(|f| f.preview.contains('\x1b')));
}

#[test]
fn scanner_uses_source_byte_offsets_and_exposes_input_truncation() {
    let mut input = vec![0xff, b' '];
    let flag = b"flag{VGhpcyBpcyBhIHRlc3Q=}";
    input.extend_from_slice(flag);
    input.resize(4 * 1024 * 1024 + 1, b' ');
    let opts = SolverOptions {
        max_nodes: 1,
        timeout: None,
        ..SolverOptions::default()
    };
    let ledger = BudgetLedger::new(opts.max_memory_bytes, opts.max_nodes, opts.timeout);
    ledger.try_claim_node().unwrap();

    let mut sampled = SampledInput::from_bytes(&input);
    let report = scan_sampled_and_peel(&mut sampled, &opts, &ledger).unwrap();
    assert!(report.truncated);
    assert_eq!(report.scanned_bytes, 4 * 1024 * 1024);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].offset, 2);
    assert_eq!(report.findings[0].length, flag.len());
    assert!(report.findings[0].peeled_results.is_empty());
    assert_eq!(ledger.snapshot().nodes, 1);
}
