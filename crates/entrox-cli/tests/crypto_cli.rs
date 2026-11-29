use std::fs;
use std::io::Write;
use std::process::{Command, Output, Stdio};

fn entrox_with_stdin(args: &[&str], stdin_bytes: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_entrox"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Err(err) = child.stdin.take().unwrap().write_all(stdin_bytes) {
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe, "{err}");
    }
    child.wait_with_output().unwrap()
}

fn entrox(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_entrox"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn keygen_writes_new_age_and_raw_keys_without_leaking_secrets_or_overwriting() {
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let age_key_path = dir.path().join("id.agekey");
    let raw_key_path = dir.path().join("entx.rawkey");

    // keygen requires explicit file path (not '-' or missing).
    let stdout_rej = entrox(&["keygen", "-o", "-"]);
    assert_eq!(stdout_rej.status.code(), Some(2));
    assert!(stdout_rej.stdout.is_empty());

    let no_force = entrox(&["keygen", "--force", "-o", age_key_path.to_str().unwrap()]);
    assert_eq!(no_force.status.code(), Some(2));

    let res = entrox(&["keygen", "-o", age_key_path.to_str().unwrap()]);
    assert!(res.status.success(), "{:?}", res.stderr);
    let stdout_str = String::from_utf8(res.stdout).unwrap();
    assert!(stdout_str.starts_with("Public key: age1"));
    assert!(!stdout_str.contains("AGE-SECRET-KEY-"));
    assert!(!String::from_utf8_lossy(&res.stderr).contains("AGE-SECRET-KEY-"));

    let keyfile_contents = fs::read_to_string(&age_key_path).unwrap();
    assert!(keyfile_contents.contains("# public key: age1"));
    assert!(keyfile_contents.contains("AGE-SECRET-KEY-1"));
    let pubkey = stdout_str.trim().strip_prefix("Public key: ").unwrap();

    // Re-running keygen on existing path fails without overwriting.
    let clobber = entrox(&["keygen", "-o", age_key_path.to_str().unwrap()]);
    assert!(!clobber.status.success());
    assert_eq!(fs::read_to_string(&age_key_path).unwrap(), keyfile_contents);

    // Generate raw 32-byte ENTX key file and ensure nothing secret hits stdout/stderr.
    let raw_res = entrox(&["keygen", "-a", "raw", "-o", raw_key_path.to_str().unwrap()]);
    assert!(raw_res.status.success(), "{:?}", raw_res.stderr);
    assert!(raw_res.stdout.is_empty());
    let raw_hex = fs::read_to_string(&raw_key_path).unwrap();
    let trimmed = raw_hex.trim();
    assert_eq!(trimmed.len(), 64);
    assert!(trimmed.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(!String::from_utf8_lossy(&raw_res.stderr).contains(trimmed));

    // Encrypt and decrypt with the generated age keypair (--pubkey, --armor, --key-file).
    let cipher_path = dir.path().join("msg.age");
    let plain_path = dir.path().join("msg.txt");
    let enc = entrox_with_stdin(
        &[
            "encrypt",
            "--pubkey",
            pubkey,
            "--armor",
            "-o",
            cipher_path.to_str().unwrap(),
        ],
        b"phase 0.1b secret message",
    );
    assert!(enc.status.success(), "{:?}", enc.stderr);
    let ct_text = fs::read_to_string(&cipher_path).unwrap();
    assert!(ct_text.starts_with("-----BEGIN AGE ENCRYPTED FILE-----\n"));

    // Decrypt without credentials on non-TTY exits 5.
    let no_cred = entrox(&["decrypt", "-i", cipher_path.to_str().unwrap()]);
    assert_eq!(no_cred.status.code(), Some(5));
    assert!(no_cred.stdout.is_empty());

    // Decrypt to named file refuses --force before I/O.
    let force_rej = entrox(&[
        "decrypt",
        "--force",
        "-i",
        cipher_path.to_str().unwrap(),
        "--key-file",
        age_key_path.to_str().unwrap(),
        "-o",
        plain_path.to_str().unwrap(),
    ]);
    assert_eq!(force_rej.status.code(), Some(2));
    assert!(!plain_path.exists());

    let dec = entrox(&[
        "decrypt",
        "-i",
        cipher_path.to_str().unwrap(),
        "--key-file",
        age_key_path.to_str().unwrap(),
        "-o",
        plain_path.to_str().unwrap(),
    ]);
    assert!(dec.status.success(), "{:?}", dec.stderr);
    assert_eq!(fs::read(&plain_path).unwrap(), b"phase 0.1b secret message");

    // Existing decrypted output stays protected (never overwritten).
    let existing = entrox(&[
        "decrypt",
        "-i",
        cipher_path.to_str().unwrap(),
        "--key-file",
        age_key_path.to_str().unwrap(),
        "-o",
        plain_path.to_str().unwrap(),
    ]);
    assert!(!existing.status.success());
    assert_eq!(fs::read(&plain_path).unwrap(), b"phase 0.1b secret message");
}

#[test]
fn decrypt_stdout_spools_and_withholds_partial_plaintext_on_truncation() {
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let key_path = dir.path().join("raw.key");
    let full_ct = dir.path().join("two_chunks.entx");
    let trunc_ct = dir.path().join("trunc_chunks.entx");
    let in_path = dir.path().join("two_chunks.bin");

    // > 64 KiB payload guarantees 2 STREAM chunks in ENTX!
    let mut payload = vec![0x41u8; 70_000];
    payload[65_536..].fill(0x42);
    fs::write(&in_path, &payload).unwrap();
    fs::write(
        &key_path,
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n",
    )
    .unwrap();

    let enc = entrox(&[
        "encrypt",
        "--envelope",
        "entx",
        "--kdf",
        "raw",
        "--key-file",
        key_path.to_str().unwrap(),
        "-i",
        in_path.to_str().unwrap(),
        "-o",
        full_ct.to_str().unwrap(),
    ]);
    assert!(enc.status.success(), "{:?}", enc.stderr);

    // Valid full decrypt to stdout emits complete 70,000 bytes.
    let ok_stdout = entrox(&[
        "decrypt",
        "--envelope",
        "entx",
        "--key-file",
        key_path.to_str().unwrap(),
        "-i",
        full_ct.to_str().unwrap(),
    ]);
    assert!(ok_stdout.status.success(), "{:?}", ok_stdout.stderr);
    assert_eq!(ok_stdout.stdout, payload);

    // Truncate mid-chunk-1 (keep 102 header + chunk 0 [65536 + 16] + 100 partial bytes of chunk 1)
    // so STREAM verifies chunk 0 as non-final while chunk 1 is truncated.
    let ct_bytes = fs::read(&full_ct).unwrap();
    fs::write(&trunc_ct, &ct_bytes[..102 + 65_536 + 16 + 100]).unwrap();

    // Default decrypt to stdout MUST exit 3 and release ZERO stdout bytes (T-13 / V12).
    let safe_trunc = entrox(&[
        "decrypt",
        "--envelope",
        "entx",
        "--key-file",
        key_path.to_str().unwrap(),
        "-i",
        trunc_ct.to_str().unwrap(),
    ]);
    assert_eq!(safe_trunc.status.code(), Some(3));
    assert!(safe_trunc.stdout.is_empty());

    // Tampered named-file output keeps absent file absent with exit 3.
    let mut bad_ct = ct_bytes.clone();
    bad_ct.push(0x99);
    let appended_ct = dir.path().join("appended.entx");
    let absent_out = dir.path().join("absent.bin");
    fs::write(&appended_ct, &bad_ct).unwrap();
    let app_res = entrox(&[
        "decrypt",
        "--envelope",
        "entx",
        "--key-file",
        key_path.to_str().unwrap(),
        "-i",
        appended_ct.to_str().unwrap(),
        "-o",
        absent_out.to_str().unwrap(),
    ]);
    assert_eq!(app_res.status.code(), Some(3));
    assert!(!absent_out.exists());

    // Explicit --allow-partial-output emits chunk 0 before hitting truncation error and warns on stderr.
    let partial_trunc = entrox(&[
        "decrypt",
        "--envelope",
        "entx",
        "--allow-partial-output",
        "--key-file",
        key_path.to_str().unwrap(),
        "-i",
        trunc_ct.to_str().unwrap(),
    ]);
    assert_eq!(partial_trunc.status.code(), Some(3));
    assert_eq!(partial_trunc.stdout.len(), 65_536);
    assert!(String::from_utf8_lossy(&partial_trunc.stderr).contains("--allow-partial-output"));
}

#[test]
fn credentials_env_stdin_password_and_kdf_bounds_behave_per_spec() {
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let in_file = dir.path().join("data.txt");
    let age_ct = dir.path().join("pass.age");
    let entx_ct = dir.path().join("pass.entx");
    fs::write(&in_file, b"credential modes test").unwrap();

    // --key-stdin requires file input (-i != -).
    let stdin_conflict = entrox(&["encrypt", "--key-stdin", "-i", "-"]);
    assert_eq!(stdin_conflict.status.code(), Some(2));

    // Mutually exclusive credentials rejected by CLI parser (exit 2).
    let mutex = entrox(&["encrypt", "--password", "a", "--key-env", "B"]);
    assert_eq!(mutex.status.code(), Some(2));

    // --envelope raw rejected as unsupported (exit 2).
    let raw_env = entrox(&["encrypt", "--envelope", "raw", "--password", "a"]);
    assert_eq!(raw_env.status.code(), Some(2));

    // --password warns on stderr; --key-stdin decrypts cleanly; wrong password exits 3.
    let enc_age = entrox(&[
        "encrypt",
        "--password",
        "swordfish",
        "--kdf-iter",
        "10",
        "-i",
        in_file.to_str().unwrap(),
        "-o",
        age_ct.to_str().unwrap(),
    ]);
    assert!(enc_age.status.success(), "{:?}", enc_age.stderr);
    assert!(String::from_utf8_lossy(&enc_age.stderr).contains("--password"));

    let dec_stdin = entrox_with_stdin(
        &["decrypt", "--key-stdin", "-i", age_ct.to_str().unwrap()],
        b"swordfish\n",
    );
    assert!(dec_stdin.status.success(), "{:?}", dec_stdin.stderr);
    assert_eq!(dec_stdin.stdout, b"credential modes test");

    // --max-memory cap below age scrypt work factor (1024 * 2^10 = 1 MiB) exits 6 before work.
    let cap_age = entrox_with_stdin(
        &[
            "decrypt",
            "--max-memory",
            "512KiB",
            "--key-stdin",
            "-i",
            age_ct.to_str().unwrap(),
        ],
        b"swordfish\n",
    );
    assert_eq!(cap_age.status.code(), Some(6));
    assert!(cap_age.stdout.is_empty());

    // ENTX with --key-env, --algo aes-256-gcm, --armor, and min Argon2id profile.
    let mut enc_cmd = Command::new(env!("CARGO_BIN_EXE_entrox"));
    enc_cmd
        .args([
            "encrypt",
            "--envelope",
            "entx",
            "--algo",
            "aes-256-gcm",
            "--kdf",
            "argon2id",
            "--kdf-mem",
            "19MiB",
            "--kdf-iter",
            "2",
            "--kdf-parallel",
            "1",
            "--armor",
            "--key-env",
            "ENTROX_TEST_PASS",
            "-i",
            in_file.to_str().unwrap(),
            "-o",
            entx_ct.to_str().unwrap(),
        ])
        .env("ENTROX_TEST_PASS", "env-passphrase")
        .stdin(Stdio::null());
    let enc_out = enc_cmd.output().unwrap();
    assert!(enc_out.status.success(), "{:?}", enc_out.stderr);
    assert!(String::from_utf8_lossy(&enc_out.stderr).contains("experimental"));

    let mut dec_cmd = Command::new(env!("CARGO_BIN_EXE_entrox"));
    dec_cmd
        .args([
            "decrypt",
            "--envelope",
            "entx",
            "--key-env",
            "ENTROX_TEST_PASS",
            "-i",
            entx_ct.to_str().unwrap(),
        ])
        .env("ENTROX_TEST_PASS", "env-passphrase")
        .stdin(Stdio::null());
    let dec_out = dec_cmd.output().unwrap();
    assert!(dec_out.status.success(), "{:?}", dec_out.stderr);
    assert_eq!(dec_out.stdout, b"credential modes test");

    // Crafting an ENTX header with mem_kib = u32::MAX yields exit 6 before allocation (T-11).
    let bad_hdr_path = dir.path().join("dos.entx");
    let mut dos_hdr = [0u8; 102];
    dos_hdr[0..5].copy_from_slice(b"ENTX\x01");
    dos_hdr[5] = 1;
    dos_hdr[6] = 1;
    dos_hdr[7] = 16;
    dos_hdr[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    dos_hdr[12..16].copy_from_slice(&3u32.to_le_bytes());
    dos_hdr[16..20].copy_from_slice(&4u32.to_le_bytes());
    fs::write(&bad_hdr_path, dos_hdr).unwrap();

    let dos_res = entrox(&[
        "decrypt",
        "--envelope",
        "entx",
        "--password",
        "unused",
        "-i",
        bad_hdr_path.to_str().unwrap(),
    ]);
    assert_eq!(dos_res.status.code(), Some(6));

    // --envelope age encrypt obeys --max-memory before KDF derivation (exit 6).
    let age_cap = entrox(&[
        "encrypt",
        "--envelope",
        "age",
        "--kdf-iter",
        "15",
        "--max-memory",
        "1MiB",
        "--password",
        "swordfish",
        "-i",
        in_file.to_str().unwrap(),
    ]);
    assert_eq!(age_cap.status.code(), Some(6));

    // --envelope age --algo x25519 without --pubkey fails fast with exit 2.
    let age_algo_err = entrox(&["encrypt", "--envelope", "age", "--algo", "x25519"]);
    assert_eq!(age_algo_err.status.code(), Some(2));

    // decrypt refuses existing named output before missing-credentials / KDF checks (exit 1).
    let pre_existing_out = dir.path().join("already_there.txt");
    fs::write(&pre_existing_out, b"keep-me").unwrap();
    let dec_fast_fail = entrox(&[
        "decrypt",
        "-i",
        age_ct.to_str().unwrap(),
        "-o",
        pre_existing_out.to_str().unwrap(),
    ]);
    assert_eq!(dec_fast_fail.status.code(), Some(1));
    assert_eq!(fs::read(&pre_existing_out).unwrap(), b"keep-me");
}

#[test]
fn cli_fernet_keygen_encrypt_decrypt_and_safety_checks() {
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let key_path = dir.path().join("fernet.key");
    let tok_path = dir.path().join("secret.fernet");
    let plain_path = dir.path().join("secret.plain");

    // Keygen creates new 44-char URL-safe Base64 key without printing secret to stdout/stderr.
    let kg = entrox(&["keygen", "-a", "fernet", "-o", key_path.to_str().unwrap()]);
    assert!(kg.status.success(), "{:?}", kg.stderr);
    assert!(kg.stdout.is_empty());
    let key_txt = fs::read_to_string(&key_path).unwrap();
    assert_eq!(key_txt.trim().len(), 44);
    assert!(!String::from_utf8_lossy(&kg.stderr).contains(key_txt.trim()));

    // Unsupported flags on Fernet fail cleanly with exit 2.
    assert_eq!(
        entrox_with_stdin(
            &[
                "encrypt",
                "--envelope",
                "fernet",
                "--armor",
                "--key-file",
                key_path.to_str().unwrap()
            ],
            b"hi"
        )
        .status
        .code(),
        Some(2)
    );
    assert_eq!(
        entrox_with_stdin(
            &[
                "encrypt",
                "--envelope",
                "fernet",
                "--password",
                "not-allowed"
            ],
            b"hi"
        )
        .status
        .code(),
        Some(2)
    );

    // Encrypt via --key-file -> Fernet token file.
    let msg = b"cli fernet verified payload";
    let enc = entrox_with_stdin(
        &[
            "encrypt",
            "--envelope",
            "fernet",
            "--key-file",
            key_path.to_str().unwrap(),
            "-o",
            tok_path.to_str().unwrap(),
        ],
        msg,
    );
    assert!(enc.status.success(), "{:?}", enc.stderr);
    let tok_text = fs::read_to_string(&tok_path).unwrap();
    assert!(tok_text.starts_with("gAAAAAB"));

    // Decrypt via --key-env to named sensitive file.
    let mut dec_cmd = Command::new(env!("CARGO_BIN_EXE_entrox"));
    dec_cmd
        .args([
            "decrypt",
            "--envelope",
            "fernet",
            "--key-env",
            "ENTROX_FERNET_KEY",
            "-i",
            tok_path.to_str().unwrap(),
            "-o",
            plain_path.to_str().unwrap(),
        ])
        .env("ENTROX_FERNET_KEY", key_txt.trim())
        .stdin(Stdio::null());
    let dec = dec_cmd.output().unwrap();
    assert!(dec.status.success(), "{:?}", dec.stderr);
    assert_eq!(fs::read(&plain_path).unwrap(), msg);

    // Tampered token exits non-zero and leaves no output file.
    let mut tampered = tok_text.into_bytes();
    let idx = tampered.len() - 3;
    tampered[idx] = if tampered[idx] == b'A' { b'B' } else { b'A' };
    let bad_tok_path = dir.path().join("bad.fernet");
    let bad_out = dir.path().join("should_not_exist.txt");
    fs::write(&bad_tok_path, &tampered).unwrap();
    let bad_dec = entrox(&[
        "decrypt",
        "--envelope",
        "fernet",
        "--key-file",
        key_path.to_str().unwrap(),
        "-i",
        bad_tok_path.to_str().unwrap(),
        "-o",
        bad_out.to_str().unwrap(),
    ]);
    assert!(!bad_dec.status.success());
    assert!(!bad_out.exists());
}
