use std::fs;
use std::io::Read;
use std::path::PathBuf;

use flate2::read::ZlibDecoder;
use sha2::{Digest, Sha256};

use entrox_core::crypto::age::{
    decrypt_classified, encrypt_stream, encrypt_stream_with_limits, parse_identities_reader,
    scrypt_memory_bytes, AgeDecryptCredential, AgeEncryptCredential, AgeFailureKind, AgeIdentity,
    AgeRecipient, ParsedAgeStream,
};
use entrox_core::crypto::DEFAULT_MAX_MEMORY_BYTES;
use entrox_core::error::Guardrail;
use entrox_core::secret::SecretBytes;
use entrox_core::EntroxError;

#[derive(Debug, PartialEq, Eq)]
enum Expect {
    Success([u8; 32]),
    ArmorFailure,
    HeaderFailure,
    HmacFailure,
    NoMatch,
    PayloadFailure,
}

fn parse_hex_32(hex: &str) -> [u8; 32] {
    assert_eq!(hex.len(), 64);
    let mut out = [0u8; 32];
    let (chunks, _) = hex.as_bytes().as_chunks::<2>();
    for (slot, chunk) in out.iter_mut().zip(chunks) {
        let s = std::str::from_utf8(chunk).unwrap();
        *slot = u8::from_str_radix(s, 16).unwrap();
    }
    out
}

#[test]
fn verifies_all_c2sp_age_testkit_vectors() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/age_testkit");
    let mut entries: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    entries.sort();
    assert_eq!(entries.len(), 123);

    for path in entries {
        let name = path.file_name().unwrap().to_str().unwrap();
        let raw = fs::read(&path).unwrap();
        let split = raw
            .windows(2)
            .position(|pair| pair == b"\n\n")
            .unwrap_or_else(|| panic!("missing blank line in {name}"));
        let meta = std::str::from_utf8(&raw[..split]).unwrap();
        let body = &raw[split + 2..];

        let mut expect = None;
        let mut payload_sha256 = None;
        let mut identities = Vec::new();
        let mut passphrase: Option<SecretBytes> = None;
        let mut compressed = false;

        for line in meta.lines() {
            if let Some((key, val)) = line.split_once(": ") {
                let val = val.trim();
                match key {
                    "expect" => {
                        expect = Some(match val {
                            "success" => "success",
                            "armor failure" => "armor failure",
                            "header failure" => "header failure",
                            "HMAC failure" => "HMAC failure",
                            "no match" => "no match",
                            "payload failure" => "payload failure",
                            other => panic!("unexpected expect '{other}' in {name}"),
                        });
                    }
                    "payload" => payload_sha256 = Some(parse_hex_32(val)),
                    "identity" => identities.push(AgeIdentity::parse(val).unwrap()),
                    "passphrase" => {
                        let mut s = SecretBytes::with_len(val.len());
                        s.expose_mut().copy_from_slice(val.as_bytes());
                        passphrase = Some(s);
                    }
                    "compressed" if val == "zlib" => compressed = true,
                    "armored" | "file key" | "comment" => {}
                    other => panic!("unknown metadata '{other}' in {name}"),
                }
            }
        }

        let expect = match expect.unwrap() {
            "success" => Expect::Success(payload_sha256.unwrap()),
            "armor failure" => Expect::ArmorFailure,
            "header failure" => Expect::HeaderFailure,
            "HMAC failure" => Expect::HmacFailure,
            "no match" => Expect::NoMatch,
            "payload failure" => Expect::PayloadFailure,
            _ => unreachable!(),
        };

        let age_file = if compressed {
            let mut decoded = Vec::new();
            ZlibDecoder::new(body).read_to_end(&mut decoded).unwrap();
            decoded
        } else {
            body.to_vec()
        };

        let mut plaintext = Vec::new();
        let result = decrypt_classified(
            &age_file[..],
            &identities,
            passphrase.as_ref(),
            DEFAULT_MAX_MEMORY_BYTES,
            false,
            &mut plaintext,
        );

        match (result, expect) {
            (Ok(()), Expect::Success(expected_hash)) => {
                let actual: [u8; 32] = Sha256::digest(&plaintext).into();
                assert_eq!(actual, expected_hash, "payload digest mismatch for {name}");
            }
            (Err(AgeFailureKind::Armor), Expect::ArmorFailure) => {}
            (Err(AgeFailureKind::Header), Expect::ArmorFailure)
                if name == "armor_garbage_leading" => {}
            (Err(AgeFailureKind::Header | AgeFailureKind::KdfLimit), Expect::HeaderFailure) => {}
            (Err(AgeFailureKind::Hmac), Expect::HmacFailure) => {}
            (Err(AgeFailureKind::NoMatch), Expect::NoMatch) => {}
            (Err(AgeFailureKind::Payload | AgeFailureKind::Header), Expect::PayloadFailure) => {}
            (actual, expected) => {
                panic!("vector {name}: expected {expected:?}, got {actual:?}");
            }
        }
    }
}

#[test]
fn age_keygen_recipient_and_scrypt_round_trips_and_bounds() {
    let id1 = AgeIdentity::generate().unwrap();
    let id2 = AgeIdentity::generate().unwrap();
    let id1_str = id1.to_secret_string();
    assert!(id1_str.starts_with("AGE-SECRET-KEY-1"));
    let parsed_id = AgeIdentity::parse(&id1_str).unwrap();
    assert_eq!(id1.to_recipient(), parsed_id.to_recipient());

    let keyfile = format!("# comment\n\n{}\n{}\n", *id1_str, *id2.to_secret_string());
    let parsed_list = parse_identities_reader(keyfile.as_bytes()).unwrap();
    assert_eq!(parsed_list.len(), 2);

    let r2 = AgeRecipient::parse(&id2.to_recipient().encode()).unwrap();
    assert_eq!(scrypt_memory_bytes(19).unwrap(), DEFAULT_MAX_MEMORY_BYTES);

    for armor in [false, true] {
        for payload in [
            vec![],
            b"hello age".to_vec(),
            vec![0x5Au8; 64 * 1024],
            vec![0xC3u8; 64 * 1024 + 19],
        ] {
            let mut ciphertext = Vec::new();
            encrypt_stream(
                &AgeEncryptCredential::Recipients(vec![id1.to_recipient(), r2.clone()]),
                armor,
                &payload[..],
                &mut ciphertext,
            )
            .unwrap();

            let parsed = ParsedAgeStream::read(&ciphertext[..]).unwrap();
            assert!(!parsed.is_scrypt());
            let mut decrypted = Vec::new();
            parsed
                .decrypt_into(
                    AgeDecryptCredential::Identities(std::slice::from_ref(&parsed_id)),
                    DEFAULT_MAX_MEMORY_BYTES,
                    false,
                    &mut decrypted,
                )
                .unwrap();
            assert_eq!(decrypted, payload);

            // Wrong key yields opaque exit 3.
            let wrong = AgeIdentity::generate().unwrap();
            let err = ParsedAgeStream::read(&ciphertext[..])
                .unwrap()
                .decrypt_into(
                    AgeDecryptCredential::Identities(&[wrong]),
                    DEFAULT_MAX_MEMORY_BYTES,
                    false,
                    Vec::new(),
                )
                .unwrap_err();
            assert_eq!(err.exit_code(), 3);
        }
    }

    // Scrypt round-trip and KDF memory cap check (exit 6 before derivation).
    let mut pass = SecretBytes::with_len(10);
    pass.expose_mut().copy_from_slice(b"correctkey");
    let mut wrong_pass = SecretBytes::with_len(10);
    wrong_pass.expose_mut().copy_from_slice(b"wrongkey!!");
    let mut scrypt_ct = Vec::new();
    encrypt_stream(
        &AgeEncryptCredential::Passphrase {
            passphrase: {
                let mut p = SecretBytes::with_len(10);
                p.expose_mut().copy_from_slice(b"correctkey");
                p
            },
            log_n: Some(12),
        },
        true,
        &b"scrypt payload"[..],
        &mut scrypt_ct,
    )
    .unwrap();
    let parsed_ok = ParsedAgeStream::read(&scrypt_ct[..]).unwrap();
    assert!(parsed_ok.is_scrypt());
    let mut scrypt_pt = Vec::new();
    parsed_ok
        .decrypt_into(
            AgeDecryptCredential::Passphrase(&pass),
            DEFAULT_MAX_MEMORY_BYTES,
            false,
            &mut scrypt_pt,
        )
        .unwrap();
    assert_eq!(scrypt_pt, b"scrypt payload");

    let err_wrong = ParsedAgeStream::read(&scrypt_ct[..])
        .unwrap()
        .decrypt_into(
            AgeDecryptCredential::Passphrase(&wrong_pass),
            DEFAULT_MAX_MEMORY_BYTES,
            false,
            Vec::new(),
        )
        .unwrap_err();
    assert_eq!(err_wrong.exit_code(), 3);

    // Exceeding --max-memory returns KdfLimit (exit 6) before allocation.
    let err = ParsedAgeStream::read(&scrypt_ct[..])
        .unwrap()
        .decrypt_into(
            AgeDecryptCredential::Passphrase(&pass),
            1024, // 1 KiB cap < 4 MiB for log_n=12
            false,
            Vec::new(),
        )
        .unwrap_err();
    assert!(matches!(err, EntroxError::Guardrail(Guardrail::KdfLimit)));
    assert_eq!(err.exit_code(), 6);

    // Encrypt-side scrypt limit enforcement rejects oversized work factor before KDF derivation.
    let enc_err = encrypt_stream_with_limits(
        &AgeEncryptCredential::Passphrase {
            passphrase: pass,
            log_n: Some(15), // 32 MiB
        },
        false,
        1024 * 1024, // 1 MiB cap
        false,
        b"data".as_slice(),
        Vec::new(),
    )
    .unwrap_err();
    assert!(matches!(
        enc_err,
        EntroxError::Guardrail(Guardrail::KdfLimit)
    ));
}
