use aes_gcm::{
    aead::{AeadInOut, KeyInit},
    Aes256Gcm,
};
use chacha20poly1305::XChaCha20Poly1305;
use hkdf::Hkdf;
use sha2::Sha256;

use entrox_core::crypto::entx::{
    encrypt_stream, EntxCipher, EntxCredential, EntxEncryptOptions, EntxKdfSpec, ParsedEntxStream,
    DEFAULT_CHUNK_SIZE_EXP, ENTX_MAGIC_VERSION, HEADER_SIZE_V1, PREFIX_LEN_V1,
};
use entrox_core::crypto::DEFAULT_MAX_MEMORY_BYTES;
use entrox_core::error::Guardrail;
use entrox_core::secret::SecretBytes;
use entrox_core::EntroxError;

fn secret(bytes: &[u8]) -> SecretBytes {
    let mut s = SecretBytes::with_len(bytes.len());
    s.expose_mut().copy_from_slice(bytes);
    s
}

#[test]
fn t06_entx_round_trip_chunk_boundaries_ciphers_and_credentials() {
    let c_small: usize = 1 << 12; // 4096 bytes for exhaustive multi-chunk boundary tests
    let sizes = [
        0,
        1,
        c_small - 1,
        c_small,
        c_small + 1,
        2 * c_small,
        3 * c_small + 5,
    ];

    for cipher in [EntxCipher::XChaCha20Poly1305, EntxCipher::Aes256Gcm] {
        for armor in [false, true] {
            for &len in &sizes {
                let payload: Vec<u8> = (0..len).map(|i| ((i * 131 + 17) & 0xff) as u8).collect();
                let cred = EntxCredential::RawKey(secret(&[0xA5u8; 32]));
                let mut ct = Vec::new();
                encrypt_stream(
                    &EntxEncryptOptions {
                        cipher,
                        kdf: EntxKdfSpec::RawKey,
                        chunk_size_exp: 12,
                        armor,
                        ..EntxEncryptOptions::default()
                    },
                    &cred,
                    &payload[..],
                    &mut ct,
                )
                .unwrap();
                let parsed =
                    ParsedEntxStream::read(&ct[..], DEFAULT_MAX_MEMORY_BYTES, false).unwrap();
                assert!(parsed.requires_raw_key());
                let mut pt = Vec::new();
                parsed.decrypt_into(&cred, &mut pt).unwrap();
                assert_eq!(
                    pt, payload,
                    "mismatch for cipher={cipher:?} armor={armor} len={len}"
                );
            }
        }
    }

    // Exercise default chunk size C = 64 KiB boundary (`C`, `C + 1`).
    for len in [65_536usize, 65_537] {
        let payload = vec![0x3Cu8; len];
        let cred = EntxCredential::Passphrase(secret(b"strong-passphrase"));
        let mut ct = Vec::new();
        encrypt_stream(
            &EntxEncryptOptions {
                cipher: EntxCipher::XChaCha20Poly1305,
                kdf: EntxKdfSpec::Argon2id {
                    mem_kib: 19 * 1024,
                    iterations: 2,
                    parallelism: 1,
                },
                chunk_size_exp: DEFAULT_CHUNK_SIZE_EXP,
                armor: false,
                ..EntxEncryptOptions::default()
            },
            &cred,
            &payload[..],
            &mut ct,
        )
        .unwrap();
        let parsed = ParsedEntxStream::read(&ct[..], DEFAULT_MAX_MEMORY_BYTES, false).unwrap();
        assert!(!parsed.requires_raw_key());
        let mut pt = Vec::new();
        parsed.decrypt_into(&cred, &mut pt).unwrap();
        assert_eq!(pt, payload);
    }

    // Exercise Scrypt and PBKDF2-SHA256 KDF profiles cleanly.
    for kdf in [
        EntxKdfSpec::Scrypt {
            log2_n: 14,
            r: 8,
            p: 1,
        },
        EntxKdfSpec::Pbkdf2Sha256 {
            iterations: 600_000,
        },
    ] {
        let cred = EntxCredential::Passphrase(secret(b"kdf-vector-test"));
        let mut ct = Vec::new();
        encrypt_stream(
            &EntxEncryptOptions {
                cipher: EntxCipher::Aes256Gcm,
                kdf,
                chunk_size_exp: 12,
                armor: true,
                ..EntxEncryptOptions::default()
            },
            &cred,
            &b"kdf interoperability"[..],
            &mut ct,
        )
        .unwrap();
        let parsed = ParsedEntxStream::read(&ct[..], DEFAULT_MAX_MEMORY_BYTES, false).unwrap();
        let mut pt = Vec::new();
        parsed.decrypt_into(&cred, &mut pt).unwrap();
        assert_eq!(pt, b"kdf interoperability");
    }
}

#[test]
fn t07_to_t13_header_tamper_truncation_trailing_bounds_and_canonical_final_chunk() {
    let cred = EntxCredential::RawKey(secret(&[0x55u8; 32]));
    let mut base = Vec::new();
    // 2 chunks (chunk_size = 4096, payload = 5000 bytes).
    let payload = vec![0x7Eu8; 5000];
    encrypt_stream(
        &EntxEncryptOptions {
            cipher: EntxCipher::XChaCha20Poly1305,
            kdf: EntxKdfSpec::RawKey,
            chunk_size_exp: 12,
            armor: false,
            ..EntxEncryptOptions::default()
        },
        &cred,
        &payload[..],
        &mut base,
    )
    .unwrap();

    // T-07: Mutating any byte in header, key_commit, or ciphertext fails with exit 3.
    let tamper_err = {
        let mut bad = base.clone();
        bad[HEADER_SIZE_V1 + 10] ^= 0x01;
        let parsed = ParsedEntxStream::read(&bad[..], DEFAULT_MAX_MEMORY_BYTES, false).unwrap();
        parsed.decrypt_into(&cred, Vec::new()).unwrap_err()
    };
    assert_eq!(tamper_err.exit_code(), 3);

    for pos in [
        0,
        4,
        5,
        6,
        7,
        19,
        25,
        45,
        70,
        101,
        HEADER_SIZE_V1,
        base.len() - 1,
    ] {
        let mut bad = base.clone();
        bad[pos] ^= 0x80;
        let err = match ParsedEntxStream::read(&bad[..], DEFAULT_MAX_MEMORY_BYTES, false) {
            Ok(parsed) => parsed.decrypt_into(&cred, Vec::new()).unwrap_err(),
            Err(e) => e,
        };
        assert_eq!(
            err.exit_code(),
            3,
            "mutation at {pos} did not return exit 3"
        );
        assert_eq!(err.to_string(), tamper_err.to_string());
    }

    // T-10: Wrong key/passphrase produces byte-identical exit 3 diagnostic.
    let wrong_cred = EntxCredential::RawKey(secret(&[0x56u8; 32]));
    let wrong_err = ParsedEntxStream::read(&base[..], DEFAULT_MAX_MEMORY_BYTES, false)
        .unwrap()
        .decrypt_into(&wrong_cred, Vec::new())
        .unwrap_err();
    assert_eq!(wrong_err.exit_code(), 3);
    assert_eq!(wrong_err.to_string(), tamper_err.to_string());

    // T-08: Truncate at chunk 0 boundary and mid-chunk and inside header -> exit 3.
    for cut in [
        50usize,
        HEADER_SIZE_V1,
        HEADER_SIZE_V1 + 4096 + 16, // exact chunk boundary after chunk 0
        HEADER_SIZE_V1 + 4096 + 16 + 10, // mid-chunk 1
        base.len() - 1,
    ] {
        let trunc = &base[..cut];
        let err = match ParsedEntxStream::read(trunc, DEFAULT_MAX_MEMORY_BYTES, false) {
            Ok(parsed) => parsed.decrypt_into(&cred, Vec::new()).unwrap_err(),
            Err(e) => e,
        };
        assert_eq!(
            err.exit_code(),
            3,
            "truncation at {cut} did not yield exit 3"
        );
    }

    // T-09: Append 1 byte after final chunk -> exit 3.
    let mut appended = base.clone();
    appended.push(0x00);
    let err = ParsedEntxStream::read(&appended[..], DEFAULT_MAX_MEMORY_BYTES, false)
        .unwrap()
        .decrypt_into(&cred, Vec::new())
        .unwrap_err();
    assert_eq!(err.exit_code(), 3);

    // T-11: Resource-cap-exceeding header params yield exit 6 with zero large allocation.
    for (kdf_id, p0, p1, p2) in [
        (1u8, u32::MAX, 3u32, 4u32), // Argon2id mem_kib = 2^32 - 1
        (1u8, 65_536, 21, 4),        // Argon2id iter > 20
        (1u8, 65_536, 3, 17),        // Argon2id par > 16
        (2u8, 21, 8, 1),             // Scrypt N = 2^21 > 512 MiB
        (2u8, 16, 1024, 16),         // Scrypt mem > 512 MiB
        (3u8, 10_000_001, 0, 0),     // PBKDF2 > 10M
    ] {
        let mut hdr = base[..HEADER_SIZE_V1].to_vec();
        hdr[6] = kdf_id;
        hdr[8..12].copy_from_slice(&p0.to_le_bytes());
        hdr[12..16].copy_from_slice(&p1.to_le_bytes());
        hdr[16..20].copy_from_slice(&p2.to_le_bytes());
        let err = ParsedEntxStream::read(&hdr[..], DEFAULT_MAX_MEMORY_BYTES, false)
            .err()
            .unwrap();
        assert!(matches!(err, EntroxError::Guardrail(Guardrail::KdfLimit)));
        assert_eq!(err.exit_code(), 6);
    }

    // T-12: Non-zero ext_len, invalid chunk_size_exp, unknown cipher/kdf, malformed KDF words -> exit 3.
    let mut bad_ext = base.clone();
    bad_ext[68..70].copy_from_slice(&1u16.to_le_bytes());
    assert_eq!(
        ParsedEntxStream::read(&bad_ext[..], DEFAULT_MAX_MEMORY_BYTES, false)
            .err()
            .unwrap()
            .exit_code(),
        3
    );
    for (offset, val) in [(5, 0u8), (5, 3), (6, 4), (7, 11), (7, 21)] {
        let mut bad = base.clone();
        bad[offset] = val;
        assert_eq!(
            ParsedEntxStream::read(&bad[..], DEFAULT_MAX_MEMORY_BYTES, false)
                .err()
                .unwrap()
                .exit_code(),
            3
        );
    }
    // Non-zero salt with kdf_id = 0x00 -> exit 3.
    let mut bad_raw_salt = base.clone();
    bad_raw_salt[20] = 1;
    assert_eq!(
        ParsedEntxStream::read(&bad_raw_salt[..], DEFAULT_MAX_MEMORY_BYTES, false)
            .err()
            .unwrap()
            .exit_code(),
        3
    );

    // T-13: Craft a syntactically valid AEAD stream with empty trailing final chunk at idx=1 and verify rejection.
    let mut non_canonical = Vec::new();
    let master_key = [0x11u8; 32];
    let file_nonce = [0x22u8; 32];
    let mut header = [0u8; HEADER_SIZE_V1];
    header[0..5].copy_from_slice(&ENTX_MAGIC_VERSION);
    header[5] = 1; // XChaCha20-Poly1305
    header[6] = 0; // RawKey
    header[7] = 12; // 4096 bytes
    header[36..68].copy_from_slice(&file_nonce);
    let header_hash = *blake3::hash(&header[..PREFIX_LEN_V1]).as_bytes();
    let hk = Hkdf::<Sha256>::new(Some(&file_nonce), &master_key);
    let mut file_key = [0u8; 32];
    let mut commit = [0u8; 32];
    hk.expand_multi_info(&[b"entrox-v1", &header_hash], &mut file_key)
        .unwrap();
    hk.expand_multi_info(&[b"entrox-v1-commit", &header_hash], &mut commit)
        .unwrap();
    header[70..102].copy_from_slice(&commit);
    non_canonical.extend_from_slice(&header);

    let cipher = XChaCha20Poly1305::new((&file_key).into());
    let mut c0 = vec![0xABu8; 4096];
    let mut n0 = [0u8; 24];
    n0[23] = 0; // idx=0, is_final=0
    cipher
        .encrypt_in_place(&n0.into(), &header_hash, &mut c0)
        .unwrap();
    non_canonical.extend_from_slice(&c0);

    let mut c1 = Vec::new(); // EMPTY trailing chunk with idx=1, is_final=1
    let mut n1 = [0u8; 24];
    n1[19..23].copy_from_slice(&1u32.to_be_bytes());
    n1[23] = 1;
    cipher.encrypt_in_place(&n1.into(), b"", &mut c1).unwrap();
    non_canonical.extend_from_slice(&c1);

    let err = ParsedEntxStream::read(&non_canonical[..], DEFAULT_MAX_MEMORY_BYTES, false)
        .unwrap()
        .decrypt_into(&EntxCredential::RawKey(secret(&master_key)), Vec::new())
        .unwrap_err();
    assert_eq!(err.exit_code(), 3);
}

#[test]
fn entx_armor_strict_crlf_and_no_trailing_bytes() {
    let cred = EntxCredential::RawKey(secret(&[0x77u8; 32]));
    let mut armored = Vec::new();
    encrypt_stream(
        &EntxEncryptOptions {
            cipher: EntxCipher::Aes256Gcm,
            kdf: EntxKdfSpec::RawKey,
            chunk_size_exp: 12,
            armor: true,
            ..EntxEncryptOptions::default()
        },
        &cred,
        &b"armor payload test"[..],
        &mut armored,
    )
    .unwrap();
    let text = String::from_utf8(armored).unwrap();
    assert!(text.starts_with("-----BEGIN ENTROX ENCRYPTED FILE-----\n"));
    assert!(text.ends_with("-----END ENTROX ENCRYPTED FILE-----\n"));

    // CRLF variant and missing final LF both succeed.
    let crlf = text.replace('\n', "\r\n");
    let parsed_crlf =
        ParsedEntxStream::read(crlf.as_bytes(), DEFAULT_MAX_MEMORY_BYTES, false).unwrap();
    let mut out = Vec::new();
    parsed_crlf.decrypt_into(&cred, &mut out).unwrap();
    assert_eq!(out, b"armor payload test");

    let no_eof_nl = text.trim_end_matches('\n');
    let parsed_no_nl =
        ParsedEntxStream::read(no_eof_nl.as_bytes(), DEFAULT_MAX_MEMORY_BYTES, false).unwrap();
    out.clear();
    parsed_no_nl.decrypt_into(&cred, &mut out).unwrap();
    assert_eq!(out, b"armor payload test");

    // Trailing newline, leading whitespace, or extra text after END fail with exit 3.
    for bad in [
        format!("\n{text}"),
        format!("{text}\n"),
        format!("{text}extra"),
    ] {
        let res = ParsedEntxStream::read(bad.as_bytes(), DEFAULT_MAX_MEMORY_BYTES, false)
            .and_then(|p| p.decrypt_into(&cred, Vec::new()));
        assert_eq!(res.unwrap_err().exit_code(), 3);
    }

    // Verify independent AES-256-GCM vector builds byte-identical ENTX output decodable by ParsedEntxStream.
    let nonce = [0x99u8; 32];
    let key = [0x33u8; 32];
    let mut hdr = [0u8; HEADER_SIZE_V1];
    hdr[0..5].copy_from_slice(&ENTX_MAGIC_VERSION);
    hdr[5] = 2;
    hdr[6] = 0;
    hdr[7] = 16;
    hdr[36..68].copy_from_slice(&nonce);
    let hhash = *blake3::hash(&hdr[..PREFIX_LEN_V1]).as_bytes();
    let hk = Hkdf::<Sha256>::new(Some(&nonce), &key);
    let mut fk = [0u8; 32];
    let mut cm = [0u8; 32];
    hk.expand_multi_info(&[b"entrox-v1", &hhash], &mut fk)
        .unwrap();
    hk.expand_multi_info(&[b"entrox-v1-commit", &hhash], &mut cm)
        .unwrap();
    hdr[70..102].copy_from_slice(&cm);
    let mut ct = hdr.to_vec();
    let mut chunk = b"independent-aes-gcm".to_vec();
    let mut aes_nonce = [0u8; 12];
    aes_nonce[11] = 1;
    Aes256Gcm::new((&fk).into())
        .encrypt_in_place(&aes_nonce.into(), &hhash, &mut chunk)
        .unwrap();
    ct.extend_from_slice(&chunk);
    let mut pt = Vec::new();
    ParsedEntxStream::read(&ct[..], DEFAULT_MAX_MEMORY_BYTES, false)
        .unwrap()
        .decrypt_into(&EntxCredential::RawKey(secret(&key)), &mut pt)
        .unwrap();
    assert_eq!(pt, b"independent-aes-gcm");
}

#[test]
fn t27_primitive_known_answer_vectors() {
    use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
    use chacha20poly1305::{aead::Payload, ChaCha20Poly1305};
    use pbkdf2::pbkdf2_hmac_array;
    use scrypt::{scrypt, Params as ScryptParams};
    use x25519_dalek::x25519;

    fn hex_decode(text: &str) -> Vec<u8> {
        let clean: String = text.chars().filter(|ch| !ch.is_whitespace()).collect();
        let (chunks, remainder) = clean.as_bytes().as_chunks::<2>();
        assert!(remainder.is_empty());
        chunks
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    // RFC 8439 Section 2.8.2 ChaCha20-Poly1305 & draft-irtf-cfrg-xchacha Appendix A.1 XChaCha20-Poly1305
    let key: [u8; 32] =
        hex_decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
            .try_into()
            .unwrap();
    let aad = hex_decode("50515253c0c1c2c3c4c5c6c7");
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

    let chacha_nonce: [u8; 12] = hex_decode("070000004041424344454647").try_into().unwrap();
    let mut expected_chacha = hex_decode(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
         3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
         92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
         3ff4def08e4b7a9de576d26586cec64b6116",
    );
    expected_chacha.extend_from_slice(&hex_decode("1ae10b594f09e26a7e902ecbd0600691"));
    assert_eq!(
        aes_gcm::aead::Aead::encrypt(
            &ChaCha20Poly1305::new((&key).into()),
            &chacha_nonce.into(),
            Payload { msg: pt, aad: &aad },
        )
        .unwrap(),
        expected_chacha
    );

    let xchacha_nonce: [u8; 24] = hex_decode("404142434445464748494a4b4c4d4e4f5051525354555657")
        .try_into()
        .unwrap();
    let mut expected_xchacha = hex_decode(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
         731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
         2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
         21f9664c97637da9768812f615c68b13b52e",
    );
    expected_xchacha.extend_from_slice(&hex_decode("c0875924c1c7987947deafd8780acf49"));
    assert_eq!(
        aes_gcm::aead::Aead::encrypt(
            &XChaCha20Poly1305::new((&key).into()),
            &xchacha_nonce.into(),
            Payload { msg: pt, aad: &aad },
        )
        .unwrap(),
        expected_xchacha
    );

    // NIST CAVS gcmEncryptExtIV256.rsp first vector
    let aes_key: [u8; 32] =
        hex_decode("b52c505a37d78eda5dd34f20c22540ea1b58963cf8e5bf8ffa85f9f2492505b4")
            .try_into()
            .unwrap();
    let aes_nonce: [u8; 12] = hex_decode("516c33929df5a3284ff463d7").try_into().unwrap();
    assert_eq!(
        aes_gcm::aead::Aead::encrypt(
            &Aes256Gcm::new((&aes_key).into()),
            &aes_nonce.into(),
            b"".as_ref(),
        )
        .unwrap(),
        hex_decode("bdc1ac884d332457a1d2664f168c76f0")
    );

    // draft-irtf-cfrg-argon2 / RFC 9106 Argon2id v0x13 KAT
    let argon_params = ParamsBuilder::new()
        .m_cost(32)
        .t_cost(3)
        .p_cost(4)
        .data(AssociatedData::new(&[0x04; 12]).unwrap())
        .build()
        .unwrap();
    let mut argon_out = [0u8; 32];
    Argon2::new_with_secret(
        &[0x03; 8],
        Algorithm::Argon2id,
        Version::V0x13,
        argon_params,
    )
    .unwrap()
    .hash_password_into(&[0x01; 32], &[0x02; 16], &mut argon_out)
    .unwrap();
    assert_eq!(
        argon_out.as_slice(),
        hex_decode("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
    );

    // RFC 7914 scrypt KAT ("", "", N=16, r=1, p=1)
    let mut scrypt_out = [0u8; 64];
    scrypt(
        b"",
        b"",
        &ScryptParams::new(4, 1, 1).unwrap(),
        &mut scrypt_out,
    )
    .unwrap();
    assert_eq!(
        scrypt_out.as_slice(),
        hex_decode(
            "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442\
             fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"
        )
    );

    // PBKDF2-HMAC-SHA256 KAT ("password", "salt", 4096)
    assert_eq!(
        pbkdf2_hmac_array::<Sha256, 32>(b"password", b"salt", 4096).as_slice(),
        hex_decode("c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a")
    );

    // RFC 5869 Case 1 HKDF-SHA256
    let (prk, hk) =
        Hkdf::<Sha256>::extract(Some(&hex_decode("000102030405060708090a0b0c")), &[0x0b; 22]);
    let mut okm = [0u8; 42];
    hk.expand(&hex_decode("f0f1f2f3f4f5f6f7f8f9"), &mut okm)
        .unwrap();
    assert_eq!(
        prk.as_slice(),
        hex_decode("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
    );
    assert_eq!(
        okm.as_slice(),
        hex_decode(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        )
    );

    // RFC 7748 X25519 Test Vector 1
    let scalar: [u8; 32] =
        hex_decode("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
            .try_into()
            .unwrap();
    let u_coord: [u8; 32] =
        hex_decode("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
            .try_into()
            .unwrap();
    assert_eq!(
        x25519(scalar, u_coord).as_slice(),
        hex_decode("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
    );
}
