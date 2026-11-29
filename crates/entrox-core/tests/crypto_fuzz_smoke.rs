use entrox_core::crypto::age::{
    encrypt_stream as age_encrypt, AgeDecryptCredential, AgeEncryptCredential, AgeIdentity,
    ParsedAgeStream,
};
use entrox_core::crypto::entx::{
    encrypt_stream as entx_encrypt, EntxCipher, EntxCredential, EntxEncryptOptions, EntxKdfSpec,
    ParsedEntxStream,
};
use entrox_core::crypto::fernet::{
    decrypt_stream as fernet_decrypt, encrypt_stream as fernet_encrypt,
};
use entrox_core::crypto::{fuzz_age, fuzz_entx, fuzz_fernet};
use entrox_core::formats::fuzz_inspect;
use entrox_core::secret::SecretBytes;

struct XorShift64(u64);

impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let v = self.next().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

fn secret(bytes: &[u8]) -> SecretBytes {
    let mut s = SecretBytes::with_len(bytes.len());
    s.expose_mut().copy_from_slice(bytes);
    s
}

fn fuzz_age_identity() -> AgeIdentity {
    let hrp = bech32::Hrp::parse("age-secret-key-").unwrap();
    let identity = bech32::encode_upper::<bech32::Bech32>(hrp, &[0x42; 32]).unwrap();
    AgeIdentity::parse(&identity).unwrap()
}

#[test]
fn checked_in_corpus_reaches_authenticated_decryption() {
    let plaintext = b"Entrox fuzz corpus round trip";
    let ids = [fuzz_age_identity()];
    for seed in [
        include_bytes!("../../../fuzz/seeds/age_decrypt/binary.age").as_slice(),
        include_bytes!("../../../fuzz/seeds/age_decrypt/armored.age").as_slice(),
    ] {
        let mut out = Vec::new();
        ParsedAgeStream::read(seed)
            .unwrap()
            .decrypt_into(
                AgeDecryptCredential::Identities(&ids),
                256 * 1024,
                false,
                &mut out,
            )
            .unwrap();
        assert_eq!(out, plaintext);
    }
    for seed in [
        include_bytes!("../../../fuzz/seeds/entx_decrypt/binary.entx").as_slice(),
        include_bytes!("../../../fuzz/seeds/entx_decrypt/armored.entx").as_slice(),
    ] {
        let mut out = Vec::new();
        ParsedEntxStream::read(seed, 256 * 1024, false)
            .unwrap()
            .decrypt_into(&EntxCredential::RawKey(secret(&[0xa5; 32])), &mut out)
            .unwrap();
        assert_eq!(out, plaintext);
    }
    let mut out = Vec::new();
    fernet_decrypt(
        &secret(&[0x3c; 32]),
        include_bytes!("../../../fuzz/seeds/fernet_decrypt/message.token").as_slice(),
        &mut out,
        256 * 1024,
    )
    .unwrap();
    assert_eq!(out, plaintext);
}

fn mutate_bytes(dst: &mut Vec<u8>, base: &[u8], prng: &mut XorShift64) {
    dst.clear();
    dst.extend_from_slice(base);
    let mutations = 1 + (prng.next() as usize % 6);
    for _ in 0..mutations {
        if !dst.is_empty() {
            let idx = prng.next() as usize % dst.len();
            dst[idx] ^= (prng.next() & 0xff) as u8;
        }
    }
}

#[test]
fn entx_and_age_fuzz_drivers_handle_arbitrary_and_mutated_inputs_without_panic() {
    let raw_cred = EntxCredential::RawKey(secret(&[0xA5u8; 32]));
    let pass_cred = EntxCredential::Passphrase(secret(b"fuzz-passphrase"));
    let age_id = fuzz_age_identity();
    let age_rec = age_id.to_recipient();

    let mut seeds = Vec::new();
    for cipher in [EntxCipher::XChaCha20Poly1305, EntxCipher::Aes256Gcm] {
        for armor in [false, true] {
            for payload in [&[][..], &b"seed"[..], &[0x3Cu8; 4097][..]] {
                let mut ct = Vec::new();
                entx_encrypt(
                    &EntxEncryptOptions {
                        cipher,
                        kdf: EntxKdfSpec::RawKey,
                        chunk_size_exp: 12,
                        armor,
                        ..EntxEncryptOptions::default()
                    },
                    &raw_cred,
                    payload,
                    &mut ct,
                )
                .unwrap();
                seeds.push(ct);
            }
        }
    }

    let mut pbkdf2_ct = Vec::new();
    entx_encrypt(
        &EntxEncryptOptions {
            cipher: EntxCipher::XChaCha20Poly1305,
            kdf: EntxKdfSpec::Pbkdf2Sha256 {
                iterations: 600_000,
            },
            chunk_size_exp: 12,
            armor: false,
            ..EntxEncryptOptions::default()
        },
        &pass_cred,
        &b"pbkdf2 seed"[..],
        &mut pbkdf2_ct,
    )
    .unwrap();
    seeds.push(pbkdf2_ct);

    let mut age_seeds = Vec::new();
    for armor in [false, true] {
        let mut ct = Vec::new();
        age_encrypt(
            &AgeEncryptCredential::Recipients(vec![age_rec.clone()]),
            armor,
            &b"age fuzz seed"[..],
            &mut ct,
        )
        .unwrap();
        age_seeds.push(ct);
    }
    age_seeds.push(age_id.to_secret_string().as_bytes().to_vec());

    // Prefix / boundary mutations & truncation on every seed.
    for seed in &seeds {
        fuzz_entx(seed);
        for &cut in &[
            0usize,
            1,
            5,
            68,
            70,
            101,
            102,
            118,
            seed.len() / 2,
            seed.len() - 1,
        ] {
            if cut < seed.len() {
                fuzz_entx(&seed[..cut]);
            }
        }
        let mut appended = seed.clone();
        appended.push(0xAA);
        fuzz_entx(&appended);
    }

    for seed in &age_seeds {
        fuzz_age(seed);
        for &cut in &[0usize, 1, 21, 32, seed.len() / 2, seed.len() - 1] {
            if cut < seed.len() {
                fuzz_age(&seed[..cut]);
            }
        }
        let mut appended = seed.clone();
        appended.push(b'\n');
        fuzz_age(&appended);
    }

    // Deterministic seeded byte-level mutation campaign across both fuzz entry points.
    let mut rng = XorShift64(0x9E37_79B9_7F4A_7C15);
    let mut buf = Vec::with_capacity(2048);
    for round in 0..2_000usize {
        if round % 2 == 0 {
            let base = &seeds[round % seeds.len()];
            mutate_bytes(&mut buf, base, &mut rng);
            if rng.next().is_multiple_of(5) && !buf.is_empty() {
                let new_len = rng.next() as usize % buf.len();
                buf.truncate(new_len);
            }
            fuzz_entx(&buf);
        } else {
            let base = &age_seeds[round % age_seeds.len()];
            mutate_bytes(&mut buf, base, &mut rng);
            fuzz_age(&buf);
        }
    }

    // Pure garbage inputs (including valid ENTX magic with extreme KDF header words).
    let mut random_buf = vec![0u8; 512];
    for i in 0..500usize {
        let len = (rng.next() as usize) % random_buf.len();
        rng.fill_bytes(&mut random_buf[..len]);
        if i % 3 == 0 && len >= 20 {
            random_buf[0..5].copy_from_slice(b"ENTX\x01");
        } else if i % 3 == 1 && len >= 22 {
            random_buf[0..21].copy_from_slice(b"age-encryption.org/v1");
        }
        fuzz_entx(&random_buf[..len]);
        fuzz_age(&random_buf[..len]);
    }
}

#[test]
fn fernet_and_inspect_fuzz_drivers_handle_arbitrary_and_mutated_inputs_without_panic() {
    let fernet_key = secret(&[0x3cu8; 32]);
    let mut fernet_seeds = Vec::new();
    for payload in [&[][..], &b"fernet-fuzz-seed"[..], &[0x3Cu8; 4097][..]] {
        let mut token = Vec::new();
        fernet_encrypt(&fernet_key, payload, &mut token, 1024 * 1024).unwrap();
        fernet_seeds.push(token);
    }

    let mut png_seed = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR".to_vec();
    png_seed.extend_from_slice(&128u32.to_be_bytes());
    png_seed.extend_from_slice(&64u32.to_be_bytes());
    png_seed.extend_from_slice(&[8, 2, 0, 0, 0, 0xAA, 0xBB, 0xCC, 0xDD]);
    png_seed.extend_from_slice(b"\x00\x00\x00\x00IEND\xAE\x42\x60\x82");

    let mut inspect_seeds: Vec<Vec<u8>> = vec![
        fernet_seeds[1].clone(),
        b"Salted__12345678\x00\x01\x02\x03\x04\x05\x06\x07\x08".to_vec(),
        b"age-encryption.org/v1\n-> X25519 ABCDEFGH\n--- ZZZ\nbody".to_vec(),
        b"ENTX\x01\x00\x01\x00\x10\x00\x00\x00".to_vec(),
        png_seed,
        b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.signature".to_vec(),
        b"eyJhbGciOiJkaXIifQ..iv.ciphertext.tag".to_vec(),
        b"-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA0123456789ABCDEF\n-----END PUBLIC KEY-----\n"
            .to_vec(),
    ];
    inspect_seeds.extend(fernet_seeds.iter().cloned());

    for seed in &fernet_seeds {
        fuzz_fernet(seed);
        for &cut in &[0usize, 1, 10, 97, 98, seed.len() / 2, seed.len() - 1] {
            if cut < seed.len() {
                fuzz_fernet(&seed[..cut]);
            }
        }
        let mut appended = seed.clone();
        appended.push(b'=');
        fuzz_fernet(&appended);
    }

    for seed in &inspect_seeds {
        fuzz_inspect(seed);
        for &cut in &[0usize, 1, 4, 8, 16, 24, seed.len() / 2, seed.len() - 1] {
            if cut < seed.len() {
                fuzz_inspect(&seed[..cut]);
            }
        }
        let mut appended = seed.clone();
        appended.push(0xFF);
        fuzz_inspect(&appended);
    }

    let mut rng = XorShift64(0xD1B5_4A32_D192_ED03);
    let mut buf = Vec::with_capacity(2048);
    for round in 0..2_000usize {
        if round % 2 == 0 {
            let base = &fernet_seeds[round % fernet_seeds.len()];
            mutate_bytes(&mut buf, base, &mut rng);
            if rng.next().is_multiple_of(5) && !buf.is_empty() {
                let new_len = rng.next() as usize % buf.len();
                buf.truncate(new_len);
            }
            fuzz_fernet(&buf);
        } else {
            let base = &inspect_seeds[round % inspect_seeds.len()];
            mutate_bytes(&mut buf, base, &mut rng);
            if rng.next().is_multiple_of(5) && !buf.is_empty() {
                let new_len = rng.next() as usize % buf.len();
                buf.truncate(new_len);
            }
            fuzz_inspect(&buf);
        }
    }

    let mut random_buf = vec![0u8; 512];
    let prefixes: [&[u8]; 6] = [
        b"gAAAAAB",
        b"Salted__",
        b"\x89PNG\r\n\x1a\n",
        b"-----BEGIN ",
        b"eyJ",
        b"ENTX\x01",
    ];
    for i in 0..600usize {
        let len = (rng.next() as usize) % random_buf.len();
        rng.fill_bytes(&mut random_buf[..len]);
        let prefix = prefixes[i % prefixes.len()];
        if i % 2 == 0 && len >= prefix.len() {
            random_buf[..prefix.len()].copy_from_slice(prefix);
        }
        fuzz_fernet(&random_buf[..len]);
        fuzz_inspect(&random_buf[..len]);
    }
}
