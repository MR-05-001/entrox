use entrox_core::crypto::age::{encrypt_stream as age_encrypt, AgeEncryptCredential, AgeIdentity};
use entrox_core::crypto::entx::{
    encrypt_stream as entx_encrypt, EntxCipher, EntxCredential, EntxEncryptOptions, EntxKdfSpec,
};
use entrox_core::crypto::{fuzz_age, fuzz_entx};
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

#[test]
fn entx_and_age_fuzz_drivers_handle_arbitrary_and_mutated_inputs_without_panic() {
    let raw_cred = EntxCredential::RawKey(secret(&[0xA5u8; 32]));
    let pass_cred = EntxCredential::Passphrase(secret(b"fuzz-passphrase"));
    let age_id = AgeIdentity::generate().unwrap();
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
    let mutate = |dst: &mut Vec<u8>, base: &[u8], prng: &mut XorShift64| {
        dst.clear();
        dst.extend_from_slice(base);
        let mutations = 1 + (prng.next() as usize % 6);
        for _ in 0..mutations {
            if !dst.is_empty() {
                let idx = prng.next() as usize % dst.len();
                dst[idx] ^= (prng.next() & 0xff) as u8;
            }
        }
    };
    for round in 0..2_000usize {
        if round % 2 == 0 {
            let base = &seeds[round % seeds.len()];
            mutate(&mut buf, base, &mut rng);
            if rng.next().is_multiple_of(5) && !buf.is_empty() {
                let new_len = rng.next() as usize % buf.len();
                buf.truncate(new_len);
            }
            fuzz_entx(&buf);
        } else {
            let base = &age_seeds[round % age_seeds.len()];
            mutate(&mut buf, base, &mut rng);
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
