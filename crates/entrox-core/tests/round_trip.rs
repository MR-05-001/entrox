use std::io::{self, Read};

use entrox_core::{
    registry::{Operation, OPERATIONS},
    traits::{Direction, ManualOperation},
};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngSeed, TestRunner};

const CASES: u32 = 48;
const SEED: u64 = 0x454e_5452_4f58;

struct ShortReads<'a> {
    bytes: &'a [u8],
    limit: usize,
}

impl Read for ShortReads<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = buffer.len().min(self.limit);
        self.bytes.read(&mut buffer[..count])
    }
}

fn payloads(operation: Operation) -> Option<BoxedStrategy<Vec<u8>>> {
    use Operation::*;

    Some(match operation {
        Age | Blake3 | Crc32 | Entx | Fernet | Md5 | Sha256 | Sha512 => return None,
        Ascii => prop::collection::vec(0u8..=0x7f, 0..=512).boxed(),
        Html | Utf8 | Utf16Be | Utf16Le | Utf32Be | Utf32Le => prop::collection::vec(
            prop_oneof![4 => any::<char>(), 1 => prop::sample::select(vec!['&', '<', '>', '"', '\'', '\0', '🙂'])],
            0..=128,
        )
        .prop_map(|scalars| scalars.into_iter().collect::<String>().into_bytes())
        .boxed(),
        Morse => {
            let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.,:?'!-/()\"=+@";
            let word = prop::collection::vec(prop::sample::select(alphabet.as_slice()), 1..=12);
            prop::collection::vec(word, 0..=8)
                .prop_map(|words| words.join(&b' '))
                .boxed()
        }
        _ => prop_oneof![
            3 => prop::collection::vec(any::<u8>(), 0..=512),
            1 => prop::sample::select(vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 31, 32, 33, 255, 256, 257])
                .prop_flat_map(|length| prop::collection::vec(any::<u8>(), length)),
        ]
        .boxed(),
    })
}

#[test]
fn every_registered_reversible_operation_round_trips_legal_payloads() {
    for &operation in OPERATIONS {
        let spec = operation.spec();
        let supports = |name| {
            spec.directions
                .iter()
                .any(|direction| direction.name == name)
        };
        let directions = if supports("encode") && supports("decode") {
            Some((Direction::Encode, Direction::Decode))
        } else if supports("compress") && supports("decompress") {
            Some((Direction::Compress, Direction::Decompress))
        } else {
            None
        };
        let payload = payloads(operation);
        assert_eq!(
            payload.is_some(),
            directions.is_some(),
            "property coverage for {}",
            spec.id
        );
        let (Some(payload), Some((forward, inverse))) = (payload, directions) else {
            continue;
        };
        let mut runner = TestRunner::new(Config {
            cases: CASES,
            rng_seed: RngSeed::Fixed(SEED),
            failure_persistence: None,
            ..Config::default()
        });
        let strategy = (
            payload,
            1usize..=257,
            1usize..=257,
            any::<u8>(),
            0i8..=25,
            1usize..=16,
        );
        runner
            .run(
                &strategy,
                |(raw, source_chunk, encoded_chunk, key, shift, key_idx)| {
                    let param = match operation {
                        Operation::Affine => {
                            let valid_a = [1u8, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25];
                            let a = valid_a[key_idx % valid_a.len()];
                            let b = (shift as u8) % 26;
                            Some(format!("key={a},{b}"))
                        }
                        Operation::Beaufort | Operation::Vigenere => {
                            let len = 1 + (key_idx % 8);
                            let mut k = String::from("key=");
                            for i in 0..len {
                                let ch =
                                    b'A' + (((key as usize) + i * 7 + shift as usize) % 26) as u8;
                                k.push(char::from(ch));
                            }
                            Some(k)
                        }
                        Operation::Bitrotate => Some(format!("bits={}", 1 + (key % 7))),
                        Operation::Caesar => Some(format!("shift={shift}")),
                        Operation::Railfence => Some(format!("rails={}", 2 + (key % 15))),
                        Operation::RepeatingXor => Some(format!(
                            "key=hex:{:02x}{:02x}{:02x}",
                            key,
                            key.wrapping_add(shift as u8),
                            (key_idx as u8).wrapping_mul(17)
                        )),
                        Operation::Substitution => {
                            let mut alpha = *b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
                            let rot = ((shift as usize) + key_idx) % 26;
                            alpha.rotate_left(rot);
                            alpha.reverse();
                            Some(format!("key={}", std::str::from_utf8(&alpha).unwrap()))
                        }
                        Operation::Xor => Some(format!("key=0x{key:02x}")),
                        _ => None,
                    };
                    let limit = raw.len() as u64;
                    let mut encoded = Vec::new();
                    let result = operation.prepare(forward, param.as_deref()).unwrap().run(
                        ShortReads {
                            bytes: &raw,
                            limit: source_chunk,
                        },
                        &mut encoded,
                        limit,
                    );
                    prop_assert!(result.is_ok(), "forward operation failed: {:?}", result);
                    let mut decoded = Vec::new();
                    let result = operation.prepare(inverse, param.as_deref()).unwrap().run(
                        ShortReads {
                            bytes: &encoded,
                            limit: encoded_chunk,
                        },
                        &mut decoded,
                        limit,
                    );
                    prop_assert!(result.is_ok(), "inverse operation failed: {:?}", result);
                    prop_assert_eq!(decoded, raw);
                    Ok(())
                },
            )
            .unwrap_or_else(|error| panic!("{} round trip (seed {SEED:#x}): {error}", spec.id));
    }
}

#[test]
fn age_and_entx_round_trip_arbitrary_short_read_splits() {
    use entrox_core::crypto::age::{
        encrypt_stream as age_encrypt, AgeDecryptCredential, AgeEncryptCredential, AgeIdentity,
        ParsedAgeStream,
    };
    use entrox_core::crypto::entx::{
        encrypt_stream as entx_encrypt, EntxCipher, EntxCredential, EntxEncryptOptions,
        EntxKdfSpec, ParsedEntxStream,
    };
    use entrox_core::crypto::DEFAULT_MAX_MEMORY_BYTES;
    use entrox_core::secret::SecretBytes;

    let id = AgeIdentity::generate().unwrap();
    let recipient = id.to_recipient();
    let mut raw_key = SecretBytes::with_len(32);
    raw_key.expose_mut().copy_from_slice(&[0x42u8; 32]);

    let mut runner = TestRunner::new(Config {
        cases: 12,
        rng_seed: RngSeed::Fixed(SEED),
        failure_persistence: None,
        ..Config::default()
    });
    let strategy = (
        prop::collection::vec(any::<u8>(), 0..=4096),
        1usize..=257,
        1usize..=257,
        any::<bool>(),
    );
    runner
        .run(&strategy, |(raw, read_chunk, dec_chunk, armor)| {
            let mut age_ct = Vec::new();
            age_encrypt(
                &AgeEncryptCredential::Recipients(vec![recipient.clone()]),
                armor,
                ShortReads {
                    bytes: &raw,
                    limit: read_chunk,
                },
                &mut age_ct,
            )
            .unwrap();
            let parsed_age = ParsedAgeStream::read(ShortReads {
                bytes: &age_ct,
                limit: dec_chunk,
            })
            .unwrap();
            let mut age_pt = Vec::new();
            parsed_age
                .decrypt_into(
                    AgeDecryptCredential::Identities(std::slice::from_ref(&id)),
                    DEFAULT_MAX_MEMORY_BYTES,
                    false,
                    &mut age_pt,
                )
                .unwrap();
            prop_assert_eq!(&age_pt, &raw);

            for cipher in [EntxCipher::XChaCha20Poly1305, EntxCipher::Aes256Gcm] {
                let mut key_copy = SecretBytes::with_len(32);
                key_copy.expose_mut().copy_from_slice(raw_key.expose());
                let cred = EntxCredential::RawKey(key_copy);
                let mut entx_ct = Vec::new();
                entx_encrypt(
                    &EntxEncryptOptions {
                        cipher,
                        kdf: EntxKdfSpec::RawKey,
                        chunk_size_exp: 12,
                        armor,
                        ..EntxEncryptOptions::default()
                    },
                    &cred,
                    ShortReads {
                        bytes: &raw,
                        limit: read_chunk,
                    },
                    &mut entx_ct,
                )
                .unwrap();
                let parsed_entx = ParsedEntxStream::read(
                    ShortReads {
                        bytes: &entx_ct,
                        limit: dec_chunk,
                    },
                    DEFAULT_MAX_MEMORY_BYTES,
                    false,
                )
                .unwrap();
                let mut entx_pt = Vec::new();
                parsed_entx.decrypt_into(&cred, &mut entx_pt).unwrap();
                prop_assert_eq!(&entx_pt, &raw);
            }
            Ok(())
        })
        .unwrap();
}
