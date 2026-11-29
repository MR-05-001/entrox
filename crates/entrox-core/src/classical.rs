use std::io::{self, ErrorKind, Read, Write};

use crate::{error::Guardrail, stream::read_chunk};

pub const MAX_REVERSE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_KEY_BYTES: usize = 256;
pub const MAX_RAILFENCE_RAILS: u8 = 64;
pub const VALID_AFFINE_A: [u8; 12] = [1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25];

/// Reversible byte-wise substitutions. These do not provide confidentiality.
#[derive(Clone, Copy)]
pub enum Transform {
    Atbash,
    Caesar(i8),
    Rot5,
    Rot13,
    Rot18,
    Rot47,
    Xor(u8),
    BitRotate(i8),
    Affine { a: u8, b: u8, decode: bool },
}

impl Transform {
    fn map(self, byte: u8) -> u8 {
        match (self, byte) {
            (Self::Atbash, b'A'..=b'Z') => b'Z' - (byte - b'A'),
            (Self::Atbash, b'a'..=b'z') => b'z' - (byte - b'a'),
            (Self::Caesar(shift), _) => rotate_letter(byte, shift.rem_euclid(26) as u8),
            (Self::Rot5 | Self::Rot18, b'0'..=b'9') => b'0' + (byte - b'0' + 5) % 10,
            (Self::Rot13 | Self::Rot18, _) => rotate_letter(byte, 13),
            (Self::Rot47, b'!'..=b'~') => b'!' + (byte - b'!' + 47) % 94,
            (Self::Xor(key), _) => byte ^ key,
            (Self::BitRotate(bits), _) => {
                let rot = bits.rem_euclid(8) as u32;
                byte.rotate_left(rot)
            }
            (Self::Affine { a, b, decode }, _) => map_affine_letter(byte, a, b, decode),
            _ => byte,
        }
    }
}

pub fn affine_inv(a: u8) -> Option<u8> {
    Some(match a % 26 {
        1 => 1,
        3 => 9,
        5 => 21,
        7 => 15,
        9 => 3,
        11 => 19,
        15 => 7,
        17 => 23,
        19 => 11,
        21 => 5,
        23 => 17,
        25 => 25,
        _ => return None,
    })
}

fn rotate_letter(byte: u8, shift: u8) -> u8 {
    let start = match byte {
        b'A'..=b'Z' => b'A',
        b'a'..=b'z' => b'a',
        _ => return byte,
    };
    start + (byte - start + shift) % 26
}

fn map_affine_letter(byte: u8, a: u8, b: u8, decode: bool) -> u8 {
    let start = match byte {
        b'A'..=b'Z' => b'A',
        b'a'..=b'z' => b'a',
        _ => return byte,
    };
    let x = u16::from(byte - start);
    let mapped = if decode {
        let inv = u16::from(affine_inv(a).unwrap_or(1));
        (inv * (x + 26 - u16::from(b % 26))) % 26
    } else {
        (u16::from(a % 26) * x + u16::from(b % 26)) % 26
    };
    start + (mapped as u8)
}

pub fn apply(transform: Transform, input: impl Read, mut output: impl Write) -> io::Result<()> {
    if let Transform::Affine { a, b, .. } = transform {
        if affine_inv(a).is_none() || b >= 26 {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "invalid affine parameters",
            ));
        }
    }
    io::copy(&mut TransformReader { transform, input }, &mut output)?;
    Ok(())
}

struct TransformReader<R> {
    transform: Transform,
    input: R,
}

impl<R: Read> Read for TransformReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = read_chunk(&mut self.input, buffer)?;
        for byte in &mut buffer[..count] {
            *byte = self.transform.map(*byte);
        }
        Ok(count)
    }
}

#[derive(Clone, Copy)]
pub enum StreamCipherKind {
    RepeatingXor,
    Vigenere { decode: bool },
    Beaufort,
}

/// Apply a key-advancing classical stream cipher (`repeating-xor`, `vigenere`, or `beaufort`).
pub fn apply_keyed_stream(
    kind: StreamCipherKind,
    key: &[u8],
    mut input: impl Read,
    mut output: impl Write,
) -> io::Result<()> {
    if key.is_empty() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "empty classical key",
        ));
    }
    let mut key_idx = 0usize;
    let mut buffer = [0u8; 16 * 1024];
    loop {
        let count = read_chunk(&mut input, &mut buffer)?;
        if count == 0 {
            break;
        }
        for byte in &mut buffer[..count] {
            match kind {
                StreamCipherKind::RepeatingXor => {
                    *byte ^= key[key_idx % key.len()];
                    key_idx += 1;
                }
                StreamCipherKind::Vigenere { decode } => {
                    if byte.is_ascii_alphabetic() {
                        let shift = key[key_idx % key.len()] % 26;
                        let step = if decode { (26 - shift) % 26 } else { shift };
                        *byte = rotate_letter(*byte, step);
                        key_idx += 1;
                    }
                }
                StreamCipherKind::Beaufort => {
                    if byte.is_ascii_alphabetic() {
                        let start = if byte.is_ascii_uppercase() {
                            b'A'
                        } else {
                            b'a'
                        };
                        let k = key[key_idx % key.len()] % 26;
                        let p = *byte - start;
                        *byte = start + (26 + k - p) % 26;
                        key_idx += 1;
                    }
                }
            }
        }
        output.write_all(&buffer[..count])?;
    }
    Ok(())
}

/// Apply a fixed 26-letter monoalphabetic substitution mapping (`table[0..26]` maps `'a'..='z'`).
pub fn apply_substitution(
    table: &[u8; 26],
    decode: bool,
    mut input: impl Read,
    mut output: impl Write,
) -> io::Result<()> {
    let mut inverse = [u8::MAX; 26];
    for (plain, &cipher) in table.iter().enumerate() {
        let slot = inverse
            .get_mut(usize::from(cipher))
            .filter(|slot| **slot == u8::MAX);
        match slot {
            Some(slot) => *slot = plain as u8,
            None => {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "substitution key must be a permutation",
                ));
            }
        }
    }
    let map = if decode { &inverse } else { table };
    let mut buffer = [0u8; 16 * 1024];
    loop {
        let count = read_chunk(&mut input, &mut buffer)?;
        if count == 0 {
            break;
        }
        for byte in &mut buffer[..count] {
            match *byte {
                b'A'..=b'Z' => *byte = b'A' + map[usize::from(*byte - b'A')],
                b'a'..=b'z' => *byte = b'a' + map[usize::from(*byte - b'a')],
                _ => {}
            }
        }
        output.write_all(&buffer[..count])?;
    }
    Ok(())
}

/// Zig-zag rail fence transposition over bytes (`rails >= 2`), buffered up to `MAX_REVERSE_BYTES`.
pub fn railfence(
    rails: u8,
    decode: bool,
    input: impl Read,
    mut output: impl Write,
) -> io::Result<()> {
    let bytes = read_bounded_whole(input, MAX_REVERSE_BYTES)?;
    let transformed = railfence_bytes(&bytes, rails, decode);
    output.write_all(&transformed)
}

pub fn railfence_bytes(bytes: &[u8], rails: u8, decode: bool) -> Vec<u8> {
    let r = usize::from(rails.max(2));
    if bytes.len() <= 1 || r >= bytes.len() {
        return bytes.to_vec();
    }
    let period = 2 * (r - 1);
    if !decode {
        let mut buckets: Vec<Vec<u8>> = (0..r).map(|_| Vec::new()).collect();
        for (idx, &b) in bytes.iter().enumerate() {
            let phase = idx % period;
            let rail = if phase < r { phase } else { period - phase };
            buckets[rail].push(b);
        }
        let mut out = Vec::with_capacity(bytes.len());
        for bucket in buckets {
            out.extend_from_slice(&bucket);
        }
        return out;
    }

    let mut counts = vec![0usize; r];
    for idx in 0..bytes.len() {
        let phase = idx % period;
        let rail = if phase < r { phase } else { period - phase };
        counts[rail] += 1;
    }
    let mut offsets = vec![0usize; r];
    let mut pos = 0usize;
    for rail in 0..r {
        offsets[rail] = pos;
        pos += counts[rail];
    }
    let mut cursors = offsets;
    let mut out = Vec::with_capacity(bytes.len());
    for idx in 0..bytes.len() {
        let phase = idx % period;
        let rail = if phase < r { phase } else { period - phase };
        out.push(bytes[cursors[rail]]);
        cursors[rail] += 1;
    }
    out
}

/// Reverse the entire byte sequence, emitting nothing until input fits the budget.
pub fn reverse(input: impl Read, output: impl Write) -> io::Result<()> {
    reverse_with_limit(input, output, MAX_REVERSE_BYTES)
}

fn read_bounded_whole(mut input: impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes: Vec<u8> = Vec::new();
    let mut buffer = [0; 16 * 1024];
    loop {
        let remaining = limit - bytes.len();
        let probe = buffer.len().min(remaining.saturating_add(1));
        let count = match input.read(&mut buffer[..probe]) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if count > remaining {
            return Err(io::Error::new(
                ErrorKind::FileTooLarge,
                Guardrail::ReverseInput,
            ));
        }
        let needed = bytes.len() + count;
        if needed > bytes.capacity() {
            let capacity = bytes.capacity().saturating_mul(2).max(needed).min(limit);
            bytes
                .try_reserve_exact(capacity - bytes.len())
                .map_err(|_| io::Error::new(ErrorKind::OutOfMemory, Guardrail::ReverseInput))?;
        }
        bytes.extend_from_slice(&buffer[..count]);
    }
    Ok(bytes)
}

fn reverse_with_limit(input: impl Read, mut output: impl Write, limit: usize) -> io::Result<()> {
    let mut bytes = read_bounded_whole(input, limit)?;
    bytes.reverse();
    output.write_all(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_every_caesar_shift_and_xor_key() {
        for shift in 0..26 {
            for byte in 0..=255 {
                assert_eq!(
                    Transform::Caesar(-shift).map(Transform::Caesar(shift).map(byte)),
                    byte
                );
            }
        }
        for key in 0..=255 {
            for byte in 0..=255 {
                let transform = Transform::Xor(key);
                assert_eq!(transform.map(transform.map(byte)), byte);
            }
        }
    }

    #[test]
    fn reverse_budget_accepts_exact_limit_and_rejects_overflow_without_writing() {
        let mut result = Vec::new();
        reverse_with_limit(b"abc".as_slice(), &mut result, 3).unwrap();
        assert_eq!(result, b"cba");
        result.clear();
        let error = reverse_with_limit(b"abcd".as_slice(), &mut result, 3).unwrap_err();
        assert!(matches!(
            crate::EntroxError::from(error),
            crate::EntroxError::Guardrail(Guardrail::ReverseInput)
        ));
        assert!(result.is_empty());
    }

    #[test]
    fn round_trips_every_byte_and_preserves_controls_and_non_ascii() {
        let source: Vec<u8> = (0..=255).cycle().take(65_537).collect();
        for transform in [
            Transform::Atbash,
            Transform::Rot5,
            Transform::Rot13,
            Transform::Rot18,
            Transform::Rot47,
        ] {
            let mut encoded = Vec::new();
            apply(transform, source.as_slice(), &mut encoded).unwrap();
            assert_eq!(encoded.len(), source.len());
            for (&byte, &transformed) in source.iter().zip(&encoded) {
                if !(b'!'..=b'~').contains(&byte) {
                    assert_eq!(byte, transformed);
                }
            }

            let mut decoded = Vec::new();
            apply(transform, encoded.as_slice(), &mut decoded).unwrap();
            assert_eq!(decoded, source);
        }
    }

    #[test]
    fn tier2_classical_ciphers_match_known_vectors_and_round_trip() {
        let mut out = Vec::new();
        railfence(3, false, b"WEAREDISCOVEREDFLEEATONCE".as_slice(), &mut out).unwrap();
        assert_eq!(out, b"WECRLTEERDSOEEFEAOCAIVDEN");
        let mut back = Vec::new();
        railfence(3, true, out.as_slice(), &mut back).unwrap();
        assert_eq!(back, b"WEAREDISCOVEREDFLEEATONCE");

        out.clear();
        let vig_key: Vec<u8> = b"LEMON".iter().map(|b| b - b'A').collect();
        apply_keyed_stream(
            StreamCipherKind::Vigenere { decode: false },
            &vig_key,
            b"Attack at Dawn!".as_slice(),
            &mut out,
        )
        .unwrap();
        assert_eq!(out, b"Lxfopv ef Rnhr!");
        back.clear();
        apply_keyed_stream(
            StreamCipherKind::Vigenere { decode: true },
            &vig_key,
            out.as_slice(),
            &mut back,
        )
        .unwrap();
        assert_eq!(back, b"Attack at Dawn!");

        out.clear();
        apply(
            Transform::Affine {
                a: 5,
                b: 8,
                decode: false,
            },
            b"Affine Cipher!".as_slice(),
            &mut out,
        )
        .unwrap();
        assert_eq!(out, b"Ihhwvc Swfrcp!");
        back.clear();
        apply(
            Transform::Affine {
                a: 5,
                b: 8,
                decode: true,
            },
            out.as_slice(),
            &mut back,
        )
        .unwrap();
        assert_eq!(back, b"Affine Cipher!");

        out.clear();
        apply_keyed_stream(
            StreamCipherKind::RepeatingXor,
            b"ICE",
            b"Burning 'em, if you ain't quick and nimble".as_slice(),
            &mut out,
        )
        .unwrap();
        back.clear();
        apply_keyed_stream(
            StreamCipherKind::RepeatingXor,
            b"ICE",
            out.as_slice(),
            &mut back,
        )
        .unwrap();
        assert_eq!(back, b"Burning 'em, if you ain't quick and nimble");

        let mut table = [0u8; 26];
        for (i, b) in b"ZEBRASCDFGHIJKLMNOPQTUVWXY".iter().enumerate() {
            table[i] = b - b'A';
        }
        out.clear();
        apply_substitution(&table, false, b"Flee at once!".as_slice(), &mut out).unwrap();
        back.clear();
        apply_substitution(&table, true, out.as_slice(), &mut back).unwrap();
        assert_eq!(back, b"Flee at once!");

        out.clear();
        apply(
            Transform::BitRotate(3),
            b"\x81\x5a\x00\xff".as_slice(),
            &mut out,
        )
        .unwrap();
        back.clear();
        apply(Transform::BitRotate(-3), out.as_slice(), &mut back).unwrap();
        assert_eq!(back, b"\x81\x5a\x00\xff");
    }

    #[test]
    fn invalid_classical_parameters_are_rejected_before_streaming() {
        let key = apply_keyed_stream(StreamCipherKind::RepeatingXor, &[], io::empty(), io::sink());
        assert_eq!(key.unwrap_err().kind(), ErrorKind::InvalidInput);

        for invalid_table in [[0; 26], [u8::MAX; 26]] {
            for decode in [false, true] {
                let result = apply_substitution(&invalid_table, decode, io::empty(), io::sink());
                assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidInput);
            }
        }
    }
}
