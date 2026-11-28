use std::io::{self, ErrorKind, Read, Write};

use crate::{error::Guardrail, stream::read_chunk};

pub const MAX_REVERSE_BYTES: usize = 16 * 1024 * 1024;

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
            _ => byte,
        }
    }
}

fn rotate_letter(byte: u8, shift: u8) -> u8 {
    let start = match byte {
        b'A'..=b'Z' => b'A',
        b'a'..=b'z' => b'a',
        _ => return byte,
    };
    start + (byte - start + shift) % 26
}

pub fn apply(transform: Transform, input: impl Read, mut output: impl Write) -> io::Result<()> {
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

/// Reverse the entire byte sequence, emitting nothing until input fits the budget.
pub fn reverse(input: impl Read, output: impl Write) -> io::Result<()> {
    reverse_with_limit(input, output, MAX_REVERSE_BYTES)
}

fn reverse_with_limit(
    mut input: impl Read,
    mut output: impl Write,
    limit: usize,
) -> io::Result<()> {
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
}
