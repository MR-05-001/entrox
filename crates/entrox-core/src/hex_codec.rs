use std::io::{self, ErrorKind, Read, Write};

use crate::stream::read_chunk;

const BUFFER_SIZE: usize = 8 * 1024;
const DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Encode lowercase ASCII hex without separators or a final newline.
pub fn encode(mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    let mut bytes = [0; BUFFER_SIZE];
    let mut text = [0; BUFFER_SIZE * 2];
    loop {
        let count = read_chunk(&mut input, &mut bytes)?;
        if count == 0 {
            return Ok(());
        }
        let encoded = &mut text[..count * 2];
        let (pairs, _) = encoded.as_chunks_mut::<2>();
        for (&byte, pair) in bytes[..count].iter().zip(pairs) {
            pair[0] = DIGITS[usize::from(byte >> 4)];
            pair[1] = DIGITS[usize::from(byte & 0x0f)];
        }
        output.write_all(encoded)?;
    }
}

/// Decode pairs of ASCII hex digits, accepting either case but no separators.
pub fn decode(mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    let mut text = [0; BUFFER_SIZE];
    let mut bytes = [0; BUFFER_SIZE / 2];
    let mut high = None;
    loop {
        let count = read_chunk(&mut input, &mut text)?;
        if count == 0 {
            return if high.is_some() {
                Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "odd number of hex digits",
                ))
            } else {
                Ok(())
            };
        }
        let mut written = 0;
        for &byte in &text[..count] {
            let digit = hex_digit(byte)
                .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "invalid hex digit"))?;
            if let Some(first) = high.take() {
                bytes[written] = (first << 4) | digit;
                written += 1;
            } else {
                high = Some(digit);
            }
        }
        output.write_all(&bytes[..written])?;
    }
}

pub(crate) fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_all_byte_values_with_split_pairs() {
        for size in [BUFFER_SIZE - 1, BUFFER_SIZE, BUFFER_SIZE + 1] {
            let raw: Vec<_> = (0u8..=255).cycle().take(size).collect();
            let mut encoded = Vec::new();
            encode(raw.as_slice(), &mut encoded).unwrap();
            assert_eq!(encoded.len(), raw.len() * 2);
            let (pairs, _) = encoded.as_chunks::<2>();
            for (&byte, pair) in raw.iter().zip(pairs) {
                assert_eq!(pair, format!("{byte:02x}").as_bytes());
            }

            let split = encoded[..1].chain(&encoded[1..]);
            let mut decoded = Vec::new();
            decode(split, &mut decoded).unwrap();
            assert_eq!(decoded, raw);
        }
    }
}
