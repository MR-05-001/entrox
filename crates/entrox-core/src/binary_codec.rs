use std::io::{self, ErrorKind, Read, Write};

use crate::stream::read_chunk;

const BITS_PER_BYTE: usize = 8;
const TEXT_BUFFER: usize = 8 * 1024;

/// Encode bytes as space-free binary digits, most significant bit first.
pub fn encode(mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    let mut raw = [0; TEXT_BUFFER / BITS_PER_BYTE];
    let mut text = [0; TEXT_BUFFER];
    loop {
        let count = read_chunk(&mut input, &mut raw)?;
        if count == 0 {
            return Ok(());
        }
        let encoded = &mut text[..count * BITS_PER_BYTE];
        let (groups, _) = encoded.as_chunks_mut::<BITS_PER_BYTE>();
        for (&byte, group) in raw[..count].iter().zip(groups) {
            for (i, digit) in group.iter_mut().enumerate() {
                *digit = b'0' + ((byte >> (BITS_PER_BYTE - 1 - i)) & 1);
            }
        }
        output.write_all(encoded)?;
    }
}

/// Decode complete groups of eight ASCII `0` or `1` digits.
pub fn decode(mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    let mut raw = [0; TEXT_BUFFER / BITS_PER_BYTE];
    let mut text = [0; TEXT_BUFFER];
    let mut pending = 0u8;
    let mut bits = 0;
    loop {
        let count = read_chunk(&mut input, &mut text)?;
        if count == 0 {
            return if bits == 0 {
                Ok(())
            } else {
                Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "incomplete binary byte",
                ))
            };
        }
        let mut written = 0;
        for &digit in &text[..count] {
            let bit = match digit {
                b'0' => 0,
                b'1' => 1,
                _ => {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "invalid binary digit",
                    ))
                }
            };
            pending = (pending << 1) | bit;
            bits += 1;
            if bits == BITS_PER_BYTE {
                raw[written] = pending;
                written += 1;
                pending = 0;
                bits = 0;
            }
        }
        output.write_all(&raw[..written])?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_all_byte_values_with_split_bit_groups() {
        let original: Vec<_> = (0u8..=255)
            .cycle()
            .take(TEXT_BUFFER / BITS_PER_BYTE + 1)
            .collect();
        let mut text = Vec::new();
        encode(original.as_slice(), &mut text).unwrap();
        assert_eq!(text.len(), original.len() * BITS_PER_BYTE);
        let mut decoded = Vec::new();
        decode(text[..3].chain(&text[3..]), &mut decoded).unwrap();
        assert_eq!(decoded, original);
    }
}
