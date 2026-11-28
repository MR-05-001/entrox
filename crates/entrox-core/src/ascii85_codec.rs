use std::io::{self, ErrorKind, Read, Write};

use crate::stream::read_chunk;

const RAW_GROUP: usize = 4;
const TEXT_GROUP: usize = 5;
const BUFFER_SIZE: usize = 8 * 1024;

/// Encode bare Adobe-alphabet ASCII85 without framing or whitespace.
pub fn encode(mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    let mut raw = [0; BUFFER_SIZE];
    let mut text = [0; BUFFER_SIZE / RAW_GROUP * TEXT_GROUP];
    let mut pending = 0;
    loop {
        let count = read_chunk(&mut input, &mut raw[pending..])?;
        if count == 0 {
            if pending == 0 {
                return Ok(());
            }
            let mut tail = [0; RAW_GROUP];
            tail[..pending].copy_from_slice(&raw[..pending]);
            return output.write_all(&digits(u32::from_be_bytes(tail))[..pending + 1]);
        }
        let end = pending + count;
        let (groups, tail) = raw[..end].as_chunks::<RAW_GROUP>();
        let mut written = 0;
        for &group in groups {
            let value = u32::from_be_bytes(group);
            if value == 0 {
                text[written] = b'z';
                written += 1;
            } else {
                text[written..written + TEXT_GROUP].copy_from_slice(&digits(value));
                written += TEXT_GROUP;
            }
        }
        output.write_all(&text[..written])?;
        pending = tail.len();
        raw.copy_within(end - pending..end, 0);
    }
}

/// Decode bare ASCII85, checking group overflow and canonical final padding.
pub fn decode(mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    let mut text = [0; BUFFER_SIZE];
    let mut raw = [0; BUFFER_SIZE * RAW_GROUP];
    let mut digits = [0; TEXT_GROUP];
    let mut pending = 0;
    loop {
        let count = read_chunk(&mut input, &mut text)?;
        if count == 0 {
            return decode_tail(digits, pending, output);
        }
        let mut written = 0;
        for &byte in &text[..count] {
            match byte {
                b'z' if pending == 0 => {
                    raw[written..written + RAW_GROUP].fill(0);
                    written += RAW_GROUP;
                }
                b'!'..=b'u' => {
                    digits[pending] = byte;
                    pending += 1;
                    if pending == TEXT_GROUP {
                        raw[written..written + RAW_GROUP].copy_from_slice(&bytes(digits)?);
                        written += RAW_GROUP;
                        pending = 0;
                    }
                }
                _ => return Err(invalid("invalid ASCII85 digit or zero block")),
            }
        }
        output.write_all(&raw[..written])?;
    }
}

fn decode_tail(input: [u8; TEXT_GROUP], count: usize, mut output: impl Write) -> io::Result<()> {
    match count {
        0 => Ok(()),
        1 => Err(invalid("incomplete ASCII85 group")),
        _ => {
            let mut padded = input;
            padded[count..].fill(b'u');
            let mut raw = bytes(padded)?;
            let used = count - 1;
            raw[used..].fill(0);
            if digits(u32::from_be_bytes(raw))[..count] != input[..count] {
                return Err(invalid("noncanonical ASCII85 final group"));
            }
            output.write_all(&raw[..used])
        }
    }
}

fn digits(mut value: u32) -> [u8; TEXT_GROUP] {
    let mut encoded = [0; TEXT_GROUP];
    for digit in encoded.iter_mut().rev() {
        *digit = b'!' + (value % 85) as u8;
        value /= 85;
    }
    encoded
}

fn bytes(encoded: [u8; TEXT_GROUP]) -> io::Result<[u8; RAW_GROUP]> {
    let value = encoded.into_iter().try_fold(0u32, |value, digit| {
        value.checked_mul(85)?.checked_add(u32::from(digit - b'!'))
    });
    value
        .map(u32::to_be_bytes)
        .ok_or_else(|| invalid("ASCII85 group exceeds 32 bits"))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_groups_and_tails_across_buffer_boundaries() {
        for size in BUFFER_SIZE - 1..=BUFFER_SIZE + RAW_GROUP {
            let mut raw = vec![0; RAW_GROUP];
            raw.extend((0u8..=255).cycle().take(size));
            let mut encoded = Vec::new();
            encode(raw[..1].chain(&raw[1..]), &mut encoded).unwrap();
            assert_eq!(encoded[0], b'z');
            let mut decoded = Vec::new();
            decode(encoded[..3].chain(&encoded[3..]), &mut decoded).unwrap();
            assert_eq!(decoded, raw);
        }
    }
}
