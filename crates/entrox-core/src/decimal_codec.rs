use std::io::{self, ErrorKind, Read, Write};

use crate::stream::read_chunk;

const BUFFER_SIZE: usize = 8 * 1024;

/// Encode bytes as canonical decimal values separated by single ASCII spaces.
pub fn encode(mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    let mut raw = [0; BUFFER_SIZE];
    let mut text = [0; BUFFER_SIZE * 4];
    let mut first = true;
    loop {
        let count = read_chunk(&mut input, &mut raw)?;
        if count == 0 {
            return Ok(());
        }
        let mut written = 0;
        for &byte in &raw[..count] {
            if first {
                first = false;
            } else {
                text[written] = b' ';
                written += 1;
            }
            if byte >= 100 {
                text[written] = b'0' + byte / 100;
                written += 1;
            }
            if byte >= 10 {
                text[written] = b'0' + (byte / 10) % 10;
                written += 1;
            }
            text[written] = b'0' + byte % 10;
            written += 1;
        }
        output.write_all(&text[..written])?;
    }
}

/// Decode decimal byte values, rejecting leading zeros and noncanonical spacing.
pub fn decode(mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    let mut text = [0; BUFFER_SIZE];
    let mut raw = [0; BUFFER_SIZE];
    let mut state = State::Start;
    loop {
        let count = read_chunk(&mut input, &mut text)?;
        if count == 0 {
            return match state {
                State::Start => Ok(()),
                State::AfterSpace => Err(invalid("trailing decimal separator")),
                State::Value(value) => output.write_all(&[value]),
            };
        }
        let mut written = 0;
        for &byte in &text[..count] {
            state = match (state, byte) {
                (State::Start | State::AfterSpace, b'0'..=b'9') => State::Value(byte - b'0'),
                (State::Value(0), b'0'..=b'9') => {
                    return Err(invalid("leading zero in decimal byte"))
                }
                (State::Value(value), b'0'..=b'9') => State::Value(
                    value
                        .checked_mul(10)
                        .and_then(|value| value.checked_add(byte - b'0'))
                        .ok_or_else(|| invalid("decimal byte exceeds 255"))?,
                ),
                (State::Value(value), b' ') => {
                    raw[written] = value;
                    written += 1;
                    State::AfterSpace
                }
                _ => return Err(invalid("invalid decimal byte or separator")),
            };
        }
        output.write_all(&raw[..written])?;
    }
}

enum State {
    Start,
    AfterSpace,
    Value(u8),
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_every_byte_across_split_tokens() {
        let raw: Vec<_> = (0u8..=255).rev().cycle().take(BUFFER_SIZE + 1).collect();
        let mut text = Vec::new();
        encode(raw.as_slice(), &mut text).unwrap();
        assert!(text.starts_with(b"255 254"));
        let mut decoded = Vec::new();
        decode(text[..2].chain(&text[2..3]).chain(&text[3..]), &mut decoded).unwrap();
        assert_eq!(decoded, raw);
    }
}
