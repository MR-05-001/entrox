use std::io::{self, ErrorKind, Read, Write};

use crate::{hex_codec::hex_digit, stream::read_chunk};

const BUFFER_SIZE: usize = 8 * 1024;
const UPPER_HEX: &[u8; 16] = b"0123456789ABCDEF";
const RESERVED: &[u8] = b":/?#[]@!$&'()*+,;=";

fn unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// Percent-encode bytes for an RFC 3986 URI component.
pub fn encode(mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    let mut raw = [0; BUFFER_SIZE];
    let mut text = [0; BUFFER_SIZE * 3];
    loop {
        let count = read_chunk(&mut input, &mut raw)?;
        if count == 0 {
            return Ok(());
        }
        let mut written = 0;
        for &byte in &raw[..count] {
            if unreserved(byte) {
                text[written] = byte;
                written += 1;
            } else {
                text[written] = b'%';
                text[written + 1] = UPPER_HEX[usize::from(byte >> 4)];
                text[written + 2] = UPPER_HEX[usize::from(byte & 0x0f)];
                written += 3;
            }
        }
        output.write_all(&text[..written])?;
    }
}

/// Decode one layer of percent escapes. Literal `+` is not a space.
pub fn decode(mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    let mut text = [0; BUFFER_SIZE];
    let mut raw = [0; BUFFER_SIZE];
    let mut state = State::Literal;
    loop {
        let count = read_chunk(&mut input, &mut text)?;
        if count == 0 {
            return if matches!(state, State::Literal) {
                Ok(())
            } else {
                Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "incomplete percent escape",
                ))
            };
        }
        let mut written = 0;
        for &byte in &text[..count] {
            state = match state {
                State::Literal if byte == b'%' => State::EscapeStart,
                State::Literal if unreserved(byte) || RESERVED.contains(&byte) => {
                    raw[written] = byte;
                    written += 1;
                    State::Literal
                }
                State::Literal => {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "invalid literal URI byte",
                    ))
                }
                State::EscapeStart => State::EscapeEnd(escape_digit(byte)?),
                State::EscapeEnd(high) => {
                    raw[written] = (high << 4) | escape_digit(byte)?;
                    written += 1;
                    State::Literal
                }
            };
        }
        output.write_all(&raw[..written])?;
    }
}

enum State {
    Literal,
    EscapeStart,
    EscapeEnd(u8),
}

fn escape_digit(byte: u8) -> io::Result<u8> {
    hex_digit(byte).ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "invalid percent escape"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_all_byte_values_with_split_percent_escapes() {
        let original: Vec<_> = (0u8..=255).cycle().take(BUFFER_SIZE + 1).collect();
        let mut text = Vec::new();
        encode(original.as_slice(), &mut text).unwrap();
        assert!(text.starts_with(b"%00"));
        let split = text[..1].chain(&text[1..2]).chain(&text[2..]);
        let mut decoded = Vec::new();
        decode(split, &mut decoded).unwrap();
        assert_eq!(decoded, original);
    }
}
