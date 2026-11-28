use std::io::{self, BufWriter, ErrorKind, Read, Write};

use crate::stream::read_chunk;

const BUFFER_SIZE: usize = 8 * 1024;
const MAX_CODE_LEN: usize = 6;
const CODES: &[(u8, &[u8])] = &[
    (b'A', b".-"),
    (b'B', b"-..."),
    (b'C', b"-.-."),
    (b'D', b"-.."),
    (b'E', b"."),
    (b'F', b"..-."),
    (b'G', b"--."),
    (b'H', b"...."),
    (b'I', b".."),
    (b'J', b".---"),
    (b'K', b"-.-"),
    (b'L', b".-.."),
    (b'M', b"--"),
    (b'N', b"-."),
    (b'O', b"---"),
    (b'P', b".--."),
    (b'Q', b"--.-"),
    (b'R', b".-."),
    (b'S', b"..."),
    (b'T', b"-"),
    (b'U', b"..-"),
    (b'V', b"...-"),
    (b'W', b".--"),
    (b'X', b"-..-"),
    (b'Y', b"-.--"),
    (b'Z', b"--.."),
    (b'0', b"-----"),
    (b'1', b".----"),
    (b'2', b"..---"),
    (b'3', b"...--"),
    (b'4', b"....-"),
    (b'5', b"....."),
    (b'6', b"-...."),
    (b'7', b"--..."),
    (b'8', b"---.."),
    (b'9', b"----."),
    (b'.', b".-.-.-"),
    (b',', b"--..--"),
    (b':', b"---..."),
    (b'?', b"..--.."),
    (b'\'', b".----."),
    (b'!', b"-.-.--"),
    (b'-', b"-....-"),
    (b'/', b"-..-."),
    (b'(', b"-.--."),
    (b')', b"-.--.-"),
    (b'"', b".-..-."),
    (b'=', b"-...-"),
    (b'+', b".-.-."),
    (b'@', b".--.-."),
];

#[derive(Clone, Copy)]
enum State {
    Start,
    InWord,
    AfterWord,
}

/// Encode the supported ASCII repertoire using International Morse symbols.
pub fn encode(mut input: impl Read, output: impl Write) -> io::Result<()> {
    let mut output = BufWriter::new(output);
    let mut raw = [0; BUFFER_SIZE];
    let mut state = State::Start;
    loop {
        let count = read_chunk(&mut input, &mut raw)?;
        if count == 0 {
            if matches!(state, State::AfterWord) {
                return Err(invalid("trailing Morse word separator"));
            }
            return output.flush();
        }
        for &byte in &raw[..count] {
            if byte == b' ' {
                if !matches!(state, State::InWord) {
                    return Err(invalid("invalid Morse word separator"));
                }
                state = State::AfterWord;
                continue;
            }
            let upper = byte.to_ascii_uppercase();
            let code = CODES
                .iter()
                .find_map(|&(symbol, code)| (symbol == upper).then_some(code))
                .ok_or_else(|| invalid("unsupported Morse character"))?;
            let separator: &[u8] = match state {
                State::Start => b"",
                State::InWord => b" ",
                State::AfterWord => b" / ",
            };
            output.write_all(separator)?;
            output.write_all(code)?;
            state = State::InWord;
        }
    }
}

/// Decode strictly separated Morse tokens to uppercase ASCII.
pub fn decode(mut input: impl Read, output: impl Write) -> io::Result<()> {
    let mut output = BufWriter::new(output);
    let mut text = [0; BUFFER_SIZE];
    let mut token = [0; MAX_CODE_LEN];
    let mut used = 0;
    let mut state = State::Start;
    loop {
        let count = read_chunk(&mut input, &mut text)?;
        if count == 0 {
            if used != 0 {
                write_token(&token[..used], &mut state, &mut output)?;
            } else if !matches!(state, State::Start) {
                return Err(invalid("trailing Morse separator"));
            }
            if matches!(state, State::AfterWord) {
                return Err(invalid("trailing Morse word separator"));
            }
            return output.flush();
        }
        for &byte in &text[..count] {
            match byte {
                b' ' => {
                    write_token(&token[..used], &mut state, &mut output)?;
                    used = 0;
                }
                b'.' | b'-' | b'/' if used < token.len() => {
                    token[used] = byte;
                    used += 1;
                }
                _ => return Err(invalid("invalid or oversized Morse token")),
            }
        }
    }
}

fn write_token(token: &[u8], state: &mut State, output: &mut impl Write) -> io::Result<()> {
    if token == b"/" {
        if !matches!(state, State::InWord) {
            return Err(invalid("invalid Morse word separator"));
        }
        *state = State::AfterWord;
        return Ok(());
    }
    let symbol = CODES
        .iter()
        .find_map(|&(symbol, code)| (code == token).then_some(symbol))
        .ok_or_else(|| invalid("empty or unknown Morse token"))?;
    if matches!(state, State::AfterWord) {
        output.write_all(b" ")?;
    }
    output.write_all(&[symbol])?;
    *state = State::InWord;
    Ok(())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_the_full_repertoire_at_every_read_split() {
        let mut raw: Vec<_> = CODES.iter().map(|&(symbol, _)| symbol).collect();
        raw.insert(25, b' ');
        let mut encoded = Vec::new();
        encode(raw[..26].chain(&raw[26..]), &mut encoded).unwrap();
        for split in 0..=encoded.len() {
            let mut decoded = Vec::new();
            decode(encoded[..split].chain(&encoded[split..]), &mut decoded).unwrap();
            assert_eq!(decoded, raw);
        }
    }
}
