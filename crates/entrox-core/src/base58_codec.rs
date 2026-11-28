use std::io::{self, ErrorKind, Read, Write};

use crate::{error::Guardrail, stream::read_chunk};

pub const MAX_RAW_BYTES: usize = 4 * 1024;
// A conservative bound for log_58(256), also covering leading zero digits.
pub const MAX_TEXT_BYTES: usize = MAX_RAW_BYTES * 138 / 100 + 1;

/// Encode a bounded byte sequence using the Bitcoin Base58 alphabet.
pub fn encode(input: impl Read, mut output: impl Write) -> io::Result<()> {
    let mut raw = [0; MAX_RAW_BYTES + 1];
    let bytes = read_bounded(input, &mut raw)?;
    let mut encoded = [0; MAX_TEXT_BYTES];
    let count = bs58::encode(bytes)
        .with_alphabet(bs58::Alphabet::BITCOIN)
        .onto(&mut encoded[..])
        .map_err(|_| limit_error())?;
    output.write_all(&encoded[..count])
}

/// Decode Bitcoin Base58, rejecting whitespace, invalid digits and excess bytes.
pub fn decode(input: impl Read, mut output: impl Write) -> io::Result<()> {
    let mut text = [0; MAX_TEXT_BYTES + 1];
    let encoded = read_bounded(input, &mut text)?;
    let mut raw = [0; MAX_RAW_BYTES];
    let count = bs58::decode(encoded)
        .with_alphabet(bs58::Alphabet::BITCOIN)
        .onto(&mut raw[..])
        .map_err(|error| match error {
            bs58::decode::Error::BufferTooSmall => limit_error(),
            _ => io::Error::new(ErrorKind::InvalidData, "invalid Bitcoin Base58 digit"),
        })?;
    output.write_all(&raw[..count])
}

fn read_bounded(mut input: impl Read, buffer: &mut [u8]) -> io::Result<&[u8]> {
    let mut filled = 0;
    while filled < buffer.len() {
        let count = read_chunk(&mut input, &mut buffer[filled..])?;
        if count == 0 {
            return Ok(&buffer[..filled]);
        }
        filled += count;
    }
    // The caller reserves one extra byte to detect an overrun.
    Err(limit_error())
}

fn limit_error() -> io::Error {
    io::Error::new(ErrorKind::FileTooLarge, Guardrail::Base58Bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_exact_raw_limit_in_both_directions() {
        for byte in [0, 0xff] {
            let raw = vec![byte; MAX_RAW_BYTES];
            let mut encoded = Vec::new();
            encode(raw.as_slice(), &mut encoded).unwrap();
            let mut decoded = Vec::new();
            decode(encoded.as_slice(), &mut decoded).unwrap();
            assert_eq!(decoded, raw);
        }
    }
}
