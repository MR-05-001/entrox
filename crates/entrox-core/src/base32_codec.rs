use std::io::{self, ErrorKind, Read, Write};

const RAW_GROUP: usize = 5;
const TEXT_GROUP: usize = 8;
const GROUPS_PER_BATCH: usize = 1024;

#[derive(Clone, Copy)]
pub enum Variant {
    Standard,
    ExtendedHex,
}

impl Variant {
    fn alphabet(self) -> &'static [u8; 32] {
        match self {
            Self::Standard => b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
            Self::ExtendedHex => b"0123456789ABCDEFGHIJKLMNOPQRSTUV",
        }
    }

    fn digit(self, byte: u8) -> Option<u8> {
        match (self, byte) {
            (Self::Standard, b'A'..=b'Z') => Some(byte - b'A'),
            (Self::Standard, b'2'..=b'7') => Some(byte - b'2' + 26),
            (Self::ExtendedHex, b'0'..=b'9') => Some(byte - b'0'),
            (Self::ExtendedHex, b'A'..=b'V') => Some(byte - b'A' + 10),
            _ => None,
        }
    }
}

/// Encode uppercase RFC 4648 Base32 with canonical padding and no line breaks.
pub fn encode(variant: Variant, mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    let mut raw = [0; RAW_GROUP * GROUPS_PER_BATCH];
    let mut text = [0; TEXT_GROUP * GROUPS_PER_BATCH];
    let alphabet = variant.alphabet();
    loop {
        let count = read_batch(&mut input, &mut raw)?;
        let encoded = &mut text[..count.div_ceil(RAW_GROUP) * TEXT_GROUP];
        let (groups, _) = encoded.as_chunks_mut::<TEXT_GROUP>();
        for (bytes, group) in raw[..count].chunks(RAW_GROUP).zip(groups) {
            let bits = bytes
                .iter()
                .fold(0u64, |bits, &byte| (bits << 8) | u64::from(byte))
                << ((RAW_GROUP - bytes.len()) * 8);
            let digits = (bytes.len() * 8).div_ceil(5);
            for (i, slot) in group[..digits].iter_mut().enumerate() {
                *slot = alphabet[((bits >> (35 - 5 * i)) & 31) as usize];
            }
            group[digits..].fill(b'=');
        }
        output.write_all(encoded)?;
        if count < raw.len() {
            return Ok(());
        }
    }
}

/// Decode canonical padded Base32. A padded group must be the last one.
pub fn decode(variant: Variant, mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    let mut text = [0; TEXT_GROUP * GROUPS_PER_BATCH];
    let mut raw = [0; RAW_GROUP * GROUPS_PER_BATCH];
    let mut seen_padding = false;
    loop {
        let count = read_batch(&mut input, &mut text)?;
        let (groups, trailing) = text[..count].as_chunks::<TEXT_GROUP>();
        if !trailing.is_empty() {
            return Err(invalid("incomplete Base32 group"));
        }
        let mut written = 0;
        for group in groups {
            if seen_padding {
                return Err(invalid("data follows Base32 padding"));
            }
            let count = decode_group(variant, group, &mut raw[written..])?;
            written += count;
            seen_padding = count < RAW_GROUP;
        }
        output.write_all(&raw[..written])?;
        if count < text.len() {
            return Ok(());
        }
    }
}

fn decode_group(
    variant: Variant,
    group: &[u8; TEXT_GROUP],
    output: &mut [u8],
) -> io::Result<usize> {
    let digits = group
        .iter()
        .position(|&byte| byte == b'=')
        .unwrap_or(TEXT_GROUP);
    if !matches!(digits, 2 | 4 | 5 | 7 | 8) || group[digits..].iter().any(|&byte| byte != b'=') {
        return Err(invalid("invalid Base32 padding"));
    }
    let mut bits = 0u64;
    for &byte in &group[..digits] {
        let digit = variant
            .digit(byte)
            .ok_or_else(|| invalid("invalid Base32 digit"))?;
        bits = (bits << 5) | u64::from(digit);
    }
    let count = digits * 5 / 8;
    let unused = digits * 5 % 8;
    if bits & ((1 << unused) - 1) != 0 {
        return Err(invalid("nonzero unused Base32 bits"));
    }
    let raw = (bits >> unused).to_be_bytes();
    output[..count].copy_from_slice(&raw[raw.len() - count..]);
    Ok(count)
}

fn read_batch(input: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    // A short read does not end a group; only EOF can end the final batch.
    while filled < buffer.len() {
        match input.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_binary_across_batch_and_read_boundaries() {
        let batch = RAW_GROUP * GROUPS_PER_BATCH;
        for size in batch - RAW_GROUP..=batch + RAW_GROUP {
            let raw: Vec<_> = (0u8..=255).cycle().take(size).collect();
            for variant in [Variant::Standard, Variant::ExtendedHex] {
                let mut text = Vec::new();
                encode(variant, raw[..1].chain(&raw[1..]), &mut text).unwrap();
                assert_eq!(text.len(), size.div_ceil(RAW_GROUP) * TEXT_GROUP);
                let mut decoded = Vec::new();
                decode(variant, text[..3].chain(&text[3..]), &mut decoded).unwrap();
                assert_eq!(decoded, raw);
            }
        }
    }

    #[test]
    fn rejects_data_after_padding_on_a_batch_boundary() {
        let mut text = vec![b'A'; TEXT_GROUP * (GROUPS_PER_BATCH - 1)];
        text.extend_from_slice(b"MY======AAAAAAAA");
        let error = decode(Variant::Standard, text.as_slice(), io::sink()).unwrap_err();
        assert_eq!(error.to_string(), "data follows Base32 padding");
    }
}
