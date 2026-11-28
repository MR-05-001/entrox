use std::io::{self, BufWriter, ErrorKind, Read, Write};
use std::str;

use crate::stream::read_chunk;

const BUFFER_SIZE: usize = 8 * 1024;

#[derive(Clone, Copy)]
pub enum Format {
    Ascii,
    Utf8,
    Utf16(ByteOrder),
    Utf32(ByteOrder),
}

#[derive(Clone, Copy)]
pub enum ByteOrder {
    Big,
    Little,
}

impl ByteOrder {
    fn read_u16(self, unit: [u8; 2]) -> u16 {
        match self {
            Self::Big => u16::from_be_bytes(unit),
            Self::Little => u16::from_le_bytes(unit),
        }
    }

    fn read_u32(self, unit: [u8; 4]) -> u32 {
        match self {
            Self::Big => u32::from_be_bytes(unit),
            Self::Little => u32::from_le_bytes(unit),
        }
    }

    fn u16_bytes(self, unit: u16) -> [u8; 2] {
        match self {
            Self::Big => unit.to_be_bytes(),
            Self::Little => unit.to_le_bytes(),
        }
    }

    fn u32_bytes(self, unit: u32) -> [u8; 4] {
        match self {
            Self::Big => unit.to_be_bytes(),
            Self::Little => unit.to_le_bytes(),
        }
    }
}

/// Encode valid UTF-8 as the selected text format, without adding a BOM.
pub fn encode(format: Format, input: impl Read, output: impl Write) -> io::Result<()> {
    match format {
        Format::Ascii => ascii(input, output),
        Format::Utf8 => utf8(input, output),
        Format::Utf16(order) => encode_chars(input, output, |scalar, output| {
            let mut units = [0; 2];
            for &unit in scalar.encode_utf16(&mut units).iter() {
                output.write_all(&order.u16_bytes(unit))?;
            }
            Ok(())
        }),
        Format::Utf32(order) => encode_chars(input, output, |scalar, output| {
            output.write_all(&order.u32_bytes(u32::from(scalar)))
        }),
    }
}

/// Decode the selected format to UTF-8, without stripping a BOM or replacing errors.
pub fn decode(format: Format, input: impl Read, output: impl Write) -> io::Result<()> {
    match format {
        Format::Ascii => ascii(input, output),
        Format::Utf8 => utf8(input, output),
        Format::Utf16(order) => decode_utf16(order, input, output),
        Format::Utf32(order) => decode_utf32(order, input, output),
    }
}

fn ascii(mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    let mut buffer = [0; BUFFER_SIZE];
    loop {
        let count = read_chunk(&mut input, &mut buffer)?;
        if count == 0 {
            return Ok(());
        }
        let chunk = &buffer[..count];
        if !chunk.is_ascii() {
            return Err(invalid("non-ASCII byte"));
        }
        output.write_all(chunk)?;
    }
}

fn utf8(input: impl Read, mut output: impl Write) -> io::Result<()> {
    read_utf8(input, |text| output.write_all(text.as_bytes()))
}

pub(crate) fn read_utf8(
    mut input: impl Read,
    mut consume: impl FnMut(&str) -> io::Result<()>,
) -> io::Result<()> {
    let mut buffer = [0; BUFFER_SIZE];
    let mut pending = 0;
    loop {
        let count = read_chunk(&mut input, &mut buffer[pending..])?;
        if count == 0 {
            return if pending == 0 {
                Ok(())
            } else {
                Err(invalid("incomplete UTF-8 character"))
            };
        }
        let end = pending + count;
        match str::from_utf8(&buffer[..end]) {
            Ok(text) => {
                consume(text)?;
                pending = 0;
            }
            Err(error) if error.error_len().is_none() => {
                let verified = error.valid_up_to();
                let text =
                    str::from_utf8(&buffer[..verified]).map_err(|_| invalid("invalid UTF-8"))?;
                consume(text)?;
                // Only a partial scalar (at most three bytes) crosses the boundary.
                buffer.copy_within(verified..end, 0);
                pending = end - verified;
            }
            Err(_) => return Err(invalid("invalid UTF-8")),
        }
    }
}

fn encode_chars<W: Write>(
    input: impl Read,
    output: W,
    mut write_char: impl FnMut(char, &mut BufWriter<W>) -> io::Result<()>,
) -> io::Result<()> {
    let mut output = BufWriter::with_capacity(BUFFER_SIZE, output);
    read_utf8(input, |text| {
        for scalar in text.chars() {
            write_char(scalar, &mut output)?;
        }
        Ok(())
    })?;
    output.flush()
}

fn decode_utf16(order: ByteOrder, input: impl Read, output: impl Write) -> io::Result<()> {
    let mut output = BufWriter::with_capacity(BUFFER_SIZE, output);
    let mut lead = None;
    read_units::<2>(input, |unit| {
        let code = order.read_u16(unit);
        let scalar = if let Some(first) = lead.take() {
            char::decode_utf16([first, code])
                .next()
                .and_then(Result::ok)
        } else if (0xd800..=0xdbff).contains(&code) {
            lead = Some(code);
            return Ok(());
        } else {
            char::from_u32(u32::from(code))
        };
        let scalar = scalar.ok_or_else(|| invalid("unpaired UTF-16 surrogate"))?;
        output.write_all(scalar.encode_utf8(&mut [0; 4]).as_bytes())
    })?;
    if lead.is_some() {
        return Err(invalid("unpaired UTF-16 surrogate"));
    }
    output.flush()
}

fn decode_utf32(order: ByteOrder, input: impl Read, output: impl Write) -> io::Result<()> {
    let mut output = BufWriter::with_capacity(BUFFER_SIZE, output);
    read_units::<4>(input, |unit| {
        let scalar =
            char::from_u32(order.read_u32(unit)).ok_or_else(|| invalid("invalid UTF-32 scalar"))?;
        output.write_all(scalar.encode_utf8(&mut [0; 4]).as_bytes())
    })?;
    output.flush()
}

fn read_units<const N: usize>(
    mut input: impl Read,
    mut consume: impl FnMut([u8; N]) -> io::Result<()>,
) -> io::Result<()> {
    let mut buffer = [0; BUFFER_SIZE];
    let mut pending = 0;
    loop {
        let count = read_chunk(&mut input, &mut buffer[pending..])?;
        if count == 0 {
            return if pending == 0 {
                Ok(())
            } else {
                Err(invalid("incomplete Unicode code unit"))
            };
        }
        let end = pending + count;
        let (units, tail) = buffer[..end].as_chunks::<N>();
        for &unit in units {
            consume(unit)?;
        }
        pending = tail.len();
        buffer.copy_within(end - pending..end, 0);
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_carries_split_scalars_without_changing_bytes() {
        let text = "\u{feff}Å€🙂e\u{301}\0".as_bytes();
        for split in 0..=text.len() {
            let mut output = Vec::new();
            encode(
                Format::Utf8,
                text[..split].chain(&text[split..]),
                &mut output,
            )
            .unwrap();
            assert_eq!(output, text);
        }
    }

    #[test]
    fn wide_formats_round_trip_at_every_possible_read_split() {
        let text = "\u{feff}Å€🙂e\u{301}\0".as_bytes();
        for order in [ByteOrder::Big, ByteOrder::Little] {
            for format in [Format::Utf16(order), Format::Utf32(order)] {
                let mut expected = Vec::new();
                encode(format, text, &mut expected).unwrap();
                for split in 0..=text.len() {
                    let mut output = Vec::new();
                    encode(format, text[..split].chain(&text[split..]), &mut output).unwrap();
                    assert_eq!(output, expected);
                }
                for split in 0..=expected.len() {
                    let mut output = Vec::new();
                    decode(
                        format,
                        expected[..split].chain(&expected[split..]),
                        &mut output,
                    )
                    .unwrap();
                    assert_eq!(output, text);
                }
            }
        }
    }

    #[test]
    fn utf8_does_not_emit_a_partial_or_invalid_scalar() {
        for tail in [b"\xf0\x9f\x99".as_slice(), b"\xf0\x9f\x99x"] {
            let mut output = Vec::new();
            let input = b"ok\xf0".as_slice().chain(&tail[1..]);
            assert_eq!(
                decode(Format::Utf8, input, &mut output).unwrap_err().kind(),
                ErrorKind::InvalidData
            );
            assert_eq!(output, b"ok");
        }
    }
}
