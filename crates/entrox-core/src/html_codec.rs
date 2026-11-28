use std::io::{self, BufWriter, ErrorKind, Read, Write};

use crate::{hex_codec::hex_digit, text_codec::read_utf8};

// The longest named reference body has 31 bytes; this also bounds numeric input.
const MAX_REFERENCE_BODY: usize = 64;

/// Escape the five common HTML metacharacters in a valid UTF-8 stream.
pub fn encode(input: impl Read, output: impl Write) -> io::Result<()> {
    let mut output = BufWriter::new(output);
    read_utf8(input, |text| {
        let bytes = text.as_bytes();
        let mut start = 0;
        for (i, &byte) in bytes.iter().enumerate() {
            let escaped: &[u8] = match byte {
                b'&' => b"&amp;",
                b'<' => b"&lt;",
                b'>' => b"&gt;",
                b'"' => b"&quot;",
                b'\'' => b"&#39;",
                _ => continue,
            };
            output.write_all(&bytes[start..i])?;
            output.write_all(escaped)?;
            start = i + 1;
        }
        output.write_all(&bytes[start..])
    })?;
    output.flush()
}

/// Decode one layer of semicolon-terminated references without browser error recovery.
pub fn decode(input: impl Read, output: impl Write) -> io::Result<()> {
    let mut output = BufWriter::new(output);
    let mut reference = [0; MAX_REFERENCE_BODY];
    let mut pending = None;
    read_utf8(input, |text| {
        for &byte in text.as_bytes() {
            if let Some(used) = &mut pending {
                if byte == b';' {
                    write_reference(&reference[..*used], &mut output)?;
                    pending = None;
                } else if *used == reference.len()
                    || !(byte.is_ascii_alphanumeric() || (byte == b'#' && *used == 0))
                {
                    return Err(invalid("invalid HTML reference"));
                } else {
                    reference[*used] = byte;
                    *used += 1;
                }
            } else if byte == b'&' {
                pending = Some(0);
            } else {
                output.write_all(&[byte])?;
            }
        }
        Ok(())
    })?;
    if pending.is_some() {
        return Err(invalid("unterminated HTML reference"));
    }
    output.flush()
}

fn write_reference(body: &[u8], output: &mut impl Write) -> io::Result<()> {
    if let Some(number) = body.strip_prefix(b"#") {
        let (digits, radix) = match number {
            [b'x' | b'X', digits @ ..] => (digits, 16),
            digits => (digits, 10),
        };
        let value = digits.iter().try_fold(0u32, |value, &byte| {
            let digit = u32::from(hex_digit(byte)?);
            if digit >= radix {
                return None;
            }
            value.checked_mul(radix)?.checked_add(digit)
        });
        let scalar = value
            .filter(|&value| value != 0)
            .and_then(char::from_u32)
            .ok_or_else(|| invalid("invalid numeric HTML reference"))?;
        output.write_all(scalar.encode_utf8(&mut [0; 4]).as_bytes())
    } else {
        let table = &html_escape::NAMED_ENTITIES;
        let index = table
            .binary_search_by(|(name, _)| name.cmp(&body))
            .map_err(|_| invalid("unknown named HTML reference"))?;
        output.write_all(table[index].1.as_bytes())
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entities_and_utf8_can_cross_every_read_boundary() {
        let input = "é&amp;&#x1f600;&CounterClockwiseContourIntegral;&NotEqualTilde;".as_bytes();
        let expected = "é&😀∳\u{2242}\u{338}".as_bytes();
        for split in 0..=input.len() {
            let mut output = Vec::new();
            decode(input[..split].chain(&input[split..]), &mut output).unwrap();
            assert_eq!(output, expected);
        }
    }

    #[test]
    fn rejects_oversized_or_split_unterminated_references() {
        let oversized = "&".to_owned() + &"a".repeat(MAX_REFERENCE_BODY + 1) + ";";
        for input in [oversized.as_bytes(), b"&amp"] {
            let error = decode(input[..1].chain(&input[1..]), io::sink()).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidData);
        }
    }

    #[test]
    fn encode_flushes_buffered_output_and_retries_interrupted_reads() {
        struct Interrupted<'a> {
            bytes: &'a [u8],
            calls: usize,
        }

        impl Read for Interrupted<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                self.calls += 1;
                if self.calls % 2 == 1 {
                    return Err(io::Error::from(ErrorKind::Interrupted));
                }
                let count = buffer.len().min(2);
                self.bytes.read(&mut buffer[..count])
            }
        }

        let mut encoded = Vec::new();
        encode(
            Interrupted {
                bytes: b"<A & 'B'>",
                calls: 0,
            },
            &mut encoded,
        )
        .unwrap();
        assert_eq!(encoded, b"&lt;A &amp; &#39;B&#39;&gt;");
    }
}
