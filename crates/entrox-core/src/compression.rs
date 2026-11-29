use std::cell::Cell;
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};

use flate2::bufread::GzDecoder;
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use flate2::{Compression, Decompress, FlushDecompress, Status};

use crate::{error::Guardrail, stream::RetryReader};

pub const DEFAULT_MAX_EXPANDED_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const BUFFER_SIZE: usize = 64 * 1024;
const MAX_CONSECUTIVE_EMPTY_GZIP_MEMBERS: usize = 1024;
const MAX_TOTAL_EMPTY_GZIP_MEMBERS_BASE: usize = MAX_CONSECUTIVE_EMPTY_GZIP_MEMBERS * 2;
const EMPTY_GZIP_MEMBER_OUTPUT_STRIDE: u64 = 64;

#[derive(Clone, Copy)]
pub enum Format {
    Deflate,
    Gzip,
    Zlib,
}

pub fn compress(format: Format, input: impl Read, output: impl Write) -> io::Result<()> {
    let mut input = RetryReader(input);
    match format {
        Format::Deflate => {
            let mut encoder = DeflateEncoder::new(output, Compression::default());
            io::copy(&mut input, &mut encoder)?;
            encoder.finish()?;
        }
        Format::Gzip => {
            let mut encoder = GzEncoder::new(output, Compression::default());
            io::copy(&mut input, &mut encoder)?;
            encoder.finish()?;
        }
        Format::Zlib => {
            let mut encoder = ZlibEncoder::new(output, Compression::default());
            io::copy(&mut input, &mut encoder)?;
            encoder.finish()?;
        }
    }
    Ok(())
}

pub fn decompress(
    format: Format,
    input: impl Read,
    mut output: impl Write,
    max_expanded_bytes: u64,
) -> io::Result<()> {
    let remaining = Cell::new(max_expanded_bytes);
    match format {
        Format::Gzip => io::copy(&mut gzip_decoder(input, &remaining), &mut output)?,
        Format::Deflate | Format::Zlib => io::copy(
            &mut ExpansionLimit {
                reader: InflateReader::new(
                    BufReader::with_capacity(BUFFER_SIZE, RetryReader(input)),
                    matches!(format, Format::Zlib),
                ),
                remaining: &remaining,
            },
            &mut output,
        )?,
    };
    Ok(())
}

pub(crate) fn gzip_decoder<'a>(input: impl Read + 'a, remaining: &'a Cell<u64>) -> impl Read + 'a {
    ExpansionLimit {
        reader: MultiGzReader::new(BufReader::with_capacity(BUFFER_SIZE, RetryReader(input))),
        remaining,
    }
}

struct MultiGzReader<R> {
    decoder: Option<GzDecoder<R>>,
    member_produced: bool,
    consecutive_empty_members: usize,
    total_empty_members: usize,
    total_output_bytes: u64,
}

impl<R: BufRead> MultiGzReader<R> {
    fn new(input: R) -> Self {
        Self {
            decoder: Some(GzDecoder::new(input)),
            member_produced: false,
            consecutive_empty_members: 0,
            total_empty_members: 0,
            total_output_bytes: 0,
        }
    }
}

impl<R: BufRead> Read for MultiGzReader<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        loop {
            let Some(decoder) = self.decoder.as_mut() else {
                return Ok(0);
            };
            let count = decoder.read(output)?;
            if count != 0 {
                self.member_produced = true;
                self.consecutive_empty_members = 0;
                self.total_output_bytes = self.total_output_bytes.saturating_add(count as u64);
                return Ok(count);
            }
            if !self.member_produced {
                self.consecutive_empty_members += 1;
                self.total_empty_members += 1;
                let max_total = MAX_TOTAL_EMPTY_GZIP_MEMBERS_BASE.saturating_add(
                    usize::try_from(self.total_output_bytes / EMPTY_GZIP_MEMBER_OUTPUT_STRIDE)
                        .unwrap_or(usize::MAX),
                );
                if self.consecutive_empty_members > MAX_CONSECUTIVE_EMPTY_GZIP_MEMBERS
                    || self.total_empty_members > max_total
                {
                    self.decoder = None;
                    return Err(io::Error::new(
                        ErrorKind::FileTooLarge,
                        Guardrail::Decompression,
                    ));
                }
            }
            self.member_produced = false;
            let mut inner = self.decoder.take().expect("active decoder").into_inner();
            if inner.fill_buf()?.is_empty() {
                return Ok(0);
            }
            self.decoder = Some(GzDecoder::new(inner));
        }
    }
}

struct ExpansionLimit<'a, R> {
    reader: R,
    remaining: &'a Cell<u64>,
}

impl<R: Read> Read for ExpansionLimit<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        // Reading one byte beyond the budget distinguishes exact EOF from overflow.
        let probe_limit = self.remaining.get().saturating_add(1);
        let capacity = buffer
            .len()
            .min(usize::try_from(probe_limit).unwrap_or(usize::MAX));
        let count = self.reader.read(&mut buffer[..capacity])?;
        // Reading an outer gzip stage may also have charged an inner stage.
        let remaining = self
            .remaining
            .get()
            .checked_sub(count as u64)
            .ok_or_else(|| io::Error::new(ErrorKind::FileTooLarge, Guardrail::Decompression))?;
        self.remaining.set(remaining);
        Ok(count)
    }
}

struct InflateReader<R> {
    input: R,
    decoder: Decompress,
    stream_end: bool,
}

impl<R> InflateReader<R> {
    fn new(input: R, zlib_header: bool) -> Self {
        Self {
            input,
            decoder: Decompress::new(zlib_header),
            stream_end: false,
        }
    }
}

impl<R: BufRead> Read for InflateReader<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        loop {
            let input = self.input.fill_buf()?;
            let eof = input.is_empty();
            if self.stream_end {
                return if eof {
                    Ok(0)
                } else {
                    Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "trailing data after compressed stream",
                    ))
                };
            }

            let before_in = self.decoder.total_in();
            let before_out = self.decoder.total_out();
            let status = self
                .decoder
                .decompress(input, output, FlushDecompress::None)
                .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))?;
            let consumed = (self.decoder.total_in() - before_in) as usize;
            let produced = (self.decoder.total_out() - before_out) as usize;
            self.input.consume(consumed);
            self.stream_end = status == Status::StreamEnd;
            if produced != 0 {
                return Ok(produced);
            }
            // EOF alone is not evidence that the backend saw the final block or footer.
            if !self.stream_end && consumed == 0 {
                return Err(io::Error::from(if eof {
                    ErrorKind::UnexpectedEof
                } else {
                    ErrorKind::InvalidData
                }));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inflate_completion_and_trailing_checks_work_across_small_buffers() {
        let raw: Vec<_> = (0u8..=255).cycle().take(65_537).collect();
        for (format, zlib_header) in [(Format::Deflate, false), (Format::Zlib, true)] {
            let mut compressed = Vec::new();
            compress(format, raw.as_slice(), &mut compressed).unwrap();
            let mut trailing = compressed.clone();
            trailing.push(0);

            for (input, expected) in [
                (compressed.as_slice(), Ok(())),
                (
                    &compressed[..compressed.len() - 1],
                    Err(ErrorKind::UnexpectedEof),
                ),
                (trailing.as_slice(), Err(ErrorKind::InvalidData)),
            ] {
                let mut reader =
                    InflateReader::new(BufReader::with_capacity(1, input), zlib_header);
                let mut decoded = Vec::new();
                let mut buffer = [0; 11];
                let result = loop {
                    match reader.read(&mut buffer) {
                        Ok(0) => break Ok(()),
                        Ok(count) => decoded.extend_from_slice(&buffer[..count]),
                        Err(error) => break Err(error.kind()),
                    }
                };
                assert_eq!(result, expected);
                if result.is_ok() {
                    assert_eq!(decoded, raw);
                }
            }
        }
    }

    #[test]
    fn interrupted_reads_are_retried_across_all_formats() {
        struct Interrupted<'a> {
            bytes: &'a [u8],
            calls: usize,
        }

        impl Read for Interrupted<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                self.calls += 1;
                if self.calls % 2 == 1 {
                    return Err(io::Error::from(io::ErrorKind::Interrupted));
                }
                let count = buffer.len().min(5);
                self.bytes.read(&mut buffer[..count])
            }
        }

        let raw = b"interrupted compression round trip payload";
        for format in [Format::Deflate, Format::Gzip, Format::Zlib] {
            let mut compressed = Vec::new();
            compress(
                format,
                Interrupted {
                    bytes: raw,
                    calls: 0,
                },
                &mut compressed,
            )
            .unwrap();
            let mut decoded = Vec::new();
            decompress(
                format,
                Interrupted {
                    bytes: &compressed,
                    calls: 0,
                },
                &mut decoded,
                raw.len() as u64,
            )
            .unwrap();
            assert_eq!(decoded, raw);
        }
    }

    #[test]
    fn empty_gzip_members_do_not_consume_bytes_and_excess_consecutive_members_abort() {
        let mut empty_member = Vec::new();
        compress(Format::Gzip, b"".as_slice(), &mut empty_member).unwrap();
        let mut nonempty_member = Vec::new();
        compress(Format::Gzip, b"a".as_slice(), &mut nonempty_member).unwrap();

        let mut ok_stream = Vec::new();
        for _ in 0..MAX_CONSECUTIVE_EMPTY_GZIP_MEMBERS {
            ok_stream.extend_from_slice(&empty_member);
        }
        ok_stream.extend_from_slice(&nonempty_member);
        for _ in 0..MAX_CONSECUTIVE_EMPTY_GZIP_MEMBERS {
            ok_stream.extend_from_slice(&empty_member);
        }
        let mut decoded = Vec::new();
        decompress(Format::Gzip, ok_stream.as_slice(), &mut decoded, 1).unwrap();
        assert_eq!(decoded, b"a");

        let mut too_many_empty = Vec::new();
        for _ in 0..=MAX_CONSECUTIVE_EMPTY_GZIP_MEMBERS {
            too_many_empty.extend_from_slice(&empty_member);
        }
        let error =
            decompress(Format::Gzip, too_many_empty.as_slice(), io::sink(), 1024).unwrap_err();
        assert!(matches!(
            crate::EntroxError::from(error),
            crate::EntroxError::Guardrail(Guardrail::Decompression)
        ));

        // Alternating 1,024 empty + 1-byte blocks cannot defeat empty-member bounds indefinitely.
        let mut alternating = ok_stream;
        alternating.extend_from_slice(&empty_member);
        alternating.extend_from_slice(&nonempty_member);
        let alt_err =
            decompress(Format::Gzip, alternating.as_slice(), io::sink(), 1024).unwrap_err();
        assert!(matches!(
            crate::EntroxError::from(alt_err),
            crate::EntroxError::Guardrail(Guardrail::Decompression)
        ));
    }
}
