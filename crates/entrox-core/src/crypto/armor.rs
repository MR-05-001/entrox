use std::error::Error;
use std::fmt;
use std::io::{self, BufReader, ErrorKind, Read, Write};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use zeroize::Zeroizing;

use crate::stream::{read_chunk, RetryReader};

const COLUMNS_PER_LINE: usize = 64;
const BYTES_PER_LINE: usize = (COLUMNS_PER_LINE / 4) * 3;
const MAX_LINE_BYTES: usize = 256;
const MAX_OUTER_WHITESPACE: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArmorSpec {
    pub begin_marker: &'static str,
    pub end_marker: &'static str,
    pub allow_outer_whitespace: bool,
}

pub const AGE_ARMOR: ArmorSpec = ArmorSpec {
    begin_marker: "-----BEGIN AGE ENCRYPTED FILE-----",
    end_marker: "-----END AGE ENCRYPTED FILE-----",
    allow_outer_whitespace: true,
};

pub const ENTX_ARMOR: ArmorSpec = ArmorSpec {
    begin_marker: "-----BEGIN ENTROX ENCRYPTED FILE-----",
    end_marker: "-----END ENTROX ENCRYPTED FILE-----",
    allow_outer_whitespace: false,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArmorError {
    InvalidBeginMarker,
    BareCr,
    LineTooLong,
    EmptyLine,
    MissingPadding,
    ShortLineInMiddle,
    InvalidBase64,
    UnexpectedEof,
    TrailingData,
}

impl fmt::Display for ArmorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidBeginMarker => "invalid armor begin marker",
            Self::BareCr => "armor line contains bare carriage return",
            Self::LineTooLong => "armor line exceeds 64 characters",
            Self::EmptyLine => "unexpected empty line in armored body",
            Self::MissingPadding => "armor line has noncanonical base64 length",
            Self::ShortLineInMiddle => "short or padded armor line before end marker",
            Self::InvalidBase64 => "invalid base64 data in armored body",
            Self::UnexpectedEof => "unexpected end of armored data",
            Self::TrailingData => "trailing data after armor end marker",
        })
    }
}

impl Error for ArmorError {}

pub fn invalid_armor(reason: ArmorError) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, reason)
}

pub fn is_armor_error(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|source| source.downcast_ref::<ArmorError>())
        .is_some()
}

pub struct ArmorWriter<W> {
    inner: W,
    spec: ArmorSpec,
    buf: Zeroizing<Vec<u8>>,
    finished: bool,
}

impl<W: Write> ArmorWriter<W> {
    pub fn new(mut inner: W, spec: ArmorSpec) -> io::Result<Self> {
        inner.write_all(spec.begin_marker.as_bytes())?;
        inner.write_all(b"\n")?;
        Ok(Self {
            inner,
            spec,
            buf: Zeroizing::new(Vec::with_capacity(BYTES_PER_LINE)),
            finished: false,
        })
    }

    pub fn finish(mut self) -> io::Result<W> {
        if !self.buf.is_empty() {
            let mut line = [0u8; COLUMNS_PER_LINE];
            let n = STANDARD
                .encode_slice(self.buf.as_slice(), &mut line)
                .expect("buf.len() <= 48");
            self.inner.write_all(&line[..n])?;
            self.inner.write_all(b"\n")?;
            self.buf.clear();
        }
        self.inner.write_all(self.spec.end_marker.as_bytes())?;
        self.inner.write_all(b"\n")?;
        self.inner.flush()?;
        self.finished = true;
        Ok(self.inner)
    }
}

impl<W: Write> Write for ArmorWriter<W> {
    fn write(&mut self, mut data: &[u8]) -> io::Result<usize> {
        if self.finished {
            return Err(io::Error::new(
                ErrorKind::WriteZero,
                "armor writer already finished",
            ));
        }
        let total = data.len();
        while !data.is_empty() {
            let space = BYTES_PER_LINE - self.buf.len();
            let take = space.min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() == BYTES_PER_LINE {
                let mut line = [0u8; COLUMNS_PER_LINE];
                let n = STANDARD
                    .encode_slice(self.buf.as_slice(), &mut line)
                    .expect("full 48-byte line encodes to 64 chars");
                self.inner.write_all(&line[..n])?;
                self.inner.write_all(b"\n")?;
                self.buf.clear();
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

enum ReaderMode {
    Detecting,
    Binary,
    Armored,
}

/// Auto-detecting binary-or-armored reader wrapper.
pub struct ArmorReader<R> {
    inner: BufReader<RetryReader<R>>,
    spec: ArmorSpec,
    mode: ReaderMode,
    pending: Zeroizing<Vec<u8>>,
    pending_pos: usize,
    found_short_or_padded: bool,
    eof: bool,
}

impl<R: Read> ArmorReader<R> {
    pub fn new(inner: R, spec: ArmorSpec) -> Self {
        Self {
            inner: BufReader::new(RetryReader(inner)),
            spec,
            mode: ReaderMode::Detecting,
            pending: Zeroizing::new(Vec::new()),
            pending_pos: 0,
            found_short_or_padded: false,
            eof: false,
        }
    }

    fn detect(&mut self) -> io::Result<()> {
        let mut ws_buf = Vec::new();
        let mut first = [0u8; 1];

        let first_byte = loop {
            match self.inner.read(&mut first)? {
                0 => {
                    if ws_buf.is_empty() {
                        self.mode = ReaderMode::Binary;
                        self.eof = true;
                        return Ok(());
                    }
                    self.pending.extend_from_slice(&ws_buf);
                    self.mode = ReaderMode::Binary;
                    return Ok(());
                }
                _ => {
                    let byte = first[0];
                    if self.spec.allow_outer_whitespace && byte.is_ascii_whitespace() {
                        if ws_buf.len() >= MAX_OUTER_WHITESPACE {
                            self.pending.extend_from_slice(&ws_buf);
                            self.pending.push(byte);
                            self.mode = ReaderMode::Binary;
                            return Ok(());
                        }
                        ws_buf.push(byte);
                        continue;
                    }
                    break byte;
                }
            }
        };

        if first_byte != b'-' {
            self.pending.extend_from_slice(&ws_buf);
            self.pending.push(first_byte);
            self.mode = ReaderMode::Binary;
            return Ok(());
        }

        // Starts with '-'; must match the exact begin line.
        let mut line = Vec::with_capacity(self.spec.begin_marker.len() + 2);
        line.push(first_byte);
        let ended_with_nl = read_line_capped(&mut self.inner, &mut line, MAX_LINE_BYTES)?;
        if !ended_with_nl {
            return Err(invalid_armor(ArmorError::InvalidBeginMarker));
        }
        let stripped = strip_line_ending(&line).map_err(invalid_armor)?;
        if stripped != self.spec.begin_marker.as_bytes() {
            return Err(invalid_armor(ArmorError::InvalidBeginMarker));
        }
        self.mode = ReaderMode::Armored;
        Ok(())
    }

    fn read_next_armor_line(&mut self) -> io::Result<bool> {
        let mut line = Vec::with_capacity(COLUMNS_PER_LINE + 2);
        let ended_with_nl = read_line_capped(&mut self.inner, &mut line, MAX_LINE_BYTES)?;
        if line.is_empty() {
            return Err(invalid_armor(ArmorError::UnexpectedEof));
        }
        let stripped = strip_line_ending(&line).map_err(invalid_armor)?;
        if stripped == self.spec.end_marker.as_bytes() {
            self.consume_trailing(ended_with_nl)?;
            self.eof = true;
            return Ok(false);
        }
        if !ended_with_nl {
            return Err(invalid_armor(ArmorError::UnexpectedEof));
        }
        if self.found_short_or_padded {
            return Err(invalid_armor(ArmorError::ShortLineInMiddle));
        }
        if stripped.is_empty() {
            return Err(invalid_armor(ArmorError::EmptyLine));
        }
        if stripped.len() > COLUMNS_PER_LINE {
            return Err(invalid_armor(ArmorError::LineTooLong));
        }
        if stripped.len() % 4 != 0 {
            return Err(invalid_armor(ArmorError::MissingPadding));
        }
        if stripped.len() < COLUMNS_PER_LINE || stripped.contains(&b'=') {
            self.found_short_or_padded = true;
        }

        let mut decoded = [0u8; BYTES_PER_LINE];
        let count = STANDARD
            .decode_slice(stripped, &mut decoded)
            .map_err(|_| invalid_armor(ArmorError::InvalidBase64))?;
        self.pending.clear();
        self.pending_pos = 0;
        self.pending.extend_from_slice(&decoded[..count]);
        Ok(true)
    }

    fn consume_trailing(&mut self, had_nl: bool) -> io::Result<()> {
        if !had_nl {
            return Ok(());
        }
        let mut buf = [0u8; 256];
        if self.spec.allow_outer_whitespace {
            loop {
                let n = read_chunk(&mut self.inner, &mut buf)?;
                if n == 0 {
                    return Ok(());
                }
                if buf[..n].iter().any(|b| !b.is_ascii_whitespace()) {
                    return Err(invalid_armor(ArmorError::TrailingData));
                }
            }
        } else {
            let n = read_chunk(&mut self.inner, &mut buf[..1])?;
            if n != 0 {
                return Err(invalid_armor(ArmorError::TrailingData));
            }
            Ok(())
        }
    }
}

impl<R: Read> Read for ArmorReader<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        loop {
            if matches!(self.mode, ReaderMode::Detecting) {
                self.detect()?;
            }
            if self.pending_pos < self.pending.len() {
                let available = &self.pending[self.pending_pos..];
                let take = available.len().min(output.len());
                output[..take].copy_from_slice(&available[..take]);
                self.pending_pos += take;
                if self.pending_pos == self.pending.len() {
                    self.pending.clear();
                    self.pending_pos = 0;
                }
                return Ok(take);
            }
            if self.eof {
                return Ok(0);
            }
            match self.mode {
                ReaderMode::Detecting => unreachable!(),
                ReaderMode::Binary => {
                    let read = read_chunk(&mut self.inner, output)?;
                    if read == 0 {
                        self.eof = true;
                    }
                    return Ok(read);
                }
                ReaderMode::Armored => {
                    if !self.read_next_armor_line()? {
                        return Ok(0);
                    }
                }
            }
        }
    }
}

fn read_line_capped(input: &mut impl Read, out: &mut Vec<u8>, max_len: usize) -> io::Result<bool> {
    let mut byte = [0u8; 1];
    loop {
        if out.len() >= max_len {
            return Err(invalid_armor(ArmorError::LineTooLong));
        }
        match read_chunk(input, &mut byte)? {
            0 => return Ok(false),
            _ => {
                out.push(byte[0]);
                if byte[0] == b'\n' {
                    return Ok(true);
                }
            }
        }
    }
}

fn strip_line_ending(line: &[u8]) -> Result<&[u8], ArmorError> {
    let without_nl = line.strip_suffix(b"\n").unwrap_or(line);
    let body = if line.ends_with(b"\r\n") {
        without_nl.strip_suffix(b"\r").unwrap_or(without_nl)
    } else {
        without_nl
    };
    if body.contains(&b'\r') {
        return Err(ArmorError::BareCr);
    }
    Ok(body)
}
