use std::fs::File;
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::Duration;
use zeroize::Zeroizing;

use crate::error::{EntroxError, Guardrail};
use crate::intel::stats::is_unsafe_terminal_char;
use crate::intel::{BudgetLedger, ChainStep};
use crate::registry::Operation;
use crate::stream::read_chunk;
use crate::traits::Execution;

pub const PREFIX_SAMPLE_BYTES: usize = 64 * 1024;
pub const WINDOW_SAMPLE_BYTES: usize = 16 * 1024;
pub const DEFAULT_MAX_SPOOL_INPUT_BYTES: u64 = 512 * 1024 * 1024;
const PIPE_CHUNK_BYTES: usize = 64 * 1024;
const PIPE_QUEUE_DEPTH: usize = 4;

#[derive(Clone, Debug)]
pub struct SampleWindows {
    pub prefix: Vec<u8>,
    pub middle: Option<Vec<u8>>,
    pub tail: Option<Vec<u8>>,
    pub total_bytes: u64,
    pub blake3_hex: String,
    pub complete_in_prefix: bool,
}

pub enum TrialOutcome {
    Invalid,
    ValidSoFar(Vec<u8>),
    Complete(Vec<u8>),
}

enum SampleSource {
    InMemory(Vec<u8>),
    RegularFile { file: File, expected_len: u64 },
    SpoolFile(File),
}

pub struct SampledInput {
    pub windows: SampleWindows,
    source: SampleSource,
}

#[derive(Clone, Debug)]
pub struct ReplayOutcome {
    pub output_bytes: u64,
    pub output_blake3: String,
    pub preview_bytes: Vec<u8>,
    pub format_head_bytes: Vec<u8>,
    pub tail_bytes: Option<Vec<u8>>,
    pub utf8_valid: bool,
    pub terminal_safe: bool,
}

impl SampledInput {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let len = bytes.len();
        let blake3_hex = blake3::hash(bytes).to_hex().to_string();
        if len <= PREFIX_SAMPLE_BYTES {
            return Self {
                windows: SampleWindows {
                    prefix: bytes.to_vec(),
                    middle: None,
                    tail: None,
                    total_bytes: len as u64,
                    blake3_hex,
                    complete_in_prefix: true,
                },
                source: SampleSource::InMemory(bytes.to_vec()),
            };
        }
        let prefix = bytes[..PREFIX_SAMPLE_BYTES].to_vec();
        let mid_start = (len / 2)
            .saturating_sub(WINDOW_SAMPLE_BYTES / 2)
            .max(PREFIX_SAMPLE_BYTES);
        let mid_end = (mid_start + WINDOW_SAMPLE_BYTES).min(len);
        let middle = if mid_start < mid_end {
            Some(bytes[mid_start..mid_end].to_vec())
        } else {
            None
        };
        let tail_start = len.saturating_sub(WINDOW_SAMPLE_BYTES);
        let tail = Some(bytes[tail_start..].to_vec());
        Self {
            windows: SampleWindows {
                prefix,
                middle,
                tail,
                total_bytes: len as u64,
                blake3_hex,
                complete_in_prefix: false,
            },
            source: SampleSource::InMemory(bytes.to_vec()),
        }
    }

    pub fn from_file(mut file: File, max_input_bytes: Option<u64>) -> Result<Self, EntroxError> {
        let expected_len = file.metadata()?.len();
        if let Some(cap) = max_input_bytes {
            if expected_len > cap {
                return Err(EntroxError::Guardrail(Guardrail::SourceInput));
            }
        }
        if expected_len <= PREFIX_SAMPLE_BYTES as u64 {
            let mut buf = Vec::with_capacity(expected_len as usize);
            read_all_capped(&mut file, expected_len, &mut buf)?;
            let actual_len = buf.len() as u64;
            if actual_len != expected_len {
                return Err(EntroxError::Io(io::Error::new(
                    ErrorKind::InvalidData,
                    "input file changed during read",
                )));
            }
            let blake3_hex = blake3::hash(&buf).to_hex().to_string();
            return Ok(Self {
                windows: SampleWindows {
                    prefix: buf.clone(),
                    middle: None,
                    tail: None,
                    total_bytes: actual_len,
                    blake3_hex,
                    complete_in_prefix: true,
                },
                source: SampleSource::InMemory(buf),
            });
        }

        let windows = scan_windows(&mut file, Some(expected_len), max_input_bytes, None)?;
        if windows.total_bytes != expected_len {
            return Err(EntroxError::Io(io::Error::new(
                ErrorKind::InvalidData,
                "input file changed during read",
            )));
        }
        file.seek(SeekFrom::Start(0))?;
        Ok(Self {
            windows,
            source: SampleSource::RegularFile { file, expected_len },
        })
    }

    pub fn from_reader(
        mut reader: impl Read,
        max_input_bytes: Option<u64>,
    ) -> Result<Self, EntroxError> {
        let cap = max_input_bytes.unwrap_or(DEFAULT_MAX_SPOOL_INPUT_BYTES);
        let mut prefix = Vec::with_capacity(PREFIX_SAMPLE_BYTES.min(64 * 1024));
        let mut chunk = [0u8; 16 * 1024];
        let mut hasher = blake3::Hasher::new();

        while prefix.len() < PREFIX_SAMPLE_BYTES {
            let want = (PREFIX_SAMPLE_BYTES - prefix.len()).min(chunk.len());
            let n = read_chunk(&mut reader, &mut chunk[..want])?;
            if n == 0 {
                let total = prefix.len() as u64;
                if total > cap {
                    return Err(EntroxError::Guardrail(Guardrail::SourceInput));
                }
                return Ok(Self {
                    windows: SampleWindows {
                        blake3_hex: hasher.finalize().to_hex().to_string(),
                        prefix: prefix.clone(),
                        middle: None,
                        tail: None,
                        total_bytes: total,
                        complete_in_prefix: true,
                    },
                    source: SampleSource::InMemory(prefix),
                });
            }
            if (prefix.len() as u64).saturating_add(n as u64) > cap {
                return Err(EntroxError::Guardrail(Guardrail::SourceInput));
            }
            hasher.update(&chunk[..n]);
            prefix.extend_from_slice(&chunk[..n]);
        }

        // Probe one more chunk to detect exact-64KiB inputs without opening a temp spool.
        let extra = read_chunk(&mut reader, &mut chunk)?;
        if extra == 0 {
            return Ok(Self {
                windows: SampleWindows {
                    blake3_hex: hasher.finalize().to_hex().to_string(),
                    prefix: prefix.clone(),
                    middle: None,
                    tail: None,
                    total_bytes: prefix.len() as u64,
                    complete_in_prefix: true,
                },
                source: SampleSource::InMemory(prefix),
            });
        }

        let total_after_prefix = (prefix.len() as u64).saturating_add(extra as u64);
        if total_after_prefix > cap {
            return Err(EntroxError::Guardrail(Guardrail::SourceInput));
        }

        let mut spool = tempfile::tempfile()?;
        spool.write_all(&prefix)?;
        spool.write_all(&chunk[..extra])?;
        hasher.update(&chunk[..extra]);

        let mut total_bytes = total_after_prefix;
        let mut middle_buf: Vec<u8> = chunk[..extra].to_vec();
        if middle_buf.len() > WINDOW_SAMPLE_BYTES {
            middle_buf.truncate(WINDOW_SAMPLE_BYTES);
        }
        let mut next_mid_capture: u64 = (PREFIX_SAMPLE_BYTES as u64) * 2;
        let mut tail_ring = RingWindow::new(WINDOW_SAMPLE_BYTES);
        tail_ring.push_slice(&chunk[..extra]);

        loop {
            let n = read_chunk(&mut reader, &mut chunk)?;
            if n == 0 {
                break;
            }
            let next_total = total_bytes.saturating_add(n as u64);
            if next_total > cap {
                let _ = spool.set_len(0);
                return Err(EntroxError::Guardrail(Guardrail::SourceInput));
            }
            spool.write_all(&chunk[..n])?;
            hasher.update(&chunk[..n]);
            if middle_buf.len() < WINDOW_SAMPLE_BYTES {
                let space = WINDOW_SAMPLE_BYTES - middle_buf.len();
                middle_buf.extend_from_slice(&chunk[..n.min(space)]);
            } else if next_total >= next_mid_capture {
                let copy_len = n.min(WINDOW_SAMPLE_BYTES);
                middle_buf.clear();
                middle_buf.extend_from_slice(&chunk[..copy_len]);
                next_mid_capture = next_mid_capture.saturating_mul(2);
            }
            tail_ring.push_slice(&chunk[..n]);
            total_bytes = next_total;
        }
        spool.seek(SeekFrom::Start(0))?;
        Ok(Self {
            windows: SampleWindows {
                prefix,
                middle: (!middle_buf.is_empty()).then_some(middle_buf),
                tail: Some(tail_ring.into_vec()),
                total_bytes,
                blake3_hex: hasher.finalize().to_hex().to_string(),
                complete_in_prefix: false,
            },
            source: SampleSource::SpoolFile(spool),
        })
    }

    /// Read at most `max_bytes` from the start of the sampled input for linear token scanning.
    pub fn read_scan_prefix(&mut self, max_bytes: usize) -> Result<Vec<u8>, EntroxError> {
        let ledger = BudgetLedger::new(usize::MAX, usize::MAX, None);
        self.read_scan_prefix_checked(max_bytes, &ledger)
    }

    pub(crate) fn read_scan_prefix_checked(
        &mut self,
        max_bytes: usize,
        ledger: &BudgetLedger,
    ) -> Result<Vec<u8>, EntroxError> {
        ledger.check_cancelled()?;
        if self.windows.complete_in_prefix || max_bytes <= self.windows.prefix.len() {
            let take = max_bytes.min(self.windows.prefix.len());
            return Ok(self.windows.prefix[..take].to_vec());
        }
        match &mut self.source {
            SampleSource::InMemory(bytes) => {
                let take = max_bytes.min(bytes.len());
                Ok(bytes[..take].to_vec())
            }
            SampleSource::RegularFile { file, .. } | SampleSource::SpoolFile(file) => {
                file.seek(SeekFrom::Start(0))?;
                let mut reader = CheckedReplayReader::new(
                    file,
                    self.windows.total_bytes,
                    self.windows.blake3_hex.clone(),
                    ledger,
                );
                let capacity =
                    max_bytes.min(usize::try_from(self.windows.total_bytes).unwrap_or(usize::MAX));
                let mut out = Vec::with_capacity(capacity);
                io::copy(&mut (&mut reader).take(capacity as u64), &mut out)
                    .map_err(map_replay_err)?;
                io::copy(&mut reader, &mut io::sink()).map_err(map_replay_err)?;
                Ok(out)
            }
        }
    }

    pub fn replay_chain(
        &mut self,
        chain: &[ChainStep],
        max_output_bytes: u64,
        ledger: &BudgetLedger,
        output: impl Write,
    ) -> Result<ReplayOutcome, EntroxError> {
        ledger.check_cancelled()?;
        let expected_bytes = self.windows.total_bytes;
        let expected_hash = self.windows.blake3_hex.clone();

        match &mut self.source {
            SampleSource::InMemory(bytes) => {
                let checked =
                    CheckedReplayReader::new(&bytes[..], expected_bytes, expected_hash, ledger);
                execute_pipeline(
                    checked,
                    chain,
                    expected_bytes,
                    max_output_bytes,
                    ledger,
                    output,
                )
            }
            SampleSource::RegularFile { file, expected_len } => {
                let current_len = file.metadata()?.len();
                if current_len != *expected_len {
                    return Err(EntroxError::Io(io::Error::new(
                        ErrorKind::InvalidData,
                        "input file changed during analysis",
                    )));
                }
                file.seek(SeekFrom::Start(0))?;
                let checked =
                    CheckedReplayReader::new(&*file, expected_bytes, expected_hash.clone(), ledger);
                let res = execute_pipeline(
                    checked,
                    chain,
                    expected_bytes,
                    max_output_bytes,
                    ledger,
                    output,
                );
                if let Err(err) = res {
                    if !matches!(err, EntroxError::Timeout | EntroxError::Guardrail(_)) {
                        verify_regular_file_unchanged(file, *expected_len, &expected_hash)?;
                    }
                    return Err(err);
                }
                res
            }
            SampleSource::SpoolFile(file) => {
                file.seek(SeekFrom::Start(0))?;
                let checked =
                    CheckedReplayReader::new(&*file, expected_bytes, expected_hash, ledger);
                execute_pipeline(
                    checked,
                    chain,
                    expected_bytes,
                    max_output_bytes,
                    ledger,
                    output,
                )
            }
        }
    }
}

fn scan_windows(
    reader: &mut impl Read,
    expected_len: Option<u64>,
    max_input_bytes: Option<u64>,
    _unused: Option<()>,
) -> Result<SampleWindows, EntroxError> {
    let cap = max_input_bytes.unwrap_or(u64::MAX);
    let mut prefix = Vec::with_capacity(PREFIX_SAMPLE_BYTES);
    let mut middle: Option<Vec<u8>> = None;
    let mut tail_ring = RingWindow::new(WINDOW_SAMPLE_BYTES);
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total_bytes: u64 = 0;

    let mid_target = expected_len.map_or(u64::MAX, |len| {
        (len / 2)
            .saturating_sub(WINDOW_SAMPLE_BYTES as u64 / 2)
            .max(PREFIX_SAMPLE_BYTES as u64)
    });

    loop {
        let n = read_chunk(reader, &mut buf)?;
        if n == 0 {
            break;
        }
        let next_total = total_bytes.saturating_add(n as u64);
        if next_total > cap {
            return Err(EntroxError::Guardrail(Guardrail::SourceInput));
        }
        let chunk = &buf[..n];
        hasher.update(chunk);

        if prefix.len() < PREFIX_SAMPLE_BYTES {
            let take = (PREFIX_SAMPLE_BYTES - prefix.len()).min(chunk.len());
            prefix.extend_from_slice(&chunk[..take]);
        }

        if total_bytes <= mid_target && next_total > mid_target {
            let start = (mid_target - total_bytes) as usize;
            let take = (chunk.len() - start).min(WINDOW_SAMPLE_BYTES);
            let mut m = Vec::with_capacity(WINDOW_SAMPLE_BYTES);
            m.extend_from_slice(&chunk[start..start + take]);
            middle = Some(m);
        } else if let Some(m) = middle.as_mut() {
            if m.len() < WINDOW_SAMPLE_BYTES {
                let need = WINDOW_SAMPLE_BYTES - m.len();
                m.extend_from_slice(&chunk[..chunk.len().min(need)]);
            }
        }

        tail_ring.push_slice(chunk);
        total_bytes = next_total;
    }

    Ok(SampleWindows {
        complete_in_prefix: total_bytes <= PREFIX_SAMPLE_BYTES as u64,
        prefix,
        middle,
        tail: if total_bytes > PREFIX_SAMPLE_BYTES as u64 {
            Some(tail_ring.into_vec())
        } else {
            None
        },
        total_bytes,
        blake3_hex: hasher.finalize().to_hex().to_string(),
    })
}

fn read_all_capped(reader: &mut impl Read, expected_len: u64, dst: &mut Vec<u8>) -> io::Result<()> {
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = read_chunk(reader, &mut buf)?;
        if n == 0 {
            return Ok(());
        }
        if (dst.len() as u64).saturating_add(n as u64) > expected_len.saturating_add(1) {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "input file grew during read",
            ));
        }
        dst.extend_from_slice(&buf[..n]);
    }
}

struct RingWindow {
    cap: usize,
    buf: Vec<u8>,
}

impl RingWindow {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            buf: Vec::with_capacity(cap),
        }
    }

    fn push_slice(&mut self, slice: &[u8]) {
        if self.cap == 0 || slice.is_empty() {
            return;
        }
        if slice.len() >= self.cap {
            self.buf.clear();
            self.buf.extend_from_slice(&slice[slice.len() - self.cap..]);
            return;
        }
        let overflow = (self.buf.len() + slice.len()).saturating_sub(self.cap);
        if overflow > 0 {
            self.buf.drain(..overflow);
        }
        self.buf.extend_from_slice(slice);
    }

    fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

fn verify_regular_file_unchanged(
    file: &mut File,
    expected_len: u64,
    expected_hash: &str,
) -> Result<(), EntroxError> {
    let current_len = file.metadata()?.len();
    if current_len != expected_len {
        return Err(EntroxError::Io(io::Error::new(
            ErrorKind::InvalidData,
            "input file changed during analysis",
        )));
    }
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = read_chunk(file, &mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > expected_len {
            return Err(EntroxError::Io(io::Error::new(
                ErrorKind::InvalidData,
                "input changed between sampling and full replay",
            )));
        }
        hasher.update(&buf[..n]);
    }
    let actual = hasher.finalize().to_hex().to_string();
    if total != expected_len || actual != expected_hash {
        return Err(EntroxError::Io(io::Error::new(
            ErrorKind::InvalidData,
            "input changed between sampling and full replay",
        )));
    }
    Ok(())
}

fn ledger_err_to_io_err(err: EntroxError) -> io::Error {
    match err {
        EntroxError::Guardrail(g) => io::Error::new(ErrorKind::FileTooLarge, g),
        EntroxError::Timeout => io::Error::new(ErrorKind::TimedOut, "timeout"),
        EntroxError::Io(e) => e,
        other => io::Error::other(other),
    }
}

struct CheckedReplayReader<'a, R> {
    inner: R,
    hasher: blake3::Hasher,
    bytes_read: u64,
    expected_bytes: u64,
    expected_hash: String,
    ledger: &'a BudgetLedger,
    verified_eof: bool,
}

impl<'a, R: Read> CheckedReplayReader<'a, R> {
    fn new(inner: R, expected_bytes: u64, expected_hash: String, ledger: &'a BudgetLedger) -> Self {
        Self {
            inner,
            hasher: blake3::Hasher::new(),
            bytes_read: 0,
            expected_bytes,
            expected_hash,
            ledger,
            verified_eof: false,
        }
    }
}

impl<R: Read> Read for CheckedReplayReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.ledger
            .check_cancelled()
            .map_err(ledger_err_to_io_err)?;
        if buf.is_empty() {
            return Ok(0);
        }
        let n = read_chunk(&mut self.inner, buf)?;
        if n == 0 {
            if !self.verified_eof {
                let actual = self.hasher.clone().finalize().to_hex().to_string();
                if self.bytes_read != self.expected_bytes || actual != self.expected_hash {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "input changed between sampling and full replay",
                    ));
                }
                self.verified_eof = true;
            }
            return Ok(0);
        }
        let next = self.bytes_read.saturating_add(n as u64);
        if next > self.expected_bytes {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "input changed between sampling and full replay",
            ));
        }
        self.hasher.update(&buf[..n]);
        self.bytes_read = next;
        Ok(n)
    }
}

struct StreamingUtf8Check {
    pending: [u8; 4],
    pending_len: usize,
    utf8_valid: bool,
    terminal_safe: bool,
}

impl StreamingUtf8Check {
    fn new() -> Self {
        Self {
            pending: [0u8; 4],
            pending_len: 0,
            utf8_valid: true,
            terminal_safe: true,
        }
    }

    fn inspect_text(&mut self, text: &str) {
        if self.terminal_safe && text.chars().any(is_unsafe_terminal_char) {
            self.terminal_safe = false;
        }
    }

    fn push(&mut self, mut chunk: &[u8]) {
        if !self.utf8_valid || chunk.is_empty() {
            return;
        }
        while self.pending_len > 0 && !chunk.is_empty() {
            self.pending[self.pending_len] = chunk[0];
            self.pending_len += 1;
            chunk = &chunk[1..];
            match std::str::from_utf8(&self.pending[..self.pending_len]) {
                Ok(text) => {
                    let unsafe_char =
                        self.terminal_safe && text.chars().any(is_unsafe_terminal_char);
                    if unsafe_char {
                        self.terminal_safe = false;
                    }
                    self.pending_len = 0;
                    break;
                }
                Err(err) if err.error_len().is_some() => {
                    self.utf8_valid = false;
                    self.terminal_safe = false;
                    return;
                }
                Err(_) => {}
            }
        }
        if chunk.is_empty() {
            return;
        }
        match std::str::from_utf8(chunk) {
            Ok(text) => self.inspect_text(text),
            Err(err) => {
                if err.valid_up_to() > 0 {
                    let valid =
                        std::str::from_utf8(&chunk[..err.valid_up_to()]).expect("valid prefix");
                    self.inspect_text(valid);
                }
                if err.error_len().is_some() {
                    self.utf8_valid = false;
                    self.terminal_safe = false;
                } else {
                    let rest = &chunk[err.valid_up_to()..];
                    self.pending[..rest.len()].copy_from_slice(rest);
                    self.pending_len = rest.len();
                }
            }
        }
    }

    fn finish(self) -> (bool, bool) {
        if !self.utf8_valid || self.pending_len != 0 {
            (false, false)
        } else {
            (true, self.terminal_safe)
        }
    }
}

struct MetricsCappedWriter<'a, W> {
    inner: W,
    written: u64,
    remaining_expansion: &'a AtomicU64,
    hasher: blake3::Hasher,
    head: Vec<u8>,
    tail: RingWindow,
    utf8_check: StreamingUtf8Check,
    ledger: &'a BudgetLedger,
}

impl<'a, W: Write> MetricsCappedWriter<'a, W> {
    fn new(inner: W, remaining_expansion: &'a AtomicU64, ledger: &'a BudgetLedger) -> Self {
        Self {
            inner,
            written: 0,
            remaining_expansion,
            hasher: blake3::Hasher::new(),
            head: Vec::with_capacity(4096),
            tail: RingWindow::new(WINDOW_SAMPLE_BYTES),
            utf8_check: StreamingUtf8Check::new(),
            ledger,
        }
    }

    fn into_outcome(self) -> ReplayOutcome {
        let (utf8_valid, terminal_safe) = self.utf8_check.finish();
        let preview_len = self.head.len().min(4096);
        let mut preview_end = preview_len;
        if utf8_valid && self.head.len() > preview_len {
            // Trim trailing incomplete multi-byte codepoint so preview remains valid UTF-8.
            while preview_end > 0 && (self.head[preview_end] & 0b1100_0000) == 0b1000_0000 {
                preview_end -= 1;
            }
            if preview_end < preview_len && std::str::from_utf8(&self.head[..preview_end]).is_err()
            {
                preview_end = preview_len;
            }
        }
        let preview_bytes = self.head[..preview_end].to_vec();
        let tail_bytes = if self.written > PREFIX_SAMPLE_BYTES as u64 {
            Some(self.tail.into_vec())
        } else {
            None
        };
        ReplayOutcome {
            output_bytes: self.written,
            output_blake3: self.hasher.finalize().to_hex().to_string(),
            preview_bytes,
            format_head_bytes: self.head,
            tail_bytes,
            utf8_valid,
            terminal_safe,
        }
    }
}

impl<W: Write> Write for MetricsCappedWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.ledger
            .check_cancelled()
            .map_err(ledger_err_to_io_err)?;
        charge_expansion(self.remaining_expansion, buf.len())?;
        self.inner.write_all(buf)?;
        self.written += buf.len() as u64;
        self.hasher.update(buf);
        self.utf8_check.push(buf);
        if self.head.len() < PREFIX_SAMPLE_BYTES {
            let take = (PREFIX_SAMPLE_BYTES - self.head.len()).min(buf.len());
            self.head.extend_from_slice(&buf[..take]);
        }
        self.tail.push_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

enum PipeMsg {
    Data(Vec<u8>),
    Eof,
}

struct ChannelReader<'a> {
    rx: mpsc::Receiver<PipeMsg>,
    cur: Vec<u8>,
    pos: usize,
    done: bool,
    ledger: &'a BudgetLedger,
}

impl<'a> ChannelReader<'a> {
    fn new(rx: mpsc::Receiver<PipeMsg>, ledger: &'a BudgetLedger) -> Self {
        Self {
            rx,
            cur: Vec::new(),
            pos: 0,
            done: false,
            ledger,
        }
    }
}

impl Read for ChannelReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.done {
            return Ok(0);
        }
        loop {
            self.ledger
                .check_cancelled()
                .map_err(|e| io::Error::new(ErrorKind::TimedOut, e))?;
            if self.pos < self.cur.len() {
                let avail = &self.cur[self.pos..];
                let take = avail.len().min(buf.len());
                buf[..take].copy_from_slice(&avail[..take]);
                self.pos += take;
                if self.pos == self.cur.len() {
                    self.cur.clear();
                    self.pos = 0;
                }
                return Ok(take);
            }
            match self.rx.recv_timeout(Duration::from_millis(10)) {
                Ok(PipeMsg::Data(chunk)) => {
                    self.cur = chunk;
                    self.pos = 0;
                }
                Ok(PipeMsg::Eof) => {
                    self.done = true;
                    return Ok(0);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    self.ledger
                        .check_cancelled()
                        .map_err(ledger_err_to_io_err)?;
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "upstream pipeline stage failed",
                    ));
                }
            }
        }
    }
}

fn charge_expansion(remaining: &AtomicU64, bytes: usize) -> io::Result<()> {
    remaining
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            current.checked_sub(bytes as u64)
        })
        .map(|_| ())
        .map_err(|_| io::Error::new(ErrorKind::FileTooLarge, Guardrail::ExpansionBudget))
}

struct ChannelWriter<'a> {
    tx: mpsc::SyncSender<PipeMsg>,
    buf: Vec<u8>,
    remaining_expansion: &'a AtomicU64,
    ledger: &'a BudgetLedger,
}

impl<'a> ChannelWriter<'a> {
    fn new(
        tx: mpsc::SyncSender<PipeMsg>,
        remaining_expansion: &'a AtomicU64,
        ledger: &'a BudgetLedger,
    ) -> Self {
        Self {
            tx,
            buf: Vec::with_capacity(PIPE_CHUNK_BYTES),
            remaining_expansion,
            ledger,
        }
    }

    fn finish_eof(mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            let chunk = std::mem::take(&mut self.buf);
            self.tx
                .send(PipeMsg::Data(chunk))
                .map_err(|_| io::Error::from(ErrorKind::BrokenPipe))?;
        }
        self.tx
            .send(PipeMsg::Eof)
            .map_err(|_| io::Error::from(ErrorKind::BrokenPipe))
    }
}

impl Write for ChannelWriter<'_> {
    fn write(&mut self, mut data: &[u8]) -> io::Result<usize> {
        self.ledger
            .check_cancelled()
            .map_err(ledger_err_to_io_err)?;
        let total = data.len();
        charge_expansion(self.remaining_expansion, total)?;
        while !data.is_empty() {
            let space = PIPE_CHUNK_BYTES - self.buf.len();
            let take = space.min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() == PIPE_CHUNK_BYTES {
                let chunk = std::mem::replace(&mut self.buf, Vec::with_capacity(PIPE_CHUNK_BYTES));
                self.tx
                    .send(PipeMsg::Data(chunk))
                    .map_err(|_| io::Error::from(ErrorKind::BrokenPipe))?;
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            let chunk = std::mem::replace(&mut self.buf, Vec::with_capacity(PIPE_CHUNK_BYTES));
            self.tx
                .send(PipeMsg::Data(chunk))
                .map_err(|_| io::Error::from(ErrorKind::BrokenPipe))?;
        }
        Ok(())
    }
}

fn execute_pipeline<R: Read + Send>(
    input: R,
    chain: &[ChainStep],
    input_bytes: u64,
    max_output_bytes: u64,
    ledger: &BudgetLedger,
    output: impl Write,
) -> Result<ReplayOutcome, EntroxError> {
    let queue_bytes = chain
        .len()
        .saturating_sub(1)
        .saturating_mul((PIPE_QUEUE_DEPTH + 2) * PIPE_CHUNK_BYTES);
    let stage_bytes = chain
        .iter()
        .enumerate()
        .fold(0usize, |total, (index, step)| {
            let buffered = if matches!(step.operation, Operation::Railfence | Operation::Reverse) {
                let input_bound = if index == 0 {
                    input_bytes
                } else {
                    max_output_bytes
                };
                (input_bound.min(crate::classical::MAX_REVERSE_BYTES as u64) as usize)
                    .saturating_mul(4)
            } else {
                0
            };
            total
                .saturating_add(2 * PIPE_CHUNK_BYTES)
                .saturating_add(buffered)
        });
    let _memory = ledger.try_reserve_mem(
        queue_bytes
            .saturating_add(stage_bytes)
            .saturating_add(PREFIX_SAMPLE_BYTES + WINDOW_SAMPLE_BYTES + 4096),
    )?;
    let remaining_expansion = &AtomicU64::new(max_output_bytes);
    if chain.is_empty() {
        let mut input = input;
        let mut sink = MetricsCappedWriter::new(output, remaining_expansion, ledger);
        io::copy(&mut input, &mut sink).map_err(map_replay_err)?;
        sink.flush()?;
        return Ok(sink.into_outcome());
    }

    let executions: Vec<Execution> = chain
        .iter()
        .map(|step| {
            let param = step.param_arg().map(Zeroizing::new);
            Execution::for_name(
                step.operation.spec().id,
                step.direction,
                param.as_deref().map(String::as_str),
            )
        })
        .collect::<Result<_, _>>()?;

    if executions.len() == 1 {
        let mut sink = MetricsCappedWriter::new(output, remaining_expansion, ledger);
        executions[0]
            .run(input, &mut sink, max_output_bytes)
            .map_err(map_replay_err)?;
        sink.flush()?;
        return Ok(sink.into_outcome());
    }

    let mut sink = MetricsCappedWriter::new(output, remaining_expansion, ledger);
    let mut stage_results: Vec<io::Result<()>> = Vec::with_capacity(executions.len());
    let mut first_input = Some(input);

    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        let mut next_reader: Option<mpsc::Receiver<PipeMsg>> = None;

        for (idx, exec) in executions.iter().enumerate() {
            let is_first = idx == 0;
            let is_last = idx + 1 == executions.len();

            if is_last {
                let rx = next_reader.take().expect("previous stage receiver");
                let mut reader = ChannelReader::new(rx, ledger);
                let res = exec.run(&mut reader, &mut sink, max_output_bytes);
                stage_results.push(res);
            } else {
                let (tx, rx) = mpsc::sync_channel(PIPE_QUEUE_DEPTH);
                let prev_rx = next_reader.replace(rx);
                if is_first {
                    let stage_in = first_input.take().expect("first stage input");
                    handles.push(scope.spawn(move || -> io::Result<()> {
                        let mut writer = ChannelWriter::new(tx, remaining_expansion, ledger);
                        exec.run(stage_in, &mut writer, max_output_bytes)?;
                        writer.finish_eof()
                    }));
                } else {
                    let prev = prev_rx.expect("middle stage receiver");
                    handles.push(scope.spawn(move || -> io::Result<()> {
                        let mut reader = ChannelReader::new(prev, ledger);
                        let mut writer = ChannelWriter::new(tx, remaining_expansion, ledger);
                        exec.run(&mut reader, &mut writer, max_output_bytes)?;
                        writer.finish_eof()
                    }));
                }
            }
        }

        let last_res = stage_results.pop().unwrap_or(Ok(()));
        let mut first_err: Option<io::Error> = None;
        for handle in handles {
            match handle.join() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    if is_higher_priority_err(&e, first_err.as_ref()) {
                        first_err = Some(e);
                    }
                }
                Err(_) => {
                    first_err = Some(io::Error::other("pipeline stage panicked"));
                }
            }
        }
        if let Err(e) = last_res {
            if is_higher_priority_err(&e, first_err.as_ref()) {
                first_err = Some(e);
            }
        }
        match first_err {
            Some(e) => Err(map_replay_err(e)),
            None => Ok(()),
        }
    })?;

    sink.flush()?;
    Ok(sink.into_outcome())
}

fn is_higher_priority_err(candidate: &io::Error, current: Option<&io::Error>) -> bool {
    let Some(cur) = current else {
        return true;
    };
    let rank = |err: &io::Error| -> u8 {
        if err
            .get_ref()
            .and_then(|c| c.downcast_ref::<Guardrail>())
            .is_some()
        {
            4
        } else if err.kind() == ErrorKind::TimedOut {
            3
        } else if err.kind() == ErrorKind::BrokenPipe
            || err.to_string() == "upstream pipeline stage failed"
        {
            0
        } else {
            2
        }
    };
    rank(candidate) > rank(cur)
}

fn map_replay_err(err: io::Error) -> EntroxError {
    if err.kind() == ErrorKind::TimedOut {
        return EntroxError::Timeout;
    }
    if let Some(guardrail) = err
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<Guardrail>())
    {
        return EntroxError::Guardrail(*guardrail);
    }
    EntroxError::Io(err)
}
