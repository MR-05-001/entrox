use std::fs::File;
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::sync::mpsc;

use crate::error::{EntroxError, Guardrail};
use crate::intel::{BudgetLedger, ChainStep};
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

        let mut spool = tempfile::tempfile()?;
        spool.write_all(&prefix)?;
        let total_after_prefix = (prefix.len() as u64) + (extra as u64);
        if total_after_prefix > cap {
            return Err(EntroxError::Guardrail(Guardrail::SourceInput));
        }
        spool.write_all(&chunk[..extra])?;
        hasher.update(&chunk[..extra]);

        let mut total_bytes = total_after_prefix;
        let mut middle_buf: Vec<u8> = chunk[..extra].to_vec();
        if middle_buf.len() > WINDOW_SAMPLE_BYTES {
            middle_buf.truncate(WINDOW_SAMPLE_BYTES);
        }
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
            // Keep middle centered around half of observed length using two snapshots.
            if middle_buf.len() < WINDOW_SAMPLE_BYTES {
                let space = WINDOW_SAMPLE_BYTES - middle_buf.len();
                middle_buf.extend_from_slice(&chunk[..n.min(space)]);
            } else if total_bytes >= PREFIX_SAMPLE_BYTES as u64 * 2
                && (total_bytes / 1024).is_multiple_of(16)
            {
                let copy_len = n.min(WINDOW_SAMPLE_BYTES);
                middle_buf.clear();
                middle_buf.extend_from_slice(&chunk[..copy_len]);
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
                execute_pipeline(checked, chain, max_output_bytes, ledger, output)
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
                    CheckedReplayReader::new(&*file, expected_bytes, expected_hash, ledger);
                execute_pipeline(checked, chain, max_output_bytes, ledger, output)
            }
            SampleSource::SpoolFile(file) => {
                file.seek(SeekFrom::Start(0))?;
                let checked =
                    CheckedReplayReader::new(&*file, expected_bytes, expected_hash, ledger);
                execute_pipeline(checked, chain, max_output_bytes, ledger, output)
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

    fn to_io_err(err: EntroxError) -> io::Error {
        match err {
            EntroxError::Guardrail(g) => io::Error::new(ErrorKind::FileTooLarge, g),
            EntroxError::Timeout => io::Error::new(ErrorKind::TimedOut, "timeout"),
            EntroxError::Io(e) => e,
            other => io::Error::other(other),
        }
    }
}

impl<R: Read> Read for CheckedReplayReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.ledger.check_cancelled().map_err(Self::to_io_err)?;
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
        self.hasher.update(&buf[..n]);
        self.bytes_read = self.bytes_read.saturating_add(n as u64);
        Ok(n)
    }
}

struct MetricsCappedWriter<W> {
    inner: W,
    written: u64,
    limit: u64,
    hasher: blake3::Hasher,
    preview: Vec<u8>,
}

impl<W: Write> MetricsCappedWriter<W> {
    fn new(inner: W, limit: u64) -> Self {
        Self {
            inner,
            written: 0,
            limit,
            hasher: blake3::Hasher::new(),
            preview: Vec::with_capacity(4096),
        }
    }
}

impl<W: Write> Write for MetricsCappedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next = self
            .written
            .checked_add(buf.len() as u64)
            .ok_or_else(|| io::Error::new(ErrorKind::FileTooLarge, Guardrail::ExpansionBudget))?;
        if next > self.limit {
            return Err(io::Error::new(
                ErrorKind::FileTooLarge,
                Guardrail::ExpansionBudget,
            ));
        }
        self.inner.write_all(buf)?;
        self.written = next;
        self.hasher.update(buf);
        if self.preview.len() < 4096 {
            let take = (4096 - self.preview.len()).min(buf.len());
            self.preview.extend_from_slice(&buf[..take]);
        }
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
            match self.rx.recv() {
                Ok(PipeMsg::Data(chunk)) => {
                    self.cur = chunk;
                    self.pos = 0;
                }
                Ok(PipeMsg::Eof) => {
                    self.done = true;
                    return Ok(0);
                }
                Err(_) => {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "upstream pipeline stage failed",
                    ));
                }
            }
        }
    }
}

struct ChannelWriter {
    tx: mpsc::SyncSender<PipeMsg>,
    buf: Vec<u8>,
}

impl ChannelWriter {
    fn new(tx: mpsc::SyncSender<PipeMsg>) -> Self {
        Self {
            tx,
            buf: Vec::with_capacity(PIPE_CHUNK_BYTES),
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

impl Write for ChannelWriter {
    fn write(&mut self, mut data: &[u8]) -> io::Result<usize> {
        let total = data.len();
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
    max_output_bytes: u64,
    ledger: &BudgetLedger,
    output: impl Write,
) -> Result<ReplayOutcome, EntroxError> {
    if chain.is_empty() {
        let mut input = input;
        let mut sink = MetricsCappedWriter::new(output, max_output_bytes);
        io::copy(&mut input, &mut sink).map_err(map_replay_err)?;
        sink.flush()?;
        return Ok(ReplayOutcome {
            output_bytes: sink.written,
            output_blake3: sink.hasher.finalize().to_hex().to_string(),
            preview_bytes: sink.preview,
        });
    }

    let executions: Vec<Execution> = chain
        .iter()
        .map(|step| {
            let param = step.param_arg();
            Execution::for_name(step.operation.spec().id, step.direction, param.as_deref())
        })
        .collect::<Result<_, _>>()?;

    if executions.len() == 1 {
        let mut sink = MetricsCappedWriter::new(output, max_output_bytes);
        executions[0]
            .run(input, &mut sink, max_output_bytes)
            .map_err(map_replay_err)?;
        sink.flush()?;
        return Ok(ReplayOutcome {
            output_bytes: sink.written,
            output_blake3: sink.hasher.finalize().to_hex().to_string(),
            preview_bytes: sink.preview,
        });
    }

    let _mem =
        ledger.try_reserve_mem((executions.len() - 1) * PIPE_QUEUE_DEPTH * PIPE_CHUNK_BYTES)?;
    let mut sink = MetricsCappedWriter::new(output, max_output_bytes);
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
                        let mut writer = ChannelWriter::new(tx);
                        exec.run(stage_in, &mut writer, max_output_bytes)?;
                        writer.finish_eof()
                    }));
                } else {
                    let prev = prev_rx.expect("middle stage receiver");
                    handles.push(scope.spawn(move || -> io::Result<()> {
                        let mut reader = ChannelReader::new(prev, ledger);
                        let mut writer = ChannelWriter::new(tx);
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
    Ok(ReplayOutcome {
        output_bytes: sink.written,
        output_blake3: sink.hasher.finalize().to_hex().to_string(),
        preview_bytes: sink.preview,
    })
}

fn is_higher_priority_err(candidate: &io::Error, current: Option<&io::Error>) -> bool {
    let Some(cur) = current else {
        return true;
    };
    let cand_guard = candidate
        .get_ref()
        .and_then(|c| c.downcast_ref::<Guardrail>())
        .is_some();
    let cur_guard = cur
        .get_ref()
        .and_then(|c| c.downcast_ref::<Guardrail>())
        .is_some();
    if cand_guard != cur_guard {
        return cand_guard;
    }
    cur.kind() == ErrorKind::BrokenPipe && candidate.kind() != ErrorKind::BrokenPipe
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
