use std::io::{self, ErrorKind, Read, Write};

use aes_gcm::{
    aead::{AeadInOut, KeyInit, Nonce},
    Aes256Gcm,
};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use zeroize::Zeroizing;

use crate::stream::{read_chunk, RetryReader};

pub const TAG_SIZE: usize = 16;

pub(crate) enum StreamBackend {
    AgeChaCha20Poly1305 {
        cipher: ChaCha20Poly1305,
    },
    EntxXChaCha20Poly1305 {
        cipher: XChaCha20Poly1305,
        header_hash: [u8; 32],
    },
    EntxAes256Gcm {
        cipher: Box<Aes256Gcm>,
        header_hash: [u8; 32],
    },
}

impl StreamBackend {
    pub(crate) fn age(payload_key: &[u8; 32]) -> Self {
        Self::AgeChaCha20Poly1305 {
            cipher: ChaCha20Poly1305::new(payload_key.into()),
        }
    }

    pub(crate) fn entx_xchacha(file_key: &[u8; 32], header_hash: [u8; 32]) -> Self {
        Self::EntxXChaCha20Poly1305 {
            cipher: XChaCha20Poly1305::new(file_key.into()),
            header_hash,
        }
    }

    pub(crate) fn entx_aes_gcm(file_key: &[u8; 32], header_hash: [u8; 32]) -> Self {
        Self::EntxAes256Gcm {
            cipher: Box::new(Aes256Gcm::new(file_key.into())),
            header_hash,
        }
    }

    fn max_chunk_index(&self) -> u64 {
        match self {
            // 11-byte counter practically unbounded within u64; guard overflow.
            Self::AgeChaCha20Poly1305 { .. } => u64::MAX - 1,
            // Max ENTX chunk index = 2^32 - 2 (never wraps).
            Self::EntxXChaCha20Poly1305 { .. } | Self::EntxAes256Gcm { .. } => {
                u64::from(u32::MAX - 1)
            }
        }
    }

    fn encrypt_chunk(&self, idx: u64, is_final: bool, buf: &mut Vec<u8>) -> io::Result<()> {
        let final_byte = u8::from(is_final);
        let result = match self {
            Self::AgeChaCha20Poly1305 { cipher } => {
                let nonce = age_nonce(idx, final_byte);
                cipher.encrypt_in_place(&nonce, b"", buf)
            }
            Self::EntxXChaCha20Poly1305 {
                cipher,
                header_hash,
            } => {
                let idx_u32 = u32::try_from(idx)
                    .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "chunk limit"))?;
                let nonce = entx_xchacha_nonce(idx_u32, final_byte);
                let aad = if idx == 0 { &header_hash[..] } else { b"" };
                cipher.encrypt_in_place(&nonce, aad, buf)
            }
            Self::EntxAes256Gcm {
                cipher,
                header_hash,
            } => {
                let idx_u32 = u32::try_from(idx)
                    .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "chunk limit"))?;
                let nonce = entx_aes_nonce(idx_u32, final_byte);
                let aad = if idx == 0 { &header_hash[..] } else { b"" };
                cipher.encrypt_in_place(&nonce, aad, buf)
            }
        };
        result.map_err(|_| io::Error::new(ErrorKind::InvalidData, "AEAD encryption error"))
    }

    fn decrypt_chunk(&self, idx: u64, is_final: bool, buf: &mut Vec<u8>) -> io::Result<()> {
        let final_byte = u8::from(is_final);
        let result = match self {
            Self::AgeChaCha20Poly1305 { cipher } => {
                let nonce = age_nonce(idx, final_byte);
                cipher.decrypt_in_place(&nonce, b"", buf)
            }
            Self::EntxXChaCha20Poly1305 {
                cipher,
                header_hash,
            } => {
                let idx_u32 = u32::try_from(idx)
                    .map_err(|_| io::Error::new(ErrorKind::InvalidData, "chunk limit"))?;
                let nonce = entx_xchacha_nonce(idx_u32, final_byte);
                let aad = if idx == 0 { &header_hash[..] } else { b"" };
                cipher.decrypt_in_place(&nonce, aad, buf)
            }
            Self::EntxAes256Gcm {
                cipher,
                header_hash,
            } => {
                let idx_u32 = u32::try_from(idx)
                    .map_err(|_| io::Error::new(ErrorKind::InvalidData, "chunk limit"))?;
                let nonce = entx_aes_nonce(idx_u32, final_byte);
                let aad = if idx == 0 { &header_hash[..] } else { b"" };
                cipher.decrypt_in_place(&nonce, aad, buf)
            }
        };
        result.map_err(|_| io::Error::new(ErrorKind::InvalidData, "AEAD authentication failed"))
    }
}

fn age_nonce(idx: u64, is_final: u8) -> Nonce<ChaCha20Poly1305> {
    let mut nonce = [0u8; 12];
    nonce[3..11].copy_from_slice(&idx.to_be_bytes());
    nonce[11] = is_final;
    nonce.into()
}

fn entx_aes_nonce(idx: u32, is_final: u8) -> Nonce<Aes256Gcm> {
    let mut nonce = [0u8; 12];
    nonce[7..11].copy_from_slice(&idx.to_be_bytes());
    nonce[11] = is_final;
    nonce.into()
}

fn entx_xchacha_nonce(idx: u32, is_final: u8) -> Nonce<XChaCha20Poly1305> {
    let mut nonce = [0u8; 24];
    nonce[19..23].copy_from_slice(&idx.to_be_bytes());
    nonce[23] = is_final;
    nonce.into()
}

pub(crate) struct StreamEncryptWriter<W> {
    backend: StreamBackend,
    inner: W,
    chunk_size: usize,
    buf: Zeroizing<Vec<u8>>,
    idx: u64,
    finished: bool,
}

impl<W: Write> StreamEncryptWriter<W> {
    pub(crate) fn new(backend: StreamBackend, inner: W, chunk_size: usize) -> Self {
        Self {
            backend,
            inner,
            chunk_size,
            buf: Zeroizing::new(Vec::with_capacity(chunk_size + TAG_SIZE)),
            idx: 0,
            finished: false,
        }
    }

    pub(crate) fn finish(mut self) -> io::Result<W> {
        if self.idx > self.backend.max_chunk_index() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "STREAM chunk counter limit exceeded",
            ));
        }
        self.backend.encrypt_chunk(self.idx, true, &mut self.buf)?;
        self.inner.write_all(&self.buf)?;
        self.buf.clear();
        self.finished = true;
        Ok(self.inner)
    }
}

impl<W: Write> Write for StreamEncryptWriter<W> {
    fn write(&mut self, mut data: &[u8]) -> io::Result<usize> {
        if self.finished {
            return Err(io::Error::new(
                ErrorKind::WriteZero,
                "STREAM writer already finished",
            ));
        }
        let total = data.len();
        while !data.is_empty() {
            if self.buf.len() == self.chunk_size {
                if self.idx >= self.backend.max_chunk_index() {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        "STREAM chunk counter limit exceeded",
                    ));
                }
                self.backend.encrypt_chunk(self.idx, false, &mut self.buf)?;
                self.inner.write_all(&self.buf)?;
                self.buf.clear();
                self.idx += 1;
            }
            let space = self.chunk_size - self.buf.len();
            let take = space.min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

pub(crate) struct StreamDecryptReader<R> {
    backend: StreamBackend,
    inner: RetryReader<R>,
    chunk_size: usize,
    buf: Zeroizing<Vec<u8>>,
    pos: usize,
    peeked: Option<u8>,
    idx: u64,
    done: bool,
}

impl<R: Read> StreamDecryptReader<R> {
    pub(crate) fn new(backend: StreamBackend, inner: R, chunk_size: usize) -> Self {
        Self {
            backend,
            inner: RetryReader(inner),
            chunk_size,
            buf: Zeroizing::new(Vec::with_capacity(chunk_size + TAG_SIZE)),
            pos: 0,
            peeked: None,
            idx: 0,
            done: false,
        }
    }

    fn read_next_chunk(&mut self) -> io::Result<bool> {
        self.buf.clear();
        self.pos = 0;

        if self.done {
            return Ok(false);
        }

        if let Some(first) = self.peeked.take() {
            self.buf.push(first);
        }

        let max_record = self.chunk_size + TAG_SIZE;
        let start = self.buf.len();
        self.buf.resize(max_record, 0);
        let mut filled = start;
        while filled < max_record {
            let n = read_chunk(&mut self.inner, &mut self.buf[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        self.buf.truncate(filled);

        if filled == 0 {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "truncated STREAM payload before final chunk",
            ));
        }
        if filled < TAG_SIZE {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "truncated STREAM chunk",
            ));
        }

        let is_final = if filled < max_record {
            self.done = true;
            true
        } else {
            let mut next = [0u8; 1];
            match read_chunk(&mut self.inner, &mut next)? {
                0 => {
                    self.done = true;
                    true
                }
                _ => {
                    self.peeked = Some(next[0]);
                    false
                }
            }
        };

        if self.idx > self.backend.max_chunk_index()
            || (!is_final && self.idx >= self.backend.max_chunk_index())
        {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "STREAM chunk counter limit exceeded",
            ));
        }

        self.backend
            .decrypt_chunk(self.idx, is_final, &mut self.buf)?;
        if is_final && self.buf.is_empty() && self.idx > 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "empty final STREAM chunk after non-final chunk",
            ));
        }
        self.idx += 1;
        Ok(true)
    }
}

impl<R: Read> Read for StreamDecryptReader<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        loop {
            if self.pos < self.buf.len() {
                let avail = &self.buf[self.pos..];
                let take = avail.len().min(output.len());
                output[..take].copy_from_slice(&avail[..take]);
                self.pos += take;
                if self.pos == self.buf.len() {
                    self.buf.clear();
                    self.pos = 0;
                }
                return Ok(take);
            }
            if !self.read_next_chunk()? {
                return Ok(0);
            }
        }
    }
}
