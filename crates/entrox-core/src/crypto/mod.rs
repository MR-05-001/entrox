pub mod age;
pub mod armor;
pub mod entx;
pub mod fernet;
pub mod stream;

use std::io;

use crate::error::{EntroxError, Guardrail};

pub const DEFAULT_MAX_MEMORY_BYTES: u64 = 512 * 1024 * 1024;
pub const DEFAULT_CHUNK_SIZE: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Envelope {
    Age,
    Entx,
    Fernet,
}

impl Envelope {
    pub fn parse(value: &str) -> Result<Self, EntroxError> {
        match value {
            "age" => Ok(Self::Age),
            "entx" => Ok(Self::Entx),
            "fernet" => Ok(Self::Fernet),
            "raw" | "openssl" => Err(EntroxError::Usage(
                "--envelope raw and openssl are not supported in this release; use age, entx, or fernet",
            )),
            _ => Err(EntroxError::Usage(
                "unknown --envelope value; expected age, entx, or fernet",
            )),
        }
    }
}

/// Parse human-readable memory size strings (`512MiB`, `64M`, `1GiB`, or integer bytes).
pub fn parse_byte_size(text: &str) -> Result<u64, EntroxError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(EntroxError::Usage("empty byte size"));
    }
    let split = trimmed
        .find(|ch: char| !ch.is_ascii_digit())
        .unwrap_or(trimmed.len());
    let (digits, suffix) = trimmed.split_at(split);
    if digits.is_empty() {
        return Err(EntroxError::Usage(
            "invalid byte size; expected integer with optional KiB/MiB/GiB suffix",
        ));
    }
    let value: u64 = digits
        .parse()
        .map_err(|_| EntroxError::Usage("byte size exceeds supported integer range"))?;
    let factor: u64 = match suffix.to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kib" => 1024,
        "m" | "mib" => 1024 * 1024,
        "g" | "gib" => 1024 * 1024 * 1024,
        "kb" => 1000,
        "mb" => 1000 * 1000,
        "gb" => 1000 * 1000 * 1000,
        _ => {
            return Err(EntroxError::Usage(
                "invalid byte size suffix; expected B, KiB/MiB/GiB, or KB/MB/GB",
            ));
        }
    };
    value
        .checked_mul(factor)
        .ok_or(EntroxError::Usage("byte size overflows 64 bits"))
}

pub(crate) fn decode_io_error(error: io::Error) -> EntroxError {
    if let Some(guardrail) = error
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<Guardrail>())
    {
        return EntroxError::Guardrail(*guardrail);
    }
    if matches!(
        error.kind(),
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
    ) {
        return EntroxError::AuthenticationFailed;
    }
    EntroxError::Io(error)
}

fn fuzz_secret(bytes: &[u8]) -> crate::secret::SecretBytes {
    let mut secret = crate::secret::SecretBytes::with_len(bytes.len());
    secret.expose_mut().copy_from_slice(bytes);
    secret
}

struct FuzzChunkReader<'a> {
    data: &'a [u8],
    max_chunk: usize,
}

impl io::Read for FuzzChunkReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.data.is_empty() || buf.is_empty() {
            return Ok(0);
        }
        let take = self.data.len().min(buf.len()).min(self.max_chunk.max(1));
        buf[..take].copy_from_slice(&self.data[..take]);
        self.data = &self.data[take..];
        Ok(take)
    }
}

struct FuzzSink {
    written: usize,
    limit: usize,
}

impl io::Write for FuzzSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next = self.written.saturating_add(buf.len());
        if next > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                Guardrail::Decompression,
            ));
        }
        self.written = next;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Fuzz driver for untrusted ENTX v1 headers, armor framing, KDF bounds, and STREAM chunks.
#[doc(hidden)]
pub fn fuzz_entx(data: &[u8]) {
    const FUZZ_KDF_MEM_CAP: u64 = 256 * 1024;
    const FUZZ_OUTPUT_LIMIT: usize = 4 * 1024 * 1024;

    let raw_cred = entx::EntxCredential::RawKey(fuzz_secret(&[0xA5u8; 32]));
    let pass_cred = entx::EntxCredential::Passphrase(fuzz_secret(b"fuzz-passphrase"));

    let step = 1 + usize::from(data.first().copied().unwrap_or(0) & 31);
    for max_chunk in [usize::MAX, step] {
        let reader = FuzzChunkReader { data, max_chunk };
        if let Ok(parsed) = entx::ParsedEntxStream::read(reader, FUZZ_KDF_MEM_CAP, false) {
            if matches!(
                parsed.kdf,
                entx::EntxKdfSpec::Pbkdf2Sha256 { iterations } if iterations > 4096
            ) {
                continue;
            }
            let cred = if parsed.requires_raw_key() {
                &raw_cred
            } else {
                &pass_cred
            };
            let _ = parsed.decrypt_into(
                cred,
                FuzzSink {
                    written: 0,
                    limit: FUZZ_OUTPUT_LIMIT,
                },
            );
        }
    }
}

/// Fuzz driver for untrusted age headers, armor framing, scrypt limits, and STREAM chunks.
#[doc(hidden)]
pub fn fuzz_age(data: &[u8]) {
    const FUZZ_KDF_MEM_CAP: u64 = 256 * 1024;
    const FUZZ_OUTPUT_LIMIT: usize = 4 * 1024 * 1024;

    let id = age::AgeIdentity::from_seed_bytes([0x42u8; 32]);
    let ids = [id];
    let pass_secret = fuzz_secret(b"fuzz-passphrase");

    let step = 1 + usize::from(data.first().copied().unwrap_or(0) & 31);
    for max_chunk in [usize::MAX, step] {
        let reader = FuzzChunkReader { data, max_chunk };
        if let Ok(parsed) = age::ParsedAgeStream::read(reader) {
            let cred = if parsed.is_scrypt() {
                age::AgeDecryptCredential::Passphrase(&pass_secret)
            } else {
                age::AgeDecryptCredential::Identities(&ids)
            };
            let _ = parsed.decrypt_into(
                cred,
                FUZZ_KDF_MEM_CAP,
                false,
                FuzzSink {
                    written: 0,
                    limit: FUZZ_OUTPUT_LIMIT,
                },
            );
        }
    }

    let _ = age::decrypt_classified(
        data,
        &ids,
        Some(&pass_secret),
        FUZZ_KDF_MEM_CAP,
        false,
        FuzzSink {
            written: 0,
            limit: FUZZ_OUTPUT_LIMIT,
        },
    );
    let _ = age::parse_identities_reader(data);
}

/// Fuzz driver for untrusted Fernet tokens and keys.
#[doc(hidden)]
pub fn fuzz_fernet(data: &[u8]) {
    let key = fuzz_secret(&[0x3Cu8; 32]);
    let _ = fernet::decrypt_stream(
        &key,
        data,
        FuzzSink {
            written: 0,
            limit: 1024 * 1024,
        },
        256 * 1024,
    );
    let _ = fernet::parse_header_metadata(data);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = fernet::parse_key(s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_human_byte_sizes_and_rejects_invalid() {
        assert_eq!(parse_byte_size("512MiB").unwrap(), 512 * 1024 * 1024);
        assert_eq!(parse_byte_size("64M").unwrap(), 64 * 1024 * 1024);
        assert_eq!(parse_byte_size("1GiB").unwrap(), 1024 * 1024 * 1024);
        assert_eq!(parse_byte_size("1024KiB").unwrap(), 1024 * 1024);
        assert_eq!(parse_byte_size("4096").unwrap(), 4096);
        assert!(parse_byte_size("").is_err());
        assert!(parse_byte_size("MiB").is_err());
        assert!(parse_byte_size("1TiB").is_err());
        assert!(parse_byte_size("18446744073709551615MiB").is_err());
    }
}
