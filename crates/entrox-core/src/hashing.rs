use std::fmt::Write as _;
use std::io::{self, ErrorKind, Read};

use md5::Md5;
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;

use crate::{registry::Operation, EntroxError};

const BUFFER_SIZE: usize = 64 * 1024;

#[derive(Clone, Copy, Default)]
pub enum Algorithm {
    Blake3,
    Crc32,
    Md5,
    #[default]
    Sha256,
    Sha512,
}

impl Algorithm {
    pub fn parse(name: &str) -> Result<Self, EntroxError> {
        Operation::by_name(name)
            .and_then(Self::from_operation)
            .ok_or(EntroxError::Usage("unknown hash algorithm; see list"))
    }

    pub(crate) fn from_operation(operation: Operation) -> Option<Self> {
        match operation {
            Operation::Blake3 => Some(Self::Blake3),
            Operation::Crc32 => Some(Self::Crc32),
            Operation::Md5 => Some(Self::Md5),
            Operation::Sha256 => Some(Self::Sha256),
            Operation::Sha512 => Some(Self::Sha512),
            _ => None,
        }
    }

    pub fn digest(self, input: impl Read) -> io::Result<String> {
        match self {
            Self::Blake3 => {
                let mut hash = blake3::Hasher::new();
                read_chunks(input, |bytes| {
                    hash.update(bytes);
                })?;
                Ok(hash.finalize().to_hex().to_string())
            }
            Self::Crc32 => {
                let mut checksum = crc32fast::Hasher::new();
                read_chunks(input, |bytes| checksum.update(bytes))?;
                Ok(format!("{:08x}", checksum.finalize()))
            }
            Self::Md5 => digest::<Md5>(input),
            Self::Sha256 => digest::<Sha256>(input),
            Self::Sha512 => digest::<Sha512>(input),
        }
    }

    pub fn parse_expected(self, hex: &str) -> Result<ExpectedDigest, EntroxError> {
        let (len, message) = match self {
            Self::Blake3 => (64, "expected exactly 64 ASCII hex digits for blake3"),
            Self::Crc32 => (8, "expected exactly 8 ASCII hex digits for crc32"),
            Self::Md5 => (32, "expected exactly 32 ASCII hex digits for md5"),
            Self::Sha256 => (64, "expected exactly 64 ASCII hex digits for sha256"),
            Self::Sha512 => (128, "expected exactly 128 ASCII hex digits for sha512"),
        };
        if hex.len() != len || !hex.as_bytes().iter().all(u8::is_ascii_hexdigit) {
            return Err(EntroxError::Usage(message));
        }
        Ok(ExpectedDigest {
            algorithm: self,
            hex: hex.to_ascii_lowercase(),
        })
    }
}

pub struct ExpectedDigest {
    algorithm: Algorithm,
    hex: String,
}

impl ExpectedDigest {
    pub fn matches(&self, input: impl Read) -> io::Result<bool> {
        let actual = self.algorithm.digest(input)?;
        Ok(actual.as_bytes().ct_eq(self.hex.as_bytes()).into())
    }
}

fn digest<D: Digest>(input: impl Read) -> io::Result<String> {
    let mut hash = D::new();
    read_chunks(input, |bytes| hash.update(bytes))?;
    let bytes = hash.finalize();
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    Ok(hex)
}

fn read_chunks(mut input: impl Read, mut update: impl FnMut(&[u8])) -> io::Result<()> {
    let mut buffer = [0; BUFFER_SIZE];
    loop {
        match input.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(count) => update(&buffer[..count]),
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}
