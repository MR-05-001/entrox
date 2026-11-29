use std::io::{self, Read, Write};

use argon2::{
    Algorithm as Argon2Algorithm, Argon2, Params as Argon2Params, Version as Argon2Version,
};
use hkdf::Hkdf;
use pbkdf2::pbkdf2_hmac;
use scrypt::{scrypt as derive_scrypt, Params as ScryptParams};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::armor::{ArmorReader, ArmorWriter, ENTX_ARMOR};
use super::decode_io_error;
use super::stream::{StreamBackend, StreamDecryptReader, StreamEncryptWriter};
use crate::error::{EntroxError, Guardrail};
use crate::secret::SecretBytes;
use crate::stream::{read_chunk, RetryReader};

pub const ENTX_MAGIC_VERSION: [u8; 5] = *b"ENTX\x01";
pub const HEADER_SIZE_V1: usize = 102;
pub const PREFIX_LEN_V1: usize = 70;
pub const DEFAULT_CHUNK_SIZE_EXP: u8 = 16;
pub const MIN_CHUNK_SIZE_EXP: u8 = 12;
pub const MAX_CHUNK_SIZE_EXP: u8 = 20;

pub const DEFAULT_ARGON2_MEM_KIB: u32 = 65_536;
pub const DEFAULT_ARGON2_ITERATIONS: u32 = 3;
pub const DEFAULT_ARGON2_PARALLELISM: u32 = 4;
pub const MIN_ARGON2_MEM_KIB: u32 = 19 * 1024;
pub const MIN_ARGON2_ITERATIONS: u32 = 2;
pub const MAX_ARGON2_ITERATIONS: u32 = 20;
pub const MAX_ARGON2_PARALLELISM: u32 = 16;

pub const DEFAULT_SCRYPT_LOG_N: u8 = 16;
pub const DEFAULT_SCRYPT_R: u32 = 8;
pub const DEFAULT_SCRYPT_P: u32 = 2;
pub const MAX_SCRYPT_WORK: u128 = 1 << 23;

pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 600_000;
pub const MIN_PBKDF2_ITERATIONS: u32 = 600_000;
pub const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;

const INFO_FILE_KEY_PREFIX: &[u8] = b"entrox-v1";
const INFO_COMMIT_PREFIX: &[u8] = b"entrox-v1-commit";

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum EntxCipher {
    #[default]
    XChaCha20Poly1305 = 1,
    Aes256Gcm = 2,
}

impl EntxCipher {
    pub fn parse(value: &str) -> Result<Self, EntroxError> {
        match value {
            "xchacha20-poly1305" | "xchacha20" => Ok(Self::XChaCha20Poly1305),
            "aes-256-gcm" | "aes256-gcm" | "aes-gcm" => Ok(Self::Aes256Gcm),
            _ => Err(EntroxError::Usage(
                "unknown cipher for --envelope entx; expected xchacha20-poly1305 or aes-256-gcm",
            )),
        }
    }

    fn from_id(id: u8) -> Result<Self, EntroxError> {
        match id {
            1 => Ok(Self::XChaCha20Poly1305),
            2 => Ok(Self::Aes256Gcm),
            _ => Err(EntroxError::AuthenticationFailed),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntxKdfKind {
    RawKey = 0,
    Argon2id = 1,
    Scrypt = 2,
    Pbkdf2Sha256 = 3,
}

impl EntxKdfKind {
    pub fn parse(value: &str) -> Result<Self, EntroxError> {
        match value {
            "raw" => Ok(Self::RawKey),
            "argon2id" | "argon2" => Ok(Self::Argon2id),
            "scrypt" => Ok(Self::Scrypt),
            "pbkdf2" | "pbkdf2-sha256" => Ok(Self::Pbkdf2Sha256),
            _ => Err(EntroxError::Usage(
                "unknown KDF for --envelope entx; expected argon2id, scrypt, pbkdf2, or raw",
            )),
        }
    }

    fn from_id(id: u8) -> Result<Self, EntroxError> {
        match id {
            0 => Ok(Self::RawKey),
            1 => Ok(Self::Argon2id),
            2 => Ok(Self::Scrypt),
            3 => Ok(Self::Pbkdf2Sha256),
            _ => Err(EntroxError::AuthenticationFailed),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntxKdfSpec {
    RawKey,
    Argon2id {
        mem_kib: u32,
        iterations: u32,
        parallelism: u32,
    },
    Scrypt {
        log2_n: u8,
        r: u32,
        p: u32,
    },
    Pbkdf2Sha256 {
        iterations: u32,
    },
}

impl EntxKdfSpec {
    pub fn kind(&self) -> EntxKdfKind {
        match self {
            Self::RawKey => EntxKdfKind::RawKey,
            Self::Argon2id { .. } => EntxKdfKind::Argon2id,
            Self::Scrypt { .. } => EntxKdfKind::Scrypt,
            Self::Pbkdf2Sha256 { .. } => EntxKdfKind::Pbkdf2Sha256,
        }
    }
}

pub enum EntxCredential {
    RawKey(SecretBytes),
    Passphrase(SecretBytes),
}

pub struct EntxEncryptOptions {
    pub cipher: EntxCipher,
    pub kdf: EntxKdfSpec,
    pub chunk_size_exp: u8,
    pub armor: bool,
    pub max_memory_bytes: u64,
    pub allow_expensive_kdf: bool,
}

impl Default for EntxEncryptOptions {
    fn default() -> Self {
        Self {
            cipher: EntxCipher::XChaCha20Poly1305,
            kdf: EntxKdfSpec::Argon2id {
                mem_kib: DEFAULT_ARGON2_MEM_KIB,
                iterations: DEFAULT_ARGON2_ITERATIONS,
                parallelism: DEFAULT_ARGON2_PARALLELISM,
            },
            chunk_size_exp: DEFAULT_CHUNK_SIZE_EXP,
            armor: false,
            max_memory_bytes: super::DEFAULT_MAX_MEMORY_BYTES,
            allow_expensive_kdf: false,
        }
    }
}

pub struct ParsedEntxStream<R: Read> {
    reader: ArmorReader<R>,
    pub cipher: EntxCipher,
    pub kdf: EntxKdfSpec,
    chunk_size_exp: u8,
    kdf_salt: [u8; 16],
    file_nonce: [u8; 32],
    key_commit: [u8; 32],
    header_hash: [u8; 32],
}

impl<R: Read> ParsedEntxStream<R> {
    pub fn read(
        input: R,
        max_memory_bytes: u64,
        allow_expensive_kdf: bool,
    ) -> Result<Self, EntroxError> {
        let mut reader = ArmorReader::new(input, ENTX_ARMOR);
        let mut header = [0u8; HEADER_SIZE_V1];
        read_exact_header(&mut reader, &mut header)?;

        if header[0..5] != ENTX_MAGIC_VERSION {
            return Err(EntroxError::AuthenticationFailed);
        }
        let cipher = EntxCipher::from_id(header[5])?;
        let kdf_kind = EntxKdfKind::from_id(header[6])?;
        let chunk_size_exp = header[7];
        if !(MIN_CHUNK_SIZE_EXP..=MAX_CHUNK_SIZE_EXP).contains(&chunk_size_exp) {
            return Err(EntroxError::AuthenticationFailed);
        }

        let p0 = u32::from_le_bytes(header[8..12].try_into().expect("4 bytes"));
        let p1 = u32::from_le_bytes(header[12..16].try_into().expect("4 bytes"));
        let p2 = u32::from_le_bytes(header[16..20].try_into().expect("4 bytes"));
        let kdf_salt: [u8; 16] = header[20..36].try_into().expect("16 bytes");
        let file_nonce: [u8; 32] = header[36..68].try_into().expect("32 bytes");
        let ext_len = u16::from_le_bytes(header[68..70].try_into().expect("2 bytes"));
        if ext_len != 0 {
            return Err(EntroxError::AuthenticationFailed);
        }
        let key_commit: [u8; 32] = header[70..102].try_into().expect("32 bytes");

        let kdf = validate_decrypt_kdf(
            kdf_kind,
            [p0, p1, p2],
            kdf_salt,
            max_memory_bytes,
            allow_expensive_kdf,
        )?;
        let header_hash = *blake3::hash(&header[..PREFIX_LEN_V1]).as_bytes();

        Ok(Self {
            reader,
            cipher,
            kdf,
            chunk_size_exp,
            kdf_salt,
            file_nonce,
            key_commit,
            header_hash,
        })
    }

    pub fn requires_raw_key(&self) -> bool {
        matches!(self.kdf, EntxKdfSpec::RawKey)
    }

    pub fn chunk_size_bytes(&self) -> usize {
        1usize << self.chunk_size_exp
    }

    pub fn decrypt_into(
        self,
        credential: &EntxCredential,
        mut output: impl Write,
    ) -> Result<(), EntroxError> {
        let master_key = match (self.kdf, credential) {
            (EntxKdfSpec::RawKey, EntxCredential::RawKey(bytes)) => {
                if bytes.expose().len() != 32 {
                    return Err(EntroxError::Usage("ENTX raw key must be exact 32 bytes"));
                }
                let mut key = Zeroizing::new([0u8; 32]);
                key.copy_from_slice(bytes.expose());
                key
            }
            (EntxKdfSpec::RawKey, EntxCredential::Passphrase(_)) => {
                return Err(EntroxError::Usage(
                    "input requires a 32-byte raw key, not a passphrase",
                ));
            }
            (kdf_spec, EntxCredential::Passphrase(passphrase)) => {
                derive_kdf_master_key(kdf_spec, passphrase.expose(), &self.kdf_salt)
                    .map_err(|_| EntroxError::Guardrail(Guardrail::KdfLimit))?
            }
            (_, EntxCredential::RawKey(_)) => {
                return Err(EntroxError::Usage(
                    "input requires a passphrase, not a raw key",
                ));
            }
        };

        let (file_key, computed_commit) =
            derive_file_keys(&master_key, &self.file_nonce, &self.header_hash);
        if !bool::from(computed_commit.ct_eq(&self.key_commit)) {
            return Err(EntroxError::AuthenticationFailed);
        }

        let chunk_size = 1usize << self.chunk_size_exp;
        let backend = match self.cipher {
            EntxCipher::XChaCha20Poly1305 => {
                StreamBackend::entx_xchacha(&file_key, self.header_hash)
            }
            EntxCipher::Aes256Gcm => StreamBackend::entx_aes_gcm(&file_key, self.header_hash),
        };
        let mut dec = StreamDecryptReader::new(backend, self.reader, chunk_size);
        let mut buf = Zeroizing::new(vec![0u8; chunk_size]);
        loop {
            let n = read_chunk(&mut dec, &mut buf).map_err(decode_io_error)?;
            if n == 0 {
                return Ok(());
            }
            output.write_all(&buf[..n]).map_err(EntroxError::Io)?;
        }
    }
}

pub fn generate_raw_key() -> Result<SecretBytes, EntroxError> {
    let mut key = SecretBytes::with_len(32);
    getrandom::fill(key.expose_mut())
        .map_err(|_| EntroxError::Io(io::Error::other("RNG failed")))?;
    Ok(key)
}

pub fn encrypt_stream(
    options: &EntxEncryptOptions,
    credential: &EntxCredential,
    mut input: impl Read,
    output: impl Write,
) -> Result<(), EntroxError> {
    if !(MIN_CHUNK_SIZE_EXP..=MAX_CHUNK_SIZE_EXP).contains(&options.chunk_size_exp) {
        return Err(EntroxError::Usage(
            "chunk size exponent must be between 12 and 20",
        ));
    }
    validate_encrypt_kdf(
        options.kdf,
        options.max_memory_bytes,
        options.allow_expensive_kdf,
    )?;

    let mut kdf_salt = [0u8; 16];
    let master_key = match (options.kdf, credential) {
        (EntxKdfSpec::RawKey, EntxCredential::RawKey(bytes)) => {
            if bytes.expose().len() != 32 {
                return Err(EntroxError::Usage("ENTX raw key must be exact 32 bytes"));
            }
            let mut key = Zeroizing::new([0u8; 32]);
            key.copy_from_slice(bytes.expose());
            key
        }
        (
            kdf_spec @ (EntxKdfSpec::Argon2id { .. }
            | EntxKdfSpec::Scrypt { .. }
            | EntxKdfSpec::Pbkdf2Sha256 { .. }),
            EntxCredential::Passphrase(passphrase),
        ) => {
            getrandom::fill(&mut kdf_salt)
                .map_err(|_| EntroxError::Io(io::Error::other("RNG failed")))?;
            derive_kdf_master_key(kdf_spec, passphrase.expose(), &kdf_salt)
                .map_err(|_| EntroxError::Guardrail(Guardrail::KdfLimit))?
        }
        (EntxKdfSpec::RawKey, EntxCredential::Passphrase(_)) => {
            return Err(EntroxError::Usage("--kdf raw requires a 32-byte raw key"));
        }
        (_, EntxCredential::RawKey(_)) => {
            return Err(EntroxError::Usage("raw 32-byte key requires --kdf raw"));
        }
    };

    let mut file_nonce = [0u8; 32];
    getrandom::fill(&mut file_nonce)
        .map_err(|_| EntroxError::Io(io::Error::other("RNG failed")))?;

    let mut header = [0u8; HEADER_SIZE_V1];
    header[0..5].copy_from_slice(&ENTX_MAGIC_VERSION);
    header[5] = options.cipher as u8;
    header[6] = options.kdf.kind() as u8;
    header[7] = options.chunk_size_exp;
    let params_words = kdf_params_words(options.kdf);
    header[8..12].copy_from_slice(&params_words[0].to_le_bytes());
    header[12..16].copy_from_slice(&params_words[1].to_le_bytes());
    header[16..20].copy_from_slice(&params_words[2].to_le_bytes());
    header[20..36].copy_from_slice(&kdf_salt);
    header[36..68].copy_from_slice(&file_nonce);
    header[68..70].copy_from_slice(&0u16.to_le_bytes());

    let header_hash = *blake3::hash(&header[..PREFIX_LEN_V1]).as_bytes();
    let (file_key, key_commit) = derive_file_keys(&master_key, &file_nonce, &header_hash);
    header[70..102].copy_from_slice(&*key_commit);

    let chunk_size = 1usize << options.chunk_size_exp;
    let backend = match options.cipher {
        EntxCipher::XChaCha20Poly1305 => StreamBackend::entx_xchacha(&file_key, header_hash),
        EntxCipher::Aes256Gcm => StreamBackend::entx_aes_gcm(&file_key, header_hash),
    };

    if options.armor {
        let mut armor_writer = ArmorWriter::new(output, ENTX_ARMOR)?;
        armor_writer.write_all(&header)?;
        let mut stream_writer = StreamEncryptWriter::new(backend, armor_writer, chunk_size);
        copy_chunked(&mut input, &mut stream_writer, chunk_size)?;
        let armor_writer = stream_writer.finish()?;
        armor_writer.finish()?;
    } else {
        let mut out = output;
        out.write_all(&header)?;
        let mut stream_writer = StreamEncryptWriter::new(backend, out, chunk_size);
        copy_chunked(&mut input, &mut stream_writer, chunk_size)?;
        let mut out = stream_writer.finish()?;
        out.flush()?;
    }
    Ok(())
}

fn copy_chunked(
    input: &mut impl Read,
    output: &mut impl Write,
    chunk_size: usize,
) -> io::Result<()> {
    let mut reader = RetryReader(input);
    let mut buf = Zeroizing::new(vec![0u8; chunk_size]);
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        output.write_all(&buf[..n])?;
    }
}

fn read_exact_header<R: Read>(reader: &mut R, mut dst: &mut [u8]) -> Result<(), EntroxError> {
    while !dst.is_empty() {
        match read_chunk(reader, dst) {
            Ok(0) => return Err(EntroxError::AuthenticationFailed),
            Ok(n) => dst = &mut dst[n..],
            Err(err) => return Err(decode_io_error(err)),
        }
    }
    Ok(())
}

fn validate_decrypt_kdf(
    kind: EntxKdfKind,
    params: [u32; 3],
    salt: [u8; 16],
    max_memory_bytes: u64,
    allow_expensive_kdf: bool,
) -> Result<EntxKdfSpec, EntroxError> {
    match kind {
        EntxKdfKind::RawKey => {
            if params != [0, 0, 0] || salt != [0u8; 16] {
                return Err(EntroxError::AuthenticationFailed);
            }
            Ok(EntxKdfSpec::RawKey)
        }
        EntxKdfKind::Argon2id => {
            let [mem_kib, iterations, parallelism] = params;
            if mem_kib == 0 || iterations == 0 || parallelism == 0 {
                return Err(EntroxError::AuthenticationFailed);
            }
            if mem_kib < parallelism.saturating_mul(8) || parallelism > Argon2Params::MAX_P_COST {
                return Err(EntroxError::AuthenticationFailed);
            }
            if Argon2Params::new(mem_kib, iterations, parallelism, Some(32)).is_err() {
                return Err(EntroxError::AuthenticationFailed);
            }
            let mem_bytes = u64::from(mem_kib)
                .checked_mul(1024)
                .ok_or(EntroxError::Guardrail(Guardrail::KdfLimit))?;
            let max_iter = if allow_expensive_kdf {
                100
            } else {
                MAX_ARGON2_ITERATIONS
            };
            let max_par = if allow_expensive_kdf {
                64
            } else {
                MAX_ARGON2_PARALLELISM
            };
            if mem_bytes > max_memory_bytes || iterations > max_iter || parallelism > max_par {
                return Err(EntroxError::Guardrail(Guardrail::KdfLimit));
            }
            Ok(EntxKdfSpec::Argon2id {
                mem_kib,
                iterations,
                parallelism,
            })
        }
        EntxKdfKind::Scrypt => {
            let [log2_n_u32, r, p] = params;
            let Ok(log2_n) = u8::try_from(log2_n_u32) else {
                return Err(EntroxError::AuthenticationFailed);
            };
            if log2_n == 0 || log2_n >= 64 || r == 0 || p == 0 {
                return Err(EntroxError::AuthenticationFailed);
            }
            if scrypt_params(log2_n, r, p).is_none() {
                return Err(EntroxError::AuthenticationFailed);
            }
            check_scrypt_bounds(log2_n, r, p, max_memory_bytes, allow_expensive_kdf)?;
            Ok(EntxKdfSpec::Scrypt { log2_n, r, p })
        }
        EntxKdfKind::Pbkdf2Sha256 => {
            let [iterations, p1, p2] = params;
            if iterations == 0 || p1 != 0 || p2 != 0 {
                return Err(EntroxError::AuthenticationFailed);
            }
            let max_iter = if allow_expensive_kdf {
                50_000_000
            } else {
                MAX_PBKDF2_ITERATIONS
            };
            if iterations > max_iter {
                return Err(EntroxError::Guardrail(Guardrail::KdfLimit));
            }
            Ok(EntxKdfSpec::Pbkdf2Sha256 { iterations })
        }
    }
}

pub fn validate_encrypt_kdf(
    spec: EntxKdfSpec,
    max_memory_bytes: u64,
    allow_expensive_kdf: bool,
) -> Result<(), EntroxError> {
    match spec {
        EntxKdfSpec::RawKey => Ok(()),
        EntxKdfSpec::Argon2id {
            mem_kib,
            iterations,
            parallelism,
        } => {
            if mem_kib < MIN_ARGON2_MEM_KIB {
                return Err(EntroxError::Usage(
                    "Argon2id memory cost must be at least 19456 KiB (19 MiB)",
                ));
            }
            if iterations < MIN_ARGON2_ITERATIONS {
                return Err(EntroxError::Usage("Argon2id iterations must be at least 2"));
            }
            if parallelism == 0 || mem_kib < parallelism.saturating_mul(8) {
                return Err(EntroxError::Usage("invalid Argon2id parallelism"));
            }
            if Argon2Params::new(mem_kib, iterations, parallelism, Some(32)).is_err() {
                return Err(EntroxError::Usage("invalid Argon2id parameters"));
            }
            let mem_bytes = u64::from(mem_kib)
                .checked_mul(1024)
                .ok_or(EntroxError::Guardrail(Guardrail::KdfLimit))?;
            let max_iter = if allow_expensive_kdf {
                100
            } else {
                MAX_ARGON2_ITERATIONS
            };
            let max_par = if allow_expensive_kdf {
                64
            } else {
                MAX_ARGON2_PARALLELISM
            };
            if mem_bytes > max_memory_bytes || iterations > max_iter || parallelism > max_par {
                return Err(EntroxError::Guardrail(Guardrail::KdfLimit));
            }
            Ok(())
        }
        EntxKdfSpec::Scrypt { log2_n, r, p } => {
            if !(14..64).contains(&log2_n) || r < 8 || p == 0 {
                return Err(EntroxError::Usage(
                    "scrypt requires log2_n >= 14, r >= 8, p >= 1 on encrypt",
                ));
            }
            if scrypt_params(log2_n, r, p).is_none() {
                return Err(EntroxError::Usage("invalid scrypt parameters"));
            }
            check_scrypt_bounds(log2_n, r, p, max_memory_bytes, allow_expensive_kdf)
        }
        EntxKdfSpec::Pbkdf2Sha256 { iterations } => {
            if iterations < MIN_PBKDF2_ITERATIONS {
                return Err(EntroxError::Usage(
                    "PBKDF2-SHA256 requires at least 600000 iterations on encrypt",
                ));
            }
            let max_iter = if allow_expensive_kdf {
                50_000_000
            } else {
                MAX_PBKDF2_ITERATIONS
            };
            if iterations > max_iter {
                return Err(EntroxError::Guardrail(Guardrail::KdfLimit));
            }
            Ok(())
        }
    }
}

fn scrypt_params(log2_n: u8, r: u32, p: u32) -> Option<ScryptParams> {
    // Validate the scrypt product in a widened type before the backend's parameter check.
    if u64::from(r) * u64::from(p) >= 1 << 30 {
        return None;
    }
    ScryptParams::new(log2_n, r, p).ok()
}

fn check_scrypt_bounds(
    log2_n: u8,
    r: u32,
    p: u32,
    max_memory_bytes: u64,
    allow_expensive_kdf: bool,
) -> Result<(), EntroxError> {
    let n = 1u128
        .checked_shl(u32::from(log2_n))
        .ok_or(EntroxError::Guardrail(Guardrail::KdfLimit))?;
    // Sequential scrypt keeps the ROMix table, p input blocks, and one scratch block.
    let total_blocks = n
        .checked_add(u128::from(p) + 1)
        .ok_or(EntroxError::Guardrail(Guardrail::KdfLimit))?;
    let mem_bytes = 128u128
        .checked_mul(u128::from(r))
        .and_then(|v| v.checked_mul(total_blocks))
        .ok_or(EntroxError::Guardrail(Guardrail::KdfLimit))?;
    if mem_bytes > u128::from(max_memory_bytes) {
        return Err(EntroxError::Guardrail(Guardrail::KdfLimit));
    }
    let work = n
        .checked_mul(u128::from(r))
        .and_then(|v| v.checked_mul(u128::from(p)))
        .ok_or(EntroxError::Guardrail(Guardrail::KdfLimit))?;
    let max_work = if allow_expensive_kdf {
        1u128 << 25
    } else {
        MAX_SCRYPT_WORK
    };
    if work > max_work {
        return Err(EntroxError::Guardrail(Guardrail::KdfLimit));
    }
    Ok(())
}

fn kdf_params_words(spec: EntxKdfSpec) -> [u32; 3] {
    match spec {
        EntxKdfSpec::RawKey => [0, 0, 0],
        EntxKdfSpec::Argon2id {
            mem_kib,
            iterations,
            parallelism,
        } => [mem_kib, iterations, parallelism],
        EntxKdfSpec::Scrypt { log2_n, r, p } => [u32::from(log2_n), r, p],
        EntxKdfSpec::Pbkdf2Sha256 { iterations } => [iterations, 0, 0],
    }
}

fn derive_kdf_master_key(
    spec: EntxKdfSpec,
    passphrase: &[u8],
    salt: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>, ()> {
    let mut out = Zeroizing::new([0u8; 32]);
    match spec {
        EntxKdfSpec::RawKey => return Err(()),
        EntxKdfSpec::Argon2id {
            mem_kib,
            iterations,
            parallelism,
        } => {
            let params =
                Argon2Params::new(mem_kib, iterations, parallelism, Some(32)).map_err(|_| ())?;
            let ctx = Argon2::new(Argon2Algorithm::Argon2id, Argon2Version::V0x13, params);
            ctx.hash_password_into(passphrase, salt, &mut *out)
                .map_err(|_| ())?;
        }
        EntxKdfSpec::Scrypt { log2_n, r, p } => {
            let params = scrypt_params(log2_n, r, p).ok_or(())?;
            derive_scrypt(passphrase, salt, &params, &mut *out).map_err(|_| ())?;
        }
        EntxKdfSpec::Pbkdf2Sha256 { iterations } => {
            pbkdf2_hmac::<Sha256>(passphrase, salt, iterations, &mut *out);
        }
    }
    Ok(out)
}

fn derive_file_keys(
    master_key: &[u8; 32],
    file_nonce: &[u8; 32],
    header_hash: &[u8; 32],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let hk = Hkdf::<Sha256>::new(Some(file_nonce), master_key);
    let mut file_key = Zeroizing::new([0u8; 32]);
    let mut key_commit = Zeroizing::new([0u8; 32]);
    hk.expand_multi_info(&[INFO_FILE_KEY_PREFIX, header_hash], &mut *file_key)
        .expect("32 bytes");
    hk.expand_multi_info(&[INFO_COMMIT_PREFIX, header_hash], &mut *key_commit)
        .expect("32 bytes");
    (file_key, key_commit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrypt_validation_enforces_the_backend_parameter_limit() {
        assert!(scrypt_params(DEFAULT_SCRYPT_LOG_N, DEFAULT_SCRYPT_R, DEFAULT_SCRYPT_P).is_some());
        let r = 1 << 29;
        let p = 2;
        assert!(matches!(
            validate_decrypt_kdf(EntxKdfKind::Scrypt, [14, r, p], [0; 16], u64::MAX, true),
            Err(EntroxError::AuthenticationFailed)
        ));
        assert!(matches!(
            validate_encrypt_kdf(EntxKdfSpec::Scrypt { log2_n: 14, r, p }, u64::MAX, true),
            Err(EntroxError::Usage(_))
        ));
        assert!(scrypt_params(DEFAULT_SCRYPT_LOG_N, u32::MAX, u32::MAX).is_none());
    }
}
