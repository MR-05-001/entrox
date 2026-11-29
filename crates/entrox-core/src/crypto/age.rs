use std::collections::HashSet;
use std::io::{self, ErrorKind, Read, Write};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine as _;
use bech32::{
    encode_lower, encode_upper, primitives::decode::CheckedHrpstring, Bech32, Fe32, Fe32IterExt,
    Hrp,
};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use scrypt::{scrypt as derive_scrypt, Params as ScryptParams};
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use super::armor::{is_armor_error, ArmorReader, ArmorWriter, AGE_ARMOR};
use super::stream::{StreamBackend, StreamDecryptReader, StreamEncryptWriter};
use super::{decode_io_error, DEFAULT_CHUNK_SIZE};
use crate::error::{EntroxError, Guardrail};
use crate::secret::SecretBytes;
use crate::stream::{read_chunk, RetryReader};

const AGE_HEADER_PREFIX: &[u8] = b"age-encryption.org/";
const AGE_V1_MAGIC: &[u8] = b"age-encryption.org/v1";
const STANZA_PREFIX: &[u8] = b"-> ";
const MAC_PREFIX: &[u8] = b"--- ";
const ENCODED_MAC_LEN: usize = 43;
const FILE_KEY_BYTES: usize = 16;
const HEADER_KEY_LABEL: &[u8] = b"header";
const PAYLOAD_KEY_LABEL: &[u8] = b"payload";
const X25519_TAG: &str = "X25519";
const X25519_KEY_LABEL: &[u8] = b"age-encryption.org/v1/X25519";
const SCRYPT_TAG: &str = "scrypt";
const SCRYPT_SALT_LABEL: &[u8] = b"age-encryption.org/v1/scrypt";
const PUBLIC_HRP: &str = "age";
const SECRET_HRP: &str = "age-secret-key-";
const MAX_HEADER_BYTES: usize = 1024 * 1024;
const MAX_HEADER_LINES: usize = 4096;
const MAX_LINE_BYTES: usize = 16 * 1024;
const MAX_IDENTITIES_BYTES: usize = 16 * 1024 * 1024;
// Two lines per X25519 stanza, with four lines reserved for magic, GREASE, and MAC.
const MAX_RECIPIENTS: usize = (MAX_HEADER_LINES - 4) / 2;
const MAX_X25519_ATTEMPTS: usize = 8192;

#[derive(Clone)]
pub struct AgeIdentity(Zeroizing<[u8; 32]>);

impl AgeIdentity {
    pub fn generate() -> Result<Self, EntroxError> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *bytes)
            .map_err(|_| EntroxError::Io(io::Error::other("RNG failed")))?;
        Ok(Self(bytes))
    }

    pub fn parse(text: &str) -> Result<Self, EntroxError> {
        let mut raw = decode_bech32_key(text, SECRET_HRP)
            .ok_or(EntroxError::Usage("invalid age secret identity"))?;
        let copy = Zeroizing::new(*raw);
        raw.zeroize();
        Ok(Self(copy))
    }

    pub fn to_secret_string(&self) -> Zeroizing<String> {
        let hrp = Hrp::parse_unchecked(SECRET_HRP);
        let encoded =
            encode_upper::<Bech32>(hrp, &*self.0).expect("valid static HRP and 32-byte secret");
        Zeroizing::new(encoded)
    }

    pub(crate) fn from_seed_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn to_recipient(&self) -> AgeRecipient {
        let sk = StaticSecret::from(*self.0);
        let pk = PublicKey::from(&sk);
        AgeRecipient(pk.to_bytes())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgeRecipient([u8; 32]);

impl AgeRecipient {
    pub fn parse(text: &str) -> Result<Self, EntroxError> {
        let bytes = decode_bech32_key(text, PUBLIC_HRP)
            .ok_or(EntroxError::Usage("invalid age recipient public key"))?;
        Ok(Self(*bytes))
    }

    pub fn encode(&self) -> String {
        let hrp = Hrp::parse_unchecked(PUBLIC_HRP);
        encode_lower::<Bech32>(hrp, &self.0).expect("valid static HRP and 32-byte public key")
    }
}

/// Parse an `age` identity file (`AGE-SECRET-KEY-1...`, ignoring empty lines and `#` comments).
pub fn parse_identities_reader(mut input: impl Read) -> Result<Vec<AgeIdentity>, EntroxError> {
    let mut raw = Zeroizing::new(Vec::new());
    let mut chunk = Zeroizing::new([0u8; 4096]);
    loop {
        let n = read_chunk(&mut input, &mut *chunk)?;
        if n == 0 {
            break;
        }
        if raw.len().saturating_add(n) > MAX_IDENTITIES_BYTES {
            return Err(EntroxError::Usage("identity file exceeds 16 MiB limit"));
        }
        raw.extend_from_slice(&chunk[..n]);
    }

    let text = std::str::from_utf8(&raw)
        .map_err(|_| EntroxError::Usage("identity file must be valid UTF-8"))?;
    let mut identities = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim_end_matches('\r').trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        identities.push(AgeIdentity::parse(trimmed)?);
    }
    if identities.is_empty() {
        return Err(EntroxError::Usage("identity file contains no identities"));
    }
    Ok(identities)
}

pub fn calibrated_scrypt_log_n() -> u8 {
    let mut log_n = 10u8;
    let measure = |cost: u8| -> Duration {
        let start = Instant::now();
        let _ = age_scrypt(b"calib", cost, b"calib");
        start.elapsed()
    };
    let mut duration = measure(log_n);
    while duration.is_zero() && log_n < 16 {
        log_n += 1;
        duration = measure(log_n);
    }
    let target = Duration::from_secs(1);
    while duration < target && log_n < 18 {
        log_n += 1;
        duration *= 2;
    }
    log_n
}

pub enum AgeEncryptCredential {
    Recipients(Vec<AgeRecipient>),
    Passphrase {
        passphrase: SecretBytes,
        log_n: Option<u8>,
    },
}

pub fn validate_scrypt_limits(
    log_n: u8,
    max_memory_bytes: u64,
    allow_expensive_kdf: bool,
) -> Result<(), EntroxError> {
    let req_bytes = scrypt_memory_bytes(log_n)
        .and_then(|bytes| bytes.checked_add(2 * 1024))
        .ok_or(EntroxError::Guardrail(Guardrail::KdfLimit))?;
    if req_bytes > max_memory_bytes {
        return Err(EntroxError::Guardrail(Guardrail::KdfLimit));
    }
    let max_work_log_n = if allow_expensive_kdf { 22 } else { 20 };
    if log_n > max_work_log_n {
        return Err(EntroxError::Guardrail(Guardrail::KdfLimit));
    }
    Ok(())
}

pub fn encrypt_stream(
    credential: &AgeEncryptCredential,
    armor: bool,
    input: impl Read,
    output: impl Write,
) -> Result<(), EntroxError> {
    encrypt_stream_with_limits(
        credential,
        armor,
        super::DEFAULT_MAX_MEMORY_BYTES,
        false,
        input,
        output,
    )
}

pub fn encrypt_stream_with_limits(
    credential: &AgeEncryptCredential,
    armor: bool,
    max_memory_bytes: u64,
    allow_expensive_kdf: bool,
    mut input: impl Read,
    output: impl Write,
) -> Result<(), EntroxError> {
    let mut file_key = Zeroizing::new([0u8; FILE_KEY_BYTES]);
    getrandom::fill(&mut *file_key).map_err(|_| EntroxError::Io(io::Error::other("RNG failed")))?;

    let mut stanzas = Vec::new();
    match credential {
        AgeEncryptCredential::Recipients(recipients) => {
            if recipients.is_empty() {
                return Err(EntroxError::Usage("no age recipients supplied"));
            }
            if recipients.len() > MAX_RECIPIENTS {
                return Err(EntroxError::Usage(
                    "too many age recipients for the header limit",
                ));
            }
            for recipient in recipients {
                stanzas.push(wrap_x25519(recipient, &file_key)?);
            }
            stanzas.push(grease_stanza()?);
        }
        AgeEncryptCredential::Passphrase { passphrase, log_n } => {
            let cost = log_n.unwrap_or_else(calibrated_scrypt_log_n);
            if !(1..=22).contains(&cost) {
                return Err(EntroxError::Usage(
                    "scrypt work factor log2(N) must be between 1 and 22",
                ));
            }
            validate_scrypt_limits(cost, max_memory_bytes, allow_expensive_kdf)?;
            stanzas.push(wrap_scrypt(passphrase.expose(), &file_key, cost)?);
        }
    }

    let header_bytes = encode_header_v1(&stanzas, &file_key);
    let mut stream_nonce = [0u8; 16];
    getrandom::fill(&mut stream_nonce)
        .map_err(|_| EntroxError::Io(io::Error::other("RNG failed")))?;
    let payload_key = derive_payload_key(&file_key, &stream_nonce);

    if armor {
        let mut armor_writer = ArmorWriter::new(output, AGE_ARMOR)?;
        armor_writer.write_all(&header_bytes)?;
        armor_writer.write_all(&stream_nonce)?;
        let mut stream_writer = StreamEncryptWriter::new(
            StreamBackend::age(&payload_key),
            armor_writer,
            DEFAULT_CHUNK_SIZE,
        );
        copy_retry(&mut input, &mut stream_writer)?;
        let armor_writer = stream_writer.finish()?;
        armor_writer.finish()?;
    } else {
        let mut out = output;
        out.write_all(&header_bytes)?;
        out.write_all(&stream_nonce)?;
        let mut stream_writer =
            StreamEncryptWriter::new(StreamBackend::age(&payload_key), out, DEFAULT_CHUNK_SIZE);
        copy_retry(&mut input, &mut stream_writer)?;
        let mut out = stream_writer.finish()?;
        out.flush()?;
    }
    Ok(())
}

pub enum AgeDecryptCredential<'a> {
    Identities(&'a [AgeIdentity]),
    Passphrase(&'a SecretBytes),
}

pub struct ParsedAgeStream<R: Read> {
    reader: ArmorReader<R>,
    header: HeaderV1,
    nonce: [u8; 16],
}

impl<R: Read> ParsedAgeStream<R> {
    pub fn read(input: R) -> Result<Self, EntroxError> {
        let mut reader = ArmorReader::new(input, AGE_ARMOR);
        let header = HeaderV1::read(&mut reader).map_err(|err| match err {
            ParseError::Armor => EntroxError::AuthenticationFailed,
            ParseError::Header => EntroxError::AuthenticationFailed,
            ParseError::Io(io_err) => decode_io_error(io_err),
        })?;
        let mut nonce = [0u8; 16];
        read_exact_retry(&mut reader, &mut nonce).map_err(decode_io_error)?;
        Ok(Self {
            reader,
            header,
            nonce,
        })
    }

    pub fn is_scrypt(&self) -> bool {
        self.header.is_scrypt()
    }

    pub(crate) fn stanza_metadata(&self) -> impl Iterator<Item = (&str, &[String], usize)> {
        self.header.stanzas.iter().map(|stanza| {
            (
                stanza.tag.as_str(),
                stanza.args.as_slice(),
                (stanza.body.len() * 4).div_ceil(3),
            )
        })
    }

    pub(crate) fn has_supported_stanza(&self) -> bool {
        if self.is_scrypt() {
            return parse_scrypt_stanza(&self.header.stanzas[0])
                .is_ok_and(|(_, log_n)| validate_scrypt_limits(log_n, u64::MAX, true).is_ok());
        }
        let mut native = self
            .header
            .stanzas
            .iter()
            .filter(|stanza| stanza.tag == X25519_TAG)
            .peekable();
        native.peek().is_some() && native.all(|stanza| parse_x25519_stanza(stanza).is_ok())
    }

    pub fn decrypt_into(
        self,
        credential: AgeDecryptCredential<'_>,
        max_memory_bytes: u64,
        allow_expensive_kdf: bool,
        mut output: impl Write,
    ) -> Result<(), EntroxError> {
        let file_key = match (self.header.is_scrypt(), credential) {
            (true, AgeDecryptCredential::Passphrase(passphrase)) => unwrap_scrypt_stanza(
                &self.header.stanzas[0],
                passphrase.expose(),
                max_memory_bytes,
                allow_expensive_kdf,
            )?,
            (false, AgeDecryptCredential::Identities(identities)) => {
                unwrap_x25519_stanzas(&self.header.stanzas, identities)?
            }
            (true, AgeDecryptCredential::Identities(_))
            | (false, AgeDecryptCredential::Passphrase(_)) => {
                return Err(EntroxError::AuthenticationFailed);
            }
        };

        verify_header_mac(&file_key, &self.header)?;
        let payload_key = derive_payload_key(&file_key, &self.nonce);
        let mut dec = StreamDecryptReader::new(
            StreamBackend::age(&payload_key),
            self.reader,
            DEFAULT_CHUNK_SIZE,
        );
        copy_decrypted(&mut dec, &mut output)
    }
}

/// Detailed classification helper used by conformance/testkit checks without altering exit codes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AgeFailureKind {
    Armor,
    Header,
    Hmac,
    NoMatch,
    KdfLimit,
    Payload,
    Io,
}

#[doc(hidden)]
pub fn decrypt_classified(
    input: impl Read,
    identities: &[AgeIdentity],
    passphrase: Option<&SecretBytes>,
    max_memory_bytes: u64,
    allow_expensive_kdf: bool,
    mut output: impl Write,
) -> Result<(), AgeFailureKind> {
    let mut reader = ArmorReader::new(input, AGE_ARMOR);
    let header = HeaderV1::read(&mut reader).map_err(|err| match err {
        ParseError::Armor => AgeFailureKind::Armor,
        ParseError::Header => AgeFailureKind::Header,
        ParseError::Io(e)
            if e.kind() == ErrorKind::InvalidData || e.kind() == ErrorKind::UnexpectedEof =>
        {
            if is_armor_error(&e) {
                AgeFailureKind::Armor
            } else {
                AgeFailureKind::Header
            }
        }
        ParseError::Io(_) => AgeFailureKind::Io,
    })?;

    let mut nonce = [0u8; 16];
    read_exact_retry(&mut reader, &mut nonce).map_err(|e| {
        if is_armor_error(&e) {
            AgeFailureKind::Armor
        } else {
            AgeFailureKind::Header
        }
    })?;

    let file_key = if header.is_scrypt() {
        let Some(pass) = passphrase else {
            // Still validate stanza syntax so malformed headers report HeaderFailure.
            parse_scrypt_stanza(&header.stanzas[0]).map_err(|_| AgeFailureKind::Header)?;
            return Err(AgeFailureKind::NoMatch);
        };
        unwrap_scrypt_stanza(
            &header.stanzas[0],
            pass.expose(),
            max_memory_bytes,
            allow_expensive_kdf,
        )
        .map_err(|err| match err {
            EntroxError::Guardrail(Guardrail::KdfLimit) => AgeFailureKind::KdfLimit,
            _ => {
                // Distinguish header errors vs AEAD wrong passphrase.
                if parse_scrypt_stanza(&header.stanzas[0]).is_err() {
                    AgeFailureKind::Header
                } else {
                    AgeFailureKind::NoMatch
                }
            }
        })?
    } else {
        unwrap_x25519_stanzas_classified(&header.stanzas, identities)?
    };

    if verify_header_mac(&file_key, &header).is_err() {
        return Err(AgeFailureKind::Hmac);
    }

    let payload_key = derive_payload_key(&file_key, &nonce);
    let mut dec =
        StreamDecryptReader::new(StreamBackend::age(&payload_key), reader, DEFAULT_CHUNK_SIZE);
    let mut buf = Zeroizing::new([0u8; DEFAULT_CHUNK_SIZE]);
    loop {
        match dec.read(&mut *buf) {
            Ok(0) => return Ok(()),
            Ok(n) => output
                .write_all(&buf[..n])
                .map_err(|_| AgeFailureKind::Io)?,
            Err(e) if e.kind() == ErrorKind::InvalidData && is_armor_error(&e) => {
                return Err(AgeFailureKind::Armor);
            }
            Err(_) => return Err(AgeFailureKind::Payload),
        }
    }
}

fn copy_retry(input: &mut impl Read, output: &mut impl Write) -> io::Result<()> {
    let mut reader = RetryReader(input);
    let mut buf = Zeroizing::new([0u8; DEFAULT_CHUNK_SIZE]);
    loop {
        let n = reader.read(&mut *buf)?;
        if n == 0 {
            return Ok(());
        }
        output.write_all(&buf[..n])?;
    }
}

fn copy_decrypted(reader: &mut impl Read, output: &mut impl Write) -> Result<(), EntroxError> {
    let mut buf = Zeroizing::new([0u8; DEFAULT_CHUNK_SIZE]);
    loop {
        let n = read_chunk(reader, &mut *buf).map_err(decode_io_error)?;
        if n == 0 {
            return Ok(());
        }
        output.write_all(&buf[..n]).map_err(EntroxError::Io)?;
    }
}

fn read_exact_retry(input: &mut impl Read, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let n = read_chunk(input, buf)?;
        if n == 0 {
            return Err(io::Error::from(ErrorKind::UnexpectedEof));
        }
        buf = &mut buf[n..];
    }
    Ok(())
}

fn decode_bech32_key(input: &str, expected_hrp: &str) -> Option<Zeroizing<[u8; 32]>> {
    let checked = CheckedHrpstring::new::<Bech32>(input).ok()?;
    let target_hrp = Hrp::parse_unchecked(expected_hrp);
    if checked.hrp() != target_hrp {
        return None;
    }
    let ascii = checked.data_part_ascii_no_checksum();
    // 256 bits = 52 five-bit elements (4 trailing zero pad bits).
    if ascii.len() != 52 {
        return None;
    }
    let mut fes = [Fe32::Q; 52];
    for (dst, &b) in fes.iter_mut().zip(ascii) {
        *dst = Fe32::from_char(char::from(b)).ok()?;
    }
    if (fes[51].to_u8() & 0x0f) != 0 {
        return None;
    }
    let mut bytes = Zeroizing::new([0u8; 32]);
    let mut out_iter = fes.into_iter().fes_to_bytes();
    for slot in bytes.iter_mut() {
        *slot = out_iter.next()?;
    }
    if out_iter.next().is_some() {
        return None;
    }
    Some(bytes)
}

#[derive(Debug)]
struct Stanza {
    tag: String,
    args: Vec<String>,
    body: Vec<u8>,
}

struct HeaderV1 {
    stanzas: Vec<Stanza>,
    mac: [u8; 32],
    mac_input: Vec<u8>,
}

impl HeaderV1 {
    fn is_scrypt(&self) -> bool {
        self.stanzas.len() == 1 && self.stanzas[0].tag == SCRYPT_TAG
    }
}

enum ParseError {
    Armor,
    Header,
    Io(io::Error),
}

impl HeaderV1 {
    fn read<R: Read>(reader: &mut R) -> Result<Self, ParseError> {
        let mut raw = Vec::new();
        let mut lines = 0usize;

        let mut next_line = |raw: &mut Vec<u8>| -> Result<(usize, usize), ParseError> {
            lines += 1;
            if lines > MAX_HEADER_LINES {
                return Err(ParseError::Header);
            }
            let start = raw.len();
            let mut byte = [0u8; 1];
            loop {
                match read_chunk(reader, &mut byte) {
                    Ok(0) => return Err(ParseError::Header),
                    Ok(_) => {
                        if byte[0] == b'\r' {
                            return Err(ParseError::Header);
                        }
                        if raw.len() >= MAX_HEADER_BYTES {
                            return Err(ParseError::Header);
                        }
                        raw.push(byte[0]);
                        if byte[0] == b'\n' {
                            return Ok((start, raw.len() - 1));
                        }
                        if raw.len() - start > MAX_LINE_BYTES {
                            return Err(ParseError::Header);
                        }
                    }
                    Err(e) if is_armor_error(&e) => return Err(ParseError::Armor),
                    Err(e) => return Err(ParseError::Io(e)),
                }
            }
        };

        let (s0, e0) = next_line(&mut raw)?;
        if &raw[s0..e0] != AGE_V1_MAGIC {
            // Even unknown age-encryption.org/v... headers map to header failure.
            let _ = raw[s0..e0].starts_with(AGE_HEADER_PREFIX);
            return Err(ParseError::Header);
        }

        let mut stanzas = Vec::new();
        let (mac, mac_input_len) = loop {
            let (ls, le) = next_line(&mut raw)?;
            if raw[ls..le].starts_with(b"---") {
                if stanzas.is_empty() {
                    return Err(ParseError::Header);
                }
                let line = &raw[ls..le];
                let rest = line.strip_prefix(MAC_PREFIX).ok_or(ParseError::Header)?;
                if rest.len() != ENCODED_MAC_LEN {
                    return Err(ParseError::Header);
                }
                let mac = decode_b64_nopad_exact::<32>(rest).ok_or(ParseError::Header)?;
                let mac_input_len = ls + 3; // includes "---"
                break (mac, mac_input_len);
            }

            let line_slice = &raw[ls..le];
            let stanza_args_bytes = line_slice
                .strip_prefix(STANZA_PREFIX)
                .ok_or(ParseError::Header)?;
            if stanza_args_bytes.is_empty() {
                return Err(ParseError::Header);
            }
            let mut parts = Vec::new();
            for part in stanza_args_bytes.split(|&b| b == b' ') {
                if part.is_empty() || !part.iter().all(|&b| (33..=126).contains(&b)) {
                    return Err(ParseError::Header);
                }
                parts.push(
                    std::str::from_utf8(part)
                        .map_err(|_| ParseError::Header)?
                        .to_owned(),
                );
            }
            let tag = parts.remove(0);

            let mut encoded_body = Vec::new();
            loop {
                let (bs, be) = next_line(&mut raw)?;
                let body_line = &raw[bs..be];
                if body_line.len() > 64 {
                    return Err(ParseError::Header);
                }
                if !body_line.iter().all(|&b| is_b64_char(b)) {
                    return Err(ParseError::Header);
                }
                encoded_body.extend_from_slice(body_line);
                if body_line.len() < 64 {
                    if !canonical_nopad_tail_valid(body_line) {
                        return Err(ParseError::Header);
                    }
                    break;
                }
            }
            let body = STANDARD_NO_PAD
                .decode(&encoded_body)
                .map_err(|_| ParseError::Header)?;
            stanzas.push(Stanza {
                tag,
                args: parts,
                body,
            });
        };

        let any_scrypt = stanzas.iter().any(|s| s.tag == SCRYPT_TAG);
        if any_scrypt && stanzas.len() != 1 {
            return Err(ParseError::Header);
        }

        raw.truncate(mac_input_len);
        Ok(Self {
            stanzas,
            mac,
            mac_input: raw,
        })
    }
}

fn encode_header_v1(stanzas: &[Stanza], file_key: &[u8; FILE_KEY_BYTES]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(AGE_V1_MAGIC);
    out.push(b'\n');
    for stanza in stanzas {
        out.extend_from_slice(STANZA_PREFIX);
        out.extend_from_slice(stanza.tag.as_bytes());
        for arg in &stanza.args {
            out.push(b' ');
            out.extend_from_slice(arg.as_bytes());
        }
        out.push(b'\n');
        let encoded = STANDARD_NO_PAD.encode(&stanza.body);
        let mut rem = encoded.as_bytes();
        while rem.len() >= 64 {
            let (head, tail) = rem.split_at(64);
            out.extend_from_slice(head);
            out.push(b'\n');
            rem = tail;
        }
        out.extend_from_slice(rem);
        out.push(b'\n');
    }
    out.extend_from_slice(b"---");

    let mac_key = derive_mac_key(file_key);
    let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&*mac_key).expect("32-byte key");
    mac.update(&out);
    let mac_bytes = mac.finalize().into_bytes();

    out.push(b' ');
    out.extend_from_slice(STANDARD_NO_PAD.encode(mac_bytes).as_bytes());
    out.push(b'\n');
    out
}

fn verify_header_mac(
    file_key: &[u8; FILE_KEY_BYTES],
    header: &HeaderV1,
) -> Result<(), EntroxError> {
    let mac_key = derive_mac_key(file_key);
    let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&*mac_key).expect("32-byte key");
    mac.update(&header.mac_input);
    mac.verify_slice(&header.mac)
        .map_err(|_| EntroxError::AuthenticationFailed)
}

fn derive_mac_key(file_key: &[u8; FILE_KEY_BYTES]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(&[]), file_key)
        .expand(HEADER_KEY_LABEL, &mut *out)
        .expect("32 bytes");
    out
}

fn derive_payload_key(file_key: &[u8; FILE_KEY_BYTES], nonce: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(nonce), file_key)
        .expand(PAYLOAD_KEY_LABEL, &mut *out)
        .expect("32 bytes");
    out
}

fn wrap_x25519(
    recipient: &AgeRecipient,
    file_key: &[u8; FILE_KEY_BYTES],
) -> Result<Stanza, EntroxError> {
    let esk = EphemeralSecret::random();
    let epk = PublicKey::from(&esk);
    let pk = PublicKey::from(recipient.0);
    let shared = esk.diffie_hellman(&pk);
    if !shared.was_contributory() {
        return Err(EntroxError::Io(io::Error::other(
            "non-contributory RNG share",
        )));
    }

    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(epk.as_bytes());
    salt[32..].copy_from_slice(&recipient.0);
    let mut enc_key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes())
        .expand(X25519_KEY_LABEL, &mut *enc_key)
        .expect("32 bytes");

    let body = ChaCha20Poly1305::new((&*enc_key).into())
        .encrypt(&[0u8; 12].into(), &file_key[..])
        .expect("16-byte key encrypts cleanly");

    Ok(Stanza {
        tag: X25519_TAG.to_owned(),
        args: vec![STANDARD_NO_PAD.encode(epk.as_bytes())],
        body,
    })
}

fn unwrap_x25519_stanzas(
    stanzas: &[Stanza],
    identities: &[AgeIdentity],
) -> Result<Zeroizing<[u8; FILE_KEY_BYTES]>, EntroxError> {
    unwrap_x25519_stanzas_classified(stanzas, identities).map_err(|error| match error {
        AgeFailureKind::KdfLimit => EntroxError::Guardrail(Guardrail::KdfLimit),
        _ => EntroxError::AuthenticationFailed,
    })
}

fn parse_x25519_stanza(stanza: &Stanza) -> Result<([u8; 32], &[u8]), AgeFailureKind> {
    if stanza.args.len() != 1 || stanza.body.len() != FILE_KEY_BYTES + 16 {
        return Err(AgeFailureKind::Header);
    }
    let epk =
        decode_b64_nopad_exact::<32>(stanza.args[0].as_bytes()).ok_or(AgeFailureKind::Header)?;
    Ok((epk, &stanza.body))
}

fn unwrap_x25519_stanzas_classified(
    stanzas: &[Stanza],
    identities: &[AgeIdentity],
) -> Result<Zeroizing<[u8; FILE_KEY_BYTES]>, AgeFailureKind> {
    if identities.is_empty() {
        return Err(AgeFailureKind::NoMatch);
    }
    let mut parsed = Vec::new();
    let mut unique_stanzas = HashSet::new();
    for stanza in stanzas {
        if stanza.tag != X25519_TAG {
            continue;
        }
        let (epk, body) = parse_x25519_stanza(stanza)?;
        if unique_stanzas.insert((epk, body)) {
            parsed.push((PublicKey::from(epk), body));
        }
    }
    if parsed.is_empty() {
        return Err(AgeFailureKind::NoMatch);
    }
    let mut unique_identities = HashSet::new();
    let mut attempts = 0;
    for identity in identities {
        if !unique_identities.insert(&*identity.0) {
            continue;
        }
        let sk = StaticSecret::from(*identity.0);
        let pk = PublicKey::from(&sk);
        for &(epk, body) in &parsed {
            if attempts == MAX_X25519_ATTEMPTS {
                return Err(AgeFailureKind::KdfLimit);
            }
            attempts += 1;
            let shared = sk.diffie_hellman(&epk);
            if !shared.was_contributory() {
                return Err(AgeFailureKind::Header);
            }
            let mut salt = [0u8; 64];
            salt[..32].copy_from_slice(epk.as_bytes());
            salt[32..].copy_from_slice(pk.as_bytes());
            let mut enc_key = Zeroizing::new([0u8; 32]);
            Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes())
                .expand(X25519_KEY_LABEL, &mut *enc_key)
                .expect("32 bytes");
            if let Ok(mut pt) =
                ChaCha20Poly1305::new((&*enc_key).into()).decrypt(&[0u8; 12].into(), body)
            {
                if pt.len() == FILE_KEY_BYTES {
                    let mut fk = Zeroizing::new([0u8; FILE_KEY_BYTES]);
                    fk.copy_from_slice(&pt);
                    pt.zeroize();
                    return Ok(fk);
                }
                pt.zeroize();
            }
        }
    }
    Err(AgeFailureKind::NoMatch)
}

fn wrap_scrypt(
    passphrase: &[u8],
    file_key: &[u8; FILE_KEY_BYTES],
    log_n: u8,
) -> Result<Stanza, EntroxError> {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|_| EntroxError::Io(io::Error::other("RNG failed")))?;

    let mut labeled_salt = [0u8; SCRYPT_SALT_LABEL.len() + 16];
    labeled_salt[..SCRYPT_SALT_LABEL.len()].copy_from_slice(SCRYPT_SALT_LABEL);
    labeled_salt[SCRYPT_SALT_LABEL.len()..].copy_from_slice(&salt);

    let enc_key = age_scrypt(&labeled_salt, log_n, passphrase)
        .map_err(|_| EntroxError::Usage("invalid scrypt parameters"))?;
    let body = ChaCha20Poly1305::new((&*enc_key).into())
        .encrypt(&[0u8; 12].into(), &file_key[..])
        .expect("16-byte key encrypts cleanly");

    Ok(Stanza {
        tag: SCRYPT_TAG.to_owned(),
        args: vec![STANDARD_NO_PAD.encode(salt), log_n.to_string()],
        body,
    })
}

fn parse_scrypt_stanza(stanza: &Stanza) -> Result<([u8; 16], u8), ()> {
    if stanza.tag != SCRYPT_TAG
        || stanza.args.len() != 2
        || stanza.body.len() != FILE_KEY_BYTES + 16
    {
        return Err(());
    }
    let salt = decode_b64_nopad_exact::<16>(stanza.args[0].as_bytes()).ok_or(())?;
    let log_n = parse_canonical_decimal_u8(&stanza.args[1]).ok_or(())?;
    if log_n == 0 || log_n >= 64 {
        return Err(());
    }
    Ok((salt, log_n))
}

fn unwrap_scrypt_stanza(
    stanza: &Stanza,
    passphrase: &[u8],
    max_memory_bytes: u64,
    allow_expensive_kdf: bool,
) -> Result<Zeroizing<[u8; FILE_KEY_BYTES]>, EntroxError> {
    let (salt, log_n) =
        parse_scrypt_stanza(stanza).map_err(|_| EntroxError::AuthenticationFailed)?;

    validate_scrypt_limits(log_n, max_memory_bytes, allow_expensive_kdf)?;

    let mut labeled_salt = [0u8; SCRYPT_SALT_LABEL.len() + 16];
    labeled_salt[..SCRYPT_SALT_LABEL.len()].copy_from_slice(SCRYPT_SALT_LABEL);
    labeled_salt[SCRYPT_SALT_LABEL.len()..].copy_from_slice(&salt);

    let enc_key = age_scrypt(&labeled_salt, log_n, passphrase)
        .map_err(|_| EntroxError::Guardrail(Guardrail::KdfLimit))?;
    let mut pt = ChaCha20Poly1305::new((&*enc_key).into())
        .decrypt(&[0u8; 12].into(), stanza.body.as_slice())
        .map_err(|_| EntroxError::AuthenticationFailed)?;
    if pt.len() != FILE_KEY_BYTES {
        pt.zeroize();
        return Err(EntroxError::AuthenticationFailed);
    }
    let mut fk = Zeroizing::new([0u8; FILE_KEY_BYTES]);
    fk.copy_from_slice(&pt);
    pt.zeroize();
    Ok(fk)
}

/// Size of the scrypt ROMix table. The memory guardrail also counts both scratch blocks.
pub fn scrypt_memory_bytes(log_n: u8) -> Option<u64> {
    if log_n >= 64 {
        return None;
    }
    // Age uses r=8, so each of the 2^log_n ROMix blocks is 1024 bytes.
    1024u64.checked_mul(1u64.checked_shl(u32::from(log_n))?)
}

fn age_scrypt(salt: &[u8], log_n: u8, passphrase: &[u8]) -> Result<Zeroizing<[u8; 32]>, ()> {
    let params = ScryptParams::new(log_n, 8, 1).map_err(|_| ())?;
    let mut out = Zeroizing::new([0u8; 32]);
    derive_scrypt(passphrase, salt, &params, &mut *out).map_err(|_| ())?;
    Ok(out)
}

fn grease_stanza() -> Result<Stanza, EntroxError> {
    let mut rand_bytes = [0u8; 49];
    getrandom::fill(&mut rand_bytes)
        .map_err(|_| EntroxError::Io(io::Error::other("RNG failed")))?;
    let tag_len = 2 + usize::from(rand_bytes[0] % 6);
    let mut tag = String::with_capacity(tag_len + 7);
    for &b in &rand_bytes[1..=tag_len] {
        tag.push(char::from(33 + (b % 94)));
    }
    tag.push_str("-grease");

    let arg_len = 2 + usize::from(rand_bytes[8] % 6);
    let mut arg = String::with_capacity(arg_len);
    for &b in &rand_bytes[9..9 + arg_len] {
        arg.push(char::from(33 + (b % 94)));
    }
    let body_len = usize::from(rand_bytes[16] % 32);
    Ok(Stanza {
        tag,
        args: vec![arg],
        body: rand_bytes[17..17 + body_len].to_vec(),
    })
}

fn is_b64_char(b: u8) -> bool {
    matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/')
}

fn canonical_nopad_tail_valid(line: &[u8]) -> bool {
    match line.len() % 4 {
        0 => true,
        1 => false,
        2 => matches!(line.last(), Some(b'A' | b'Q' | b'g' | b'w')),
        3 => matches!(
            line.last(),
            Some(
                b'A' | b'E'
                    | b'I'
                    | b'M'
                    | b'Q'
                    | b'U'
                    | b'Y'
                    | b'c'
                    | b'g'
                    | b'k'
                    | b'o'
                    | b's'
                    | b'w'
                    | b'0'
                    | b'4'
                    | b'8'
            )
        ),
        _ => unreachable!(),
    }
}

fn decode_b64_nopad_exact<const N: usize>(bytes: &[u8]) -> Option<[u8; N]> {
    let expected_chars = (N * 4).div_ceil(3);
    if bytes.len() != expected_chars || !bytes.iter().all(|&b| is_b64_char(b)) {
        return None;
    }
    let mut buf = [0u8; N];
    match STANDARD_NO_PAD.decode_slice(bytes, &mut buf) {
        Ok(n) if n == N => Some(buf),
        _ => None,
    }
}

fn parse_canonical_decimal_u8(text: &str) -> Option<u8> {
    if text.is_empty() || text.starts_with('0') || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recipient_header_limit_is_checked_before_output() {
        let recipient = AgeIdentity::from_seed_bytes([0x42; 32]).to_recipient();
        let credential = AgeEncryptCredential::Recipients(vec![recipient; MAX_RECIPIENTS + 1]);
        let mut output = Vec::new();
        assert!(matches!(
            encrypt_stream(&credential, false, &b""[..], &mut output),
            Err(EntroxError::Usage(_))
        ));
        assert!(output.is_empty());
    }

    #[test]
    fn scrypt_budget_counts_scratch_buffers() {
        let romix_table = scrypt_memory_bytes(10).unwrap();
        assert!(matches!(
            validate_scrypt_limits(10, romix_table + 2047, false),
            Err(EntroxError::Guardrail(Guardrail::KdfLimit))
        ));
        validate_scrypt_limits(10, romix_table + 2048, false).unwrap();
    }
}
