use std::io::{self, Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit as AesKeyInit};
use aes::Aes128;
use base64::alphabet;
use base64::engine::general_purpose::{
    GeneralPurpose, GeneralPurposeConfig, URL_SAFE, URL_SAFE_NO_PAD,
};
use base64::engine::DecodePaddingMode;
use base64::{read::DecoderReader, write::EncoderWriter, Engine as _};
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{EntroxError, Guardrail};
use crate::secret::SecretBytes;
use crate::stream::read_chunk;

pub const FERNET_VERSION: u8 = 0x80;
pub const FERNET_KEY_BYTES: usize = 32;
const BLOCK_BYTES: usize = 16;
const HEADER_BYTES: usize = 1 + 8 + BLOCK_BYTES;
const TAG_BYTES: usize = 32;
pub const MIN_FERNET_WIRE_BYTES: usize = HEADER_BYTES + BLOCK_BYTES + TAG_BYTES;
pub const MAX_FERNET_BUFFER_BYTES: usize = 64 * 1024 * 1024;
const URL_SAFE_OPTIONAL_PAD: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FernetMetadata {
    pub version: u8,
    pub timestamp: u64,
    pub iv_hex: String,
    pub ciphertext_bytes: usize,
    pub block_count: usize,
    pub total_wire_bytes: usize,
    pub mac_prefix_hex: String,
}

/// Generate a fresh 32-byte Fernet key encoded as padded URL-safe Base64 (44 characters).
pub fn generate_key_base64() -> Result<Zeroizing<String>, EntroxError> {
    let mut raw = Zeroizing::new([0u8; FERNET_KEY_BYTES]);
    getrandom::fill(&mut *raw).map_err(|_| EntroxError::Io(io::Error::other("CSPRNG failure")))?;
    Ok(Zeroizing::new(URL_SAFE.encode(raw.as_slice())))
}

/// Parse a Fernet key from standard 44-char URL-safe Base64 (or unpadded Base64url / 64-char hex).
pub fn parse_key(raw_text: &str) -> Result<SecretBytes, EntroxError> {
    let trimmed = raw_text.trim();
    let invalid =
        EntroxError::Usage("fernet key must be valid 43/44-char Base64url or 64-char hex");
    let mut secret = SecretBytes::with_len(FERNET_KEY_BYTES);
    if trimmed.len() == 64 && trimmed.as_bytes().iter().all(u8::is_ascii_hexdigit) {
        for (dst, pair) in secret
            .expose_mut()
            .iter_mut()
            .zip(trimmed.as_bytes().as_chunks::<2>().0)
        {
            let digits = std::str::from_utf8(pair).expect("validated ASCII hex");
            *dst = u8::from_str_radix(digits, 16).expect("validated hex pair");
        }
    } else {
        let engine = match trimmed.len() {
            43 => &URL_SAFE_NO_PAD,
            44 => &URL_SAFE,
            _ => return Err(invalid),
        };
        let count = engine
            .decode_slice(trimmed, secret.expose_mut())
            .map_err(|_| invalid)?;
        if count != FERNET_KEY_BYTES {
            return Err(EntroxError::Usage(
                "fernet key must decode to exactly 32 bytes",
            ));
        }
    }
    Ok(secret)
}

/// Structural check for complete or trimmed Fernet token text without needing a key.
pub fn parse_header_metadata(data: &[u8]) -> Option<FernetMetadata> {
    let trimmed = trim_ascii_ws(data);
    if trimmed.len() < 98 || !trimmed.starts_with(b"g") {
        return None;
    }
    let engine = if trimmed.ends_with(b"=") {
        &URL_SAFE
    } else {
        &URL_SAFE_NO_PAD
    };
    let mut reader = DecoderReader::new(trimmed, engine);
    let mut header = [0; HEADER_BYTES];
    reader.read_exact(&mut header).ok()?;
    if header[0] != FERNET_VERSION {
        return None;
    }
    let mut total = HEADER_BYTES;
    let mut tail = [0; TAG_BYTES];
    let mut buf = [0; 4096];
    loop {
        let count = reader.read(&mut buf).ok()?;
        if count == 0 {
            break;
        }
        total += count;
        let retained = count.min(tail.len());
        tail.copy_within(retained.., 0);
        tail[TAG_BYTES - retained..].copy_from_slice(&buf[count - retained..count]);
    }
    let ct_len = total.checked_sub(HEADER_BYTES + TAG_BYTES)?;
    if ct_len == 0 || !ct_len.is_multiple_of(BLOCK_BYTES) {
        return None;
    }
    Some(FernetMetadata {
        version: header[0],
        timestamp: u64::from_be_bytes(header[1..9].try_into().ok()?),
        iv_hex: to_hex(&header[9..]),
        ciphertext_bytes: ct_len,
        block_count: ct_len / BLOCK_BYTES,
        total_wire_bytes: total,
        mac_prefix_hex: to_hex(&tail[..4]),
    })
}

pub fn looks_like_fernet_token(data: &[u8]) -> bool {
    parse_header_metadata(data).is_some()
}

/// Encrypt under a budget for the binary token, including header, padding, and tag.
pub fn encrypt_stream(
    key: &SecretBytes,
    input: impl Read,
    output: impl Write,
    max_memory_bytes: u64,
) -> Result<(), EntroxError> {
    if key.expose().len() != FERNET_KEY_BYTES {
        return Err(EntroxError::Usage("fernet key must be 32 bytes"));
    }
    let mut iv = [0u8; 16];
    getrandom::fill(&mut iv).map_err(|_| EntroxError::Io(io::Error::other("CSPRNG failure")))?;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let res = encrypt_stream_with_params(key, ts, iv, input, output, max_memory_bytes);
    iv.zeroize();
    res
}

fn encrypt_stream_with_params(
    key: &SecretBytes,
    timestamp: u64,
    iv: [u8; 16],
    mut input: impl Read,
    output: impl Write,
    max_memory_bytes: u64,
) -> Result<(), EntroxError> {
    let key_bytes = key.expose();
    if key_bytes.len() != FERNET_KEY_BYTES {
        return Err(EntroxError::Usage("fernet key must be 32 bytes"));
    }
    let cap = wire_limit(max_memory_bytes)?;
    let mut wire = Vec::new();
    reserve_wire(&mut wire, HEADER_BYTES, cap)?;
    wire.push(FERNET_VERSION);
    wire.extend_from_slice(&timestamp.to_be_bytes());
    wire.extend_from_slice(&iv);

    let aes_key: &[u8; BLOCK_BYTES] = key_bytes[16..].try_into().expect("validated key size");
    let cipher = <Aes128 as AesKeyInit>::new(aes_key.into());
    let mut prev = iv;
    let mut scratch = Zeroizing::new([0u8; 16 * 1024]);
    let max_ciphertext = (cap - HEADER_BYTES - TAG_BYTES) / BLOCK_BYTES * BLOCK_BYTES;
    let mut remaining = max_ciphertext - 1;
    loop {
        let read_size = scratch.len().min(remaining);
        let mut filled = 0;
        while filled < read_size {
            let n = read_chunk(&mut input, &mut scratch[filled..read_size])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        remaining -= filled;
        if remaining == 0 {
            let mut probe = Zeroizing::new([0]);
            if read_chunk(&mut input, &mut *probe)? != 0 {
                return Err(EntroxError::Guardrail(Guardrail::MemoryBudget));
            }
        }
        let final_chunk = filled < read_size || remaining == 0;
        if final_chunk {
            let padding = BLOCK_BYTES - filled % BLOCK_BYTES;
            scratch[filled..filled + padding].fill(padding as u8);
            filled += padding;
        }
        reserve_wire(&mut wire, filled, cap)?;
        for chunk in scratch[..filled].as_chunks_mut::<BLOCK_BYTES>().0 {
            for (byte, previous) in chunk.iter_mut().zip(prev) {
                *byte ^= previous;
            }
            cipher.encrypt_block(chunk.into());
            wire.extend_from_slice(chunk);
            prev = *chunk;
        }
        if final_chunk {
            break;
        }
    }

    let mut mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(&key_bytes[0..16])
        .map_err(|_| EntroxError::AuthenticationFailed)?;
    mac.update(&wire);
    let tag = mac.finalize().into_bytes();
    reserve_wire(&mut wire, TAG_BYTES, cap)?;
    wire.extend_from_slice(&tag);

    let mut encoder = EncoderWriter::new(output, &URL_SAFE);
    encoder.write_all(&wire)?;
    encoder.finish()?.flush()?;
    Ok(())
}

/// Decode and authenticate a token under the same binary token budget as encryption.
pub fn decrypt_stream(
    key: &SecretBytes,
    input: impl Read,
    mut output: impl Write,
    max_memory_bytes: u64,
) -> Result<(), EntroxError> {
    let key_bytes = key.expose();
    if key_bytes.len() != FERNET_KEY_BYTES {
        return Err(EntroxError::Usage("fernet key must be 32 bytes"));
    }
    let cap = wire_limit(max_memory_bytes)?;
    let trimmed = TrimToken::new(input, cap);
    let mut reader = DecoderReader::new(trimmed, &URL_SAFE_OPTIONAL_PAD);
    let mut decoded = Zeroizing::new(Vec::new());
    let mut buf = [0; 16 * 1024];
    loop {
        let count = read_chunk(&mut reader, &mut buf).map_err(super::decode_io_error)?;
        if count == 0 {
            break;
        }
        reserve_wire(&mut decoded, count, cap)?;
        decoded.extend_from_slice(&buf[..count]);
    }
    if decoded.len() < MIN_FERNET_WIRE_BYTES || decoded[0] != FERNET_VERSION {
        return Err(EntroxError::AuthenticationFailed);
    }
    let mac_offset = decoded.len() - TAG_BYTES;
    let ciphertext_len = mac_offset - HEADER_BYTES;
    if !ciphertext_len.is_multiple_of(BLOCK_BYTES) {
        return Err(EntroxError::AuthenticationFailed);
    }

    // Constant-time HMAC-SHA256 verification BEFORE decrypting any AES block or inspecting padding.
    let mut mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(&key_bytes[0..16])
        .map_err(|_| EntroxError::AuthenticationFailed)?;
    mac.update(&decoded[..mac_offset]);
    let expected_tag = mac.finalize().into_bytes();
    if expected_tag.ct_eq(&decoded[mac_offset..]).unwrap_u8() == 0 {
        return Err(EntroxError::AuthenticationFailed);
    }

    let aes_key: &[u8; BLOCK_BYTES] = key_bytes[16..].try_into().expect("validated key size");
    let cipher = <Aes128 as AesKeyInit>::new(aes_key.into());
    let mut prev: [u8; BLOCK_BYTES] = decoded[9..HEADER_BYTES].try_into().expect("16-byte IV");
    let plaintext = &mut decoded[HEADER_BYTES..mac_offset];
    for chunk in plaintext.as_chunks_mut::<BLOCK_BYTES>().0 {
        let encrypted = *chunk;
        cipher.decrypt_block(chunk.into());
        for (byte, previous) in chunk.iter_mut().zip(prev) {
            *byte ^= previous;
        }
        prev = encrypted;
    }

    let pad = *plaintext.last().unwrap_or(&0) as usize;
    if !(1..=BLOCK_BYTES).contains(&pad) {
        return Err(EntroxError::AuthenticationFailed);
    }
    let pt_len = plaintext.len() - pad;
    let mut mismatch = 0;
    for (index, &byte) in plaintext[plaintext.len() - BLOCK_BYTES..]
        .iter()
        .enumerate()
    {
        let mask = u8::from(index >= BLOCK_BYTES - pad).wrapping_neg();
        mismatch |= (byte ^ pad as u8) & mask;
    }
    if mismatch != 0 {
        return Err(EntroxError::AuthenticationFailed);
    }
    output.write_all(&plaintext[..pt_len])?;
    output.flush()?;
    Ok(())
}

fn wire_limit(max_memory_bytes: u64) -> Result<usize, EntroxError> {
    let cap = max_memory_bytes.min(MAX_FERNET_BUFFER_BYTES as u64) as usize;
    if cap < MIN_FERNET_WIRE_BYTES {
        return Err(EntroxError::Guardrail(Guardrail::MemoryBudget));
    }
    Ok(cap)
}

fn reserve_wire(wire: &mut Vec<u8>, additional: usize, cap: usize) -> Result<(), EntroxError> {
    let needed = wire.len() + additional;
    let error = EntroxError::Guardrail(Guardrail::MemoryBudget);
    if needed > cap {
        return Err(error);
    }
    if needed > wire.capacity() {
        let capacity = needed.max(wire.capacity() * 2).min(cap);
        wire.try_reserve_exact(capacity - wire.len())
            .map_err(|_| error)?;
    }
    Ok(())
}

struct TrimToken<R> {
    input: R,
    symbols: usize,
    whitespace_left: usize,
    padding: usize,
    trailing_whitespace: bool,
}

impl<R> TrimToken<R> {
    fn new(input: R, whitespace_limit: usize) -> Self {
        Self {
            input,
            symbols: 0,
            whitespace_left: whitespace_limit,
            padding: 0,
            trailing_whitespace: false,
        }
    }
}

impl<R: Read> Read for TrimToken<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        loop {
            let count = read_chunk(&mut self.input, output)?;
            if count == 0 {
                if self.padding > 0 && !self.symbols.is_multiple_of(4) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                return Ok(0);
            }
            let mut kept = 0;
            for i in 0..count {
                let byte = output[i];
                if byte.is_ascii_whitespace() {
                    self.whitespace_left =
                        self.whitespace_left.checked_sub(1).ok_or_else(|| {
                            io::Error::new(io::ErrorKind::FileTooLarge, Guardrail::MemoryBudget)
                        })?;
                    self.trailing_whitespace |= self.symbols > 0;
                } else {
                    if self.trailing_whitespace {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    if byte == b'=' {
                        self.padding += 1;
                        if self.padding > 2 {
                            return Err(io::ErrorKind::InvalidData.into());
                        }
                    } else if self.padding > 0 {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    self.symbols += 1;
                    output[kept] = byte;
                    kept += 1;
                }
            }
            if kept > 0 {
                return Ok(kept);
            }
        }
    }
}

fn trim_ascii_ws(data: &[u8]) -> &[u8] {
    let start = data
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(data.len());
    let end = data
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(start, |p| p + 1);
    &data[start..end]
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fernet_official_spec_vector_round_trip_and_tamper_checks() {
        let iv: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        // https://github.com/fernet/spec/blob/master/generate.json
        let ts = 499_162_800u64;
        let spec_key = parse_key("cw_0x689RpI-jtRR7oE8h_eQsKImvJapLeSbXpwF4e4=").unwrap();
        let expected_token = "gAAAAAAdwJ6wAAECAwQFBgcICQoLDA0ODy021cpGVWKZ_eEwCGM4BLLF_5CV9dOPmrhuVUPgJobwOz7JcbmrR64jVmpU4IwqDA==";

        let mut spec_out = Vec::new();
        encrypt_stream_with_params(
            &spec_key,
            ts,
            iv,
            b"hello".as_slice(),
            &mut spec_out,
            1024 * 1024,
        )
        .unwrap();
        assert_eq!(std::str::from_utf8(&spec_out).unwrap(), expected_token);

        let meta = parse_header_metadata(&spec_out).unwrap();
        assert_eq!(meta.version, FERNET_VERSION);
        assert_eq!(meta.timestamp, ts);
        assert_eq!(meta.ciphertext_bytes, 16);
        assert_eq!(meta.block_count, 1);

        let mut plain = Vec::new();
        decrypt_stream(
            &spec_key,
            expected_token.as_bytes(),
            &mut plain,
            1024 * 1024,
        )
        .unwrap();
        assert_eq!(plain, b"hello");

        // Fresh generated key round-trips arbitrary payloads including empty input and exact block sizes.
        let gen_key_str = generate_key_base64().unwrap();
        assert_eq!(gen_key_str.len(), 44);
        let gen_key = parse_key(&gen_key_str).unwrap();
        for msg in [
            b"".as_slice(),
            b"a".as_slice(),
            b"16-byte-boundary".as_slice(),
            &[0x42u8; 512],
        ] {
            let mut token = Vec::new();
            encrypt_stream(&gen_key, msg, &mut token, 1024 * 1024).unwrap();
            assert!(looks_like_fernet_token(&token));
            let mut restored = Vec::new();
            decrypt_stream(&gen_key, token.as_slice(), &mut restored, 1024 * 1024).unwrap();
            assert_eq!(restored, msg);
        }

        // Wrong key, tampered HMAC/ciphertext, bad version, and memory budget cap all reject without emitting plaintext.
        let mut out_err = Vec::new();
        assert!(matches!(
            decrypt_stream(
                &gen_key,
                expected_token.as_bytes(),
                &mut out_err,
                1024 * 1024
            ),
            Err(EntroxError::AuthenticationFailed)
        ));
        assert!(out_err.is_empty());

        let mut tampered = expected_token.as_bytes().to_vec();
        let idx = tampered.len() - 4;
        tampered[idx] = if tampered[idx] == b'A' { b'B' } else { b'A' };
        assert!(matches!(
            decrypt_stream(&spec_key, tampered.as_slice(), &mut out_err, 1024 * 1024),
            Err(EntroxError::AuthenticationFailed)
        ));

        let mut bad_ver = URL_SAFE.decode(expected_token).unwrap();
        bad_ver[0] = 0x81;
        let bad_ver_b64 = URL_SAFE.encode(bad_ver);
        assert!(parse_header_metadata(bad_ver_b64.as_bytes()).is_none());
        assert!(matches!(
            decrypt_stream(&spec_key, bad_ver_b64.as_bytes(), &mut out_err, 1024 * 1024),
            Err(EntroxError::AuthenticationFailed)
        ));

        assert!(matches!(
            decrypt_stream(&spec_key, expected_token.as_bytes(), &mut out_err, 32),
            Err(EntroxError::Guardrail(Guardrail::MemoryBudget))
        ));
    }

    #[test]
    fn fernet_wire_budget_round_trips_at_the_boundary() {
        let key = parse_key(&"00".repeat(FERNET_KEY_BYTES)).unwrap();
        for payload_bytes in [0, 15, 16, 16 * 1024, 16 * 1024 + 15] {
            let payload = vec![0x5a; payload_bytes];
            let padded = (payload_bytes / BLOCK_BYTES + 1) * BLOCK_BYTES;
            let cap = (HEADER_BYTES + padded + TAG_BYTES) as u64;
            let mut token = Vec::new();
            encrypt_stream(&key, &payload[..], &mut token, cap).unwrap();
            assert!(token.len() as u64 > cap);
            let mut plaintext = Vec::new();
            decrypt_stream(&key, &token[..], &mut plaintext, cap).unwrap();
            assert_eq!(plaintext, payload);

            let token = String::from_utf8(token).unwrap();
            let bare = format!("\r\n {}\t", token.trim_end_matches('='));
            let mut plaintext = Vec::new();
            decrypt_stream(&key, bare.as_bytes(), &mut plaintext, cap).unwrap();
            assert_eq!(plaintext, payload);
            assert!(looks_like_fernet_token(bare.as_bytes()));

            let mut output = Vec::new();
            assert!(matches!(
                encrypt_stream(&key, &payload[..], &mut output, cap - 1),
                Err(EntroxError::Guardrail(Guardrail::MemoryBudget))
            ));
            assert!(matches!(
                decrypt_stream(&key, token.as_bytes(), &mut output, cap - 1),
                Err(EntroxError::Guardrail(Guardrail::MemoryBudget))
            ));
            assert!(output.is_empty());
        }
    }
}
