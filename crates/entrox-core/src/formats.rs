use std::io::{self, Cursor, Read};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::{read::DecoderReader, Engine as _};
use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::{
    age::ParsedAgeStream,
    armor::{AGE_ARMOR, ENTX_ARMOR},
    entx::ParsedEntxStream,
    fernet::{self, FernetMetadata},
};
use crate::intel::stats::{analyze_bytes, detect_format};

const MAX_ASN1_DEPTH: usize = 64;
const MAX_PEM_BLOCKS: usize = 64;
const MAX_PEM_HEADERS: usize = 64;
const MAX_PEM_HEADER_BYTES: usize = 16 * 1024;
const MAX_PEM_DER_BYTES: usize = 64 * 1024;
const MAX_JWT_HEADER_CHARS: usize = 16 * 1024;
const MAX_JWT_CLAIMS_CHARS: usize = 256 * 1024;
const MAX_INSPECT_CHUNKS: usize = 256;
const MAX_PNG_SCAN_CHUNKS: usize = 65_536;

#[derive(Clone, Debug, Serialize)]
pub struct OpenSslInspect {
    pub encoding: &'static str,
    pub salt_hex: String,
    pub ciphertext_bytes: usize,
    pub block_aligned_16: bool,
    pub block_aligned_8: bool,
    pub verified_decrypt_supported: bool,
    pub note: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct AgeStanzaInspect {
    pub stanza_type: String,
    pub args: Vec<String>,
    pub body_bytes: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct AgeInspect {
    pub armored: bool,
    pub version: &'static str,
    pub is_scrypt: bool,
    pub stanzas: Vec<AgeStanzaInspect>,
    pub verified_decrypt_supported: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct EntxInspect {
    pub armored: bool,
    pub version: u8,
    pub cipher: &'static str,
    pub kdf: String,
    pub chunk_size_bytes: usize,
    pub ext_len: u16,
    pub experimental: bool,
    pub verified_decrypt_supported: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct FernetInspect {
    pub version: u8,
    pub timestamp: u64,
    pub iv_hex: String,
    pub ciphertext_bytes: usize,
    pub block_count: usize,
    pub mac_prefix_hex: String,
    pub verified_decrypt_supported: bool,
}

impl From<FernetMetadata> for FernetInspect {
    fn from(m: FernetMetadata) -> Self {
        Self {
            version: m.version,
            timestamp: m.timestamp,
            iv_hex: m.iv_hex,
            ciphertext_bytes: m.ciphertext_bytes,
            block_count: m.block_count,
            mac_prefix_hex: m.mac_prefix_hex,
            verified_decrypt_supported: true,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct JwtInspect {
    pub kind: &'static str,
    pub alg: Option<String>,
    pub typ: Option<String>,
    pub kid: Option<String>,
    pub enc: Option<String>,
    pub header_json: serde_json::Value,
    pub claims_json: Option<serde_json::Value>,
    pub signature_bytes: Option<usize>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PemBlockInspect {
    pub label: String,
    pub headers: Vec<String>,
    pub base64_valid: bool,
    pub decoded_bytes: usize,
    pub sha256_hex: Option<String>,
    pub encrypted: bool,
    pub asn1_summary: Option<String>,
    pub oids: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PngChunkInspect {
    pub kind: String,
    pub length: u32,
}

#[derive(Clone, Debug, Serialize)]
pub struct PngInspect {
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub has_iend: bool,
    pub trailing_bytes: usize,
    pub chunks: Vec<PngChunkInspect>,
}

#[derive(Clone, Debug, Serialize)]
pub struct InspectReport {
    pub input_bytes: u64,
    pub sampled_bytes: usize,
    pub complete: bool,
    pub blake3_hex: String,
    pub sha256_hex: String,
    pub entropy: f64,
    pub alphabet: &'static str,
    pub magic: Option<String>,
    pub mime: Option<&'static str>,
    pub structured: Option<&'static str>,
    pub openssl: Option<OpenSslInspect>,
    pub age: Option<AgeInspect>,
    pub entx: Option<EntxInspect>,
    pub fernet: Option<FernetInspect>,
    pub jwt: Option<JwtInspect>,
    pub pem_blocks: Vec<PemBlockInspect>,
    pub png: Option<PngInspect>,
}

/// Inspect a complete payload or bounded prefix, hashing `data` with BLAKE3 inside `entrox-core`.
pub fn inspect_prefix(data: &[u8], total_bytes: u64, complete: bool) -> InspectReport {
    let blake3_hex = blake3::hash(data).to_hex().to_string();
    inspect_bytes(data, total_bytes, blake3_hex, complete)
}

pub fn inspect_bytes(
    data: &[u8],
    total_bytes: u64,
    blake3_hex: String,
    complete: bool,
) -> InspectReport {
    let stats = analyze_bytes(data);
    let fmt = detect_format(data, if complete { Some(data) } else { None }, complete);
    let sha256_hex = hex_digest_sha256(data);

    let openssl = complete.then(|| inspect_openssl_salted(data)).flatten();
    let age = inspect_age(data);
    let entx = inspect_entx(data);
    let fernet = complete
        .then(|| fernet::parse_header_metadata(data))
        .flatten()
        .map(FernetInspect::from);
    let jwt = complete.then(|| inspect_jwt(data)).flatten();
    let pem_blocks = inspect_pem(data);
    let png = inspect_png(data);

    InspectReport {
        input_bytes: total_bytes,
        sampled_bytes: data.len(),
        complete,
        blake3_hex,
        sha256_hex,
        entropy: (stats.entropy * 10_000.0).round() / 10_000.0,
        alphabet: stats.alphabet.as_str(),
        magic: fmt.magic,
        mime: fmt.mime,
        structured: fmt.structured,
        openssl,
        age,
        entx,
        fernet,
        jwt,
        pem_blocks,
        png,
    }
}

/// Inspect raw `Salted__` or single-layer Base64-wrapped OpenSSL `Salted__` payloads (`U2FsdGVkX1...`).
pub fn inspect_openssl_salted(data: &[u8]) -> Option<OpenSslInspect> {
    let (encoding, salt_hex, ciphertext_bytes) = if data.starts_with(b"Salted__") {
        ("raw", hex_lower(data.get(8..16)?), data.len() - 16)
    } else {
        let compact = data.iter().copied().filter(|b| !b.is_ascii_whitespace());
        let magic = b"U2FsdGVkX1";
        if !compact.clone().take(magic.len()).eq(magic.iter().copied()) {
            return None;
        }
        let mut decoded = DecoderReader::new(IteratorReader(compact), &STANDARD);
        let mut header = [0; 16];
        decoded.read_exact(&mut header).ok()?;
        if !header.starts_with(b"Salted__") {
            return None;
        }
        let ciphertext_bytes =
            usize::try_from(io::copy(&mut decoded, &mut io::sink()).ok()?).ok()?;
        ("base64", hex_lower(&header[8..]), ciphertext_bytes)
    };
    Some(OpenSslInspect {
        encoding,
        salt_hex,
        ciphertext_bytes,
        block_aligned_16: ciphertext_bytes.is_multiple_of(16),
        block_aligned_8: ciphertext_bytes.is_multiple_of(8),
        verified_decrypt_supported: false,
        note: "OpenSSL Salted__ is unauthenticated. Size and alignment assume an 8-byte salt.",
    })
}

/// Inspect `age-encryption.org/v1` headers (armored or binary) without credentials.
pub fn inspect_age(data: &[u8]) -> Option<AgeInspect> {
    let trimmed = data.trim_ascii_start();
    let armored = trimmed.starts_with(AGE_ARMOR.begin_marker.as_bytes());
    if !armored && !data.starts_with(b"age-encryption.org/v1") {
        return None;
    }

    let parsed = ParsedAgeStream::read(Cursor::new(data)).ok()?;
    let stanzas = parsed
        .stanza_metadata()
        .map(|(tag, args, body_bytes)| AgeStanzaInspect {
            stanza_type: tag.to_owned(),
            args: args.to_vec(),
            body_bytes,
        })
        .collect();
    Some(AgeInspect {
        armored,
        version: "age-encryption.org/v1",
        is_scrypt: parsed.is_scrypt(),
        stanzas,
        verified_decrypt_supported: parsed.has_supported_stanza(),
    })
}

/// Inspect experimental ENTX v1 headers without deriving a key.
pub fn inspect_entx(data: &[u8]) -> Option<EntxInspect> {
    let armored = data.starts_with(ENTX_ARMOR.begin_marker.as_bytes());
    if !armored && !data.starts_with(b"ENTX\x01") {
        return None;
    }
    let parsed = ParsedEntxStream::read(Cursor::new(data), u64::MAX, true).ok()?;
    let cipher = match parsed.cipher {
        crate::crypto::entx::EntxCipher::XChaCha20Poly1305 => "xchacha20-poly1305",
        crate::crypto::entx::EntxCipher::Aes256Gcm => "aes-256-gcm",
    };
    let kdf = match parsed.kdf {
        crate::crypto::entx::EntxKdfSpec::RawKey => "raw".to_owned(),
        crate::crypto::entx::EntxKdfSpec::Argon2id {
            mem_kib,
            iterations,
            parallelism,
        } => format!("argon2id(mem_kib={mem_kib}, t={iterations}, p={parallelism})"),
        crate::crypto::entx::EntxKdfSpec::Scrypt { log2_n, r, p } => {
            format!("scrypt(log2_n={log2_n}, r={r}, p={p})")
        }
        crate::crypto::entx::EntxKdfSpec::Pbkdf2Sha256 { iterations } => {
            format!("pbkdf2-sha256(iter={iterations})")
        }
    };
    Some(EntxInspect {
        armored,
        version: 1,
        cipher,
        kdf,
        chunk_size_bytes: parsed.chunk_size_bytes(),
        ext_len: 0,
        experimental: true,
        verified_decrypt_supported: true,
    })
}

/// Inspect JWT (3-part compact JWS) and JWE (5-part compact) without trusting signatures.
pub fn inspect_jwt(data: &[u8]) -> Option<JwtInspect> {
    let text = std::str::from_utf8(data).ok()?.trim();
    let parts: Vec<_> = text.splitn(6, '.').collect();
    if !matches!(parts.len(), 3 | 5) || parts[0].is_empty() || parts[0].len() > MAX_JWT_HEADER_CHARS
    {
        return None;
    }
    let hdr_bytes = URL_SAFE_NO_PAD.decode(parts[0]).ok()?;
    let header_json: serde_json::Value = serde_json::from_slice(&hdr_bytes).ok()?;
    let obj = header_json.as_object()?;
    let alg = obj.get("alg").and_then(|v| v.as_str()).map(str::to_owned);
    let typ = obj.get("typ").and_then(|v| v.as_str()).map(str::to_owned);
    let kid = obj.get("kid").and_then(|v| v.as_str()).map(str::to_owned);
    let enc = obj.get("enc").and_then(|v| v.as_str()).map(str::to_owned);

    if parts.len() == 3 {
        if parts[1].is_empty() || parts[1].len() > MAX_JWT_CLAIMS_CHARS {
            return None;
        }
        let claims_bytes = URL_SAFE_NO_PAD.decode(parts[1]).ok()?;
        let claims_json: serde_json::Value = serde_json::from_slice(&claims_bytes).ok()?;
        if !claims_json.is_object() {
            return None;
        }
        let signature_bytes = decoded_base64url_len(parts[2])?;
        let mut warnings =
            vec!["unverified JWT signature (inspected without verification)".to_owned()];
        if alg
            .as_deref()
            .is_some_and(|a| a.eq_ignore_ascii_case("none"))
        {
            warnings.push("token uses insecure alg=\"none\"".to_owned());
        } else if signature_bytes == 0 {
            warnings.push("token has empty signature".to_owned());
        }
        Some(JwtInspect {
            kind: "jws",
            alg,
            typ,
            kid,
            enc,
            header_json,
            claims_json: Some(claims_json),
            signature_bytes: Some(signature_bytes),
            warnings,
        })
    } else {
        enc.as_ref()?;
        alg.as_ref()?;
        if parts[2].is_empty()
            || parts[4].is_empty()
            || !parts[1..]
                .iter()
                .all(|part| decoded_base64url_len(part).is_some())
        {
            return None;
        }
        Some(JwtInspect {
            kind: "jwe",
            alg,
            typ,
            kid,
            enc,
            header_json,
            claims_json: None,
            signature_bytes: None,
            warnings: vec!["JWE encrypted compact token; decryption not implemented".to_owned()],
        })
    }
}

fn decoded_base64url_len(part: &str) -> Option<usize> {
    let mut reader = DecoderReader::new(part.as_bytes(), &URL_SAFE_NO_PAD);
    usize::try_from(io::copy(&mut reader, &mut io::sink()).ok()?).ok()
}

/// Inspect PEM encapsulation blocks (`-----BEGIN <LABEL>-----` ... `-----END <LABEL>-----`) with bounded DER parsing (`depth <= 64`).
pub fn inspect_pem(data: &[u8]) -> Vec<PemBlockInspect> {
    let Ok(text) = std::str::from_utf8(data) else {
        return Vec::new();
    };
    let mut blocks = Vec::new();
    let mut lines = text
        .split_inclusive('\n')
        .scan(0, |offset, line| {
            let start = *offset;
            *offset += line.len();
            Some((start, line.trim()))
        })
        .peekable();
    while blocks.len() < MAX_PEM_BLOCKS {
        let Some((_, line)) = lines.next() else {
            break;
        };
        let Some(rest) = line.strip_prefix("-----BEGIN ") else {
            continue;
        };
        let Some(label) = rest.strip_suffix("-----") else {
            continue;
        };
        if label.is_empty() || label.len() > 80 {
            continue;
        }
        let end_marker = format!("-----END {label}-----");
        let mut headers = Vec::new();
        let mut header_bytes = 0;
        let mut encrypted_header = false;
        let mut body_start = None;
        let mut body_end = None;
        let mut in_headers = true;
        while let Some((start, cur)) = lines.next_if(|(_, line)| !line.starts_with("-----BEGIN ")) {
            if cur == end_marker {
                body_end = Some(start);
                break;
            }
            if in_headers && cur.is_empty() {
                in_headers = false;
                continue;
            }
            if in_headers && cur.contains(':') {
                encrypted_header |= cur
                    .as_bytes()
                    .windows(9)
                    .any(|bytes| bytes.eq_ignore_ascii_case(b"ENCRYPTED"));
                if headers.len() < MAX_PEM_HEADERS
                    && cur.len() <= MAX_PEM_HEADER_BYTES - header_bytes
                {
                    header_bytes += cur.len();
                    headers.push(cur.to_owned());
                }
                continue;
            }
            in_headers = false;
            body_start.get_or_insert(start);
        }
        let Some(body_end) = body_end else {
            continue;
        };
        let body = &text[body_start.unwrap_or(body_end)..body_end];

        let is_encrypted = label.contains("ENCRYPTED")
            || label.contains("AGE ")
            || label.contains("ENTROX ")
            || label.contains("PGP ")
            || encrypted_header;

        if let Ok((decoded_bytes, sha256_hex, der)) = inspect_pem_body(body) {
            let mut oids = Vec::new();
            let asn1_summary = inspect_der_tlv(&der, 0, &mut oids);
            blocks.push(PemBlockInspect {
                label: label.to_owned(),
                headers,
                base64_valid: true,
                decoded_bytes,
                sha256_hex: Some(sha256_hex),
                encrypted: is_encrypted,
                asn1_summary,
                oids,
            });
        } else {
            blocks.push(PemBlockInspect {
                label: label.to_owned(),
                headers,
                base64_valid: false,
                decoded_bytes: 0,
                sha256_hex: None,
                encrypted: is_encrypted,
                asn1_summary: None,
                oids: Vec::new(),
            });
        }
    }
    blocks
}

struct IteratorReader<I>(I);

impl<I: Iterator<Item = u8>> Read for IteratorReader<I> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let mut count = 0;
        for (target, byte) in output.iter_mut().zip(self.0.by_ref()) {
            *target = byte;
            count += 1;
        }
        Ok(count)
    }
}

fn inspect_pem_body(body: &str) -> io::Result<(usize, String, Zeroizing<Vec<u8>>)> {
    let compact = body
        .lines()
        .flat_map(|line| line.trim().bytes().filter(|b| !b.is_ascii_whitespace()));
    let mut reader = DecoderReader::new(IteratorReader(compact), &STANDARD);
    let mut digest = Sha256::new();
    let mut der = Zeroizing::new(Vec::with_capacity(MAX_PEM_DER_BYTES.min(body.len())));
    let mut decoded_bytes = 0;
    let mut buf = Zeroizing::new([0; 4096]);
    loop {
        let count = reader.read(&mut *buf)?;
        if count == 0 {
            break;
        }
        decoded_bytes += count;
        digest.update(&buf[..count]);
        let retained = count.min(MAX_PEM_DER_BYTES - der.len());
        der.extend_from_slice(&buf[..retained]);
    }
    Ok((decoded_bytes, hex_lower(&digest.finalize()), der))
}

fn inspect_der_tlv(data: &[u8], depth: usize, oids: &mut Vec<String>) -> Option<String> {
    if depth >= MAX_ASN1_DEPTH || data.len() < 2 {
        return None;
    }
    let tag = data[0];
    let (len, hdr_len) = parse_der_length(&data[1..])?;
    let content_start = 1 + hdr_len;
    let content_end = content_start.checked_add(len)?;
    if content_end > data.len() {
        return None;
    }
    let content = &data[content_start..content_end];

    let tag_name = match tag {
        0x01 => "BOOLEAN",
        0x02 => "INTEGER",
        0x03 => "BIT STRING",
        0x04 => "OCTET STRING",
        0x05 => "NULL",
        0x06 => {
            if let Some(oid) = decode_der_oid(content) {
                let labeled = label_known_oid(&oid);
                if !oids.contains(&labeled) && oids.len() < 16 {
                    oids.push(labeled);
                }
            }
            "OBJECT IDENTIFIER"
        }
        0x0C | 0x13 | 0x16 => "STRING",
        0x17 | 0x18 => "TIME",
        0x30 => "SEQUENCE",
        0x31 => "SET",
        _ if (tag & 0xE0) == 0xA0 => "CONTEXT",
        _ => "ASN1",
    };

    if (tag & 0x20) != 0 {
        let mut cursor = 0usize;
        let mut children = 0usize;
        while cursor < content.len() && children < 32 {
            let sub = &content[cursor..];
            if sub.len() < 2 {
                break;
            }
            let Some((sub_len, sub_hdr)) = parse_der_length(&sub[1..]) else {
                break;
            };
            let Some(item_end) = (1 + sub_hdr).checked_add(sub_len) else {
                break;
            };
            if item_end > sub.len() {
                break;
            }
            let _ = inspect_der_tlv(&sub[..item_end], depth + 1, oids);
            cursor += item_end;
            children += 1;
        }
    }

    if depth == 0 {
        Some(format!("{tag_name} ({len}B body, {}B total)", content_end))
    } else {
        Some(tag_name.to_owned())
    }
}

fn parse_der_length(input: &[u8]) -> Option<(usize, usize)> {
    let &first = input.first()?;
    if first < 0x80 {
        return Some((usize::from(first), 1));
    }
    let num_octets = usize::from(first & 0x7F);
    if num_octets == 0
        || num_octets > std::mem::size_of::<usize>()
        || input.len() < 1 + num_octets
        || input[1] == 0
    {
        return None;
    }
    let mut len = 0usize;
    for &b in &input[1..=num_octets] {
        len = (len << 8) | usize::from(b);
    }
    (len >= 128).then_some((len, 1 + num_octets))
}

fn decode_der_oid(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || bytes.len() > 32 {
        return None;
    }
    let mut parts = Vec::new();
    let mut val = 0u64;
    let mut continued = false;
    for &b in bytes {
        if !continued && b == 0x80 {
            return None;
        }
        val = val.checked_mul(128)?.checked_add(u64::from(b & 0x7f))?;
        continued = b & 0x80 != 0;
        if !continued {
            parts.push(val);
            val = 0;
        }
    }
    if continued {
        return None;
    }
    let (first, rest) = parts.split_first()?;
    let root = (first / 40).min(2);
    let mut oid = format!("{root}.{}", first - root * 40);
    use std::fmt::Write as _;
    for arc in rest {
        let _ = write!(oid, ".{arc}");
    }
    Some(oid)
}

fn label_known_oid(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.1" => "rsaEncryption (1.2.840.113549.1.1.1)".to_owned(),
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption (1.2.840.113549.1.1.11)".to_owned(),
        "1.2.840.10045.2.1" => "ecPublicKey (1.2.840.10045.2.1)".to_owned(),
        "1.2.840.10045.3.1.7" => "prime256v1 (1.2.840.10045.3.1.7)".to_owned(),
        "1.3.101.110" => "id-X25519 (1.3.101.110)".to_owned(),
        "1.3.101.112" => "id-Ed25519 (1.3.101.112)".to_owned(),
        "1.2.840.113549.1.5.13" => "pkcs5PBES2 (1.2.840.113549.1.5.13)".to_owned(),
        "2.5.4.3" => "commonName (2.5.4.3)".to_owned(),
        _ => oid.to_owned(),
    }
}

/// Inspect PNG headers, chunks, and trailing bytes past `IEND`.
pub fn inspect_png(data: &[u8]) -> Option<PngInspect> {
    if !data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return None;
    }
    let mut pos = 8usize;
    let mut chunks = Vec::new();
    let mut width = None;
    let mut height = None;
    let mut has_iend = false;
    let mut trailing_bytes = 0usize;
    let mut scanned_chunks = 0usize;

    while pos + 12 <= data.len() && scanned_chunks < MAX_PNG_SCAN_CHUNKS {
        let len = u32::from_be_bytes(data[pos..pos + 4].try_into().ok()?);
        let kind_bytes = &data[pos + 4..pos + 8];
        let Some(data_end) = pos.checked_add(8).and_then(|n| n.checked_add(len as usize)) else {
            break;
        };
        let Some(chunk_end) = data_end.checked_add(4) else {
            break;
        };
        if chunk_end > data.len() {
            break;
        }
        scanned_chunks += 1;
        if kind_bytes == b"IHDR" && len >= 8 {
            width = Some(u32::from_be_bytes(data[pos + 8..pos + 12].try_into().ok()?));
            height = Some(u32::from_be_bytes(
                data[pos + 12..pos + 16].try_into().ok()?,
            ));
        }
        if chunks.len() < MAX_INSPECT_CHUNKS {
            let kind = String::from_utf8_lossy(kind_bytes).into_owned();
            chunks.push(PngChunkInspect { kind, length: len });
        }
        pos = chunk_end;
        if kind_bytes == b"IEND" {
            has_iend = true;
            trailing_bytes = data.len() - pos;
            break;
        }
    }

    Some(PngInspect {
        width,
        height,
        has_iend,
        trailing_bytes,
        chunks,
    })
}

fn hex_digest_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_lower(&digest)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Fuzz driver exercising all untrusted format inspectors (`OpenSSL`, `age`, `ENTX`, `Fernet`, `JWT`, `PEM`, `PNG`).
#[doc(hidden)]
pub fn fuzz_inspect(data: &[u8]) {
    let _ = inspect_prefix(data, data.len() as u64, true);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_object_identifiers_decode_combined_root_arcs() {
        assert_eq!(decode_der_oid(&[0x78, 0x03]).as_deref(), Some("2.40.3"));
        assert_eq!(
            decode_der_oid(&[0x88, 0x37, 0x03]).as_deref(),
            Some("2.999.3")
        );
        assert!(decode_der_oid(&[0x80, 0x2a]).is_none());
        assert!(decode_der_oid(&[0x2a, 0x81]).is_none());
    }

    #[test]
    fn recognizes_all_phase_0_2_formats_and_handles_edge_cases() {
        // 1. OpenSSL Salted__ (raw + Base64)
        let raw_ossl = b"Salted__\x01\x02\x03\x04\x05\x06\x07\x080123456789abcdef";
        let ossl_raw = inspect_openssl_salted(raw_ossl).unwrap();
        assert_eq!(ossl_raw.encoding, "raw");
        assert_eq!(ossl_raw.salt_hex, "0102030405060708");
        assert_eq!(ossl_raw.ciphertext_bytes, 16);
        assert!(ossl_raw.block_aligned_16);
        assert!(!ossl_raw.verified_decrypt_supported);

        let b64_ossl = STANDARD.encode(raw_ossl);
        let ossl_b64 = inspect_openssl_salted(b64_ossl.as_bytes()).unwrap();
        assert_eq!(ossl_b64.encoding, "base64");
        assert_eq!(ossl_b64.salt_hex, "0102030405060708");

        // 2. age
        let id = crate::crypto::age::AgeIdentity::generate().unwrap();
        let rec = id.to_recipient();
        let mut age_ct = Vec::new();
        crate::crypto::age::encrypt_stream(
            &crate::crypto::age::AgeEncryptCredential::Recipients(vec![rec]),
            true,
            b"age inspect test".as_slice(),
            &mut age_ct,
        )
        .unwrap();
        let age_info = inspect_age(&age_ct).unwrap();
        assert!(age_info.armored);
        assert!(!age_info.is_scrypt);
        assert!(age_info.stanzas.iter().any(|s| s.stanza_type == "X25519"));
        assert!(age_info.verified_decrypt_supported);

        // 3. Fernet
        let key = fernet::parse_key(&fernet::generate_key_base64().unwrap()).unwrap();
        let mut fernet_tok = Vec::new();
        fernet::encrypt_stream(
            &key,
            b"fernet payload".as_slice(),
            &mut fernet_tok,
            1024 * 1024,
        )
        .unwrap();
        let f_info = fernet::parse_header_metadata(&fernet_tok).unwrap();
        assert_eq!(f_info.version, 0x80);
        assert_eq!(f_info.ciphertext_bytes, 16);

        // 4. JWT (and alg=none warning)
        let hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let claims = URL_SAFE_NO_PAD.encode(br#"{"sub":"123","role":"audit"}"#);
        let sig = URL_SAFE_NO_PAD.encode(b"sigbytes");
        let jwt_str = format!("{hdr}.{claims}.{sig}");
        let jwt_info = inspect_jwt(jwt_str.as_bytes()).unwrap();
        assert_eq!(jwt_info.kind, "jws");
        assert_eq!(jwt_info.alg.as_deref(), Some("HS256"));
        assert_eq!(jwt_info.signature_bytes, Some(8));

        let none_hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
        let none_jwt = format!("{none_hdr}.{claims}.");
        let none_info = inspect_jwt(none_jwt.as_bytes()).unwrap();
        assert!(none_info
            .warnings
            .iter()
            .any(|w| w.contains("alg=\"none\"")));

        // 5. PEM + bounded DER/OID inspection
        // Minimal SubjectPublicKeyInfo for Ed25519 OID 1.3.101.112
        let der = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
        let pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            STANDARD.encode(der)
        );
        let pems = inspect_pem(pem.as_bytes());
        assert_eq!(pems.len(), 1);
        assert_eq!(pems[0].label, "PUBLIC KEY");
        assert!(pems[0].base64_valid);
        assert_eq!(pems[0].decoded_bytes, der.len());
        assert!(pems[0].oids.iter().any(|o| o.contains("id-Ed25519")));

        // Deeply nested ASN.1 (>= 64 layers) safely stops without panicking (V11).
        let mut deep_der = Vec::new();
        for _ in 0..100 {
            deep_der.push(0x30);
            deep_der.push(0x02);
        }
        let mut oids = Vec::new();
        let _ = inspect_der_tlv(&deep_der, 0, &mut oids);

        // Partial prefixes omit truncated OpenSSL ciphertext length while preserving magic detection.
        let partial_ossl = inspect_prefix(b"Salted__12345678abcd", 1024, false);
        assert!(partial_ossl.openssl.is_none());
        assert_eq!(
            partial_ossl.magic.as_deref(),
            Some("OpenSSL Salted__ encrypted stream")
        );

        // PEM header lines containing '=' are headers rather than Base64 body data.
        let header_eq_pem = format!(
            "-----BEGIN PUBLIC KEY-----\nX-Custom: k=v==\n\n{}\n-----END PUBLIC KEY-----\n",
            STANDARD.encode(der)
        );
        let eq_pems = inspect_pem(header_eq_pem.as_bytes());
        assert_eq!(eq_pems.len(), 1);
        assert_eq!(eq_pems[0].headers, vec!["X-Custom: k=v=="]);
        assert!(eq_pems[0].base64_valid);

        // PNG with > 256 chunks + trailing data still finds IEND and reports complete PNG magic.
        let mut many_png = b"\x89PNG\r\n\x1a\n".to_vec();
        many_png.extend_from_slice(&13u32.to_be_bytes());
        many_png.extend_from_slice(b"IHDR");
        many_png.extend_from_slice(&64u32.to_be_bytes());
        many_png.extend_from_slice(&32u32.to_be_bytes());
        many_png.extend_from_slice(&[8, 2, 0, 0, 0, 0, 0, 0, 0]);
        for _ in 0..260 {
            many_png.extend_from_slice(&0u32.to_be_bytes());
            many_png.extend_from_slice(b"tEXt");
            many_png.extend_from_slice(&[0u8; 4]);
        }
        many_png.extend_from_slice(b"\x00\x00\x00\x00IEND\xAE\x42\x60\x82EXTRA");
        let many_rep = inspect_prefix(&many_png, many_png.len() as u64, true);
        let many_info = many_rep.png.as_ref().unwrap();
        assert_eq!(many_info.chunks.len(), MAX_INSPECT_CHUNKS);
        assert!(many_info.has_iend);
        assert_eq!(many_info.trailing_bytes, 5);
        assert_eq!(many_rep.magic.as_deref(), Some("PNG image"));
    }
}
