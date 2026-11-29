use std::io::{self, Read, Write};

use entrox_core::error::Guardrail;
use entrox_core::formats::inspect_prefix;
use entrox_core::EntroxError;
use serde::Serialize;

use crate::cli::InspectArgs;
use crate::{command_io, tty};

const DEFAULT_INSPECT_MAX_BYTES: u64 = 16 * 1024 * 1024;
const HARD_INSPECT_CAP: usize = 64 * 1024 * 1024;

pub(super) fn run_inspect(args: &InspectArgs) -> Result<(), EntroxError> {
    let limit_u64 = args.max_input_bytes.unwrap_or(DEFAULT_INSPECT_MAX_BYTES);
    if limit_u64 > HARD_INSPECT_CAP as u64 {
        return Err(EntroxError::Usage(
            "inspect --max-input-bytes cannot exceed 64 MiB",
        ));
    }
    let limit = limit_u64 as usize;
    let enforce_input_cap = args.max_input_bytes.is_some();

    let (buf, total_bytes, complete) = match command_io::open_input(&args.input)? {
        Some(mut file) => {
            let meta_len = file.metadata().map(|m| m.len()).ok();
            if enforce_input_cap && meta_len.is_some_and(|len| len > limit_u64) {
                return Err(EntroxError::Guardrail(Guardrail::SourceInput));
            }
            let (buf, eof) = read_bounded(&mut file, limit, enforce_input_cap)?;
            let len = file.metadata().ok().map(|m| m.len()).or(meta_len);
            let complete = eof || len == Some(buf.len() as u64);
            (buf, len, complete)
        }
        None => {
            let stdin = command_io::stdin_if_connected()?;
            let mut lock = stdin.lock();
            let (buf, complete) = read_bounded(&mut lock, limit, enforce_input_cap)?;
            (buf, None, complete)
        }
    };

    let observed_bytes = buf.len() as u64;
    let exact_bytes = if complete {
        Some(observed_bytes)
    } else {
        total_bytes.filter(|&total| total > observed_bytes)
    };
    let report = inspect_prefix(&buf, exact_bytes.unwrap_or(observed_bytes), complete);

    let stdout = command_io::stdout()?;
    let mut lock = stdout.lock();
    if args.json {
        #[derive(Serialize)]
        struct InspectJson<'a> {
            schema_version: u8,
            command: &'static str,
            exit_code: u8,
            status: &'static str,
            input_bytes_known: bool,
            digest_scope: &'static str,
            #[serde(flatten)]
            report: &'a entrox_core::formats::InspectReport,
        }
        let payload = InspectJson {
            schema_version: 1,
            command: "inspect",
            exit_code: 0,
            status: "ok",
            input_bytes_known: exact_bytes.is_some(),
            digest_scope: if complete { "full_input" } else { "prefix" },
            report: &report,
        };
        serde_json::to_writer_pretty(&mut lock, &payload)
            .map_err(|e| EntroxError::Io(io::Error::other(e)))?;
        writeln!(lock)?;
        lock.flush()?;
        return Ok(());
    }

    if complete {
        writeln!(lock, "input: {observed_bytes} bytes")?;
    } else if let Some(total) = exact_bytes {
        writeln!(lock, "input: {total} bytes (sampled {observed_bytes} B)")?;
    } else {
        writeln!(lock, "input: at least {observed_bytes} bytes (prefix only)")?;
    }
    let digest_label = if complete { "" } else { " (prefix)" };
    writeln!(
        lock,
        "blake3{digest_label}: {}",
        tty::visible(&report.blake3_hex)
    )?;
    writeln!(
        lock,
        "sha256{digest_label}: {}",
        tty::visible(&report.sha256_hex)
    )?;
    writeln!(
        lock,
        "entropy: {:.4} b/B | alphabet: {}",
        report.entropy,
        tty::visible(report.alphabet)
    )?;
    if let Some(magic) = &report.magic {
        writeln!(
            lock,
            "magic: {} (mime: {})",
            tty::visible(magic),
            tty::visible(report.mime.unwrap_or("application/octet-stream"))
        )?;
    }
    if let Some(st) = report.structured {
        writeln!(lock, "structured: {}", tty::visible(st))?;
    }
    if let Some(ossl) = &report.openssl {
        writeln!(
            lock,
            "openssl: encoding={} salt={} ciphertext={}B block16={} block8={} verified_decrypt={} ({})",
            ossl.encoding,
            tty::visible(&ossl.salt_hex),
            ossl.ciphertext_bytes,
            ossl.block_aligned_16,
            ossl.block_aligned_8,
            ossl.verified_decrypt_supported,
            tty::visible(ossl.note),
        )?;
    }
    if let Some(age) = &report.age {
        writeln!(
            lock,
            "age: version={} armored={} scrypt={} stanzas={} verified_decrypt={}",
            age.version,
            age.armored,
            age.is_scrypt,
            age.stanzas.len(),
            age.verified_decrypt_supported
        )?;
        for (idx, st) in age.stanzas.iter().enumerate() {
            let joined = st.args.join(" ");
            writeln!(
                lock,
                "  stanza[{idx}]: type={} args=[{}] body={}B",
                tty::visible(&st.stanza_type),
                tty::visible(&joined),
                st.body_bytes
            )?;
        }
    }
    if let Some(entx) = &report.entx {
        writeln!(
            lock,
            "entx: v{} armored={} cipher={} kdf={} chunk={}B experimental={} verified_decrypt={}",
            entx.version,
            entx.armored,
            entx.cipher,
            tty::visible(&entx.kdf),
            entx.chunk_size_bytes,
            entx.experimental,
            entx.verified_decrypt_supported,
        )?;
    }
    if let Some(fernet) = &report.fernet {
        writeln!(
            lock,
            "fernet: version=0x{:02x} timestamp={} iv={} ciphertext={}B blocks={} mac={}... verified_decrypt={}",
            fernet.version,
            fernet.timestamp,
            tty::visible(&fernet.iv_hex),
            fernet.ciphertext_bytes,
            fernet.block_count,
            tty::visible(&fernet.mac_prefix_hex),
            fernet.verified_decrypt_supported,
        )?;
    }
    if let Some(jwt) = &report.jwt {
        writeln!(
            lock,
            "jwt: kind={} alg={} typ={} kid={} enc={} sig_bytes={}",
            jwt.kind,
            tty::visible(jwt.alg.as_deref().unwrap_or("none")),
            tty::visible(jwt.typ.as_deref().unwrap_or("-")),
            tty::visible(jwt.kid.as_deref().unwrap_or("-")),
            tty::visible(jwt.enc.as_deref().unwrap_or("-")),
            jwt.signature_bytes
                .map_or_else(|| "-".to_owned(), |n| n.to_string()),
        )?;
        writeln!(
            lock,
            "  header: {}",
            tty::visible(&jwt.header_json.to_string())
        )?;
        if let Some(claims) = &jwt.claims_json {
            writeln!(lock, "  claims: {}", tty::visible(&claims.to_string()))?;
        }
        for w in &jwt.warnings {
            writeln!(lock, "  warning: {}", tty::visible(w))?;
        }
    }
    for (idx, pem) in report.pem_blocks.iter().enumerate() {
        writeln!(
            lock,
            "pem[{idx}]: label=\"{}\" b64_valid={} decoded={}B encrypted={}",
            tty::visible(&pem.label),
            pem.base64_valid,
            pem.decoded_bytes,
            pem.encrypted
        )?;
        if let Some(digest) = &pem.sha256_hex {
            writeln!(lock, "  sha256: {}", tty::visible(digest))?;
        }
        if let Some(asn1) = &pem.asn1_summary {
            writeln!(lock, "  asn1: {}", tty::visible(asn1))?;
        }
        if !pem.oids.is_empty() {
            let joined = pem.oids.join(", ");
            writeln!(lock, "  oids: {}", tty::visible(&joined))?;
        }
    }
    if let Some(png) = &report.png {
        writeln!(
            lock,
            "png: width={} height={} chunks={} has_iend={} trailing_bytes={}",
            png.width.map_or_else(|| "?".to_owned(), |v| v.to_string()),
            png.height.map_or_else(|| "?".to_owned(), |v| v.to_string()),
            png.chunks.len(),
            png.has_iend,
            png.trailing_bytes,
        )?;
    }

    lock.flush()?;
    Ok(())
}

fn read_bounded(
    reader: &mut dyn Read,
    limit: usize,
    enforce_cap: bool,
) -> Result<(zeroize::Zeroizing<Vec<u8>>, bool), EntroxError> {
    let mut buf = zeroize::Zeroizing::new(Vec::new());
    let mut chunk = zeroize::Zeroizing::new([0u8; 64 * 1024]);
    while buf.len() < limit {
        let max_read = chunk.len().min(limit - buf.len());
        let n = match reader.read(&mut chunk[..max_read]) {
            Ok(0) => return Ok((buf, true)),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(EntroxError::Io(e)),
        };
        buf.extend_from_slice(&chunk[..n]);
    }
    if !enforce_cap {
        return Ok((buf, false));
    }
    loop {
        match reader.read(&mut [0]) {
            Ok(0) => return Ok((buf, true)),
            Ok(_) => return Err(EntroxError::Guardrail(Guardrail::SourceInput)),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(EntroxError::Io(e)),
        }
    }
}
