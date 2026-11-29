use std::io::{self, IsTerminal, Write};
use std::time::Instant;

use entrox_core::crypto::entx::{
    encrypt_stream as entx_encrypt, EntxCipher, EntxCredential, EntxEncryptOptions, EntxKdfSpec,
};
use entrox_core::crypto::fernet::{
    encrypt_stream as fernet_encrypt, generate_key_base64, parse_key,
};
use entrox_core::crypto::parse_byte_size;
use entrox_core::intel::langs::{AVAILABLE_LANG_CODES, LANG_PACKS_ENABLED};
use entrox_core::secret::SecretBytes;
use entrox_core::traits::{Direction, Execution};
use entrox_core::EntroxError;
use serde::Serialize;

use crate::cli::{BenchArgs, DoctorArgs};
use crate::{command_io, hardening, tty};

const MAX_BENCH_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Serialize)]
struct DoctorReport {
    schema_version: u8,
    command: &'static str,
    exit_code: u8,
    status: &'static str,
    version: &'static str,
    os: &'static str,
    arch: &'static str,
    pointer_bits: usize,
    available_threads: usize,
    hardening_applied: bool,
    hardening_detail: &'static str,
    hardening_controls: hardening::ProcessControls,
    lang_packs_enabled: bool,
    languages: &'static [&'static str],
    envelopes: &'static [&'static str],
    offline_no_egress: bool,
    offline_detail: &'static str,
    tty_stdin: bool,
    tty_stdout: bool,
    tty_stderr: bool,
}

pub(super) fn run_doctor(args: &DoctorArgs) -> Result<(), EntroxError> {
    let hardening_controls = hardening::process_controls();
    let threads = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);

    let report = DoctorReport {
        schema_version: 1,
        command: "doctor",
        exit_code: 0,
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        pointer_bits: (usize::BITS) as usize,
        available_threads: threads,
        hardening_applied: hardening_controls.dump_suppression_observed(),
        hardening_detail: if cfg!(any(target_os = "linux", target_os = "android")) {
            "observed RLIMIT_CORE and PR_GET_DUMPABLE; crypto commands request best-effort memory locking"
        } else if cfg!(unix) {
            "observed RLIMIT_CORE; crypto commands request best-effort memory locking"
        } else {
            "observed the process crash UI flag; dump handling depends on Windows policy"
        },
        hardening_controls,
        lang_packs_enabled: LANG_PACKS_ENABLED,
        languages: AVAILABLE_LANG_CODES,
        envelopes: &["age (default)", "fernet", "entx (experimental opt-in)"],
        offline_no_egress: false,
        offline_detail:
            "no built-in network client; the operating system can use the network for remote paths",
        tty_stdin: io::stdin().is_terminal(),
        tty_stdout: io::stdout().is_terminal(),
        tty_stderr: io::stderr().is_terminal(),
    };

    let stdout = command_io::stdout()?;
    let mut lock = stdout.lock();
    if args.json {
        serde_json::to_writer_pretty(&mut lock, &report)
            .map_err(|e| EntroxError::Io(io::Error::other(e)))?;
        writeln!(lock)?;
    } else {
        writeln!(
            lock,
            "entrox {} ({}-{}, {}-bit, {} threads)",
            report.version, report.os, report.arch, report.pointer_bits, report.available_threads
        )?;
        writeln!(
            lock,
            "hardening: {} ({})",
            report.hardening_applied,
            tty::visible(report.hardening_detail)
        )?;
        writeln!(
            lock,
            "hardening controls: core_limit_zero={} dumpable_disabled={} crash_ui_suppressed={}",
            control_status(report.hardening_controls.core_limit_zero),
            control_status(report.hardening_controls.dumpable_disabled),
            control_status(report.hardening_controls.crash_ui_suppressed),
        )?;
        writeln!(
            lock,
            "languages ({}): {}",
            report.languages.len(),
            report.languages.join(", ")
        )?;
        writeln!(lock, "envelopes: {}", report.envelopes.join(", "))?;
        writeln!(
            lock,
            "tty: stdin={} stdout={} stderr={}",
            report.tty_stdin, report.tty_stdout, report.tty_stderr
        )?;
        writeln!(lock, "network: {}", tty::visible(report.offline_detail))?;
    }
    lock.flush()?;
    Ok(())
}

fn control_status(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "true",
        Some(false) => "false",
        None => "unavailable",
    }
}

#[derive(Serialize)]
struct BenchEntry {
    name: &'static str,
    bytes: usize,
    elapsed_ms: f64,
    throughput_mib_s: f64,
}

#[derive(Serialize)]
struct BenchReport {
    schema_version: u8,
    command: &'static str,
    exit_code: u8,
    status: &'static str,
    payload_bytes: usize,
    benchmarks: Vec<BenchEntry>,
}

pub(super) fn run_bench(args: &BenchArgs) -> Result<(), EntroxError> {
    let raw_size = parse_byte_size(&args.bytes)?;
    if !(1024..=MAX_BENCH_BYTES).contains(&raw_size) {
        return Err(EntroxError::Usage(
            "bench --bytes must be between 1KiB and 16MiB",
        ));
    }
    let size = usize::try_from(raw_size).expect("checked range");
    let mut payload = vec![0u8; size];
    let mut rng: u64 = 0x5EED_BEEF_CAFE_0123;
    for chunk in payload.chunks_mut(8) {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let bytes = rng.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }

    let mut benchmarks = Vec::new();

    for (label, op, dir) in [
        ("sha256:hash", "sha256", Direction::Hash),
        ("blake3:hash", "blake3", Direction::Hash),
        ("base64:encode", "base64", Direction::Encode),
        ("gzip:compress", "gzip", Direction::Compress),
    ] {
        let exec = Execution::for_name(op, dir, None)?;
        let t0 = Instant::now();
        exec.run(payload.as_slice(), io::sink(), u64::MAX)?;
        let secs = t0.elapsed().as_secs_f64().max(1e-9);
        benchmarks.push(BenchEntry {
            name: label,
            bytes: size,
            elapsed_ms: (secs * 1000.0 * 100.0).round() / 100.0,
            throughput_mib_s: (((size as f64) / (1024.0 * 1024.0)) / secs * 100.0).round() / 100.0,
        });
    }

    // ENTX raw XChaCha20-Poly1305 AEAD throughput
    let mut raw_key = SecretBytes::with_len(32);
    raw_key.expose_mut().copy_from_slice(&[0x5Au8; 32]);
    let entx_cred = EntxCredential::RawKey(raw_key);
    let entx_opts = EntxEncryptOptions {
        cipher: EntxCipher::XChaCha20Poly1305,
        kdf: EntxKdfSpec::RawKey,
        ..EntxEncryptOptions::default()
    };
    let t0 = Instant::now();
    entx_encrypt(&entx_opts, &entx_cred, payload.as_slice(), io::sink())?;
    let secs = t0.elapsed().as_secs_f64().max(1e-9);
    benchmarks.push(BenchEntry {
        name: "entx:raw-xchacha20",
        bytes: size,
        elapsed_ms: (secs * 1000.0 * 100.0).round() / 100.0,
        throughput_mib_s: (((size as f64) / (1024.0 * 1024.0)) / secs * 100.0).round() / 100.0,
    });

    // Fernet AES-128-CBC + HMAC-SHA256 throughput
    let fernet_key = parse_key(&generate_key_base64()?)?;
    let t0 = Instant::now();
    fernet_encrypt(
        &fernet_key,
        payload.as_slice(),
        io::sink(),
        64 * 1024 * 1024,
    )?;
    let secs = t0.elapsed().as_secs_f64().max(1e-9);
    benchmarks.push(BenchEntry {
        name: "fernet:encrypt",
        bytes: size,
        elapsed_ms: (secs * 1000.0 * 100.0).round() / 100.0,
        throughput_mib_s: (((size as f64) / (1024.0 * 1024.0)) / secs * 100.0).round() / 100.0,
    });

    let report = BenchReport {
        schema_version: 1,
        command: "bench",
        exit_code: 0,
        status: "ok",
        payload_bytes: size,
        benchmarks,
    };

    let stdout = command_io::stdout()?;
    let mut lock = stdout.lock();
    if args.json {
        serde_json::to_writer_pretty(&mut lock, &report)
            .map_err(|e| EntroxError::Io(io::Error::other(e)))?;
        writeln!(lock)?;
    } else {
        writeln!(lock, "entrox bench ({} bytes):", report.payload_bytes)?;
        for entry in &report.benchmarks {
            writeln!(
                lock,
                "  {:<20} {:>8.2} ms  {:>10.2} MiB/s",
                entry.name, entry.elapsed_ms, entry.throughput_mib_s
            )?;
        }
    }
    lock.flush()?;
    Ok(())
}
