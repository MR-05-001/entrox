mod anchored_fs;
mod cli;
mod command_io;
mod diag_cmd;
mod file_output;
mod hardening;
mod inspect_cmd;
mod key_input;
mod manual;
mod output;
mod sensitive_output;
mod tty;

use std::fs::File;
use std::io::{self, BufWriter, IsTerminal, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use clap::{error::ErrorKind as CliErrorKind, Parser};
use entrox_core::crypto::{
    age::{
        encrypt_stream_with_limits as age_encrypt_with_limits, validate_scrypt_limits,
        AgeDecryptCredential, AgeEncryptCredential, AgeIdentity, AgeRecipient, ParsedAgeStream,
    },
    entx::{
        encrypt_stream as entx_encrypt, generate_raw_key, validate_encrypt_kdf, EntxCipher,
        EntxCredential, EntxEncryptOptions, EntxKdfKind, EntxKdfSpec, ParsedEntxStream,
        DEFAULT_ARGON2_ITERATIONS, DEFAULT_ARGON2_MEM_KIB, DEFAULT_ARGON2_PARALLELISM,
        DEFAULT_PBKDF2_ITERATIONS, DEFAULT_SCRYPT_LOG_N, DEFAULT_SCRYPT_P, DEFAULT_SCRYPT_R,
    },
    fernet, parse_byte_size, Envelope,
};
use entrox_core::error::Guardrail;
use entrox_core::intel::langs::is_supported_lang_code;
use entrox_core::intel::sampler::SampledInput;
use entrox_core::intel::scanner::{scan_sampled_and_peel, ScanReport};
use entrox_core::intel::solver::{
    analyze_sampled_with_langs, auto_direction, solve_auto_with_ledger, validate_auto_options,
    AutoOutcome, AutoResultEntry, SolverOptions,
};
use entrox_core::intel::{
    AnalysisStatus, BudgetLedger, BudgetSnapshot, CalibratedConfig, OutputKind,
};
use entrox_core::registry::Operation;
use entrox_core::spec::SolverTier;
use entrox_core::{
    hashing,
    traits::{Direction, Execution},
    EntroxError, Pipeline, DEFAULT_MAX_EXPANDED_BYTES,
};
use serde::Serialize;
use tempfile::NamedTempFile;
use zeroize::Zeroize;

use cli::{
    AnalyzeArgs, AutoArgs, Cli, CodecArgs, Command, DecryptArgs, EncryptArgs, IoArgs, KeygenArgs,
    StreamLimits,
};
use key_input::MissingBehavior;

fn main() -> ExitCode {
    match Cli::try_parse() {
        Ok(cli) => match execute(cli.command) {
            Ok(code) => code,
            Err(error) => failure(error),
        },
        Err(error)
            if matches!(
                error.kind(),
                CliErrorKind::DisplayHelp | CliErrorKind::DisplayVersion
            ) =>
        {
            match command_io::stdout().and_then(|_| error.print()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => failure(error.into()),
            }
        }
        Err(_) => failure(EntroxError::Usage(
            "invalid command or arguments; see --help",
        )),
    }
}

fn execute(command: Command) -> Result<ExitCode, EntroxError> {
    match command {
        Command::Analyze(args) => run_analyze(&args),
        Command::Auto(args) => run_auto(args),
        Command::Inspect(ref args) => inspect_cmd::run_inspect(args).map(|()| ExitCode::SUCCESS),
        Command::Doctor(ref args) => diag_cmd::run_doctor(args).map(|()| ExitCode::SUCCESS),
        Command::Bench(ref args) => diag_cmd::run_bench(args).map(|()| ExitCode::SUCCESS),
        Command::Encode(args) => run_codec(&args, Direction::Encode).map(|()| ExitCode::SUCCESS),
        Command::Decode(args) => run_codec(&args, Direction::Decode).map(|()| ExitCode::SUCCESS),
        Command::Encrypt(args) => run_encrypt(args).map(|()| ExitCode::SUCCESS),
        Command::Decrypt(args) => run_decrypt(args).map(|()| ExitCode::SUCCESS),
        Command::Keygen(args) => run_keygen(args).map(|()| ExitCode::SUCCESS),
        Command::Compress(args) => run_operation(
            Execution::for_name(&args.algo, Direction::Compress, None)?,
            StreamLimits::default(),
            &args.io,
        )
        .map(|()| ExitCode::SUCCESS),
        Command::Decompress { args, limits } => run_operation(
            Execution::for_name(&args.algo, Direction::Decompress, None)?,
            limits,
            &args.io,
        )
        .map(|()| ExitCode::SUCCESS),
        Command::Hash { algo, io } => {
            let execution = Execution::for_name(&algo, Direction::Hash, None)?;
            if execution.operation() == Operation::Md5 {
                warn_legacy_hash();
            }
            run_operation(execution, StreamLimits::default(), &io).map(|()| ExitCode::SUCCESS)
        }
        Command::Verify {
            algo,
            expected,
            input,
        } => run_verify(&algo, &expected, &input).map(|()| ExitCode::SUCCESS),
        Command::Pipe { recipe, limits, io } => {
            run_digest(&Pipeline::parse(&recipe)?, limits, &io).map(|()| ExitCode::SUCCESS)
        }
        Command::List => {
            output::list(command_io::stdout()?.lock())?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Explain { operation } => {
            let operation = Operation::by_name(&operation)
                .or_else(|| Operation::by_recipe(&operation))
                .ok_or(EntroxError::Usage("unknown operation; see list"))?;
            output::explain(command_io::stdout()?.lock(), operation)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Manual(args) => {
            manual::run_manual(&args)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn run_keygen(args: KeygenArgs) -> Result<(), EntroxError> {
    hardening::harden_process();
    if command_io::is_stdio(&args.output) {
        return Err(EntroxError::Usage(
            "keygen requires an explicit output file path (-o PATH)",
        ));
    }
    if !matches!(args.curve.as_str(), "x25519" | "X25519") {
        return Err(EntroxError::Usage("unsupported curve; expected x25519"));
    }

    match args.algo.as_str() {
        "age" | "x25519" => {
            let mut stdout = command_io::stdout()?.lock();
            let identity = AgeIdentity::generate()?;
            let pubkey = identity.to_recipient().encode();
            let secret_line = identity.to_secret_string();
            let mut content = zeroize::Zeroizing::new(String::with_capacity(
                16 + pubkey.len() + 1 + secret_line.len() + 1,
            ));
            content.push_str("# public key: ");
            content.push_str(&pubkey);
            content.push('\n');
            content.push_str(&secret_line);
            content.push('\n');
            sensitive_output::publish_sensitive_new(&args.output, |file| {
                file.write_all(content.as_bytes())
            })?;
            if writeln!(stdout, "Public key: {pubkey}")
                .and_then(|()| stdout.flush())
                .is_err()
            {
                let _ = writeln!(
                    io::stderr().lock(),
                    "entrox: key file saved with its public key in the header, but stdout is unavailable"
                );
            }
            Ok(())
        }
        "fernet" => {
            let key = fernet::generate_key_base64()?;
            sensitive_output::publish_sensitive_new(&args.output, |file| {
                file.write_all(key.as_bytes())?;
                file.write_all(b"\n")
            })?;
            Ok(())
        }
        "raw" | "raw-32" | "entx-raw" => {
            let key = generate_raw_key()?;
            hardening::lock_secret(&key);
            let mut hex_line = zeroize::Zeroizing::new(String::with_capacity(65));
            for &byte in key.expose() {
                use std::fmt::Write as _;
                let _ = write!(hex_line, "{byte:02x}");
            }
            hex_line.push('\n');
            sensitive_output::publish_sensitive_new(&args.output, |file| {
                file.write_all(hex_line.as_bytes())
            })?;
            Ok(())
        }
        _ => Err(EntroxError::Usage(
            "unknown keygen algorithm; expected age, fernet, or raw",
        )),
    }
}

fn preflight_io_before_credentials(io_args: &IoArgs, raw_output: bool) -> Result<(), EntroxError> {
    let out_is_stdio = command_io::is_stdio(&io_args.output);
    if out_is_stdio {
        let stdout = command_io::stdout()?;
        if raw_output && !io_args.force && stdout.is_terminal() {
            return Err(EntroxError::RawTerminalOutput);
        }
        return Ok(());
    }
    file_output::require_file_spelling(&io_args.output)?;
    let input_handle = command_io::open_input(&io_args.input)?;
    file_output::preflight_output(&io_args.output, input_handle.as_ref(), io_args.force)?;
    Ok(())
}

fn has_key_input_args(key: &cli::KeyArgs) -> bool {
    key.prompt_key
        || key.key_file.is_some()
        || key.key_stdin
        || key.key_env.is_some()
        || key.password.is_some()
}

fn run_encrypt(mut args: EncryptArgs) -> Result<(), EntroxError> {
    hardening::harden_process();
    let envelope = Envelope::parse(&args.envelope)?;
    let max_memory_bytes = parse_byte_size(&args.max_memory)?;
    let raw_output = !args.armor && !matches!(envelope, Envelope::Fernet);
    let data_input_is_stdio = command_io::is_stdio(&args.io.input);
    key_input::validate_args(&args.key, data_input_is_stdio)?;

    enum EncryptPlan {
        Age(Result<Vec<AgeRecipient>, Option<u8>>),
        Fernet,
        Entx(EntxCipher, EntxKdfSpec),
    }

    let plan = match envelope {
        Envelope::Age => {
            if let Some(algo) = &args.algo {
                if !matches!(algo.as_str(), "age" | "x25519" | "scrypt") {
                    return Err(EntroxError::Usage(
                        "unknown algorithm for --envelope age; pass --envelope entx for ENTX ciphers",
                    ));
                }
            }
            if let Some(kdf) = &args.kdf {
                if kdf != "scrypt" {
                    return Err(EntroxError::Usage(
                        "--envelope age supports scrypt passphrases or --pubkey X25519 recipients",
                    ));
                }
            }
            if args.kdf_mem.is_some() || args.kdf_parallel.is_some() {
                return Err(EntroxError::Usage(
                    "--kdf-mem and --kdf-parallel apply only to --envelope entx",
                ));
            }
            if !args.pubkey.is_empty() {
                if args.algo.as_deref() == Some("scrypt") {
                    return Err(EntroxError::Usage(
                        "--algo scrypt conflicts with --pubkey X25519 recipients",
                    ));
                }
                if has_key_input_args(&args.key) {
                    return Err(EntroxError::Usage(
                        "cannot mix --pubkey with passphrase or key credentials",
                    ));
                }
                if args.kdf.is_some() || args.kdf_iter.is_some() {
                    return Err(EntroxError::Usage(
                        "--kdf and --kdf-iter do not apply to X25519 --pubkey encryption",
                    ));
                }
                let recipients = args
                    .pubkey
                    .iter()
                    .map(|p| AgeRecipient::parse(p))
                    .collect::<Result<Vec<_>, _>>()?;
                EncryptPlan::Age(Ok(recipients))
            } else {
                if args.algo.as_deref() == Some("x25519") {
                    return Err(EntroxError::Usage(
                        "--algo x25519 requires --pubkey recipient(s)",
                    ));
                }
                let log_n = match args.kdf_iter {
                    Some(iter) => {
                        let cost = u8::try_from(iter).map_err(|_| {
                            EntroxError::Usage("scrypt log2(N) must be between 1 and 22")
                        })?;
                        if !(1..=22).contains(&cost) {
                            return Err(EntroxError::Usage(
                                "scrypt log2(N) must be between 1 and 22",
                            ));
                        }
                        validate_scrypt_limits(cost, max_memory_bytes, args.allow_expensive_kdf)?;
                        Some(cost)
                    }
                    None => None,
                };
                EncryptPlan::Age(Err(log_n))
            }
        }
        Envelope::Fernet => {
            if !args.pubkey.is_empty() {
                return Err(EntroxError::Usage(
                    "--pubkey is only supported with --envelope age",
                ));
            }
            if args.armor {
                return Err(EntroxError::Usage(
                    "--armor does not apply to --envelope fernet; Fernet tokens are URL-safe Base64",
                ));
            }
            if args.algo.as_deref().is_some_and(|algo| algo != "fernet") {
                return Err(EntroxError::Usage(
                    "unknown algorithm for --envelope fernet; expected fernet",
                ));
            }
            if args.kdf.is_some()
                || args.kdf_mem.is_some()
                || args.kdf_iter.is_some()
                || args.kdf_parallel.is_some()
            {
                return Err(EntroxError::Usage(
                    "KDF flags do not apply to --envelope fernet; use `entrox keygen -a fernet`",
                ));
            }
            if args.key.password.is_some() {
                return Err(EntroxError::Usage(
                    "cannot supply Fernet key via --password; use --key-file, --key-stdin, --key-env, or --prompt-key",
                ));
            }
            EncryptPlan::Fernet
        }
        Envelope::Entx => {
            if !args.pubkey.is_empty() {
                return Err(EntroxError::Usage(
                    "--pubkey is only supported with --envelope age",
                ));
            }
            let cipher = match args.algo.as_deref() {
                None => EntxCipher::XChaCha20Poly1305,
                Some(name) => EntxCipher::parse(name)?,
            };
            let kdf_kind = match args.kdf.as_deref() {
                None => EntxKdfKind::Argon2id,
                Some(name) => EntxKdfKind::parse(name)?,
            };
            let kdf = build_entx_kdf_spec(
                kdf_kind,
                args.kdf_mem.as_deref(),
                args.kdf_iter,
                args.kdf_parallel,
            )?;
            validate_encrypt_kdf(kdf, max_memory_bytes, args.allow_expensive_kdf)?;
            if matches!(kdf, EntxKdfSpec::RawKey) && args.key.password.is_some() {
                return Err(EntroxError::Usage(
                    "cannot supply raw 32-byte key via --password; use --key-file, --key-stdin, --key-env, or --prompt-key",
                ));
            }
            EncryptPlan::Entx(cipher, kdf)
        }
    };

    preflight_io_before_credentials(&args.io, raw_output)?;
    let cred = key_input::preload(&mut args.key, data_input_is_stdio)?;

    match plan {
        EncryptPlan::Age(age_mode) => {
            let age_cred = match age_mode {
                Ok(recipients) => AgeEncryptCredential::Recipients(recipients),
                Err(log_n) => {
                    let passphrase =
                        key_input::resolve_passphrase(cred, true, MissingBehavior::EncryptUsage)?;
                    AgeEncryptCredential::Passphrase { passphrase, log_n }
                }
            };
            let mut core_err: Option<EntroxError> = None;
            let io_res = command_io::transform(&args.io, raw_output, None, |input, output| {
                match age_encrypt_with_limits(
                    &age_cred,
                    args.armor,
                    max_memory_bytes,
                    args.allow_expensive_kdf,
                    input,
                    output,
                ) {
                    Ok(()) => Ok(()),
                    Err(err) => {
                        core_err = Some(err);
                        Err(io::Error::other("encrypt failed"))
                    }
                }
            });
            if let Some(err) = core_err {
                return Err(err);
            }
            io_res
        }
        EncryptPlan::Fernet => {
            let key = key_input::resolve_fernet_key(cred, MissingBehavior::EncryptUsage)?;
            let mut core_err: Option<EntroxError> = None;
            let io_res = command_io::transform(&args.io, raw_output, None, |input, output| {
                match fernet::encrypt_stream(&key, input, output, max_memory_bytes) {
                    Ok(()) => Ok(()),
                    Err(err) => {
                        core_err = Some(err);
                        Err(io::Error::other("encrypt failed"))
                    }
                }
            });
            if let Some(err) = core_err {
                return Err(err);
            }
            io_res
        }
        EncryptPlan::Entx(cipher, kdf) => {
            tty::diagnostic("warning: ENTX is an experimental opt-in format subject to review");
            let entx_cred = if matches!(kdf, EntxKdfSpec::RawKey) {
                EntxCredential::RawKey(key_input::resolve_raw_key_32(
                    cred,
                    MissingBehavior::EncryptUsage,
                )?)
            } else {
                EntxCredential::Passphrase(key_input::resolve_passphrase(
                    cred,
                    true,
                    MissingBehavior::EncryptUsage,
                )?)
            };
            let opts = EntxEncryptOptions {
                cipher,
                kdf,
                armor: args.armor,
                max_memory_bytes,
                allow_expensive_kdf: args.allow_expensive_kdf,
                ..EntxEncryptOptions::default()
            };

            let mut core_err: Option<EntroxError> = None;
            let io_res =
                command_io::transform(
                    &args.io,
                    raw_output,
                    None,
                    |input, output| match entx_encrypt(&opts, &entx_cred, input, output) {
                        Ok(()) => Ok(()),
                        Err(err) => {
                            core_err = Some(err);
                            Err(io::Error::other("encrypt failed"))
                        }
                    },
                );
            if let Some(err) = core_err {
                return Err(err);
            }
            io_res
        }
    }
}

fn build_entx_kdf_spec(
    kind: EntxKdfKind,
    kdf_mem: Option<&str>,
    kdf_iter: Option<u32>,
    kdf_parallel: Option<u32>,
) -> Result<EntxKdfSpec, EntroxError> {
    match kind {
        EntxKdfKind::RawKey => {
            if kdf_mem.is_some() || kdf_iter.is_some() || kdf_parallel.is_some() {
                return Err(EntroxError::Usage(
                    "--kdf raw does not accept --kdf-mem, --kdf-iter, or --kdf-parallel",
                ));
            }
            Ok(EntxKdfSpec::RawKey)
        }
        EntxKdfKind::Argon2id => {
            let mem_kib = match kdf_mem {
                Some(text) => {
                    let bytes = parse_byte_size(text)?;
                    if bytes % 1024 != 0 {
                        return Err(EntroxError::Usage(
                            "--kdf-mem must be a multiple of 1024 bytes",
                        ));
                    }
                    u32::try_from(bytes / 1024).map_err(|_| {
                        EntroxError::Usage("--kdf-mem exceeds supported Argon2id KiB range")
                    })?
                }
                None => DEFAULT_ARGON2_MEM_KIB,
            };
            Ok(EntxKdfSpec::Argon2id {
                mem_kib,
                iterations: kdf_iter.unwrap_or(DEFAULT_ARGON2_ITERATIONS),
                parallelism: kdf_parallel.unwrap_or(DEFAULT_ARGON2_PARALLELISM),
            })
        }
        EntxKdfKind::Scrypt => {
            if kdf_mem.is_some() {
                return Err(EntroxError::Usage(
                    "use --kdf-iter <log2_n> to configure ENTX scrypt cost",
                ));
            }
            let log2_n = match kdf_iter {
                Some(iter) => u8::try_from(iter)
                    .map_err(|_| EntroxError::Usage("scrypt log2(N) must fit in u8 (< 64)"))?,
                None => DEFAULT_SCRYPT_LOG_N,
            };
            Ok(EntxKdfSpec::Scrypt {
                log2_n,
                r: DEFAULT_SCRYPT_R,
                p: kdf_parallel.unwrap_or(DEFAULT_SCRYPT_P),
            })
        }
        EntxKdfKind::Pbkdf2Sha256 => {
            if kdf_mem.is_some() || kdf_parallel.is_some() {
                return Err(EntroxError::Usage(
                    "--kdf pbkdf2 does not accept --kdf-mem or --kdf-parallel",
                ));
            }
            Ok(EntxKdfSpec::Pbkdf2Sha256 {
                iterations: kdf_iter.unwrap_or(DEFAULT_PBKDF2_ITERATIONS),
            })
        }
    }
}

fn run_decrypt(mut args: DecryptArgs) -> Result<(), EntroxError> {
    hardening::harden_process();
    let envelope = Envelope::parse(&args.envelope)?;
    let max_memory_bytes = parse_byte_size(&args.max_memory)?;

    let out_is_stdio = command_io::is_stdio(&args.io.output);
    if !out_is_stdio && args.io.force {
        return Err(EntroxError::Usage(
            "--force is disabled for sensitive named output files",
        ));
    }

    let data_input_is_stdio = command_io::is_stdio(&args.io.input);
    key_input::validate_args(&args.key, data_input_is_stdio)?;

    let stdout_guard = if out_is_stdio {
        let stdout = command_io::stdout()?;
        if !args.io.force && stdout.is_terminal() {
            return Err(EntroxError::RawTerminalOutput);
        }
        Some(stdout)
    } else {
        sensitive_output::preflight_sensitive_new(&args.io.output)?;
        None
    };

    let cred = key_input::preload(&mut args.key, data_input_is_stdio)?;

    let res = command_io::read(&args.io.input, |reader| {
        let decrypt_res = match envelope {
            Envelope::Age => {
                let parsed = match ParsedAgeStream::read(reader) {
                    Ok(p) => p,
                    Err(e) => return Ok(Err(e)),
                };
                let needs_scrypt = parsed.is_scrypt();
                if needs_scrypt {
                    let passphrase = match key_input::resolve_passphrase(
                        cred,
                        false,
                        MissingBehavior::DecryptCredentialsRequired,
                    ) {
                        Ok(p) => p,
                        Err(e) => return Ok(Err(e)),
                    };
                    write_verified_decrypt(
                        out_is_stdio.then_some(&args.io.output),
                        &args.io.output,
                        stdout_guard.as_ref(),
                        args.allow_partial_output,
                        |dst| {
                            parsed.decrypt_into(
                                AgeDecryptCredential::Passphrase(&passphrase),
                                max_memory_bytes,
                                args.allow_expensive_kdf,
                                dst,
                            )
                        },
                    )
                } else {
                    let identities = match key_input::resolve_age_identities(cred) {
                        Ok(ids) => ids,
                        Err(e) => return Ok(Err(e)),
                    };
                    write_verified_decrypt(
                        out_is_stdio.then_some(&args.io.output),
                        &args.io.output,
                        stdout_guard.as_ref(),
                        args.allow_partial_output,
                        |dst| {
                            parsed.decrypt_into(
                                AgeDecryptCredential::Identities(&identities),
                                max_memory_bytes,
                                args.allow_expensive_kdf,
                                dst,
                            )
                        },
                    )
                }
            }
            Envelope::Fernet => {
                let key = match key_input::resolve_fernet_key(
                    cred,
                    MissingBehavior::DecryptCredentialsRequired,
                ) {
                    Ok(k) => k,
                    Err(e) => return Ok(Err(e)),
                };
                write_verified_decrypt(
                    out_is_stdio.then_some(&args.io.output),
                    &args.io.output,
                    stdout_guard.as_ref(),
                    args.allow_partial_output,
                    |dst| fernet::decrypt_stream(&key, reader, dst, max_memory_bytes),
                )
            }
            Envelope::Entx => {
                let parsed = match ParsedEntxStream::read(
                    reader,
                    max_memory_bytes,
                    args.allow_expensive_kdf,
                ) {
                    Ok(p) => p,
                    Err(e) => return Ok(Err(e)),
                };
                let entx_cred = if parsed.requires_raw_key() {
                    match key_input::resolve_raw_key_32(
                        cred,
                        MissingBehavior::DecryptCredentialsRequired,
                    ) {
                        Ok(k) => EntxCredential::RawKey(k),
                        Err(e) => return Ok(Err(e)),
                    }
                } else {
                    match key_input::resolve_passphrase(
                        cred,
                        false,
                        MissingBehavior::DecryptCredentialsRequired,
                    ) {
                        Ok(p) => EntxCredential::Passphrase(p),
                        Err(e) => return Ok(Err(e)),
                    }
                };
                write_verified_decrypt(
                    out_is_stdio.then_some(&args.io.output),
                    &args.io.output,
                    stdout_guard.as_ref(),
                    args.allow_partial_output,
                    |dst| parsed.decrypt_into(&entx_cred, dst),
                )
            }
        };
        Ok(decrypt_res)
    })?;
    res
}

fn write_verified_decrypt(
    stdio_selected: Option<&Path>,
    output_path: &Path,
    stdout: Option<&io::Stdout>,
    allow_partial_output: bool,
    decrypt_fn: impl FnOnce(&mut dyn Write) -> Result<(), EntroxError>,
) -> Result<(), EntroxError> {
    if stdio_selected.is_some() {
        let stdout = stdout.expect("stdout handle validated");
        if allow_partial_output {
            tty::diagnostic(
                "warning: --allow-partial-output emits verified chunks immediately; truncated streams can leave partial output",
            );
            let mut lock = stdout.lock();
            let res = decrypt_fn(&mut lock);
            let flush_res = lock.flush();
            res?;
            flush_res?;
            return Ok(());
        }

        // Spool-and-verify privately within an explicit disk budget (D3 / §6.6 / V12).
        struct SpoolCleanup(std::fs::File);
        impl Drop for SpoolCleanup {
            fn drop(&mut self) {
                let _ = self.0.set_len(0);
            }
        }
        struct SpoolCapWriter<'a> {
            inner: BufWriter<&'a mut std::fs::File>,
            written: u64,
            limit: u64,
        }
        impl Write for SpoolCapWriter<'_> {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                let next = self.written.checked_add(buf.len() as u64).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::FileTooLarge, Guardrail::Decompression)
                })?;
                if next > self.limit {
                    return Err(io::Error::new(
                        io::ErrorKind::FileTooLarge,
                        Guardrail::Decompression,
                    ));
                }
                let n = self.inner.write(buf)?;
                self.written += n as u64;
                Ok(n)
            }

            fn flush(&mut self) -> io::Result<()> {
                self.inner.flush()
            }
        }

        let mut spool = SpoolCleanup(tempfile::tempfile()?);
        {
            let mut writer = SpoolCapWriter {
                inner: BufWriter::new(&mut spool.0),
                written: 0,
                limit: DEFAULT_MAX_EXPANDED_BYTES,
            };
            decrypt_fn(&mut writer)?;
            writer.flush()?;
        }

        spool.0.seek(SeekFrom::Start(0))?;
        let mut lock = stdout.lock();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = match spool.0.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    buf.zeroize();
                    return Err(EntroxError::Io(e));
                }
            };
            if let Err(e) = lock.write_all(&buf[..n]) {
                buf.zeroize();
                return Err(EntroxError::Io(e));
            }
        }
        buf.zeroize();
        lock.flush()?;
        Ok(())
    } else {
        let mut core_err: Option<EntroxError> = None;
        let io_res = sensitive_output::publish_sensitive_new(output_path, |staged| {
            let mut buffered = BufWriter::new(staged);
            if let Err(err) = decrypt_fn(&mut buffered) {
                core_err = Some(err);
                return Err(io::Error::other("decrypt failed"));
            }
            buffered.flush()
        });
        if let Some(err) = core_err {
            return Err(err);
        }
        io_res.map_err(EntroxError::from)
    }
}

fn run_codec(args: &CodecArgs, direction: Direction) -> Result<(), EntroxError> {
    run_operation(
        Execution::for_name(&args.algo, direction, args.param.as_deref())?,
        StreamLimits::default(),
        &args.io,
    )
}

fn run_operation(
    execution: Execution,
    limits: StreamLimits,
    args: &IoArgs,
) -> Result<(), EntroxError> {
    command_io::transform(
        args,
        execution.writes_raw_bytes(),
        limits.max_input_bytes,
        |input, output| execution.run(input, output, limits.max_expanded_bytes),
    )
}

fn run_digest(pipeline: &Pipeline, limits: StreamLimits, args: &IoArgs) -> Result<(), EntroxError> {
    command_io::transform(args, false, limits.max_input_bytes, |input, output| {
        let digest = pipeline.digest(input, limits.max_expanded_bytes)?;
        writeln!(output, "{digest}")
    })
}

fn run_verify(algorithm: &str, expected: &str, path: &Path) -> Result<(), EntroxError> {
    let algorithm = hashing::Algorithm::parse(algorithm)?;
    let expected = algorithm.parse_expected(expected)?;
    if matches!(algorithm, hashing::Algorithm::Md5) {
        warn_legacy_hash();
    }
    if command_io::read(path, |reader| expected.matches(reader))? {
        Ok(())
    } else {
        Err(EntroxError::VerifyMismatch)
    }
}

fn run_analyze(args: &AnalyzeArgs) -> Result<ExitCode, EntroxError> {
    for lang in &args.lang {
        if lang != "unknown" && !is_supported_lang_code(lang) {
            return Err(EntroxError::Usage(
                "unsupported language code in --lang; expected e.g. en, es, fr, de, pt, it, tr, pl, nl",
            ));
        }
    }
    let (mut sampled, _keep_handle) = open_sampled_input(&args.input, args.max_input_bytes)?;
    let _ = &mut sampled;
    let report = analyze_sampled_with_langs(&sampled, &CalibratedConfig::default(), &args.lang);

    let stdout = command_io::stdout()?;
    let mut lock = stdout.lock();
    if args.json {
        #[derive(Serialize)]
        struct InputSummary {
            bytes: u64,
            blake3: String,
        }
        #[derive(Serialize)]
        struct StatsSummary {
            length: usize,
            distinct_bytes: usize,
            entropy: f64,
            plugin_entropy: f64,
            printable_ratio: f64,
            whitespace_ratio: f64,
            control_ratio: f64,
            utf8_valid: bool,
            ioc_az: f64,
            chi_squared_en: f64,
            bigram_score: f64,
            alphabet: &'static str,
            crypto_wall_z: Option<f64>,
            is_random_like: bool,
            looks_encoded_blob: bool,
        }
        #[derive(Serialize)]
        struct FormatSummary {
            magic: Option<String>,
            mime: Option<&'static str>,
            structured: Option<&'static str>,
            encrypted: Option<&'static str>,
            unsupported_container: Option<&'static str>,
        }
        #[derive(Serialize)]
        struct TerminalSummary {
            total: f64,
            s_det: f64,
            s_stat: f64,
            s_stat_adj: f64,
            dict_coverage: f64,
            language: Option<&'static str>,
            script: &'static str,
            #[serde(skip_serializing_if = "Option::is_none")]
            text_reason: Option<String>,
        }
        #[derive(Serialize)]
        struct AnalyzeJson {
            schema_version: u8,
            command: &'static str,
            exit_code: u8,
            status: &'static str,
            input: InputSummary,
            stats: StatsSummary,
            format: FormatSummary,
            terminal: TerminalSummary,
            candidate_hints: Vec<String>,
        }

        let payload = AnalyzeJson {
            schema_version: 1,
            command: "analyze",
            exit_code: 0,
            status: "ok",
            input: InputSummary {
                bytes: report.input_bytes,
                blake3: report.input_blake3,
            },
            stats: StatsSummary {
                length: report.stats.length,
                distinct_bytes: report.stats.distinct_bytes,
                entropy: round4(report.stats.entropy),
                plugin_entropy: round4(report.stats.plugin_entropy),
                printable_ratio: round4(report.stats.printable_ratio),
                whitespace_ratio: round4(report.stats.whitespace_ratio),
                control_ratio: round4(report.stats.control_ratio),
                utf8_valid: report.stats.utf8_valid,
                ioc_az: round4(report.stats.ioc_az),
                chi_squared_en: if report.stats.chi_squared_en.is_finite() {
                    round4(report.stats.chi_squared_en)
                } else {
                    1_000_000.0
                },
                bigram_score: round4(report.stats.bigram_score),
                alphabet: report.stats.alphabet.as_str(),
                crypto_wall_z: report.stats.crypto_wall_z.map(round4),
                is_random_like: report.stats.is_random_like,
                looks_encoded_blob: report.stats.looks_encoded_blob,
            },
            format: FormatSummary {
                magic: report.format.magic,
                mime: report.format.mime,
                structured: report.format.structured,
                encrypted: report.format.encrypted.map(|e| e.as_str()),
                unsupported_container: report.format.unsupported_container,
            },
            terminal: TerminalSummary {
                total: round4(report.terminal.total),
                s_det: round4(report.terminal.s_det),
                s_stat: round4(report.terminal.s_stat),
                s_stat_adj: round4(report.terminal.s_stat_adj),
                dict_coverage: round4(report.terminal.dict_coverage),
                language: report.terminal.language,
                script: report.terminal.script,
                text_reason: report.terminal.text_reason.clone(),
            },
            candidate_hints: report.candidate_hints,
        };
        serde_json::to_writer_pretty(&mut lock, &payload)
            .map_err(|e| EntroxError::Io(io::Error::other(e)))?;
        writeln!(lock)?;
        lock.flush()?;
        return Ok(ExitCode::SUCCESS);
    }

    writeln!(
        lock,
        "input: {} bytes (blake3: {})",
        report.input_bytes,
        tty::visible(&report.input_blake3)
    )?;
    writeln!(
        lock,
        "alphabet: {} | printable: {:.1}% | utf8: {} | random_like: {} | encoded_blob: {}",
        tty::visible(report.stats.alphabet.as_str()),
        report.stats.printable_ratio * 100.0,
        report.stats.utf8_valid,
        report.stats.is_random_like,
        report.stats.looks_encoded_blob,
    )?;
    writeln!(
        lock,
        "entropy: {:.4} b/B (mm {:.4}) | ioc: {:.4} | chi2: {:.2} | bigram: {:.4}",
        report.stats.entropy,
        report.stats.plugin_entropy,
        report.stats.ioc_az,
        report.stats.chi_squared_en,
        report.stats.bigram_score,
    )?;
    if let Some(magic) = &report.format.magic {
        writeln!(
            lock,
            "magic: {} (mime: {})",
            tty::visible(magic),
            tty::visible(report.format.mime.unwrap_or("application/octet-stream"))
        )?;
    }
    if let Some(structured) = report.format.structured {
        writeln!(lock, "structured: {}", tty::visible(structured))?;
    }
    if let Some(enc) = report.format.encrypted {
        writeln!(lock, "encrypted: {}", tty::visible(enc.as_str()))?;
    }
    if let Some(unsup) = report.format.unsupported_container {
        writeln!(lock, "unsupported: {}", tty::visible(unsup))?;
    }
    writeln!(
        lock,
        "terminal_score: {:.4} (det={:.4}, stat={:.4}, adj={:.4}, dict={:.1}%, script={}, lang={})",
        report.terminal.total,
        report.terminal.s_det,
        report.terminal.s_stat,
        report.terminal.s_stat_adj,
        report.terminal.dict_coverage * 100.0,
        tty::visible(report.terminal.script),
        tty::visible(report.terminal.language.unwrap_or("-")),
    )?;
    if report.candidate_hints.is_empty() {
        writeln!(lock, "candidate_hints: none")?;
    } else {
        let joined = report.candidate_hints.join(", ");
        writeln!(lock, "candidate_hints: {}", tty::visible(&joined))?;
    }
    lock.flush()?;
    Ok(ExitCode::SUCCESS)
}

fn run_auto(args: AutoArgs) -> Result<ExitCode, EntroxError> {
    if args.hint.len() > 1 {
        return Err(EntroxError::Usage("--hint may be specified at most once"));
    }
    let hint = match args.hint.first() {
        Some(raw) => Some(resolve_auto_op(raw, "--hint")?),
        None => None,
    };
    let only = if args.only.is_empty() {
        None
    } else {
        Some(
            args.only
                .iter()
                .map(|raw| resolve_auto_op(raw, "--only"))
                .collect::<Result<Vec<_>, _>>()?,
        )
    };
    let exclude = args
        .exclude
        .iter()
        .map(|raw| resolve_auto_op(raw, "--exclude"))
        .collect::<Result<Vec<_>, _>>()?;

    let max_memory_raw = parse_byte_size(&args.max_memory)?;
    let max_memory_bytes = usize::try_from(max_memory_raw).unwrap_or(usize::MAX);
    let threads = resolve_threads(args.threads)?;
    let timeout = resolve_timeout(args.timeout.as_deref())?;

    let opts = SolverOptions {
        max_depth: args.max_depth,
        beam_width: args.beam_width,
        max_nodes: args.max_nodes,
        timeout,
        max_memory_bytes,
        max_expansion: args.max_expansion,
        min_confidence: args.min_confidence,
        top: args.top,
        threads,
        deep: args.deep,
        scan: args.scan,
        langs: args.lang.clone(),
        only,
        exclude,
        hint,
        config: CalibratedConfig::default(),
    };
    validate_auto_options(&opts)?;

    let (mut sampled, input_handle) = match open_sampled_input(&args.io.input, args.max_input_bytes)
    {
        Ok(pair) => pair,
        Err(EntroxError::Guardrail(guardrail)) if args.json => {
            let code = EntroxError::Guardrail(guardrail).exit_code();
            let outcome = AutoOutcome {
                status: AnalysisStatus::Guardrail,
                exit_code: code,
                input_bytes: args.max_input_bytes.unwrap_or(0),
                input_blake3: String::new(),
                hint_tried: hint.map(|h| h.spec().id.to_owned()),
                hint_matched_first_layer: hint.map(|_| false),
                short_input_notice: false,
                results: Vec::new(),
                warnings: vec![guardrail.to_string()],
                budget: BudgetSnapshot::default(),
                guardrail: Some(guardrail),
            };
            emit_auto_json(&outcome, None, None)?;
            return Ok(ExitCode::from(code));
        }
        Err(err) => return Err(err),
    };

    struct TempSpoolCleanup(NamedTempFile);
    impl Drop for TempSpoolCleanup {
        fn drop(&mut self) {
            let _ = self.0.as_file().set_len(0);
        }
    }

    let out_is_stdio = command_io::is_stdio(&args.io.output);
    if !args.dry_run && !out_is_stdio {
        file_output::preflight_output(&args.io.output, input_handle.as_ref(), args.io.force)?;
    }

    let needs_payload = !args.dry_run && (!out_is_stdio || !args.json);
    let mut staged = if needs_payload {
        Some(TempSpoolCleanup(NamedTempFile::new()?))
    } else {
        None
    };

    let ledger = BudgetLedger::new(opts.max_memory_bytes, opts.max_nodes, opts.timeout);
    let mut outcome = solve_auto_with_ledger(
        &mut sampled,
        &opts,
        staged
            .as_mut()
            .map(|tmp| tmp.0.as_file_mut() as &mut dyn Write),
        &ledger,
    )?;

    let mut solver_status = None;
    let scan_report = if args.scan
        && !matches!(
            outcome.status,
            AnalysisStatus::Guardrail | AnalysisStatus::TruncatedByTimeout
        ) {
        let result = scan_sampled_and_peel(&mut sampled, &opts, &ledger);
        outcome.budget = ledger.snapshot();
        match result {
            Ok(report) => {
                if matches!(
                    outcome.status,
                    AnalysisStatus::NoSolution | AnalysisStatus::Ambiguous
                ) && !report.findings.is_empty()
                {
                    solver_status = Some(outcome.status);
                    outcome.status = AnalysisStatus::ScanOnly;
                    outcome.exit_code = 0;
                }
                Some(report)
            }
            Err(error @ EntroxError::Timeout) => {
                solver_status = Some(outcome.status);
                outcome.status = AnalysisStatus::TruncatedByTimeout;
                outcome.exit_code = error.exit_code();
                outcome.warnings.push("scan timed out".into());
                None
            }
            Err(error @ EntroxError::Guardrail(guardrail)) => {
                solver_status = Some(outcome.status);
                outcome.status = AnalysisStatus::Guardrail;
                outcome.exit_code = error.exit_code();
                outcome.warnings.push(guardrail.to_string());
                outcome.guardrail = Some(guardrail);
                None
            }
            Err(error) => return Err(error),
        }
    } else {
        None
    };

    if outcome.status == AnalysisStatus::Solved && !args.dry_run {
        if out_is_stdio {
            if !args.json {
                let stdout = command_io::stdout()?;
                if outcome
                    .results
                    .first()
                    .is_some_and(|r| r.output.kind != OutputKind::Text || !r.terminal_safe)
                    && !args.io.force
                    && stdout.is_terminal()
                {
                    return Err(EntroxError::RawTerminalOutput);
                }
                if let Some(ref mut tmp) = staged {
                    tmp.0.as_file_mut().seek(SeekFrom::Start(0))?;
                    let mut lock = stdout.lock();
                    io::copy(tmp.0.as_file_mut(), &mut lock)?;
                    lock.flush()?;
                }
            }
        } else if let Some(ref mut tmp) = staged {
            let mut copy_err: Option<EntroxError> = None;
            let io_res = file_output::publish(
                &args.io.output,
                input_handle.as_ref(),
                args.io.force,
                |dst| {
                    if let Err(err) = tmp.0.as_file_mut().seek(SeekFrom::Start(0)) {
                        copy_err = Some(EntroxError::Io(err));
                        return Err(io::Error::other("seek failed"));
                    }
                    io::copy(tmp.0.as_file_mut(), dst)?;
                    dst.flush()
                },
            );
            if let Some(err) = copy_err {
                return Err(err);
            }
            io_res?;
        }
    }

    if args.json {
        emit_auto_json(&outcome, scan_report.as_ref(), solver_status)?;
    } else if !args.quiet || outcome.status == AnalysisStatus::ScanOnly {
        emit_auto_stderr(&outcome, scan_report.as_ref(), args.verbose);
    }

    Ok(ExitCode::from(outcome.exit_code))
}

fn resolve_auto_op(raw: &str, flag: &str) -> Result<Operation, EntroxError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(EntroxError::Usage(match flag {
            "--hint" => "empty operation in --hint",
            "--only" => "empty operation in --only",
            _ => "empty operation in --exclude",
        }));
    }
    let op = Operation::by_name(trimmed)
        .or_else(|| Operation::by_recipe(trimmed))
        .ok_or(match flag {
            "--hint" => EntroxError::Usage("unknown operation in --hint"),
            "--only" => EntroxError::Usage("unknown operation in --only"),
            _ => EntroxError::Usage("unknown operation in --exclude"),
        })?;
    if flag == "--hint"
        && (op.spec().solver_tier == SolverTier::ManualOnly || auto_direction(op).is_none())
    {
        return Err(EntroxError::Usage(
            "--hint operation does not support auto decoding or decompression",
        ));
    }
    Ok(op)
}

fn resolve_threads(cli_threads: Option<usize>) -> Result<usize, EntroxError> {
    if let Some(n) = cli_threads {
        if n == 0 {
            return Err(EntroxError::Usage("--threads must be at least 1"));
        }
        return Ok(n);
    }
    if let Some(env_val) = std::env::var_os("ENTROX_THREADS") {
        let s = env_val
            .to_str()
            .ok_or(EntroxError::Usage("ENTROX_THREADS must be valid UTF-8"))?;
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            let parsed = trimmed
                .parse::<usize>()
                .map_err(|_| EntroxError::Usage("ENTROX_THREADS must be a positive integer"))?;
            if parsed == 0 {
                return Err(EntroxError::Usage("ENTROX_THREADS must be at least 1"));
            }
            return Ok(parsed);
        }
    }
    Ok(0)
}

fn resolve_timeout(cli_timeout: Option<&str>) -> Result<Option<Duration>, EntroxError> {
    if let Some(raw) = cli_timeout {
        return parse_timeout(raw);
    }
    if let Some(env_val) = std::env::var_os("ENTROX_TIMEOUT") {
        let s = env_val
            .to_str()
            .ok_or(EntroxError::Usage("ENTROX_TIMEOUT must be valid UTF-8"))?;
        if !s.trim().is_empty() {
            return parse_timeout(s);
        }
    }
    Ok(SolverOptions::default().timeout)
}

fn parse_timeout(raw: &str) -> Result<Option<Duration>, EntroxError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(EntroxError::Usage("invalid timeout duration"));
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(lower.as_str(), "none" | "off") {
        return Ok(None);
    }
    if let Some(ms_str) = lower.strip_suffix("ms") {
        let ms = ms_str
            .trim()
            .parse::<u64>()
            .map_err(|_| EntroxError::Usage("invalid millisecond timeout duration"))?;
        return if ms == 0 {
            Ok(None)
        } else if ms > 86_400_000 {
            Err(EntroxError::Usage("timeout duration exceeds 24 hours"))
        } else {
            Ok(Some(Duration::from_millis(ms)))
        };
    }
    if let Some(min_str) = lower.strip_suffix('m') {
        let mins = min_str
            .trim()
            .parse::<u64>()
            .map_err(|_| EntroxError::Usage("invalid minute timeout duration"))?;
        let secs = mins
            .checked_mul(60)
            .ok_or(EntroxError::Usage("timeout duration overflows"))?;
        return if secs == 0 {
            Ok(None)
        } else if secs > 86_400 {
            Err(EntroxError::Usage("timeout duration exceeds 24 hours"))
        } else {
            Ok(Some(Duration::from_secs(secs)))
        };
    }
    let sec_str = lower.strip_suffix('s').unwrap_or(&lower).trim();
    let secs = sec_str
        .parse::<f64>()
        .map_err(|_| EntroxError::Usage("invalid timeout duration"))?;
    if !secs.is_finite() || secs < 0.0 || secs > 86_400.0 {
        return Err(EntroxError::Usage(
            "timeout duration must be between 0 and 24 hours",
        ));
    }
    if secs == 0.0 {
        Ok(None)
    } else {
        let d = Duration::from_secs_f64(secs);
        Ok(Some(if d.is_zero() {
            Duration::from_nanos(1)
        } else {
            d
        }))
    }
}

fn open_sampled_input(
    path: &Path,
    max_input_bytes: Option<u64>,
) -> Result<(SampledInput, Option<File>), EntroxError> {
    if command_io::is_stdio(path) {
        let stdin = command_io::stdin_if_connected()?;
        let sampled = SampledInput::from_reader(stdin.lock(), max_input_bytes)?;
        return Ok((sampled, None));
    }
    let file = command_io::open_regular_file(path)?;
    let clone = file.try_clone()?;
    let sampled = SampledInput::from_file(clone, max_input_bytes)?;
    Ok((sampled, Some(file)))
}

fn emit_auto_json(
    outcome: &AutoOutcome,
    scan: Option<&ScanReport>,
    solver_status: Option<AnalysisStatus>,
) -> Result<(), EntroxError> {
    #[derive(Serialize)]
    struct JsonInputInfo<'a> {
        bytes: u64,
        blake3: &'a str,
    }
    #[derive(Serialize)]
    struct AutoJsonPayload<'a> {
        schema_version: u8,
        command: &'static str,
        exit_code: u8,
        status: AnalysisStatus,
        #[serde(skip_serializing_if = "Option::is_none")]
        solver_status: Option<AnalysisStatus>,
        input: JsonInputInfo<'a>,
        #[serde(skip_serializing_if = "Option::is_none")]
        hint_tried: &'a Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        hint_matched_first_layer: &'a Option<bool>,
        results: &'a [AutoResultEntry],
        #[serde(skip_serializing_if = "Option::is_none")]
        scan: Option<&'a ScanReport>,
        warnings: &'a [String],
        budget: &'a BudgetSnapshot,
        #[serde(skip_serializing_if = "Option::is_none")]
        guardrail: Option<Guardrail>,
    }

    let payload = AutoJsonPayload {
        schema_version: 1,
        command: "auto",
        exit_code: outcome.exit_code,
        status: outcome.status,
        solver_status,
        input: JsonInputInfo {
            bytes: outcome.input_bytes,
            blake3: &outcome.input_blake3,
        },
        hint_tried: &outcome.hint_tried,
        hint_matched_first_layer: &outcome.hint_matched_first_layer,
        results: &outcome.results,
        scan,
        warnings: &outcome.warnings,
        budget: &outcome.budget,
        guardrail: outcome.guardrail,
    };

    let stdout = command_io::stdout()?;
    let mut lock = stdout.lock();
    serde_json::to_writer_pretty(&mut lock, &payload)
        .map_err(|e| EntroxError::Io(io::Error::other(e)))?;
    writeln!(lock)?;
    lock.flush()?;
    Ok(())
}

fn emit_auto_stderr(outcome: &AutoOutcome, scan: Option<&ScanReport>, verbose: u8) {
    let mut err = io::stderr().lock();
    let _ = writeln!(
        err,
        "entrox auto: status={} input={}B nodes={} elapsed={}ms",
        tty::visible(outcome.status.as_str()),
        outcome.input_bytes,
        outcome.budget.nodes,
        outcome.budget.elapsed_ms,
    );
    if let Some(best) = outcome.results.first() {
        let chain_str: Vec<String> = best
            .chain
            .iter()
            .map(|step| {
                if step.params.is_empty() {
                    format!("{}:{}", step.op, step.direction)
                } else {
                    let params: Vec<String> = step
                        .params
                        .iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect();
                    format!("{}:{}({})", step.op, step.direction, params.join(","))
                }
            })
            .collect();
        let _ = writeln!(
            err,
            "entrox auto: #1 confidence={:.4} chain=[{}] ({})",
            best.confidence,
            tty::visible(&chain_str.join(" -> ")),
            tty::visible(&best.reason),
        );
    }
    if verbose > 0 {
        for entry in &outcome.results {
            let _ = writeln!(
                err,
                "entrox auto: rank={} conf={:.4} out={}B reason={}",
                entry.rank,
                entry.confidence,
                entry.output.bytes,
                tty::visible(&entry.reason),
            );
        }
    }
    if let Some(scan_report) = scan {
        let _ = writeln!(
            err,
            "entrox auto scan: scanned={}B truncated={} findings={}",
            scan_report.scanned_bytes,
            scan_report.truncated,
            scan_report.findings.len()
        );
        for f in &scan_report.findings {
            let peel_summary = f
                .peeled_results
                .first()
                .and_then(|r| r.output.preview.as_deref())
                .unwrap_or("");
            if peel_summary.is_empty() {
                let _ = writeln!(
                    err,
                    "  finding: kind={} offset={} len={} preview={} details={}",
                    f.kind.as_str(),
                    f.offset,
                    f.length,
                    tty::visible(&f.preview),
                    tty::visible(f.details.as_deref().unwrap_or("-")),
                );
            } else {
                let _ = writeln!(
                    err,
                    "  finding: kind={} offset={} len={} preview={} -> decoded={}",
                    f.kind.as_str(),
                    f.offset,
                    f.length,
                    tty::visible(&f.preview),
                    tty::visible(peel_summary),
                );
            }
        }
    }
    for warning in &outcome.warnings {
        let _ = writeln!(err, "entrox auto: warning: {}", tty::visible(warning));
    }
}

fn round4(val: f64) -> f64 {
    (val * 10_000.0).round() / 10_000.0
}

fn warn_legacy_hash() {
    tty::diagnostic(
        "warning: MD5 is broken and for compatibility only; use SHA-256 or BLAKE3 for new digests",
    );
}

fn failure(error: EntroxError) -> ExitCode {
    tty::diagnostic(&error.to_string());
    ExitCode::from(error.exit_code())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_timeout_never_rounds_tiny_positive_float_to_infinite() {
        assert_eq!(parse_timeout("0").unwrap(), None);
        assert_eq!(parse_timeout("0.0").unwrap(), None);
        assert_eq!(parse_timeout("none").unwrap(), None);
        let tiny = parse_timeout("1e-12").unwrap().expect("finite timeout");
        assert!(!tiny.is_zero());
    }
}
