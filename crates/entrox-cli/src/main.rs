mod cli;
mod command_io;
mod file_output;
mod hardening;
mod key_input;
mod output;
mod sensitive_output;
mod tty;

use std::io::{self, BufWriter, IsTerminal, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::ExitCode;

use clap::{error::ErrorKind as CliErrorKind, Parser};
use entrox_core::crypto::{
    age::{
        encrypt_stream as age_encrypt, AgeDecryptCredential, AgeEncryptCredential, AgeIdentity,
        AgeRecipient, ParsedAgeStream,
    },
    entx::{
        encrypt_stream as entx_encrypt, generate_raw_key, EntxCipher, EntxCredential,
        EntxEncryptOptions, EntxKdfKind, EntxKdfSpec, ParsedEntxStream, DEFAULT_ARGON2_ITERATIONS,
        DEFAULT_ARGON2_MEM_KIB, DEFAULT_ARGON2_PARALLELISM, DEFAULT_PBKDF2_ITERATIONS,
        DEFAULT_SCRYPT_LOG_N, DEFAULT_SCRYPT_P, DEFAULT_SCRYPT_R,
    },
    parse_byte_size, Envelope,
};
use entrox_core::error::Guardrail;
use entrox_core::registry::Operation;
use entrox_core::{
    hashing,
    traits::{Direction, Execution},
    EntroxError, Pipeline, DEFAULT_MAX_EXPANDED_BYTES,
};
use zeroize::Zeroize;

use cli::{Cli, CodecArgs, Command, DecryptArgs, EncryptArgs, IoArgs, KeygenArgs, StreamLimits};
use key_input::MissingBehavior;

fn main() -> ExitCode {
    match Cli::try_parse() {
        Ok(cli) => match execute(cli.command) {
            Ok(()) => ExitCode::SUCCESS,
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

fn execute(command: Command) -> Result<(), EntroxError> {
    match command {
        Command::Encode(args) => run_codec(&args, Direction::Encode),
        Command::Decode(args) => run_codec(&args, Direction::Decode),
        Command::Encrypt(args) => run_encrypt(args),
        Command::Decrypt(args) => run_decrypt(args),
        Command::Keygen(args) => run_keygen(args),
        Command::Compress(args) => run_operation(
            Execution::for_name(&args.algo, Direction::Compress, None)?,
            StreamLimits::default(),
            &args.io,
        ),
        Command::Decompress { args, limits } => run_operation(
            Execution::for_name(&args.algo, Direction::Decompress, None)?,
            limits,
            &args.io,
        ),
        Command::Hash { algo, io } => {
            let execution = Execution::for_name(&algo, Direction::Hash, None)?;
            if execution.operation() == Operation::Md5 {
                warn_legacy_hash();
            }
            run_operation(execution, StreamLimits::default(), &io)
        }
        Command::Verify {
            algo,
            expected,
            input,
        } => run_verify(&algo, &expected, &input),
        Command::Pipe { recipe, limits, io } => run_digest(&Pipeline::parse(&recipe)?, limits, &io),
        Command::List => Ok(output::list(command_io::stdout()?.lock())?),
        Command::Explain { operation } => {
            let operation = Operation::by_name(&operation)
                .or_else(|| Operation::by_recipe(&operation))
                .ok_or(EntroxError::Usage("unknown operation; see list"))?;
            Ok(output::explain(command_io::stdout()?.lock(), operation)?)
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
            let identity = AgeIdentity::generate()?;
            let pubkey = identity.to_recipient().encode();
            let secret_line = identity.to_secret_string();
            let content =
                zeroize::Zeroizing::new(format!("# public key: {pubkey}\n{}\n", *secret_line));
            sensitive_output::publish_sensitive_new(&args.output, |file| {
                file.write_all(content.as_bytes())
            })?;
            let mut stdout = command_io::stdout()?.lock();
            writeln!(stdout, "Public key: {pubkey}")?;
            stdout.flush()?;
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
            "unknown keygen algorithm; expected age or raw",
        )),
    }
}

fn run_encrypt(mut args: EncryptArgs) -> Result<(), EntroxError> {
    hardening::harden_process();
    let envelope = Envelope::parse(&args.envelope)?;
    let max_memory_bytes = parse_byte_size(&args.max_memory)?;
    let raw_output = !args.armor;

    let data_input_is_stdio = command_io::is_stdio(&args.io.input);
    let cred = key_input::preload(&mut args.key, data_input_is_stdio)?;

    match envelope {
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
            let age_cred = if !args.pubkey.is_empty() {
                if !matches!(cred, key_input::PreloadedCredential::Unspecified) {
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
                AgeEncryptCredential::Recipients(recipients)
            } else {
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
                        Some(cost)
                    }
                    None => None,
                };
                let passphrase =
                    key_input::resolve_passphrase(cred, true, MissingBehavior::EncryptUsage)?;
                AgeEncryptCredential::Passphrase { passphrase, log_n }
            };

            let mut core_err: Option<EntroxError> = None;
            let io_res =
                command_io::transform(
                    &args.io,
                    raw_output,
                    None,
                    |input, output| match age_encrypt(&age_cred, args.armor, input, output) {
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
        Envelope::Entx => {
            tty::diagnostic("warning: ENTX is an experimental opt-in format subject to review");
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
    if !out_is_stdio {
        if args.io.force {
            return Err(EntroxError::Usage(
                "--force is disabled for sensitive named output files",
            ));
        }
        file_output::require_file_spelling(&args.io.output)?;
    }

    let data_input_is_stdio = command_io::is_stdio(&args.io.input);
    let cred = key_input::preload(&mut args.key, data_input_is_stdio)?;

    let stdout_guard = if out_is_stdio {
        let stdout = command_io::stdout()?;
        if !args.io.force && stdout.is_terminal() {
            return Err(EntroxError::RawTerminalOutput);
        }
        Some(stdout)
    } else {
        None
    };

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

fn warn_legacy_hash() {
    tty::diagnostic(
        "warning: MD5 is broken and for compatibility only; use SHA-256 or BLAKE3 for new digests",
    );
}

fn failure(error: EntroxError) -> ExitCode {
    tty::diagnostic(&error.to_string());
    ExitCode::from(error.exit_code())
}
