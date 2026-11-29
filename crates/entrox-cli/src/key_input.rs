use std::io::{self, IsTerminal, Read};
use std::path::Path;

use entrox_core::crypto::age::{parse_identities_reader, AgeIdentity};
use entrox_core::secret::SecretBytes;
use entrox_core::EntroxError;
use zeroize::{Zeroize, Zeroizing};

use crate::cli::KeyArgs;
use crate::{command_io, hardening, tty};

const MAX_CREDENTIAL_BYTES: usize = 16 * 1024 * 1024;

pub(super) enum PreloadedCredential {
    Unspecified,
    Prompt,
    InlinePassword(SecretBytes),
    EnvVar(SecretBytes),
    FileOrStdin {
        bytes: Zeroizing<Vec<u8>>,
        from_file_or_stdin: bool,
    },
}

pub(super) fn validate_args(args: &KeyArgs, data_input_is_stdio: bool) -> Result<(), EntroxError> {
    if args.key_stdin && data_input_is_stdio {
        return Err(EntroxError::Usage(
            "--key-stdin requires data input from a regular file (-i PATH)",
        ));
    }
    if let Some(path) = &args.key_file {
        if command_io::is_stdio(path) {
            return Err(EntroxError::Usage(
                "--key-file expects a file path, not '-'; use --key-stdin",
            ));
        }
    }
    Ok(())
}

pub(super) fn preload(
    args: &mut KeyArgs,
    data_input_is_stdio: bool,
) -> Result<PreloadedCredential, EntroxError> {
    validate_args(args, data_input_is_stdio)?;

    if let Some(mut password) = args.password.take() {
        tty::diagnostic(
            "warning: passing --password exposes secrets in process arguments; prefer --prompt-key or --key-file",
        );
        let secret = copy_to_locked_secret(password.as_bytes());
        password.zeroize();
        return Ok(PreloadedCredential::InlinePassword(secret));
    }

    if let Some(var_name) = args.key_env.take() {
        let raw = std::env::var_os(&var_name).ok_or(EntroxError::Usage(
            "credential environment variable is unset",
        ))?;
        let text = Zeroizing::new(raw.into_string().map_err(|_| {
            EntroxError::Usage("credential environment variable is not valid UTF-8")
        })?);
        let secret = copy_to_locked_secret(text.as_bytes());
        return Ok(PreloadedCredential::EnvVar(secret));
    }

    if let Some(path) = args.key_file.as_deref() {
        let bytes = read_key_file(path)?;
        return Ok(PreloadedCredential::FileOrStdin {
            bytes,
            from_file_or_stdin: true,
        });
    }

    if args.key_stdin {
        let stdin = command_io::stdin_if_connected()?;
        let bytes = read_capped_bytes(&mut stdin.lock())?;
        return Ok(PreloadedCredential::FileOrStdin {
            bytes,
            from_file_or_stdin: true,
        });
    }

    if args.prompt_key {
        return Ok(PreloadedCredential::Prompt);
    }

    Ok(PreloadedCredential::Unspecified)
}

pub(super) fn resolve_passphrase(
    cred: PreloadedCredential,
    confirm_on_prompt: bool,
    missing_interactive_behavior: MissingBehavior,
) -> Result<SecretBytes, EntroxError> {
    match cred {
        PreloadedCredential::InlinePassword(secret) | PreloadedCredential::EnvVar(secret) => {
            Ok(secret)
        }
        PreloadedCredential::FileOrStdin {
            mut bytes,
            from_file_or_stdin,
        } => {
            let trimmed = if from_file_or_stdin {
                strip_single_trailing_newline(&bytes)
            } else {
                &bytes[..]
            };
            let secret = copy_to_locked_secret(trimmed);
            bytes.zeroize();
            Ok(secret)
        }
        PreloadedCredential::Prompt => prompt_passphrase(confirm_on_prompt),
        PreloadedCredential::Unspecified => {
            if !io::stdin().is_terminal() {
                return Err(missing_interactive_behavior.into_error());
            }
            prompt_passphrase(confirm_on_prompt)
        }
    }
}

pub(super) fn resolve_raw_key_32(
    cred: PreloadedCredential,
    missing_interactive_behavior: MissingBehavior,
) -> Result<SecretBytes, EntroxError> {
    match cred {
        PreloadedCredential::InlinePassword(_) => Err(EntroxError::Usage(
            "cannot supply raw 32-byte key via --password; use --key-file, --key-stdin, --key-env, or --prompt-key",
        )),
        PreloadedCredential::EnvVar(secret) => {
            let key = parse_raw_key_bytes(secret.expose(), false)?;
            Ok(key)
        }
        PreloadedCredential::FileOrStdin { mut bytes, .. } => {
            let res = parse_raw_key_bytes(&bytes, true);
            bytes.zeroize();
            res
        }
        PreloadedCredential::Prompt => prompt_raw_key(),
        PreloadedCredential::Unspecified => {
            if !io::stdin().is_terminal() {
                return Err(missing_interactive_behavior.into_error());
            }
            prompt_raw_key()
        }
    }
}

pub(super) fn resolve_fernet_key(
    cred: PreloadedCredential,
    missing_interactive_behavior: MissingBehavior,
) -> Result<SecretBytes, EntroxError> {
    let raw_secret = resolve_raw_credential_text(cred, missing_interactive_behavior)?;
    let text = std::str::from_utf8(raw_secret.expose())
        .map_err(|_| EntroxError::Usage("fernet key must be valid UTF-8"))?;
    let key = entrox_core::crypto::fernet::parse_key(text)?;
    hardening::lock_secret(&key);
    Ok(key)
}

fn resolve_raw_credential_text(
    cred: PreloadedCredential,
    missing_interactive_behavior: MissingBehavior,
) -> Result<SecretBytes, EntroxError> {
    match cred {
        PreloadedCredential::InlinePassword(_) => Err(EntroxError::Usage(
            "cannot supply symmetric key via --password; use --key-file, --key-stdin, --key-env, or --prompt-key",
        )),
        PreloadedCredential::EnvVar(secret) => Ok(secret),
        PreloadedCredential::FileOrStdin { mut bytes, .. } => {
            let trimmed = strip_single_trailing_newline(&bytes);
            let out = copy_to_locked_secret(trimmed);
            bytes.zeroize();
            Ok(out)
        }
        PreloadedCredential::Prompt => {
            let first = rpassword::prompt_password("Key: ")
                .map_err(|_| EntroxError::Io(io::Error::other("failed reading key prompt")))?;
            let out = copy_to_locked_secret(first.as_bytes());
            let mut z = first;
            z.zeroize();
            Ok(out)
        }
        PreloadedCredential::Unspecified => {
            if !io::stdin().is_terminal() {
                return Err(missing_interactive_behavior.into_error());
            }
            let first = rpassword::prompt_password("Key: ")
                .map_err(|_| EntroxError::Io(io::Error::other("failed reading key prompt")))?;
            let out = copy_to_locked_secret(first.as_bytes());
            let mut z = first;
            z.zeroize();
            Ok(out)
        }
    }
}

pub(super) fn resolve_age_identities(
    cred: PreloadedCredential,
) -> Result<Vec<AgeIdentity>, EntroxError> {
    match cred {
        PreloadedCredential::InlinePassword(_) => Err(EntroxError::Usage(
            "passphrase provided via --password for key-based age file; use --key-file or pass a passphrase-protected file",
        )),
        PreloadedCredential::EnvVar(secret) => parse_identities_reader(secret.expose()),
        PreloadedCredential::FileOrStdin { mut bytes, .. } => {
            let res = parse_identities_reader(&bytes[..]);
            bytes.zeroize();
            res
        }
        PreloadedCredential::Prompt => {
            let prompt = Zeroizing::new(
                rpassword::prompt_password("Enter age secret key (AGE-SECRET-KEY-1...): ")
                    .map_err(EntroxError::Io)?,
            );
            parse_identities_reader(prompt.trim().as_bytes())
        }
        PreloadedCredential::Unspecified => {
            if !io::stdin().is_terminal() {
                return Err(EntroxError::CredentialsRequired);
            }
            let prompt = Zeroizing::new(
                rpassword::prompt_password("Enter age secret key (AGE-SECRET-KEY-1...): ")
                    .map_err(EntroxError::Io)?,
            );
            parse_identities_reader(prompt.trim().as_bytes())
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum MissingBehavior {
    EncryptUsage,
    DecryptCredentialsRequired,
}

impl MissingBehavior {
    fn into_error(self) -> EntroxError {
        match self {
            Self::EncryptUsage => {
                EntroxError::Usage("no recipient or credential source supplied for encryption")
            }
            Self::DecryptCredentialsRequired => EntroxError::CredentialsRequired,
        }
    }
}

fn prompt_passphrase(confirm: bool) -> Result<SecretBytes, EntroxError> {
    let first =
        Zeroizing::new(rpassword::prompt_password("Enter passphrase: ").map_err(EntroxError::Io)?);
    if confirm {
        let second = Zeroizing::new(
            rpassword::prompt_password("Confirm passphrase: ").map_err(EntroxError::Io)?,
        );
        if first.as_bytes() != second.as_bytes() {
            return Err(EntroxError::Usage("passphrases do not match"));
        }
    }
    Ok(copy_to_locked_secret(first.as_bytes()))
}

fn prompt_raw_key() -> Result<SecretBytes, EntroxError> {
    let hex = Zeroizing::new(
        rpassword::prompt_password("Enter 32-byte key (64 hex characters): ")
            .map_err(EntroxError::Io)?,
    );
    parse_raw_key_bytes(hex.as_bytes(), false)
}

fn read_key_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, EntroxError> {
    let mut file = command_io::open_regular_file(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = file.metadata() {
            if (meta.permissions().mode() & 0o077) != 0 {
                tty::diagnostic(
                    "warning: key file permissions allow group or other access; restrict with chmod 600",
                );
            }
        }
    }
    read_capped_bytes(&mut file)
}

fn read_capped_bytes(input: &mut impl Read) -> Result<Zeroizing<Vec<u8>>, EntroxError> {
    let mut out = Zeroizing::new(Vec::new());
    let mut buf = Zeroizing::new([0u8; 4096]);
    loop {
        let to_read = buf.len().min(MAX_CREDENTIAL_BYTES - out.len() + 1);
        match input.read(&mut buf[..to_read]) {
            Ok(0) => return Ok(out),
            Ok(n) => {
                let needed = out.len() + n;
                if needed > MAX_CREDENTIAL_BYTES {
                    return Err(EntroxError::Usage("credential input exceeds 16 MiB limit"));
                }
                if needed > out.capacity() {
                    // Grow without reallocating a buffer that already contains credential bytes.
                    let capacity = needed.max(out.capacity() * 2).min(MAX_CREDENTIAL_BYTES);
                    let mut expanded = Zeroizing::new(Vec::with_capacity(capacity));
                    expanded.extend_from_slice(&out);
                    out = expanded;
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(EntroxError::Io(err)),
        }
    }
}

fn parse_raw_key_bytes(raw: &[u8], allow_binary_32: bool) -> Result<SecretBytes, EntroxError> {
    if allow_binary_32 && raw.len() == 32 {
        return Ok(copy_to_locked_secret(raw));
    }
    let trimmed = strip_single_trailing_newline(raw);
    if trimmed.len() == 64 && trimmed.iter().all(u8::is_ascii_hexdigit) {
        let mut decoded = SecretBytes::with_len(32);
        let (pairs, _) = trimmed.as_chunks::<2>();
        for (dst, pair) in decoded.expose_mut().iter_mut().zip(pairs) {
            let s = std::str::from_utf8(pair).expect("ASCII hex");
            *dst = u8::from_str_radix(s, 16).expect("valid hex byte");
        }
        hardening::lock_secret(&decoded);
        return Ok(decoded);
    }
    Err(EntroxError::Usage(
        "raw ENTX key must be exactly 32 binary bytes or 64 hexadecimal characters",
    ))
}

fn strip_single_trailing_newline(bytes: &[u8]) -> &[u8] {
    if let Some(stripped) = bytes.strip_suffix(b"\r\n") {
        stripped
    } else if let Some(stripped) = bytes.strip_suffix(b"\n") {
        stripped
    } else {
        bytes
    }
}

fn copy_to_locked_secret(bytes: &[u8]) -> SecretBytes {
    let mut secret = SecretBytes::with_len(bytes.len());
    secret.expose_mut().copy_from_slice(bytes);
    hardening::lock_secret(&secret);
    secret
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capped_credential_reads_preserve_bytes_across_buffer_growth() {
        let expected = vec![b'a'; 9000];
        let actual = read_capped_bytes(&mut expected.as_slice()).unwrap();
        assert_eq!(&*actual, &expected);
    }
}
