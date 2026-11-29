use std::error::Error;
use std::fmt;
use std::io;

use serde::Serialize;

/// A resource guardrail that can cross a `Read` or `Write` boundary inside an I/O error.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Guardrail {
    Decompression,
    SourceInput,
    ReverseInput,
    Base58Bytes,
    KdfLimit,
    MemoryBudget,
    ExpansionBudget,
}

impl fmt::Display for Guardrail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Decompression => "decompression budget exceeded",
            Self::SourceInput => "source input byte budget exceeded",
            Self::ReverseInput => "reverse input budget exceeded (16 MiB maximum)",
            Self::Base58Bytes => {
                "Base58 byte budget exceeded (4096 raw bytes or 5653 encoded characters maximum)"
            }
            Self::KdfLimit => "KDF resource limit exceeded",
            Self::MemoryBudget => "analysis memory budget exceeded",
            Self::ExpansionBudget => "analysis expansion budget exceeded",
        })
    }
}

impl Error for Guardrail {}

/// Errors reported at the command boundary. Display never exposes an upstream I/O message.
#[derive(Debug)]
#[non_exhaustive]
pub enum EntroxError {
    /// An application-owned usage diagnostic, not a value copied from the input.
    Usage(&'static str),
    Io(io::Error),
    RawTerminalOutput,
    AuthenticationFailed,
    Inconclusive(&'static str),
    CredentialsRequired,
    Guardrail(Guardrail),
    Timeout,
    VerifyMismatch,
}

impl EntroxError {
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Io(_) | Self::RawTerminalOutput => 1,
            Self::Usage(_) => 2,
            Self::AuthenticationFailed => 3,
            Self::Inconclusive(_) => 4,
            Self::CredentialsRequired => 5,
            Self::Guardrail(_) => 6,
            Self::Timeout => 7,
            Self::VerifyMismatch => 8,
        }
    }
}

impl From<io::Error> for EntroxError {
    fn from(error: io::Error) -> Self {
        if let Some(guardrail) = error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<Guardrail>())
        {
            Self::Guardrail(*guardrail)
        } else {
            Self::Io(error)
        }
    }
}

impl fmt::Display for EntroxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(message) => f.write_str(message),
            Self::Io(error) => write!(f, "operation failed ({:?})", error.kind()),
            Self::RawTerminalOutput => {
                f.write_str("refusing raw output to a terminal; use --output or --force")
            }
            Self::AuthenticationFailed => f.write_str("decryption or authentication failed"),
            Self::Inconclusive(message) => f.write_str(message),
            Self::CredentialsRequired => f.write_str("credentials required for encrypted input"),
            Self::Guardrail(guardrail) => fmt::Display::fmt(guardrail, f),
            Self::Timeout => f.write_str("analysis timed out before reaching a solution"),
            Self::VerifyMismatch => f.write_str("digest mismatch"),
        }
    }
}

impl Error for EntroxError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_typed_errors_to_existing_exit_codes() {
        assert_eq!(EntroxError::Usage("invalid arguments").exit_code(), 2);
        assert_eq!(EntroxError::RawTerminalOutput.exit_code(), 1);
        assert_eq!(EntroxError::AuthenticationFailed.exit_code(), 3);
        assert_eq!(EntroxError::Inconclusive("ambiguous").exit_code(), 4);
        assert_eq!(EntroxError::CredentialsRequired.exit_code(), 5);
        assert_eq!(EntroxError::Timeout.exit_code(), 7);
        assert_eq!(EntroxError::VerifyMismatch.exit_code(), 8);
        for (kind, expected) in [
            (io::ErrorKind::FileTooLarge, Guardrail::Decompression),
            (io::ErrorKind::FileTooLarge, Guardrail::SourceInput),
            (io::ErrorKind::OutOfMemory, Guardrail::ReverseInput),
            (io::ErrorKind::FileTooLarge, Guardrail::Base58Bytes),
            (io::ErrorKind::OutOfMemory, Guardrail::KdfLimit),
            (io::ErrorKind::OutOfMemory, Guardrail::MemoryBudget),
            (io::ErrorKind::FileTooLarge, Guardrail::ExpansionBudget),
        ] {
            let error = EntroxError::from(io::Error::new(kind, expected));
            assert_eq!(error.exit_code(), 6);
            assert_eq!(error.to_string(), expected.to_string());
            assert!(matches!(error, EntroxError::Guardrail(actual) if actual == expected));
        }
    }

    #[test]
    fn ordinary_io_errors_do_not_become_guardrails_or_disclose_the_cause() {
        for kind in [
            io::ErrorKind::FileTooLarge,
            io::ErrorKind::OutOfMemory,
            io::ErrorKind::BrokenPipe,
        ] {
            let error = EntroxError::from(io::Error::new(kind, "private path \x1b]52;payload"));
            assert_eq!(error.exit_code(), 1);
            assert_eq!(error.to_string(), format!("operation failed ({kind:?})"));
            assert!(error.source().is_some());
        }
    }
}
