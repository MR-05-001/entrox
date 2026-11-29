use std::fs::File;
use std::io::{self, ErrorKind, IsTerminal, Read, Write};
#[cfg(windows)]
use std::os::windows::io::{AsRawHandle, RawHandle};
use std::path::Path;

use entrox_core::{error::Guardrail, EntroxError};

use crate::{cli::IoArgs, file_output};

pub(super) fn is_stdio(path: &Path) -> bool {
    path.as_os_str() == "-"
}

pub(super) fn stdin_if_connected() -> io::Result<io::Stdin> {
    let stdin = io::stdin();
    #[cfg(windows)]
    require_handle(stdin.as_raw_handle())?;
    #[cfg(unix)]
    require_unix_fd(&stdin)?;
    Ok(stdin)
}

pub(super) fn open_regular_file(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    file_output::require_file_spelling(path).map_err(|_| non_regular_input())?;
    require_regular_input(std::fs::metadata(path)?)?;
    let file = open_named_input(path)?;
    #[cfg(windows)]
    require_windows_disk_file(&file)?;
    require_regular_input(file.metadata()?)?;
    #[cfg(unix)]
    clear_nonblocking(&file)?;
    Ok(file)
}

pub(super) fn stdout() -> io::Result<io::Stdout> {
    let stdout = io::stdout();
    #[cfg(windows)]
    require_handle(stdout.as_raw_handle())?;
    #[cfg(unix)]
    require_unix_fd(&stdout)?;
    Ok(stdout)
}

#[cfg(unix)]
fn require_unix_fd(fd: &impl std::os::fd::AsFd) -> io::Result<()> {
    rustix::fs::fstat(fd).map_err(|err| {
        if err == rustix::io::Errno::BADF {
            io::Error::from(ErrorKind::NotConnected)
        } else {
            io::Error::from(err)
        }
    })?;
    Ok(())
}

#[cfg(windows)]
fn require_handle(handle: RawHandle) -> io::Result<()> {
    // A detached process can have a null or invalid standard handle.
    if handle.is_null() || handle.addr() == usize::MAX {
        return Err(io::Error::from(ErrorKind::NotConnected));
    }
    Ok(())
}

#[cfg(windows)]
fn require_windows_disk_file(file: &File) -> io::Result<()> {
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_DISK};

    // SAFETY: `file` holds a live OS file handle.
    let ftype = unsafe { GetFileType(file.as_raw_handle() as HANDLE) };
    if ftype != FILE_TYPE_DISK {
        return Err(non_regular_input());
    }
    Ok(())
}

pub(super) fn read<T>(
    path: &Path,
    read: impl FnOnce(&mut dyn Read) -> io::Result<T>,
) -> io::Result<T> {
    let file = open_input(path)?;
    with_reader(file.as_ref(), read)
}

pub(super) fn open_input(path: &Path) -> io::Result<Option<File>> {
    if is_stdio(path) {
        return Ok(None);
    }
    Ok(Some(open_regular_file(path)?))
}

fn non_regular_input() -> io::Error {
    io::Error::new(ErrorKind::InvalidInput, "input must be a regular file")
}

fn require_regular_input(metadata: std::fs::Metadata) -> io::Result<()> {
    if !metadata.is_file() {
        return Err(non_regular_input());
    }
    Ok(())
}

#[cfg(unix)]
fn open_named_input(path: &Path) -> io::Result<File> {
    use rustix::fs::{self, Mode, OFlags};

    // If the name changes between metadata and open, opening a FIFO or TTY must not block or attach a ctty.
    let fd = fs::open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY,
        Mode::empty(),
    )?;
    Ok(File::from(fd))
}

#[cfg(unix)]
fn clear_nonblocking(file: &File) -> io::Result<()> {
    use rustix::fs::{self, OFlags};

    let flags = fs::fcntl_getfl(file)?;
    if flags.contains(OFlags::NONBLOCK) {
        fs::fcntl_setfl(file, flags - OFlags::NONBLOCK)?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn open_named_input(path: &Path) -> io::Result<File> {
    File::open(path)
}

fn with_reader<T>(
    input: Option<&File>,
    read: impl FnOnce(&mut dyn Read) -> io::Result<T>,
) -> io::Result<T> {
    match input {
        Some(mut file) => read(&mut file),
        None => {
            let stdin = stdin_if_connected()?;
            read(&mut stdin.lock())
        }
    }
}

struct CappedInput<R> {
    input: io::Take<R>,
    over_limit: bool,
}

impl<R: Read> CappedInput<R> {
    fn new(input: R, limit: u64) -> Self {
        Self {
            input: input.take(limit),
            over_limit: false,
        }
    }
}

impl<R: Read> Read for CappedInput<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        loop {
            if self.input.limit() != 0 {
                match self.input.read(buffer) {
                    Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                    result => return result,
                }
            }
            if self.over_limit {
                return Err(io::Error::new(
                    ErrorKind::FileTooLarge,
                    Guardrail::SourceInput,
                ));
            }
            // Probe without exposing an over-budget byte to the transform.
            match self.input.get_mut().read(&mut [0]) {
                Ok(0) => return Ok(0),
                Ok(_) => {
                    self.over_limit = true;
                    return Err(io::Error::new(
                        ErrorKind::FileTooLarge,
                        Guardrail::SourceInput,
                    ));
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
    }
}

pub(super) fn transform(
    args: &IoArgs,
    raw_output: bool,
    max_input_bytes: Option<u64>,
    transform: impl FnOnce(&mut dyn Read, &mut dyn Write) -> io::Result<()>,
) -> Result<(), EntroxError> {
    let stdout = if is_stdio(&args.output) {
        let stdout = stdout()?;
        if raw_output && !args.force && stdout.is_terminal() {
            return Err(EntroxError::RawTerminalOutput);
        }
        Some(stdout)
    } else {
        None
    };
    let input = open_input(&args.input)?;
    let write_output = |output: &mut dyn Write| {
        with_reader(input.as_ref(), |reader| match max_input_bytes {
            Some(limit) => transform(&mut CappedInput::new(reader, limit), output),
            None => transform(reader, output),
        })
    };

    let result = if let Some(stdout) = stdout {
        let mut stdout = stdout.lock();
        write_output(&mut stdout)?;
        stdout.flush()
    } else {
        file_output::publish(&args.output, input.as_ref(), args.force, |staged| {
            write_output(staged)
        })
    };
    result.map_err(EntroxError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_literal_dash_selects_stdio() {
        assert!(is_stdio(Path::new("-")));
        for named in ["-/.", "-/", "./-", "--", ""] {
            assert!(!is_stdio(Path::new(named)));
        }
        #[cfg(windows)]
        assert!(!is_stdio(Path::new("-\\")));
    }

    #[cfg(windows)]
    #[test]
    fn rejects_missing_windows_std_handles() {
        for handle in [
            std::ptr::null_mut(),
            std::ptr::without_provenance_mut(usize::MAX),
        ] {
            assert_eq!(
                require_handle(handle).unwrap_err().kind(),
                ErrorKind::NotConnected
            );
        }
    }

    #[test]
    fn capped_input_retries_interrupted_reads_and_eof_probes() {
        struct Interrupted<'a> {
            bytes: &'a [u8],
            calls: usize,
        }

        impl Read for Interrupted<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                self.calls += 1;
                if self.calls % 2 == 1 {
                    return Err(io::Error::from(ErrorKind::Interrupted));
                }
                let count = buffer.len().min(2);
                self.bytes.read(&mut buffer[..count])
            }
        }

        let mut exact = CappedInput::new(
            Interrupted {
                bytes: b"abc",
                calls: 0,
            },
            3,
        );
        let mut out = Vec::new();
        exact.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"abc");

        let mut over = CappedInput::new(
            Interrupted {
                bytes: b"abcd",
                calls: 0,
            },
            3,
        );
        let mut out = Vec::new();
        let error = over.read_to_end(&mut out).unwrap_err();
        assert!(matches!(
            EntroxError::from(error),
            EntroxError::Guardrail(Guardrail::SourceInput)
        ));
    }
}
