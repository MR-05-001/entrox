use std::io::{self, ErrorKind, Read};

pub(crate) struct RetryReader<R>(pub(crate) R);

impl<R: Read> Read for RetryReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        read_chunk(&mut self.0, buffer)
    }
}

pub(crate) fn read_chunk(input: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    loop {
        match input.read(buffer) {
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}
