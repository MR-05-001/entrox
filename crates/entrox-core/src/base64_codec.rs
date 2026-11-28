use std::io::{self, Read, Write};

use base64::engine::general_purpose::{GeneralPurpose, STANDARD, URL_SAFE_NO_PAD};
use base64::{read::DecoderReader, write::EncoderWriter};

use crate::stream::RetryReader;

#[derive(Clone, Copy)]
pub enum Variant {
    Standard,
    UrlSafe,
}

impl Variant {
    fn engine(self) -> &'static GeneralPurpose {
        match self {
            Self::Standard => &STANDARD,
            Self::UrlSafe => &URL_SAFE_NO_PAD,
        }
    }
}

/// Encode Base64 without line breaks, using padding only for the standard variant.
pub fn encode(variant: Variant, input: impl Read, output: impl Write) -> io::Result<()> {
    let mut input = RetryReader(input);
    let mut encoder = EncoderWriter::new(output, variant.engine());
    io::copy(&mut input, &mut encoder)?;
    encoder.finish()?;
    Ok(())
}

/// Decode canonical Base64 for the selected alphabet and padding policy.
pub fn decode(variant: Variant, input: impl Read, mut output: impl Write) -> io::Result<()> {
    io::copy(&mut decoder(variant, input), &mut output)?;
    Ok(())
}

pub(crate) fn decoder(variant: Variant, input: impl Read) -> impl Read {
    DecoderReader::new(RetryReader(input), variant.engine())
}

#[cfg(test)]
mod tests {
    use base64::Engine;

    use super::*;

    struct Chunked<'a> {
        input: &'a [u8],
        max_read: usize,
    }

    impl Read for Chunked<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let limit = buffer.len().min(self.max_read);
            self.input.read(&mut buffer[..limit])
        }
    }

    #[test]
    fn round_trips_binary_across_read_and_codec_buffer_boundaries() {
        for variant in [Variant::Standard, Variant::UrlSafe] {
            check_boundaries(variant);
        }
    }

    #[test]
    fn retries_interrupted_reads_during_encode_and_decode() {
        struct Interrupted<'a> {
            bytes: &'a [u8],
            calls: usize,
        }

        impl Read for Interrupted<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                self.calls += 1;
                if self.calls % 2 == 1 {
                    return Err(io::Error::from(io::ErrorKind::Interrupted));
                }
                let count = buffer.len().min(3);
                self.bytes.read(&mut buffer[..count])
            }
        }

        let raw = b"interrupted base64 payload!";
        for variant in [Variant::Standard, Variant::UrlSafe] {
            let mut encoded = Vec::new();
            encode(
                variant,
                Interrupted {
                    bytes: raw,
                    calls: 0,
                },
                &mut encoded,
            )
            .unwrap();
            let mut decoded = Vec::new();
            decode(
                variant,
                Interrupted {
                    bytes: &encoded,
                    calls: 0,
                },
                &mut decoded,
            )
            .unwrap();
            assert_eq!(decoded, raw);
        }
    }

    fn check_boundaries(variant: Variant) {
        for size in [0, 1, 2, 3, 1023, 1024, 1025, 65_535, 65_536, 65_537] {
            let original: Vec<_> = (0u8..=255).cycle().take(size).collect();
            for max_read in [1, 7, 8192] {
                let mut encoded = Vec::new();
                encode(
                    variant,
                    Chunked {
                        input: &original,
                        max_read,
                    },
                    &mut encoded,
                )
                .unwrap();
                assert_eq!(encoded, variant.engine().encode(&original).as_bytes());

                let mut decoded = Vec::new();
                decode(
                    variant,
                    Chunked {
                        input: &encoded,
                        max_read,
                    },
                    &mut decoded,
                )
                .unwrap();
                assert_eq!(decoded, original);
            }
        }
    }
}
