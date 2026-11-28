use std::io::{self, Read, Write};

use crate::{
    ascii85_codec, base32_codec, base58_codec, base64_codec, binary_codec, classical, compression,
    decimal_codec,
    hashing::Algorithm,
    hex_codec, html_codec, morse_codec,
    registry::Operation,
    spec::OperationSpec,
    text_codec::{self, ByteOrder, Format},
    url_codec, EntroxError,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord)]
pub enum Direction {
    Encode,
    Decode,
    Compress,
    Decompress,
    Hash,
}

impl Direction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Encode => "encode",
            Self::Decode => "decode",
            Self::Compress => "compress",
            Self::Decompress => "decompress",
            Self::Hash => "hash",
        }
    }

    fn unsupported(self) -> EntroxError {
        EntroxError::Usage(match self {
            Self::Encode | Self::Decode => "unknown encoding or classical operation; see list",
            Self::Compress | Self::Decompress => "unknown compression format; see list",
            Self::Hash => "unknown hash algorithm; see list",
        })
    }
}

/// Validate a manual operation before opening its input or output.
pub trait ManualOperation: Send + Sync {
    fn spec(&self) -> &'static OperationSpec;
    fn prepare(
        &self,
        direction: Direction,
        parameter: Option<&str>,
    ) -> Result<Execution, EntroxError>;
}

impl ManualOperation for Operation {
    fn spec(&self) -> &'static OperationSpec {
        (*self).spec()
    }

    fn prepare(
        &self,
        direction: Direction,
        parameter: Option<&str>,
    ) -> Result<Execution, EntroxError> {
        if !matches!(self, Self::Caesar | Self::Xor) && parameter.is_some() {
            return Err(EntroxError::Usage(
                "operation does not accept a parameter; see explain",
            ));
        }
        if !self
            .spec()
            .directions
            .iter()
            .any(|spec| spec.name == direction.as_str())
        {
            return Err(direction.unsupported());
        }
        let parameter = match self {
            Self::Caesar => parameter
                .and_then(|value| value.strip_prefix("shift="))
                .and_then(decimal_byte)
                .filter(|&shift| shift < 26)
                .ok_or(EntroxError::Usage(
                    "caesar requires -p shift=N with N from 0 to 25",
                ))?,
            Self::Xor => parameter
                .and_then(|value| value.strip_prefix("key="))
                .and_then(xor_byte)
                .ok_or(EntroxError::Usage(
                    "xor requires -p key=N (0 to 255 or 0xNN)",
                ))?,
            _ => 0,
        };
        Ok(Execution {
            operation: *self,
            direction,
            parameter,
        })
    }
}

/// A validated direction and parameters for a registered manual operation.
/// Base58 and reverse still buffer internally under their own input limits.
pub struct Execution {
    operation: Operation,
    direction: Direction,
    parameter: u8,
}

impl Execution {
    pub fn for_name(
        name: &str,
        direction: Direction,
        parameter: Option<&str>,
    ) -> Result<Self, EntroxError> {
        Operation::by_name(name)
            .ok_or_else(|| direction.unsupported())?
            .prepare(direction, parameter)
    }

    pub const fn operation(&self) -> Operation {
        self.operation
    }

    /// Only output with a controlled alphabet bypasses the raw-terminal guard.
    pub const fn writes_raw_bytes(&self) -> bool {
        use Operation::*;

        match self.direction {
            Direction::Hash => false,
            Direction::Encode => !matches!(
                self.operation,
                Ascii85
                    | Base32
                    | Base32Hex
                    | Base58
                    | Base64
                    | Base64Url
                    | Binary
                    | Decimal
                    | Hex
                    | Morse
                    | Url
            ),
            Direction::Decode | Direction::Compress | Direction::Decompress => true,
        }
    }

    pub fn run(
        &self,
        input: impl Read,
        mut output: impl Write,
        max_expanded_bytes: u64,
    ) -> io::Result<()> {
        use Operation::*;

        macro_rules! codec {
            ($module:ident $(, $parameter:expr)*) => {
                if self.direction == Direction::Encode {
                    $module::encode($($parameter,)* input, output)
                } else {
                    $module::decode($($parameter,)* input, output)
                }
            };
        }

        match self.operation {
            Ascii => codec!(text_codec, Format::Ascii),
            Ascii85 => codec!(ascii85_codec),
            Atbash => classical::apply(classical::Transform::Atbash, input, output),
            Base32 => codec!(base32_codec, base32_codec::Variant::Standard),
            Base32Hex => codec!(base32_codec, base32_codec::Variant::ExtendedHex),
            Base58 => codec!(base58_codec),
            Base64 => codec!(base64_codec, base64_codec::Variant::Standard),
            Base64Url => codec!(base64_codec, base64_codec::Variant::UrlSafe),
            Binary => codec!(binary_codec),
            Caesar => {
                let shift = self.parameter as i8;
                let shift = if self.direction == Direction::Encode {
                    shift
                } else {
                    -shift
                };
                classical::apply(classical::Transform::Caesar(shift), input, output)
            }
            Decimal => codec!(decimal_codec),
            Deflate | Gzip | Zlib => {
                let format = match self.operation {
                    Deflate => compression::Format::Deflate,
                    Gzip => compression::Format::Gzip,
                    Zlib => compression::Format::Zlib,
                    _ => unreachable!(),
                };
                if self.direction == Direction::Compress {
                    compression::compress(format, input, output)
                } else {
                    compression::decompress(format, input, output, max_expanded_bytes)
                }
            }
            Hex => codec!(hex_codec),
            Html => codec!(html_codec),
            Morse => codec!(morse_codec),
            Reverse => classical::reverse(input, output),
            Rot13 => classical::apply(classical::Transform::Rot13, input, output),
            Rot18 => classical::apply(classical::Transform::Rot18, input, output),
            Rot47 => classical::apply(classical::Transform::Rot47, input, output),
            Rot5 => classical::apply(classical::Transform::Rot5, input, output),
            Url => codec!(url_codec),
            Utf16Be => codec!(text_codec, Format::Utf16(ByteOrder::Big)),
            Utf16Le => codec!(text_codec, Format::Utf16(ByteOrder::Little)),
            Utf32Be => codec!(text_codec, Format::Utf32(ByteOrder::Big)),
            Utf32Le => codec!(text_codec, Format::Utf32(ByteOrder::Little)),
            Utf8 => codec!(text_codec, Format::Utf8),
            Xor => classical::apply(classical::Transform::Xor(self.parameter), input, output),
            Age | Entx => {
                unreachable!("envelope operations require encrypt or decrypt dispatch")
            }
            Blake3 | Crc32 | Md5 | Sha256 | Sha512 => {
                let digest = Algorithm::from_operation(self.operation)
                    .expect("registered hash")
                    .digest(input)?;
                writeln!(output, "{digest}")
            }
        }
    }
}

fn decimal_byte(value: &str) -> Option<u8> {
    if value.as_bytes().iter().all(u8::is_ascii_digit) {
        value.parse().ok()
    } else {
        None
    }
}

fn xor_byte(value: &str) -> Option<u8> {
    match value.strip_prefix("0x") {
        Some(hex) if hex.len() == 2 && hex.as_bytes().iter().all(u8::is_ascii_hexdigit) => {
            u8::from_str_radix(hex, 16).ok()
        }
        Some(_) => None,
        None => decimal_byte(value),
    }
}
