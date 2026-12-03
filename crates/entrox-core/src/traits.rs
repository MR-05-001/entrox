use std::io::{self, Read, Write};
use zeroize::{Zeroize, Zeroizing};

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
        let expects_param = matches!(
            self,
            Self::Affine
                | Self::Beaufort
                | Self::Bitrotate
                | Self::Caesar
                | Self::Railfence
                | Self::RepeatingXor
                | Self::Substitution
                | Self::Vigenere
                | Self::Xor
        );
        if !expects_param && parameter.is_some() {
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
            Self::Caesar => OperationParam::Byte(
                parameter
                    .and_then(|value| value.strip_prefix("shift="))
                    .and_then(decimal_byte)
                    .filter(|&shift| shift < 26)
                    .ok_or(EntroxError::Usage(
                        "caesar requires -p shift=N with N from 0 to 25",
                    ))?,
            ),
            Self::Xor => OperationParam::Byte(
                parameter
                    .and_then(|value| value.strip_prefix("key="))
                    .and_then(xor_byte)
                    .ok_or(EntroxError::Usage(
                        "xor requires -p key=N (0 to 255 or 0xNN)",
                    ))?,
            ),
            Self::RepeatingXor => OperationParam::Bytes(
                parameter
                    .and_then(|value| value.strip_prefix("key="))
                    .and_then(repeating_xor_key)
                    .ok_or(EntroxError::Usage(
                        "repeating-xor requires -p key=VALUE (1 to 256 bytes or hex:HEXBYTES)",
                    ))?,
            ),
            Self::Vigenere => OperationParam::Bytes(
                parameter
                    .and_then(|value| value.strip_prefix("key="))
                    .and_then(letter_key)
                    .ok_or(EntroxError::Usage(
                        "vigenere requires -p key=LETTERS (1 to 256 ASCII letters)",
                    ))?,
            ),
            Self::Beaufort => OperationParam::Bytes(
                parameter
                    .and_then(|value| value.strip_prefix("key="))
                    .and_then(letter_key)
                    .ok_or(EntroxError::Usage(
                        "beaufort requires -p key=LETTERS (1 to 256 ASCII letters)",
                    ))?,
            ),
            Self::Affine => {
                let (a, b) = parameter
                    .and_then(|value| value.strip_prefix("key="))
                    .and_then(affine_key)
                    .ok_or(EntroxError::Usage(
                        "affine requires -p key=A,B with A coprime to 26 and B from 0 to 25",
                    ))?;
                OperationParam::Affine { a, b }
            }
            Self::Railfence => OperationParam::Byte(
                parameter
                    .and_then(|value| value.strip_prefix("rails="))
                    .and_then(decimal_byte)
                    .filter(|&r| (2..=classical::MAX_RAILFENCE_RAILS).contains(&r))
                    .ok_or(EntroxError::Usage(
                        "railfence requires -p rails=N with N from 2 to 64",
                    ))?,
            ),
            Self::Bitrotate => OperationParam::Byte(
                parameter
                    .and_then(|value| value.strip_prefix("bits="))
                    .and_then(decimal_byte)
                    .filter(|&bits| (1..=7).contains(&bits))
                    .ok_or(EntroxError::Usage(
                        "bitrotate requires -p bits=N with N from 1 to 7",
                    ))?,
            ),
            Self::Substitution => OperationParam::Substitution(
                parameter
                    .and_then(|value| value.strip_prefix("key="))
                    .and_then(substitution_key)
                    .ok_or(EntroxError::Usage(
                        "substitution requires -p key=26_UNIQUE_LETTERS",
                    ))?,
            ),
            _ => OperationParam::None,
        };
        Ok(Execution {
            operation: *self,
            direction,
            parameter,
        })
    }
}

enum OperationParam {
    None,
    Byte(u8),
    Bytes(Zeroizing<Vec<u8>>),
    Affine { a: u8, b: u8 },
    Substitution([u8; 26]),
}

impl Drop for OperationParam {
    fn drop(&mut self) {
        match self {
            Self::Byte(value) => value.zeroize(),
            Self::Affine { a, b } => {
                a.zeroize();
                b.zeroize();
            }
            Self::Substitution(key) => key.zeroize(),
            Self::None | Self::Bytes(_) => {}
        }
    }
}

/// A validated direction and parameters for a registered manual operation.
/// Base58 and reverse still buffer internally under their own input limits.
pub struct Execution {
    operation: Operation,
    direction: Direction,
    parameter: OperationParam,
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
            Affine => {
                let OperationParam::Affine { a, b } = self.parameter else {
                    unreachable!("validated affine params")
                };
                classical::apply(
                    classical::Transform::Affine {
                        a,
                        b,
                        decode: self.direction == Direction::Decode,
                    },
                    input,
                    output,
                )
            }
            Ascii => codec!(text_codec, Format::Ascii),
            Ascii85 => codec!(ascii85_codec),
            Atbash => classical::apply(classical::Transform::Atbash, input, output),
            Base32 => codec!(base32_codec, base32_codec::Variant::Standard),
            Base32Hex => codec!(base32_codec, base32_codec::Variant::ExtendedHex),
            Base58 => codec!(base58_codec),
            Base64 => codec!(base64_codec, base64_codec::Variant::Standard),
            Base64Url => codec!(base64_codec, base64_codec::Variant::UrlSafe),
            Beaufort => {
                let OperationParam::Bytes(key) = &self.parameter else {
                    unreachable!("validated beaufort key")
                };
                classical::apply_keyed_stream(
                    classical::StreamCipherKind::Beaufort,
                    key,
                    input,
                    output,
                )
            }
            Binary => codec!(binary_codec),
            Bitrotate => {
                let OperationParam::Byte(bits) = self.parameter else {
                    unreachable!("validated bits param")
                };
                let delta = if self.direction == Direction::Encode {
                    bits as i8
                } else {
                    -(bits as i8)
                };
                classical::apply(classical::Transform::BitRotate(delta), input, output)
            }
            Caesar => {
                let OperationParam::Byte(param) = self.parameter else {
                    unreachable!("validated caesar shift")
                };
                let shift = param as i8;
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
            Railfence => {
                let OperationParam::Byte(rails) = self.parameter else {
                    unreachable!("validated rails param")
                };
                classical::railfence(rails, self.direction == Direction::Decode, input, output)
            }
            RepeatingXor => {
                let OperationParam::Bytes(key) = &self.parameter else {
                    unreachable!("validated repeating-xor key")
                };
                classical::apply_keyed_stream(
                    classical::StreamCipherKind::RepeatingXor,
                    key,
                    input,
                    output,
                )
            }
            Reverse => classical::reverse(input, output),
            Rot13 => classical::apply(classical::Transform::Rot13, input, output),
            Rot18 => classical::apply(classical::Transform::Rot18, input, output),
            Rot47 => classical::apply(classical::Transform::Rot47, input, output),
            Rot5 => classical::apply(classical::Transform::Rot5, input, output),
            Substitution => {
                let OperationParam::Substitution(table) = &self.parameter else {
                    unreachable!("validated substitution key")
                };
                classical::apply_substitution(
                    table,
                    self.direction == Direction::Decode,
                    input,
                    output,
                )
            }
            Url => codec!(url_codec),
            Utf16Be => codec!(text_codec, Format::Utf16(ByteOrder::Big)),
            Utf16Le => codec!(text_codec, Format::Utf16(ByteOrder::Little)),
            Utf32Be => codec!(text_codec, Format::Utf32(ByteOrder::Big)),
            Utf32Le => codec!(text_codec, Format::Utf32(ByteOrder::Little)),
            Utf8 => codec!(text_codec, Format::Utf8),
            Vigenere => {
                let OperationParam::Bytes(key) = &self.parameter else {
                    unreachable!("validated vigenere key")
                };
                classical::apply_keyed_stream(
                    classical::StreamCipherKind::Vigenere {
                        decode: self.direction == Direction::Decode,
                    },
                    key,
                    input,
                    output,
                )
            }
            Xor => {
                let OperationParam::Byte(key) = self.parameter else {
                    unreachable!("validated xor key")
                };
                classical::apply(classical::Transform::Xor(key), input, output)
            }
            Age | Entx | Fernet => {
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

fn repeating_xor_key(value: &str) -> Option<Zeroizing<Vec<u8>>> {
    let bytes = if let Some(hex) = value
        .strip_prefix("hex:")
        .or_else(|| value.strip_prefix("0x"))
    {
        if hex.is_empty()
            || !hex.len().is_multiple_of(2)
            || hex.len() / 2 > classical::MAX_KEY_BYTES
            || !hex.as_bytes().iter().all(u8::is_ascii_hexdigit)
        {
            return None;
        }
        hex.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
            .collect::<Option<Vec<u8>>>()?
    } else {
        if value.is_empty() || value.len() > classical::MAX_KEY_BYTES {
            return None;
        }
        value.as_bytes().to_vec()
    };
    Some(Zeroizing::new(bytes))
}

fn letter_key(value: &str) -> Option<Zeroizing<Vec<u8>>> {
    if value.is_empty()
        || value.len() > classical::MAX_KEY_BYTES
        || !value.as_bytes().iter().all(u8::is_ascii_alphabetic)
    {
        return None;
    }
    Some(Zeroizing::new(
        value
            .as_bytes()
            .iter()
            .map(|b| b.to_ascii_uppercase() - b'A')
            .collect(),
    ))
}

fn affine_key(value: &str) -> Option<(u8, u8)> {
    let (a_str, b_str) = value.split_once(',')?;
    let a = decimal_byte(a_str)?;
    let b = decimal_byte(b_str)?;
    classical::affine_inv(a)?;
    if b >= 26 {
        return None;
    }
    Some((a, b))
}

fn substitution_key(value: &str) -> Option<[u8; 26]> {
    let bytes = value.as_bytes();
    if bytes.len() != 26 || !bytes.iter().all(u8::is_ascii_alphabetic) {
        return None;
    }
    let mut table = [0u8; 26];
    let mut seen = [false; 26];
    for (idx, &ch) in bytes.iter().enumerate() {
        let mapped = ch.to_ascii_uppercase() - b'A';
        if seen[usize::from(mapped)] {
            return None;
        }
        seen[usize::from(mapped)] = true;
        table[idx] = mapped;
    }
    Some(table)
}
