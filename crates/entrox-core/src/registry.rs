use crate::spec::{Category, DirectionSpec, OperationSpec, RecipeSpec, SecurityLevel, SolverTier};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Operation {
    Age,
    Ascii,
    Ascii85,
    Atbash,
    Base32,
    Base32Hex,
    Base58,
    Base64,
    Base64Url,
    Binary,
    Blake3,
    Caesar,
    Crc32,
    Decimal,
    Deflate,
    Entx,
    Gzip,
    Hex,
    Html,
    Md5,
    Morse,
    Reverse,
    Rot13,
    Rot18,
    Rot47,
    Rot5,
    Sha256,
    Sha512,
    Url,
    Utf16Be,
    Utf16Le,
    Utf32Be,
    Utf32Le,
    Utf8,
    Xor,
    Zlib,
}

pub const OPERATIONS: &[Operation] = &[
    Operation::Age,
    Operation::Ascii,
    Operation::Ascii85,
    Operation::Atbash,
    Operation::Base32,
    Operation::Base32Hex,
    Operation::Base58,
    Operation::Base64,
    Operation::Base64Url,
    Operation::Binary,
    Operation::Blake3,
    Operation::Caesar,
    Operation::Crc32,
    Operation::Decimal,
    Operation::Deflate,
    Operation::Entx,
    Operation::Gzip,
    Operation::Hex,
    Operation::Html,
    Operation::Md5,
    Operation::Morse,
    Operation::Reverse,
    Operation::Rot13,
    Operation::Rot18,
    Operation::Rot47,
    Operation::Rot5,
    Operation::Sha256,
    Operation::Sha512,
    Operation::Url,
    Operation::Utf16Be,
    Operation::Utf16Le,
    Operation::Utf32Be,
    Operation::Utf32Le,
    Operation::Utf8,
    Operation::Xor,
    Operation::Zlib,
];

const ASCII_DIRECTIONS: &[DirectionSpec] = &codec_directions("bytes", "ASCII text", true);
const ASCII85_DIRECTIONS: &[DirectionSpec] = &codec_directions("bytes", "ASCII85 text", true);
const BASE58_DIRECTIONS: &[DirectionSpec] = &codec_directions("bytes", "Base58 text", false);
const BINARY_DIRECTIONS: &[DirectionSpec] = &codec_directions("bytes", "binary text", true);
const CLASSICAL_DIRECTIONS: &[DirectionSpec] = &codec_directions("bytes", "bytes", true);
const DECIMAL_DIRECTIONS: &[DirectionSpec] = &codec_directions("bytes", "decimal text", true);
const HTML_DIRECTIONS: &[DirectionSpec] =
    &codec_directions("UTF-8 text", "HTML reference text", true);
const MORSE_DIRECTIONS: &[DirectionSpec] = &codec_directions("ASCII text", "Morse text", true);
const REVERSE_DIRECTIONS: &[DirectionSpec] = &codec_directions("bytes", "bytes", false);
const URL_DIRECTIONS: &[DirectionSpec] = &codec_directions("bytes", "URI text", true);
const UTF8_DIRECTIONS: &[DirectionSpec] = &codec_directions("bytes", "UTF-8 text", true);
const UTF16BE_DIRECTIONS: &[DirectionSpec] = &codec_directions("UTF-8 text", "UTF-16BE text", true);
const UTF16LE_DIRECTIONS: &[DirectionSpec] = &codec_directions("UTF-8 text", "UTF-16LE text", true);
const UTF32BE_DIRECTIONS: &[DirectionSpec] = &codec_directions("UTF-8 text", "UTF-32BE text", true);
const UTF32LE_DIRECTIONS: &[DirectionSpec] = &codec_directions("UTF-8 text", "UTF-32LE text", true);

const fn codec_directions(
    decoded: &'static str,
    encoded: &'static str,
    streamable: bool,
) -> [DirectionSpec; 2] {
    [
        DirectionSpec {
            name: "encode",
            recipe: None,
            input: decoded,
            output: encoded,
            streamable,
            security: SecurityLevel::Neutral,
        },
        DirectionSpec {
            name: "decode",
            recipe: None,
            input: encoded,
            output: decoded,
            streamable,
            security: SecurityLevel::Neutral,
        },
    ]
}

impl Operation {
    pub const fn spec(self) -> &'static OperationSpec {
        match self {
            Self::Age => &OperationSpec {
                id: "age",
                aliases: &[],
                category: Category::Envelope,
                solver_tier: SolverTier::ManualOnly,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Encrypt or decrypt age-encryption.org/v1 authenticated files.",
                description: "Supports X25519 recipients, scrypt passphrases, key generation and optional ASCII armor. Named sensitive outputs use create-new handle-anchored publication without overwriting.",
                directions: &[
                    DirectionSpec {
                        name: "encrypt",
                        recipe: None,
                        input: "bytes",
                        output: "age ciphertext",
                        streamable: true,
                        security: SecurityLevel::Recommended,
                    },
                    DirectionSpec {
                        name: "decrypt",
                        recipe: None,
                        input: "age ciphertext",
                        output: "bytes",
                        streamable: true,
                        security: SecurityLevel::Recommended,
                    },
                ],
            },
            Self::Ascii => &OperationSpec {
                id: "ascii",
                aliases: &["us-ascii"],
                category: Category::Encoding,
                solver_tier: SolverTier::ManualOnly,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Validate and copy 7-bit ASCII bytes.",
                description: "Both directions accept bytes 0x00 through 0x7f and copy them unchanged. Bytes outside the ASCII range are rejected.",
                directions: ASCII_DIRECTIONS,
            },
            Self::Ascii85 => &OperationSpec {
                id: "ascii85",
                aliases: &["a85"],
                category: Category::Encoding,
                solver_tier: SolverTier::Tier1Fast,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Encode or decode bare Adobe-alphabet ASCII85.",
                description: "Supports z for a full zero block. Requires canonical final groups. Rejects framing and whitespace; no newline is added.",
                directions: ASCII85_DIRECTIONS,
            },
            Self::Atbash => &OperationSpec {
                id: "atbash",
                aliases: &[],
                category: Category::Classical,
                solver_tier: SolverTier::Tier1Fast,
                weak_layer: true,
                search_space_bits: 0.0,
                summary: "Reflect ASCII letters within their alphabets.",
                description: "Maps A to Z and a to z without changing case. Other bytes are unchanged. Not secure encryption.",
                directions: CLASSICAL_DIRECTIONS,
            },
            Self::Base32 => &OperationSpec {
                id: "base32",
                aliases: &["b32"],
                category: Category::Encoding,
                solver_tier: SolverTier::Tier1Fast,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Encode or decode standard RFC 4648 Base32.",
                description: "Uses A-Z and 2-7 with canonical padding. Decoding rejects lowercase, whitespace and nonzero unused bits.",
                directions: &[
                    DirectionSpec {
                        name: "encode",
                        recipe: None,
                        input: "bytes",
                        output: "Base32 text",
                        streamable: true,
                        security: SecurityLevel::Neutral,
                    },
                    DirectionSpec {
                        name: "decode",
                        recipe: None,
                        input: "Base32 text",
                        output: "bytes",
                        streamable: true,
                        security: SecurityLevel::Neutral,
                    },
                ],
            },
            Self::Base32Hex => &OperationSpec {
                id: "base32hex",
                aliases: &["b32hex"],
                category: Category::Encoding,
                solver_tier: SolverTier::Tier1Fast,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Encode or decode RFC 4648 Base32hex.",
                description: "Uses 0-9 and A-V with canonical padding. Decoding rejects lowercase, whitespace and nonzero unused bits.",
                directions: &[
                    DirectionSpec {
                        name: "encode",
                        recipe: None,
                        input: "bytes",
                        output: "Base32hex text",
                        streamable: true,
                        security: SecurityLevel::Neutral,
                    },
                    DirectionSpec {
                        name: "decode",
                        recipe: None,
                        input: "Base32hex text",
                        output: "bytes",
                        streamable: true,
                        security: SecurityLevel::Neutral,
                    },
                ],
            },
            Self::Base58 => &OperationSpec {
                id: "base58",
                aliases: &["b58"],
                category: Category::Encoding,
                solver_tier: SolverTier::Tier1Fast,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Encode or decode Bitcoin-alphabet Base58.",
                description: "Preserves leading zero bytes as 1 digits. Whole-input conversion caps raw data at 4096 bytes and encoded input at 5653 characters. Rejects whitespace; not Base58Check.",
                directions: BASE58_DIRECTIONS,
            },
            Self::Base64 => &OperationSpec {
                id: "base64",
                aliases: &["b64"],
                category: Category::Encoding,
                solver_tier: SolverTier::Tier1Fast,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Encode or decode standard Base64.",
                description: "Encoding emits padded text without line breaks. Decoding requires the standard alphabet and canonical padding, and rejects whitespace.",
                directions: &[
                    DirectionSpec {
                        name: "encode",
                        recipe: None,
                        input: "bytes",
                        output: "Base64 text",
                        streamable: true,
                        security: SecurityLevel::Neutral,
                    },
                    DirectionSpec {
                        name: "decode",
                        recipe: Some(RecipeSpec {
                            name: "base64:decode",
                            aliases: &["b64:decode"],
                        }),
                        input: "Base64 text",
                        output: "bytes",
                        streamable: true,
                        security: SecurityLevel::Neutral,
                    },
                ],
            },
            Self::Base64Url => &OperationSpec {
                id: "base64url",
                aliases: &["b64url"],
                category: Category::Encoding,
                solver_tier: SolverTier::Tier1Fast,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Encode or decode unpadded Base64url.",
                description: "Uses '-' and '_' instead of '+' and '/'. Decoding rejects padding, whitespace and noncanonical trailing bits.",
                directions: &[
                    DirectionSpec {
                        name: "encode",
                        recipe: None,
                        input: "bytes",
                        output: "Base64url text",
                        streamable: true,
                        security: SecurityLevel::Neutral,
                    },
                    DirectionSpec {
                        name: "decode",
                        recipe: None,
                        input: "Base64url text",
                        output: "bytes",
                        streamable: true,
                        security: SecurityLevel::Neutral,
                    },
                ],
            },
            Self::Binary => &OperationSpec {
                id: "binary",
                aliases: &["bin"],
                category: Category::Encoding,
                solver_tier: SolverTier::Tier1Fast,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Encode or decode groups of eight binary digits.",
                description: "Writes eight bits per byte, most significant bit first. Decoding requires complete groups and rejects separators and whitespace.",
                directions: BINARY_DIRECTIONS,
            },
            Self::Blake3 => &OperationSpec {
                id: "blake3",
                aliases: &[],
                category: Category::Hash,
                solver_tier: SolverTier::ManualOnly,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Compute or verify a 256-bit BLAKE3 digest.",
                description: "Hashes raw bytes with the default unkeyed output length. Verify expects 64 hex digits. Available as a standalone operation.",
                directions: &[
                    DirectionSpec {
                        name: "hash",
                        recipe: None,
                        input: "bytes",
                        output: "hex digest",
                        streamable: true,
                        security: SecurityLevel::Recommended,
                    },
                    DirectionSpec {
                        name: "verify",
                        recipe: None,
                        input: "bytes and expected digest",
                        output: "match status",
                        streamable: true,
                        security: SecurityLevel::Recommended,
                    },
                ],
            },
            Self::Caesar => &OperationSpec {
                id: "caesar",
                aliases: &[],
                category: Category::Classical,
                solver_tier: SolverTier::Tier1Fast,
                weak_layer: true,
                search_space_bits: 4.643_856_189_774_724,
                summary: "Rotate ASCII letters by a specified shift.",
                description: "Requires -p shift=N (0 to 25). Encode shifts forward; decode shifts backward. Preserves case and nonletters. Not secure encryption.",
                directions: CLASSICAL_DIRECTIONS,
            },
            Self::Crc32 => &OperationSpec {
                id: "crc32",
                aliases: &[],
                category: Category::Checksum,
                solver_tier: SolverTier::ManualOnly,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Compute or verify a CRC-32/ISO-HDLC checksum.",
                description: "Detects accidental corruption, not tampering. Verify expects 8 hex digits.",
                directions: &[
                    DirectionSpec {
                        name: "hash",
                        recipe: None,
                        input: "bytes",
                        output: "hex checksum",
                        streamable: true,
                        security: SecurityLevel::Neutral,
                    },
                    DirectionSpec {
                        name: "verify",
                        recipe: None,
                        input: "bytes and expected checksum",
                        output: "match status",
                        streamable: true,
                        security: SecurityLevel::Neutral,
                    },
                ],
            },
            Self::Decimal => &OperationSpec {
                id: "decimal",
                aliases: &["dec"],
                category: Category::Encoding,
                solver_tier: SolverTier::Tier1Fast,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Encode or decode space-separated decimal bytes.",
                description: "Uses decimal values 0 to 255 separated by single ASCII spaces, with no leading zeros or trailing separator. No newline is added.",
                directions: DECIMAL_DIRECTIONS,
            },
            Self::Deflate => &OperationSpec {
                id: "deflate",
                aliases: &["raw-deflate"],
                category: Category::Compression,
                solver_tier: SolverTier::Tier1Fast,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Compress or decompress raw RFC 1951 DEFLATE streams.",
                description: "Requires one complete stream and rejects trailing bytes. Raw DEFLATE has no wrapper or checksum. Decoded bytes count toward the expansion budget.",
                directions: &[
                    DirectionSpec {
                        name: "compress",
                        recipe: None,
                        input: "bytes",
                        output: "raw DEFLATE bytes",
                        streamable: true,
                        security: SecurityLevel::Neutral,
                    },
                    DirectionSpec {
                        name: "decompress",
                        recipe: None,
                        input: "raw DEFLATE bytes",
                        output: "bytes",
                        streamable: true,
                        security: SecurityLevel::Neutral,
                    },
                ],
            },
            Self::Entx => &OperationSpec {
                id: "entx",
                aliases: &["entx-v1"],
                category: Category::Envelope,
                solver_tier: SolverTier::ManualOnly,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Experimental authenticated encrypted container (XChaCha20-Poly1305 or AES-256-GCM).",
                description: "Experimental opt-in container with BLAKE3 header commitment, Argon2id/scrypt/PBKDF2/raw-key modes, anti-DoS KDF caps and optional ASCII armor.",
                directions: &[
                    DirectionSpec {
                        name: "encrypt",
                        recipe: None,
                        input: "bytes",
                        output: "ENTX ciphertext",
                        streamable: true,
                        security: SecurityLevel::Recommended,
                    },
                    DirectionSpec {
                        name: "decrypt",
                        recipe: None,
                        input: "ENTX ciphertext",
                        output: "bytes",
                        streamable: true,
                        security: SecurityLevel::Recommended,
                    },
                ],
            },
            Self::Gzip => &OperationSpec {
                id: "gzip",
                aliases: &[],
                category: Category::Compression,
                solver_tier: SolverTier::Tier1Fast,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Compress or decompress gzip streams.",
                description: "Decompression accepts concatenated members and rejects invalid members or trailing data. Output counts toward the expansion budget.",
                directions: &[
                    DirectionSpec {
                        name: "compress",
                        recipe: None,
                        input: "bytes",
                        output: "gzip bytes",
                        streamable: true,
                        security: SecurityLevel::Neutral,
                    },
                    DirectionSpec {
                        name: "decompress",
                        recipe: Some(RecipeSpec {
                            name: "gzip:decompress",
                            aliases: &["gunzip"],
                        }),
                        input: "gzip bytes",
                        output: "bytes",
                        streamable: true,
                        security: SecurityLevel::Neutral,
                    },
                ],
            },
            Self::Hex => &OperationSpec {
                id: "hex",
                aliases: &["base16"],
                category: Category::Encoding,
                solver_tier: SolverTier::Tier1Fast,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Encode or decode hexadecimal (Base16).",
                description: "Encoding writes lowercase ASCII. Decoding accepts either case, but requires an even number of digits and rejects prefixes, whitespace and separators.",
                directions: &[
                    DirectionSpec {
                        name: "encode",
                        recipe: None,
                        input: "bytes",
                        output: "hex text",
                        streamable: true,
                        security: SecurityLevel::Neutral,
                    },
                    DirectionSpec {
                        name: "decode",
                        recipe: None,
                        input: "hex text",
                        output: "bytes",
                        streamable: true,
                        security: SecurityLevel::Neutral,
                    },
                ],
            },
            Self::Html => &OperationSpec {
                id: "html",
                aliases: &["html-entities"],
                category: Category::Encoding,
                solver_tier: SolverTier::Tier1Fast,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Escape or decode HTML character references in UTF-8.",
                description: "Escapes five HTML metacharacters. Decoding requires semicolons and accepts named references and nonzero Unicode scalars. Not an HTML parser or sanitizer.",
                directions: HTML_DIRECTIONS,
            },
            Self::Md5 => &OperationSpec {
                id: "md5",
                aliases: &[],
                category: Category::Hash,
                solver_tier: SolverTier::ManualOnly,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Compute or verify a legacy MD5 digest.",
                description: "MD5 is broken and for compatibility only. Verify expects 32 hex digits. Both directions warn on stderr.",
                directions: &[
                    DirectionSpec {
                        name: "hash",
                        recipe: None,
                        input: "bytes",
                        output: "hex digest",
                        streamable: true,
                        security: SecurityLevel::Broken,
                    },
                    DirectionSpec {
                        name: "verify",
                        recipe: None,
                        input: "bytes and expected digest",
                        output: "match status",
                        streamable: true,
                        security: SecurityLevel::Broken,
                    },
                ],
            },
            Self::Morse => &OperationSpec {
                id: "morse",
                aliases: &["morse-code"],
                category: Category::Encoding,
                solver_tier: SolverTier::Tier1Fast,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Encode or decode dotted and dashed Morse tokens.",
                description: "Supports ASCII letters, digits and . , : ? ' ! - / ( ) \" = + @. Lowercase becomes uppercase on round trip. Use one ASCII space between tokens and / between words.",
                directions: MORSE_DIRECTIONS,
            },
            Self::Reverse => &OperationSpec {
                id: "reverse",
                aliases: &[],
                category: Category::Classical,
                solver_tier: SolverTier::Tier1Fast,
                weak_layer: true,
                search_space_bits: 0.0,
                summary: "Reverse the entire byte sequence.",
                description: "Reverses bytes, not Unicode characters or lines. Accepts up to 16 MiB and waits for EOF before writing. Not secure encryption.",
                directions: REVERSE_DIRECTIONS,
            },
            Self::Rot13 => &OperationSpec {
                id: "rot13",
                aliases: &[],
                category: Category::Classical,
                solver_tier: SolverTier::Tier1Fast,
                weak_layer: true,
                search_space_bits: 0.0,
                summary: "Rotate ASCII letters by 13.",
                description: "Rotates A-Z and a-z separately. Other bytes are unchanged. Not secure encryption.",
                directions: CLASSICAL_DIRECTIONS,
            },
            Self::Rot18 => &OperationSpec {
                id: "rot18",
                aliases: &[],
                category: Category::Classical,
                solver_tier: SolverTier::Tier1Fast,
                weak_layer: true,
                search_space_bits: 0.0,
                summary: "Apply ROT13 to letters and ROT5 to digits.",
                description: "Rotates ASCII letters without changing case and ASCII digits separately. Other bytes are unchanged. Not secure encryption.",
                directions: CLASSICAL_DIRECTIONS,
            },
            Self::Rot47 => &OperationSpec {
                id: "rot47",
                aliases: &[],
                category: Category::Classical,
                solver_tier: SolverTier::Tier1Fast,
                weak_layer: true,
                search_space_bits: 0.0,
                summary: "Rotate printable ASCII other than space by 47.",
                description: "Rotates bytes 0x21 through 0x7e. Space and other bytes are unchanged. Not secure encryption.",
                directions: CLASSICAL_DIRECTIONS,
            },
            Self::Rot5 => &OperationSpec {
                id: "rot5",
                aliases: &[],
                category: Category::Classical,
                solver_tier: SolverTier::Tier1Fast,
                weak_layer: true,
                search_space_bits: 0.0,
                summary: "Rotate ASCII digits by 5.",
                description: "Rotates digits 0 through 9. Other bytes are unchanged. Not secure encryption.",
                directions: CLASSICAL_DIRECTIONS,
            },
            Self::Sha256 => &OperationSpec {
                id: "sha256",
                aliases: &[],
                category: Category::Hash,
                solver_tier: SolverTier::ManualOnly,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Compute or verify a SHA-256 digest.",
                description: "Hashes raw bytes. Verify expects 64 hex digits. The hash direction is the terminal stage for pipe recipes.",
                directions: &[
                    DirectionSpec {
                        name: "hash",
                        recipe: Some(RecipeSpec {
                            name: "sha256",
                            aliases: &[],
                        }),
                        input: "bytes",
                        output: "hex digest",
                        streamable: true,
                        security: SecurityLevel::Recommended,
                    },
                    DirectionSpec {
                        name: "verify",
                        recipe: None,
                        input: "bytes and expected digest",
                        output: "match status",
                        streamable: true,
                        security: SecurityLevel::Recommended,
                    },
                ],
            },
            Self::Sha512 => &OperationSpec {
                id: "sha512",
                aliases: &[],
                category: Category::Hash,
                solver_tier: SolverTier::ManualOnly,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Compute or verify a SHA-512 digest.",
                description: "Hashes raw bytes. Verify expects 128 hex digits. Available as a standalone operation.",
                directions: &[
                    DirectionSpec {
                        name: "hash",
                        recipe: None,
                        input: "bytes",
                        output: "hex digest",
                        streamable: true,
                        security: SecurityLevel::Recommended,
                    },
                    DirectionSpec {
                        name: "verify",
                        recipe: None,
                        input: "bytes and expected digest",
                        output: "match status",
                        streamable: true,
                        security: SecurityLevel::Recommended,
                    },
                ],
            },
            Self::Url => &OperationSpec {
                id: "url",
                aliases: &["percent"],
                category: Category::Encoding,
                solver_tier: SolverTier::Tier1Fast,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Encode URI components or decode percent escapes.",
                description: "RFC 3986 component encoding emits uppercase %HH outside the unreserved set. Decoding accepts one layer of escapes and literal URI characters, keeping '+' unchanged. Not form encoding.",
                directions: URL_DIRECTIONS,
            },
            Self::Utf16Be => &OperationSpec {
                id: "utf16be",
                aliases: &["utf-16be"],
                category: Category::Encoding,
                solver_tier: SolverTier::Tier1Fast,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Transcode between UTF-8 and big-endian UTF-16.",
                description: "Byte order is explicit. Rejects malformed text and unpaired surrogates; never adds or strips a BOM.",
                directions: UTF16BE_DIRECTIONS,
            },
            Self::Utf16Le => &OperationSpec {
                id: "utf16le",
                aliases: &["utf-16le"],
                category: Category::Encoding,
                solver_tier: SolverTier::Tier1Fast,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Transcode between UTF-8 and little-endian UTF-16.",
                description: "Byte order is explicit. Rejects malformed text and unpaired surrogates; never adds or strips a BOM.",
                directions: UTF16LE_DIRECTIONS,
            },
            Self::Utf32Be => &OperationSpec {
                id: "utf32be",
                aliases: &["utf-32be"],
                category: Category::Encoding,
                solver_tier: SolverTier::Tier1Fast,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Transcode between UTF-8 and big-endian UTF-32.",
                description: "Byte order is explicit. Requires complete code units and valid Unicode scalars; never adds or strips a BOM.",
                directions: UTF32BE_DIRECTIONS,
            },
            Self::Utf32Le => &OperationSpec {
                id: "utf32le",
                aliases: &["utf-32le"],
                category: Category::Encoding,
                solver_tier: SolverTier::Tier1Fast,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Transcode between UTF-8 and little-endian UTF-32.",
                description: "Byte order is explicit. Requires complete code units and valid Unicode scalars; never adds or strips a BOM.",
                directions: UTF32LE_DIRECTIONS,
            },
            Self::Utf8 => &OperationSpec {
                id: "utf8",
                aliases: &["utf-8"],
                category: Category::Encoding,
                solver_tier: SolverTier::ManualOnly,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Validate and copy UTF-8 text.",
                description: "Both directions preserve valid UTF-8 bytes without normalization or BOM removal. Rejects malformed and incomplete sequences.",
                directions: UTF8_DIRECTIONS,
            },
            Self::Xor => &OperationSpec {
                id: "xor",
                aliases: &[],
                category: Category::Classical,
                solver_tier: SolverTier::Tier1Fast,
                weak_layer: true,
                search_space_bits: 7.994_353_436_858_858,
                summary: "XOR each byte with an explicit single-byte value.",
                description: "Requires -p key=N (decimal 0 to 255 or two hex digits after 0x). Both directions use the same byte. Not secure encryption.",
                directions: CLASSICAL_DIRECTIONS,
            },
            Self::Zlib => &OperationSpec {
                id: "zlib",
                aliases: &[],
                category: Category::Compression,
                solver_tier: SolverTier::Tier1Fast,
                weak_layer: false,
                search_space_bits: 0.0,
                summary: "Compress or decompress zlib-wrapped DEFLATE streams.",
                description: "Decompression requires one complete checksummed stream and rejects trailing data. Preset dictionaries are not supported. Output counts toward the expansion budget.",
                directions: &[
                    DirectionSpec {
                        name: "compress",
                        recipe: None,
                        input: "bytes",
                        output: "zlib bytes",
                        streamable: true,
                        security: SecurityLevel::Neutral,
                    },
                    DirectionSpec {
                        name: "decompress",
                        recipe: None,
                        input: "zlib bytes",
                        output: "bytes",
                        streamable: true,
                        security: SecurityLevel::Neutral,
                    },
                ],
            },
        }
    }

    pub fn by_name(name: &str) -> Option<Self> {
        OPERATIONS.iter().copied().find(|op| {
            let spec = op.spec();
            spec.id == name || spec.aliases.contains(&name)
        })
    }

    pub fn by_recipe(name: &str) -> Option<Self> {
        OPERATIONS.iter().copied().find(|op| {
            op.spec()
                .directions
                .iter()
                .filter_map(|direction| direction.recipe.as_ref())
                .any(|recipe| recipe.name == name || recipe.aliases.contains(&name))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn registered_names_and_recipe_stages_are_unambiguous() {
        let mut names = HashSet::new();
        let mut recipes = HashSet::new();
        for &op in OPERATIONS {
            let spec = op.spec();
            for name in std::iter::once(spec.id).chain(spec.aliases.iter().copied()) {
                assert!(names.insert(name), "duplicate operation name: {name}");
                assert_eq!(Operation::by_name(name), Some(op));
                assert!(Operation::by_recipe(name).is_none_or(|found| found == op));
            }
            assert!(!spec.directions.is_empty());
            for direction in spec.directions {
                if let Some(recipe) = &direction.recipe {
                    for name in std::iter::once(recipe.name).chain(recipe.aliases.iter().copied()) {
                        assert!(recipes.insert(name), "duplicate recipe stage: {name}");
                        assert_eq!(Operation::by_recipe(name), Some(op));
                        let chain = if op == Operation::Sha256 {
                            name.to_owned()
                        } else {
                            format!("{name} | sha256")
                        };
                        assert!(
                            crate::Pipeline::parse(&chain).is_ok(),
                            "unimplemented recipe: {chain}"
                        );
                    }
                }
            }
        }
    }
}
