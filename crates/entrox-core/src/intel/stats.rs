use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;

use crate::formats::inspect_pem;
use crate::intel::sampler::PREFIX_SAMPLE_BYTES;
use crate::intel::{DetectedFormat, EncryptedKind};

/// English unigram letter frequencies (A..Z) summed to 1.0.
pub const EN_UNIGRAMS: [f64; 26] = [
    0.08167, 0.01492, 0.02782, 0.04253, 0.12702, 0.02228, 0.02015, 0.06094, 0.06966, 0.00153,
    0.00772, 0.04025, 0.02406, 0.06749, 0.07507, 0.01929, 0.00095, 0.05987, 0.06327, 0.09056,
    0.02758, 0.00978, 0.02360, 0.00150, 0.01974, 0.00074,
];

const COMMON_BIGRAMS: &[&[u8; 2]] = &[
    b"th", b"he", b"in", b"er", b"an", b"re", b"on", b"at", b"en", b"nd", b"ti", b"es", b"or",
    b"te", b"of", b"ed", b"is", b"it", b"al", b"ar", b"st", b"to", b"nt", b"ng", b"se", b"ha",
    b"as", b"ou", b"io", b"le", b"ve", b"co", b"me", b"de", b"hi", b"ri", b"ro", b"ic", b"ne",
    b"ea", b"ra", b"ce", b"li", b"ch", b"ll", b"be", b"ma", b"si", b"om", b"ur", b"ca", b"el",
    b"ta", b"la", b"ns", b"di", b"fo", b"ho", b"pe", b"ec", b"pr", b"no", b"ct", b"us", b"ac",
    b"ot", b"il", b"tr", b"ly", b"nc", b"et", b"ut", b"ss", b"so", b"rs", b"un", b"lo", b"wa",
    b"ge", b"ie", b"wh", b"ee", b"wi", b"em", b"ad", b"ol", b"rt", b"po", b"we", b"na", b"ul",
];

const BIGRAM_MASK: [u32; 26] = {
    let mut table = [0u32; 26];
    let mut i = 0;
    while i < COMMON_BIGRAMS.len() {
        let a = (COMMON_BIGRAMS[i][0] - b'a') as usize;
        let b = (COMMON_BIGRAMS[i][1] - b'a') as usize;
        table[a] |= 1u32 << b;
        i += 1;
    }
    table
};

#[inline]
const fn is_common_bigram(a: u8, b: u8) -> bool {
    (BIGRAM_MASK[(a - b'a') as usize] & (1u32 << (b - b'a'))) != 0
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum AlphabetClass {
    Empty,
    Binary01,
    Hex,
    DecimalBytes,
    Morse,
    Base32Hex,
    Base32,
    Base58,
    Base64,
    Base64Url,
    Ascii85,
    UrlEncoded,
    HtmlEntities,
    PrintableAscii,
    Utf8Text,
    BinaryBytes,
}

impl AlphabetClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Binary01 => "binary",
            Self::Hex => "hex",
            Self::DecimalBytes => "decimal",
            Self::Morse => "morse",
            Self::Base32Hex => "base32hex",
            Self::Base32 => "base32",
            Self::Base58 => "base58",
            Self::Base64 => "base64",
            Self::Base64Url => "base64url",
            Self::Ascii85 => "ascii85",
            Self::UrlEncoded => "url",
            Self::HtmlEntities => "html",
            Self::PrintableAscii => "printable_ascii",
            Self::Utf8Text => "utf8_text",
            Self::BinaryBytes => "binary_bytes",
        }
    }

    pub const fn alphabet_bits(self) -> f64 {
        match self {
            Self::Binary01 => 1.0,
            Self::Morse => 2.0,
            Self::DecimalBytes => 3.5,
            Self::Hex => 4.0,
            Self::Base32Hex | Self::Base32 => 5.0,
            Self::Base58 => 5.858,
            Self::Base64 | Self::Base64Url => 6.0,
            Self::Ascii85 => 6.409,
            Self::UrlEncoded | Self::HtmlEntities | Self::PrintableAscii => 6.6,
            _ => 8.0,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ByteStats {
    pub length: usize,
    pub distinct_bytes: usize,
    pub plugin_entropy: f64,
    pub entropy: f64,
    pub letter_count: usize,
    pub ioc_az: f64,
    pub chi_squared_en: f64,
    pub bigram_score: f64,
    pub printable_ratio: f64,
    pub whitespace_ratio: f64,
    pub control_ratio: f64,
    pub utf8_valid: bool,
    pub alphabet: AlphabetClass,
    pub crypto_wall_z: Option<f64>,
    pub is_random_like: bool,
    pub looks_encoded_blob: bool,
}

pub fn analyze_bytes(data: &[u8]) -> ByteStats {
    let length = data.len();
    if length == 0 {
        return ByteStats {
            length: 0,
            distinct_bytes: 0,
            plugin_entropy: 0.0,
            entropy: 0.0,
            letter_count: 0,
            ioc_az: 0.0,
            chi_squared_en: f64::INFINITY,
            bigram_score: 0.0,
            printable_ratio: 1.0,
            whitespace_ratio: 0.0,
            control_ratio: 0.0,
            utf8_valid: true,
            alphabet: AlphabetClass::Empty,
            crypto_wall_z: None,
            is_random_like: false,
            looks_encoded_blob: false,
        };
    }

    let mut counts = [0usize; 256];
    let mut letter_counts = [0usize; 26];
    let mut letter_count = 0usize;
    let mut printable = 0usize;
    let mut whitespace = 0usize;
    let mut controls = 0usize;
    let mut bigram_hits = 0usize;
    let mut bigram_total = 0usize;
    let mut prev_letter: Option<u8> = None;

    for &b in data {
        counts[usize::from(b)] += 1;
        if b.is_ascii_alphabetic() {
            let lower = b.to_ascii_lowercase();
            let idx = usize::from(lower - b'a');
            letter_counts[idx] += 1;
            letter_count += 1;
            if let Some(prev) = prev_letter {
                bigram_total += 1;
                if is_common_bigram(prev, lower) {
                    bigram_hits += 1;
                }
            }
            prev_letter = Some(lower);
        } else {
            prev_letter = None;
        }

        if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
            whitespace += 1;
            printable += 1;
        } else if (0x20..=0x7E).contains(&b) {
            printable += 1;
        } else if b < 0x20 || b == 0x7F {
            controls += 1;
        }
    }

    let distinct_bytes = counts.iter().filter(|&&c| c > 0).count();
    let n = length as f64;
    let mut plugin_entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / n;
            plugin_entropy -= p * p.log2();
        }
    }
    let entropy = if length < 4096 {
        let correction =
            ((distinct_bytes.saturating_sub(1)) as f64) / (2.0 * n * std::f64::consts::LN_2);
        (plugin_entropy + correction).min(8.0)
    } else {
        plugin_entropy
    };

    let ioc_az = if letter_count >= 2 {
        let num: u128 = letter_counts
            .iter()
            .map(|&c| {
                let cu = c as u128;
                cu * cu.saturating_sub(1)
            })
            .sum();
        let lc = letter_count as u128;
        let den = lc * (lc - 1);
        (num as f64) / (den as f64)
    } else {
        0.0
    };

    let chi_squared_en = if letter_count > 0 {
        let lc = letter_count as f64;
        letter_counts
            .iter()
            .zip(EN_UNIGRAMS.iter())
            .map(|(&obs, &exp_p)| {
                let exp = lc * exp_p;
                let diff = (obs as f64) - exp;
                (diff * diff) / exp
            })
            .sum::<f64>()
            / lc
    } else {
        f64::INFINITY
    };

    let bigram_score = if bigram_total > 0 {
        (bigram_hits as f64) / (bigram_total as f64)
    } else {
        0.0
    };

    let utf8_text = std::str::from_utf8(data).ok();
    let utf8_valid = utf8_text.is_some();
    let (printable_ratio, control_ratio) = if let Some(text) = utf8_text {
        let mut total_chars = 0usize;
        let mut ok_chars = 0usize;
        let mut ctrl_chars = 0usize;
        for ch in text.chars() {
            total_chars += 1;
            if matches!(ch, '\n' | '\r' | '\t') || !ch.is_control() {
                ok_chars += 1;
            } else {
                ctrl_chars += 1;
            }
        }
        if total_chars > 0 {
            (
                (ok_chars as f64) / (total_chars as f64),
                (ctrl_chars as f64) / (total_chars as f64),
            )
        } else {
            (1.0, 0.0)
        }
    } else {
        ((printable as f64) / n, (controls as f64) / n)
    };
    let whitespace_ratio = (whitespace as f64) / n;

    let alphabet = classify_alphabet(data, utf8_text);
    let crypto_wall_z = empirical_random_z(length, entropy);
    let is_random_like = match crypto_wall_z {
        Some(z) => z > -3.0 && entropy >= 7.80 && distinct_bytes >= 220,
        None => false,
    };

    let looks_encoded_blob = detect_encoded_blob(data, alphabet, whitespace_ratio);

    ByteStats {
        length,
        distinct_bytes,
        plugin_entropy,
        entropy,
        letter_count,
        ioc_az,
        chi_squared_en,
        bigram_score,
        printable_ratio,
        whitespace_ratio,
        control_ratio,
        utf8_valid,
        alphabet,
        crypto_wall_z,
        is_random_like,
        looks_encoded_blob,
    }
}

/// Empirical z-score against uniform random bytes for `N >= 1024` (R3: `None` below 1024).
fn empirical_random_z(length: usize, entropy_mm: f64) -> Option<f64> {
    if length < 1024 {
        return None;
    }
    let scale = (1024.0 / (length as f64)).sqrt();
    let expected_mean = 8.0 - 0.004 * scale;
    let std_dev = (0.014 * scale).max(0.002);
    Some((entropy_mm - expected_mean) / std_dev)
}

fn classify_alphabet(data: &[u8], utf8_text: Option<&str>) -> AlphabetClass {
    if data.is_empty() {
        return AlphabetClass::Empty;
    }
    if data.len().is_multiple_of(8) && data.iter().all(|&b| b == b'0' || b == b'1') {
        return AlphabetClass::Binary01;
    }
    if data.len().is_multiple_of(2) && data.iter().all(u8::is_ascii_hexdigit) {
        return AlphabetClass::Hex;
    }
    if is_decimal_bytes(data) {
        return AlphabetClass::DecimalBytes;
    }
    if is_morse_tokens(data) {
        return AlphabetClass::Morse;
    }
    if data.len().is_multiple_of(8)
        && data
            .iter()
            .all(|&b| matches!(b, b'0'..=b'9' | b'A'..=b'V' | b'='))
        && crate::base32_codec::decode(
            crate::base32_codec::Variant::ExtendedHex,
            data,
            std::io::sink(),
        )
        .is_ok()
    {
        return AlphabetClass::Base32Hex;
    }
    if data.len().is_multiple_of(8)
        && data
            .iter()
            .all(|&b| matches!(b, b'A'..=b'Z' | b'2'..=b'7' | b'='))
        && crate::base32_codec::decode(
            crate::base32_codec::Variant::Standard,
            data,
            std::io::sink(),
        )
        .is_ok()
    {
        return AlphabetClass::Base32;
    }
    if data.len() <= 5653
        && data.iter().all(|&b| {
            matches!(
                b,
                b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z'
            )
        })
        && !data.iter().all(u8::is_ascii_alphabetic)
    {
        return AlphabetClass::Base58;
    }
    if data.len().is_multiple_of(4) && STANDARD.decode(data).is_ok() {
        return AlphabetClass::Base64;
    }
    if !data.contains(&b'=') && URL_SAFE_NO_PAD.decode(data).is_ok() {
        return AlphabetClass::Base64Url;
    }
    if data
        .iter()
        .all(|&b| (b'!'..=b'u').contains(&b) || b == b'z')
        && crate::ascii85_codec::decode(data, std::io::sink()).is_ok()
    {
        return AlphabetClass::Ascii85;
    }
    if has_valid_percent_encoding(data) {
        return AlphabetClass::UrlEncoded;
    }
    if utf8_text.is_some() && has_html_entity(data) {
        return AlphabetClass::HtmlEntities;
    }
    if data
        .iter()
        .all(|&b| (0x20..=0x7E).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t'))
    {
        return AlphabetClass::PrintableAscii;
    }
    if utf8_text.is_some() {
        AlphabetClass::Utf8Text
    } else {
        AlphabetClass::BinaryBytes
    }
}

fn detect_encoded_blob(data: &[u8], alphabet: AlphabetClass, whitespace_ratio: f64) -> bool {
    if data.is_empty() {
        return false;
    }
    match alphabet {
        AlphabetClass::Binary01
        | AlphabetClass::DecimalBytes
        | AlphabetClass::Morse
        | AlphabetClass::Base32Hex
        | AlphabetClass::Base32 => true,
        AlphabetClass::Hex => data.len() >= 4,
        AlphabetClass::Base64 | AlphabetClass::Base64Url | AlphabetClass::Base58 => {
            if data.ends_with(b"=") {
                return true;
            }
            if whitespace_ratio > 0.02 || !data.iter().all(|&b| !b.is_ascii_whitespace()) {
                return false;
            }
            if data.iter().all(|b| b.is_ascii_lowercase()) && data.len() <= 24 {
                return false;
            }
            // Mixed internal case transitions / digits / URL-safe symbols strongly distinguish encoded blobs from single words.
            let has_digit_or_sym = data
                .iter()
                .any(|&b| b.is_ascii_digit() || matches!(b, b'+' | b'/' | b'-' | b'_'));
            let mid_upper = data.iter().skip(1).any(u8::is_ascii_uppercase);
            let mid_lower = data.iter().any(u8::is_ascii_lowercase);
            if has_digit_or_sym || (mid_upper && mid_lower) {
                return true;
            }
            data.len() >= 20
        }
        AlphabetClass::Ascii85 => {
            data.len() >= 10
                && whitespace_ratio == 0.0
                && !data
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b',' | b'-' | b'_'))
        }
        AlphabetClass::UrlEncoded | AlphabetClass::HtmlEntities | AlphabetClass::Utf8Text => false,
        AlphabetClass::Empty | AlphabetClass::PrintableAscii | AlphabetClass::BinaryBytes => {
            // Long continuous spaceless Base64/hex tokens.
            let longest_token = data
                .split(|b| b.is_ascii_whitespace())
                .filter(|tok| {
                    tok.iter().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
                    })
                })
                .map(<[u8]>::len)
                .max()
                .unwrap_or(0);
            longest_token >= 32
                && whitespace_ratio < 0.03
                && !data.iter().any(|&b| matches!(b, b'/' | b'\\' | b':'))
        }
    }
}

fn is_decimal_bytes(data: &[u8]) -> bool {
    if !data.iter().all(|&b| b.is_ascii_digit() || b == b' ') {
        return false;
    }
    let Ok(s) = std::str::from_utf8(data) else {
        return false;
    };
    let mut count = 0usize;
    for tok in s.split(' ') {
        if tok.is_empty() || (tok.len() > 1 && tok.starts_with('0')) {
            return false;
        }
        if tok.parse::<u8>().is_err() {
            return false;
        }
        count += 1;
    }
    count >= 2
}

fn is_morse_tokens(data: &[u8]) -> bool {
    data.len() >= 2
        && data.iter().any(|&b| b == b'.' || b == b'-')
        && data.iter().all(|&b| matches!(b, b'.' | b'-' | b'/' | b' '))
        && crate::morse_codec::decode(data, std::io::sink()).is_ok()
}

pub fn has_valid_percent_encoding(data: &[u8]) -> bool {
    let mut percent_count = 0usize;
    let mut i = 0usize;
    while i < data.len() {
        let b = data[i];
        if b == b'%' {
            if i + 2 >= data.len()
                || !data[i + 1].is_ascii_hexdigit()
                || !data[i + 2].is_ascii_hexdigit()
            {
                return false;
            }
            percent_count += 1;
            i += 3;
            continue;
        }
        if !(b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b':'
                    | b'/'
                    | b'?'
                    | b'#'
                    | b'['
                    | b']'
                    | b'@'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
            ))
        {
            return false;
        }
        i += 1;
    }
    percent_count >= 1
}

pub fn has_html_entity(data: &[u8]) -> bool {
    data.windows(4)
        .any(|w| w[0] == b'&' && (w[1] == b'#' || w[1].is_ascii_alphabetic()))
        && data.contains(&b';')
        && crate::html_codec::decode(data, std::io::sink()).is_ok()
}

pub fn detect_format(prefix: &[u8], tail: Option<&[u8]>, complete: bool) -> DetectedFormat {
    let mut fmt = DetectedFormat::default();
    let can_parse = complete && prefix.len() <= PREFIX_SAMPLE_BYTES;

    // Supported authenticated containers (exit 5 when encountered without credentials).
    if prefix.starts_with(b"ENTX\x01")
        && prefix.len() >= 8
        && matches!(prefix[5], 1 | 2)
        && prefix[6] <= 3
        && (12..=20).contains(&prefix[7])
    {
        fmt.magic = Some("ENTX v1 encrypted container".to_owned());
        fmt.encrypted = Some(EncryptedKind::Entx);
        return fmt;
    }
    if prefix.starts_with(b"-----BEGIN ENTROX ENCRYPTED FILE-----") {
        fmt.magic = Some("ENTX v1 armored encrypted container".to_owned());
        fmt.encrypted = Some(EncryptedKind::Entx);
        return fmt;
    }
    if prefix.starts_with(b"age-encryption.org/v1\n")
        || prefix.starts_with(b"age-encryption.org/v1\r\n")
    {
        fmt.magic = Some("age-encryption.org/v1 encrypted file".to_owned());
        fmt.encrypted = Some(EncryptedKind::Age);
        return fmt;
    }
    if prefix
        .trim_ascii_start()
        .starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
    {
        fmt.magic = Some("age-encryption.org/v1 armored encrypted file".to_owned());
        fmt.encrypted = Some(EncryptedKind::Age);
        return fmt;
    }
    if can_parse && crate::crypto::fernet::looks_like_fernet_token(prefix) {
        fmt.magic = Some("Fernet authenticated symmetric token".to_owned());
        fmt.encrypted = Some(EncryptedKind::Fernet);
        return fmt;
    }

    // Unsupported encrypted / proprietary containers.
    if prefix.starts_with(b"Salted__") && prefix.len() >= 16 {
        fmt.magic = Some("OpenSSL Salted__ encrypted stream".to_owned());
        fmt.unsupported_container = Some("openssl_salted");
        return fmt;
    }
    if prefix.starts_with(b"-----BEGIN PGP MESSAGE-----") {
        fmt.magic = Some("OpenPGP ASCII-armored message".to_owned());
        fmt.unsupported_container = Some("openpgp");
        return fmt;
    }
    if prefix.starts_with(b"ENTX") && prefix.len() >= 5 && prefix[4] != 0x01 {
        fmt.magic = Some("unsupported ENTX container version".to_owned());
        fmt.unsupported_container = Some("entx_unknown_version");
        return fmt;
    }
    if prefix.starts_with(b"LUKS\xba\xbe") {
        fmt.magic = Some("LUKS encrypted volume header".to_owned());
        fmt.unsupported_container = Some("luks");
        return fmt;
    }
    if can_parse && is_valid_jwe_compact(prefix) {
        fmt.magic = Some("JWE compact encrypted token".to_owned());
        fmt.unsupported_container = Some("jwe");
        return fmt;
    }

    // Exact magic + structural checks for terminal binary formats.
    if prefix.starts_with(b"\x89PNG\r\n\x1a\n") {
        let has_iend = tail
            .unwrap_or(prefix)
            .windows(12)
            .any(|w| w == b"\0\0\0\0IEND\xaeB`\x82");
        if complete && !has_iend {
            fmt.magic = Some("PNG image header (incomplete)".to_owned());
        } else {
            fmt.magic = Some("PNG image".to_owned());
        }
        fmt.mime = Some("image/png");
        return fmt;
    }
    if prefix.starts_with(b"%PDF-") {
        let has_eof = tail.unwrap_or(prefix).windows(5).any(|w| w == b"%%EOF");
        fmt.magic = Some(if !complete || has_eof {
            "PDF document".to_owned()
        } else {
            "PDF header".to_owned()
        });
        fmt.mime = Some("application/pdf");
        return fmt;
    }
    // Structured text detection before generic infer magic (so XML/PEM get structured classification cleanly).
    if let Ok(text) = std::str::from_utf8(prefix) {
        let trimmed = text.trim();
        if !trimmed.is_empty() && can_parse {
            if ((trimmed.starts_with('{') && trimmed.ends_with('}'))
                || (trimmed.starts_with('[') && trimmed.ends_with(']')))
                && serde_json::from_str::<serde_json::Value>(trimmed).is_ok()
            {
                fmt.structured = Some("json");
                fmt.mime = Some("application/json");
                return fmt;
            }
            if is_valid_jwt(trimmed) {
                fmt.structured = Some("jwt");
                fmt.mime = Some("application/jwt");
                return fmt;
            }
            let xml = text.strip_prefix('\u{feff}').unwrap_or(text);
            if xml.trim_start_matches(is_xml_space).starts_with('<') && is_simple_xml(xml) {
                fmt.structured = Some("xml");
                fmt.mime = Some("application/xml");
                return fmt;
            }
            if trimmed.starts_with("-----BEGIN ")
                && inspect_pem(trimmed.as_bytes())
                    .iter()
                    .any(|pem| pem.base64_valid && pem.decoded_bytes > 0)
            {
                fmt.structured = Some("pem");
                return fmt;
            }
        }
    }

    if let Some(kind) = infer::get(prefix) {
        if valid_infer_match(kind.mime_type(), prefix) {
            if !matches!(kind.mime_type(), "application/xml" | "text/xml") {
                fmt.magic = Some(kind.mime_type().to_owned());
            }
            fmt.mime = Some(kind.mime_type());
            return fmt;
        }
    }

    fmt
}

fn valid_infer_match(mime: &str, prefix: &[u8]) -> bool {
    match mime {
        "application/x-llvm" => prefix.starts_with(b"BC\xc0\xde"),
        "image/bmp" => {
            prefix.len() >= 26
                && prefix[6..10] == [0, 0, 0, 0]
                && u32::from_le_bytes([prefix[10], prefix[11], prefix[12], prefix[13]]) >= 26
        }
        "application/vnd.microsoft.portable-executable" => {
            if prefix.len() < 64 {
                return false;
            }
            let off = u32::from_le_bytes([prefix[60], prefix[61], prefix[62], prefix[63]]) as usize;
            prefix.get(off..off + 4) == Some(b"PE\0\0") || !prefix.is_ascii()
        }
        "text/x-shellscript" => {
            let Some(after) = prefix.strip_prefix(b"#!") else {
                return false;
            };
            let after_ws = after.trim_ascii_start();
            let line_end = after_ws
                .iter()
                .position(|&b| b == b'\n' || b == b'\r')
                .unwrap_or(after_ws.len());
            let interpreter = &after_ws[..line_end];
            interpreter.starts_with(b"/")
                && interpreter.len() >= 3
                && interpreter
                    .iter()
                    .all(|&b| matches!(b, b' '..=b'~') && !matches!(b, b'?' | b'*' | b'`' | b'$'))
                && prefix
                    .iter()
                    .all(|&b| matches!(b, b'\t' | b'\n' | b'\r') || (0x20..=0x7E).contains(&b))
        }
        _ => true,
    }
}

// Recognize an attribute-free XML subset for which balanced tags give structural evidence.
fn is_simple_xml(mut remaining: &str) -> bool {
    for declaration in [r#"<?xml version="1.0"?>"#, "<?xml version='1.0'?>"] {
        if let Some(rest) = remaining.strip_prefix(declaration) {
            remaining = rest;
            break;
        }
    }
    if remaining.contains('&')
        || remaining.contains("]]>")
        || remaining
            .chars()
            .any(|ch| ch < '\u{20}' && !is_xml_space(ch) || matches!(ch, '\u{fffe}' | '\u{ffff}'))
    {
        return false;
    }
    let mut open = Vec::new();
    let mut root = false;
    while let Some((text, next)) = remaining.split_once('<') {
        if open.is_empty() && !text.chars().all(is_xml_space) {
            return false;
        }
        let Some((tag, rest)) = next.split_once('>') else {
            return false;
        };
        remaining = rest;
        if let Some(end) = tag.strip_prefix('/') {
            if open.pop() != Some(end.trim_end_matches(is_xml_space)) {
                return false;
            }
            continue;
        }
        let (name, self_closing) = tag
            .strip_suffix('/')
            .map_or((tag, false), |name| (name, true));
        let name = name.trim_end_matches(is_xml_space);
        let mut chars = name.bytes();
        if !chars
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || matches!(b, b'_' | b':'))
            || !chars.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'-' | b'.'))
        {
            return false;
        }
        if open.is_empty() && std::mem::replace(&mut root, true) {
            return false;
        }
        if !self_closing {
            if open.len() == 64 {
                return false;
            }
            open.push(name);
        }
    }
    root && open.is_empty() && remaining.chars().all(is_xml_space)
}

fn is_xml_space(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\r')
}

/// Returns true for C0/DEL/C1 controls (except `\n`, `\r`, `\t`) or invisible BiDi/line-separator controls.
pub fn is_unsafe_terminal_char(ch: char) -> bool {
    (ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
        || matches!(
            ch,
            '\u{061C}'
                | '\u{200E}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

fn is_valid_jwt(text: &str) -> bool {
    let parts: Vec<_> = text.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return false;
    }
    let Ok(hdr) = URL_SAFE_NO_PAD.decode(parts[0]) else {
        return false;
    };
    let Ok(claims) = URL_SAFE_NO_PAD.decode(parts[1]) else {
        return false;
    };
    serde_json::from_slice::<serde_json::Value>(&hdr)
        .map(|v| v.is_object())
        .unwrap_or(false)
        && serde_json::from_slice::<serde_json::Value>(&claims)
            .map(|v| v.is_object())
            .unwrap_or(false)
        && URL_SAFE_NO_PAD.decode(parts[2]).is_ok()
}

fn is_valid_jwe_compact(prefix: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(prefix) else {
        return false;
    };
    let trimmed = text.trim();
    let parts: Vec<_> = trimmed.split('.').collect();
    if parts.len() != 5 || parts[0].is_empty() || parts[2].is_empty() || parts[3].is_empty() {
        return false;
    }
    let Ok(hdr) = URL_SAFE_NO_PAD.decode(parts[0]) else {
        return false;
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&hdr) else {
        return false;
    };
    val.as_object()
        .is_some_and(|obj| obj.contains_key("enc") && obj.contains_key("alg"))
        && parts[1..].iter().all(|p| URL_SAFE_NO_PAD.decode(p).is_ok())
}
