use crate::intel::stats::{is_unsafe_terminal_char, EN_UNIGRAMS};

#[derive(Clone, Debug, PartialEq)]
pub enum TextKind {
    None,
    LatinLanguage {
        code: &'static str,
        name: &'static str,
    },
    UnknownLatin,
    NonLatinScript {
        script: &'static str,
    },
}

#[derive(Clone, Debug)]
pub struct TextEvaluation {
    pub kind: TextKind,
    pub language: Option<&'static str>,
    pub script: &'static str,
    pub det_score: f64,
    pub stat_score: f64,
    pub reason: Option<String>,
}

impl Default for TextEvaluation {
    fn default() -> Self {
        Self {
            kind: TextKind::None,
            language: None,
            script: "unknown",
            det_score: 0.0,
            stat_score: 0.0,
            reason: None,
        }
    }
}

#[cfg(feature = "lang-packs")]
pub const LANG_PACKS_ENABLED: bool = true;
#[cfg(not(feature = "lang-packs"))]
pub const LANG_PACKS_ENABLED: bool = false;

#[cfg(feature = "lang-packs")]
pub const AVAILABLE_LANG_CODES: &[&str] = &[
    "en", "es", "fr", "de", "pt", "it", "tr", "pl", "nl", "sv", "ro", "id",
];

#[cfg(not(feature = "lang-packs"))]
pub const AVAILABLE_LANG_CODES: &[&str] = &["en"];

pub fn is_supported_lang_code(code: &str) -> bool {
    AVAILABLE_LANG_CODES.contains(&code)
}

pub struct LatinProfile {
    pub code: &'static str,
    pub name: &'static str,
    pub unigrams: [f64; 26],
    pub bigrams: &'static [&'static str],
    pub stopwords: &'static [&'static str],
}

const ENGLISH_PROFILE: LatinProfile = LatinProfile {
    code: "en",
    name: "English",
    unigrams: EN_UNIGRAMS,
    bigrams: &[
        "th", "he", "in", "er", "an", "re", "on", "at", "en", "nd", "ti", "es", "or", "te", "of",
        "ed", "is", "it", "al", "ar", "st", "to", "nt", "ng", "se", "ha", "as", "ou", "io", "le",
        "ve", "co", "me", "de", "hi", "ri", "ro", "ic", "ne", "ea",
    ],
    stopwords: &[
        "the", "and", "of", "to", "in", "is", "you", "that", "it", "he", "was", "for", "on", "are",
        "as", "with", "his", "they", "at", "be", "this", "from", "or", "by", "one", "had", "not",
        "but", "what", "all", "were", "when", "we", "there", "can", "an", "your", "if", "will",
        "into", "more", "her", "would", "make", "than", "who", "over", "only", "a", "i", "go",
        "my", "no", "so", "up", "about", "after", "before", "between", "under", "near", "across",
        "every", "once", "through",
    ],
};

#[cfg(feature = "lang-packs")]
const NON_EN_LATIN_PROFILES: &[LatinProfile] = &[
    LatinProfile {
        code: "es",
        name: "Spanish",
        unigrams: [
            0.1253, 0.0142, 0.0468, 0.0586, 0.1368, 0.0069, 0.0101, 0.0070, 0.0625, 0.0044, 0.0002,
            0.0497, 0.0315, 0.0671, 0.0868, 0.0251, 0.0088, 0.0687, 0.0798, 0.0463, 0.0393, 0.0090,
            0.0002, 0.0022, 0.0090, 0.0052,
        ],
        bigrams: &[
            "de", "en", "es", "el", "la", "os", "as", "ue", "ar", "ra", "er", "on", "an", "re",
            "nt", "se", "co", "or", "ad", "un", "al", "lo", "qu", "ci", "ta", "do", "st", "te",
            "le", "in", "ro", "pa", "ma", "me", "na", "pr", "ie", "io", "po", "ue",
        ],
        stopwords: &[
            "de", "la", "el", "en", "que", "los", "se", "del", "las", "por", "un", "para", "con",
            "una", "no", "es", "al", "lo", "como", "mas", "pero", "sus", "sobre", "este", "entre",
            "cuando", "todo", "esta", "sin", "tambien", "hasta", "desde", "muy", "son", "dos",
            "espanol", "texto", "frase", "datos",
        ],
    },
    LatinProfile {
        code: "fr",
        name: "French",
        unigrams: [
            0.0764, 0.0090, 0.0326, 0.0367, 0.1472, 0.0107, 0.0087, 0.0074, 0.0753, 0.0061, 0.0007,
            0.0546, 0.0297, 0.0710, 0.0580, 0.0252, 0.0136, 0.0669, 0.0795, 0.0724, 0.0631, 0.0184,
            0.0005, 0.0043, 0.0013, 0.0033,
        ],
        bigrams: &[
            "es", "le", "de", "en", "re", "nt", "on", "te", "er", "et", "qu", "ue", "la", "ou",
            "an", "it", "ur", "me", "se", "ai", "ne", "is", "st", "un", "pa", "ce", "ar", "co",
            "em", "in", "ns", "po", "pr", "ra", "eu", "au", "il", "tr", "ch", "oi",
        ],
        stopwords: &[
            "de", "la", "le", "et", "les", "des", "en", "un", "du", "une", "est", "que", "pour",
            "dans", "qui", "pas", "sur", "au", "par", "plus", "avec", "ce", "il", "ne", "se", "ou",
            "son", "tout", "mais", "nous", "vous", "sont", "aux", "cette", "comme", "fait", "bien",
            "texte", "phrase",
        ],
    },
    LatinProfile {
        code: "de",
        name: "German",
        unigrams: [
            0.0652, 0.0189, 0.0273, 0.0508, 0.1640, 0.0166, 0.0301, 0.0458, 0.0655, 0.0027, 0.0142,
            0.0344, 0.0253, 0.0978, 0.0259, 0.0067, 0.0002, 0.0700, 0.0727, 0.0615, 0.0417, 0.0085,
            0.0192, 0.0003, 0.0004, 0.0113,
        ],
        bigrams: &[
            "en", "er", "ch", "de", "ei", "ie", "in", "ne", "nd", "te", "ge", "un", "st", "be",
            "es", "an", "re", "se", "sc", "he", "ic", "au", "ng", "di", "le", "da", "si", "it",
            "ss", "we", "ra", "ar", "ve", "zu", "or", "is", "ma", "al", "li", "na",
        ],
        stopwords: &[
            "der", "die", "und", "in", "den", "von", "zu", "das", "mit", "sich", "des", "auf",
            "fur", "ist", "im", "dem", "nicht", "ein", "eine", "als", "auch", "es", "an", "aus",
            "er", "hat", "dass", "sie", "nach", "wird", "bei", "einer", "um", "war", "sind",
            "noch", "oder", "text", "daten",
        ],
    },
    LatinProfile {
        code: "pt",
        name: "Portuguese",
        unigrams: [
            0.1463, 0.0104, 0.0388, 0.0499, 0.1257, 0.0102, 0.0130, 0.0078, 0.0619, 0.0040, 0.0002,
            0.0278, 0.0474, 0.0445, 0.0974, 0.0252, 0.0120, 0.0653, 0.0681, 0.0434, 0.0364, 0.0158,
            0.0004, 0.0025, 0.0001, 0.0047,
        ],
        bigrams: &[
            "de", "os", "es", "as", "ra", "ao", "do", "da", "em", "er", "ar", "en", "co", "nt",
            "se", "re", "or", "te", "qu", "ma", "pa", "ue", "me", "st", "um", "ca", "na", "po",
            "in", "pr", "al", "ro", "to", "le", "ta", "io", "lh", "nh", "ch", "ss",
        ],
        stopwords: &[
            "de", "que", "do", "da", "em", "um", "para", "com", "nao", "uma", "os", "no", "se",
            "na", "por", "mais", "as", "dos", "como", "mas", "foi", "ao", "ele", "das", "tem",
            "seu", "sua", "ou", "ser", "quando", "muito", "nos", "ja", "esta", "tambem", "texto",
            "frase",
        ],
    },
    LatinProfile {
        code: "it",
        name: "Italian",
        unigrams: [
            0.1174, 0.0093, 0.0450, 0.0374, 0.1179, 0.0115, 0.0164, 0.0064, 0.1014, 0.0001, 0.0001,
            0.0651, 0.0251, 0.0688, 0.0983, 0.0306, 0.0051, 0.0637, 0.0498, 0.0562, 0.0301, 0.0210,
            0.0003, 0.0001, 0.0002, 0.0118,
        ],
        bigrams: &[
            "er", "re", "la", "to", "di", "in", "on", "en", "ch", "ta", "co", "le", "el", "de",
            "ti", "si", "an", "al", "te", "he", "ne", "nt", "ra", "pe", "no", "ar", "st", "li",
            "or", "un", "pr", "ma", "me", "po", "io", "ri", "ci", "se", "at", "ll",
        ],
        stopwords: &[
            "di", "che", "la", "il", "un", "per", "in", "una", "sono", "non", "si", "da", "con",
            "del", "le", "al", "piu", "ma", "come", "ha", "nel", "della", "questo", "degli",
            "anche", "tra", "sul", "stati", "tutto", "essere", "questa", "dalla", "alle", "testo",
            "frase",
        ],
    },
    LatinProfile {
        code: "tr",
        name: "Turkish",
        unigrams: [
            0.1192, 0.0284, 0.0146, 0.0471, 0.0891, 0.0046, 0.0239, 0.0121, 0.0860, 0.0003, 0.0468,
            0.0592, 0.0375, 0.0749, 0.0248, 0.0089, 0.0000, 0.0672, 0.0480, 0.0331, 0.0495, 0.0096,
            0.0000, 0.0000, 0.0334, 0.0150,
        ],
        bigrams: &[
            "ar", "er", "la", "le", "en", "in", "an", "da", "de", "ir", "li", "ak", "ek", "ri",
            "ka", "ya", "il", "bi", "or", "un", "si", "ma", "me", "di", "ik", "ve", "du", "bu",
            "al", "as", "ra", "na", "ni", "ta", "te", "ol", "ic", "ki", "ul", "nd",
        ],
        stopwords: &[
            "ve", "bir", "bu", "da", "de", "icin", "ile", "ne", "var", "cok", "ama", "daha",
            "gibi", "kadar", "olarak", "mi", "ki", "ben", "sen", "biz", "siz", "her", "sey",
            "degil", "ancak", "cunku", "veya", "hem", "gore", "sonra", "once", "uzerinde", "yeni",
            "kendi", "metin", "cumle", "veri",
        ],
    },
    LatinProfile {
        code: "pl",
        name: "Polish",
        unigrams: [
            0.0891, 0.0147, 0.0396, 0.0325, 0.0766, 0.0030, 0.0142, 0.0108, 0.0821, 0.0228, 0.0351,
            0.0392, 0.0280, 0.0572, 0.0775, 0.0313, 0.0014, 0.0469, 0.0432, 0.0398, 0.0250, 0.0004,
            0.0465, 0.0002, 0.0376, 0.0564,
        ],
        bigrams: &[
            "ie", "ni", "na", "cz", "ow", "sz", "rz", "st", "po", "pr", "ze", "en", "dz", "do",
            "wy", "ko", "wa", "ch", "ia", "zy", "ej", "ne", "an", "ro", "to", "za", "li", "ma",
            "si", "ra", "re", "sk", "je", "le", "od", "mi", "ci", "ta", "we", "ny",
        ],
        stopwords: &[
            "na", "do", "nie", "sie", "to", "ze", "jest", "co", "jak", "za", "po", "od", "przez",
            "dla", "ale", "czy", "tak", "jego", "jej", "lub", "przy", "juz", "tylko", "tym",
            "przed", "pod", "nad", "bardzo", "ten", "ta", "te", "oraz", "tekst", "zdanie", "dane",
        ],
    },
    LatinProfile {
        code: "nl",
        name: "Dutch",
        unigrams: [
            0.0749, 0.0158, 0.0124, 0.0593, 0.1891, 0.0081, 0.0340, 0.0238, 0.0650, 0.0146, 0.0225,
            0.0357, 0.0221, 0.1003, 0.0606, 0.0157, 0.0001, 0.0641, 0.0373, 0.0679, 0.0199, 0.0285,
            0.0152, 0.0004, 0.0003, 0.0139,
        ],
        bigrams: &[
            "en", "de", "er", "an", "ee", "va", "he", "te", "et", "ge", "st", "op", "in", "ve",
            "le", "on", "da", "re", "nd", "ie", "aa", "oo", "or", "be", "me", "ch", "oe", "ij",
            "at", "al", "se", "el", "di", "ar", "vo", "it", "li", "we", "ma", "ke",
        ],
        stopwords: &[
            "de", "van", "een", "het", "en", "in", "is", "op", "te", "dat", "die", "voor", "met",
            "zijn", "niet", "aan", "er", "om", "als", "maar", "hij", "zij", "uit", "bij", "nog",
            "door", "naar", "tot", "we", "je", "over", "wel", "dan", "meer", "hun", "veel",
            "wordt", "tekst", "zin",
        ],
    },
    LatinProfile {
        code: "sv",
        name: "Swedish",
        unigrams: [
            0.0938, 0.0154, 0.0149, 0.0470, 0.1015, 0.0203, 0.0286, 0.0209, 0.0582, 0.0061, 0.0314,
            0.0528, 0.0347, 0.0854, 0.0448, 0.0184, 0.0002, 0.0843, 0.0659, 0.0769, 0.0192, 0.0242,
            0.0014, 0.0016, 0.0071, 0.0007,
        ],
        bigrams: &[
            "en", "er", "de", "et", "ar", "an", "st", "in", "te", "at", "tt", "na", "re", "om",
            "ch", "or", "al", "le", "ra", "nd", "oc", "so", "ti", "li", "fo", "av", "me", "se",
            "sk", "va", "il", "ng", "ll", "ka", "un", "si", "la", "pr", "tr", "vi",
        ],
        stopwords: &[
            "och", "att", "det", "som", "en", "pa", "ar", "av", "for", "med", "till", "den", "har",
            "inte", "om", "ett", "men", "var", "jag", "de", "fran", "vi", "kan", "sa", "sig",
            "nar", "ut", "efter", "eller", "vara", "ha", "vid", "ska", "han", "hon", "text",
        ],
    },
    LatinProfile {
        code: "ro",
        name: "Romanian",
        unigrams: [
            0.1120, 0.0110, 0.0520, 0.0340, 0.1140, 0.0120, 0.0100, 0.0050, 0.1050, 0.0030, 0.0010,
            0.0450, 0.0310, 0.0650, 0.0410, 0.0320, 0.0001, 0.0700, 0.0450, 0.0610, 0.0630, 0.0120,
            0.0002, 0.0010, 0.0002, 0.0140,
        ],
        bigrams: &[
            "de", "in", "re", "ea", "le", "cu", "pe", "ar", "st", "te", "ca", "un", "ul", "la",
            "ce", "ne", "or", "er", "ri", "nt", "ma", "si", "es", "ti", "sa", "pr", "co", "se",
            "al", "lu", "ro", "ta", "el", "di", "na", "pa", "tr", "po", "me", "va",
        ],
        stopwords: &[
            "de", "si", "in", "la", "cu", "pe", "un", "o", "sau", "este", "care", "nu", "din",
            "pentru", "ca", "mai", "ce", "sunt", "a", "fost", "se", "al", "ale", "cel", "dar",
            "prin", "dupa", "cat", "cand", "tot", "text", "date",
        ],
    },
    LatinProfile {
        code: "id",
        name: "Indonesian",
        unigrams: [
            0.1750, 0.0250, 0.0050, 0.0410, 0.0780, 0.0040, 0.0440, 0.0190, 0.0880, 0.0090, 0.0520,
            0.0360, 0.0420, 0.1030, 0.0230, 0.0290, 0.0001, 0.0560, 0.0520, 0.0540, 0.0530, 0.0040,
            0.0050, 0.0002, 0.0140, 0.0010,
        ],
        bigrams: &[
            "an", "ng", "en", "me", "da", "er", "ka", "in", "be", "ya", "di", "la", "sa", "pe",
            "ra", "se", "ke", "ma", "ba", "te", "ti", "ta", "na", "at", "pa", "al", "un", "ar",
            "ak", "le", "ha", "ri", "ia", "tu", "ku", "ya", "si", "ny", "su", "pr",
        ],
        stopwords: &[
            "yang", "dan", "di", "ke", "dari", "ini", "itu", "untuk", "dengan", "pada", "adalah",
            "tidak", "dalam", "akan", "juga", "atau", "ada", "oleh", "bisa", "sebagai", "sudah",
            "saya", "mereka", "kita", "kami", "lebih", "saat", "karena", "teks", "kalimat", "data",
        ],
    },
];

/// Map ASCII and common European Latin diacritics onto `0..26` for language frequency & word profiling.
pub fn fold_latin_char(ch: char) -> Option<u8> {
    if ch.is_ascii_alphabetic() {
        return Some(ch.to_ascii_lowercase() as u8 - b'a');
    }
    Some(match ch {
        'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ă' | 'ą' | 'À' | 'Á' | 'Â' | 'Ã' | 'Ä' | 'Å' | 'Ă'
        | 'Ą' => 0, // a
        'ç' | 'ć' | 'č' | 'ĉ' | 'Ç' | 'Ć' | 'Č' | 'Ĉ' => 2, // c
        'ď' | 'đ' | 'Ď' | 'Đ' => 3,                         // d
        'è' | 'é' | 'ê' | 'ë' | 'ě' | 'ę' | 'ē' | 'È' | 'É' | 'Ê' | 'Ë' | 'Ě' | 'Ę' | 'Ē' => {
            4
        } // e
        'ğ' | 'ĝ' | 'Ğ' | 'Ĝ' => 6,                         // g
        'ì' | 'í' | 'î' | 'ï' | 'ı' | 'ī' | 'Ì' | 'Í' | 'Î' | 'Ï' | 'İ' | 'Ī' => 8, // i
        'ł' | 'ľ' | 'ĺ' | 'Ł' | 'Ľ' | 'Ĺ' => 11,            // l
        'ñ' | 'ń' | 'ň' | 'Ñ' | 'Ń' | 'Ň' => 13,            // n
        'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ő' | 'Ò' | 'Ó' | 'Ô' | 'Õ' | 'Ö' | 'Ø' | 'Ő' => {
            14
        } // o
        'ř' | 'ŕ' | 'Ř' | 'Ŕ' => 17,                        // r
        'ś' | 'š' | 'ş' | 'ș' | 'ß' | 'Ś' | 'Š' | 'Ş' | 'Ș' | 'ẞ' => 18, // s
        'ť' | 'ţ' | 'ț' | 'Ť' | 'Ţ' | 'Ț' => 19,            // t
        'ù' | 'ú' | 'û' | 'ü' | 'ů' | 'ű' | 'ū' | 'Ù' | 'Ú' | 'Û' | 'Ü' | 'Ů' | 'Ű' | 'Ū' => {
            20
        } // u
        'ý' | 'ÿ' | 'Ý' | 'Ÿ' => 24,                        // y
        'ź' | 'ż' | 'ž' | 'Ź' | 'Ż' | 'Ž' => 25,            // z
        _ => return None,
    })
}

fn fold_word(word: &str) -> Option<String> {
    let mut out = String::with_capacity(word.len());
    for ch in word.chars() {
        let idx = fold_latin_char(ch)?;
        out.push(char::from(b'a' + idx));
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

#[derive(Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
enum ScriptGroup {
    Latin,
    Tamil,
    Devanagari,
    Arabic,
    Cyrillic,
    Han,
    Kana,
    Hangul,
    Greek,
    Hebrew,
    Thai,
    Bengali,
    OtherLetter,
    Common,
    Suspicious,
}

impl ScriptGroup {
    const fn label(self) -> &'static str {
        match self {
            Self::Latin => "Latin",
            Self::Tamil => "Tamil",
            Self::Devanagari => "Devanagari",
            Self::Arabic => "Arabic",
            Self::Cyrillic => "Cyrillic",
            Self::Han | Self::Kana | Self::Hangul => "CJK",
            Self::Greek => "Greek",
            Self::Hebrew => "Hebrew",
            Self::Thai => "Thai",
            Self::Bengali => "Bengali",
            Self::OtherLetter => "other",
            Self::Common | Self::Suspicious => "common",
        }
    }
}

fn classify_scalar(ch: char) -> ScriptGroup {
    let cp = u32::from(ch);
    if is_unsafe_terminal_char(ch)
        || ch == '\u{FFFD}'
        || matches!(cp, 0x2000..=0x200B | 0x202F | 0x205F | 0xE000..=0xF8FF | 0xF0000..=0x10FFFF)
        || matches!(cp, 0x2E80..=0x2FDF | 0x3190..=0x31EF | 0x3200..=0x4DBF | 0x4DC0..=0x4DFF | 0xFFF0..=0xFFFD)
    {
        // Note: CJK radicals/kangxi/Yijing hexagrams/CJK Ext-A/EN-QUADs catch Base64 & UTF-16 byte-swap artifacts.
        return ScriptGroup::Suspicious;
    }
    if ch.is_ascii_whitespace()
        || ch.is_ascii_digit()
        || ch.is_ascii_punctuation()
        || matches!(
            cp,
            0x00A0..=0x00BF
                | 0x060C
                | 0x061B
                | 0x061F
                | 0x0640
                | 0x0660..=0x0669
                | 0x06F0..=0x06F9
                | 0x0964..=0x0965
                | 0x2010..=0x2027
                | 0x2030..=0x205E
                | 0x2060..=0x2065
                | 0x20A0..=0x20CF
                | 0x3000..=0x303F
                | 0xFF01..=0xFF0F
                | 0xFF1A..=0xFF20
                | 0xFF3B..=0xFF40
                | 0xFF5B..=0xFF65
        )
    {
        return ScriptGroup::Common;
    }
    if ch.is_ascii_alphabetic()
        || matches!(
            cp,
            0x00C0..=0x024F | 0x1E00..=0x1EFF | 0x2C60..=0x2C7F | 0xA720..=0xA7FF
        )
    {
        return ScriptGroup::Latin;
    }
    if matches!(cp, 0x0B80..=0x0BFF) {
        return ScriptGroup::Tamil;
    }
    if matches!(cp, 0x0900..=0x097F | 0xA8E0..=0xA8FF | 0x1CD0..=0x1CFF) {
        return ScriptGroup::Devanagari;
    }
    if matches!(cp, 0x0600..=0x06FF | 0x0750..=0x077F | 0x08A0..=0x08FF | 0xFB50..=0xFDFF | 0xFE70..=0xFEFF)
    {
        return ScriptGroup::Arabic;
    }
    if matches!(cp, 0x0400..=0x052F | 0x2DE0..=0x2DFF | 0xA640..=0xA69F | 0x1C80..=0x1C8F) {
        return ScriptGroup::Cyrillic;
    }
    if matches!(cp, 0x4E00..=0x9FFF) {
        return ScriptGroup::Han;
    }
    if matches!(cp, 0x3040..=0x30FF | 0x31F0..=0x31FF | 0xFF66..=0xFF9F) {
        return ScriptGroup::Kana;
    }
    if matches!(cp, 0xAC00..=0xD7AF | 0x1100..=0x11FF | 0x3130..=0x318F) {
        return ScriptGroup::Hangul;
    }
    if matches!(cp, 0x0370..=0x03FF | 0x1F00..=0x1FFF) {
        return ScriptGroup::Greek;
    }
    if matches!(cp, 0x0590..=0x05FF) {
        return ScriptGroup::Hebrew;
    }
    if matches!(cp, 0x0E00..=0x0E7F) {
        return ScriptGroup::Thai;
    }
    if matches!(cp, 0x0980..=0x09FF) {
        return ScriptGroup::Bengali;
    }
    if ch.is_alphabetic() {
        return ScriptGroup::OtherLetter;
    }
    ScriptGroup::Suspicious
}

const COMMON_CJK_CHARS: &[char] = &[
    '的', '一', '是', '了', '我', '不', '在', '人', '有', '这', '中', '大', '为', '上', '个', '国',
    '和', '地', '到', '以', '说', '时', '要', '就', '出', '会', '可', '也', '你', '对', '生', '能',
    '而', '子', '那', '得', '于', '着', '下', '自', '之', '年', '过', '发', '后', '作', '里', '用',
    '道', '行', '所', '然', '家', '种', '事', '成', '方', '多', '经', '么', '去', '法', '学', '如',
    '都', '同', '现', '当', '没', '动', '面', '起', '看', '定', '天', '分', '还', '进', '好', '小',
    '部', '其', '些', '主', '样', '理', '心', '她', '本', '前', '开', '但', '因', '只', '从', '想',
    '实', '日', '军', '无', '意', '力', '文', '字', '数', '据', '密', '码', '系', '统', '全', '测',
    '试', '分', '析', '安', '全', '语', '言', '处', '理',
];

pub fn evaluate_text(
    data: &[u8],
    allowed_langs: &[String],
    looks_encoded_blob: bool,
) -> TextEvaluation {
    if data.is_empty() || looks_encoded_blob {
        return TextEvaluation::default();
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return TextEvaluation::default();
    };

    let mut total_chars = 0usize;
    let mut unsafe_chars = 0usize;
    let mut suspicious_chars = 0usize;
    let mut whitespace_chars = 0usize;
    let mut punctuation_chars = 0usize;
    let mut cjk_punct_chars = 0usize;
    let mut latin_counts = [0usize; 26];
    let mut latin_total = 0usize;
    let mut latin_nonascii_diacritics = 0usize;
    let mut latin_vowels = 0usize;
    let mut non_latin_letters = 0usize;

    let mut script_tally: [usize; 12] = [0; 12]; // Tamil, Devanagari, Arabic, Cyrillic, Han, Kana, Hangul, Greek, Hebrew, Thai, Bengali, Other
    let mut non_latin_unique: std::collections::HashSet<char> = std::collections::HashSet::new();
    let mut common_han_hits = 0usize;

    for ch in text.chars() {
        total_chars += 1;
        if is_unsafe_terminal_char(ch) {
            unsafe_chars += 1;
        }
        if matches!(ch, ' ' | '\n' | '\r' | '\t' | '\u{3000}') {
            whitespace_chars += 1;
        }
        if ch.is_ascii_punctuation()
            || matches!(
                u32::from(ch),
                0x060C
                    | 0x061B
                    | 0x061F
                    | 0x0964
                    | 0x0965
                    | 0x3001
                    | 0x3002
                    | 0xFF01
                    | 0xFF0C
                    | 0xFF1F
            )
        {
            punctuation_chars += 1;
        }
        if matches!(
            ch,
            '。' | '，' | '、' | '？' | '！' | '：' | '；' | '「' | '」' | '（' | '）'
        ) {
            cjk_punct_chars += 1;
        }

        let group = classify_scalar(ch);
        match group {
            ScriptGroup::Suspicious => suspicious_chars += 1,
            ScriptGroup::Common => {}
            ScriptGroup::Latin => {
                if !ch.is_ascii() {
                    latin_nonascii_diacritics += 1;
                }
                if let Some(idx) = fold_latin_char(ch) {
                    latin_counts[usize::from(idx)] += 1;
                    latin_total += 1;
                    if matches!(idx, 0 | 4 | 8 | 14 | 20 | 24) {
                        latin_vowels += 1;
                    }
                }
            }
            ScriptGroup::Tamil => {
                non_latin_letters += 1;
                script_tally[0] += 1;
                non_latin_unique.insert(ch);
            }
            ScriptGroup::Devanagari => {
                non_latin_letters += 1;
                script_tally[1] += 1;
                non_latin_unique.insert(ch);
            }
            ScriptGroup::Arabic => {
                non_latin_letters += 1;
                script_tally[2] += 1;
                non_latin_unique.insert(ch);
            }
            ScriptGroup::Cyrillic => {
                non_latin_letters += 1;
                script_tally[3] += 1;
                non_latin_unique.insert(ch);
            }
            ScriptGroup::Han => {
                non_latin_letters += 1;
                script_tally[4] += 1;
                non_latin_unique.insert(ch);
                if COMMON_CJK_CHARS.contains(&ch) {
                    common_han_hits += 1;
                }
            }
            ScriptGroup::Kana => {
                non_latin_letters += 1;
                script_tally[5] += 1;
                non_latin_unique.insert(ch);
            }
            ScriptGroup::Hangul => {
                non_latin_letters += 1;
                script_tally[6] += 1;
                non_latin_unique.insert(ch);
            }
            ScriptGroup::Greek => {
                non_latin_letters += 1;
                script_tally[7] += 1;
                non_latin_unique.insert(ch);
            }
            ScriptGroup::Hebrew => {
                non_latin_letters += 1;
                script_tally[8] += 1;
                non_latin_unique.insert(ch);
            }
            ScriptGroup::Thai => {
                non_latin_letters += 1;
                script_tally[9] += 1;
                non_latin_unique.insert(ch);
            }
            ScriptGroup::Bengali => {
                non_latin_letters += 1;
                script_tally[10] += 1;
                non_latin_unique.insert(ch);
            }
            ScriptGroup::OtherLetter => {
                non_latin_letters += 1;
                script_tally[11] += 1;
                non_latin_unique.insert(ch);
            }
        }
    }

    if total_chars == 0 || unsafe_chars * 50 > total_chars {
        return TextEvaluation::default();
    }

    // Evaluate Non-Latin script coherence first when dominant non-Latin chars are present (§7.3, T-23).
    if non_latin_letters >= 6
        && non_latin_letters * 2 >= latin_total.max(1)
        && suspicious_chars * 20 <= total_chars
    {
        return evaluate_non_latin(
            text,
            total_chars,
            non_latin_letters,
            whitespace_chars,
            punctuation_chars,
            cjk_punct_chars,
            &script_tally,
            non_latin_unique.len(),
            common_han_hits,
        );
    }

    // Evaluate Latin-script language profiles + unknown-language Latin coherence (§7.3, T-31).
    if latin_total >= 12 && suspicious_chars == 0 {
        return evaluate_latin(
            text,
            total_chars,
            whitespace_chars,
            punctuation_chars,
            latin_total,
            latin_vowels,
            latin_nonascii_diacritics,
            &latin_counts,
            allowed_langs,
        );
    }

    TextEvaluation::default()
}

#[allow(clippy::too_many_arguments)]
fn evaluate_non_latin(
    text: &str,
    total_chars: usize,
    non_latin_letters: usize,
    whitespace_chars: usize,
    punctuation_chars: usize,
    cjk_punct_chars: usize,
    script_tally: &[usize; 12],
    unique_non_latin: usize,
    common_han_hits: usize,
) -> TextEvaluation {
    // Allow normal script extensions: Japanese = Han + Kana; Korean = spaced Hangul (+ common Han).
    let han_kana = script_tally[4] + script_tally[5];
    let allow_hangul_han = script_tally[4] == 0
        || (whitespace_chars >= 2
            && script_tally[6] >= script_tally[4] * 3
            && common_han_hits * 3 >= script_tally[4]);
    let hangul_han = if allow_hangul_han {
        script_tally[6] + script_tally[4]
    } else {
        0
    };
    let single_best = script_tally
        .iter()
        .enumerate()
        .max_by_key(|&(_, count)| *count)
        .map(|(idx, &count)| (idx, count))
        .unwrap_or((11, 0));

    let (dominant_group, dominant_count) = if han_kana >= hangul_han
        && han_kana >= single_best.1
        && (script_tally[4] > 0 || script_tally[5] > 0)
    {
        (ScriptGroup::Han, han_kana)
    } else if allow_hangul_han && hangul_han > single_best.1 && script_tally[6] > 0 {
        (ScriptGroup::Hangul, hangul_han)
    } else {
        let g = match single_best.0 {
            0 => ScriptGroup::Tamil,
            1 => ScriptGroup::Devanagari,
            2 => ScriptGroup::Arabic,
            3 => ScriptGroup::Cyrillic,
            4 => ScriptGroup::Han,
            5 => ScriptGroup::Kana,
            6 => ScriptGroup::Hangul,
            7 => ScriptGroup::Greek,
            8 => ScriptGroup::Hebrew,
            9 => ScriptGroup::Thai,
            10 => ScriptGroup::Bengali,
            _ => ScriptGroup::OtherLetter,
        };
        (g, single_best.1)
    };

    if matches!(dominant_group, ScriptGroup::OtherLetter) {
        return TextEvaluation::default();
    }

    let coherence = (dominant_count as f64) / (non_latin_letters as f64);
    if coherence < 0.80 {
        return TextEvaluation::default();
    }

    let is_cjk_or_thai = matches!(
        dominant_group,
        ScriptGroup::Han | ScriptGroup::Kana | ScriptGroup::Hangul | ScriptGroup::Thai
    );
    let ws_ratio = (whitespace_chars as f64) / (total_chars as f64);
    let type_token_ratio = (unique_non_latin as f64) / (non_latin_letters.max(1) as f64);

    if is_cjk_or_thai {
        let korean_needs_spaces = matches!(dominant_group, ScriptGroup::Hangul)
            && non_latin_letters >= 20
            && whitespace_chars == 0;
        if korean_needs_spaces {
            return TextEvaluation::default();
        }
        let has_kana_or_hangul_or_punct = script_tally[5] * 10 >= non_latin_letters
            || (matches!(dominant_group, ScriptGroup::Hangul) && whitespace_chars > 0)
            || cjk_punct_chars > 0
            || punctuation_chars > 0
            || whitespace_chars > 0;
        let common_han_rate = if script_tally[4] > 0 {
            (common_han_hits as f64) / (script_tally[4] as f64)
        } else {
            0.0
        };
        let has_han_repetition_and_common = common_han_hits >= 3
            && common_han_rate >= 0.20
            && (non_latin_letters < 20 || type_token_ratio <= 0.88);
        if !has_kana_or_hangul_or_punct && !has_han_repetition_and_common {
            return TextEvaluation::default();
        }
        // Guard against pure Base64 decoded as UTF-16 where every code point is an ASCII-pair Han char.
        if script_tally[4] > 0
            && script_tally[5] == 0
            && cjk_punct_chars == 0
            && whitespace_chars == 0
            && (common_han_hits < 3 || common_han_rate < 0.20)
        {
            return TextEvaluation::default();
        }
    } else {
        // Spaced non-Latin scripts (Tamil, Devanagari, Arabic, Cyrillic, Greek, Hebrew, Bengali).
        let words: Vec<&str> = text.split_whitespace().collect();
        let avg_word_chars = if words.is_empty() {
            total_chars as f64
        } else {
            (words.iter().map(|w| w.chars().count()).sum::<usize>() as f64) / (words.len() as f64)
        };
        if (total_chars >= 20 && ws_ratio < 0.04) || avg_word_chars > 24.0 {
            return TextEvaluation::default();
        }
        // Reject completely uniform garbage across large scalar sets if zero repeated chars on medium samples.
        if non_latin_letters >= 40 && type_token_ratio > 0.90 && whitespace_chars < 2 {
            return TextEvaluation::default();
        }
    }

    let script = dominant_group.label();
    let struct_bonus = if cjk_punct_chars > 0 || punctuation_chars > 0 || whitespace_chars >= 2 {
        0.07
    } else {
        0.0
    };
    let det_score = (0.82 + 0.10 * coherence + struct_bonus).clamp(0.0, 0.96);
    let stat_score = (0.78 + 0.15 * coherence).clamp(0.0, 0.95);

    TextEvaluation {
        kind: TextKind::NonLatinScript { script },
        language: None,
        script,
        det_score,
        stat_score,
        reason: Some(format!(
            "coherent {script} text ({:.0}% script coherence)",
            coherence * 100.0
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_latin(
    text: &str,
    total_chars: usize,
    whitespace_chars: usize,
    punctuation_chars: usize,
    latin_total: usize,
    latin_vowels: usize,
    latin_nonascii_diacritics: usize,
    latin_counts: &[usize; 26],
    allowed_langs: &[String],
) -> TextEvaluation {
    let words: Vec<String> = text
        .split(|ch: char| !ch.is_alphabetic())
        .filter_map(fold_word)
        .collect();
    if words.is_empty() {
        return TextEvaluation::default();
    }
    let word_chars: usize = words.iter().map(String::len).sum();
    let avg_word_len = (word_chars as f64) / (words.len() as f64);
    let ws_ratio = (whitespace_chars as f64) / (total_chars.max(1) as f64);
    let vowel_ratio = (latin_vowels as f64) / (latin_total.max(1) as f64);
    let lc = latin_total as f64;

    // Index of coincidence over folded a..z letters (uniform random ~= 0.0385; European text ~= 0.058..0.082).
    let ioc = if latin_total >= 2 {
        let num: u128 = latin_counts
            .iter()
            .map(|&c| {
                let cu = c as u128;
                cu * cu.saturating_sub(1)
            })
            .sum();
        let lcu = latin_total as u128;
        (num as f64) / ((lcu * (lcu - 1)) as f64)
    } else {
        0.0
    };

    // Structural natural-word sanity gate: rejects random ASCII letters with spaces.
    let mut words_with_vowel = 0usize;
    let mut max_cons_run = 0usize;
    for w in &words {
        let mut has_v = false;
        let mut cons_run = 0usize;
        for b in w.bytes() {
            if matches!(b, b'a' | b'e' | b'i' | b'o' | b'u' | b'y') {
                has_v = true;
                cons_run = 0;
            } else {
                cons_run += 1;
                max_cons_run = max_cons_run.max(cons_run);
            }
        }
        if has_v || w.len() == 1 {
            words_with_vowel += 1;
        }
    }
    let word_vowel_frac = (words_with_vowel as f64) / (words.len() as f64);

    if total_chars >= 20 && ws_ratio < 0.06 {
        return TextEvaluation::default();
    }
    if !(0.22..=0.65).contains(&vowel_ratio) || avg_word_len > 12.0 || word_vowel_frac < 0.72 {
        return TextEvaluation::default();
    }
    if latin_total >= 45 && max_cons_run >= 8 {
        return TextEvaluation::default();
    }

    {
        #[cfg(feature = "lang-packs")]
        let extra = NON_EN_LATIN_PROFILES.iter();
        #[cfg(not(feature = "lang-packs"))]
        let extra = std::iter::empty::<&LatinProfile>();

        let mut best_match: Option<(&LatinProfile, f64, f64, f64, f64)> = None;
        for profile in std::iter::once(&ENGLISH_PROFILE).chain(extra) {
            if !allowed_langs.is_empty() && !allowed_langs.iter().any(|l| l == profile.code) {
                continue;
            }
            let chi2: f64 = latin_counts
                .iter()
                .zip(profile.unigrams.iter())
                .map(|(&obs, &exp_p)| {
                    let exp = (lc * exp_p).max(0.5);
                    let diff = (obs as f64) - exp;
                    (diff * diff) / exp
                })
                .sum::<f64>()
                / lc.max(1.0);

            let mut bg_total = 0usize;
            let mut bg_hits = 0usize;
            for w in &words {
                for pair in w.as_bytes().windows(2) {
                    if let Ok(bg) = std::str::from_utf8(pair) {
                        bg_total += 1;
                        if profile.bigrams.contains(&bg) {
                            bg_hits += 1;
                        }
                    }
                }
            }
            let bg_rate = if bg_total > 0 {
                (bg_hits as f64) / (bg_total as f64)
            } else {
                0.0
            };

            let sw_chars: usize = words
                .iter()
                .filter(|w| profile.stopwords.contains(&w.as_str()))
                .map(String::len)
                .sum();
            let sw_cov = (sw_chars as f64) / (word_chars.max(1) as f64);

            let chi_fit = (-chi2 / 2.2).exp().clamp(0.0, 1.0);
            let diacritic_bonus = if profile.code != "en" && latin_nonascii_diacritics > 0 {
                0.04
            } else {
                0.0
            };
            let combined = (0.46 * chi_fit
                + 0.36 * (bg_rate / 0.45).min(1.0)
                + 0.18 * (sw_cov / 0.30).min(1.0)
                + diacritic_bonus)
                .clamp(0.0, 1.0);
            if best_match.is_none_or(|(_, best_s, _, _, _)| combined > best_s) {
                best_match = Some((profile, combined, chi2, bg_rate, sw_cov));
            }
        }

        if let Some((profile, combined, chi2, bg_rate, sw_cov)) = best_match {
            let ioc_ok = latin_total < 40 || ioc >= 0.048;
            let evidence_ok = if profile.code == "en" {
                sw_cov >= 0.14 && chi2 <= 1.05 && bg_rate >= 0.25 && word_vowel_frac >= 0.80
            } else {
                (sw_cov >= 0.14 && chi2 <= 1.25 && bg_rate >= 0.22)
                    || (chi2 <= 0.70 && bg_rate >= 0.30 && ioc >= 0.055)
            };
            if ioc_ok && evidence_ok && combined >= 0.66 {
                let det_score = (0.80 + 0.16 * combined).clamp(0.80, 0.96);
                return TextEvaluation {
                    kind: TextKind::LatinLanguage {
                        code: profile.code,
                        name: profile.name,
                    },
                    language: Some(profile.code),
                    script: "Latin",
                    det_score,
                    stat_score: combined.max(0.75),
                    reason: Some(format!(
                        "{} language profile ({}, cov {:.0}%)",
                        profile.name,
                        profile.code,
                        sw_cov * 100.0
                    )),
                };
            }
        }
    }

    // Fallback for valid unprofiled Latin-script languages (§7.3): requires coherent spacing,
    // natural IoC >= 0.056, vowels, and Pan-Latin frequency plausibility (blocks shifted/random ASCII).
    let allow_unknown = allowed_langs.is_empty() || allowed_langs.iter().any(|l| l == "unknown");
    let pan_latin_chi2 = {
        const PAN_LATIN: [f64; 26] = [
            0.095, 0.015, 0.032, 0.042, 0.125, 0.014, 0.018, 0.020, 0.074, 0.005, 0.012, 0.046,
            0.030, 0.068, 0.072, 0.024, 0.005, 0.062, 0.064, 0.064, 0.038, 0.012, 0.008, 0.002,
            0.010, 0.007,
        ];
        latin_counts
            .iter()
            .zip(PAN_LATIN.iter())
            .map(|(&obs, &exp_p)| {
                let exp = (lc * exp_p).max(0.5);
                let diff = (obs as f64) - exp;
                (diff * diff) / exp
            })
            .sum::<f64>()
            / lc.max(1.0)
    };
    if allow_unknown
        && latin_total >= 40
        && words.len() >= 5
        && ioc >= 0.056
        && pan_latin_chi2 <= 1.25
        && ws_ratio >= 0.075
        && word_vowel_frac >= 0.85
        && max_cons_run <= 5
        && (punctuation_chars > 0 || avg_word_len <= 9.5)
    {
        return TextEvaluation {
            kind: TextKind::UnknownLatin,
            language: Some("unknown"),
            script: "Latin",
            det_score: 0.62,
            stat_score: 0.80,
            reason: Some("unknown-language Latin text (natural structure and IoC)".to_owned()),
        };
    }

    let _ = (latin_nonascii_diacritics, allowed_langs);
    TextEvaluation::default()
}

/// Minimum normalized letter chi-squared against allowed Latin language profiles (for shift/key pre-ranking).
pub fn best_latin_chi2_bytes(data: &[u8], allowed_langs: &[String]) -> f64 {
    let mut counts = [0usize; 26];
    let mut n = 0usize;
    if let Ok(text) = std::str::from_utf8(data) {
        for ch in text.chars() {
            if let Some(idx) = fold_latin_char(ch) {
                counts[usize::from(idx)] += 1;
                n += 1;
            }
        }
    } else {
        for &b in data {
            if b.is_ascii_alphabetic() {
                counts[usize::from(b.to_ascii_lowercase() - b'a')] += 1;
                n += 1;
            }
        }
    }
    best_latin_chi2(&counts, n, allowed_langs)
}

/// Return target unigram weights when `--lang` selects a single Latin profile, else English unigrams.
pub fn target_unigrams_for(allowed_langs: &[String]) -> &'static [f64; 26] {
    #[cfg(feature = "lang-packs")]
    if allowed_langs.len() == 1 {
        let code = allowed_langs[0].as_str();
        if let Some(p) = NON_EN_LATIN_PROFILES.iter().find(|p| p.code == code) {
            return &p.unigrams;
        }
    }
    let _ = allowed_langs;
    &EN_UNIGRAMS
}

/// Return target frequent bigrams when `--lang` selects a single Latin profile, else English bigrams.
pub fn target_bigrams_for(allowed_langs: &[String]) -> &'static [&'static str] {
    #[cfg(feature = "lang-packs")]
    if allowed_langs.len() == 1 {
        let code = allowed_langs[0].as_str();
        if let Some(p) = NON_EN_LATIN_PROFILES.iter().find(|p| p.code == code) {
            return p.bigrams;
        }
    }
    let _ = allowed_langs;
    ENGLISH_PROFILE.bigrams
}

/// Return target function stopwords when `--lang` selects a single Latin profile, else English stopwords.
pub fn target_stopwords_for(allowed_langs: &[String]) -> &'static [&'static str] {
    #[cfg(feature = "lang-packs")]
    if allowed_langs.len() == 1 {
        let code = allowed_langs[0].as_str();
        if let Some(p) = NON_EN_LATIN_PROFILES.iter().find(|p| p.code == code) {
            return p.stopwords;
        }
    }
    let _ = allowed_langs;
    ENGLISH_PROFILE.stopwords
}

fn best_latin_chi2(counts: &[usize; 26], n: usize, allowed_langs: &[String]) -> f64 {
    if n == 0 {
        return f64::INFINITY;
    }
    let nf = n as f64;
    #[cfg(feature = "lang-packs")]
    let extra = NON_EN_LATIN_PROFILES.iter();
    #[cfg(not(feature = "lang-packs"))]
    let extra = std::iter::empty::<&LatinProfile>();

    let mut best = f64::INFINITY;
    for profile in std::iter::once(&ENGLISH_PROFILE).chain(extra) {
        if !allowed_langs.is_empty() && !allowed_langs.iter().any(|l| l == profile.code) {
            continue;
        }
        let chi2: f64 = counts
            .iter()
            .zip(profile.unigrams.iter())
            .map(|(&obs, &exp_p)| {
                let exp = (nf * exp_p).max(1e-6);
                let diff = (obs as f64) - exp;
                (diff * diff) / exp
            })
            .sum::<f64>()
            / nf;
        if chi2 < best {
            best = chi2;
        }
    }
    if best.is_finite() {
        best
    } else {
        counts
            .iter()
            .zip(EN_UNIGRAMS.iter())
            .map(|(&obs, &exp_p)| {
                let exp = (nf * exp_p).max(1e-6);
                let diff = (obs as f64) - exp;
                (diff * diff) / exp
            })
            .sum::<f64>()
            / nf
    }
}
