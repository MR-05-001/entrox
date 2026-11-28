use std::fmt;
use std::io::{self, Write};

/// Display a field without interpreting controls. Never use this for payload bytes.
pub(crate) fn visible(text: &str) -> Visible<'_> {
    Visible(text)
}

pub(crate) struct Visible<'a>(&'a str);

impl fmt::Display for Visible<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut start = 0;
        for (index, ch) in self.0.char_indices() {
            if escape(ch) {
                f.write_str(&self.0[start..index])?;
                write!(f, "\\u{{{:04X}}}", u32::from(ch))?;
                start = index + ch.len_utf8();
            }
        }
        f.write_str(&self.0[start..])
    }
}

fn escape(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061c}'
                | '\u{200e}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
        )
}

pub(crate) fn diagnostic(message: &str) {
    let _ = writeln!(io::stderr().lock(), "entrox: {}", visible(message));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_every_c0_del_and_c1_control() {
        for value in (0..=0x1f).chain(0x7f..=0x9f) {
            let text = char::from_u32(value).unwrap().to_string();
            assert_eq!(visible(&text).to_string(), format!("\\u{{{value:04X}}}"));
        }
    }

    #[test]
    fn displays_osc_csi_and_bidi_as_literal_text() {
        let input = "\x1b]52;c;data\x07\u{009b}0m\u{202e}rtl\u{2069}";
        assert_eq!(
            visible(input).to_string(),
            r"\u{001B}]52;c;data\u{0007}\u{009B}0m\u{202E}rtl\u{2069}"
        );
        for value in [0x061c, 0x200e, 0x200f]
            .into_iter()
            .chain(0x2028..=0x202e)
            .chain(0x2066..=0x2069)
        {
            let text = char::from_u32(value).unwrap().to_string();
            assert_eq!(visible(&text).to_string(), format!("\\u{{{value:04X}}}"));
        }
    }

    #[test]
    fn preserves_ordinary_unicode_text() {
        let input = "Mañana, தமிழ், مرحبا, 🙂";
        assert_eq!(visible(input).to_string(), input);
    }
}
