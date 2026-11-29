use std::io::{self, BufRead, IsTerminal, Write};

use entrox_core::EntroxError;

use crate::{cli::ManualArgs, command_io, tty};

struct ManualPage {
    topic: &'static str,
    aliases: &'static [&'static str],
    roff: &'static str,
}

const PAGES: &[ManualPage] = &[
    ManualPage {
        topic: "entrox",
        aliases: &["main", "1"],
        roff: include_str!("../../../docs/man/entrox.1"),
    },
    ManualPage {
        topic: "analyze",
        aliases: &["entrox-analyze"],
        roff: include_str!("../../../docs/man/entrox-analyze.1"),
    },
    ManualPage {
        topic: "auto",
        aliases: &["entrox-auto"],
        roff: include_str!("../../../docs/man/entrox-auto.1"),
    },
    ManualPage {
        topic: "inspect",
        aliases: &["entrox-inspect"],
        roff: include_str!("../../../docs/man/entrox-inspect.1"),
    },
    ManualPage {
        topic: "doctor",
        aliases: &["entrox-doctor"],
        roff: include_str!("../../../docs/man/entrox-doctor.1"),
    },
    ManualPage {
        topic: "bench",
        aliases: &["entrox-bench"],
        roff: include_str!("../../../docs/man/entrox-bench.1"),
    },
    ManualPage {
        topic: "encode",
        aliases: &["entrox-encode"],
        roff: include_str!("../../../docs/man/entrox-encode.1"),
    },
    ManualPage {
        topic: "decode",
        aliases: &["entrox-decode"],
        roff: include_str!("../../../docs/man/entrox-decode.1"),
    },
    ManualPage {
        topic: "encrypt",
        aliases: &["entrox-encrypt"],
        roff: include_str!("../../../docs/man/entrox-encrypt.1"),
    },
    ManualPage {
        topic: "decrypt",
        aliases: &["entrox-decrypt"],
        roff: include_str!("../../../docs/man/entrox-decrypt.1"),
    },
    ManualPage {
        topic: "keygen",
        aliases: &["entrox-keygen"],
        roff: include_str!("../../../docs/man/entrox-keygen.1"),
    },
    ManualPage {
        topic: "compress",
        aliases: &["entrox-compress"],
        roff: include_str!("../../../docs/man/entrox-compress.1"),
    },
    ManualPage {
        topic: "decompress",
        aliases: &["entrox-decompress"],
        roff: include_str!("../../../docs/man/entrox-decompress.1"),
    },
    ManualPage {
        topic: "hash",
        aliases: &["entrox-hash"],
        roff: include_str!("../../../docs/man/entrox-hash.1"),
    },
    ManualPage {
        topic: "verify",
        aliases: &["entrox-verify"],
        roff: include_str!("../../../docs/man/entrox-verify.1"),
    },
    ManualPage {
        topic: "pipe",
        aliases: &["entrox-pipe"],
        roff: include_str!("../../../docs/man/entrox-pipe.1"),
    },
    ManualPage {
        topic: "list",
        aliases: &["entrox-list"],
        roff: include_str!("../../../docs/man/entrox-list.1"),
    },
    ManualPage {
        topic: "explain",
        aliases: &["entrox-explain"],
        roff: include_str!("../../../docs/man/entrox-explain.1"),
    },
    ManualPage {
        topic: "manual",
        aliases: &["entrox-manual"],
        roff: include_str!("../../../docs/man/entrox-manual.1"),
    },
    ManualPage {
        topic: "envelope",
        aliases: &["entrox-envelope", "5"],
        roff: include_str!("../../../docs/man/entrox-envelope.5"),
    },
    ManualPage {
        topic: "algorithms",
        aliases: &["algo", "entrox-algorithms", "7"],
        roff: include_str!("../../../docs/man/entrox-algorithms.7"),
    },
];

pub(super) fn run_manual(args: &ManualArgs) -> Result<(), EntroxError> {
    let query = args
        .topic
        .as_deref()
        .unwrap_or("entrox")
        .trim()
        .to_ascii_lowercase();
    if query == "topics" {
        let stdout = command_io::stdout()?;
        let mut lock = stdout.lock();
        writeln!(lock, "Available manual topics:")?;
        for page in PAGES {
            writeln!(lock, "  {}", page.topic)?;
        }
        lock.flush()?;
        return Ok(());
    }

    let normalized = query.strip_prefix("entrox-").unwrap_or(query.as_str());
    let page = PAGES
        .iter()
        .find(|p| p.topic == normalized || p.aliases.contains(&query.as_str()))
        .ok_or(EntroxError::Usage(
            "unknown manual topic; try: entrox, analyze, auto, inspect, doctor, bench, encode, decode, encrypt, decrypt, keygen, compress, decompress, hash, verify, pipe, list, explain, manual, envelope, algorithms",
        ))?;

    let rendered = render_roff(page.roff);
    let stdout = command_io::stdout()?;
    let interactive_tty = !args.no_pager
        && stdout.is_terminal()
        && command_io::stdin_if_connected()
            .map(|stdin| stdin.is_terminal())
            .unwrap_or(false);

    if !interactive_tty {
        let mut lock = stdout.lock();
        lock.write_all(rendered.as_bytes())?;
        lock.flush()?;
        return Ok(());
    }

    run_tty_pager(&rendered, &stdout)
}

pub(crate) fn render_roff(roff: &str) -> String {
    let mut lines_out: Vec<String> = Vec::new();
    let mut indent = 0usize;
    let mut tp_pending_tag = false;
    let mut in_tp_body = false;

    for raw_line in roff.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.starts_with(".\\\"")
            || line.starts_with(".ie ")
            || line.starts_with(".el ")
            || line.starts_with(".ds ")
        {
            continue;
        }

        if line == ".PP" || line == ".LP" || line == ".P" {
            tp_pending_tag = false;
            in_tp_body = false;
            push_blank(&mut lines_out);
            continue;
        }
        if line == ".br" {
            continue;
        }
        if line == ".RS" {
            indent = indent.saturating_add(4);
            continue;
        }
        if line == ".RE" {
            indent = indent.saturating_sub(4);
            continue;
        }
        if line == ".TP" {
            push_blank(&mut lines_out);
            tp_pending_tag = true;
            in_tp_body = false;
            continue;
        }
        if let Some(rest) = line.strip_prefix(".TH ") {
            tp_pending_tag = false;
            in_tp_body = false;
            let tokens = split_roff_tokens(rest);
            let title = tokens
                .first()
                .map(|s| s.to_ascii_uppercase())
                .unwrap_or_default();
            let sec = tokens.get(1).cloned().unwrap_or_default();
            if sec.is_empty() {
                lines_out.push(sanitize_line(&title));
            } else {
                lines_out.push(sanitize_line(&format!("{title}({sec})")));
            }
            lines_out.push(String::new());
            continue;
        }
        if let Some(rest) = line.strip_prefix(".SH ") {
            tp_pending_tag = false;
            in_tp_body = false;
            indent = 0;
            push_blank(&mut lines_out);
            lines_out.push(sanitize_line(&clean_macro_arg(rest)));
            continue;
        }
        if let Some(rest) = line.strip_prefix(".SS ") {
            tp_pending_tag = false;
            in_tp_body = false;
            indent = 2;
            push_blank(&mut lines_out);
            lines_out.push(format!("  {}", sanitize_line(&clean_macro_arg(rest))));
            continue;
        }
        if let Some(rest) = line.strip_prefix(".B ") {
            let text = clean_macro_arg(rest);
            emit_indented(
                &mut lines_out,
                &text,
                current_indent(indent, tp_pending_tag, in_tp_body),
            );
            if tp_pending_tag {
                tp_pending_tag = false;
                in_tp_body = true;
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix(".I ") {
            let text = clean_macro_arg(rest);
            emit_indented(
                &mut lines_out,
                &text,
                current_indent(indent, tp_pending_tag, in_tp_body),
            );
            if tp_pending_tag {
                tp_pending_tag = false;
                in_tp_body = true;
            }
            continue;
        }
        if let Some(rest) = line
            .strip_prefix(".BR ")
            .or_else(|| line.strip_prefix(".BI "))
            .or_else(|| line.strip_prefix(".IR "))
            .or_else(|| line.strip_prefix(".RB "))
            .or_else(|| line.strip_prefix(".RI "))
        {
            let joined = split_roff_tokens(rest).concat();
            emit_indented(
                &mut lines_out,
                &joined,
                current_indent(indent, tp_pending_tag, in_tp_body),
            );
            if tp_pending_tag {
                tp_pending_tag = false;
                in_tp_body = true;
            }
            continue;
        }
        if line.starts_with('.') {
            continue;
        }

        let cleaned = unescape_roff(line);
        if cleaned.trim().is_empty() {
            push_blank(&mut lines_out);
            tp_pending_tag = false;
            in_tp_body = false;
            continue;
        }
        emit_indented(
            &mut lines_out,
            &cleaned,
            current_indent(indent, tp_pending_tag, in_tp_body),
        );
        if tp_pending_tag {
            tp_pending_tag = false;
            in_tp_body = true;
        }
    }

    let mut out = lines_out.join("\n");
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn current_indent(base: usize, tp_tag: bool, tp_body: bool) -> usize {
    if tp_tag {
        base + 4
    } else if tp_body {
        base + 8
    } else {
        base + 4
    }
}

fn push_blank(out: &mut Vec<String>) {
    if out.last().is_some_and(|l| !l.is_empty()) {
        out.push(String::new());
    }
}

fn emit_indented(out: &mut Vec<String>, text: &str, spaces: usize) {
    let sanitized = sanitize_line(text);
    let prefix = " ".repeat(spaces);
    out.push(format!("{prefix}{sanitized}"));
}

fn clean_macro_arg(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed);
    unescape_roff(stripped)
}

fn split_roff_tokens(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
            }
            ' ' | '\t' if !in_quotes => {
                if !cur.is_empty() {
                    tokens.push(unescape_roff(&cur));
                    cur.clear();
                }
                while matches!(chars.peek(), Some(' ' | '\t')) {
                    chars.next();
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        tokens.push(unescape_roff(&cur));
    }
    tokens
}

fn unescape_roff(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.peek().copied() {
            Some('-') => {
                chars.next();
                out.push('-');
            }
            Some(' ') => {
                chars.next();
                out.push(' ');
            }
            Some('\\') | Some('e') => {
                chars.next();
                out.push('\\');
            }
            Some('_') => {
                chars.next();
                out.push('_');
            }
            Some('&') | Some('|') | Some('^') | Some('0') => {
                chars.next();
            }
            Some('f') => {
                chars.next();
                match chars.peek().copied() {
                    Some('(') => {
                        chars.next();
                        let _ = chars.next();
                        let _ = chars.next();
                    }
                    Some('[') => {
                        chars.next();
                        for ch in chars.by_ref() {
                            if ch == ']' {
                                break;
                            }
                        }
                    }
                    Some(_) => {
                        chars.next();
                    }
                    None => {}
                }
            }
            Some('(') => {
                chars.next();
                let c1 = chars.next();
                let c2 = chars.next();
                match (c1, c2) {
                    (Some('a'), Some('q')) => out.push('\''),
                    (Some('d'), Some('q')) => out.push('"'),
                    (Some('e'), Some('m')) => out.push_str("--"),
                    (Some('e'), Some('n')) => out.push('-'),
                    _ => {}
                }
            }
            Some('*') => {
                chars.next();
                if chars.peek() == Some(&'(') {
                    chars.next();
                    let c1 = chars.next();
                    let c2 = chars.next();
                    if (c1, c2) == (Some('A'), Some('q')) {
                        out.push('\'');
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn sanitize_line(text: &str) -> String {
    tty::visible(text).to_string()
}

fn run_tty_pager(content: &str, stdout: &io::Stdout) -> Result<(), EntroxError> {
    const PAGE_LINES: usize = 22;
    let lines: Vec<&str> = content.lines().collect();
    if lines.len() <= PAGE_LINES {
        let mut lock = stdout.lock();
        lock.write_all(content.as_bytes())?;
        lock.flush()?;
        return Ok(());
    }

    let stdin = io::stdin();
    let mut stdin_lock = stdin.lock();
    let mut offset = 0usize;
    let mut last_query: Option<String> = None;

    loop {
        let end = (offset + PAGE_LINES).min(lines.len());
        {
            let mut lock = stdout.lock();
            for line in &lines[offset..end] {
                writeln!(lock, "{line}")?;
            }
            write!(
                lock,
                "-- entrox manual ({}-{} / {}) [Enter:next b:back /pat:search n:next g:top G:end q:quit] -- ",
                offset + 1,
                end,
                lines.len()
            )?;
            lock.flush()?;
        }

        let mut cmd = String::new();
        if stdin_lock.read_line(&mut cmd)? == 0 {
            break;
        }
        let trimmed = cmd.trim();
        if trimmed == "q" || trimmed == "Q" {
            break;
        } else if trimmed == "b" || trimmed == "B" {
            offset = offset.saturating_sub(PAGE_LINES);
        } else if trimmed == "g" {
            offset = 0;
        } else if trimmed == "G" {
            offset = lines.len().saturating_sub(PAGE_LINES);
        } else if let Some(pat) = trimmed.strip_prefix('/') {
            let needle = pat.trim().to_ascii_lowercase();
            if !needle.is_empty() {
                if let Some(pos) = find_from(&lines, offset + 1, &needle) {
                    offset = pos;
                } else {
                    writeln!(stdout.lock(), "[pattern not found]")?;
                }
                last_query = Some(needle);
            }
        } else if trimmed == "n" {
            if let Some(ref needle) = last_query {
                if let Some(pos) = find_from(&lines, offset + 1, needle) {
                    offset = pos;
                } else {
                    writeln!(stdout.lock(), "[no further match]")?;
                }
            }
        } else if end >= lines.len() {
            break;
        } else {
            offset = (offset + PAGE_LINES).min(lines.len().saturating_sub(PAGE_LINES));
        }
    }

    Ok(())
}

fn find_from(lines: &[&str], start: usize, needle: &str) -> Option<usize> {
    lines
        .iter()
        .enumerate()
        .skip(start.min(lines.len()))
        .find(|(_, line)| line.to_ascii_lowercase().contains(needle))
        .map(|(idx, _)| idx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unescapes_roff_backslashes_fonts_and_zero_width_markers() {
        assert_eq!(unescape_roff(r"\&.so path\e\-file\_a"), r".so path\-file_a");
        assert_eq!(unescape_roff(r"\f[BI]bold\f[R]"), "bold");
        assert_eq!(unescape_roff(r"\(aqyes\(dq"), "'yes\"");
    }
}
