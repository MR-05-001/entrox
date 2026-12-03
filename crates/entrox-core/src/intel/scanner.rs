use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::bytes::Regex;
use serde::Serialize;

use crate::crypto::fernet;
use crate::error::EntroxError;
use crate::formats::{inspect_jwt, inspect_pem};
use crate::intel::sampler::SampledInput;
use crate::intel::solver::{
    solve_auto_with_ledger, validate_auto_options, AutoOutcome, AutoResultEntry, SolverOptions,
};
use crate::intel::stats::{analyze_bytes, is_unsafe_terminal_char};
use crate::intel::{AnalysisStatus, BudgetLedger, MemReservation};

const MAX_SCAN_BYTES: usize = 4 * 1024 * 1024;
const MAX_SCAN_FINDINGS: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanTokenKind {
    Jwt,
    CtfFlag,
    PemBlock,
    FernetToken,
    HashHex,
    EncodedBlob,
}

impl ScanTokenKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Jwt => "jwt",
            Self::CtfFlag => "ctf_flag",
            Self::PemBlock => "pem_block",
            Self::FernetToken => "fernet_token",
            Self::HashHex => "hash_hex",
            Self::EncodedBlob => "encoded_blob",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ScanFinding {
    pub kind: ScanTokenKind,
    pub offset: usize,
    pub length: usize,
    pub preview: String,
    pub details: Option<String>,
    pub peeled_status: Option<AnalysisStatus>,
    pub peeled_results: Vec<AutoResultEntry>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ScanReport {
    pub scanned_bytes: usize,
    pub truncated: bool,
    pub findings: Vec<ScanFinding>,
}

struct ScannerPatterns {
    jwt: Regex,
    ctf_prefix: AhoCorasick,
    ctf_flag: Regex,
    pem_begin: Regex,
    fernet: Regex,
    blob: Regex,
}

static PATTERNS: OnceLock<ScannerPatterns> = OnceLock::new();

fn patterns() -> &'static ScannerPatterns {
    PATTERNS.get_or_init(|| ScannerPatterns {
        jwt: Regex::new(r"(?-u:(?:^|[^A-Za-z0-9_-])([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]*){2,4}))")
            .expect("valid jwt regex"),
        ctf_prefix: AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::LeftmostFirst)
            .build(["flag{", "ctf{", "entrox{", "token{", "secret{"])
            .expect("valid aho-corasick"),
        ctf_flag: Regex::new(r"(?i-u:\b(?:flag|ctf|entrox|token|secret)\{([^\r\n{}]+)\})")
            .expect("valid ctf regex"),
        pem_begin: Regex::new(r"-----BEGIN ([A-Z0-9 -]{1,64})-----")
            .expect("valid pem begin regex"),
        fernet: Regex::new(r"(?-u:(?:^|[^A-Za-z0-9_-])(g[A-P][A-Za-z0-9_-]{96,}={0,2}))")
            .expect("valid fernet regex"),
        blob: Regex::new(r#"(?-u:(?:^|[\s=:;,{(\["'<>])([A-Za-z0-9+/_-]{16,}={0,2}))"#)
            .expect("valid blob regex"),
    })
}

struct FoundSpan<'a> {
    offset: usize,
    end: usize,
    kind: ScanTokenKind,
    preview: String,
    details: Option<String>,
    target: Option<&'a [u8]>,
}

struct ScanSpans<'a, 'b> {
    spans: Vec<FoundSpan<'a>>,
    reservations: Vec<MemReservation>,
    ledger: &'b BudgetLedger,
    count_by_kind: [usize; 6],
    truncated: bool,
}

impl<'a> ScanSpans<'a, '_> {
    fn push(&mut self, span: FoundSpan<'a>) -> Result<bool, EntroxError> {
        let count = &mut self.count_by_kind[span.kind as usize];
        if *count == MAX_SCAN_FINDINGS {
            self.truncated = true;
            return Ok(false);
        }
        let bytes = std::mem::size_of::<FoundSpan<'_>>()
            + span.preview.capacity()
            + span.details.as_ref().map_or(0, String::capacity);
        self.reservations.push(self.ledger.try_reserve_mem(bytes)?);
        *count += 1;
        self.spans.push(span);
        Ok(true)
    }
}

/// Extract embedded tokens from a byte slice and peel evidence with one shared budget.
pub fn scan_and_peel(data: &[u8], opts: &SolverOptions) -> Result<ScanReport, EntroxError> {
    let ledger = BudgetLedger::new(opts.max_memory_bytes, opts.max_nodes, opts.timeout);
    let window = &data[..data.len().min(MAX_SCAN_BYTES)];
    scan_window(window, data.len() > window.len(), opts, &ledger)
}

/// Scan a verified prefix of the original input with the main analysis budget.
pub fn scan_auto_outcome(
    sampled: &mut SampledInput,
    opts: &SolverOptions,
    ledger: &BudgetLedger,
    outcome: &mut AutoOutcome,
) -> Result<Option<ScanReport>, EntroxError> {
    if !opts.scan
        || matches!(
            outcome.status,
            AnalysisStatus::Guardrail | AnalysisStatus::TruncatedByTimeout
        )
    {
        return Ok(None);
    }
    let scan = scan_sampled_and_peel(sampled, opts, ledger);
    outcome.budget = ledger.snapshot();
    match scan {
        Ok(report) => {
            if matches!(
                outcome.status,
                AnalysisStatus::NoSolution | AnalysisStatus::Ambiguous
            ) && !report.findings.is_empty()
            {
                outcome.status = AnalysisStatus::ScanOnly;
                outcome.exit_code = 0;
            }
            Ok(Some(report))
        }
        Err(error @ EntroxError::Timeout) => {
            outcome.status = AnalysisStatus::TruncatedByTimeout;
            outcome.exit_code = error.exit_code();
            outcome.warnings.push("scan timed out".into());
            Ok(None)
        }
        Err(error @ EntroxError::Guardrail(guardrail)) => {
            outcome.status = AnalysisStatus::Guardrail;
            outcome.exit_code = error.exit_code();
            outcome.warnings.push(guardrail.to_string());
            outcome.guardrail = Some(guardrail);
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// Extract and peel tokens from the original input under the supplied ledger.
pub fn scan_sampled_and_peel(
    sampled: &mut SampledInput,
    opts: &SolverOptions,
    ledger: &BudgetLedger,
) -> Result<ScanReport, EntroxError> {
    let total = sampled.windows.total_bytes;
    let budget_bytes = total.min(MAX_SCAN_BYTES as u64) as usize;
    let _mem = ledger.try_reserve_mem(budget_bytes)?;
    let window = sampled.read_scan_prefix_checked(budget_bytes, ledger)?;
    scan_window(&window, total > window.len() as u64, opts, ledger)
}

fn scan_window(
    window: &[u8],
    truncated: bool,
    opts: &SolverOptions,
    ledger: &BudgetLedger,
) -> Result<ScanReport, EntroxError> {
    validate_auto_options(opts)?;
    ledger.check_cancelled()?;
    let pat = patterns();
    let mut collector = ScanSpans {
        spans: Vec::new(),
        reservations: Vec::new(),
        ledger,
        count_by_kind: [0; 6],
        truncated,
    };

    for cap in pat.jwt.captures_iter(window) {
        ledger.check_cancelled()?;
        let Some(tok) = cap.get(1) else { continue };
        if tok.len() > 16_384
            || window
                .get(tok.end())
                .is_some_and(|&b| b == b'.' || is_base64url(b))
        {
            continue;
        }
        if let Some(jwt) = inspect_jwt(tok.as_bytes()) {
            let details = format!(
                "jwt kind={} alg={}{}",
                jwt.kind,
                sanitize_token(jwt.alg.as_deref().unwrap_or("unknown")),
                if jwt.warnings.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", jwt.warnings.join("; "))
                }
            );
            if !collector.push(FoundSpan {
                offset: tok.start(),
                end: tok.end(),
                kind: ScanTokenKind::Jwt,
                preview: sanitize_bytes(tok.as_bytes()),
                details: Some(details),
                target: None,
            })? {
                break;
            }
        }
    }

    for cap in pat.pem_begin.captures_iter(window) {
        ledger.check_cancelled()?;
        let (Some(begin), Some(label)) = (cap.get(0), cap.get(1)) else {
            continue;
        };
        let label = std::str::from_utf8(label.as_bytes()).expect("ASCII PEM label");
        let end_marker = format!("-----END {label}-----");
        let search_start = begin.end();
        let search_end = (search_start + 65_536).min(window.len());
        let Some(rel_end) = window[search_start..search_end]
            .windows(end_marker.len())
            .position(|bytes| bytes == end_marker.as_bytes())
        else {
            continue;
        };
        let end = search_start + rel_end + end_marker.len();
        let block = &window[begin.start()..end];
        let infos = inspect_pem(block);
        let Some(pem) = infos
            .first()
            .filter(|pem| pem.base64_valid && pem.decoded_bytes > 0)
        else {
            continue;
        };
        let details = format!(
            "PEM {} ({} decoded bytes{})",
            pem.label,
            pem.decoded_bytes,
            if pem.encrypted { ", encrypted" } else { "" }
        );
        if !collector.push(FoundSpan {
            offset: begin.start(),
            end,
            kind: ScanTokenKind::PemBlock,
            preview: sanitize_bytes(block),
            details: Some(details),
            target: None,
        })? {
            break;
        }
    }

    for cap in pat.fernet.captures_iter(window) {
        ledger.check_cancelled()?;
        let Some(tok) = cap.get(1) else { continue };
        if tok.len() > 8192
            || window
                .get(tok.end())
                .is_some_and(|&b| b == b'=' || is_base64url(b))
        {
            continue;
        }
        if let Some(meta) = fernet::parse_header_metadata(tok.as_bytes()) {
            if !collector.push(FoundSpan {
                offset: tok.start(),
                end: tok.end(),
                kind: ScanTokenKind::FernetToken,
                preview: sanitize_bytes(tok.as_bytes()),
                details: Some(format!(
                    "Fernet v{:#04x} ts={} ct={}B",
                    meta.version, meta.timestamp, meta.ciphertext_bytes
                )),
                target: None,
            })? {
                break;
            }
        }
    }

    if pat.ctf_prefix.is_match(window) {
        for cap in pat.ctf_flag.captures_iter(window) {
            ledger.check_cancelled()?;
            let (Some(full), Some(inner)) = (cap.get(0), cap.get(1)) else {
                continue;
            };
            if inner.len() > 512 {
                continue;
            }
            if !collector.push(FoundSpan {
                offset: full.start(),
                end: full.end(),
                kind: ScanTokenKind::CtfFlag,
                preview: sanitize_bytes(full.as_bytes()),
                details: Some("matched CTF/token pattern".to_owned()),
                target: Some(inner.as_bytes()),
            })? {
                break;
            }
        }
    }

    for cap in pat.blob.captures_iter(window) {
        ledger.check_cancelled()?;
        let Some(m) = cap.get(1) else { continue };
        if m.len() > 8192
            || collector
                .spans
                .iter()
                .any(|s| m.start() < s.end && m.end() > s.offset)
        {
            continue;
        }
        let bytes = m.as_bytes();
        let algo_hint = match bytes.len() {
            32 => Some("MD5/128-bit hex"),
            40 => Some("SHA-1/160-bit hex"),
            64 => Some("SHA-256/BLAKE3 hex"),
            128 => Some("SHA-512/512-bit hex"),
            _ => None,
        };
        let (kind, details) =
            if let Some(hint) = algo_hint.filter(|_| bytes.iter().all(u8::is_ascii_hexdigit)) {
                (ScanTokenKind::HashHex, Some(hint.to_owned()))
            } else if looks_like_high_diversity_blob(bytes) {
                (ScanTokenKind::EncodedBlob, None)
            } else {
                continue;
            };
        let _ = collector.push(FoundSpan {
            offset: m.start(),
            end: m.end(),
            kind,
            preview: sanitize_bytes(bytes),
            details,
            target: Some(bytes),
        })?;
    }

    ledger.check_cancelled()?;
    collector
        .spans
        .sort_by_key(|item| (item.offset, item.kind as u8));
    let truncated = collector.truncated || collector.spans.len() > MAX_SCAN_FINDINGS;
    collector.spans.truncate(MAX_SCAN_FINDINGS);
    let mut findings = Vec::with_capacity(collector.spans.len());
    let mut sub_opts = opts.clone();
    sub_opts.scan = false;
    sub_opts.top = sub_opts.top.min(2);

    for span in collector.spans {
        ledger.check_cancelled()?;
        let mut peeled_status = None;
        let mut peeled_results = Vec::new();
        if let Some(payload) = span.target.filter(|payload| payload.len() >= 8) {
            if ledger.remaining_nodes() > 0 {
                let sub_ledger = ledger.with_node_limit(80);
                let _mem = ledger.try_reserve_mem(payload.len().saturating_mul(2))?;
                let mut sampled = SampledInput::from_bytes(payload);
                let outcome = solve_auto_with_ledger(&mut sampled, &sub_opts, None, &sub_ledger)?;
                ledger.check_cancelled()?;
                if !outcome.results.is_empty() && outcome.status != AnalysisStatus::NoSolution {
                    peeled_status = Some(outcome.status);
                    peeled_results = outcome.results;
                }
            }
        }
        findings.push(ScanFinding {
            kind: span.kind,
            offset: span.offset,
            length: span.end - span.offset,
            preview: span.preview,
            details: span.details,
            peeled_status,
            peeled_results,
        });
    }

    Ok(ScanReport {
        scanned_bytes: window.len(),
        truncated,
        findings,
    })
}

fn is_base64url(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

fn sanitize_bytes(bytes: &[u8]) -> String {
    sanitize_token(&String::from_utf8_lossy(bytes))
}

fn looks_like_high_diversity_blob(bytes: &[u8]) -> bool {
    if bytes.len() < 16 {
        return false;
    }
    // Reject obvious snake_case or plain hyphenated prose words.
    if bytes.contains(&b'_') && bytes.iter().all(|&b| b.is_ascii_lowercase() || b == b'_') {
        return false;
    }
    let stats = analyze_bytes(bytes);
    if stats.distinct_bytes < 6 || stats.entropy < 2.8 {
        return false;
    }
    if bytes.iter().all(u8::is_ascii_hexdigit) && bytes.len().is_multiple_of(2) {
        return stats.distinct_bytes >= 8;
    }
    let has_upper = bytes.iter().any(u8::is_ascii_uppercase);
    let has_lower = bytes.iter().any(u8::is_ascii_lowercase);
    let has_digit_or_sym = bytes
        .iter()
        .any(|&b| b.is_ascii_digit() || matches!(b, b'+' | b'/' | b'=' | b'-'));
    (has_digit_or_sym && (has_upper || has_lower)) || (has_upper && has_lower && bytes.len() >= 20)
}

fn sanitize_token(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars().take(120) {
        if is_unsafe_terminal_char(ch) {
            use std::fmt::Write as _;
            let _ = write!(out, "\\u{{{:04X}}}", u32::from(ch));
        } else {
            out.push(ch);
        }
    }
    if raw.chars().count() > 120 {
        out.push_str("...");
    }
    out
}
