pub mod langs;
pub mod sampler;
pub mod scanner;
pub mod scorer;
pub mod solver;
pub mod stats;
pub(crate) mod tier2;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::{EntroxError, Guardrail};
use crate::registry::Operation;
use crate::traits::Direction;

pub const DEFAULT_MAX_DEPTH: usize = 8;
pub const DEFAULT_BEAM_WIDTH: usize = 5;
pub const DEFAULT_MAX_NODES: usize = 500;
pub const DEFAULT_TIMEOUT_MS: u64 = 3_000;
pub const DEFAULT_MAX_EXPANSION: u64 = 100;
pub const DEFAULT_MIN_CONFIDENCE: f64 = 0.75;
pub const DEFAULT_TOP_RESULTS: usize = 5;
pub const SHORT_INPUT_THRESHOLD: usize = 16;

/// Calibrated numeric constants for Tier-1 intelligence (`§7.8`).
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct CalibratedConfig {
    pub gamma_det: f64,
    pub gamma_stat: f64,
    pub shrink_n: f64,
    pub chain_conf_weight: f64,
    pub chain_term_weight: f64,
    pub depth_penalty: f64,
    pub weak_gain_min: f64,
    pub dict_cov_min: f64,
    pub multiple_cmp_k: f64,
    pub ambiguity_margin: f64,
}

impl Default for CalibratedConfig {
    fn default() -> Self {
        Self {
            gamma_det: 0.70,
            gamma_stat: 0.35,
            shrink_n: 24.0,
            chain_conf_weight: 0.35,
            chain_term_weight: 0.65,
            depth_penalty: 0.01,
            weak_gain_min: 0.15,
            dict_cov_min: 0.60,
            multiple_cmp_k: 0.03,
            ambiguity_margin: 0.03,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ChainStep {
    pub operation: Operation,
    pub direction: Direction,
    pub param: Option<u8>,
    pub param_text: Option<String>,
    pub layer_confidence_bps: u32,
}

impl Drop for ChainStep {
    fn drop(&mut self) {
        self.param.zeroize();
        self.param_text.zeroize();
    }
}

impl ChainStep {
    pub fn new(
        operation: Operation,
        direction: Direction,
        param: Option<u8>,
        layer_confidence: f64,
    ) -> Self {
        Self::with_text(operation, direction, param, None, layer_confidence)
    }

    pub fn with_text(
        operation: Operation,
        direction: Direction,
        param: Option<u8>,
        param_text: Option<String>,
        layer_confidence: f64,
    ) -> Self {
        Self {
            operation,
            direction,
            param,
            param_text,
            layer_confidence_bps: (layer_confidence.clamp(0.0, 1.0) * 10_000.0).round() as u32,
        }
    }

    pub fn layer_confidence(&self) -> f64 {
        f64::from(self.layer_confidence_bps) / 10_000.0
    }

    pub fn params_map(&self) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        match self.operation {
            Operation::Caesar => {
                if let Some(val) = self.param {
                    map.insert("shift".to_owned(), val.to_string());
                }
            }
            Operation::Xor => {
                if let Some(val) = self.param {
                    map.insert("key".to_owned(), format!("0x{val:02x}"));
                }
            }
            Operation::Railfence => {
                if let Some(val) = self.param {
                    map.insert("rails".to_owned(), val.to_string());
                }
            }
            Operation::Bitrotate => {
                if let Some(val) = self.param {
                    map.insert("bits".to_owned(), val.to_string());
                }
            }
            Operation::RepeatingXor
            | Operation::Vigenere
            | Operation::Beaufort
            | Operation::Affine
            | Operation::Substitution => {
                if let Some(val) = &self.param_text {
                    map.insert("key".to_owned(), val.clone());
                }
            }
            _ => {}
        }
        map
    }

    pub fn param_arg(&self) -> Option<String> {
        match self.operation {
            Operation::Caesar => self.param.map(|val| format!("shift={val}")),
            Operation::Xor => self.param.map(|val| format!("key=0x{val:02x}")),
            Operation::Railfence => self.param.map(|val| format!("rails={val}")),
            Operation::Bitrotate => self.param.map(|val| format!("bits={val}")),
            Operation::RepeatingXor
            | Operation::Vigenere
            | Operation::Beaufort
            | Operation::Affine
            | Operation::Substitution => self.param_text.as_ref().map(|val| format!("key={val}")),
            _ => None,
        }
    }
}

pub fn format_repeating_xor_key(key: &[u8]) -> String {
    if key.iter().all(|&b| (0x21..=0x7E).contains(&b))
        && !key.starts_with(b"hex:")
        && !key.starts_with(b"0x")
    {
        String::from_utf8(key.to_vec()).expect("ASCII")
    } else {
        let mut s = String::from("hex:");
        for &b in key {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
        }
        s
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisStatus {
    Solved,
    ScanOnly,
    NoSolution,
    Ambiguous,
    Unsupported,
    CryptoWall,
    TruncatedByTimeout,
    Guardrail,
    Error,
}

impl AnalysisStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Solved => "solved",
            Self::ScanOnly => "scan_only",
            Self::NoSolution => "no_solution",
            Self::Ambiguous => "ambiguous",
            Self::Unsupported => "unsupported",
            Self::CryptoWall => "crypto_wall",
            Self::TruncatedByTimeout => "truncated_by_timeout",
            Self::Guardrail => "guardrail",
            Self::Error => "error",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputKind {
    Text,
    Binary,
    File,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EncryptedKind {
    Age,
    Entx,
    Fernet,
}

impl EncryptedKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Age => "age",
            Self::Entx => "entx",
            Self::Fernet => "fernet",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct DetectedFormat {
    pub magic: Option<String>,
    pub mime: Option<&'static str>,
    pub structured: Option<&'static str>,
    pub encrypted: Option<EncryptedKind>,
    pub unsupported_container: Option<&'static str>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BudgetSnapshot {
    pub nodes: usize,
    pub elapsed_ms: u64,
    pub peak_mem_bytes: usize,
}

/// Shared cooperative cancellation and atomic RAM ledger (§7.2 / V4).
#[derive(Clone, Debug)]
pub struct BudgetLedger {
    current_mem: Arc<AtomicUsize>,
    peak_mem: Arc<AtomicUsize>,
    max_memory_bytes: usize,
    expansion_limit: u64,
    cancelled: Arc<AtomicBool>,
    timed_out: Arc<AtomicBool>,
    nodes: Arc<AtomicUsize>,
    max_nodes: usize,
    deadline: Option<Instant>,
    started: Instant,
}

impl BudgetLedger {
    pub fn new(max_memory_bytes: usize, max_nodes: usize, timeout: Option<Duration>) -> Self {
        let started = Instant::now();
        let deadline = timeout.and_then(|d| {
            if d.is_zero() {
                None
            } else {
                started.checked_add(d)
            }
        });
        Self {
            current_mem: Arc::new(AtomicUsize::new(0)),
            peak_mem: Arc::new(AtomicUsize::new(0)),
            max_memory_bytes,
            expansion_limit: crate::DEFAULT_MAX_EXPANDED_BYTES,
            cancelled: Arc::new(AtomicBool::new(false)),
            timed_out: Arc::new(AtomicBool::new(false)),
            nodes: Arc::new(AtomicUsize::new(0)),
            max_nodes,
            deadline,
            started,
        }
    }

    pub fn max_memory_bytes(&self) -> usize {
        self.max_memory_bytes
    }

    /// Bound each full replay, including intermediate stages and nested scan candidates.
    pub fn with_expansion_limit(mut self, bytes: u64) -> Self {
        self.expansion_limit = bytes.min(crate::DEFAULT_MAX_EXPANDED_BYTES);
        self
    }

    pub(crate) fn remaining_memory(&self) -> usize {
        self.max_memory_bytes
            .saturating_sub(self.current_mem.load(Ordering::Acquire))
    }

    pub fn remaining_nodes(&self) -> usize {
        self.max_nodes
            .saturating_sub(self.nodes.load(Ordering::Acquire))
    }

    pub(crate) fn with_node_limit(&self, limit: usize) -> Self {
        let mut scoped = self.clone();
        scoped.max_nodes = self
            .max_nodes
            .min(self.nodes.load(Ordering::Acquire).saturating_add(limit));
        scoped
    }

    pub fn try_reserve_mem(&self, bytes: usize) -> Result<MemReservation, EntroxError> {
        self.check_cancelled()?;
        loop {
            let cur = self.current_mem.load(Ordering::Relaxed);
            let next = cur
                .checked_add(bytes)
                .ok_or(EntroxError::Guardrail(Guardrail::MemoryBudget))?;
            if next > self.max_memory_bytes {
                return Err(EntroxError::Guardrail(Guardrail::MemoryBudget));
            }
            if self
                .current_mem
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                self.peak_mem.fetch_max(next, Ordering::AcqRel);
                return Ok(MemReservation {
                    bytes,
                    current_mem: Arc::clone(&self.current_mem),
                });
            }
        }
    }

    pub fn check_cancelled(&self) -> Result<(), EntroxError> {
        if let Some(deadline) = self.deadline {
            if Instant::now() >= deadline {
                self.timed_out.store(true, Ordering::Release);
                self.cancelled.store(true, Ordering::Release);
                return Err(EntroxError::Timeout);
            }
        }
        if self.cancelled.load(Ordering::Acquire) {
            if self.timed_out.load(Ordering::Acquire) {
                return Err(EntroxError::Timeout);
            }
            return Err(EntroxError::Guardrail(Guardrail::MemoryBudget));
        }
        Ok(())
    }

    pub fn try_claim_node(&self) -> Result<(), EntroxError> {
        self.check_cancelled()?;
        loop {
            let cur = self.nodes.load(Ordering::Relaxed);
            if cur >= self.max_nodes {
                return Err(EntroxError::Inconclusive("node budget reached"));
            }
            if self
                .nodes
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                return Ok(());
            }
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub fn snapshot(&self) -> BudgetSnapshot {
        BudgetSnapshot {
            nodes: self.nodes.load(Ordering::Acquire),
            elapsed_ms: self.started.elapsed().as_millis() as u64,
            peak_mem_bytes: self.peak_mem.load(Ordering::Acquire),
        }
    }
}

pub struct MemReservation {
    bytes: usize,
    current_mem: Arc<AtomicUsize>,
}

impl MemReservation {
    pub(crate) fn split(&mut self, bytes: usize) -> Option<Self> {
        self.bytes = self.bytes.checked_sub(bytes)?;
        Some(Self {
            bytes,
            current_mem: Arc::clone(&self.current_mem),
        })
    }
}

impl Drop for MemReservation {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.current_mem.fetch_sub(self.bytes, Ordering::AcqRel);
        }
    }
}
