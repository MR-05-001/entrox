use std::borrow::Borrow;
use std::collections::{BTreeMap, HashSet};
use std::io::{self, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::{EntroxError, Guardrail};
use crate::intel::langs::{best_latin_chi2_bytes, is_supported_lang_code};
use crate::intel::sampler::{ReplayOutcome, SampledInput, PREFIX_SAMPLE_BYTES};
use crate::intel::scorer::{
    apply_search_space_penalty, holdout_text_quality_with_langs, score_chain,
    score_terminal_with_langs, weak_layer_confidence, TerminalScore,
};
use crate::intel::stats::{
    analyze_bytes, detect_format, has_html_entity, has_valid_percent_encoding,
    is_unsafe_terminal_char, AlphabetClass,
};
use crate::intel::{
    AnalysisStatus, BudgetLedger, BudgetSnapshot, CalibratedConfig, ChainStep, DetectedFormat,
    EncryptedKind, MemReservation, OutputKind, DEFAULT_BEAM_WIDTH, DEFAULT_MAX_DEPTH,
    DEFAULT_MAX_EXPANSION, DEFAULT_MAX_NODES, DEFAULT_MIN_CONFIDENCE, DEFAULT_TIMEOUT_MS,
    DEFAULT_TOP_RESULTS, SHORT_INPUT_THRESHOLD,
};
use crate::registry::{Operation, OPERATIONS};
use crate::spec::SolverTier;
use crate::traits::{Direction, Execution};
use crate::DEFAULT_MAX_EXPANDED_BYTES;

const TRIAL_OUTPUT_CAP: usize = 4 * 1024 * 1024;
const PREVIEW_MAX_BYTES: usize = 256;
const SCORE_WORK_BYTES_PER_BYTE: usize = 64;

#[derive(Clone, Debug)]
pub struct SolverOptions {
    pub max_depth: usize,
    pub beam_width: usize,
    pub max_nodes: usize,
    pub timeout: Option<Duration>,
    pub max_memory_bytes: usize,
    pub max_expansion: u64,
    pub min_confidence: f64,
    pub top: usize,
    pub threads: usize,
    pub deep: bool,
    pub scan: bool,
    pub langs: Vec<String>,
    pub only: Option<Vec<Operation>>,
    pub exclude: Vec<Operation>,
    pub hint: Option<Operation>,
    pub config: CalibratedConfig,
}

impl Default for SolverOptions {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_MAX_DEPTH,
            beam_width: DEFAULT_BEAM_WIDTH,
            max_nodes: DEFAULT_MAX_NODES,
            timeout: Some(Duration::from_millis(DEFAULT_TIMEOUT_MS)),
            max_memory_bytes: crate::crypto::DEFAULT_MAX_MEMORY_BYTES as usize,
            max_expansion: DEFAULT_MAX_EXPANSION,
            min_confidence: DEFAULT_MIN_CONFIDENCE,
            top: DEFAULT_TOP_RESULTS,
            threads: 0,
            deep: false,
            scan: false,
            langs: Vec::new(),
            only: None,
            exclude: Vec::new(),
            hint: None,
            config: CalibratedConfig::default(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JsonChainStep {
    pub op: String,
    pub direction: String,
    pub params: BTreeMap<String, String>,
    pub layer_confidence: f64,
}

impl Drop for JsonChainStep {
    fn drop(&mut self) {
        for value in self.params.values_mut() {
            value.zeroize();
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JsonOutputSummary {
    pub bytes: u64,
    pub kind: OutputKind,
    pub mime: Option<String>,
    pub preview: Option<String>,
    pub blake3: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AutoResultEntry {
    pub rank: usize,
    pub confidence: f64,
    pub chain: Vec<JsonChainStep>,
    pub output: JsonOutputSummary,
    #[serde(skip)]
    pub chain_steps: Vec<ChainStep>,
    #[serde(skip)]
    pub reason: String,
    #[serde(skip)]
    pub verified: bool,
    #[serde(skip)]
    pub encrypted: Option<EncryptedKind>,
    #[serde(skip)]
    pub unsupported: Option<&'static str>,
    #[serde(skip)]
    pub terminal_safe: bool,
}

#[derive(Clone, Debug)]
pub struct AutoOutcome {
    pub status: AnalysisStatus,
    pub exit_code: u8,
    pub input_bytes: u64,
    pub input_blake3: String,
    pub hint_tried: Option<String>,
    pub hint_matched_first_layer: Option<bool>,
    pub short_input_notice: bool,
    pub results: Vec<AutoResultEntry>,
    pub warnings: Vec<String>,
    pub budget: BudgetSnapshot,
    pub guardrail: Option<Guardrail>,
}

#[derive(Clone, Debug)]
pub struct AnalyzeReport {
    pub input_bytes: u64,
    pub input_blake3: String,
    pub stats: crate::intel::stats::ByteStats,
    pub format: DetectedFormat,
    pub terminal: TerminalScore,
    pub candidate_hints: Vec<String>,
}

/// Validate `auto` solver filters and optional soft `--hint` BEFORE opening any input (`§7.2` / T-34).
pub fn validate_auto_options(opts: &SolverOptions) -> Result<(), EntroxError> {
    if !(0.0..=1.0).contains(&opts.min_confidence) || opts.min_confidence.is_nan() {
        return Err(EntroxError::Usage(
            "--min-confidence must be between 0.0 and 1.0",
        ));
    }
    if opts.max_depth == 0 {
        return Err(EntroxError::Usage("--max-depth must be at least 1"));
    }
    if opts.max_nodes == 0 {
        return Err(EntroxError::Usage("--max-nodes must be at least 1"));
    }
    if opts.top == 0 {
        return Err(EntroxError::Usage("--top must be at least 1"));
    }
    if opts.beam_width == 0 {
        return Err(EntroxError::Usage("--beam-width must be at least 1"));
    }
    if opts.threads > 256 {
        return Err(EntroxError::Usage("--threads must not exceed 256"));
    }
    for lang in &opts.langs {
        if lang != "unknown" && !is_supported_lang_code(lang) {
            return Err(EntroxError::Usage(
                "unsupported language code in --lang; expected e.g. en, es, fr, de, pt, it, tr, pl, nl",
            ));
        }
    }
    if let Some(only) = &opts.only {
        if only.iter().any(|op| {
            op.spec().solver_tier == SolverTier::ManualOnly || auto_direction(*op).is_none()
        }) {
            return Err(EntroxError::Usage(
                "--only operations must support auto decoding or decompression",
            ));
        }
    }
    if let Some(hint) = opts.hint {
        let eligible =
            auto_direction(hint).is_some() && hint.spec().solver_tier != SolverTier::ManualOnly;
        if !eligible {
            return Err(EntroxError::Usage(
                "--hint operation does not support auto decoding or decompression",
            ));
        }
        if let Some(only) = &opts.only {
            if !only.contains(&hint) {
                return Err(EntroxError::Usage("--hint conflicts with --only filter"));
            }
        }
        if opts.exclude.contains(&hint) {
            return Err(EntroxError::Usage("--hint conflicts with --exclude filter"));
        }
    }
    Ok(())
}

pub fn auto_direction(op: Operation) -> Option<Direction> {
    if op.spec().solver_tier == SolverTier::ManualOnly {
        return None;
    }
    if op
        .spec()
        .directions
        .iter()
        .any(|d| d.name == Direction::Decode.as_str())
    {
        Some(Direction::Decode)
    } else if op
        .spec()
        .directions
        .iter()
        .any(|d| d.name == Direction::Decompress.as_str())
    {
        Some(Direction::Decompress)
    } else {
        None
    }
}

pub fn analyze_sampled(sampled: &SampledInput, cfg: &CalibratedConfig) -> AnalyzeReport {
    analyze_sampled_with_langs(sampled, cfg, &[])
}

pub fn analyze_sampled_with_langs(
    sampled: &SampledInput,
    cfg: &CalibratedConfig,
    langs: &[String],
) -> AnalyzeReport {
    let w = &sampled.windows;
    let stats = analyze_bytes(&w.prefix);
    let format = detect_format(&w.prefix, w.tail.as_deref(), w.complete_in_prefix);
    let terminal = score_terminal_with_langs(
        &w.prefix,
        w.tail.as_deref(),
        w.complete_in_prefix,
        cfg,
        langs,
    );

    let mut candidate_hints = Vec::new();
    for op in OPERATIONS {
        if op.spec().solver_tier == SolverTier::Tier1Fast
            && auto_direction(*op).is_some()
            && quick_eligible(*op, &w.prefix, &stats, w.complete_in_prefix)
        {
            candidate_hints.push(op.spec().id.to_owned());
        }
    }

    AnalyzeReport {
        input_bytes: w.total_bytes,
        input_blake3: w.blake3_hex.clone(),
        stats,
        format,
        terminal,
        candidate_hints,
    }
}

/// Run Tier-1/Tier-2 beam search and full-stream verified replay; optionally writes verified winning payload to `verified_sink`.
pub fn solve_auto(
    sampled: &mut SampledInput,
    opts: &SolverOptions,
    verified_output: Option<&mut dyn Write>,
) -> Result<AutoOutcome, EntroxError> {
    let ledger = BudgetLedger::new(opts.max_memory_bytes, opts.max_nodes, opts.timeout);
    solve_auto_with_ledger(sampled, opts, verified_output, &ledger)
}

/// Run auto search with a ledger that can also be shared with token scanning.
pub fn solve_auto_with_ledger(
    sampled: &mut SampledInput,
    opts: &SolverOptions,
    verified_output: Option<&mut dyn Write>,
    ledger: &BudgetLedger,
) -> Result<AutoOutcome, EntroxError> {
    validate_auto_options(opts)?;
    let max_output_bytes = compute_expansion_cap(sampled.windows.total_bytes, opts.max_expansion)
        .min(ledger.expansion_limit);
    let hint_tried = opts.hint.map(|h| h.spec().id.to_owned());
    let mut root_work = match ledger.try_reserve_mem(
        sampled
            .windows
            .prefix
            .len()
            .saturating_mul(SCORE_WORK_BYTES_PER_BYTE + 1)
            .saturating_add(std::mem::size_of::<SearchNode>() + 32),
    ) {
        Ok(memory) => memory,
        Err(err) => {
            let (status, exit_code, guardrail) = match err {
                EntroxError::Timeout => (AnalysisStatus::TruncatedByTimeout, 7, None),
                EntroxError::Guardrail(g) => (AnalysisStatus::Guardrail, 6, Some(g)),
                other => return Err(other),
            };
            return Ok(AutoOutcome {
                status,
                exit_code,
                input_bytes: sampled.windows.total_bytes,
                input_blake3: sampled.windows.blake3_hex.clone(),
                hint_tried,
                hint_matched_first_layer: opts.hint.map(|_| false),
                short_input_notice: false,
                results: Vec::new(),
                warnings: vec![err.to_string()],
                budget: ledger.snapshot(),
                guardrail,
            });
        }
    };

    let root_bytes = sampled.windows.prefix.clone();
    let root_hash = *blake3::hash(&root_bytes).as_bytes();
    let root_terminal = score_terminal_with_langs(
        &root_bytes,
        sampled.windows.tail.as_deref(),
        sampled.windows.complete_in_prefix,
        &opts.config,
        &opts.langs,
    );

    // Check immediate container / crypto-wall / unsupported signatures at root.
    let root_encrypted = root_terminal.format.encrypted;
    let root_unsupported = root_terminal.format.unsupported_container;

    let mut root_node = SearchNode {
        sample: root_bytes,
        sample_hash: root_hash,
        steps: Vec::new(),
        terminal: root_terminal.clone(),
        chain_score: root_terminal.total,
        weak_count: 0,
        ancestor_hashes: vec![root_hash],
        complete_sample: sampled.windows.complete_in_prefix,
        is_root_bytes: true,
        had_expansion_guardrail: AtomicBool::new(false),
        memory: None,
    };
    root_node.memory = root_work.split(root_node.memory_bytes());
    if root_node.memory.is_none() {
        return Err(EntroxError::Guardrail(Guardrail::MemoryBudget));
    }
    drop(root_work);
    let root_node = Arc::new(root_node);

    let mut candidates = vec![Arc::clone(&root_node)];
    let mut seen_global = HashSet::from([ContinuationKey::from(root_node.as_ref())]);
    let mut beam = vec![root_node];

    let mut saw_guardrail: Option<Guardrail> = None;
    let mut timed_out = false;

    let pool = if opts.threads == 1 {
        None
    } else if opts.threads > 0 {
        Some(
            rayon::ThreadPoolBuilder::new()
                .num_threads(opts.threads)
                .build()
                .map_err(|e| EntroxError::Io(io::Error::other(e)))?,
        )
    } else {
        Some(
            rayon::ThreadPoolBuilder::new()
                .build()
                .map_err(|e| EntroxError::Io(io::Error::other(e)))?,
        )
    };

    let eligible_ops = build_eligible_ops(opts);
    let tier1_ops: Vec<Operation> = eligible_ops
        .iter()
        .copied()
        .filter(|&op| op.spec().solver_tier == SolverTier::Tier1Fast || opts.hint == Some(op))
        .collect();
    let tier2_ops: Vec<Operation> = eligible_ops
        .iter()
        .copied()
        .filter(|&op| op.spec().solver_tier == SolverTier::Tier2Heavy)
        .collect();

    let run_beam_step = |parents: &[Arc<SearchNode>],
                         ops: &[Operation],
                         only_hint_root: bool,
                         candidates: &mut Vec<Arc<SearchNode>>,
                         seen_global: &mut HashSet<ContinuationKey>,
                         saw_guardrail: &mut Option<Guardrail>,
                         timed_out: &mut bool|
     -> Vec<Arc<SearchNode>> {
        let mut tasks: Vec<(usize, Operation)> = Vec::new();
        for (parent_idx, parent) in parents.iter().enumerate() {
            for &op in ops {
                if only_hint_root
                    && op.spec().solver_tier == SolverTier::Tier2Heavy
                    && !(parent.is_root_bytes && opts.hint == Some(op))
                {
                    continue;
                }
                if !should_expand_op(parent, op, opts.hint, &opts.config) {
                    continue;
                }
                tasks.push((parent_idx, op));
            }
        }
        if tasks.is_empty() {
            return Vec::new();
        }
        let remaining_nodes = ledger.remaining_nodes();
        if remaining_nodes == 0 {
            return Vec::new();
        }
        let active_tasks = &tasks[..tasks.len().min(remaining_nodes)];
        let parallel_memory = active_tasks.iter().fold(0usize, |sum, &(idx, op)| {
            sum.saturating_add(task_work_bytes(&parents[idx], op, max_output_bytes))
        });
        let available_pool = pool
            .as_ref()
            .filter(|_| parallel_memory <= ledger.remaining_memory());
        let results: Vec<(usize, Operation, ExpansionOutcome)> = if let Some(pool) = available_pool
        {
            pool.install(|| {
                active_tasks
                    .par_iter()
                    .map(|&(parent_idx, op)| {
                        (
                            parent_idx,
                            op,
                            expand_single(&parents[parent_idx], op, max_output_bytes, ledger, opts),
                        )
                    })
                    .collect()
            })
        } else {
            active_tasks
                .iter()
                .map(|&(parent_idx, op)| {
                    (
                        parent_idx,
                        op,
                        expand_single(&parents[parent_idx], op, max_output_bytes, ledger, opts),
                    )
                })
                .collect()
        };

        let mut next_layer = Vec::new();
        let mut contended: Vec<(usize, Operation)> = Vec::new();
        let mut push_outcome =
            |parent_idx: usize, outcome: ExpansionOutcome, timed_out_flag: &mut bool| match outcome
            {
                ExpansionOutcome::Skip => false,
                ExpansionOutcome::MemContention => true,
                ExpansionOutcome::Timeout => {
                    *timed_out_flag = true;
                    false
                }
                ExpansionOutcome::Guardrail(g) => {
                    *saw_guardrail = Some(g);
                    if matches!(g, Guardrail::ExpansionBudget | Guardrail::Decompression) {
                        parents[parent_idx]
                            .had_expansion_guardrail
                            .store(true, Ordering::Relaxed);
                    }
                    false
                }
                ExpansionOutcome::Nodes(nodes) => {
                    next_layer.extend(nodes.into_iter().map(Arc::new));
                    false
                }
            };
        for (parent_idx, op, outcome) in results {
            if push_outcome(parent_idx, outcome, timed_out) {
                contended.push((parent_idx, op));
            }
        }
        for (parent_idx, op) in contended {
            if *timed_out {
                break;
            }
            let outcome = expand_claimed_task(
                &parents[parent_idx],
                op,
                max_output_bytes,
                ledger,
                opts,
                false,
            );
            let _ = push_outcome(parent_idx, outcome, timed_out);
        }
        sort_nodes_deterministically(&mut next_layer);
        next_layer.retain(|node| seen_global.insert(ContinuationKey::from(node.as_ref())));
        candidates.extend(next_layer.iter().cloned());
        next_layer
    };

    let mut best_chain_score = root_terminal.total;
    for depth in 0..opts.max_depth {
        if let Err(err) = ledger.check_cancelled() {
            if matches!(err, EntroxError::Timeout) {
                timed_out = true;
            }
            break;
        }
        if beam.is_empty() {
            break;
        }
        let mut next_layer = run_beam_step(
            &beam,
            &tier1_ops,
            true,
            &mut candidates,
            &mut seen_global,
            &mut saw_guardrail,
            &mut timed_out,
        );
        if timed_out {
            break;
        }
        if next_layer.is_empty() {
            break;
        }

        let layer_best = next_layer.first().map_or(0.0, |n| n.chain_score);
        let improved = layer_best > best_chain_score + 0.005;
        if layer_best > best_chain_score {
            best_chain_score = layer_best;
        }
        next_layer.truncate(opts.beam_width);
        beam = next_layer;
        if depth >= 2 && best_chain_score >= 0.90 && !improved {
            break;
        }
    }

    // Trigger Tier-2 classical crackers if stalled or explicitly requested with `--deep` (§7.2).
    let already_solved_clear = candidates.iter().any(|c| {
        !c.steps.is_empty()
            && !c.had_expansion_guardrail.load(Ordering::Relaxed)
            && c.terminal.format.encrypted.is_none()
            && c.terminal.format.unsupported_container.is_none()
            && c.chain_score >= opts.min_confidence.max(DEFAULT_MIN_CONFIDENCE)
    });
    if !timed_out
        && root_encrypted.is_none()
        && root_unsupported.is_none()
        && saw_guardrail.is_none()
        && !tier2_ops.is_empty()
        && (opts.deep || !already_solved_clear)
    {
        let mut tier2_parents: Vec<_> = candidates
            .iter()
            .filter(|n| {
                n.steps.len() < opts.max_depth
                    && n.weak_count < 2
                    && n.terminal.format.encrypted.is_none()
                    && n.terminal.format.unsupported_container.is_none()
                    && n.terminal.s_det < 0.75
            })
            .cloned()
            .collect();
        sort_nodes_deterministically(&mut tier2_parents);
        tier2_parents.truncate(opts.beam_width.min(4));
        if !tier2_parents.is_empty() {
            let mut t2_layer = run_beam_step(
                &tier2_parents,
                &tier2_ops,
                false,
                &mut candidates,
                &mut seen_global,
                &mut saw_guardrail,
                &mut timed_out,
            );
            // Allow deterministic Tier-1 peeling on top of newly cracked Tier-2 layers (e.g. repeating-xor -> base64).
            for _ in 0..2 {
                if timed_out || t2_layer.is_empty() {
                    break;
                }
                t2_layer.retain(|n| {
                    n.steps.len() < opts.max_depth
                        && (n.terminal.stats.looks_encoded_blob || n.terminal.s_det < 0.75)
                });
                if t2_layer.is_empty() {
                    break;
                }
                t2_layer.truncate(opts.beam_width);
                t2_layer = run_beam_step(
                    &t2_layer,
                    &tier1_ops,
                    true,
                    &mut candidates,
                    &mut seen_global,
                    &mut saw_guardrail,
                    &mut timed_out,
                );
            }
        }
    }

    if !timed_out {
        if let Some(g) = saw_guardrail {
            if candidates.iter().all(|c| {
                c.steps.is_empty()
                    || c.had_expansion_guardrail.load(Ordering::Relaxed)
                    || c.chain_score < opts.min_confidence
            }) {
                return Ok(AutoOutcome {
                    status: AnalysisStatus::Guardrail,
                    exit_code: 6,
                    input_bytes: sampled.windows.total_bytes,
                    input_blake3: sampled.windows.blake3_hex.clone(),
                    hint_tried,
                    hint_matched_first_layer: opts.hint.map(|_| false),
                    short_input_notice: false,
                    results: Vec::new(),
                    warnings: vec![g.to_string()],
                    budget: ledger.snapshot(),
                    guardrail: Some(g),
                });
            }
        }
    }

    // Separate non-empty transform chains cleanly from raw root (keep root if it's already solved plaintext/container).
    sort_nodes_deterministically(&mut candidates);

    struct TempSpool(tempfile::NamedTempFile);
    impl Drop for TempSpool {
        fn drop(&mut self) {
            let _ = self.0.as_file().set_len(0);
        }
    }

    // Verify top candidates via full-stream replay (§7.1).
    let mut verified_entries: Vec<(AutoResultEntry, Option<TempSpool>)> = Vec::new();
    let max_verify = opts.top.max(3);
    for node in candidates.iter() {
        if verified_entries.len() >= max_verify {
            break;
        }
        // Keep root candidate only if it's meaningful (already solved format/text, or fallback when nothing decoded).
        if node.steps.is_empty() && node.chain_score < opts.min_confidence && candidates.len() > 1 {
            continue;
        }
        let mut spool = if verified_output.is_some()
            && verified_entries.is_empty()
            && node.chain_score >= opts.min_confidence
        {
            Some(TempSpool(tempfile::NamedTempFile::new()?))
        } else {
            None
        };
        let replay_res = if let Some(ref mut s) = spool {
            sampled.replay_chain(&node.steps, max_output_bytes, ledger, s.0.as_file_mut())
        } else {
            sampled.replay_chain(&node.steps, max_output_bytes, ledger, io::sink())
        };
        match replay_res {
            Ok(replay) => {
                let entry = build_result_entry(verified_entries.len() + 1, node, &replay, true);
                verified_entries.push((entry, spool));
            }
            Err(EntroxError::Guardrail(g)) => {
                return Ok(AutoOutcome {
                    status: AnalysisStatus::Guardrail,
                    exit_code: 6,
                    input_bytes: sampled.windows.total_bytes,
                    input_blake3: sampled.windows.blake3_hex.clone(),
                    hint_tried,
                    hint_matched_first_layer: opts.hint.map(|_| false),
                    short_input_notice: false,
                    results: Vec::new(),
                    warnings: vec![g.to_string()],
                    budget: ledger.snapshot(),
                    guardrail: Some(g),
                });
            }
            Err(EntroxError::Timeout) => {
                timed_out = true;
                break;
            }
            Err(EntroxError::Io(e))
                if !matches!(
                    e.kind(),
                    io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
                ) || {
                    let msg = e.to_string();
                    msg.contains("input file changed")
                        || msg.contains("input changed")
                        || msg.contains("grew")
                } =>
            {
                return Err(EntroxError::Io(e));
            }
            Err(EntroxError::Io(_)) => {
                // Replay mismatch on this candidate (e.g. corrupt tail after 64 KiB sample): advance to next finalist (§7.1).
                continue;
            }
            Err(other) => return Err(other),
        }
    }

    // Ensure any decoded candidate exposing a recognized encrypted or unsupported container gets verified even if ranked below max_verify.
    if !verified_entries
        .iter()
        .any(|(e, _)| e.encrypted.is_some() || e.unsupported.is_some())
    {
        if let Some(container_node) = candidates.iter().find(|n| {
            !n.steps.is_empty()
                && (n.terminal.format.encrypted.is_some()
                    || n.terminal.format.unsupported_container.is_some())
        }) {
            let mut spool = if verified_output.is_some()
                && verified_entries.is_empty()
                && container_node.chain_score >= opts.min_confidence
            {
                Some(TempSpool(tempfile::NamedTempFile::new()?))
            } else {
                None
            };
            let replay_res = if let Some(ref mut s) = spool {
                sampled.replay_chain(
                    &container_node.steps,
                    max_output_bytes,
                    ledger,
                    s.0.as_file_mut(),
                )
            } else {
                sampled.replay_chain(&container_node.steps, max_output_bytes, ledger, io::sink())
            };
            match replay_res {
                Ok(replay) => {
                    let entry = build_result_entry(
                        verified_entries.len() + 1,
                        container_node,
                        &replay,
                        true,
                    );
                    verified_entries.push((entry, spool));
                }
                Err(EntroxError::Guardrail(g)) => {
                    return Ok(AutoOutcome {
                        status: AnalysisStatus::Guardrail,
                        exit_code: 6,
                        input_bytes: sampled.windows.total_bytes,
                        input_blake3: sampled.windows.blake3_hex.clone(),
                        hint_tried,
                        hint_matched_first_layer: opts.hint.map(|_| false),
                        short_input_notice: false,
                        results: Vec::new(),
                        warnings: vec![g.to_string()],
                        budget: ledger.snapshot(),
                        guardrail: Some(g),
                    });
                }
                Err(EntroxError::Timeout) => {
                    timed_out = true;
                }
                Err(EntroxError::Io(e))
                    if !matches!(
                        e.kind(),
                        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
                    ) || {
                        let msg = e.to_string();
                        msg.contains("input file changed")
                            || msg.contains("input changed")
                            || msg.contains("grew")
                    } =>
                {
                    return Err(EntroxError::Io(e));
                }
                Err(EntroxError::Io(_)) => {}
                Err(other) => return Err(other),
            }
        }
    }

    let solved_clear = verified_entries.iter().any(|(e, _)| {
        !e.chain.is_empty()
            && e.encrypted.is_none()
            && e.unsupported.is_none()
            && e.confidence >= opts.min_confidence.max(DEFAULT_MIN_CONFIDENCE)
    });

    // If root itself was an encrypted/unsupported container and no peeled candidate solved it:
    if let Some(enc_kind) = root_encrypted {
        if !solved_clear {
            return Ok(AutoOutcome {
                status: AnalysisStatus::CryptoWall,
                exit_code: 5,
                input_bytes: sampled.windows.total_bytes,
                input_blake3: sampled.windows.blake3_hex.clone(),
                hint_tried,
                hint_matched_first_layer: opts.hint.map(|_| false),
                short_input_notice: false,
                results: Vec::new(),
                warnings: vec![format!(
                    "recognized {} encrypted container without credentials; use `entrox decrypt --envelope {}`",
                    enc_kind.as_str(),
                    enc_kind.as_str()
                )],
                budget: ledger.snapshot(),
                guardrail: None,
            });
        }
    }

    // Check if a verified decoded candidate exposed a supported encrypted container (e.g. base64(age)).
    if let Some((enc_entry, _)) = verified_entries.iter().find(|(e, _)| e.encrypted.is_some()) {
        let enc_kind = enc_entry.encrypted.expect("checked");
        if !solved_clear {
            return Ok(AutoOutcome {
                status: AnalysisStatus::CryptoWall,
                exit_code: 5,
                input_bytes: sampled.windows.total_bytes,
                input_blake3: sampled.windows.blake3_hex.clone(),
                hint_tried,
                hint_matched_first_layer: opts.hint.map(|h| {
                    enc_entry
                        .chain_steps
                        .first()
                        .is_some_and(|s| s.operation == h)
                }),
                short_input_notice: false,
                results: vec![enc_entry.clone()],
                warnings: vec![format!(
                    "decoded layer is a {} encrypted container requiring credentials",
                    enc_kind.as_str()
                )],
                budget: ledger.snapshot(),
                guardrail: None,
            });
        }
    }

    if let Some(unsup) = root_unsupported {
        if !solved_clear {
            return Ok(AutoOutcome {
                status: AnalysisStatus::Unsupported,
                exit_code: 4,
                input_bytes: sampled.windows.total_bytes,
                input_blake3: sampled.windows.blake3_hex.clone(),
                hint_tried,
                hint_matched_first_layer: opts.hint.map(|_| false),
                short_input_notice: false,
                results: Vec::new(),
                warnings: vec![format!("recognized unsupported format: {unsup}")],
                budget: ledger.snapshot(),
                guardrail: None,
            });
        }
    }

    if let Some((unsup_entry, _)) = verified_entries
        .iter()
        .find(|(e, _)| e.unsupported.is_some())
    {
        let unsup = unsup_entry.unsupported.expect("checked");
        if !solved_clear {
            return Ok(AutoOutcome {
                status: AnalysisStatus::Unsupported,
                exit_code: 4,
                input_bytes: sampled.windows.total_bytes,
                input_blake3: sampled.windows.blake3_hex.clone(),
                hint_tried,
                hint_matched_first_layer: opts.hint.map(|h| {
                    unsup_entry
                        .chain_steps
                        .first()
                        .is_some_and(|s| s.operation == h)
                }),
                short_input_notice: false,
                results: vec![unsup_entry.clone()],
                warnings: vec![format!("decoded layer is an unsupported format: {unsup}")],
                budget: ledger.snapshot(),
                guardrail: None,
            });
        }
    }

    if timed_out {
        let partial: Vec<AutoResultEntry> = verified_entries
            .into_iter()
            .take(opts.top)
            .map(|(e, _)| e)
            .collect();
        return Ok(AutoOutcome {
            status: AnalysisStatus::TruncatedByTimeout,
            exit_code: 7,
            input_bytes: sampled.windows.total_bytes,
            input_blake3: sampled.windows.blake3_hex.clone(),
            hint_tried,
            hint_matched_first_layer: opts.hint.map(|_| false),
            short_input_notice: false,
            results: partial,
            warnings: vec!["analysis timed out; any returned results are partial".to_owned()],
            budget: ledger.snapshot(),
            guardrail: None,
        });
    }

    let hint_matched_first_layer = opts.hint.map(|hint_op| {
        verified_entries.first().is_some_and(|(e, _)| {
            e.chain_steps
                .first()
                .is_some_and(|s| s.operation == hint_op)
        })
    });

    let mut warnings = Vec::new();
    let best_conf = verified_entries.first().map_or(0.0, |(e, _)| e.confidence);

    let is_solved = if let Some((best, _)) = verified_entries.first() {
        let near_tie = verified_entries.iter().skip(1).any(|(other, _)| {
            (best_conf - other.confidence) <= opts.config.ambiguity_margin
                && best.chain_steps != other.chain_steps
                && best.output.blake3 != other.output.blake3
        });
        best.confidence >= opts.min_confidence && !near_tie
    } else {
        false
    };

    if is_solved {
        let (_, best_spool_opt) = &mut verified_entries[0];
        if let (Some(dst), Some(spool)) = (verified_output, best_spool_opt.as_mut()) {
            spool.0.as_file_mut().seek(SeekFrom::Start(0))?;
            io::copy(spool.0.as_file_mut(), dst)?;
            dst.flush()?;
        }
        let entries: Vec<AutoResultEntry> = verified_entries
            .into_iter()
            .take(opts.top)
            .map(|(e, _)| e)
            .collect();
        return Ok(AutoOutcome {
            status: AnalysisStatus::Solved,
            exit_code: 0,
            input_bytes: sampled.windows.total_bytes,
            input_blake3: sampled.windows.blake3_hex.clone(),
            hint_tried,
            hint_matched_first_layer,
            short_input_notice: false,
            results: entries,
            warnings,
            budget: ledger.snapshot(),
            guardrail: None,
        });
    }

    // Inconclusive / ambiguous outcome (exit 4, §7.3-E, C5, T-17, T-18).
    let best_out_bytes = verified_entries
        .first()
        .map_or(sampled.windows.total_bytes, |(e, _)| e.output.bytes);
    let short_input_notice = sampled.windows.total_bytes < SHORT_INPUT_THRESHOLD as u64
        || best_out_bytes < SHORT_INPUT_THRESHOLD as u64;
    if short_input_notice {
        warnings.push("input is short (< 16 bytes); statistical confidence is reduced".to_owned());
    }
    if root_terminal.stats.is_random_like {
        warnings.push(
            "input resembles high-entropy random or encrypted data (statistically uniform)"
                .to_owned(),
        );
    }

    let status = if verified_entries.is_empty() {
        AnalysisStatus::NoSolution
    } else {
        AnalysisStatus::Ambiguous
    };
    let entries: Vec<AutoResultEntry> = verified_entries
        .into_iter()
        .take(opts.top)
        .map(|(e, _)| e)
        .collect();

    Ok(AutoOutcome {
        status,
        exit_code: 4,
        input_bytes: sampled.windows.total_bytes,
        input_blake3: sampled.windows.blake3_hex.clone(),
        hint_tried,
        hint_matched_first_layer,
        short_input_notice,
        results: entries,
        warnings,
        budget: ledger.snapshot(),
        guardrail: None,
    })
}

fn compute_expansion_cap(input_bytes: u64, max_expansion: u64) -> u64 {
    if max_expansion == 0 {
        return DEFAULT_MAX_EXPANDED_BYTES;
    }
    input_bytes
        .max(1024)
        .saturating_mul(max_expansion)
        .min(DEFAULT_MAX_EXPANDED_BYTES)
}

fn build_eligible_ops(opts: &SolverOptions) -> Vec<Operation> {
    let mut ops: Vec<Operation> = OPERATIONS
        .iter()
        .copied()
        .filter(|&op| {
            if auto_direction(op).is_none() {
                return false;
            }
            if let Some(only) = &opts.only {
                if !only.contains(&op) {
                    return false;
                }
            }
            !opts.exclude.contains(&op)
        })
        .collect();

    if let Some(hint) = opts.hint {
        if let Some(pos) = ops.iter().position(|&op| op == hint) {
            ops.remove(pos);
            ops.insert(0, hint);
        }
    }
    ops
}

fn should_expand_op(
    parent: &SearchNode,
    op: Operation,
    hint: Option<Operation>,
    cfg: &CalibratedConfig,
) -> bool {
    if parent.terminal.format.encrypted.is_some()
        || parent.terminal.format.unsupported_container.is_some()
        || parent.terminal.format.mime.is_some()
    {
        // Do not peel inside recognized binary container formats like PNG/PDF/age/ENTX.
        if !matches!(op, Operation::Gzip | Operation::Zlib | Operation::Deflate) {
            return false;
        }
    }

    let spec = op.spec();
    if spec.weak_layer {
        if !(parent.is_root_bytes && hint == Some(op))
            && (parent.terminal.dict_coverage >= cfg.dict_cov_min
                || parent.terminal.language.is_some()
                || parent.terminal.s_det >= 0.80
                || parent.terminal.format.structured.is_some()
                || parent.terminal.format.magic.is_some()
                || parent.terminal.format.encrypted.is_some())
        {
            return false;
        }
        if parent.weak_count >= 2 {
            return false;
        }
        if let Some(last) = parent.steps.last() {
            let same = last.operation == op;
            if same
                && matches!(
                    op,
                    Operation::Affine
                        | Operation::Atbash
                        | Operation::Beaufort
                        | Operation::Bitrotate
                        | Operation::Reverse
                        | Operation::Rot5
                        | Operation::Rot13
                        | Operation::Rot18
                        | Operation::Rot47
                        | Operation::Caesar
                        | Operation::RepeatingXor
                        | Operation::Substitution
                        | Operation::Xor
                )
            {
                return false;
            }
        }
    }

    quick_eligible(
        op,
        &parent.sample,
        &parent.terminal.stats,
        parent.complete_sample,
    )
}

fn quick_eligible(
    op: Operation,
    sample: &[u8],
    stats: &crate::intel::stats::ByteStats,
    complete: bool,
) -> bool {
    if sample.is_empty() {
        return false;
    }
    match op {
        Operation::Binary => {
            sample.len() >= 8
                && (!complete || sample.len().is_multiple_of(8))
                && sample.iter().all(|&b| b == b'0' || b == b'1')
        }
        Operation::Hex => {
            sample.len() >= 2
                && (!complete || sample.len().is_multiple_of(2))
                && sample.iter().all(u8::is_ascii_hexdigit)
        }
        Operation::Decimal => {
            sample.len() >= 3
                && sample.iter().all(|&b| b.is_ascii_digit() || b == b' ')
                && sample.contains(&b' ')
        }
        Operation::Morse => {
            sample.len() >= 2
                && sample.iter().any(|&b| b == b'.' || b == b'-')
                && sample
                    .iter()
                    .all(|&b| matches!(b, b'.' | b'-' | b'/' | b' '))
        }
        Operation::Base32 => {
            sample.len() >= 8
                && (!complete || sample.len().is_multiple_of(8))
                && sample
                    .iter()
                    .all(|&b| matches!(b, b'A'..=b'Z' | b'2'..=b'7' | b'='))
        }
        Operation::Base32Hex => {
            sample.len() >= 8
                && (!complete || sample.len().is_multiple_of(8))
                && sample
                    .iter()
                    .all(|&b| matches!(b, b'0'..=b'9' | b'A'..=b'V' | b'='))
        }
        Operation::Base58 => {
            sample.len() >= 2
                && sample.len() <= 5653
                && sample.iter().all(|&b| {
                    matches!(
                        b,
                        b'1'..=b'9'
                            | b'A'..=b'H'
                            | b'J'..=b'N'
                            | b'P'..=b'Z'
                            | b'a'..=b'k'
                            | b'm'..=b'z'
                    )
                })
        }
        Operation::Base64 => {
            sample.len() >= 4
                && (!complete || sample.len().is_multiple_of(4))
                && sample
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
        }
        Operation::Base64Url => {
            sample.len() >= 2
                && !sample.contains(&b'=')
                && (!complete
                    || !sample.len().is_multiple_of(4)
                    || sample.contains(&b'-')
                    || sample.contains(&b'_'))
                && sample
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        }
        Operation::Ascii85 => {
            sample.len() >= 2
                && sample
                    .iter()
                    .all(|&b| (b'!'..=b'u').contains(&b) || b == b'z')
        }
        Operation::Url => has_valid_percent_encoding(sample),
        Operation::Html => has_html_entity(sample),
        Operation::Utf16Be | Operation::Utf16Le => {
            sample.len() >= 4
                && sample.len().is_multiple_of(2)
                && (sample.contains(&0) || (!stats.utf8_valid && sample.len() >= 8))
        }
        Operation::Utf32Be | Operation::Utf32Le => {
            sample.len() >= 8 && sample.len().is_multiple_of(4) && sample.contains(&0)
        }
        Operation::Gzip => sample.starts_with(b"\x1f\x8b\x08"),
        Operation::Zlib => {
            if sample.len() < 2 {
                return false;
            }
            let cmf = sample[0];
            let flg = sample[1];
            (cmf & 0x0F) == 8
                && (cmf >> 4) <= 7
                && u16::from_be_bytes([cmf, flg]).is_multiple_of(31)
        }
        Operation::Deflate => {
            !sample.starts_with(b"\x1f\x8b")
                && sample.len() >= 2
                && !stats.utf8_valid
                && stats.printable_ratio < 0.70
        }
        Operation::Rot13 | Operation::Atbash => {
            stats.letter_count >= 6
                && (stats.printable_ratio >= 0.70
                    || (stats.utf8_valid && stats.printable_ratio >= 0.40))
        }
        Operation::Rot5 => {
            (stats.printable_ratio >= 0.70 || (stats.utf8_valid && stats.printable_ratio >= 0.40))
                && sample.iter().filter(|b| b.is_ascii_digit()).count() >= 4
        }
        Operation::Rot18 => {
            (stats.printable_ratio >= 0.70 || (stats.utf8_valid && stats.printable_ratio >= 0.40))
                && (stats.letter_count >= 4 || sample.iter().any(u8::is_ascii_digit))
        }
        Operation::Rot47 => {
            (stats.printable_ratio >= 0.70 || (stats.utf8_valid && stats.printable_ratio >= 0.40))
                && sample
                    .iter()
                    .filter(|&&b| (0x21..=0x7E).contains(&b))
                    .count()
                    >= 6
        }
        Operation::Caesar => {
            stats.letter_count >= 6
                && (stats.printable_ratio >= 0.70
                    || (stats.utf8_valid && stats.printable_ratio >= 0.40))
        }
        Operation::Reverse => {
            sample.len() >= 4 && sample.len() <= crate::classical::MAX_REVERSE_BYTES
        }
        Operation::Xor => sample.len() >= 8,
        Operation::RepeatingXor => sample.len() >= 50,
        Operation::Vigenere | Operation::Beaufort => {
            stats.letter_count >= 50
                && (stats.printable_ratio >= 0.70
                    || (stats.utf8_valid && stats.printable_ratio >= 0.40))
        }
        Operation::Affine => {
            stats.letter_count >= 20
                && (stats.printable_ratio >= 0.70
                    || (stats.utf8_valid && stats.printable_ratio >= 0.40))
        }
        Operation::Bitrotate => sample.len() >= 12,
        Operation::Railfence => {
            sample.len() >= 20
                && sample.len() <= crate::classical::MAX_REVERSE_BYTES
                && stats.printable_ratio >= 0.85
        }
        Operation::Substitution => {
            stats.letter_count >= 120 && stats.ioc_az >= 0.052 && stats.printable_ratio >= 0.90
        }
        _ => false,
    }
}

pub(super) struct SearchNode {
    pub(super) sample: Vec<u8>,
    pub(super) sample_hash: [u8; 32],
    pub(super) steps: Vec<ChainStep>,
    pub(super) terminal: TerminalScore,
    pub(super) chain_score: f64,
    pub(super) weak_count: usize,
    pub(super) ancestor_hashes: Vec<[u8; 32]>,
    pub(super) complete_sample: bool,
    pub(super) is_root_bytes: bool,
    pub(super) had_expansion_guardrail: AtomicBool,
    pub(super) memory: Option<MemReservation>,
}

impl SearchNode {
    fn memory_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.sample.capacity()
            + self.steps.capacity() * std::mem::size_of::<ChainStep>()
            + self.ancestor_hashes.capacity() * std::mem::size_of::<[u8; 32]>()
            + self
                .steps
                .iter()
                .filter_map(|step| step.param_text.as_ref())
                .map(String::capacity)
                .sum::<usize>()
    }
}

#[derive(Eq, Hash, PartialEq)]
struct ContinuationKey {
    sample_hash: [u8; 32],
    ancestor_hashes: Vec<[u8; 32]>,
    last_operation: Option<&'static str>,
    weak_count: usize,
    complete_sample: bool,
}

impl From<&SearchNode> for ContinuationKey {
    fn from(node: &SearchNode) -> Self {
        Self {
            sample_hash: node.sample_hash,
            ancestor_hashes: node.ancestor_hashes.clone(),
            last_operation: node.steps.last().map(|step| step.operation.spec().id),
            weak_count: node.weak_count,
            complete_sample: node.complete_sample,
        }
    }
}

pub(super) enum ExpansionOutcome {
    Skip,
    MemContention,
    Timeout,
    Guardrail(Guardrail),
    Nodes(Vec<SearchNode>),
}

fn expand_single(
    parent: &SearchNode,
    op: Operation,
    max_output_bytes: u64,
    ledger: &BudgetLedger,
    opts: &SolverOptions,
) -> ExpansionOutcome {
    if let Err(err) = ledger.try_claim_node() {
        return match err {
            EntroxError::Timeout => ExpansionOutcome::Timeout,
            EntroxError::Guardrail(g) => ExpansionOutcome::Guardrail(g),
            _ => ExpansionOutcome::Skip,
        };
    }
    expand_claimed_task(parent, op, max_output_bytes, ledger, opts, true)
}

fn task_work_bytes(parent: &SearchNode, op: Operation, max_output_bytes: u64) -> usize {
    let node_bytes = (parent.steps.len() + 1)
        .saturating_mul(160)
        .saturating_add(std::mem::size_of::<SearchNode>() + 128);
    if matches!(op, Operation::Xor | Operation::Caesar)
        || op.spec().solver_tier == SolverTier::Tier2Heavy
    {
        // Key searches can retain several fully decoded samples while scoring.
        return parent
            .sample
            .len()
            .saturating_mul(SCORE_WORK_BYTES_PER_BYTE + 24)
            .saturating_add(node_bytes.saturating_mul(16));
    }
    let trial_cap = max_output_bytes.min(TRIAL_OUTPUT_CAP as u64) as usize;
    trial_cap
        .saturating_mul(2)
        .saturating_add(
            trial_cap
                .min(PREFIX_SAMPLE_BYTES)
                .saturating_mul(SCORE_WORK_BYTES_PER_BYTE),
        )
        .saturating_add(node_bytes)
}

fn expand_claimed_task(
    parent: &SearchNode,
    op: Operation,
    max_output_bytes: u64,
    ledger: &BudgetLedger,
    opts: &SolverOptions,
    retry_mem_parallel: bool,
) -> ExpansionOutcome {
    let bytes = task_work_bytes(parent, op, max_output_bytes);
    let mut memory = match ledger.try_reserve_mem(bytes) {
        Ok(memory) => memory,
        Err(EntroxError::Guardrail(Guardrail::MemoryBudget))
            if retry_mem_parallel && bytes <= ledger.max_memory_bytes() =>
        {
            return ExpansionOutcome::MemContention;
        }
        Err(err) => return cancel_outcome(err),
    };

    let mut outcome = match op {
        Operation::Xor => expand_xor(parent, ledger, opts),
        Operation::Caesar => expand_caesar(parent, ledger, opts),
        Operation::RepeatingXor
        | Operation::Vigenere
        | Operation::Beaufort
        | Operation::Affine
        | Operation::Bitrotate
        | Operation::Railfence
        | Operation::Substitution => crate::intel::tier2::expand_tier2_op(parent, op, ledger, opts),
        _ => {
            let Some(dir) = auto_direction(op) else {
                return ExpansionOutcome::Skip;
            };
            expand_deterministic(parent, op, dir, max_output_bytes, opts)
        }
    };
    if let ExpansionOutcome::Nodes(nodes) = &mut outcome {
        for node in nodes {
            node.memory = memory.split(node.memory_bytes());
            if node.memory.is_none() {
                return ExpansionOutcome::Guardrail(Guardrail::MemoryBudget);
            }
        }
    }
    outcome
}

pub(super) fn cancel_outcome(err: EntroxError) -> ExpansionOutcome {
    match err {
        EntroxError::Timeout => ExpansionOutcome::Timeout,
        EntroxError::Guardrail(g) => ExpansionOutcome::Guardrail(g),
        _ => ExpansionOutcome::Skip,
    }
}

fn expand_deterministic(
    parent: &SearchNode,
    op: Operation,
    dir: Direction,
    max_output_bytes: u64,
    opts: &SolverOptions,
) -> ExpansionOutcome {
    let prefix_slice = trial_slice(&parent.sample, op, parent.complete_sample);
    if prefix_slice.is_empty() {
        return ExpansionOutcome::Skip;
    }

    let exec = match Execution::for_name(op.spec().id, dir, None) {
        Ok(e) => e,
        Err(_) => return ExpansionOutcome::Skip,
    };

    let trial_cap = max_output_bytes.min(TRIAL_OUTPUT_CAP as u64);
    let mut out = TrialBuffer::new(trial_cap as usize);
    let run_res = exec.run(prefix_slice, &mut out, trial_cap);

    let (decoded, partial) = match run_res {
        Ok(()) => (out.buf, false),
        Err(err) => {
            if let Some(g) = err.get_ref().and_then(|c| c.downcast_ref::<Guardrail>()) {
                let is_compression =
                    matches!(op, Operation::Gzip | Operation::Zlib | Operation::Deflate);
                let hit_only_trial_cap =
                    matches!(g, Guardrail::ExpansionBudget | Guardrail::Decompression)
                        && trial_cap < max_output_bytes;
                if is_compression
                    && (!parent.complete_sample || hit_only_trial_cap)
                    && out.buf.len() >= 1024
                {
                    // Inflated beyond trial buffer; mark partial so full replay verifies exact expansion limit.
                    (out.buf, true)
                } else {
                    return ExpansionOutcome::Guardrail(*g);
                }
            } else if !parent.complete_sample
                && matches!(op, Operation::Gzip | Operation::Zlib | Operation::Deflate)
                && out.buf.len() >= 64
            {
                (out.buf, true)
            } else {
                return ExpansionOutcome::Skip;
            }
        }
    };

    if decoded.is_empty() || decoded == parent.sample {
        return ExpansionOutcome::Skip;
    }

    // Reject noisy UTF-16/32 false positives that don't look like UTF-8 natural text or structure.
    let is_wide_text = matches!(
        op,
        Operation::Utf16Be | Operation::Utf16Le | Operation::Utf32Be | Operation::Utf32Le
    );
    if is_wide_text {
        let dec_stats = analyze_bytes(&decoded);
        if !dec_stats.utf8_valid || dec_stats.printable_ratio < 0.90 {
            return ExpansionOutcome::Skip;
        }
    }

    let decoded_hash = *blake3::hash(&decoded).as_bytes();
    if parent.ancestor_hashes.contains(&decoded_hash) {
        return ExpansionOutcome::Skip;
    }

    let truncated_len = decoded.len() > PREFIX_SAMPLE_BYTES;
    let was_truncated = partial || truncated_len;
    let mut next_sample = decoded;
    if next_sample.len() > PREFIX_SAMPLE_BYTES {
        let cut = match std::str::from_utf8(&next_sample[..PREFIX_SAMPLE_BYTES]) {
            Ok(_) => PREFIX_SAMPLE_BYTES,
            Err(err) if err.error_len().is_none() => err.valid_up_to(),
            Err(_) => PREFIX_SAMPLE_BYTES,
        };
        next_sample.truncate(cut);
        next_sample.shrink_to_fit();
    }
    let child_complete = parent.complete_sample && !was_truncated;
    let term = score_terminal_with_langs(
        &next_sample,
        None,
        child_complete,
        &opts.config,
        &opts.langs,
    );
    if is_wide_text
        && !next_sample.is_ascii()
        && term.format.magic.is_none()
        && term.format.structured.is_none()
        && term.format.encrypted.is_none()
        && term.format.unsupported_container.is_none()
        && term.s_det < 0.70
    {
        return ExpansionOutcome::Skip;
    }

    let is_weak = op.spec().weak_layer;
    let layer_conf = if is_weak {
        let gain = term.total - parent.terminal.total;
        let exposes_encoding = (!parent.terminal.stats.looks_encoded_blob
            && term.stats.looks_encoded_blob)
            || term.format.magic.is_some()
            || term.format.structured.is_some()
            || term.format.encrypted.is_some()
            || term.format.unsupported_container.is_some()
            || term.stats.alphabet < parent.terminal.stats.alphabet;
        if gain < opts.config.weak_gain_min && !exposes_encoding {
            return ExpansionOutcome::Skip;
        }
        if gain >= opts.config.weak_gain_min {
            weak_layer_confidence(gain)
        } else {
            0.35
        }
    } else {
        deterministic_layer_confidence(op, parent, &term)
    };

    let mut steps = parent.steps.clone();
    steps.push(ChainStep::new(op, dir, None, layer_conf));
    let chain_score = score_chain(&steps, term.total, &opts.config);

    let mut ancestor_hashes = parent.ancestor_hashes.clone();
    ancestor_hashes.push(decoded_hash);

    ExpansionOutcome::Nodes(vec![SearchNode {
        sample: next_sample,
        sample_hash: decoded_hash,
        steps,
        terminal: term,
        chain_score,
        weak_count: parent.weak_count + usize::from(is_weak),
        ancestor_hashes,
        complete_sample: child_complete,
        is_root_bytes: false,
        had_expansion_guardrail: AtomicBool::new(
            parent.had_expansion_guardrail.load(Ordering::Relaxed),
        ),
        memory: None,
    }])
}

fn expand_caesar(
    parent: &SearchNode,
    ledger: &BudgetLedger,
    opts: &SolverOptions,
) -> ExpansionOutcome {
    if let Err(err) = ledger.check_cancelled() {
        return cancel_outcome(err);
    }
    let slice = &parent.sample;
    let probe = &slice[..slice.len().min(16_384)];

    // Pre-rank the 25 shifts by allowed Latin language unigram chi-squared on up to 16 KiB.
    let mut ranked_shifts: Vec<(u8, f64)> = (1..=25u8)
        .map(|shift| {
            let mut probe_shifted = Vec::with_capacity(probe.len());
            for &b in probe {
                let mapped = match b {
                    b'A'..=b'Z' => b'A' + (b - b'A' + 26 - shift) % 26,
                    b'a'..=b'z' => b'a' + (b - b'a' + 26 - shift) % 26,
                    _ => b,
                };
                probe_shifted.push(mapped);
            }
            let chi2 = best_latin_chi2_bytes(&probe_shifted, &opts.langs);
            (shift, chi2)
        })
        .collect();
    ranked_shifts.sort_by(|a, b| {
        a.1.partial_cmp(&b.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
    });

    let mut best_candidates: Vec<(u8, f64, Vec<u8>, TerminalScore)> = Vec::new();
    for (shift, _) in ranked_shifts.into_iter().take(8) {
        if let Err(err) = ledger.check_cancelled() {
            return cancel_outcome(err);
        }
        let mut decoded = Vec::with_capacity(slice.len());
        for &b in slice {
            let mapped = match b {
                b'A'..=b'Z' => b'A' + (b - b'A' + 26 - shift) % 26,
                b'a'..=b'z' => b'a' + (b - b'a' + 26 - shift) % 26,
                _ => b,
            };
            decoded.push(mapped);
        }
        let term = score_terminal_with_langs(
            &decoded,
            None,
            parent.complete_sample,
            &opts.config,
            &opts.langs,
        );
        let penalized = apply_search_space_penalty(
            term.total,
            slice.len(),
            Operation::Caesar.spec().search_space_bits,
            &opts.config,
        );
        best_candidates.push((shift, penalized, decoded, term));
    }

    best_candidates.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
    });

    let mut out_nodes = Vec::new();
    for (shift, penalized, decoded, mut term) in best_candidates.into_iter().take(2) {
        // T-22: require >= 20 letters for confident Caesar solution.
        if term.stats.letter_count < 20 && term.format.structured.is_none() {
            term.total = term.total.min(0.62);
        } else {
            term.total = penalized;
        }
        let gain = term.total - parent.terminal.total;
        let exposes = term.stats.looks_encoded_blob || term.format.structured.is_some();
        if gain < opts.config.weak_gain_min && !exposes {
            continue;
        }
        let hash = *blake3::hash(&decoded).as_bytes();
        if parent.ancestor_hashes.contains(&hash) {
            continue;
        }
        let conf = weak_layer_confidence(gain.max(0.05));
        let mut steps = parent.steps.clone();
        steps.push(ChainStep::new(
            Operation::Caesar,
            Direction::Decode,
            Some(shift),
            conf,
        ));
        let chain_score = score_chain(&steps, term.total, &opts.config);
        let mut ancestor_hashes = parent.ancestor_hashes.clone();
        ancestor_hashes.push(hash);
        out_nodes.push(SearchNode {
            sample: decoded,
            sample_hash: hash,
            steps,
            terminal: term,
            chain_score,
            weak_count: parent.weak_count + 1,
            ancestor_hashes,
            complete_sample: parent.complete_sample,
            is_root_bytes: false,
            had_expansion_guardrail: AtomicBool::new(false),
            memory: None,
        });
    }

    if out_nodes.is_empty() {
        ExpansionOutcome::Skip
    } else {
        ExpansionOutcome::Nodes(out_nodes)
    }
}

fn expand_xor(
    parent: &SearchNode,
    ledger: &BudgetLedger,
    opts: &SolverOptions,
) -> ExpansionOutcome {
    if let Err(err) = ledger.check_cancelled() {
        return cancel_outcome(err);
    }
    let slice = &parent.sample;
    let probe = &slice[..slice.len().min(4096)];
    let mut promising_keys: Vec<(u8, usize)> = Vec::new();

    let probe_len = probe.len().max(1);
    let max_ctrl = probe.len() / 25;
    let max_non_print = probe.len().saturating_sub((88 * probe.len()).div_ceil(100));

    for key in 1..=255u8 {
        let is_magic_prefix = probe.len() >= 4
            && ((probe[0] ^ key == 0x1f && probe[1] ^ key == 0x8b && probe[2] ^ key == 0x08)
                || (probe[0] ^ key == 0x89 && probe[1] ^ key == b'P' && probe[2] ^ key == b'N')
                || (probe[0] ^ key == b'%' && probe[1] ^ key == b'P' && probe[2] ^ key == b'D'));
        let mut printable = 0usize;
        let mut alnum_space = 0usize;
        let mut etaoin_space = 0usize;
        let mut ctrl = 0usize;
        let mut non_print = 0usize;
        let mut bailed = false;
        for &b in probe {
            let x = b ^ key;
            if matches!(x, b'\t' | b'\n' | b'\r') || (0x20..=0x7E).contains(&x) {
                printable += 1;
                if x.is_ascii_alphanumeric() || matches!(x, b' ' | b'\n') {
                    alnum_space += 1;
                }
                if matches!(
                    x,
                    b' ' | b'e'
                        | b't'
                        | b'a'
                        | b'o'
                        | b'i'
                        | b'n'
                        | b's'
                        | b'h'
                        | b'r'
                        | b'd'
                        | b'l'
                        | b'E'
                        | b'T'
                        | b'A'
                        | b'O'
                        | b'I'
                        | b'N'
                ) {
                    etaoin_space += 1;
                }
            } else {
                non_print += 1;
                if x < 0x20 || x == 0x7F {
                    ctrl += 1;
                }
                if !is_magic_prefix && (ctrl > max_ctrl || non_print > max_non_print) {
                    bailed = true;
                    break;
                }
            }
        }
        if bailed {
            continue;
        }
        let ratio_pct = (printable * 100) / probe_len;
        if (ratio_pct >= 88 && ctrl * 25 <= probe.len()) || is_magic_prefix {
            let rank = printable * 8
                + alnum_space * 4
                + etaoin_space * 6
                + if is_magic_prefix { 10_000 } else { 0 };
            promising_keys.push((key, rank));
        }
    }

    promising_keys.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let mut out_nodes = Vec::new();
    for (key, _) in promising_keys.into_iter().take(8) {
        if let Err(err) = ledger.check_cancelled() {
            return cancel_outcome(err);
        }
        let decoded: Vec<u8> = slice.iter().map(|&b| b ^ key).collect();
        let mut term = score_terminal_with_langs(
            &decoded,
            None,
            parent.complete_sample,
            &opts.config,
            &opts.langs,
        );
        let penalized = apply_search_space_penalty(
            term.total,
            slice.len(),
            Operation::Xor.spec().search_space_bits,
            &opts.config,
        );
        // §7.4 holdout guard for single-byte XOR key search.
        let keeps_structure = term.format.magic.is_some()
            || term.format.structured.is_some()
            || term.format.encrypted.is_some()
            || term.format.unsupported_container.is_some()
            || term.stats.looks_encoded_blob;
        if let Some(holdout) = holdout_text_quality_with_langs(&decoded, &opts.config, &opts.langs)
        {
            if holdout < 0.40 && !keeps_structure {
                continue;
            }
        }
        term.total = penalized;
        let gain = term.total - parent.terminal.total;
        let exposes = (!parent.terminal.stats.looks_encoded_blob && term.stats.looks_encoded_blob)
            || term.format.magic.is_some()
            || term.format.structured.is_some()
            || term.format.encrypted.is_some()
            || term.format.unsupported_container.is_some();
        if gain < opts.config.weak_gain_min && !exposes {
            continue;
        }
        let hash = *blake3::hash(&decoded).as_bytes();
        if parent.ancestor_hashes.contains(&hash) {
            continue;
        }
        let conf = weak_layer_confidence(gain.max(0.05));
        let mut steps = parent.steps.clone();
        steps.push(ChainStep::new(
            Operation::Xor,
            Direction::Decode,
            Some(key),
            conf,
        ));
        let chain_score = score_chain(&steps, term.total, &opts.config);
        let mut ancestor_hashes = parent.ancestor_hashes.clone();
        ancestor_hashes.push(hash);
        out_nodes.push(SearchNode {
            sample: decoded,
            sample_hash: hash,
            steps,
            terminal: term,
            chain_score,
            weak_count: parent.weak_count + 1,
            ancestor_hashes,
            complete_sample: parent.complete_sample,
            is_root_bytes: false,
            had_expansion_guardrail: AtomicBool::new(false),
            memory: None,
        });
    }

    if out_nodes.is_empty() {
        ExpansionOutcome::Skip
    } else {
        ExpansionOutcome::Nodes(out_nodes)
    }
}

fn deterministic_layer_confidence(
    op: Operation,
    parent: &SearchNode,
    next_term: &TerminalScore,
) -> f64 {
    let base = match op {
        Operation::Gzip | Operation::Zlib => 0.96,
        Operation::Deflate => 0.72,
        Operation::Binary => 0.96,
        Operation::Hex => {
            if parent.terminal.stats.alphabet == AlphabetClass::Hex {
                0.95
            } else {
                0.85
            }
        }
        Operation::Decimal => 0.94,
        Operation::Morse => 0.93,
        Operation::Base32 | Operation::Base32Hex => {
            if parent.sample.ends_with(b"=") {
                0.95
            } else {
                0.90
            }
        }
        Operation::Base58 => 0.78,
        Operation::Base64 => {
            if parent.sample.ends_with(b"=") {
                0.95
            } else if parent.terminal.stats.alphabet == AlphabetClass::Hex {
                0.68
            } else {
                0.88
            }
        }
        Operation::Base64Url => {
            if parent.sample.contains(&b'-') || parent.sample.contains(&b'_') {
                0.94
            } else {
                0.76
            }
        }
        Operation::Ascii85 => 0.88,
        Operation::Url | Operation::Html => 0.92,
        Operation::Utf16Be | Operation::Utf16Le | Operation::Utf32Be | Operation::Utf32Le => 0.92,
        _ => 0.80,
    };

    let bonus: f64 = if next_term.format.magic.is_some()
        || next_term.format.structured.is_some()
        || next_term.dict_coverage >= 0.60
    {
        0.04
    } else {
        0.0
    };
    (base + bonus).clamp(0.05, 1.0)
}

fn trial_slice(sample: &[u8], op: Operation, complete: bool) -> &[u8] {
    if complete {
        return sample;
    }
    match op {
        Operation::Base64 | Operation::Base64Url => {
            let align = sample.len() - (sample.len() % 4);
            &sample[..align]
        }
        Operation::Base32 | Operation::Base32Hex | Operation::Binary => {
            let align = sample.len() - (sample.len() % 8);
            &sample[..align]
        }
        Operation::Hex | Operation::Utf16Be | Operation::Utf16Le => {
            let align = sample.len() - (sample.len() % 2);
            &sample[..align]
        }
        Operation::Utf32Be | Operation::Utf32Le => {
            let align = sample.len() - (sample.len() % 4);
            &sample[..align]
        }
        Operation::Ascii85 => {
            let mut tuple_len = 0usize;
            let mut safe_end = 0usize;
            for (idx, &b) in sample.iter().enumerate() {
                if b == b'z' {
                    if tuple_len != 0 {
                        return &[];
                    }
                    safe_end = idx + 1;
                } else {
                    tuple_len += 1;
                    if tuple_len == 5 {
                        tuple_len = 0;
                        safe_end = idx + 1;
                    }
                }
            }
            &sample[..safe_end]
        }
        Operation::Url => {
            if sample.ends_with(b"%") {
                &sample[..sample.len() - 1]
            } else if sample.len() >= 2 && sample[sample.len() - 2] == b'%' {
                &sample[..sample.len() - 2]
            } else {
                sample
            }
        }
        Operation::Html => {
            if let Some(amp) = sample.iter().rposition(|&b| b == b'&') {
                if !sample[amp..].contains(&b';') {
                    return &sample[..amp];
                }
            }
            sample
        }
        Operation::Decimal | Operation::Morse => {
            if let Some(space) = sample.iter().rposition(|&b| b == b' ') {
                &sample[..space]
            } else {
                &[]
            }
        }
        _ => sample,
    }
}

struct TrialBuffer {
    buf: Vec<u8>,
    limit: usize,
}

impl TrialBuffer {
    fn new(limit: usize) -> Self {
        Self {
            buf: Vec::with_capacity(limit.min(64 * 1024)),
            limit,
        }
    }
}

impl Write for TrialBuffer {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let next = self.buf.len().saturating_add(data.len());
        if next > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                Guardrail::ExpansionBudget,
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn sort_nodes_deterministically<T: Borrow<SearchNode>>(nodes: &mut [T]) {
    nodes.sort_by(|a, b| {
        let (a, b) = (a.borrow(), b.borrow());
        let a_score = (a.chain_score * 1_000_000.0).round() as i64;
        let b_score = (b.chain_score * 1_000_000.0).round() as i64;
        b_score
            .cmp(&a_score)
            .then_with(|| a.steps.len().cmp(&b.steps.len()))
            .then_with(|| a.steps.cmp(&b.steps))
            .then_with(|| a.sample_hash.cmp(&b.sample_hash))
    });
}

fn build_result_entry(
    rank: usize,
    node: &SearchNode,
    replay: &ReplayOutcome,
    verified: bool,
) -> AutoResultEntry {
    let preview_format = detect_format(
        &replay.format_head_bytes,
        replay.tail_bytes.as_deref(),
        replay.output_bytes <= PREFIX_SAMPLE_BYTES as u64,
    );
    let output_kind = if preview_format.magic.is_some()
        || preview_format.encrypted.is_some()
        || preview_format.unsupported_container.is_some()
    {
        OutputKind::Binary
    } else if replay.utf8_valid && node.terminal.stats.control_ratio <= 0.02 {
        OutputKind::Text
    } else {
        OutputKind::Binary
    };

    let preview = if output_kind == OutputKind::Text {
        let text = String::from_utf8_lossy(&replay.preview_bytes);
        Some(sanitize_preview(&text, PREVIEW_MAX_BYTES))
    } else if !replay.preview_bytes.is_empty() {
        let hex: String = replay
            .preview_bytes
            .iter()
            .take(32)
            .map(|b| format!("{b:02x}"))
            .collect();
        Some(format!("hex:{hex}"))
    } else {
        Some(String::new())
    };

    let json_chain: Vec<JsonChainStep> = node
        .steps
        .iter()
        .map(|s| JsonChainStep {
            op: s.operation.spec().id.to_owned(),
            direction: s.direction.as_str().to_owned(),
            params: s.params_map(),
            layer_confidence: (s.layer_confidence() * 10_000.0).round() / 10_000.0,
        })
        .collect();

    let reason = if let Some(m) = &preview_format.magic {
        format!("matched {m}")
    } else if let Some(st) = preview_format.structured {
        format!("valid {st} structure")
    } else if node.terminal.dict_coverage >= 0.60 {
        format!(
            "English dictionary coverage {:.0}%",
            node.terminal.dict_coverage * 100.0
        )
    } else if let Some(text_reason) = &node.terminal.text_reason {
        text_reason.clone()
    } else {
        format!(
            "statistical score {:.2} ({})",
            node.terminal.total,
            node.terminal.stats.alphabet.as_str()
        )
    };

    AutoResultEntry {
        rank,
        confidence: (node.chain_score * 10_000.0).round() / 10_000.0,
        chain: json_chain,
        output: JsonOutputSummary {
            bytes: replay.output_bytes,
            kind: output_kind,
            mime: preview_format.mime.map(str::to_owned),
            preview,
            blake3: replay.output_blake3.clone(),
        },
        chain_steps: node.steps.clone(),
        reason,
        verified,
        encrypted: preview_format.encrypted,
        unsupported: preview_format.unsupported_container,
        terminal_safe: replay.terminal_safe,
    }
}

fn sanitize_preview(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for ch in text.chars().take(max_chars) {
        if is_unsafe_terminal_char(ch) {
            use std::fmt::Write as _;
            let _ = write!(out, "\\u{{{:04X}}}", u32::from(ch));
        } else {
            out.push(ch);
        }
    }
    out
}
