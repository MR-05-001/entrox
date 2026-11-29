use std::sync::atomic::AtomicBool;

use crate::classical::{
    apply_keyed_stream, railfence_bytes, StreamCipherKind, Transform, MAX_REVERSE_BYTES,
    VALID_AFFINE_A,
};
use crate::intel::langs::{target_bigrams_for, target_stopwords_for, target_unigrams_for};
use crate::intel::scorer::{
    apply_search_space_penalty, score_chain, score_terminal_with_langs, weak_layer_confidence,
    TerminalScore,
};
use crate::intel::stats::analyze_bytes;
use crate::intel::{format_repeating_xor_key, BudgetLedger, ChainStep, DetectedFormat};
use crate::registry::Operation;
use crate::traits::Direction;

use super::solver::{
    cancel_outcome, sort_nodes_deterministically, ExpansionOutcome, SearchNode, SolverOptions,
};

const MIN_DATA_PER_KEY_BYTE: usize = 25;

pub(super) fn expand_tier2_op(
    parent: &SearchNode,
    op: Operation,
    ledger: &BudgetLedger,
    opts: &SolverOptions,
) -> ExpansionOutcome {
    if let Err(err) = ledger.check_cancelled() {
        return cancel_outcome(err);
    }
    match op {
        Operation::RepeatingXor => crack_repeating_xor(parent, ledger, opts),
        Operation::Vigenere => crack_polyalphabetic(parent, op, false, ledger, opts),
        Operation::Beaufort => crack_polyalphabetic(parent, op, true, ledger, opts),
        Operation::Affine => crack_affine(parent, ledger, opts),
        Operation::Bitrotate => crack_bitrotate(parent, ledger, opts),
        Operation::Railfence => crack_railfence(parent, ledger, opts),
        Operation::Substitution => crack_substitution(parent, ledger, opts),
        _ => ExpansionOutcome::Skip,
    }
}

fn format_keeps_structure(fmt: &DetectedFormat, looks_encoded_blob: bool) -> bool {
    fmt.magic.is_some()
        || fmt.structured.is_some()
        || fmt.encrypted.is_some()
        || fmt.unsupported_container.is_some()
        || looks_encoded_blob
}

struct ChildCandidateSpec {
    op: Operation,
    param_u8: Option<u8>,
    param_text: Option<String>,
    decoded: Vec<u8>,
    term: TerminalScore,
    search_space_bits: f64,
    holdout_start: Option<usize>,
}

struct KeyedCandidate {
    key_len: usize,
    key: Vec<u8>,
    penalized: f64,
    decoded: Vec<u8>,
}

fn sort_keyed_candidates(scored: &mut [KeyedCandidate]) {
    // §7.4 rule 4: prefer shorter keys within 0.02 near-tie margin.
    let best_penalized = scored
        .iter()
        .map(|s| s.penalized)
        .fold(f64::NEG_INFINITY, f64::max);
    scored.sort_by(|a, b| {
        let a_near = (best_penalized - a.penalized) <= 0.02;
        let b_near = (best_penalized - b.penalized) <= 0.02;
        match (a_near, b_near) {
            (true, true) => a.key_len.cmp(&b.key_len).then_with(|| {
                b.penalized
                    .partial_cmp(&a.penalized)
                    .unwrap_or(std::cmp::Ordering::Equal)
            }),
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            (false, false) => b
                .penalized
                .partial_cmp(&a.penalized)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.key_len.cmp(&b.key_len)),
        }
    });
}

fn build_child_node(
    parent: &SearchNode,
    spec: ChildCandidateSpec,
    opts: &SolverOptions,
) -> Option<SearchNode> {
    let ChildCandidateSpec {
        op,
        param_u8,
        param_text,
        decoded,
        mut term,
        search_space_bits,
        holdout_start,
    } = spec;
    let raw_total = term.total;
    let penalized = apply_search_space_penalty(
        raw_total,
        parent.sample.len(),
        search_space_bits.min(18.0),
        &opts.config,
    );
    let keeps_structure = format_keeps_structure(&term.format, term.stats.looks_encoded_blob);
    if !keeps_structure {
        if let Some(split) = holdout_start {
            let holdout = decoded.get(split..).filter(|holdout| holdout.len() >= 16)?;
            let holdout_term =
                score_terminal_with_langs(holdout, None, true, &opts.config, &opts.langs);
            if holdout_term.total < 0.45
                || (raw_total >= 0.75 && holdout.len() >= 45 && holdout_term.s_det < 0.45)
            {
                return None;
            }
        }
    }
    term.total = penalized;
    let gain = term.total - parent.terminal.total;
    let det_jump = (term.s_det - parent.terminal.s_det).max(0.0);
    let exposes = (!parent.terminal.stats.looks_encoded_blob && term.stats.looks_encoded_blob)
        || term.format.magic.is_some()
        || term.format.structured.is_some()
        || term.format.encrypted.is_some()
        || term.format.unsupported_container.is_some();
    if gain < opts.config.weak_gain_min && !exposes {
        return None;
    }

    let hash = *blake3::hash(&decoded).as_bytes();
    if parent.ancestor_hashes.contains(&hash) {
        return None;
    }

    let conf_gain = (raw_total - parent.terminal.total)
        .max(det_jump * 0.65)
        .max(0.05);
    let conf = weak_layer_confidence(conf_gain);
    let mut steps = parent.steps.clone();
    steps.push(ChainStep::with_text(
        op,
        Direction::Decode,
        param_u8,
        param_text,
        conf,
    ));
    let chain_score = score_chain(&steps, term.total, &opts.config);
    let mut ancestor_hashes = parent.ancestor_hashes.clone();
    ancestor_hashes.push(hash);

    Some(SearchNode {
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
    })
}

fn minimal_period(key: &[u8]) -> &[u8] {
    for p in 1..=key.len() / 2 {
        if key.len().is_multiple_of(p) && key.chunks(p).all(|c| c == &key[..p]) {
            return &key[..p];
        }
    }
    key
}

fn utf8_safe_split(bytes: &[u8], target: usize) -> usize {
    let target = target.min(bytes.len());
    let Ok(text) = std::str::from_utf8(bytes) else {
        return target;
    };
    let next = text.ceil_char_boundary(target);
    if next == text.len() && next != target {
        text.floor_char_boundary(target)
    } else {
        next
    }
}

fn crack_repeating_xor(
    parent: &SearchNode,
    ledger: &BudgetLedger,
    opts: &SolverOptions,
) -> ExpansionOutcome {
    let slice = &parent.sample;
    let max_len = (slice.len() / MIN_DATA_PER_KEY_BYTE).min(24);
    if max_len < 2 {
        return ExpansionOutcome::Skip;
    }

    // Reserve trailing ~35% as unseen holdout when evaluating key bytes (§7.4 rule 1).
    let train_len = (slice.len() * 2) / 3;
    let train = &slice[..train_len];

    // Rank key lengths 2..=max_len by normalized Hamming distance across adjacent blocks.
    let mut lengths: Vec<(usize, f64)> = Vec::new();
    for key_len in 2..=max_len {
        let blocks = (train.len() / key_len).min(6);
        if blocks < 2 {
            continue;
        }
        let mut total_dist = 0usize;
        let mut pairs = 0usize;
        for a in 0..blocks {
            for b in (a + 1)..blocks {
                let a_blk = &train[a * key_len..(a + 1) * key_len];
                let b_blk = &train[b * key_len..(b + 1) * key_len];
                let dist: usize = a_blk
                    .iter()
                    .zip(b_blk.iter())
                    .map(|(x, y)| usize::from((x ^ y).count_ones() as u8))
                    .sum();
                total_dist += dist;
                pairs += 1;
            }
        }
        let norm_dist = (total_dist as f64) / ((pairs * key_len) as f64);
        lengths.push((key_len, norm_dist));
    }
    lengths.sort_by(|a, b| {
        a.1.partial_cmp(&b.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
    });

    // Always consider top 6 Hamming lengths cleanly; deduplicate folded minimal periods.
    let target_unigrams = target_unigrams_for(&opts.langs);
    let mut scored: Vec<KeyedCandidate> = Vec::new();
    let mut seen_keys: Vec<Vec<u8>> = Vec::new();

    for (key_len, _) in lengths.into_iter().take(6) {
        if let Err(err) = ledger.check_cancelled() {
            return cancel_outcome(err);
        }
        let mut key = Vec::with_capacity(key_len);
        let mut valid_col = true;
        for col in 0..key_len {
            let Some(best_byte) = best_xor_byte_for_column(train, col, key_len, target_unigrams)
            else {
                valid_col = false;
                break;
            };
            key.push(best_byte);
        }
        if !valid_col || key.iter().all(|&b| b == 0) {
            continue;
        }
        let minimal = minimal_period(&key).to_vec();
        if minimal.len() < 2 || slice.len() < minimal.len() * MIN_DATA_PER_KEY_BYTE {
            continue;
        }
        if seen_keys.contains(&minimal) {
            continue;
        }
        seen_keys.push(minimal.clone());

        let mut decoded = Vec::with_capacity(slice.len());
        if apply_keyed_stream(
            StreamCipherKind::RepeatingXor,
            &minimal,
            slice.as_slice(),
            &mut decoded,
        )
        .is_err()
        {
            continue;
        }
        let split = utf8_safe_split(&decoded, train_len);
        let term =
            score_terminal_with_langs(&decoded[..split], None, true, &opts.config, &opts.langs);
        let search_bits = 8.0 * (minimal.len() as f64);
        let penalized = apply_search_space_penalty(term.total, split, search_bits, &opts.config);
        scored.push(KeyedCandidate {
            key_len: minimal.len(),
            key: minimal,
            penalized,
            decoded,
        });
    }

    if scored.is_empty() {
        return ExpansionOutcome::Skip;
    }

    sort_keyed_candidates(&mut scored);

    let mut nodes = Vec::new();
    for cand in scored {
        if let Err(err) = ledger.check_cancelled() {
            return cancel_outcome(err);
        }
        let search_bits = 8.0 * (cand.key_len as f64);
        let split = utf8_safe_split(&cand.decoded, train_len);
        let key_str = format_repeating_xor_key(&cand.key);
        let term = score_terminal_with_langs(
            &cand.decoded,
            None,
            parent.complete_sample,
            &opts.config,
            &opts.langs,
        );
        if let Some(node) = build_child_node(
            parent,
            ChildCandidateSpec {
                op: Operation::RepeatingXor,
                param_u8: None,
                param_text: Some(key_str),
                decoded: cand.decoded,
                term,
                search_space_bits: search_bits,
                holdout_start: Some(split),
            },
            opts,
        ) {
            nodes.push(node);
            if nodes.len() == 2 {
                break;
            }
        }
    }

    if nodes.is_empty() {
        ExpansionOutcome::Skip
    } else {
        ExpansionOutcome::Nodes(nodes)
    }
}

fn best_xor_byte_for_column(
    train: &[u8],
    col: usize,
    stride: usize,
    target_unigrams: &[f64; 26],
) -> Option<u8> {
    let mut hist = [0usize; 256];
    let mut col_len = 0usize;
    for &b in train.iter().skip(col).step_by(stride) {
        hist[usize::from(b)] += 1;
        col_len += 1;
    }
    if col_len == 0 {
        return None;
    }
    let mut buckets = [(0u8, 0usize); 256];
    let mut n_buckets = 0usize;
    for (b, &cnt) in hist.iter().enumerate() {
        if cnt > 0 {
            buckets[n_buckets] = (b as u8, cnt);
            n_buckets += 1;
        }
    }
    if n_buckets > 226 {
        return None;
    }

    let min_printable = (col_len * 85).div_ceil(100);
    let max_non_print = col_len - min_printable;
    let mut best: Option<(u8, f64)> = None;
    'cand: for candidate in 0..=255u8 {
        let mut printable = 0usize;
        let mut non_print = 0usize;
        let mut letter_counts = [0usize; 26];
        let mut letters = 0usize;
        let mut spaces = 0usize;
        for &(raw, cnt) in &buckets[..n_buckets] {
            let p = raw ^ candidate;
            if p == b' ' {
                spaces += cnt;
                printable += cnt;
            } else if matches!(p, b'\n' | b'\r' | b'\t') || (0x20..=0x7E).contains(&p) {
                printable += cnt;
                if p.is_ascii_alphabetic() {
                    letter_counts[usize::from(p.to_ascii_lowercase() - b'a')] += cnt;
                    letters += cnt;
                }
            } else if p < 0x20 || p == 0x7F {
                continue 'cand;
            } else {
                non_print += cnt;
                if non_print > max_non_print {
                    continue 'cand;
                }
            }
        }
        if printable < min_printable {
            continue;
        }
        // Frequency fit on decoded column bytes using target unigram distribution + printable/space bonus.
        let mut score = (spaces as f64) * 2.2 + (letters as f64) * 1.1;
        if letters > 0 {
            let lf = letters as f64;
            let chi2: f64 = letter_counts
                .iter()
                .zip(target_unigrams.iter())
                .map(|(&obs, &exp_p)| {
                    let exp = (lf * exp_p).max(0.5);
                    let diff = (obs as f64) - exp;
                    (diff * diff) / exp
                })
                .sum::<f64>()
                / lf;
            score += (-chi2 / 2.5).exp() * (lf * 1.5);
        }
        if best.is_none_or(|(_, bs)| score > bs) {
            best = Some((candidate, score));
        }
    }
    best.map(|(b, _)| b)
}

fn crack_polyalphabetic(
    parent: &SearchNode,
    op: Operation,
    is_beaufort: bool,
    ledger: &BudgetLedger,
    opts: &SolverOptions,
) -> ExpansionOutcome {
    let slice = &parent.sample;
    let letters: Vec<u8> = slice
        .iter()
        .copied()
        .filter(u8::is_ascii_alphabetic)
        .map(|b| b.to_ascii_uppercase() - b'A')
        .collect();
    let max_len = (slice.len() / MIN_DATA_PER_KEY_BYTE).min(20);
    if max_len < 2 || letters.len() < max_len.min(2) * 16 {
        return ExpansionOutcome::Skip;
    }

    // Reserve trailing ~35% letters untouched by column key fit (§7.4 rule 1).
    let train_letters_len = (letters.len() * 2) / 3;
    let train_letters = &letters[..train_letters_len];

    // Rank key lengths by average column Index of Coincidence on training letters.
    let mut len_iocs: Vec<(usize, f64)> = Vec::new();
    for klen in 2..=max_len {
        let mut ioc_sum = 0.0;
        let mut valid_cols = 0usize;
        for col in 0..klen {
            let mut counts = [0usize; 26];
            let mut n = 0usize;
            for &ch in train_letters.iter().skip(col).step_by(klen) {
                counts[usize::from(ch)] += 1;
                n += 1;
            }
            if n >= 3 {
                let num: usize = counts.iter().map(|&c| c * c.saturating_sub(1)).sum();
                ioc_sum += (num as f64) / ((n * (n - 1)) as f64);
                valid_cols += 1;
            }
        }
        if valid_cols == klen {
            len_iocs.push((klen, ioc_sum / (klen as f64)));
        }
    }
    len_iocs.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
    });

    let mut scored: Vec<KeyedCandidate> = Vec::new();
    let mut seen_keys: Vec<Vec<u8>> = Vec::new();
    let holdout_byte_split = nth_letter_byte_offset(slice, train_letters_len);

    let target_unigrams = target_unigrams_for(&opts.langs);
    let target_bigrams = target_bigrams_for(&opts.langs);
    let target_stopwords = target_stopwords_for(&opts.langs);
    let train_slice = &slice[..holdout_byte_split.min(slice.len())];
    for (klen, avg_ioc) in len_iocs.into_iter().take(6) {
        let min_ioc = if train_letters.len() / klen < 22 {
            0.032
        } else {
            0.042
        };
        if avg_ioc < min_ioc {
            continue;
        }
        if let Err(err) = ledger.check_cancelled() {
            return cancel_outcome(err);
        }
        let mut key_shifts = Vec::with_capacity(klen);
        let mut col_top6: Vec<[u8; 6]> = Vec::with_capacity(klen);
        for col in 0..klen {
            let mut counts = [0usize; 26];
            let mut n = 0usize;
            for &ch in train_letters.iter().skip(col).step_by(klen) {
                counts[usize::from(ch)] += 1;
                n += 1;
            }
            let nf = n.max(1) as f64;
            let mut ranked_strict: [(u8, f64); 26] = core::array::from_fn(|k| (k as u8, 0.0));
            let mut ranked_soft: [(u8, f64); 26] = core::array::from_fn(|k| (k as u8, 0.0));
            for k in 0..26u8 {
                let mut chi2_strict = 0.0;
                let mut chi2_soft = 0.0;
                for plain in 0..26u8 {
                    let cipher = if is_beaufort {
                        (26 + k - plain) % 26
                    } else {
                        (plain + k) % 26
                    };
                    let obs = counts[usize::from(cipher)] as f64;
                    let raw_exp = nf * target_unigrams[usize::from(plain)];
                    let d1 = obs - raw_exp.max(1e-6);
                    chi2_strict += (d1 * d1) / raw_exp.max(1e-6);
                    let d2 = obs - raw_exp.max(0.25);
                    chi2_soft += (d2 * d2) / raw_exp.max(0.25);
                }
                ranked_strict[usize::from(k)] = (k, chi2_strict);
                ranked_soft[usize::from(k)] = (k, chi2_soft);
            }
            ranked_strict
                .sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
            ranked_soft.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
            key_shifts.push(ranked_strict[0].0);
            col_top6.push([
                ranked_strict[0].0,
                ranked_soft[0].0,
                ranked_soft[1].0,
                ranked_soft[2].0,
                ranked_soft[3].0,
                ranked_soft[4].0,
            ]);
        }

        let refined = refine_poly_on_train(
            &train_slice[..train_slice.len().min(1024)],
            is_beaufort,
            &key_shifts,
            &col_top6,
            target_unigrams,
            target_bigrams,
            target_stopwords,
        );
        let mut trial_keys = vec![key_shifts];
        if refined != trial_keys[0] {
            trial_keys.push(refined);
        }

        let kind = if is_beaufort {
            StreamCipherKind::Beaufort
        } else {
            StreamCipherKind::Vigenere { decode: true }
        };
        for shifts in trial_keys {
            let minimal = minimal_period(&shifts).to_vec();
            if minimal.len() < 2 || slice.len() < minimal.len() * MIN_DATA_PER_KEY_BYTE {
                continue;
            }
            if seen_keys.contains(&minimal) {
                continue;
            }
            seen_keys.push(minimal.clone());

            let mut decoded = Vec::with_capacity(slice.len());
            if apply_keyed_stream(kind, &minimal, slice.as_slice(), &mut decoded).is_err() {
                continue;
            }
            let split = utf8_safe_split(&decoded, holdout_byte_split);
            let term =
                score_terminal_with_langs(&decoded[..split], None, true, &opts.config, &opts.langs);
            let search_bits = op
                .spec()
                .search_space_bits
                .max((minimal.len() as f64) * 3.0);
            let penalized =
                apply_search_space_penalty(term.total, split, search_bits, &opts.config);
            scored.push(KeyedCandidate {
                key_len: minimal.len(),
                key: minimal,
                penalized,
                decoded,
            });
        }
    }

    if scored.is_empty() {
        return ExpansionOutcome::Skip;
    }

    sort_keyed_candidates(&mut scored);

    let mut nodes = Vec::new();
    for cand in scored {
        if let Err(err) = ledger.check_cancelled() {
            return cancel_outcome(err);
        }
        let search_bits = op.spec().search_space_bits.max((cand.key_len as f64) * 3.0);
        let key_str: String = cand.key.iter().map(|&s| char::from(b'A' + s)).collect();
        let split = utf8_safe_split(&cand.decoded, holdout_byte_split);
        let term = score_terminal_with_langs(
            &cand.decoded,
            None,
            parent.complete_sample,
            &opts.config,
            &opts.langs,
        );
        if let Some(node) = build_child_node(
            parent,
            ChildCandidateSpec {
                op,
                param_u8: None,
                param_text: Some(key_str),
                decoded: cand.decoded,
                term,
                search_space_bits: search_bits,
                holdout_start: Some(split),
            },
            opts,
        ) {
            nodes.push(node);
            if nodes.len() == 2 {
                break;
            }
        }
    }

    if nodes.is_empty() {
        ExpansionOutcome::Skip
    } else {
        ExpansionOutcome::Nodes(nodes)
    }
}

fn refine_poly_on_train(
    train_slice: &[u8],
    is_beaufort: bool,
    initial: &[u8],
    col_top6: &[[u8; 6]],
    target_unigrams: &[f64; 26],
    target_bigrams: &[&str],
    target_stopwords: &[&str],
) -> Vec<u8> {
    let mut cur = initial.to_vec();
    let mut best_fit = score_poly_train_fit(
        train_slice,
        is_beaufort,
        &cur,
        target_unigrams,
        target_bigrams,
        target_stopwords,
    );
    for _sweep in 0..2 {
        let mut changed = false;
        for (col, choices) in col_top6.iter().enumerate() {
            let orig = cur[col];
            let mut best_c = orig;
            for &cand in choices {
                if cand == cur[col] {
                    continue;
                }
                cur[col] = cand;
                let fit = score_poly_train_fit(
                    train_slice,
                    is_beaufort,
                    &cur,
                    target_unigrams,
                    target_bigrams,
                    target_stopwords,
                );
                if fit > best_fit + 1e-6 {
                    best_fit = fit;
                    best_c = cand;
                    changed = true;
                }
            }
            cur[col] = best_c;
        }
        if !changed {
            break;
        }
    }
    cur
}

fn score_poly_train_fit(
    train_slice: &[u8],
    is_beaufort: bool,
    shifts: &[u8],
    target_unigrams: &[f64; 26],
    target_bigrams: &[&str],
    target_stopwords: &[&str],
) -> f64 {
    let klen = shifts.len();
    let mut counts = [0usize; 26];
    let mut total_letters = 0usize;
    let mut bg_hits = 0usize;
    let mut bg_total = 0usize;
    let mut key_idx = 0usize;
    let mut prev: Option<u8> = None;
    let mut word = String::with_capacity(24);
    let mut words = 0usize;
    let mut vowel_words = 0usize;
    let mut word_has_vowel = false;
    let mut sw_chars = 0usize;

    let flush_word = |w: &mut String,
                      has_v: &mut bool,
                      words_cnt: &mut usize,
                      vwords: &mut usize,
                      sw: &mut usize| {
        if !w.is_empty() {
            *words_cnt += 1;
            if *has_v {
                *vwords += 1;
            }
            if target_stopwords.contains(&w.as_str()) {
                *sw += w.len();
            }
            w.clear();
            *has_v = false;
        }
    };

    for &b in train_slice {
        if b.is_ascii_alphabetic() {
            let c = b.to_ascii_lowercase() - b'a';
            let k = shifts[key_idx % klen] % 26;
            key_idx += 1;
            let p = if is_beaufort {
                (26 + k - c) % 26
            } else {
                (26 + c - k) % 26
            };
            let pch = char::from(b'a' + p);
            word.push(pch);
            if matches!(pch, 'a' | 'e' | 'i' | 'o' | 'u' | 'y') {
                word_has_vowel = true;
            }
            counts[usize::from(p)] += 1;
            total_letters += 1;
            if let Some(pr) = prev {
                bg_total += 1;
                let pair = [b'a' + pr, b'a' + p];
                if let Ok(bg) = std::str::from_utf8(&pair) {
                    if target_bigrams.contains(&bg) {
                        bg_hits += 1;
                    }
                }
            }
            prev = Some(p);
        } else {
            flush_word(
                &mut word,
                &mut word_has_vowel,
                &mut words,
                &mut vowel_words,
                &mut sw_chars,
            );
            prev = None;
        }
    }
    flush_word(
        &mut word,
        &mut word_has_vowel,
        &mut words,
        &mut vowel_words,
        &mut sw_chars,
    );
    if total_letters == 0 {
        return f64::NEG_INFINITY;
    }
    let nf = total_letters as f64;
    let chi2: f64 = counts
        .iter()
        .zip(target_unigrams.iter())
        .map(|(&obs, &exp_p)| {
            let exp = (nf * exp_p).max(0.5);
            let diff = (obs as f64) - exp;
            (diff * diff) / exp
        })
        .sum::<f64>()
        / nf;
    let bg_rate = (bg_hits as f64) / (bg_total.max(1) as f64);
    let sw_rate = (sw_chars as f64) / nf;
    let vowel_word_rate = (vowel_words as f64) / (words.max(1) as f64);
    (-chi2 / 2.2).exp() * 0.35 + bg_rate * 1.1 + sw_rate * 1.5 + vowel_word_rate * 0.45
}

fn nth_letter_byte_offset(slice: &[u8], target_letters: usize) -> usize {
    let mut seen = 0usize;
    for (idx, &b) in slice.iter().enumerate() {
        if b.is_ascii_alphabetic() {
            seen += 1;
            if seen >= target_letters {
                return idx + 1;
            }
        }
    }
    slice.len() / 2
}

fn crack_affine(
    parent: &SearchNode,
    ledger: &BudgetLedger,
    opts: &SolverOptions,
) -> ExpansionOutcome {
    let slice = &parent.sample;
    if parent.terminal.stats.letter_count < 20 {
        return ExpansionOutcome::Skip;
    }
    let split = utf8_safe_split(slice, slice.len() / 2);
    let probe = &slice[..split.min(4096)];
    let mut cipher_hist = [0usize; 26];
    let mut n = 0usize;
    for &ch in probe {
        if ch.is_ascii_alphabetic() {
            cipher_hist[usize::from(ch.to_ascii_lowercase() - b'a')] += 1;
            n += 1;
        }
    }
    if n == 0 {
        return ExpansionOutcome::Skip;
    }
    let nf = n as f64;
    let target_unigrams = target_unigrams_for(&opts.langs);

    let mut ranked: Vec<(u8, u8, f64)> = Vec::new();
    for &a in &VALID_AFFINE_A {
        let inv = crate::classical::affine_inv(a).unwrap_or(1);
        for b in 0..26u8 {
            if a == 1 && b == 0 {
                continue;
            }
            let mut counts = [0usize; 26];
            for (x, &cnt) in cipher_hist.iter().enumerate() {
                if cnt > 0 {
                    let plain = (u16::from(inv) * (x as u16 + 26 - u16::from(b))) % 26;
                    counts[usize::from(plain as u8)] += cnt;
                }
            }
            let chi2: f64 = counts
                .iter()
                .zip(target_unigrams.iter())
                .map(|(&obs, &exp_p)| {
                    let exp = (nf * exp_p).max(0.5);
                    let diff = (obs as f64) - exp;
                    (diff * diff) / exp
                })
                .sum::<f64>()
                / nf;
            ranked.push((a, b, chi2));
        }
    }
    ranked.sort_by(|x, y| {
        x.2.partial_cmp(&y.2)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| x.0.cmp(&y.0))
            .then_with(|| x.1.cmp(&y.1))
    });

    let mut nodes = Vec::new();
    for (a, b, _) in ranked.into_iter().take(4) {
        if let Err(err) = ledger.check_cancelled() {
            return cancel_outcome(err);
        }
        let mut decoded = Vec::with_capacity(slice.len());
        if crate::classical::apply(
            Transform::Affine { a, b, decode: true },
            slice.as_slice(),
            &mut decoded,
        )
        .is_err()
        {
            continue;
        }
        let term = score_terminal_with_langs(
            &decoded,
            None,
            parent.complete_sample,
            &opts.config,
            &opts.langs,
        );
        if let Some(node) = build_child_node(
            parent,
            ChildCandidateSpec {
                op: Operation::Affine,
                param_u8: None,
                param_text: Some(format!("{a},{b}")),
                decoded,
                term,
                search_space_bits: Operation::Affine.spec().search_space_bits,
                holdout_start: Some(split),
            },
            opts,
        ) {
            nodes.push(node);
            if nodes.len() >= 2 {
                break;
            }
        }
    }

    if nodes.is_empty() {
        ExpansionOutcome::Skip
    } else {
        ExpansionOutcome::Nodes(nodes)
    }
}

fn crack_bitrotate(
    parent: &SearchNode,
    ledger: &BudgetLedger,
    opts: &SolverOptions,
) -> ExpansionOutcome {
    let slice = &parent.sample;
    if slice.len() < 12 {
        return ExpansionOutcome::Skip;
    }
    let split = utf8_safe_split(slice, slice.len() / 2);
    let probe = &slice[..slice.len().min(256)];
    let mut nodes = Vec::new();
    for bits in 1..=7u8 {
        if let Err(err) = ledger.check_cancelled() {
            return cancel_outcome(err);
        }
        let mut ok_print = 0usize;
        let mut bad_ctrl = 0usize;
        for &b in probe {
            let p = b.rotate_right(u32::from(bits));
            if matches!(p, b'\n' | b'\r' | b'\t') || (0x20..=0x7E).contains(&p) {
                ok_print += 1;
            } else if p < 0x20 || p == 0x7F {
                bad_ctrl += 1;
            }
        }
        let is_magic = probe.len() >= 4 && {
            let m0 = probe[0].rotate_right(u32::from(bits));
            let m1 = probe[1].rotate_right(u32::from(bits));
            let m2 = probe[2].rotate_right(u32::from(bits));
            (m0 == 0x1f && m1 == 0x8b && m2 == 0x08)
                || (m0 == 0x89 && m1 == b'P' && m2 == b'N')
                || (m0 == b'%' && m1 == b'P' && m2 == b'D')
        };
        if !is_magic && (bad_ctrl * 25 > probe.len() || ok_print * 100 < probe.len() * 80) {
            continue;
        }
        let mut decoded = Vec::with_capacity(slice.len());
        if crate::classical::apply(
            Transform::BitRotate(-(bits as i8)),
            slice.as_slice(),
            &mut decoded,
        )
        .is_err()
        {
            continue;
        }
        let term = score_terminal_with_langs(
            &decoded,
            None,
            parent.complete_sample,
            &opts.config,
            &opts.langs,
        );
        if let Some(node) = build_child_node(
            parent,
            ChildCandidateSpec {
                op: Operation::Bitrotate,
                param_u8: Some(bits),
                param_text: None,
                decoded,
                term,
                search_space_bits: Operation::Bitrotate.spec().search_space_bits,
                holdout_start: Some(split),
            },
            opts,
        ) {
            nodes.push(node);
        }
    }
    if nodes.is_empty() {
        ExpansionOutcome::Skip
    } else {
        ExpansionOutcome::Nodes(nodes)
    }
}

fn crack_railfence(
    parent: &SearchNode,
    ledger: &BudgetLedger,
    opts: &SolverOptions,
) -> ExpansionOutcome {
    let slice = &parent.sample;
    if slice.len() < 20
        || slice.len() > MAX_REVERSE_BYTES
        || parent.terminal.stats.printable_ratio < 0.85
    {
        return ExpansionOutcome::Skip;
    }
    let max_rails = 16usize.min(slice.len().saturating_sub(1)) as u8;
    if max_rails < 2 {
        return ExpansionOutcome::Skip;
    }
    let split = utf8_safe_split(slice, slice.len() / 2);
    let mut candidates = Vec::new();
    for rails in 2..=max_rails {
        if let Err(err) = ledger.check_cancelled() {
            return cancel_outcome(err);
        }
        let decoded = railfence_bytes(slice, rails, true);
        let term = score_terminal_with_langs(
            &decoded,
            None,
            parent.complete_sample,
            &opts.config,
            &opts.langs,
        );
        if let Some(node) = build_child_node(
            parent,
            ChildCandidateSpec {
                op: Operation::Railfence,
                param_u8: Some(rails),
                param_text: None,
                decoded,
                term,
                search_space_bits: Operation::Railfence.spec().search_space_bits,
                holdout_start: Some(split),
            },
            opts,
        ) {
            candidates.push(node);
        }
    }
    sort_nodes_deterministically(&mut candidates);
    candidates.truncate(2);
    if candidates.is_empty() {
        ExpansionOutcome::Skip
    } else {
        ExpansionOutcome::Nodes(candidates)
    }
}

fn crack_substitution(
    parent: &SearchNode,
    ledger: &BudgetLedger,
    opts: &SolverOptions,
) -> ExpansionOutcome {
    // Only engage substitution hill-climb with ample alphabetic data + high IoC (§7.4 / C4).
    let slice = &parent.sample;
    let stats = &parent.terminal.stats;
    if (!opts.deep && opts.hint != Some(Operation::Substitution))
        || stats.letter_count < 120
        || stats.ioc_az < 0.052
        || stats.printable_ratio < 0.90
    {
        return ExpansionOutcome::Skip;
    }

    // Reserve trailing ~35% completely unseen during key search (§7.4 rule 1).
    let train_letters = ((stats.letter_count * 2) / 3).max(80);
    let split = nth_letter_byte_offset(slice, train_letters);
    let train_slice = &slice[..split];
    let train_stats = analyze_bytes(train_slice);
    if train_stats.letter_count < 60 {
        return ExpansionOutcome::Skip;
    }

    // Build compact training structures strictly inside `train_slice` (§7.4 rule 1):
    // cipher bigram pair counts + word spans for natural vowel/stopword sanity + frequency init.
    let en_order: [u8; 26] = [
        4, 19, 0, 14, 8, 13, 18, 7, 17, 3, 11, 2, 20, 12, 22, 5, 6, 24, 15, 1, 21, 10, 9, 23, 16,
        25,
    ];
    let mut cipher_counts = [0usize; 26];
    let mut pair_matrix = [[0u16; 26]; 26];
    let mut words_tok: Vec<Vec<u8>> = Vec::new();
    let mut cur_word: Vec<u8> = Vec::with_capacity(16);
    let mut prev_tok: Option<u8> = None;

    for &b in train_slice {
        if b.is_ascii_alphabetic() {
            let idx = b.to_ascii_lowercase() - b'a';
            cipher_counts[usize::from(idx)] += 1;
            cur_word.push(idx);
            if let Some(pr) = prev_tok {
                pair_matrix[usize::from(pr)][usize::from(idx)] =
                    pair_matrix[usize::from(pr)][usize::from(idx)].saturating_add(1);
            }
            prev_tok = Some(idx);
        } else {
            if !cur_word.is_empty() {
                words_tok.push(std::mem::take(&mut cur_word));
            }
            prev_tok = None;
        }
    }
    if !cur_word.is_empty() {
        words_tok.push(cur_word);
    }

    let mut pairs: Vec<(u8, u8, f64)> = Vec::new();
    let mut total_bg = 0usize;
    for c1 in 0..26u8 {
        for c2 in 0..26u8 {
            let cnt = pair_matrix[usize::from(c1)][usize::from(c2)];
            if cnt > 0 {
                pairs.push((c1, c2, f64::from(cnt)));
                total_bg += usize::from(cnt);
            }
        }
    }

    let mut cipher_order: [u8; 26] = core::array::from_fn(|i| i as u8);
    cipher_order.sort_by(|&a, &b| {
        cipher_counts[usize::from(b)]
            .cmp(&cipher_counts[usize::from(a)])
            .then_with(|| a.cmp(&b))
    });
    let active_ciphers: Vec<u8> = cipher_order
        .iter()
        .copied()
        .filter(|&c| cipher_counts[usize::from(c)] > 0)
        .collect();
    if active_ciphers.len() < 3 {
        return ExpansionOutcome::Skip;
    }

    // Build initial cipher -> plain map: cipher_order[rank] -> en_order[rank].
    let mut init_dec = [0u8; 26];
    for rank in 0..26 {
        init_dec[usize::from(cipher_order[rank])] = en_order[rank];
    }

    let target_unigrams = target_unigrams_for(&opts.langs);
    let target_bigrams = target_bigrams_for(&opts.langs);
    let target_stopwords = target_stopwords_for(&opts.langs);
    let nf = train_stats.letter_count.max(1) as f64;
    let bg_den = total_bg.max(1) as f64;
    let word_den = words_tok.len().max(1) as f64;

    // Precompute O(1) 26x26 weighted bigram score table (avoids linear string searches in inner loop).
    let mut bg_table = [0.0f64; 26 * 26];
    let use_en_table = opts.langs.is_empty() || opts.langs.iter().any(|l| l == "en");
    if use_en_table {
        const WEIGHTED_EN_BG: &[(&[u8; 2], f64)] = &[
            (b"th", 3.5),
            (b"he", 3.3),
            (b"in", 2.8),
            (b"er", 2.6),
            (b"an", 2.5),
            (b"re", 2.4),
            (b"on", 2.2),
            (b"at", 2.1),
            (b"en", 2.1),
            (b"nd", 2.0),
            (b"ti", 1.9),
            (b"es", 1.9),
            (b"or", 1.8),
            (b"te", 1.8),
            (b"of", 1.8),
            (b"ed", 1.7),
            (b"is", 1.7),
            (b"it", 1.7),
            (b"al", 1.6),
            (b"ar", 1.6),
            (b"st", 1.6),
            (b"to", 1.6),
            (b"nt", 1.5),
            (b"ng", 1.5),
            (b"se", 1.5),
            (b"ha", 1.4),
            (b"as", 1.4),
            (b"ou", 1.4),
            (b"io", 1.4),
            (b"le", 1.4),
            (b"ve", 1.3),
            (b"co", 1.3),
            (b"me", 1.3),
            (b"de", 1.3),
            (b"hi", 1.3),
            (b"ri", 1.3),
            (b"ro", 1.3),
            (b"ic", 1.3),
            (b"ne", 1.3),
            (b"ea", 1.3),
            (b"ra", 1.2),
            (b"ce", 1.2),
            (b"li", 1.2),
            (b"ch", 1.2),
            (b"ll", 1.2),
            (b"be", 1.2),
            (b"ma", 1.2),
            (b"si", 1.2),
            (b"om", 1.1),
            (b"ur", 1.1),
            (b"ca", 1.1),
            (b"el", 1.1),
            (b"ta", 1.1),
            (b"la", 1.1),
            (b"ns", 1.1),
            (b"di", 1.1),
            (b"fo", 1.0),
            (b"ho", 1.0),
            (b"pe", 1.0),
            (b"ec", 1.0),
            (b"pr", 1.0),
            (b"no", 1.0),
            (b"ct", 1.0),
            (b"us", 1.0),
            (b"ac", 1.0),
            (b"ot", 1.0),
            (b"il", 1.0),
            (b"tr", 1.0),
            (b"ly", 1.0),
            (b"nc", 1.0),
            (b"et", 1.0),
            (b"ut", 1.0),
            (b"ss", 1.0),
            (b"so", 1.0),
            (b"rs", 1.0),
            (b"un", 0.9),
            (b"lo", 0.9),
            (b"wa", 0.9),
            (b"ge", 0.9),
            (b"ie", 0.9),
            (b"wh", 0.9),
            (b"ee", 0.9),
            (b"wi", 0.9),
            (b"em", 0.9),
            (b"ad", 0.9),
            (b"ol", 0.9),
            (b"rt", 0.9),
            (b"po", 0.9),
            (b"we", 0.9),
            (b"na", 0.9),
            (b"pa", 0.9),
            (b"sp", 0.9),
            (b"cu", 0.8),
            (b"pl", 0.8),
            (b"ay", 0.8),
            (b"su", 0.9),
            (b"fi", 0.8),
            (b"ow", 0.8),
            (b"oo", 0.8),
            (b"tt", 0.9),
        ];
        for &(pair, w) in WEIGHTED_EN_BG {
            let p1 = usize::from(pair[0] - b'a');
            let p2 = usize::from(pair[1] - b'a');
            bg_table[p1 * 26 + p2] = w;
        }
    } else {
        for (rank, bg) in target_bigrams.iter().enumerate() {
            let bytes = bg.as_bytes();
            if bytes.len() == 2 && bytes[0].is_ascii_lowercase() && bytes[1].is_ascii_lowercase() {
                let p1 = usize::from(bytes[0] - b'a');
                let p2 = usize::from(bytes[1] - b'a');
                bg_table[p1 * 26 + p2] = 2.5 - (rank as f64) * 0.03;
            }
        }
    }

    let score_map = |dec: &[u8; 26]| -> f64 {
        let mut chi2 = 0.0;
        let mut plain_counts = [0usize; 26];
        for (c, &cnt) in cipher_counts.iter().enumerate() {
            plain_counts[usize::from(dec[c])] = cnt;
        }
        for (p, &obs) in plain_counts.iter().enumerate() {
            let exp = (nf * target_unigrams[p]).max(0.5);
            let diff = (obs as f64) - exp;
            chi2 += (diff * diff) / exp;
        }
        chi2 /= nf;

        let mut weighted_bg = 0.0;
        for &(c1, c2, w) in &pairs {
            let p1 = usize::from(dec[usize::from(c1)]);
            let p2 = usize::from(dec[usize::from(c2)]);
            weighted_bg += w * bg_table[p1 * 26 + p2];
        }
        let bg_score = weighted_bg / bg_den;

        let mut sw_chars = 0usize;
        let mut trigram_hits = 0usize;
        let mut vowel_words = 0usize;
        let mut buf = [0u8; 32];
        for w in &words_tok {
            let mut has_v = false;
            let mut nch = 0usize;
            for &tok in w {
                let p = dec[usize::from(tok)];
                if matches!(p, 0 | 4 | 8 | 14 | 20 | 24) {
                    has_v = true;
                }
                if nch < buf.len() {
                    buf[nch] = b'a' + p;
                    nch += 1;
                }
            }
            if has_v || w.len() == 1 {
                vowel_words += 1;
            }
            if use_en_table && nch >= 3 {
                for tri in buf[..nch].windows(3) {
                    if matches!(
                        tri,
                        b"the"
                            | b"and"
                            | b"ing"
                            | b"ion"
                            | b"ent"
                            | b"her"
                            | b"for"
                            | b"tha"
                            | b"tio"
                            | b"ter"
                            | b"est"
                            | b"ers"
                            | b"ati"
                            | b"hat"
                            | b"ate"
                            | b"ver"
                            | b"his"
                            | b"ith"
                            | b"con"
                            | b"pro"
                            | b"str"
                            | b"per"
                            | b"res"
                            | b"tic"
                            | b"all"
                            | b"are"
                            | b"not"
                            | b"ful"
                            | b"ous"
                            | b"ive"
                    ) {
                        trigram_hits += 1;
                    }
                }
            }
            if w.len() <= buf.len() {
                if let Ok(ws) = std::str::from_utf8(&buf[..w.len()]) {
                    if target_stopwords.contains(&ws) {
                        sw_chars += w.len();
                    }
                }
            }
        }
        let sw_rate = (sw_chars as f64) / nf;
        let tri_rate = (trigram_hits as f64) / nf;
        let vw_rate = (vowel_words as f64) / word_den;
        (-chi2 / 2.2).exp() * 0.30
            + bg_score * 0.85
            + sw_rate * 1.60
            + tri_rate * 2.20
            + vw_rate * 0.35
    };

    // Deterministic multi-start active-letter 2-swap steepest-ascent (including 3-cycle kicks, T-25).
    let hash_seed = blake3::hash(train_slice);
    let mut rng_state = u64::from_le_bytes(hash_seed.as_bytes()[..8].try_into().unwrap()) | 1;
    let mut best_dec = init_dec;
    let mut best_fit = score_map(&best_dec);

    for restart in 0..18 {
        if let Err(err) = ledger.check_cancelled() {
            return cancel_outcome(err);
        }
        let mut cur = if restart < 10 { init_dec } else { best_dec };
        if restart > 0 {
            let n_act = active_ciphers.len();
            let kicks = if restart < 10 { 8 } else { 3 };
            for _ in 0..kicks {
                rng_state ^= rng_state << 13;
                rng_state ^= rng_state >> 7;
                rng_state ^= rng_state << 17;
                let a = usize::from(active_ciphers[(rng_state as usize) % n_act]);
                let b = usize::from(active_ciphers[((rng_state >> 16) as usize) % n_act]);
                let c = usize::from(active_ciphers[((rng_state >> 32) as usize) % n_act]);
                cur.swap(a, b);
                if restart >= 10 {
                    cur.swap(b, c); // 3-cycle kick around current best basin
                }
            }
        }
        let mut cur_fit = score_map(&cur);
        for _pass in 0..6 {
            if let Err(err) = ledger.check_cancelled() {
                return cancel_outcome(err);
            }
            let mut improved = false;
            for (i, &ca) in active_ciphers.iter().enumerate() {
                if let Err(err) = ledger.check_cancelled() {
                    return cancel_outcome(err);
                }
                let a = usize::from(ca);
                for &cb in cipher_order.iter().skip(i + 1) {
                    let b = usize::from(cb);
                    if cur[a] == cur[b] {
                        continue;
                    }
                    cur.swap(a, b);
                    let next_fit = score_map(&cur);
                    if next_fit > cur_fit + 1e-6 {
                        cur_fit = next_fit;
                        improved = true;
                        if cur_fit > best_fit {
                            best_fit = cur_fit;
                            best_dec = cur;
                        }
                    } else {
                        cur.swap(a, b);
                    }
                }
            }
            if !improved {
                break;
            }
        }
    }

    // Invert dec map to forward key table (plain -> cipher).
    let mut enc_table = [0u8; 26];
    for (c, &p) in best_dec.iter().enumerate() {
        enc_table[usize::from(p)] = c as u8;
    }
    let key_str: String = enc_table.iter().map(|&c| char::from(b'A' + c)).collect();

    let mut decoded = Vec::with_capacity(slice.len());
    if crate::classical::apply_substitution(&enc_table, true, slice.as_slice(), &mut decoded)
        .is_err()
    {
        return ExpansionOutcome::Skip;
    }
    let term = score_terminal_with_langs(
        &decoded,
        None,
        parent.complete_sample,
        &opts.config,
        &opts.langs,
    );
    let holdout_split = utf8_safe_split(&decoded, split);
    if let Some(node) = build_child_node(
        parent,
        ChildCandidateSpec {
            op: Operation::Substitution,
            param_u8: None,
            param_text: Some(key_str),
            decoded,
            term,
            search_space_bits: Operation::Substitution.spec().search_space_bits,
            holdout_start: Some(holdout_split),
        },
        opts,
    ) {
        ExpansionOutcome::Nodes(vec![node])
    } else {
        ExpansionOutcome::Skip
    }
}
