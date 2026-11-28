use std::collections::BTreeMap;
use std::io::Write;

use entrox_core::intel::sampler::SampledInput;
use entrox_core::intel::solver::{solve_auto, SolverOptions};
use entrox_core::intel::{AnalysisStatus, CalibratedConfig};
use entrox_core::registry::Operation;
use entrox_core::traits::{Direction, Execution};
use serde::{Deserialize, Serialize};

struct Rng64(u64);

impl Rng64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn fill(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let v = self.next().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct FamilyMetric {
    pub total: usize,
    pub passed: usize,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CalibrationReport {
    pub schema_version: u32,
    pub seed: u64,
    pub constants: CalibratedConfig,
    pub train_total: usize,
    pub train_passed: usize,
    pub eval_total: usize,
    pub eval_passed: usize,
    pub random_negatives_total: usize,
    pub random_false_positives: usize,
    pub random_false_positive_rate: f64,
    pub families: BTreeMap<String, FamilyMetric>,
}

struct Case {
    split: &'static str,
    family: &'static str,
    input: Vec<u8>,
    expect: ExpectedOutcome,
}

enum ExpectedOutcome {
    Solved(Vec<u8>),
    InconclusiveShort,
    RandomNegative,
}

fn encode_steps(input: &[u8], steps: &[(Operation, Option<&str>)]) -> Vec<u8> {
    let mut cur = input.to_vec();
    for &(op, param) in steps {
        let dir = if op
            .spec()
            .directions
            .iter()
            .any(|d| d.name == Direction::Encode.as_str())
        {
            Direction::Encode
        } else {
            Direction::Compress
        };
        let exec = Execution::for_name(op.spec().id, dir, param).expect("valid fixture step");
        let mut next = Vec::new();
        exec.run(&cur[..], &mut next, 64 * 1024 * 1024)
            .expect("fixture encode succeeds");
        cur = next;
    }
    cur
}

fn build_corpus(seed: u64) -> Vec<Case> {
    let prose_train = b"This calibration fixture contains ordinary English words, structured messages, and predictable character frequencies for solver validation.";
    let prose_eval = b"The quick brown fox jumps over the lazy dog while testing automated multi-layer decoding accuracy and calibration thresholds.";
    let code_train =
        br#"{"status":"ok","service":"entrox","version":1,"message":"calibration json payload"}"#;
    let code_eval =
        br#"<report><status>ok</status><message>structured xml text</message></report>"#;
    let xor_train = b"Single byte XOR detection requires sufficient English words and holdout evidence across the payload.";
    let xor_eval =
        b"Please verify single-byte XOR recovery over standard English prose with key 0x5A.";
    let caesar_eval =
        b"Caesar cipher shifting requires at least twenty ASCII letters to verify cleanly.";

    let mut cases = vec![
        Case {
            split: "train",
            family: "plain_text",
            input: prose_train.to_vec(),
            expect: ExpectedOutcome::Solved(prose_train.to_vec()),
        },
        Case {
            split: "eval",
            family: "plain_text",
            input: prose_eval.to_vec(),
            expect: ExpectedOutcome::Solved(prose_eval.to_vec()),
        },
        Case {
            split: "train",
            family: "structured",
            input: code_train.to_vec(),
            expect: ExpectedOutcome::Solved(code_train.to_vec()),
        },
        Case {
            split: "eval",
            family: "structured",
            input: code_eval.to_vec(),
            expect: ExpectedOutcome::Solved(code_eval.to_vec()),
        },
        Case {
            split: "train",
            family: "base64",
            input: encode_steps(prose_train, &[(Operation::Base64, None)]),
            expect: ExpectedOutcome::Solved(prose_train.to_vec()),
        },
        Case {
            split: "eval",
            family: "base64",
            input: encode_steps(prose_eval, &[(Operation::Base64, None)]),
            expect: ExpectedOutcome::Solved(prose_eval.to_vec()),
        },
        Case {
            split: "train",
            family: "hex",
            input: encode_steps(prose_train, &[(Operation::Hex, None)]),
            expect: ExpectedOutcome::Solved(prose_train.to_vec()),
        },
        Case {
            split: "eval",
            family: "hex",
            input: encode_steps(code_eval, &[(Operation::Hex, None)]),
            expect: ExpectedOutcome::Solved(code_eval.to_vec()),
        },
        Case {
            split: "train",
            family: "base32",
            input: encode_steps(prose_train, &[(Operation::Base32, None)]),
            expect: ExpectedOutcome::Solved(prose_train.to_vec()),
        },
        Case {
            split: "eval",
            family: "base32",
            input: encode_steps(code_train, &[(Operation::Base32, None)]),
            expect: ExpectedOutcome::Solved(code_train.to_vec()),
        },
        Case {
            split: "train",
            family: "gzip",
            input: encode_steps(prose_train, &[(Operation::Gzip, None)]),
            expect: ExpectedOutcome::Solved(prose_train.to_vec()),
        },
        Case {
            split: "eval",
            family: "layered_b64_gzip",
            input: encode_steps(
                prose_eval,
                &[(Operation::Gzip, None), (Operation::Base64, None)],
            ),
            expect: ExpectedOutcome::Solved(prose_eval.to_vec()),
        },
        Case {
            split: "eval",
            family: "layered_b64_hex_rot13",
            input: encode_steps(
                prose_eval,
                &[
                    (Operation::Rot13, None),
                    (Operation::Hex, None),
                    (Operation::Base64, None),
                ],
            ),
            expect: ExpectedOutcome::Solved(prose_eval.to_vec()),
        },
        Case {
            split: "train",
            family: "xor_single",
            input: encode_steps(xor_train, &[(Operation::Xor, Some("key=0x33"))]),
            expect: ExpectedOutcome::Solved(xor_train.to_vec()),
        },
        Case {
            split: "eval",
            family: "xor_single",
            input: encode_steps(xor_eval, &[(Operation::Xor, Some("key=0x5a"))]),
            expect: ExpectedOutcome::Solved(xor_eval.to_vec()),
        },
        Case {
            split: "eval",
            family: "caesar",
            input: encode_steps(caesar_eval, &[(Operation::Caesar, Some("shift=7"))]),
            expect: ExpectedOutcome::Solved(caesar_eval.to_vec()),
        },
        Case {
            split: "eval",
            family: "short_input",
            input: b"SGVsbG8h".to_vec(),
            expect: ExpectedOutcome::InconclusiveShort,
        },
    ];

    let mut rng = Rng64(seed);
    for i in 0..1_000usize {
        let len = 8 + ((rng.next() as usize) % (4096 - 8 + 1));
        let mut buf = vec![0u8; len];
        rng.fill(&mut buf);
        cases.push(Case {
            split: if i < 500 { "train" } else { "eval" },
            family: "random_negative",
            input: buf,
            expect: ExpectedOutcome::RandomNegative,
        });
    }
    cases
}

pub fn run_calibration() -> Result<CalibrationReport, String> {
    const SEED: u64 = 0x517C_C1B7_2722_0A95;
    let cfg = CalibratedConfig::default();
    let opts = SolverOptions {
        threads: 1,
        timeout: None,
        config: cfg,
        ..SolverOptions::default()
    };

    let cases = build_corpus(SEED);
    let mut train_total = 0usize;
    let mut train_passed = 0usize;
    let mut eval_total = 0usize;
    let mut eval_passed = 0usize;
    let mut random_negatives_total = 0usize;
    let mut random_false_positives = 0usize;
    let mut families: BTreeMap<String, FamilyMetric> = BTreeMap::new();

    for case in cases {
        let mut sampled = SampledInput::from_bytes(&case.input);
        let mut recovered = Vec::new();
        let outcome = solve_auto(&mut sampled, &opts, Some(&mut recovered))
            .map_err(|e| format!("calibration failure on {}: {e}", case.family))?;

        let ok = match &case.expect {
            ExpectedOutcome::Solved(expected) => {
                outcome.status == AnalysisStatus::Solved && &recovered == expected
            }
            ExpectedOutcome::InconclusiveShort => {
                outcome.exit_code == 4 && outcome.short_input_notice
            }
            ExpectedOutcome::RandomNegative => {
                random_negatives_total += 1;
                let fp = outcome
                    .results
                    .first()
                    .is_some_and(|r| r.confidence >= opts.min_confidence);
                if fp {
                    random_false_positives += 1;
                }
                !fp
            }
        };

        if case.split == "train" {
            train_total += 1;
            if ok {
                train_passed += 1;
            }
        } else {
            eval_total += 1;
            if ok {
                eval_passed += 1;
            }
        }

        let entry = families
            .entry(case.family.to_owned())
            .or_insert(FamilyMetric {
                total: 0,
                passed: 0,
            });
        entry.total += 1;
        if ok {
            entry.passed += 1;
        }
    }

    let fp_rate = if random_negatives_total > 0 {
        (random_false_positives as f64) / (random_negatives_total as f64)
    } else {
        0.0
    };

    Ok(CalibrationReport {
        schema_version: 1,
        seed: SEED,
        constants: cfg,
        train_total,
        train_passed,
        eval_total,
        eval_passed,
        random_negatives_total,
        random_false_positives,
        random_false_positive_rate: fp_rate,
        families,
    })
}

pub fn verify_thresholds(report: &CalibrationReport) -> Result<(), String> {
    if report.random_false_positive_rate > 0.01 {
        return Err(format!(
            "random false positive rate {:.3}% exceeded 1.0% budget ({}/{})",
            report.random_false_positive_rate * 100.0,
            report.random_false_positives,
            report.random_negatives_total
        ));
    }
    for (family, m) in &report.families {
        if family != "random_negative" && m.passed != m.total {
            return Err(format!(
                "calibration family '{family}' passed {}/{}",
                m.passed, m.total
            ));
        }
    }
    let _ = std::io::stdout().flush();
    Ok(())
}
