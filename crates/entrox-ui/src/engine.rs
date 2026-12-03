use std::io::{self, Read, Write};

use axum::http::StatusCode;
use entrox_core::formats::inspect_prefix;
use entrox_core::hashing::Algorithm;
use entrox_core::intel::sampler::{SampledInput, PREFIX_SAMPLE_BYTES, WINDOW_SAMPLE_BYTES};
use entrox_core::intel::scanner::scan_auto_outcome;
use entrox_core::intel::solver::{
    analyze_sampled, solve_auto_with_ledger, AutoResultEntry, SolverOptions,
};
use entrox_core::intel::{AnalysisStatus, CalibratedConfig};
use entrox_core::registry::{Operation as Registered, OPERATIONS};
use entrox_core::traits::{Direction, Execution};
use entrox_core::Pipeline;
use serde_json::{json, Value};

use crate::run::{
    CappedOutput, JobControl, Operation, RunError, RunReport, TransformDirection, OUTPUT_LIMIT,
    SOLVER_MEMORY, SOLVER_TIMEOUT,
};

pub(crate) fn catalog() -> Value {
    let mut operations = Vec::new();
    let mut stages = Vec::new();
    for &op in OPERATIONS {
        let spec = op.spec();
        let mut directions = Vec::new();
        for dir in spec.directions {
            if matches!(
                dir.name,
                "encode" | "decode" | "compress" | "decompress" | "hash"
            ) {
                directions.push(json!({"name":dir.name, "security":dir.security.as_str()}));
            }
            if let Some(recipe) = &dir.recipe {
                if dir.name != "hash" {
                    stages.push(
                        json!({"token":recipe.name, "label":format!("{} {}", spec.id, dir.name)}),
                    );
                }
            }
        }
        if directions.is_empty() {
            continue;
        }
        let mut item = json!({"id":spec.id, "category":spec.category.as_str(), "summary":spec.summary, "directions":directions});
        let parameter = match op {
            Registered::Caesar => Some(("shift", "0 to 25")),
            Registered::Bitrotate => Some(("bits", "1 to 7")),
            Registered::Railfence => Some(("rails", "2 to 64")),
            Registered::Xor => Some(("key", "0 to 255 or 0xNN")),
            Registered::RepeatingXor => {
                Some(("key", "1 to 256 bytes, or hex: followed by hex digits"))
            }
            Registered::Affine => Some(("key", "A,B with A coprime to 26 and B from 0 to 25")),
            Registered::Vigenere | Registered::Beaufort => Some(("key", "1 to 256 ASCII letters")),
            Registered::Substitution => Some(("key", "26 distinct ASCII letters")),
            _ => None,
        };
        if let Some((name, hint)) = parameter {
            item["parameter"] = json!({"name":name, "hint":hint, "secret":true});
        }
        operations.push(item);
    }
    json!({"operations":operations, "pipeline":{"stages":stages,
        "final":Registered::Sha256.spec().id, "max_stages":Pipeline::MAX_STAGES}})
}

struct Connected<'a, T> {
    inner: T,
    job: &'a JobControl,
}

impl<T: Read> Read for Connected<'_, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.job.check_connection()?;
        self.inner.read(buf)
    }
}

impl<T: Write> Write for Connected<'_, T> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.job.check_connection()?;
        self.inner.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.job.check_connection()?;
        self.inner.flush()
    }
}

pub(crate) fn execute(
    op: Operation,
    input: &[u8],
    job: &JobControl,
    output: &mut CappedOutput,
) -> Result<RunReport, RunError> {
    job.check_connection()?;
    let mut reader = Connected { inner: input, job };
    let mut status = "ok";
    let mut publish_output = false;
    let report = match op {
        Operation::Analyze {} => {
            let r = analyze_sampled(
                &SampledInput::from_bytes(input),
                &CalibratedConfig::default(),
            );
            json!({"input_bytes":r.input_bytes, "blake3":r.input_blake3, "entropy":r.stats.entropy,
                "alphabet":r.stats.alphabet.as_str(), "utf8_valid":r.stats.utf8_valid,
                "printable_ratio":r.stats.printable_ratio, "magic":r.format.magic, "mime":r.format.mime,
                "structured":r.format.structured, "encrypted":r.format.encrypted.map(|e| e.as_str()),
                "script":r.terminal.script, "language":r.terminal.language, "candidate_hints":r.candidate_hints})
        }
        Operation::Inspect {} => inspect(input),
        Operation::Auto { deep, scan, .. } => return auto(input, deep, scan, job, output),
        Operation::Digest { algorithm } => {
            json!({"algorithm":algorithm, "digest":Algorithm::parse(&algorithm)?.digest(&mut reader)?})
        }
        Operation::Verify {
            algorithm,
            expected,
        } => {
            let matches = Algorithm::parse(&algorithm)?
                .parse_expected(&expected)?
                .matches(&mut reader)?;
            status = if matches { "matched" } else { "mismatch" };
            json!({"algorithm":algorithm, "matches":matches})
        }
        Operation::Pipe { recipe } => {
            let digest = Pipeline::parse(&recipe)?.digest(&mut reader, OUTPUT_LIMIT as u64)?;
            json!({"algorithm":"sha256", "digest":digest})
        }
        Operation::Transform {
            algorithm,
            direction,
            parameter,
            ..
        } => {
            let dir = match direction {
                TransformDirection::Encode => Direction::Encode,
                TransformDirection::Decode => Direction::Decode,
                TransformDirection::Compress => Direction::Compress,
                TransformDirection::Decompress => Direction::Decompress,
            };
            let execution =
                Execution::for_name(&algorithm, dir, parameter.as_deref().map(String::as_str))?;
            execution.run(
                &mut reader,
                Connected {
                    inner: &mut *output,
                    job,
                },
                OUTPUT_LIMIT as u64,
            )?;
            if !reader.inner.is_empty() {
                return Err(RunError(StatusCode::UNPROCESSABLE_ENTITY, "invalid_data"));
            }
            publish_output = true;
            json!({"algorithm":execution.operation().spec().id, "direction":dir.as_str(),
                "input_bytes":input.len(), "output_bytes":output.len()})
        }
    };
    Ok(RunReport {
        status,
        report,
        publish_output,
    })
}

fn inspect(input: &[u8]) -> Value {
    let r = inspect_prefix(input, input.len() as u64, true);
    // Claims, PEM header values and arbitrary age stanza arguments can contain credentials.
    // Only expose structural metadata in the browser report.
    let age = r.age.map(|a| {
        json!({"version":a.version, "armored":a.armored,
        "scrypt":a.is_scrypt, "stanza_count":a.stanzas.len()})
    });
    let jwt = r.jwt.map(
        |j| json!({"kind":j.kind, "signature_bytes":j.signature_bytes, "warnings":j.warnings}),
    );
    let pem: Vec<_> = r
        .pem_blocks
        .iter()
        .map(|p| {
            json!({"base64_valid":p.base64_valid,
        "decoded_bytes":p.decoded_bytes, "encrypted":p.encrypted, "sha256":p.sha256_hex})
        })
        .collect();
    json!({"input_bytes":r.input_bytes, "complete":r.complete, "blake3":r.blake3_hex,
        "sha256":r.sha256_hex, "entropy":r.entropy, "alphabet":r.alphabet,
        "magic":r.magic, "mime":r.mime, "structured":r.structured, "png":r.png,
        "openssl":r.openssl, "age":age, "entx":r.entx, "fernet":r.fernet, "jwt":jwt, "pem_blocks":pem})
}

fn rankings(results: &[AutoResultEntry]) -> Vec<Value> {
    results.iter().map(|r| {
        let chain: Vec<_> = r.chain.iter().map(|s| json!({"op":s.op, "direction":s.direction,
            "layer_confidence":s.layer_confidence})).collect();
        json!({"rank":r.rank, "confidence":r.confidence, "chain":chain, "verified":r.verified,
            "output":{"bytes":r.output.bytes, "kind":r.output.kind, "mime":r.output.mime, "blake3":r.output.blake3}})
    }).collect()
}

fn auto(
    input: &[u8],
    deep: bool,
    scan: bool,
    job: &JobControl,
    output: &mut CappedOutput,
) -> Result<RunReport, RunError> {
    let opts = SolverOptions {
        deep,
        scan,
        threads: 1,
        max_memory_bytes: SOLVER_MEMORY,
        timeout: Some(SOLVER_TIMEOUT),
        ..SolverOptions::default()
    };
    // Account for the sampler's owned source and windows before creating them.
    let windows = input.len().min(PREFIX_SAMPLE_BYTES) + 2 * input.len().min(WINDOW_SAMPLE_BYTES);
    let _sample_memory = job.ledger.try_reserve_mem(input.len() + windows)?;
    let mut sampled = SampledInput::from_bytes(input);
    let mut outcome = solve_auto_with_ledger(
        &mut sampled,
        &opts,
        Some(&mut Connected {
            inner: &mut *output,
            job,
        }),
        &job.ledger,
    )?;
    let initial_status = outcome.status;
    let scan = scan_auto_outcome(&mut sampled, &opts, &job.ledger, &mut outcome)?;
    let scan_report = scan.map(|s| {
        let findings: Vec<_> = s.findings.iter().map(|f| json!({"kind":f.kind, "offset":f.offset,
            "length":f.length, "peeled_status":f.peeled_status, "peeled_results":rankings(&f.peeled_results)})).collect();
        json!({"scanned_bytes":s.scanned_bytes, "truncated":s.truncated, "findings":findings})
    });
    let publish_output = outcome.status == AnalysisStatus::Solved;
    if publish_output
        && !outcome
            .results
            .first()
            .is_some_and(|r| r.verified && r.output.bytes == output.len() as u64)
    {
        return Err(RunError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "verification_failed",
        ));
    }
    Ok(RunReport {
        status: outcome.status.as_str(),
        publish_output,
        report: json!({"input_bytes":outcome.input_bytes, "blake3":outcome.input_blake3,
            "results":rankings(&outcome.results), "budget":outcome.budget, "guardrail":outcome.guardrail,
            "short_input":outcome.short_input_notice, "scan":scan_report,
            "solver_status":(initial_status != outcome.status).then_some(initial_status)}),
    })
}
