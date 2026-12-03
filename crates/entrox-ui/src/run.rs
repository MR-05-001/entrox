use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{DefaultBodyLimit, FromRef, Request, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{routing::post, Json, RequestExt, Router};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use entrox_core::hashing::{Algorithm, ExpectedDigest};
use entrox_core::intel::{BudgetLedger, DEFAULT_MAX_NODES};
use entrox_core::EntroxError;
use http_body_util::BodyExt;
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::server::AppState;

const HEADER_LIMIT: usize = 8 * 1024;
const INPUT_LIMIT: usize = 8 * 1024 * 1024;
pub(crate) const OUTPUT_LIMIT: usize = 16 * 1024 * 1024;
pub(crate) const SOLVER_MEMORY: usize = 64 * 1024 * 1024;
pub(crate) const SOLVER_TIMEOUT: Duration = Duration::from_secs(5);
const WIRE_LIMIT: usize = 4 + HEADER_LIMIT + INPUT_LIMIT;

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Operation {
    Analyze {},
    Inspect {},
    Auto {
        #[serde(default)]
        deep: bool,
        #[serde(default)]
        scan: bool,
        output_digest: Option<OutputDigest>,
    },
    Transform {
        algorithm: String,
        direction: TransformDirection,
        #[serde(default, deserialize_with = "secret_parameter")]
        parameter: Option<Zeroizing<String>>,
        output_digest: Option<OutputDigest>,
    },
    Digest {
        algorithm: String,
    },
    Verify {
        algorithm: String,
        expected: String,
    },
    Pipe {
        recipe: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OutputDigest {
    algorithm: String,
    expected: String,
}

impl Operation {
    fn expected_output_digest(&self) -> Result<Option<ExpectedDigest>, EntroxError> {
        match self {
            Self::Auto {
                output_digest: Some(d),
                ..
            }
            | Self::Transform {
                output_digest: Some(d),
                ..
            } => Algorithm::parse(&d.algorithm)?
                .parse_expected(&d.expected)
                .map(Some),
            _ => Ok(None),
        }
    }
}

fn secret_parameter<'de, D: Deserializer<'de>>(
    source: D,
) -> Result<Option<Zeroizing<String>>, D::Error> {
    Option::<String>::deserialize(source).map(|parameter| parameter.map(Zeroizing::new))
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TransformDirection {
    Encode,
    Decode,
    Compress,
    Decompress,
}

pub(crate) struct RunReport {
    pub(crate) status: &'static str,
    pub(crate) report: Value,
    pub(crate) publish_output: bool,
}

type Worker = dyn Fn(Operation, &[u8], &JobControl, &mut CappedOutput) -> Result<RunReport, RunError>
    + Send
    + Sync;

#[derive(Clone)]
pub(crate) struct RunState {
    worker: Arc<Worker>,
    // None while the single upload or worker owns the slot.
    last_finished: Arc<Mutex<Option<Instant>>>,
}

impl Default for RunState {
    fn default() -> Self {
        Self::new(Arc::new(crate::engine::execute))
    }
}

impl RunState {
    fn new(worker: Arc<Worker>) -> Self {
        Self {
            worker,
            last_finished: Arc::new(Mutex::new(Some(Instant::now()))),
        }
    }

    pub(crate) fn idle_for(&self) -> Option<Duration> {
        self.last_finished
            .lock()
            .unwrap()
            .map(|time| time.elapsed())
    }

    fn try_start(&self) -> Result<ActiveJob, RunError> {
        if self.last_finished.lock().unwrap().take().is_none() {
            return Err(RunError(StatusCode::CONFLICT, "busy"));
        }
        Ok(ActiveJob(self.clone()))
    }
}

impl FromRef<AppState> for RunState {
    fn from_ref(state: &AppState) -> Self {
        state.jobs.clone()
    }
}

// Owned by the worker until its actual return, even if the connection closes.
struct ActiveJob(RunState);

impl Drop for ActiveJob {
    fn drop(&mut self) {
        *self.0.last_finished.lock().unwrap() = Some(Instant::now());
    }
}

pub(crate) struct JobControl {
    disconnected: AtomicBool,
    pub(crate) ledger: BudgetLedger,
}

impl JobControl {
    fn new(op: &Operation) -> Self {
        let timeout = matches!(op, Operation::Auto { .. }).then_some(SOLVER_TIMEOUT);
        Self {
            disconnected: AtomicBool::new(false),
            ledger: BudgetLedger::new(SOLVER_MEMORY, DEFAULT_MAX_NODES, timeout)
                .with_expansion_limit(OUTPUT_LIMIT as u64),
        }
    }

    pub(crate) fn check_connection(&self) -> io::Result<()> {
        if self.disconnected.load(Ordering::Acquire) {
            Err(io::ErrorKind::ConnectionAborted.into())
        } else {
            Ok(())
        }
    }
}

struct CancelOnDrop(Arc<JobControl>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.disconnected.store(true, Ordering::Release);
        self.0.ledger.cancel();
    }
}

#[derive(Debug)]
pub(crate) struct RunError(pub(crate) StatusCode, pub(crate) &'static str);

impl From<EntroxError> for RunError {
    fn from(err: EntroxError) -> Self {
        use entrox_core::error::Guardrail;
        match err {
            EntroxError::Usage(_) => Self(StatusCode::BAD_REQUEST, "invalid_options"),
            EntroxError::Guardrail(Guardrail::ExpansionBudget | Guardrail::Decompression) => {
                Self(StatusCode::UNPROCESSABLE_ENTITY, "output_limit")
            }
            EntroxError::Guardrail(_) => Self(StatusCode::UNPROCESSABLE_ENTITY, "guardrail"),
            EntroxError::Timeout => Self(StatusCode::OK, "truncated_by_timeout"),
            EntroxError::Io(e) if e.kind() == io::ErrorKind::ConnectionAborted => {
                Self(StatusCode::REQUEST_TIMEOUT, "cancelled")
            }
            EntroxError::Io(_) => Self(StatusCode::UNPROCESSABLE_ENTITY, "invalid_data"),
            _ => Self(StatusCode::INTERNAL_SERVER_ERROR, "worker_failed"),
        }
    }
}

impl From<io::Error> for RunError {
    fn from(err: io::Error) -> Self {
        EntroxError::from(err).into()
    }
}

impl IntoResponse for RunError {
    fn into_response(self) -> Response {
        let report = if self.1 == "truncated_by_timeout" {
            json!({"results":[]})
        } else {
            json!({})
        };
        (self.0, Json(json!({"status": self.1, "report": report}))).into_response()
    }
}

const INVALID_FRAME: RunError = RunError(StatusCode::BAD_REQUEST, "invalid_frame");
const TOO_LARGE: RunError = RunError(StatusCode::PAYLOAD_TOO_LARGE, "input_limit");

struct Upload {
    input: Zeroizing<Vec<u8>>,
    operation: Operation,
}

async fn read_upload(req: Request) -> Result<Upload, RunError> {
    if req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|s| s.to_str().ok())
        != Some("application/octet-stream")
    {
        return Err(RunError(StatusCode::UNSUPPORTED_MEDIA_TYPE, "media_type"));
    }

    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .map(|value| {
            value
                .to_str()
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or(INVALID_FRAME)
        })
        .transpose()?;
    if declared.is_some_and(|len| len > WIRE_LIMIT as u64) {
        return Err(TOO_LARGE);
    }

    let mut body = req.into_limited_body();
    let mut prefix = [0u8; 4];
    let mut prefix_bytes = 0;
    let mut header_len = 0;
    let mut metadata = Zeroizing::new(Vec::new());
    let mut input = Zeroizing::new(Vec::new());
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|err| {
            use std::error::Error;
            let mut source: Option<&(dyn Error + 'static)> = Some(&err);
            while let Some(cause) = source {
                if cause.is::<http_body_util::LengthLimitError>() {
                    return TOO_LARGE;
                }
                source = cause.source();
            }
            INVALID_FRAME
        })?;
        let data = frame.into_data().map_err(|_| INVALID_FRAME)?;
        let mut remaining = &data[..];
        if prefix_bytes < prefix.len() {
            let take = remaining.len().min(prefix.len() - prefix_bytes);
            prefix[prefix_bytes..prefix_bytes + take].copy_from_slice(&remaining[..take]);
            prefix_bytes += take;
            if prefix_bytes < prefix.len() {
                continue;
            }
            remaining = &remaining[take..];
            header_len = u32::from_be_bytes(prefix) as usize;
            if header_len == 0 {
                return Err(INVALID_FRAME);
            }
            if header_len > HEADER_LIMIT
                || declared.is_some_and(|len| len > (4 + header_len + INPUT_LIMIT) as u64)
            {
                return Err(TOO_LARGE);
            }
            metadata.reserve_exact(header_len);
        }

        let header_bytes = remaining.len().min(header_len - metadata.len());
        let (header, payload) = remaining.split_at(header_bytes);
        if payload.len() > INPUT_LIMIT - input.len() {
            // Consume the chunk terminator when it is already in flight. Closing
            // a socket with unread bytes can discard the 413 response on Windows.
            // The Axum wire limit bounds the drain, and a stalled peer cannot
            // retain the worker slot beyond this short grace period.
            let _ = tokio::time::timeout(Duration::from_millis(250), async {
                while let Some(Ok(_)) = body.frame().await {}
            })
            .await;
            return Err(TOO_LARGE);
        }
        metadata.extend_from_slice(header);
        input.extend_from_slice(payload);
    }

    if prefix_bytes != 4 || metadata.len() < header_len {
        return Err(INVALID_FRAME);
    }
    let operation = serde_json::from_slice(&metadata).map_err(|_| INVALID_FRAME)?;
    Ok(Upload { input, operation })
}

#[derive(Default)]
pub(crate) struct CappedOutput {
    bytes: Zeroizing<Vec<u8>>,
    exceeded: bool,
}

impl CappedOutput {
    pub(crate) fn len(&self) -> usize {
        self.bytes.len()
    }
}

impl Write for CappedOutput {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.exceeded || bytes.len() > OUTPUT_LIMIT - self.bytes.len() {
            self.exceeded = true;
            return Err(io::Error::other("output limit"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn routes<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    RunState: FromRef<S>,
{
    Router::new()
        .route("/api/run", post(run))
        .layer(DefaultBodyLimit::max(WIRE_LIMIT))
}

async fn run(State(state): State<RunState>, req: Request) -> Result<Response, RunError> {
    let active = state.try_start()?;
    let upload = read_upload(req).await?;
    let control = Arc::new(JobControl::new(&upload.operation));
    let _cancel_on_disconnect = CancelOnDrop(control.clone());

    tokio::task::spawn_blocking(move || {
        let _active = active;
        let mut output = CappedOutput::default();
        let digest = upload.operation.expected_output_digest()?;
        let result = (state.worker)(upload.operation, &upload.input, &control, &mut output);
        if output.exceeded {
            return Err(RunError(StatusCode::UNPROCESSABLE_ENTITY, "output_limit"));
        }
        let mut result = result?;
        control.check_connection()?;
        if result.publish_output {
            if let Some(digest) = digest {
                let matches = digest.matches(output.bytes.as_slice())?;
                result.report["digest_matches"] = json!(matches);
                if !matches {
                    result.status = "mismatch";
                    result.publish_output = false;
                }
            }
        }
        let mut body = json!({"status": result.status, "report": result.report});
        if result.publish_output {
            body["verified"] = Value::Bool(true);
            body["result_base64"] = Value::String(STANDARD.encode(&*output.bytes));
        }
        Ok(Json(body).into_response())
    })
    .await
    .map_err(|_| RunError(StatusCode::INTERNAL_SERVER_ERROR, "worker_failed"))?
}

#[cfg(test)]
mod tests;
