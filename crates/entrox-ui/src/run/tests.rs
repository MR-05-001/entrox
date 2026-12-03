use super::*;
use std::sync::atomic::AtomicUsize;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const ANALYZE: &[u8] = br#"{"operation":"analyze"}"#;

struct TestServer {
    addr: std::net::SocketAddr,
    server: tokio::task::JoinHandle<io::Result<()>>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl TestServer {
    async fn start(state: RunState) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = routes().with_state(state);
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        Self { addr, server }
    }

    async fn connect(&self, headers: &str) -> TcpStream {
        let mut socket = TcpStream::connect(self.addr).await.unwrap();
        let head = format!(
            "POST /api/run HTTP/1.1\r\nHost: {}\r\nContent-Type: application/octet-stream\r\n{headers}\r\n",
            self.addr,
        );
        socket.write_all(head.as_bytes()).await.unwrap();
        socket
    }

    async fn post_fixed(&self, body: &[u8], declared: usize) -> String {
        let mut socket = self
            .connect(&format!(
                "Content-Length: {declared}\r\nConnection: close\r\n"
            ))
            .await;
        socket.write_all(body).await.unwrap();
        read_response(socket).await
    }

    async fn post_chunked(&self, frame: &[u8]) -> String {
        let mut socket = self
            .connect("Transfer-Encoding: chunked\r\nConnection: close\r\n")
            .await;
        // Split the prefix itself and the JSON header across HTTP chunks.
        for chunk in [&frame[..2], &frame[2..6], &frame[6..]] {
            socket
                .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                .await
                .unwrap();
            socket.write_all(chunk).await.unwrap();
            socket.write_all(b"\r\n").await.unwrap();
        }
        socket.write_all(b"0\r\n\r\n").await.unwrap();
        read_response(socket).await
    }
}

async fn read_response(socket: TcpStream) -> String {
    tokio::time::timeout(Duration::from_secs(8), async {
        let mut socket = BufReader::new(socket);
        let mut headers = String::new();
        while !headers.ends_with("\r\n\r\n") {
            assert!(headers.len() < 8192);
            assert_ne!(socket.read_line(&mut headers).await.unwrap(), 0);
        }
        let length: usize = headers
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("Content-Length"))
            .expect("bounded JSON response")
            .1
            .trim()
            .parse()
            .unwrap();
        assert!(length < 8192);
        let mut body = vec![0; length];
        socket.read_exact(&mut body).await.unwrap();
        headers + std::str::from_utf8(&body).unwrap()
    })
    .await
    .expect("response deadline")
}

fn frame(header: &[u8], input_len: usize) -> Vec<u8> {
    let mut bytes = (header.len() as u32).to_be_bytes().to_vec();
    bytes.extend_from_slice(header);
    bytes.resize(bytes.len() + input_len, b'a');
    bytes
}

fn success(report: Value) -> RunReport {
    RunReport {
        status: "ok",
        report,
        publish_output: false,
    }
}

#[tokio::test]
async fn t37_fixed_and_chunked_input_limits_precede_execution() {
    let runs = Arc::new(AtomicUsize::new(0));
    let count = runs.clone();
    let server = TestServer::start(RunState::new(Arc::new(move |_, input, _, _| {
        count.fetch_add(1, Ordering::Relaxed);
        Ok(success(json!({"bytes":input.len()})))
    })))
    .await;

    for chunked in [false, true] {
        for size in [INPUT_LIMIT - 1, INPUT_LIMIT, INPUT_LIMIT + 1] {
            let request = frame(ANALYZE, size);
            let response = if chunked {
                server.post_chunked(&request).await
            } else if size > INPUT_LIMIT {
                // With a declared length the server can reject after the prefix.
                server.post_fixed(&request[..4], request.len()).await
            } else {
                server.post_fixed(&request, request.len()).await
            };
            if size > INPUT_LIMIT {
                assert!(response.starts_with("HTTP/1.1 413"), "{response}");
            } else {
                assert!(response.starts_with("HTTP/1.1 200"), "{response}");
                assert!(response.contains(&format!("\"bytes\":{size}")));
            }
        }
    }
    assert_eq!(runs.load(Ordering::Relaxed), 4);
}

#[tokio::test]
async fn invalid_headers_are_rejected_before_dispatch() {
    let server = TestServer::start(RunState::default()).await;
    for (body, status) in [
        (vec![0, 0, 0], 400),
        (vec![0, 0, 0, 0], 400),
        (((HEADER_LIMIT + 1) as u32).to_be_bytes().to_vec(), 413),
        (
            frame(br#"{"operation":"analyze","path":"private"}"#, 0),
            400,
        ),
        (frame(br#"{"operation":"unknown"}"#, 0), 400),
        (frame(br#"{"operation":"auto","deep":true,"scan":true}"#, 0), 200),
        (frame(br#"{"operation":"auto","deep":true,"input_path":"private"}"#, 0), 400),
        (frame(br#"{"operation":"transform","algorithm":"xor","direction":"decode","parameter":"key=private"}"#, 0), 400),
        (frame(br#"{"operation":"inspect","path":"private"}"#, 0), 400),
        (frame(&[0xff], 0), 400),
        (frame(ANALYZE, 0), 200),
    ] {
        let response = server.post_fixed(&body, body.len()).await;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status}")),
            "{response}"
        );
        assert!(!response.contains("private"));
    }
}

#[tokio::test]
async fn t38_disconnect_after_full_upload_cancels_worker_and_preserves_its_slot() {
    let started = Arc::new(tokio::sync::Notify::new());
    let saw_cancel = Arc::new(tokio::sync::Notify::new());
    let started_in_worker = started.clone();
    let saw_cancel_in_worker = saw_cancel.clone();
    let (finish, allowed_to_finish) = std::sync::mpsc::channel();
    let allowed_to_finish = Mutex::new(allowed_to_finish);
    let first = AtomicBool::new(true);
    let state = RunState::new(Arc::new(move |_, _, cancelled, _| {
        if first.swap(false, Ordering::Relaxed) {
            started_in_worker.notify_one();
            let deadline = Instant::now() + Duration::from_secs(6);
            while cancelled.ledger.check_cancelled().is_ok() {
                assert!(
                    Instant::now() < deadline,
                    "worker failed to receive cancellation"
                );
                std::thread::sleep(Duration::from_millis(2));
            }
            saw_cancel_in_worker.notify_one();
            allowed_to_finish
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(6))
                .unwrap();
        }
        Ok(success(Value::Null))
    }));
    let server = TestServer::start(state.clone()).await;
    let request = frame(ANALYZE, 16);
    let mut client = server
        .connect(&format!("Content-Length: {}\r\n", request.len()))
        .await;
    client.write_all(&request).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), started.notified())
        .await
        .unwrap();

    assert!(state.idle_for().is_none());
    let busy = server.post_fixed(&request, request.len()).await;
    assert!(busy.starts_with("HTTP/1.1 409"), "{busy}");
    drop(client);
    tokio::time::timeout(Duration::from_secs(3), saw_cancel.notified())
        .await
        .expect("connection close cancelled the active worker");
    assert!(state.idle_for().is_none());
    let busy = server.post_fixed(&request, request.len()).await;
    assert!(busy.starts_with("HTTP/1.1 409"), "{busy}");
    finish.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while state.idle_for().is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let next = server.post_fixed(&request, request.len()).await;
    assert!(next.starts_with("HTTP/1.1 200"), "{next}");
}

#[test]
fn output_limit_is_separate_and_never_publishes_a_partial_write() {
    let mut output = CappedOutput::default();
    for _ in 0..OUTPUT_LIMIT / 65536 {
        output.write_all(&[0; 65536]).unwrap();
    }
    assert!(output.write_all(&[1]).is_err());
    assert!(output.exceeded);
    assert_eq!(output.bytes.len(), OUTPUT_LIMIT);
}

async fn execute_json(server: &TestServer, header: Value, input: &[u8]) -> Value {
    let mut body = frame(&serde_json::to_vec(&header).unwrap(), 0);
    body.extend_from_slice(input);
    let response = server.post_fixed(&body, body.len()).await;
    serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap()
}

#[tokio::test]
async fn registered_operations_and_verification_use_the_real_core() {
    let catalog = crate::engine::catalog();
    assert!(catalog["operations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|op| op["id"] == "xor" && op["parameter"]["secret"] == true));
    assert_eq!(catalog["pipeline"]["stages"].as_array().unwrap().len(), 2);
    let server = TestServer::start(RunState::default()).await;
    let digest = execute_json(
        &server,
        json!({"operation":"digest","algorithm":"sha256"}),
        b"abc",
    )
    .await;
    let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    assert_eq!(digest["report"]["digest"], expected);
    let verify = execute_json(
        &server,
        json!({"operation":"verify","algorithm":"sha256","expected":expected}),
        b"abc",
    )
    .await;
    assert_eq!(verify["status"], "matched");
    let pipe = execute_json(
        &server,
        json!({"operation":"pipe","recipe":"b64:decode | sha256"}),
        b"YWJj",
    )
    .await;
    assert_eq!(pipe["report"]["digest"], expected);
    let invalid = execute_json(
        &server,
        json!({"operation":"pipe","recipe":"hex:decode | sha256"}),
        b"616263",
    )
    .await;
    assert_eq!(invalid["status"], "invalid_options");
    let mut opts = json!({"operation":"transform","algorithm":"xor","direction":"decode","parameter":"key=0x20",
        "output_digest":{"algorithm":"sha256","expected":expected}});
    let result = execute_json(&server, opts.clone(), b"ABC").await;
    assert_eq!(result["verified"], true);
    assert_eq!(result["result_base64"], "YWJj");
    assert!(!result.to_string().contains("0x20"));
    opts["output_digest"]["expected"] = json!("0".repeat(64));
    let wrong = execute_json(&server, opts, b"ABC").await;
    assert_eq!(wrong["status"], "mismatch");
    assert!(wrong.get("result_base64").is_none());
}

#[tokio::test]
async fn scan_and_inspect_expose_structure_without_credential_values() {
    let server = TestServer::start(RunState::default()).await;
    let scan = execute_json(
        &server,
        json!({"operation":"auto","scan":true}),
        b"note: flag{private_fixture_value}",
    )
    .await;
    assert!(scan["report"]["scan"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["kind"] == "ctf_flag"));
    assert!(!scan.to_string().contains("private_fixture_value"));
    let jwt = format!(
        "{}.{}.AA",
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"alg":"HS256","kid":"private_fixture_value"}"#),
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"key":"private_fixture_value"}"#)
    );
    let inspect = execute_json(&server, json!({"operation":"inspect"}), jwt.as_bytes()).await;
    assert_eq!(inspect["report"]["jwt"]["kind"], "jws");
    assert!(!inspect.to_string().contains("private_fixture_value"));
}

#[tokio::test]
async fn decompression_and_pipeline_enforce_the_expansion_cap_before_publication() {
    use entrox_core::compression::{compress, Format};
    use std::io::Read;
    let mut gzip = Vec::new();
    compress(
        Format::Gzip,
        io::repeat(0).take(OUTPUT_LIMIT as u64 + 1),
        &mut gzip,
    )
    .unwrap();
    let server = TestServer::start(RunState::default()).await;
    for header in [
        json!({"operation":"transform","algorithm":"gzip","direction":"decompress"}),
        json!({"operation":"pipe","recipe":"gzip:decompress | sha256"}),
    ] {
        let result = execute_json(&server, header, &gzip).await;
        assert_eq!(result["status"], "output_limit");
        assert!(result.get("result_base64").is_none());
    }
}

#[tokio::test]
async fn solver_timeout_has_a_partial_ranking_and_no_download() {
    let state = RunState::new(Arc::new(|op, input, _, output| {
        let control = JobControl {
            disconnected: AtomicBool::new(false),
            ledger: BudgetLedger::new(
                SOLVER_MEMORY,
                DEFAULT_MAX_NODES,
                Some(Duration::from_nanos(1)),
            ),
        };
        std::thread::sleep(Duration::from_millis(1));
        crate::engine::execute(op, input, &control, output)
    }));
    let server = TestServer::start(state).await;
    let result = execute_json(
        &server,
        json!({"operation":"auto","deep":true,"scan":true}),
        b"fixture",
    )
    .await;
    assert_eq!(result["status"], "truncated_by_timeout");
    assert!(result["report"]["results"].is_array());
    assert!(result.get("result_base64").is_none());
}
