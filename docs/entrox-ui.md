# Entrox browser workbench

Run `cargo run --locked -p entrox-ui` to start the workbench. It opens the default browser on an automatically selected IPv4 loopback port. Paste text or upload a file to analyze it, inspect its format, try ranked decoding chains, apply a manual transform, or calculate and verify a digest. The pipeline builder supports up to eight stages. Base64 decode and gzip decompress can precede a final SHA-256 digest.

Auto Decode reports the confidence of each chain. A downloadable result has consumed the entire input, passed the decoder’s trailing-byte checks and matched any output digest you supplied. Confidence describes how well the chain fits the data. Use **Check an expected output digest** to require a match before downloading. The browser saves verified bytes as `entrox-output.bin` with the media type `application/octet-stream`.

## Launch and credentials

The default launch link carries a single-use code in its URL fragment. The browser removes the fragment from its history entry before sending the code to the local service. The link can appear in the browser launch process arguments, including in `ps` on a shared machine. Use `--auth-mode prompt` to enter the code from the terminal instead. Add `--no-open` for a manual launch.

The code expires after five minutes or five incorrect attempts. Restart the launcher for a fresh code. Sessions belong to one running instance and browser host. Use the same hostname throughout a session. The service shuts down after 30 idle minutes and waits for active work to finish.

For SSH forwarding, start with `--no-open --auth-mode prompt --allowed-host localhost:8090`. Forward local port 8090 to the loopback port printed by the remote service, then open `http://localhost:8090` and enter the terminal code. A non-loopback forwarded hostname requires `--allow-plain-http-exposure` because that browser connection uses plain HTTP. The listener binds to `127.0.0.1` in both cases.

Command templates use fixed environment-variable names for input, output, recipients and credential files. Set these variables in the shell before running a copied command. For high-assurance secret handling use the CLI with `--prompt-key` or a credential file. Browser memory cannot guarantee erasure.

## Local API

Exchange a launch code by posting `{"nonce":"…"}` as JSON to `/api/auth/exchange` from the allowed origin. The response sets an instance-specific host-only session cookie and supplies a CSRF token. An authenticated `GET /api/session` recovers the token after a reload. Send `X-Entrox-CSRF` on authenticated POST requests. All POSTs require an exact matching Origin. Sign out with `POST /api/auth/logout`.

`POST /api/run` accepts `application/octet-stream`. The first four bytes give the unsigned big-endian length of a UTF-8 JSON operation header. The header is 1–8192 bytes, followed by up to 8 MiB of raw input. An example header is `{"operation":"analyze"}`. Filenames and filesystem paths are outside the protocol. The server returns 413 on overflow, 409 if another operation is active, and a structured status on valid requests. Generated payloads are capped at 16 MiB before Base64 transport encoding.

`GET /api/catalog` lists the core algorithms, directions, parameters and pipeline stages available in this instance. Run headers support `analyze`, `inspect`, `auto`, `transform`, `digest`, `verify` and `pipe`. Auto accepts the independent booleans `deep` and `scan`. A transform takes an algorithm, direction and optional parameter. Digest verification takes an algorithm and expected hexadecimal digest. A pipeline takes a recipe such as `base64:decode | gzip:decompress | sha256`.

Auto Decode and Scan share a 64 MiB solver budget and a five-second deadline. A timeout returns `truncated_by_timeout` and any available ranked results. Closing the connection signals the worker to stop. The next job can start when the previous worker exits.

Every run response contains `status` and `report`. A verified transform or solved chain includes `verified: true` and `result_base64`. Auto and transform headers can include `output_digest` with fields `algorithm` and `expected`. A mismatch returns `mismatch` and withholds the bytes. Browser reports expose chain operations and confidence, scan offsets and format metadata. Classical keys, token contents and arbitrary credential fields are omitted.

## Bundle development

Use Node 24.14.1 and npm 11.12.1. Run `npm ci --ignore-scripts --prefix web`, then `npm run build --prefix web` to regenerate the embedded assets and SHA-256 manifest. The Rust build verifies the exact packaged files. CI reproduces the bundle on the pinned Linux image and runs the frontend license and audit checks.
