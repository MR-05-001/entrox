use std::path::PathBuf;

use clap::{ArgAction, Args, ColorChoice, Parser, Subcommand};
use entrox_core::intel::{
    DEFAULT_BEAM_WIDTH, DEFAULT_MAX_DEPTH, DEFAULT_MAX_EXPANSION, DEFAULT_MAX_NODES,
    DEFAULT_MIN_CONFIDENCE, DEFAULT_TOP_RESULTS,
};
use entrox_core::DEFAULT_MAX_EXPANDED_BYTES;

#[derive(Parser)]
#[command(name = "entrox", bin_name = "entrox", version, about = "Transform, analyze, encrypt, and hash streamed data", color = ColorChoice::Never)]
pub(super) struct Cli {
    #[command(subcommand)]
    pub(super) command: Command,
}

#[derive(Subcommand)]
pub(super) enum Command {
    /// Inspect statistical signals, structure, and likely encodings without writing decoded output.
    Analyze(AnalyzeArgs),
    /// Automatically detect and peel Tier-1/Tier-2 encoding, compression, and classical layers.
    Auto(AutoArgs),
    /// Inspect structural metadata for OpenSSL Salted__, age, ENTX, Fernet, JWT, PEM, and containers.
    Inspect(InspectArgs),
    /// Run built-in runtime, hardening, backend, and feature diagnostics.
    Doctor(DoctorArgs),
    /// Benchmark core hashing, codec, compression, and crypto backends locally.
    Bench(BenchArgs),
    /// Encode raw bytes or apply a classical transform.
    Encode(CodecArgs),
    /// Decode or reverse a transform. Stdout may contain partial output on failure.
    Decode(CodecArgs),
    /// Encrypt bytes into an age (default), Fernet, or experimental ENTX container.
    Encrypt(EncryptArgs),
    /// Decrypt an age (default), Fernet, or experimental ENTX container with full verification.
    Decrypt(DecryptArgs),
    /// Generate a secret key file without overwriting an existing file.
    Keygen(KeygenArgs),
    /// Compress raw bytes as gzip, zlib, or raw DEFLATE.
    Compress(CompressionArgs),
    /// Decompress gzip, zlib, or raw DEFLATE. Stdout may contain partial output on failure.
    Decompress {
        #[command(flatten)]
        limits: StreamLimits,
        #[command(flatten)]
        args: CompressionArgs,
    },
    /// Compute a digest or checksum over raw input bytes.
    Hash {
        /// Hash or checksum algorithm; run `entrox list` for available operations.
        #[arg(short, long, default_value = "sha256")]
        algo: String,
        #[command(flatten)]
        io: IoArgs,
    },
    /// Check a digest or checksum. A mismatch exits with code 8.
    Verify {
        /// Hash or checksum algorithm; run `entrox list` for available operations.
        #[arg(short, long, default_value = "sha256")]
        algo: String,
        /// Expected hexadecimal digest (either case, no separators).
        #[arg(long)]
        expected: String,
        /// Read a regular file, or use '-' for stdin.
        #[arg(short, long, default_value = "-")]
        input: PathBuf,
    },
    /// Run up to eight stages, ending in sha256.
    Pipe {
        /// Example: b64:decode | gzip:decompress | sha256
        recipe: String,
        #[command(flatten)]
        limits: StreamLimits,
        #[command(flatten)]
        io: IoArgs,
    },
    /// List supported operations.
    List,
    /// Describe an operation by name or alias.
    Explain { operation: String },
    /// Display built-in manual pages in a pager without external tools.
    Manual(ManualArgs),
}

#[derive(Args)]
pub(super) struct AnalyzeArgs {
    /// Read a regular file, or use '-' for stdin.
    #[arg(short, long, default_value = "-")]
    pub(super) input: PathBuf,
    /// Maximum source bytes read from input.
    #[arg(long)]
    pub(super) max_input_bytes: Option<u64>,
    /// Limit Latin language scoring to comma-separated ISO codes (e.g. en,es,fr,de).
    #[arg(long, value_delimiter = ',', value_name = "LANGS")]
    pub(super) lang: Vec<String>,
    /// Emit structured JSON analysis output on stdout.
    #[arg(long)]
    pub(super) json: bool,
}

#[derive(Args)]
pub(super) struct InspectArgs {
    /// Read a regular file, or use '-' for stdin.
    #[arg(short, long, default_value = "-")]
    pub(super) input: PathBuf,
    /// Require the input to fit this byte limit (hard ceiling: 64 MiB). By default, sample up to 16 MiB.
    #[arg(long)]
    pub(super) max_input_bytes: Option<u64>,
    /// Emit JSON on stdout, including whether the input length is exact and what the digests cover.
    #[arg(long)]
    pub(super) json: bool,
}

#[derive(Args)]
pub(super) struct DoctorArgs {
    /// Emit structured JSON diagnostic output on stdout.
    #[arg(long)]
    pub(super) json: bool,
}

#[derive(Args)]
pub(super) struct BenchArgs {
    /// In-memory payload size used per throughput benchmark (default: 1MiB, max: 16MiB).
    #[arg(long, default_value = "1MiB", value_name = "SIZE")]
    pub(super) bytes: String,
    /// Emit structured JSON benchmark output on stdout.
    #[arg(long)]
    pub(super) json: bool,
}

#[derive(Args)]
pub(super) struct AutoArgs {
    /// Soft hint trying an eligible operation first at the root without changing scores.
    #[arg(long, action = ArgAction::Append, value_name = "OP")]
    pub(super) hint: Vec<String>,
    /// Maximum decoding chain depth.
    #[arg(long, default_value_t = DEFAULT_MAX_DEPTH)]
    pub(super) max_depth: usize,
    /// Beam search width per depth.
    #[arg(long, default_value_t = DEFAULT_BEAM_WIDTH)]
    pub(super) beam_width: usize,
    /// Maximum node expansions evaluated before stopping.
    #[arg(long, default_value_t = DEFAULT_MAX_NODES)]
    pub(super) max_nodes: usize,
    /// Minimum chain confidence required for a solved status.
    #[arg(long, default_value_t = DEFAULT_MIN_CONFIDENCE)]
    pub(super) min_confidence: f64,
    /// Maximum number of ranked results to include.
    #[arg(long, default_value_t = DEFAULT_TOP_RESULTS)]
    pub(super) top: usize,
    /// Enable heavy Tier-2 classical crackers (including substitution hill-climb) across beams.
    #[arg(long)]
    pub(super) deep: bool,
    /// Extract and peel embedded tokens. Findings without a decoded payload are reported as scan_only.
    #[arg(long)]
    pub(super) scan: bool,
    /// Limit Latin language scoring to comma-separated ISO codes (e.g. en,es,fr,de).
    #[arg(long, value_delimiter = ',', value_name = "LANGS")]
    pub(super) lang: Vec<String>,
    /// Restrict search to comma-separated operation IDs or aliases.
    #[arg(long, value_delimiter = ',', value_name = "OPS")]
    pub(super) only: Vec<String>,
    /// Exclude comma-separated operation IDs or aliases from search.
    #[arg(long, value_delimiter = ',', value_name = "OPS")]
    pub(super) exclude: Vec<String>,
    /// Worker thread count (overrides ENTROX_THREADS).
    #[arg(short = 'j', long, value_name = "N")]
    pub(super) threads: Option<usize>,
    /// Memory budget for analysis buffers and parallel workers (default: 512MiB).
    #[arg(long, default_value = "512MiB", value_name = "SIZE")]
    pub(super) max_memory: String,
    /// Maximum expansion multiple relative to input bytes (0 uses 4 GiB hard cap).
    #[arg(long, default_value_t = DEFAULT_MAX_EXPANSION, value_name = "N")]
    pub(super) max_expansion: u64,
    /// Maximum source bytes read from input.
    #[arg(long)]
    pub(super) max_input_bytes: Option<u64>,
    /// Cooperative search timeout (e.g. 3s, 500ms, 0; overrides ENTROX_TIMEOUT).
    #[arg(long, value_name = "DURATION")]
    pub(super) timeout: Option<String>,
    /// Emit structured JSON schema v1 output on stdout.
    #[arg(long)]
    pub(super) json: bool,
    /// Suppress diagnostic summary lines on stderr, except scan-only findings.
    #[arg(short, long)]
    pub(super) quiet: bool,
    /// Show detailed scoring diagnostics on stderr.
    #[arg(short, long, action = ArgAction::Count)]
    pub(super) verbose: u8,
    /// Analyze and verify without publishing decoded output files.
    #[arg(long)]
    pub(super) dry_run: bool,
    #[command(flatten)]
    pub(super) io: IoArgs,
}

#[derive(Args)]
pub(super) struct ManualArgs {
    /// Manual topic (e.g. entrox, auto, analyze, envelope, algorithms).
    pub(super) topic: Option<String>,
    /// Print directly to stdout without launching the interactive pager.
    #[arg(long)]
    pub(super) no_pager: bool,
}

#[derive(Args)]
#[group(id = "credential", multiple = false)]
pub(super) struct KeyArgs {
    /// Prompt interactively for a passphrase or key.
    #[arg(long)]
    pub(super) prompt_key: bool,
    /// Read credentials or age identities from a regular file.
    #[arg(long, value_name = "PATH")]
    pub(super) key_file: Option<PathBuf>,
    /// Read passphrase, raw key, or identities from stdin (requires -i PATH).
    #[arg(long)]
    pub(super) key_stdin: bool,
    /// Read secret credential from an environment variable.
    #[arg(long, value_name = "VAR")]
    pub(super) key_env: Option<String>,
    /// Inline passphrase (unsafe; leaks via process list; prefer --prompt-key or --key-file).
    #[arg(long, value_name = "SECRET")]
    pub(super) password: Option<String>,
}

#[derive(Args)]
pub(super) struct EncryptArgs {
    /// Envelope format: age (default), fernet, or entx (experimental opt-in).
    #[arg(long, default_value = "age")]
    pub(super) envelope: String,
    /// Cipher or backend selection (e.g. xchacha20-poly1305 or aes-256-gcm for entx).
    #[arg(short, long)]
    pub(super) algo: Option<String>,
    /// Recipient Bech32 public key for age encryption (age1...); repeatable.
    #[arg(long, value_name = "RECIPIENT")]
    pub(super) pubkey: Vec<String>,
    /// Key derivation function (argon2id, scrypt, pbkdf2, or raw for entx; scrypt for age).
    #[arg(long)]
    pub(super) kdf: Option<String>,
    /// Memory cost (e.g. 64MiB, 19MiB) for Argon2id or scrypt.
    #[arg(long, value_name = "SIZE")]
    pub(super) kdf_mem: Option<String>,
    /// Iteration count (Argon2id/PBKDF2) or log2(N) work factor (scrypt).
    #[arg(long, value_name = "N")]
    pub(super) kdf_iter: Option<u32>,
    /// Parallelism lanes for Argon2id or scrypt p parameter.
    #[arg(long, value_name = "N")]
    pub(super) kdf_parallel: Option<u32>,
    /// Emit ASCII-armored PEM output instead of binary ciphertext.
    #[arg(long)]
    pub(super) armor: bool,
    /// Memory cap for KDF/buffer operations (default: 512MiB).
    #[arg(long, default_value = "512MiB", value_name = "SIZE")]
    pub(super) max_memory: String,
    /// Permit higher KDF cost profiles within hard memory caps.
    #[arg(long)]
    pub(super) allow_expensive_kdf: bool,
    #[command(flatten)]
    pub(super) key: KeyArgs,
    #[command(flatten)]
    pub(super) io: IoArgs,
}

#[derive(Args)]
pub(super) struct DecryptArgs {
    /// Envelope format: age (default), fernet, or entx (experimental opt-in).
    #[arg(long, default_value = "age")]
    pub(super) envelope: String,
    /// Maximum KDF/buffer memory allowed when decrypting untrusted headers (default: 512MiB).
    #[arg(long, default_value = "512MiB", value_name = "SIZE")]
    pub(super) max_memory: String,
    /// Permit higher KDF cost profiles within hard memory caps.
    #[arg(long)]
    pub(super) allow_expensive_kdf: bool,
    /// Stream chunks to stdout before whole-file EOF authentication (unsafe on pipes).
    #[arg(long)]
    pub(super) allow_partial_output: bool,
    #[command(flatten)]
    pub(super) key: KeyArgs,
    #[command(flatten)]
    pub(super) io: IoArgs,
}

#[derive(Args)]
pub(super) struct KeygenArgs {
    /// Key type: age (default X25519 keypair), fernet (URL-safe Base64 key), or raw (32-byte key hex for ENTX).
    #[arg(short, long, default_value = "age")]
    pub(super) algo: String,
    /// Asymmetric curve selection (x25519).
    #[arg(long, default_value = "x25519")]
    pub(super) curve: String,
    /// Destination path for the newly generated secret file (never overwrites).
    #[arg(short, long, value_name = "PATH")]
    pub(super) output: PathBuf,
}

#[derive(Args)]
pub(super) struct CodecArgs {
    /// Encoding or classical operation; see `entrox list`.
    #[arg(short, long)]
    pub(super) algo: String,
    /// Operation-specific parameter (e.g. shift=N, key=VALUE, rails=N, bits=N).
    #[arg(short, long, value_name = "KEY=VALUE")]
    pub(super) param: Option<String>,
    #[command(flatten)]
    pub(super) io: IoArgs,
}

#[derive(Args)]
pub(super) struct CompressionArgs {
    /// Compression format: gzip, zlib, or deflate (raw).
    #[arg(short, long)]
    pub(super) algo: String,
    #[command(flatten)]
    pub(super) io: IoArgs,
}

#[derive(Args)]
pub(super) struct StreamLimits {
    /// Maximum source bytes passed to the transform (before any decoding).
    #[arg(long)]
    pub(super) max_input_bytes: Option<u64>,
    /// Maximum bytes produced across all decompression stages.
    #[arg(long, default_value_t = DEFAULT_MAX_EXPANDED_BYTES)]
    pub(super) max_expanded_bytes: u64,
}

impl Default for StreamLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: None,
            max_expanded_bytes: DEFAULT_MAX_EXPANDED_BYTES,
        }
    }
}

#[derive(Args)]
pub(super) struct IoArgs {
    /// Read a regular file, or use '-' for stdin.
    #[arg(short, long, default_value = "-")]
    pub(super) input: PathBuf,
    /// Write atomically to a regular file, or stream to stdout with '-'.
    #[arg(short, long, default_value = "-")]
    pub(super) output: PathBuf,
    /// Allow file replacement (codecs/encrypt) or raw output to a terminal.
    #[arg(short, long)]
    pub(super) force: bool,
}
