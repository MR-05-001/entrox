# Entrox `cargo-fuzz` Targets

Targets:
- `entx_decrypt`: Exercises ENTX v1 binary and armored headers, KDF parameter bounds (`--max-memory` pre-check), `key_commit`, `ext_len == 0`, short reads, and STREAM chunks via `entrox_core::crypto::fuzz_entx`.
- `age_decrypt`: Exercises `age-encryption.org/v1` headers, Bech32 keys, strict/armored framing, GREASE stanzas, HMAC-SHA256, scrypt limits, identity file parsing, and ChaCha20-Poly1305 STREAM via `entrox_core::crypto::fuzz_age`.
- `fernet_decrypt`: Exercises Fernet token decoding, authentication, decryption, and key parsing.
- `inspect_parse`: Exercises structural detection and parsing of common formats.

The fixtures in `fuzz/seeds/` use fixed, public test credentials. A workspace test verifies that the encrypted fixtures decrypt to the expected bytes. CI starts all four targets with these fixtures.

Run on Linux/macOS with nightly Rust and `cargo-fuzz`:

```bash
cargo +nightly fetch --locked --manifest-path fuzz/Cargo.toml
for target in entx_decrypt age_decrypt fernet_decrypt inspect_parse; do
    mkdir -p "fuzz/corpus/$target"
    cp fuzz/seeds/"$target"/* "fuzz/corpus/$target/"
    CARGO_NET_OFFLINE=true cargo +nightly fuzz run "$target" "fuzz/corpus/$target" -- -max_total_time=60 -max_len=131072
done
```

Dispatch the Fuzz workflow with `duration=86400` to run six consecutive four-hour jobs for the selected target. Each job receives the preceding job's corpus.
