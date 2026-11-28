# Entrox `cargo-fuzz` Targets

Targets:
- `entx_decrypt`: Exercises ENTX v1 binary and armored headers, KDF parameter bounds (`--max-memory` pre-check), `key_commit`, `ext_len == 0`, short reads, and STREAM chunks via `entrox_core::crypto::fuzz_entx`.
- `age_decrypt`: Exercises `age-encryption.org/v1` headers, Bech32 keys, strict/armored framing, GREASE stanzas, HMAC-SHA256, scrypt limits, identity file parsing, and ChaCha20-Poly1305 STREAM via `entrox_core::crypto::fuzz_age`.

Run on Linux/macOS with nightly Rust and `cargo-fuzz`:

```bash
cargo fuzz run entx_decrypt fuzz/corpus/entx_decrypt -- -max_total_time=3600 -max_len=131072
cargo fuzz run age_decrypt fuzz/corpus/age_decrypt -- -max_total_time=300 -max_len=131072
```
