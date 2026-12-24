# AGENTS.md

Machine-readable instructions for coding agents (including OpenAI Codex) working in `extwatch`.

## Project Overview
`extwatch` is a strictly **read-only, zero-network** Rust CLI and library that audits browser extensions across Chrome, Edge, Brave, Chromium, Vivaldi, and Firefox, inspects bundled JavaScript via `oxc_parser` AST analysis, and detects silent-update drift via cryptographic baselines.

## Build, Test, and Lint Commands
- Build workspace: `cargo build --workspace`
- Run all tests: `cargo test --workspace`
- Check formatting: `cargo fmt --all -- --check`
- Lint (strict): `cargo clippy --workspace --all-targets -- -D warnings`
- Release build: `cargo build --release --workspace`
- Run local scan: `cargo run -p extwatch-cli -- scan --format text`
- Inspect a fixture: `cargo run -p extwatch-cli -- inspect tests/fixtures/benign_ext --format json`

## Always
- Keep `extwatch-core` and `extwatch-cli` **zero-network** (no HTTP clients, no telemetry, no store scraping).
- Keep all profile and archive inspection **strictly read-only**; never follow symlinks during profile traversal.
- Add a regression test fixture in `tests/fixtures/` whenever fixing a false positive, false negative, or parser bug.
- Return structured errors (`thiserror`) instead of panicking on malformed CRX/ZIP/JSON/JS inputs.
- Preserve deterministic output ordering (sorted maps/vecs) for `baseline`, `diff`, `json`, and `sarif`.

## Ask First
- Adding any new crate dependency (especially anything pulling network or native C code).
- Changing baseline JSON schema version or SARIF rule IDs (`EW001`..`EW999`).
- Altering default risk-scoring thresholds.

## Never
- Execute, `eval`, or spawn external interpreters on untrusted extension JavaScript.
- Write to or modify user browser profile directories.
- Commit secrets, real user browser profiles, compiled binaries, or unredacted personal data.
- Disable ZIP64 polyglot, Zip Slip, or decompressed-size limits to make a test pass.
