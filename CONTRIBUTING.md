# Contributing to extwatch

Contributions are welcome — especially new browser profile paths, manifest permission rules, AST sink matchers, and benign false-positive test fixtures.

## Development Workflow
1. Fork the repository and create a branch from `main`.
2. Read `AGENTS.md` and `THREAT_MODEL.md` before changing parsers or rules.
3. Add unit tests (and benign regression fixtures when tuning rules).
4. Verify everything passes locally:
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```
5. Open a pull request explaining the change and any risk-score or false-positive impact.

## License
By contributing, you agree that your contributions will be dual-licensed under **MIT OR Apache-2.0**.
