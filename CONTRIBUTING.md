# Contributing to extwatch

Contributions are welcome — especially new browser profile paths, manifest permission rules, AST sink matchers, and benign false-positive test fixtures.

## Report a false positive

Include the extwatch version, browser, operating system, rule ID and the behavior
you expected. A small synthetic example helps reproduce the finding without sharing
a browser profile. Leave out cookies, tokens, browsing history and personal paths.
For suspected vulnerabilities, follow [the private reporting process](SECURITY.md).

For a rule change, add a minimal benign example under [tests/fixtures](tests/fixtures)
and a test showing the rule still catches the risky case. See the
[paired extension tests](crates/extwatch-core/tests/integration_tests.rs) for an example.

## Development Workflow
1. Fork the repository and create a branch from `main`.
2. Read `AGENTS.md` and `THREAT_MODEL.md` before changing parsers or rules.
3. Add unit tests (and benign regression fixtures when tuning rules).
4. Verify everything passes locally:
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --locked --all-targets -- -D warnings
   cargo test --workspace --locked
   ```
5. Open a pull request explaining the change and any risk-score or false-positive impact.

## License
By contributing, you agree that your contributions will be licensed under the **MIT License**.
