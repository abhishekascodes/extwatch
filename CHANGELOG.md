# Changelog

All notable changes to `extwatch` are documented in this file.

## [1.0.0] - 2026-12-24

### Changed
- Consolidated licensing to a single root `LICENSE` file (MIT) so GitHub and downstream registries detect `MIT` cleanly.
- Stabilized CLI commands (`scan`, `inspect`, `baseline`, `diff`, `explain`, `stats`), rule IDs (`EW000`–`EW230`), and SARIF 2.1.0 output format for the first stable release.

## [0.2.0] - 2026-12-24

### Added
- Localized `__MSG_*__` manifest name resolution from `_locales/<locale>/messages.json`.
- Structured rules catalog (`src/rules.rs`) with CWE IDs and remediation guidance + `extwatch explain` subcommand.
- `extwatch stats` aggregate security posture summary (browsers, risk counts, top rules, top outbound domains).
- JSON allowlist suppression support (`--allowlist`) for reducing false positives on high-privilege legitimate tools.
- Additional AST checks: `EW212` (wildcard `postMessage`), `EW213` (`document.write`), `EW214` (`innerHTML`/`outerHTML`), and `EW215` (`management`/`proxy` API calls).
- Cross-platform Release workflow (`.github/workflows/release.yml`) producing Linux, macOS, and Windows `.tar.gz` archives + SHA-256 checksums.

## [0.1.0] - 2026-12-24

### Added
- Read-only cross-browser profile discovery (`chrome`, `edge`, `brave`, `chromium`, `vivaldi`, `firefox`) skipping symlinks.
- Hardened CRX3/CRX2/XPI/ZIP in-memory archive parser with Zip Slip rejection, ZIP64 polyglot signature detection (`EW101`, `EW103`), and per-entry/total decompression byte limits.
- Manifest V2/V3 analyzer covering high/medium-risk permissions, broad host scopes, `externally_connectable`, CSP policies, and non-store `update_url`.
- `oxc_parser`-powered JavaScript AST analyzer flagging `eval`, `Function`/`new Function`, `importScripts`, timer-string eval, cookie reads, script injection, correlated exfiltration patterns, and heavy hex-escape obfuscation without matching comments.
- Cryptographic SHA-256 baseline snapshot and silent-update diff engine (`baseline` / `diff`).
- Deterministic `text`, `json`, `markdown`, and `sarif` (2.1.0) formatters.
- Composite GitHub Action (`action/action.yml`), hardened SHA-pinned CI workflow, CodeQL, and Dependabot configuration.
- `AGENTS.md`, `THREAT_MODEL.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, dual `LICENSE-MIT` / `LICENSE-APACHE`.
