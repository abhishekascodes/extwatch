# extwatch

**Offline, zero-network cross-browser extension security auditor, JavaScript AST analyzer, and silent-update diff guard.**

Browser extensions run inside authenticated sessions with access to cookies, SaaS tokens, clipboards, and every URL you visit — and unlike npm or PyPI dependencies, they silently auto-update with no lockfile or code diff. `extwatch` audits installed extensions across **Chrome, Edge, Brave, Chromium, Vivaldi, and Firefox** in read-only mode, inspects bundled JavaScript with `oxc_parser` AST analysis (never regex over comments), and catches silent-update drift between cryptographic baselines.

- **Zero network calls** — strictly offline, no cloud uploads, no store scraping.
- **Strictly read-only** — never modifies browser profiles or executes extension JavaScript.
- **Untrusted-input hardened** — CRX3 `Cr24` validation, ZIP64 polyglot checks, Zip Slip path blocking, and per-entry/total decompression limits.
- **Real AST analysis** — powered by `oxc_parser` (ignores comments and dead text; flags `eval`, `new Function`, `importScripts`, timer-string eval, cookie/storage reads paired with outbound network sinks, and obfuscated string arrays).
- **CI-native outputs** — `text`, `json`, `markdown`, and `sarif` (2.1.0), plus a composite GitHub Action.

## Commands

```bash
# Audit all locally installed browser extensions (read-only)
extwatch scan
extwatch scan --browser chrome --format markdown

# Inspect a single .crx, .xpi, .zip, or unpacked extension folder
extwatch inspect path/to/extension.crx --format sarif --fail-on high

# Capture a cryptographic baseline and detect silent-update drift later
extwatch baseline --output extwatch-baseline.json
extwatch diff extwatch-baseline.json

# Print aggregate posture stats across local browser extensions
extwatch stats

# Explain a detection rule with CWE mapping and remediation
extwatch explain EW201
extwatch explain --all

# Suppress known-legitimate findings with a JSON allowlist
extwatch scan --allowlist allowlist.json
```

## Build from Source

```bash
cargo build --release -p extwatch-cli
cargo test --workspace
```

## Security & Rules

See [THREAT_MODEL.md](THREAT_MODEL.md) for trust boundaries and in-scope vulnerability classes, and [AGENTS.md](AGENTS.md) for contributor/agent instructions.

| Rule ID | Severity | Detection |
| :--- | :--- | :--- |
| `EW000` | Low/Medium | Missing or malformed `manifest.json` |
| `EW001` | Medium | Legacy Manifest V2 extension |
| `EW010` | High | High-risk permission (`cookies`, `debugger`, `webRequestBlocking`, `proxy`, `nativeMessaging`, etc.) |
| `EW011` | Medium | Sensitive permission (`tabs`, `webRequest`, `scripting`, `identity`, etc.) |
| `EW020` | High | Broad host permission (`<all_urls>`, `*://*/*`) |
| `EW021` | High | Broad `externally_connectable` match |
| `EW030` | Critical | CSP allows `'unsafe-eval'` |
| `EW031` | Medium | CSP allows `'unsafe-inline'` |
| `EW040` | High | Non-store `update_url` |
| `EW101` | Critical | Embedded ZIP/ZIP64 EOCD signature inside CRX3 header (polyglot indicator) |
| `EW102` | Medium | Legacy CRX2 container format |
| `EW103` | High | Unexpected ZIP64 EOCD signature inside small archive |
| `EW201` | Critical | AST call to `eval()` |
| `EW202` | Critical | AST call to `Function()` / `new Function()` |
| `EW203` | High | AST call to `importScripts()` |
| `EW204` | High | String argument passed to `setTimeout` / `setInterval` |
| `EW210` | Medium | Browser cookie read (`cookies.get` / `cookies.getAll`) |
| `EW211` | Medium | Dynamic script injection (`scripting.executeScript` / `tabs.executeScript`) |
| `EW212` | Medium | Wildcard `postMessage(..., "*")` targetOrigin |
| `EW213` | Medium | Legacy DOM injection via `document.write()` / `document.writeln()` |
| `EW214` | Low | Raw HTML sink via `innerHTML` / `outerHTML` assignment |
| `EW215` | High | High-privilege `chrome.management` or `chrome.proxy` API call |
| `EW220` | High | Correlated cookie/storage read + outbound network sink in the same script |
| `EW230` | Medium | Heavy hex-escaped string literals (obfuscation heuristic) |

## Known Limitations

- Heuristic risk scores require human context: legitimate tools such as password managers or content blockers legitimately request `<all_urls>` or `cookies`.
- Does not contact remote store APIs or CRLs by design (stays 100% offline).
- Does not execute or dynamically deobfuscate encrypted runtime payloads.

## License

Dual-licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.
