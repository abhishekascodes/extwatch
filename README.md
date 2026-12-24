# extwatch

[![CI](https://github.com/abhishekascodes/extwatch/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/abhishekascodes/extwatch/actions/workflows/ci.yml)
[![CodeQL](https://github.com/abhishekascodes/extwatch/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/abhishekascodes/extwatch/actions/workflows/codeql.yml)
[![Release](https://img.shields.io/github/v/release/abhishekascodes/extwatch)](https://github.com/abhishekascodes/extwatch/releases/latest)

**Audit browser extensions offline and see what changed after an update.**

A browser extension can gain new permissions or change its JavaScript between visits.
Save a baseline with `extwatch baseline`, then run `extwatch diff extwatch-baseline.json`
after an update to see changes in permissions, domains, code patterns and file hashes.

- **Local inspection.** Read profiles for Chrome, Edge, Brave, Chromium, Vivaldi and Firefox without modifying them. Scans make no network requests and never run extension JavaScript.
- **Package review.** Inspect an unpacked folder, CRX, XPI or ZIP. The reader checks archive paths and limits decompressed sizes. It does not authenticate publisher signatures.
- **Code analysis.** Use JavaScript syntax trees from `oxc_parser` to flag calls such as `eval()` and distinguish them from comments.
- **CI integration.** Export JSON, Markdown or SARIF 2.1.0 and set a severity threshold for automated checks.

## Install v1.0.0

Download the archive for your platform and its adjacent `.sha256` file from the
[v1.0.0 release](https://github.com/abhishekascodes/extwatch/releases/tag/v1.0.0).
Keep both files in the same directory. Verify the archive before extracting it.

| Platform | Archive |
| --- | --- |
| Linux x86-64 (glibc) | `extwatch-v1.0.0-x86_64-unknown-linux-gnu.tar.gz` |
| macOS (Intel and Apple silicon) | `extwatch-v1.0.0-universal-apple-darwin.tar.gz` |
| Windows x86-64 | `extwatch-v1.0.0-x86_64-pc-windows-msvc.tar.gz` |

**Linux or macOS** · Run in a fresh download directory.

```sh
# Linux
sha256sum -c extwatch-v1.0.0-x86_64-unknown-linux-gnu.tar.gz.sha256

# macOS
shasum -a 256 -c extwatch-v1.0.0-universal-apple-darwin.tar.gz.sha256
```

After the check prints `OK`, extract your platform's archive and run `./extwatch --version`.

**Windows PowerShell**

```powershell
$file = "extwatch-v1.0.0-x86_64-pc-windows-msvc.tar.gz"
$expected = ((Get-Content "$file.sha256") -split '\s+')[0]
if ((Get-FileHash $file -Algorithm SHA256).Hash -ne $expected) { throw "Checksum mismatch" }
tar -xzf $file
.\extwatch.exe --version
```

## Try it without a browser profile

From a checkout of this repository with stable Rust installed, compare the two synthetic fixtures.

```bash
cargo run --locked -p extwatch-cli -- inspect tests/fixtures/benign_ext --format json
cargo run --locked -p extwatch-cli -- inspect tests/fixtures/suspicious_ext --format sarif --fail-on high
```

The first command reports a risk score of 0. The second reports findings including
`EW201` and exits with status 1 because a finding reaches the threshold. Without
`--fail-on`, findings alone do not fail an inspection. Check stderr for input errors.

## GitHub Actions

This example checks an extension in the `extension/` directory of your repository.
The action builds from source with Cargo, so installation needs network access.
The inspection itself runs offline.

```yaml
on: [push, pull_request]

permissions:
  contents: read

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6
        with:
          persist-credentials: false
      - uses: abhishekascodes/extwatch/action@e2910e09bf377514e8c27f79a80a5d6ae5985c7a
        with:
          path: extension/
          format: text
          fail-on: high
```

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
cargo build --locked --release -p extwatch-cli
cargo test --workspace --locked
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

[MIT License](LICENSE)
