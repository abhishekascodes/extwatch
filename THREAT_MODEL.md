# Threat Model

This document defines the trust boundaries, in-scope vulnerability classes, and explicit out-of-scope assumptions for `extwatch`. It is intended for security reviewers and automated analysis tools (including Codex Security).

## Trust Boundaries
1. **Untrusted binary archives:** `.crx` (CRX3), `.xpi`, and `.zip` packages downloaded from stores or found in local profiles.
2. **Untrusted JSON manifests:** `manifest.json` files containing malformed UTF-8, deeply nested structures, duplicate keys, or unexpected types.
3. **Untrusted JavaScript/TypeScript:** Bundled extension scripts parsed statically via `oxc_parser` — never executed.
4. **Local browser profile trees:** OS-managed directories for Chrome, Edge, Brave, Chromium, Vivaldi, and Firefox.
5. **User-supplied baseline files:** Previously generated JSON baselines consumed by `extwatch diff`.

## In-Scope Vulnerability Classes
- **Zip Slip / path traversal:** Archive entries containing `..`, absolute paths, drive prefixes, or backslashes that could escape inspection boundaries (mitigated by strict canonical path validation; `extwatch` also inspects entries in memory without extracting to disk).
- **CRX3 / ZIP64 polyglots & trailing overlays:** Malformed `Cr24` headers, invalid protobuf header lengths, mismatched ZIP offsets, or embedded EOCD/ZIP64 signatures disguised as valid signed CRX3 archives (see Chromium issue 41485950).
- **Resource exhaustion (DoS):** Zip bombs (enforced per-entry and total decompression byte caps), pathological JS AST nesting, or huge regex backtracking.
- **Symlink traversal:** Profile discovery skips symlinks and never modifies source directories.
- **Zero-network guarantee:** Neither `extwatch-core` nor `extwatch-cli` performs outbound network requests or executes extension code.
- **False-negative bypasses:** Obfuscation patterns or dynamic execution sinks evading AST rules (`EW2xx`–`EW3xx`).

## Out-of-Scope Assumptions
- Compromise of the host OS kernel, Rust compiler, or local user account running `extwatch`.
- Complete semantic deobfuscation of arbitrary encrypted payloads or server-side remote scripts not present in the package.
- Cryptographic revocation checks against live Chrome Web Store / AMO CRL servers (deliberately omitted to stay strictly offline).

## Reporting
Report vulnerabilities privately using GitHub Private Vulnerability Reporting — see `SECURITY.md`.
