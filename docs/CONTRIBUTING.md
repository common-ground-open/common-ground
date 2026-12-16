# Contributing to Common Ground

Contributions are welcome via GitHub Pull Requests. Every PR automatically runs `python app/verify.py` across Linux, macOS, and Windows.

## Scope & Curation

Common Ground is a curated, zero-dependency verification and decision engine (MCP server + minimal local workspace). Pull requests for **bug fixes, security hardening, accessibility, plain-code reconciliation, and RFC-0001 conformance** are always welcome. Please **open an Issue before proposing new UI chrome or heavy features** so the codebase stays small enough to audit in 15 minutes.

## Hard Contribution Rules

1. **Zero external dependencies.** Node 18+ built-ins only (`app/`); Python 3.9+ stdlib only (`app/verify.py`).
2. **Keep private secrets out of `CG_DATA_DIR`.** Never write private signing keys, API keys, or withheld `_sd` rationales into shared workspace storage, and never allow an MCP tool to sign receipts without explicit local human approval.
3. **Zero real data, zero PII, zero employer/vendor names.** Use 100% synthetic fixtures (`example.invalid`, `TEST-NET` IPs, tree-named placeholders).
4. **LF line endings and UTF-8 bytes.**
5. **DCO sign-off on every commit (`git commit -s`).** Confirms inbound = outbound under `Apache-2.0` (`LICENSE`).
6. **Verify before opening a PR:** Run `python3 app/verify.py` (or `python app/verify.py` on Windows) and confirm exit code `0`.
