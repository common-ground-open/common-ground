# Security Policy & Threat Model

**Common Ground** (`app/core.mjs` + `app/mcp.mjs` + `app/server.mjs` + `app/deconstruct_view.mjs` + `app/view.mjs` + `app/ui.html`) is a zero-dependency verification and decision workspace designed to keep private signing keys, API/proxy keys, and withheld rationales strictly machine-local while sharing immutable, Ed25519-verifiable team receipts.

## Enforced Controls

1. **Loopback-by-default & localhost CSRF/DNS-rebinding defense.** Both `app/server.mjs` (port `4174`) and `app/mcp.mjs --http` (port `4175`) bind strictly to `127.0.0.1` by default, validate `Host` and `Origin`, require `Content-Type: application/json` (`415` otherwise on MCP HTTP), and enforce token auth (`X-CG-Token` on `server.mjs`; optional `CG_MCP_TOKEN` Bearer auth via `crypto.timingSafeEqual` on `mcp.mjs --http`). `server.mjs` serves strict CSP (`connect-src 'self'`, `img-src 'self' data: blob:`) with `X-Frame-Options: DENY`.
2. **Human-only signing fence over MCP.** MCP clients (OpenCode, Open WebUI, Claude Desktop, etc.) can inspect granted read-only sources, run plain-code multi-format deconstruction or CSV reconciliation, verify receipts, and stage `pending_human_approval` decision proposals (`cg_propose_decision`). MCP tools **never** expose `~/.common-ground/local/` and **never** sign `RFC-0001` receipts — signing requires explicit local human action (`node app/mcp.mjs --approve <id> --choose a|b|c` or clicking Approve & Sign in `app/server.mjs`).
3. **Strict secret split from shared storage.** Private Ed25519 keys (`device-key.json`), proxy/API keys (`compute.json`), and withheld `_sd` rationales (`disclosures.json`) live strictly in `~/.common-ground/local/` (`0600` on POSIX) and are never written into `CG_DATA_DIR`. Keys are masked in all browser responses, stripped automatically when saving offline `.html` copies (`downloadOfflineCopy()` strips `liveToken` and restores `connect-src 'none'`), and signing keys are never exposed to any LLM.
4. **Read-only `realpath` folder jail & per-member source allow-lists.** Granted shared folders and `drop-files-here/` are strictly read-only, capped at 5 MB per file read, verified with `fs.realpathSync()` against `..` and symlink traversal, and filtered by each member's `allowedSources`.
5. **DNS-pinned SSRF guard on public webpage snapshots.** `POST /api/sources/fetch-url` and `node app/mcp.mjs --fetch-url` allow public `https:` port `443` URLs only (rejecting `http:`, `file:`, credentials, single-label/intranet hosts, loopback, RFC 1918, link-local/cloud metadata, CGNAT, and IPv6 private/Teredo/6to4/NAT64 ranges), pin the validated IP directly to the `node:https` socket to defeat DNS rebinding, validate every redirect hop (max 3), send anonymous requests with a 5-second full-body deadline and 2 MB cap, and write snapshots via symlink-guarded atomic temp-and-rename.
6. **Parser DoS guards, CSV formula neutralization & XSS-safe views.** Binary `.xlsx`/`.docx` ZIP unpacking enforces entry count (`256`), per-entry (`10 MB`), and total (`25 MB`) decompressed caps, column index bounds (`< 1024`), and JSON flatten depth limits (`32`). All exported CSV cells neutralize spreadsheet formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`, preserving negative numbers). Generated interactive HTML views (`app/view.mjs`, `app/deconstruct_view.mjs`) strictly escape all dynamic strings and embedded JSON (`<` → `\u003c`), contain zero external URLs, enforce `Content-Security-Policy: default-src 'none'; connect-src 'none'` in portable mode, and wrap file excerpts sent to any LLM in an explicit untrusted-data fence.

## Known Limits

- **VM deployment requires TLS + reverse-proxy auth:** When hosting `app/mcp.mjs --http` or `app/server.mjs` on an internal VM for multiple users over a network, terminate HTTPS and corporate SSO authentication at a reverse proxy (do not expose raw HTTP on a public interface).
- **OS-level compromise:** Malware running as the local OS user can read `~/.common-ground/local/`.

## Reporting a Vulnerability

Never include real personal data, employer details, keys, or screenshots in bug reports. Use 100% synthetic fixtures (`example.invalid`, `TEST-NET` IPs).
