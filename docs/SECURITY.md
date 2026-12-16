# Security Policy & Threat Model

**Common Ground** (`app/core.mjs` + `app/mcp.mjs` + `app/server.mjs` + `app/ui.html`) is a zero-dependency verification and decision workspace designed to keep private signing keys, API keys, and withheld rationales strictly machine-local while sharing immutable, Ed25519-verifiable team receipts.

## Enforced Controls

1. **Loopback-by-default & localhost CSRF/DNS-rebinding defense.** Both `app/server.mjs` (port `4174`) and `app/mcp.mjs --http` (port `4175`) bind strictly to `127.0.0.1` by default, validate `Host` and `Origin`, and enforce token auth (`X-CG-Token` on `server.mjs`; optional `CG_MCP_TOKEN` Bearer auth via `crypto.timingSafeEqual` on `mcp.mjs --http`). `server.mjs` serves strict CSP (`connect-src 'self'`, `img-src 'self' data: blob:`) with `X-Frame-Options: DENY`.
2. **Human-only signing fence over MCP.** MCP clients (OpenCode, Open WebUI, Claude Desktop, etc.) can inspect granted read-only sources, run plain-code CSV reconciliation, verify receipts, and stage `pending_human_approval` decision proposals (`cg_propose_decision`). MCP tools **never** expose `~/.common-ground/local/` and **never** sign `RFC-0001` receipts — signing requires explicit local human action (`node app/mcp.mjs --approve <id> --choose a|b|c` or clicking Approve & Sign in `app/server.mjs`).
3. **Strict secret split from shared storage.** Private Ed25519 keys (`device-key.json`), API keys (`compute.json`), and withheld `_sd` rationales (`disclosures.json`) live strictly in `~/.common-ground/local/` (`0600` on POSIX) and are never written into `CG_DATA_DIR`. API keys are masked in all browser responses and signing keys are never exposed to any LLM.
4. **Read-only `realpath` folder jail & per-member source allow-lists.** Granted shared folders are strictly read-only, capped at 5 MB per file read, verified with `fs.realpathSync()` against `..` and symlink traversal, and filtered by each member's `allowedSources`.
5. **Plain-code verification, XSS-safe views & untrusted-context prompt fence.** Cross-member Ed25519 receipt verification (`cg_verify_receipts` / `GET /api/receipts/verify`) and CSV reconciliation (`cg_reconcile_csv` / `POST /api/reconcile`) run deterministically in plain code with zero AI calls. Generated interactive HTML views (`cg_render_view` / `app/view.mjs`) strictly escape all dynamic values and embedded JSON (`<` → `\u003c`), contain zero external URLs, and enforce `Content-Security-Policy: default-src 'none'; connect-src 'none'`. File excerpts returned to any LLM are wrapped in an explicit untrusted-data fence.

## Known Limits

- **VM deployment requires TLS + reverse-proxy auth:** When hosting `app/mcp.mjs --http` or `app/server.mjs` on an internal VM for multiple users over a network, terminate HTTPS and corporate SSO authentication at a reverse proxy (do not expose raw HTTP on a public interface).
- **OS-level compromise:** Malware running as the local OS user can read `~/.common-ground/local/`.

## Reporting a Vulnerability

Never include real personal data, employer details, keys, or screenshots in bug reports. Use 100% synthetic fixtures (`example.invalid`, `TEST-NET` IPs).
