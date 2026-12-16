# Common Ground

**Plain-code data verification and human-signed decisions for AI workflows — zero dependencies, zero cloud lock-in, works inside OpenCode, Open WebUI, and Claude Desktop.**

Most AI tools make you choose between letting an LLM guess at spreadsheet math or adopting yet another bloated platform. **Common Ground** sits quietly *between* the systems you already have (ITSM, inventory, billing, spreadsheets):

- **Plain code checks the numbers (0 AI math):** Row-level CSV reconciliation, exact integer-cents cost variance, duplicate-key warnings, and `[row N · file.csv]` citations.
- **AI proposes, humans sign:** Over MCP, an AI agent can inspect read-only exports, surface mismatches, and stage `a / b / c` decision proposals — it can **never** read your local Ed25519 key or sign a receipt.
- **Swappable AI host (`stdio` + Streamable HTTP):** Plug `app/mcp.mjs` into **OpenCode**, **Claude Desktop**, **Cherry Studio**, or **Open WebUI** (`--http`), or run the minimal built-in local web workspace (`node app/server.mjs`).
- **Starts solo, compounds with your team:** One folder (`CG_DATA_DIR`) of immutable per-member JSON files works on a laptop, a shared SMB/NAS file server, or an internal VM with zero database migration. Private signing keys and API keys stay strictly on each person's machine (`~/.common-ground/local/`).

---

## Try It in 3 Seconds (Zero Config, Zero `npm install`)

Requires **Node 18+**. See the full plain-code renewal seat leak (**`$270/mo` = `$3,240/yr`**), ITSM vs. inventory drift check, human-only Ed25519 signing fence, and 1-byte tamper catch right in your terminal:

```sh
node app/demo.mjs
```

Want to inspect the self-contained interactive **Summary / Table / Cards** HTML report in your browser?

```sh
node app/demo.mjs --save-view demo-report.html
```

---

## 60-Second MCP Setup (OpenCode, Claude Desktop, Open WebUI)

Requires **Node 18+**. Clone once and point your AI host at `app/mcp.mjs`:

### OpenCode (`opencode.json`) — `stdio`
```json
{
  "mcp": {
    "common-ground": {
      "type": "local",
      "command": ["node", "/absolute/path/to/common-ground/app/mcp.mjs"],
      "environment": {
        "CG_DATA_DIR": "/path/to/shared-or-local/data"
      }
    }
  }
}
```

### Claude Desktop / Cherry Studio — `stdio`
```json
{
  "mcpServers": {
    "common-ground": {
      "command": "node",
      "args": ["/absolute/path/to/common-ground/app/mcp.mjs"],
      "env": {
        "CG_DATA_DIR": "/path/to/shared-or-local/data"
      }
    }
  }
}
```

### Open WebUI — Streamable HTTP (`--http`)
```sh
CG_MCP_TOKEN=replace-with-local-secret node app/mcp.mjs --http
```
Add `http://127.0.0.1:4175/mcp` in **Open WebUI → Admin → Integrations → MCP (Streamable HTTP)** with your Bearer token.

---

## Ready-to-Run 60-Second Demos (`examples/`)

Both packs use 100% synthetic data (`example.invalid`) — see [`examples/README.md`](examples/README.md):

1. **[`examples/renewal-seat-leak/`](examples/renewal-seat-leak/)** (`identity-active.csv` vs. `vendor-billing.csv`): Plain code flags 6 excess seats (2 offboarded, 3 missing from directory, 1 duplicate line) = **`$270.00/mo` (`$3,240.00/yr` annualized)** with exact row citations.
2. **[`examples/itsm-inventory-drift/`](examples/itsm-inventory-drift/)** (`itsm-offboarding.csv` vs. `inventory-assigned.csv`): Catches closed offboarding tickets whose assets remain Active in inventory plus owner mismatches — leaving both systems of record 100% untouched.

### MCP Surface (8 Tools · 3 Resources · 2 Prompts)
- **Read-only sources & plain-code checks:** `cg_status`, `cg_list_sources`, `cg_read_file` (`realpath`-jailed), `cg_reconcile_csv` (row diff + integer-cents cost math + Markdown citation table).
- **User-shaped interactive views:** `cg_render_view` emits a self-contained, strict-CSP (`connect-src 'none'`) interactive **Summary / Table / Cards** HTML artifact (zero external URLs, XSS-escaped) ready for Open WebUI Artifacts or local viewing.
- **Multi-member verification:** `cg_list_members`, `cg_verify_receipts` (offline `RFC-0001` Ed25519 + hash-chain check catching 1-byte tampering).
- **Human-only signing boundary & terminal setup CLI:** `cg_propose_decision` stages a `pending_human_approval` card with `secret-lint` scanning; humans manage folders, members, and signing straight from the terminal:
  ```sh
  node app/mcp.mjs --whoami
  node app/mcp.mjs --grant ./examples/renewal-seat-leak --label "Renewal Exports"
  node app/mcp.mjs --enroll "Alder" --role member --pubkey ed25519:...
  node app/mcp.mjs --proposals
  node app/mcp.mjs --approve <proposal-id> --choose b --rationale "Optional local-only note"
  ```
  *(Withheld rationales stay strictly in `~/.common-ground/local/disclosures.json` and never enter shared `CG_DATA_DIR`.)*

---

## Optional Built-In Local Web Workspace

Don't have OpenCode or Open WebUI installed? Run the minimal zero-Docker web UI sharing the exact same `app/core.mjs` engine and `CG_DATA_DIR`:

```sh
node app/server.mjs
# Open http://127.0.0.1:4174 in your browser
```

Starts blank with `+ New thread`, `⊕ Add-ons` (0 enabled by default: Shared Files & CSV, Team Decisions & Receipts, Screenshot Redactor), `＋ Members`, and `⚙ Settings` (auto-detects local Ollama / LM Studio + optional BYO API keys).

---

## Run the Integrity & Security Suite (~2 Seconds)

Requires Python 3.9+ and Node 18+ (zero external packages):

```sh
python3 verify.py          # Linux / macOS
python verify.py           # Windows
```

Verifies syntax across `app/core.mjs`, `app/mcp.mjs`, `app/server.mjs`, and `app/ui.html`; zero external UI URLs; loopback token + `Origin` guards; Streamable HTTP Bearer auth; private-key isolation from `CG_DATA_DIR`; `realpath` path-traversal blocking; integer-cents CSV reconciliation; human-only signing boundary over MCP; multi-member Ed25519 signing; and 1-byte tamper detection.

---

## Architecture, Security & Wire Spec

- **Architecture & Solo → SMB → VM Storage Split:** [`ARCHITECTURE.md`](ARCHITECTURE.md)
- **Security Policy & Threat Model:** [`SECURITY.md`](SECURITY.md)
- **Contributing & Scope Policy:** [`CONTRIBUTING.md`](CONTRIBUTING.md)
- **Wire Protocol Specs (`RFC-0001` & `RFC-0002`):** [`spec/README.md`](spec/README.md) *(byte-for-byte compatible with the public-domain `grove-packet.v1` conformance suite)*

## Licensing

Code is licensed under [`Apache-2.0`](LICENSE). Protocol specifications in [`spec/`](spec/) are dedicated to the public domain (`CC0-1.0`) alongside the patent non-assertion promise in [`PATENTS.md`](PATENTS.md). All sample fixtures are 100% synthetic (`example.invalid`, `TEST-NET` IPs).
