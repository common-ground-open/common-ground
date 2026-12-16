# Common Ground

**A portable deconstruction interface for disjointed data.**

Drop a copy of the spreadsheets, emails, exports, configs, and logs you touch every week into one folder. Common Ground maps how they connect across formats, opens a role-aware chat once import finishes to surface the questions worth asking, and turns human `a / b / c` decisions into ready-to-execute outputs — with **zero external dependencies** and **zero cloud upload**.

---

## Try It in 10 Seconds

### 1. Zero-Install Portable Edition (No Node, No Python, No Network)
Try it immediately in your browser — **https://common-ground-open.github.io/common-ground/** — or download and open [`common-ground-portable.html`](common-ground-portable.html) offline:
- Click **Run 12-Format Demo Import** to watch a synthetic multi-subfolder drop deconstruct live, **or** drag-and-drop a folder of your own working files (`.xlsx`, `.docx`, `.eml`, `.csv`, `.tsv`, `.json`, `.jsonl`, `.xml`, `.yaml`, `.sql`, `.log`, `.ini`, `.md`).
- Runs 100% locally in your browser (`connect-src 'none'`). Nothing leaves your machine.

### 2. Local Web App + Existing Proxy / Local LLM (Node 18+)
Already have an OpenAI-compatible proxy key (e.g., LiteLLM, Open WebUI, vLLM), Ollama, or LM Studio? Launch the zero-dep local server and open **`http://127.0.0.1:4174/deconstruct`**:

```sh
node app/server.mjs
```

Click **`Proxy ▾`** in the Chat header (or set `OPENAI_BASE_URL` + `OPENAI_API_KEY` / `CG_PROXY_URL` + `CG_PROXY_KEY`) to auto-fetch `GET /v1/models` and select directly from your available models (such as `qwen*`), while keeping keys strictly machine-local in `~/.common-ground/local/compute.json`.

### 3. 3-Second Terminal Walkthrough (Node 18+)
```sh
node app/demo.mjs
```
Proves 12-architecture folder deconstruction, integer-cents cost math (0 AI math), ITSM vs. inventory drift, the human-only Ed25519 signing fence, and 1-byte tamper detection in an isolated temp directory. Regenerate the portable HTML anytime via:

```sh
node app/demo.mjs --save-map common-ground-portable.html
```

---

## How It Works: Deconstruction → Curiosity → Agency

1. **Deconstruct (12+ Architectures, Zero ETL):**
   - Recursively parses multi-sheet binary **`.xlsx`** workbooks, **`.docx`** Word tables, **`.eml`** email threads, auto-delimited **`.csv`** (`,` / `;` / `|`), **`.tsv`**, nested **`.json`**, **`.jsonl`**, **`.xml`**, **`.yaml`**, **`.sql`** dumps, **`.log`** streams, **`.ini`**, and **`.md`** tables.
   - Connects silos automatically via semantic keys (`email`, `asset_tag`, `cost_center`) **and value-overlap fingerprinting** — linking ugly legacy headers like `erp_allocations.emp_ref ↔ sso_directory.uid` or `endpoints.ip ↔ vpn-auth.log.ip` without manual mapping.
   - Renders a **Proportional Architecture Treemap** + **3-Column X-Ray Flow Map** inside a single Finder/Explorer navigation bar (`←` Back, `↑` Up, `⌂` Home, clickable breadcrumbs, full-pane drill-down).

2. **Ask Better Questions (Post-Import Chat & Role Lenses):**
   - Text chat stays out of the way during import and slides open once your map is ready.
   - Auto-detects a starting **Role Lens** (`Leadership`, `Budget`, `Helpdesk`, `Inventory`, `Infra Ops`) from the mix of files detected — framing starter questions around the contradictions and connections in your actual folder, with live `Context:` pills as you click around the map.

3. **Take Verifiable Action (5-Tab Action Pack + Human-Only Signing):**
   - Click any finding to inspect stitched multi-format evidence side-by-side and choose **`a / b / c`**.
   - Open **Actions** to synthesize 5 live outputs in plain code from your choices: **Vendor Credit Email**, **Owner-Routed ITSM Tickets** (enriched from XML IPs, JSONL tickets, and YAML/TSV cost-center owners), **Clean CSV Patch + Line Diff**, **Executive Brief (Markdown)**, and **RFC-0001 Decision Receipts**.
   - **Hard Signing Fence:** AI agents can inspect read-only sources and stage proposals, but can **never** access your local Ed25519 private key or sign a receipt.

---

## Slot Into What You Already Use (MCP — OpenCode, Open WebUI, Claude Desktop)

Don't want another chat app? Run `app/mcp.mjs` so your existing AI host keeps its configured proxy keys and models while gaining all **10 plain-code Common Ground tools**:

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

### MCP Surface (10 Tools · 3 Resources · 2 Prompts)
- **Multi-format deconstruction:** `cg_deconstruct_folder` (12 architectures + value-overlap joins in plain code), `cg_render_deconstruction_view` (portable interactive Treemap + Flow Map + Action Pack HTML).
- **Read-only sources & CSV diff:** `cg_status`, `cg_list_sources`, `cg_read_file` (`realpath`-jailed, 5 MB cap), `cg_reconcile_csv`, `cg_render_view`.
- **Team verification & human-only signing:** `cg_list_members`, `cg_propose_decision` (secret-linted `a / b / c` staging), `cg_verify_receipts` (offline `RFC-0001` Ed25519 + hash-chain verifier catching 1-byte tampering).
- **Terminal setup & sign-off CLI:**
  ```sh
  node app/mcp.mjs --whoami
  node app/mcp.mjs --grant ./examples/multi-format-org --label "Org Drop"
  node app/mcp.mjs --enroll "Alder" --role member --pubkey ed25519:...
  node app/mcp.mjs --proposals
  node app/mcp.mjs --approve <proposal-id> --choose b --rationale "Optional local-only note"
  ```
  *(Withheld rationales stay strictly in `~/.common-ground/local/disclosures.json` and never enter shared `CG_DATA_DIR`.)*

---

## Synthetic Demo Packs (`examples/`)

All sample data is 100% synthetic (`example.invalid`, RFC 5737 `TEST-NET` IPs) — see [`examples/README.md`](examples/README.md):

1. **[`examples/multi-format-org/`](examples/multi-format-org/)** *(Flagship 12-Architecture Drop)*: 10 subfolders mixing `.xlsx` (2 sheets), `.eml`, `.csv`, `.tsv`, `.json`, `.jsonl`, `.xml`, `.yaml`, `.sql`, `.log`, `.ini`, and `.md`. Plain code infers 96 cross-format threads (including `emp_ref ↔ uid` and `ip ↔ ip`), flags `$225.00/mo` (`$2,700.00/yr`) excess seats + 2 unreturned devices hitting VPN logs, and honors 1 contractor exception confirmed in email & Markdown.
2. **[`examples/renewal-seat-leak/`](examples/renewal-seat-leak/)**: Two-file CSV reconciliation flagging 6 excess seats = `$270.00/mo` (`$3,240.00/yr`) with row citations.
3. **[`examples/itsm-inventory-drift/`](examples/itsm-inventory-drift/)**: Read-only drift check between offboarding tickets and assigned hardware without touching either system of record.

---

## Run the Integrity & Security Suite (~2 Seconds)

Requires Python 3.9+ and Node 18+ (zero external packages):

```sh
python3 verify.py          # Linux / macOS
python verify.py           # Windows
```

Verifies syntax across all `app/*.mjs` and `app/ui.html`; zero external UI URLs in `app/ui.html`, `--save-view`, `--save-map`, and `common-ground-portable.html`; loopback token + `Origin` guards; OpenAI-compatible proxy model discovery & machine-local key isolation; Streamable HTTP Bearer auth; `realpath` path-traversal blocking; 12-architecture deconstruction (including `.xlsx`, `.eml`, `.sql`, `.log`, and value-overlap joins); human-only signing boundary; multi-member Ed25519 verification; and 1-byte tamper detection.

---

## Architecture, Security & Wire Spec

- **Architecture & Solo → SMB → VM Storage Split:** [`ARCHITECTURE.md`](ARCHITECTURE.md)
- **Security Policy & Threat Model:** [`SECURITY.md`](SECURITY.md)
- **Contributing & Scope Policy:** [`CONTRIBUTING.md`](CONTRIBUTING.md)
- **Wire Protocol Specs (`RFC-0001` & `RFC-0002`):** [`spec/README.md`](spec/README.md) *(byte-for-byte compatible with the public-domain `grove-packet.v1` conformance suite)*

## Licensing

Code is licensed under [`Apache-2.0`](LICENSE). Protocol specifications in [`spec/`](spec/) are dedicated to the public domain (`CC0-1.0`) alongside the patent non-assertion promise in [`PATENTS.md`](PATENTS.md). All sample fixtures are 100% synthetic (`example.invalid`, `TEST-NET` IPs).
