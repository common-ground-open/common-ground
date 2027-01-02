# Synthetic 60-Second Demos

All records in `app/examples/` are 100% synthetic (`example.invalid`, tree-named accounts, fictional asset/ticket IDs). They let anyone test-drive Common Ground inside **OpenCode**, **Claude Desktop**, **Open WebUI**, or `node app/server.mjs` in under a minute without preparing data first.

## Demo 0: `multi-format-org/` (Flagship Multi-Architecture Deconstruction Map)
- **Structure:** 13 enterprise file architectures across 11 subfolders (`finance/vendor-seats.csv`, `finance/department-ledger.tsv`, multi-sheet `finance/renewal-budget.xlsx` (`#Budget` + `#Approvers`), `comms/q4-renewal-approval.eml`, `public/org-directory.html`, `identity/sso-directory.json`, `tickets/offboarding-events.jsonl`, `inventory/endpoints.xml`, `infra/services.yaml`, `db/erp-licenses.sql`, `security/vpn-auth.log`, `ops/policy.ini`, `ops/notes/renewal-exceptions.md`) — plus `.docx` table support in the zero-dep parser.
- **What plain code deconstructs (0 AI calls):**
  - Parses all 13 architectures (including binary multi-tab `.xlsx`, `.eml` email threads, `.html` public webpages with HTML tables & JSON-LD, relational `.sql`, and semi-structured `.log`) and infers 95+ cross-format schema threads — including **value-overlap fingerprinting** that links legacy column names (`emp_ref ↔ uid`, `ip ↔ ip`, and public services ↔ internal `services.yaml`) automatically.
  - Catches `9` open cross-format findings (`$225.00/mo` = `$2,700.00/yr` excess seat spend + `2` unreturned devices marked `Deployed` in XML with denied VPN login attempts in `.log` + `1` stale offboarded contact still listed on `public/org-directory.html` + `1` unowned public service `legacy-portal` absent from the internal service catalog).
  - Recognizes `1` documented contractor exception (`hazel@example.invalid`) confirmed in both `comms/q4-renewal-approval.eml` and `ops/notes/renewal-exceptions.md` so it is excused rather than flagged as a false alarm.
- **Portable zero-install & Live Proxy Studio:** Open `../common-ground-portable.html` directly (0 network, Focus Picker + Left Chat Pane) OR double-click `Start Common Ground.command` / `Start Common Ground.bat` (or run `node app/server.mjs`) and open `http://127.0.0.1:4174/deconstruct` to connect your OpenAI-compatible proxy URL + key right from the first-launch highlight card (or the left nav rail `LLM` button) and chat across all mapped files beside the 3-column Treemap, Cost Center Rollup & Action Pack.

## Demo 1: `renewal-seat-leak/` (Hard Dollar Savings)
- **Files:** `identity-active.csv` (active directory export) vs. `vendor-billing.csv` (upcoming SaaS renewal invoice at `$45.00/mo` per seat).
- **What plain code catches (0 AI math):**
  - `4` valid active seats
  - `2` offboarded accounts still billed Active (`maple`, `willow` — `$90.00/mo`)
  - `3` ghost seats absent from active directory (`juniper`, `rowan`, `spruce` — `$135.00/mo`)
  - `1` duplicate billing line (`alder`, rows 2 & 11 — `$45.00/mo`)
  - **Total flagged variance:** `6` items = **`$270.00/mo` (`$3,240.00/yr` annualized)**, with exact `[row N · vendor-billing.csv]` citations.

## Demo 2: `itsm-inventory-drift/` (Reconciling Existing Tools Without Replacing Them)
- **Files:** `itsm-offboarding.csv` (closed offboarding tickets) vs. `inventory-assigned.csv` (still-assigned hardware).
- **What plain code catches (0 AI math):**
  - `2` offboarded users whose laptops remain marked `Active` in inventory (`AST-1003`, `AST-1004`)
  - `1` assignee mismatch (`AST-1002`: `birch` vs. `cedar`)
  - `1` ticket missing from inventory (`AST-1005`) and `1` inventory asset with no matching ticket (`AST-1006`)
- Existing ITSM and inventory systems stay 100% in charge of writes — Common Ground acts strictly as a read-only reconciliation lens and human-signed decision log.

## Demo 3: `connector-snapshots/` (Modular Read-Only Connector Contract, `v0.7.0`)
- **Files:** `itsm-cmdb-readonly.cg-snapshot.json` (`cg-connector-snapshot.v1`, `readOnly: true`, verified `sha256` hashes) pairing a `rows` payload (`inventory/cmdb-endpoints.csv`) with a UTF-8 `text` payload (`tickets/offboarding-feed.csv`).
- **What plain code catches:** `2` offboarded assets still marked `Active` (`AST-1003`, `AST-1004` = `$120.00/mo`) — proving any downstream exporter can feed Common Ground through `RFC-0003` with zero third-party SDKs or dynamic plugins.
- **Try it:** `node app/mcp.mjs --grant-bundle app/examples/connector-snapshots/itsm-cmdb-readonly.cg-snapshot.json --label "CMDB Snapshot"` then `node app/mcp.mjs --connectors`.

## Try Either Demo in 10 Seconds
After pointing OpenCode, Claude Desktop, or Open WebUI at `app/mcp.mjs` (see root [`README.md`](../../README.md)):
1. Grant `app/examples/renewal-seat-leak/` (or paste both CSVs inline) and ask your AI host:
   > *"Run `cg_reconcile_csv` on `identity-active.csv` and `vendor-billing.csv`, show the exact flagged cost and row citations, and stage an `a / b / c` decision with `cg_propose_decision`."*
2. Notice the AI **cannot sign** — run the printed human approval command:
   ```sh
   node app/mcp.mjs --approve <proposal-id> --choose b --rationale "Hold renewal until 6 excess seats are removed"
   ```
3. Run `cg_verify_receipts` to prove the signed `RFC-0001` receipt verifies offline in plain code.
