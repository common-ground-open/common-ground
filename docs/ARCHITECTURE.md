# Common Ground — Architecture, Storage & Swappable Host Design

> **Design goal:** Start solo in 60 seconds inside OpenCode, Claude Desktop, Open WebUI, or the built-in local web UI — and scale to a team on a shared SMB/NAS file server or internal VM with zero database migration and zero external dependencies.

## 1. Swappable Host Architecture (`app/core.mjs`)

- **`app/core.mjs`** holds the zero-dependency core: split storage, `realpath`-jailed read-only sources, 13+-format recursive deconstructor (`.xlsx`, `.docx`, `.eml`, `.html`, `.csv`, `.tsv`, `.json`, `.jsonl`, `.xml`, `.yaml`, `.sql`, `.log`, `.ini`, `.md`) with value-overlap fingerprinting and full-dataset numeric rollups, DNS-pinned SSRF-guarded public HTTPS snapshots, deterministic row-level CSV reconciliation, integer-cents cost math, `secret-lint` text guards, and `RFC-0001` Ed25519 receipt signing & verification.
- **`app/deconstruct_view.mjs`** renders the self-contained 3-column Deconstruction Studio (**Slim Left Nav Rail | Left Collapsible Chat Pane | Right Context Window** with Focus Picker, dynamic `Group by` × `Size by` BI & Architecture Treemap, Cost Center & Numeric Totals Rollups, and 5-Tab Action Pack) — usable both live via `/deconstruct` and air-gapped as `app/common-ground-portable.html`, anchored strictly on `drop-files-here/` and explicit file selection (no startup folder picker).
- **`app/view.mjs`** renders plain-code 2-file CSV reconciliation results into self-contained, strict-CSP (`connect-src 'none'`, zero external URLs) interactive HTML views (**Summary / Table / Cards**).
- **`app/mcp.mjs`** exposes `core.mjs` + `view.mjs` + `deconstruct_view.mjs` over standard MCP (`stdio` for OpenCode / Claude Desktop / Cherry Studio; `--http` Streamable HTTP for Open WebUI) plus terminal setup/approval commands (`--whoami`, `--grant`, `--fetch-url`, `--enroll`, `--proposals`, `--approve`).
- **`app/demo.mjs`** runs an isolated 3-second zero-config walkthrough of all three synthetic demo packs (`multi-format-org`, `renewal-seat-leak`, `itsm-inventory-drift`), human-only signing, and 1-byte tamper detection, and regenerates `app/common-ground-portable.html` via `--save-map`.
- **`app/server.mjs` + `app/ui.html`** exposes the exact same `core.mjs` as a zero-Docker local web workspace (`127.0.0.1:4174`), auto-scanning the read-only root `drop-files-here/` folder, saving user-approved exports and AI drafts into the write-safe `outputs/` folder (`GET /api/outputs`, `POST /api/outputs/save`), and serving `/deconstruct` alongside `/api/models`, `/api/suggest-views` (schema-only AI role & BI view extrapolation with 0 raw rows sent), and `/api/deconstruct-chat` for local Ollama or OpenAI-compatible proxies.

## 2. Storage Split (`CG_DATA_DIR` vs. Machine-Local Secrets)

### Shared Directory (`CG_DATA_DIR` — local folder, SMB/NAS file share, or VM disk)
```text
<CG_DATA_DIR>/
├── workspace.json                    # Workspace ID, name, ring (1), epoch ("e0"), createdAt
├── members/
│   └── <member-id>/
│       ├── profile.json              # Display name, role, enrolled Ed25519 PUBLIC key, allowedSources
│       └── receipts/
│           └── seq-000000.json       # Immutable RFC-0001 signed receipt (atomic temp+rename)
├── threads/
│   └── <thread-id>.json              # Shared thread (per-file atomic JSON)
├── proposals/
│   └── <prop-id>.json                # Staged a/b/c MCP decision proposals (pending human sign-off)
├── public-snapshots/
│   └── <host>-<hash>.html            # SSRF-guarded local snapshots of public HTTPS webpages
└── sources/
    └── connectors.json               # Registered read-only shared folder sources
```

*(Files placed in root `drop-files-here/` are git-ignored and read strictly read-only; user-approved exports, BI breakdowns, and LLM drafts saved via **Save to outputs/** are written atomically with UTC date prefixes into git-ignored `outputs/` without ever overwriting existing files.)*

### Machine-Local Private Directory (`~/.common-ground/local/` — NEVER Shared)
```text
~/.common-ground/local/
├── device-key.json                   # This machine's PRIVATE Ed25519 signing key (0600)
├── compute.json                      # Proxy URL/key + Ollama/LM Studio URLs + BYOK keys (0600, masked to UI)
└── disclosures.json                  # Withheld _sd rationales for receipts signed by this machine (0600)
```

Because `device-key.json`, `compute.json`, and `disclosures.json` never enter `CG_DATA_DIR`, placing `CG_DATA_DIR` on a shared file server never exposes any member's private signing key, API keys, or withheld rationales.

## 3. Solo → File Share → Internal VM Growth Path

1. **Solo (Day 1):** Drop files into `drop-files-here/` and double-click `Start Common Ground.command` / `Start Common Ground.bat` (or connect `node app/mcp.mjs` to OpenCode / Claude Desktop). Auto-enrolls this device as the founding member (`role: "founder"`).
2. **Small Team (File Server / SMB):** Point each member's `CG_DATA_DIR` at the same shared folder. Per-member `receipts/` folders and per-thread JSON files avoid SQLite-over-SMB lock corruption; OS/AD ACLs protect raw export folders.
3. **Department / Enterprise (Internal VM):** Run `node app/mcp.mjs --http` (for Open WebUI) or `node app/server.mjs` behind an internal HTTPS + SSO reverse proxy pointing at the exact same `CG_DATA_DIR`, enforcing per-member read-only source access with zero data migration.

## 4. Modular Read-Only Connector Contract (`RFC-0003` / `cg-connector.v1`)
- `app/core.mjs` exposes `createConnectorRegistry()`, `DEFAULT_CONNECTOR_REGISTRY`, `validateConnectorManifest()`, `parseAndValidateSnapshotBundle()`, `grantConnector()`, and `grantSnapshotBundle()`.
- Built-in adapters are **`local-folder`** (folders, mounted SMB/NAS shares, synced cloud-drive folders) and **`snapshot-bundle`** (`cg-connector-snapshot.v1` hash-verified `.json` bundles containing `text` or `rows` items with fail-closed `E_CONNECTOR_HASH_MISMATCH` checks).
- Connector definitions live strictly in machine-local `CG_LOCAL_DIR/connectors.json` (`0600`). Common Ground **never** dynamically loads or executes plugin code from shared `CG_DATA_DIR`, drop folders, or bundle files; downstream hosts register custom read-only adapters programmatically in trusted host code.

## 5. Wire Protocol Lineage
- Signed receipt envelopes (`grove-packet.v1`) and intake schemas (`grove-intake.v1`) intentionally retain their `grove-*` wire identifiers for byte-for-byte conformance with the CC0 public-domain specifications in `docs/spec/`.
