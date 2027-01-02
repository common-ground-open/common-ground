# Common Ground

**Read the whole packet first — spreadsheets, bulletins, emails, and notes — so nothing gets skimmed past.**

Drop a copy of the spreadsheets, security bulletins, listserv emails, exports, configs, and logs you touch every week into one folder. Common Ground parses every file in plain code (0 AI math), decodes full `.eml` messages to cross-match buried actions and deadlines against your inventory, opens a role-aware chat with clickable `[row N · file]` and `[¶N · file.eml]` citations, and turns human `a / b / c` decisions into ready-to-execute outputs — with **zero external dependencies** and **zero cloud upload**.

---

## Try It in 10 Seconds

### 1. Download / Unzip & Double-Click (Recommended Local Flow)
After downloading and unzipping this repo:
1. Drag a copy of your spreadsheets, emails, exports, or saved webpages (subfolders welcome) into **[`drop-files-here/`](drop-files-here/)** *(strictly read-only and git-ignored automatically so your source files stay untouched and private)* — or launch first and click **`Open drop-files-here/`** inside the app to open it directly in Finder / Explorer.
2. Double-click **`Start Common Ground.command`** (macOS) or **`Start Common Ground.bat`** (Windows) *(not `index.html`)* — leave the small terminal window open while working.
   - Starts the local zero-dep web app and opens **`http://127.0.0.1:4174/deconstruct`** automatically with a calm **Read-Only Breakdown + 1 / 2 / 3** starting sheet (or opens the landing screen with 1-click **`Open drop-files-here/`** + auto-detect on return if empty).
   - Anything you export, clean, or draft with an LLM can be saved via 1-click **`Save to outputs/`** into **[`outputs/`](outputs/)** *(git-ignored, dated, never overwrites existing files, never touches `drop-files-here/`; open directly anytime from **`⚙ Settings → Open outputs/`**)*.
   - If Node.js 18+ is not installed yet, the launcher gracefully opens [`app/common-ground-portable.html`](app/common-ground-portable.html) offline in your browser instead.
   - Click **`⚡ Connect LLM`** on the start sheet — or **`LLM`** on the left rail / **`Proxy ▾`** in the left Chat pane (or set `OPENAI_BASE_URL` + `OPENAI_API_KEY` / `CG_PROXY_URL` + `CG_PROXY_KEY`, and optional `CG_DEFAULT_MODEL`) — to auto-fetch `GET /v1/models` (filtering out non-chat embedding/rerank/audio models), search/filter models, and pick a **default model that sticks across sessions** in `~/.common-ground/local/compute.json`.

### 2. Zero-Install Portable Edition (No Node, No Python, No Network)
Try it immediately in your browser — **https://common-ground-open.github.io/common-ground/** — or double-click [`index.html`](index.html) / [`app/common-ground-portable.html`](app/common-ground-portable.html) offline:
- Click **Try 13-Format Interactive Demo** to explore a synthetic multi-subfolder drop, **or** save an offline copy (`Download Offline Copy (.html)`) and drag-and-drop your own working files (`.xlsx`, `.docx`, `.pptx`, `.pdf`, `.rtf`, `.rdp`, `.eml`, `.html`, `.csv`, `.tsv`, `.json`, `.jsonc`, `.jsonl`, `.xml`, `.yaml`, `.sql`, `.log`, `.ini`, `.md`). Private key/certificate bundles (`.p12`, `.pfx`, `.pem`, `.key`, `.kdbx`) are intentionally never read.
- Runs 100% locally in your browser (`connect-src 'none'`). Nothing leaves your machine.

### 3. 3-Second Terminal Walkthrough (Node 18+)
```sh
node app/demo.mjs
```
Proves 13-architecture folder deconstruction (including public `.html` webpage snapshots), integer-cents cost math (0 AI math), ITSM vs. inventory drift, the human-only Ed25519 signing fence, and 1-byte tamper detection in an isolated temp directory. Regenerate the portable HTML anytime via:

```sh
node app/demo.mjs --save-map app/common-ground-portable.html
```

---

## How It Works: Deconstruction → Curiosity → Agency

1. **Deconstruct (18+ Architectures, Zero ETL, Sensitive-Key Guard):**
   - Recursively parses multi-sheet binary **`.xlsx`** workbooks, **`.docx`** Word tables, **`.pptx`** slide decks, digital-text **`.pdf`** documents (with honest detection of scanned image-only PDFs), **`.rtf`** Rich Text notes, **`.rdp`** Remote Desktop host profiles, **`.eml`** email threads, **`.html`/`.htm`** public webpages (HTML tables, JSON-LD org schemas, and `mailto:` contacts), auto-delimited **`.csv`** (`,` / `;` / `|`), **`.tsv`**, nested **`.json`** / **`.jsonc`**, **`.jsonl`**, **`.xml`**, **`.yaml`**, **`.sql`** dumps, **`.log`** streams, **`.ini`**, and **`.md`** tables — while explicitly refusing to read private key/certificate bundles (`.p12`, `.pfx`, `.pem`, `.key`, `.jks`, `.kdbx`, `.ppk`).
   - **Human-Gated Public Webpage Snapshots (Local Server & CLI):** Paste any public static HTTPS webpage right from the **Landing screen**, **`Files` room** (`🌐 Public HTTPS snapshot`), **`⚙ Settings`**, or terminal (`node app/mcp.mjs --fetch-url https://example.invalid/docs`) to save a read-only, provenance-tagged snapshot in `public-snapshots/` (badged **`🌐 Web`** in `Files`). Strictly SSRF-guarded (HTTPS port 443 only, DNS-pinned IP validation, private/loopback/metadata IP blocking, max 2 redirect hops, anonymous, 5s timeout, 2 MB cap). **Two strict invariants:** the LLM can tell you this intake exists, but **never** triggers a fetch autonomously, and URLs found inside your local files are **never** auto-fetched. *(Works best on static docs, wikis, and vendor pages — heavily JS-driven SPAs may snapshot as near-empty shells; uses direct port-443 HTTPS without proxy env-var support, and is disabled in the offline portable HTML which stays 100% `connect-src 'none'`.)*
   - Connects silos automatically via semantic keys (`email`, `asset_tag`, `cost_center`) **and value-overlap fingerprinting** — linking ugly legacy headers like `erp_allocations.emp_ref ↔ sso_directory.uid` or `endpoints.ip ↔ vpn-auth.log.ip` without manual mapping.
   - Renders a clean **3-column workspace**: **Slim Vertical Nav Rail** (far left: **Home**, **Files**, **Review**, **Visuals**, **Links**, **Outputs**, **Chat**, **Re-scan**, **Settings**) | **Collapsible Left Chat Pane** | **Right-Hand Customizable `Home` & Data Window** with a clean `Home › …` breadcrumb bar (`←` Back, `↑` Up, `⌂` Home). **`Home`** opens as a calm literal blank slate (with optional starter templates and **`★ Pinned on Home`**), includes 1-click **`Playbooks`** and **`Living Brief`**, and surfaces a quiet **"What Changed Since Last Review?"** banner whenever files, findings, or plain-code totals shift against your saved baseline snapshot. **`Visuals`** houses the **Plain-English BI Sentence** (`Show [Metric] by [Group] where [Column] is [Value]`) across full sheets up to 25,000 rows, a **Live What-If Exclusion Sandbox** (`Before → After` delta), 1-click **`☆ Show on Home`** pinning, **`Copy Brief`**, and CSV / `outputs/` export.
   - **Whole-Message `.eml` Parsing & Conservative Receiver Triage:** Decodes RFC 2047 headers, `multipart/alternative` / `multipart/mixed`, `quoted-printable`, `base64`, `UTF-8`/`Windows-1252`/`ISO-8859-1` charsets, and HTML-only bulletins into numbered paragraphs (`¶1..¶N`) while separating quoted replies and confidentiality footers (keeping forwarded bulletins in the body) and flagging unread attachments. Cross-matches every message against your loaded inventory/billing/service files in plain code and sorts conservatively into **Applies to Workspace**, **Needs Review**, or **Likely Skip (Verified Broadcasts only — 0 matches, 0 CTAs, 0 deadlines, 0 questions, 0 CVEs, 0 attachments, non-truncated body)**. Open the quiet **`✉ Triage`** drawer (shown only when `.eml` files are loaded) to jump straight to buried paragraphs (`[¶N · file.eml]`) in the **Full Message** reader and mark messages **Handled** privately per account (`CG_LOCAL_DIR/triage-handled/`).
   - **Sender Draft Check & Reply Coverage Check (`v0.5.5`):** Audit an outgoing draft locally for reading load, buried actions/deadlines, missing audience scope gates, and wall-of-text paragraphs, and cross-check mentioned systems/IDs against loaded workspace tables (with full-workspace ID lookup and explicit partial-index notices on large truncated folders). Paste an incoming email alongside your reply draft to track unaddressed or partial questions, asks, and IDs while ignoring quoted reply blocks (including markdown and localized headers/attributions). When you choose to review a pasted message in **Chat**, Common Ground sends it through a fenced ephemeral attachment (`Pasted text not saved · AI reply saved in chat`).
   - **Zero-Cloud Shared Rooms (`v0.6.0–v0.6.1`):** Toggle **`Private | Rooms`** inside the Chat Pane (live server mode only — hidden in the zero-network portable HTML) to collaborate in conflict-free, append-only shared threads stored under `CG_DATA_DIR/rooms/<room-id>/events/`. Uses live Server-Sent Events on a Tiny VM (capped at 4 streams/user) and adaptive 4s directory polling with a 60s clock-skew lookback on SMB/OneDrive shares. Regular messages never invoke AI; teammates explicitly prefix with `@cg` or click **Ask AI** (with idempotency keys so retries never double-post) to post an attributed reply (`modelLabel`, `providerKind`, `triggeredByName`) with automatic SHA-256 source-hash staleness badges (`Source files unchanged` / `Stale` / `Can't check here`). Redaction covers messages, share cards, AI replies, renames, pins, status-event notes, and original room title/topic via `redact_meta`. New rooms use random IDs that never contain the title; rooms created before `v0.6.1` keep title-based IDs, so redacting the title does not remove it from the ID. **Trust note:** Local-owner / SMB events are signed with the device's Ed25519 key and verified against the founder-signed roster (`✓ Signed` / `Signer not verified` / `⚠ Invalid sig`); Tiny VM invite-token and SSO events stay `Unsigned` (never signed with the host key) and can still be forged by anyone with write access to `CG_DATA_DIR/rooms/`. Anyone with write access can also strip a signature and edit the text (shown as `Unsigned`). Promote curated summaries via **Share to Room** from Private Chat replies, Findings, or Draft Check summaries (never raw private drafts). Unread cursors stay strictly local in `CG_LOCAL_DIR/prefs/<userId>.json`.
   - **Known limits (`v0.6.1`):** Someone with write access to `CG_DATA_DIR/rooms/` can strip a signature and edit the text (shown as `Unsigned`); the first read of a very large signed room takes ~1s per 5,000 messages (cached in the server, paid per call in MCP); and `.eml` triage can miss unusual wording or flag harmless lines such as `"You do not need to restart."`.
   - **Analyst Verify-in-1-Click:** Every file detail page includes full-sheet **Plain-Code Column Profiles** (fill %, distinct counts, click-to-filter top values) and a live server-backed **Filter, Sort, Export & Ask Chat** grid (`POST /api/file-rows`). Every `[row N · filename]` and `[¶N · filename.eml]` citation in Chat is a clickable jump button that lands straight on and highlights the exact source row or email paragraph.

2. **Ask Better Questions (Calm Read-Only Breakdown + 1 / 2 / 3 Start & Left Chat Pane):**
   - After import, a single uncluttered **Read-Only Breakdown** summarizes what was detected — with an expandable **`🔒 Local & Read-Only`** Safety & Scope Receipt listing exact files read, skipped files, and `0` source files modified — and offers **3 clear paths**: **(1)** the primary focused view for your data, **(2)** go deeper in the **BI Treemap** & cross-format links, or **(3)** type your own question/goal directly to open the **Left Chat Pane**.
   - **Schema-Only AI Extrapolation vs. Chat Grounding (Clear Privacy Boundary):** When a local LLM or approved proxy is connected, automatic role/view suggestion sends **file & column schemas only (0 raw rows)** to infer your likely role and suggest plain-code-validated BI slices. When you actively ask a question in **Chat**, Common Ground sends a transparent coverage header, compact file index, precomputed plain-code totals, and **up to 12 matched files' excerpts (≤8 matched rows per file)** to your selected provider — clearly disclosed in the expandable **`🔒 Local & Read-Only`** Safety & Scope Receipt.
   - The collapsible **Left Chat Pane** opens at a balanced **50/50 split** with a **cursor-draggable divider** (double-click to reset, remembers your preferred width), includes a **`🔒 Explore` | `🛠 Draft`** mode toggle (`Explore` = strictly read-only Q&A by default; `Draft` = amber deliverable-drafting mode with 1-click **`Copy`** and smart-named **`Save Draft to outputs/`** while keeping `drop-files-here/` untouched), uses an **auto-expanding multi-line composer** (`Enter` to send, `Shift+Enter` for newline), updates **dynamic follow-up suggestion chips** after every reply, enforces a **strict 0-AI-math guardrail** (never summing row counts across overlapping files), and runs **folder-stratified, full-folder server-side retrieval** across up to **2,000 files (depth 10)** — showing exact sample coverage and which files grounded each answer.
   - **Single Continuous Persistent Chat Session + Context Controls:** Your conversation auto-saves locally to `~/.common-ground/local/deconstruct-session.json` (never shared or uploaded) and reloads automatically when you reopen the app. A live **Context Meter** tracks estimated token usage alongside 1-click **`Compact`** (condenses older turns into a collapsible memory block while keeping recent turns verbatim), **`Export Session`** (saves your entire continuous session — compacted memory, full Q&A history, cited files, and exact plain-code totals — into `outputs/`), and **`Clear`** (starts fresh at 0%).

3. **Take Verifiable Action (Neutral SME `a / b / c` + Team Playbooks + Living Brief + Human-Only Signing):**
   - Click any finding to inspect stitched multi-format evidence side-by-side and choose **`a / b / c`** neutrally — nothing is pre-selected or labeled "Recommended" so subject-matter experts make the call with a live 1-line preview of how each choice updates the Action Pack. In small-team mode, decisions are saved as attributed, source-hash-checked overlays (`CG_DATA_DIR/overlays/`) that automatically flag **stale** if an underlying source file changes or **split** if teammates disagree.
   - **What Changed Since Last Review? (Baseline Snapshots & Deterministic Change Digest):** Admins automatically capture a workspace-scoped baseline snapshot on first load (and can click **Set New Baseline** or switch historical checkpoints anytime). On subsequent drops, plain code computes added/modified/removed files with exact row deltas, newly flagged vs. cleared findings, integer-cents spend deltas, and up to 24 full-sheet numeric column deltas (including unit flips) — storing zero raw row cells and masking emails on disk in `CG_LOCAL_DIR/snapshots/`.
   - **Team Playbooks (Repeatable Plain-Code Checklists):** Run 5 built-in playbooks (*Monthly Renewal Check*, *Offboarding & Access Sweep*, *Weekly Change & Hygiene Check*, *Data Quality & Completeness Gate*, *Bulletin & Listserv Triage*) or author shared custom playbooks in `CG_DATA_DIR/playbooks/` using 9 declarative plain-code check kinds (0 AI math). Playbook review prompts use human-gated **`Draft in Chat →`** staging (never auto-submitted) and custom shared playbooks are clearly badged **`Shared (unsigned)`**.
   - Open **Outputs** (or click **`Living Brief`** on Home) to synthesize live deliverables in plain code from your choices: **Vendor Credit Email**, **Owner-Routed ITSM Tickets** (enriched from XML IPs, JSONL tickets, and YAML/TSV cost-center owners), **Clean CSV Patch + Line Diff**, **Living Reproducible Brief** (Markdown or standalone zero-network offline `.html` with dark/light/print support embedding live pins, attributed decisions, baseline deltas, full-sheet totals, and your latest Playbook run), and **RFC-0001 Decision Receipts**.
   - **Hard Signing Fence:** AI agents can inspect read-only sources, run read-only playbooks/change digests, and stage proposals, but can **never** access your local Ed25519 private key or sign a receipt.

---

## Slot Into What You Already Use (MCP, Local Ollama, or Offline Context Brief)

Don't want another chat app — or testing Common Ground with a personal AI subscription? There are three zero-extra-API-cost ways to pair it with what you already use:

- **MCP (`stdio` / `--http`):** Plug `app/mcp.mjs` into **Claude Desktop** (works on regular consumer Claude plans), **OpenCode**, or **Open WebUI** so your host keeps its own models/subscriptions while gaining all **16 plain-code Common Ground tools**.
- **Free Local Models (Ollama / LM Studio):** Install Ollama locally and pull any fast 3B/4B+ model — the local web app (`Start Common Ground`) auto-discovers it automatically with zero keys and zero cloud uploads.
- **Offline Sanitized Context Brief:** In the zero-install offline/portable HTML (`index.html` / GitHub Pages), open **`⚙ Settings → Copy Context Brief`** to copy a sanitized Markdown summary (headers, exact plain-code totals, masked findings — 0 raw rows) for pasting into any browser AI chat. *(For sensitive workplace data, always use local models or organization-approved endpoints.)*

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

### MCP Surface (16 Tools · 4 Resources · 2 Prompts)
- **Multi-format deconstruction & message triage:** `cg_deconstruct_folder` (13+ architectures + value-overlap joins + numeric rollups in plain code across up to 2,000 files), `cg_render_deconstruction_view` (portable interactive 3-column Treemap + Focus Picker + Action Pack HTML), `cg_triage_messages` (read-only deterministic whole-message `.eml` MIME/charset decoding and conservative receiver triage with `[¶N · file.eml]` citations).
- **Shared Rooms (read-only, fenced):** `cg_list_rooms` (lists rooms, pinned files, event counts, and archive status), `cg_read_room` (reads recent events with redacted text masked and live source-hash staleness metadata; wrapped in random-nonce untrusted fences with zero writes and zero AI calls).
- **Change Digest & Team Playbooks (read-only, 0 AI math):** `cg_change_digest` (workspace-scoped plain-code diff against your human-owned baseline snapshot, fenced output), `cg_run_playbook` (lists or executes built-in and shared team playbooks with prompt-stripped listings and fenced custom outputs).
- **Read-only sources, connector contract & CSV diff:** `cg_status`, `cg_list_connectors` (registered `cg-connector.v1` manifests and sanitized connector statuses with zero local host paths), `cg_list_sources`, `cg_read_file` (`realpath`-jailed or hash-verified bundle read, 5 MB cap), `cg_reconcile_csv`, `cg_render_view`.
- **Team verification & human-only signing:** `cg_list_members`, `cg_propose_decision` (secret-linted `a / b / c` staging), `cg_verify_receipts` (offline `RFC-0001` Ed25519 + hash-chain verifier catching 1-byte tampering).
- **Terminal setup, baselines & sign-off CLI:**
  ```sh
  node app/mcp.mjs --whoami
  node app/mcp.mjs --grant ./app/examples/multi-format-org --label "Org Drop"
  node app/mcp.mjs --grant-bundle ./app/examples/connector-snapshots/itsm-cmdb-readonly.cg-snapshot.json --label "CMDB Snapshot"
  node app/mcp.mjs --connectors
  node app/mcp.mjs --fetch-url https://example.invalid/team
  node app/mcp.mjs --set-baseline --label "Q4 Verified Baseline"
  node app/mcp.mjs --change-digest
  node app/mcp.mjs --enroll "Alder" --id <member-id> --role member --pubkey ed25519:...
  node app/mcp.mjs --verify
  node app/mcp.mjs --enroll --id <member-id> --pubkey ed25519:...
  node app/mcp.mjs --proposals
  node app/mcp.mjs --approve <proposal-id> --choose b --rationale "Optional local-only note"
  ```
  *(Withheld rationales stay strictly in `~/.common-ground/local/disclosures.json` and never enter shared `CG_DATA_DIR`. When upgrading a shared workspace from v0.5.4, **the founder must upgrade first** to publish a versioned signed `members/roster.json`; existing teammates move to pending with their previous role and allowed sources preserved until the founder checks each member's short key fingerprint with that person and re-approves them.)*

---

## Synthetic Demo Packs (`app/examples/`)

All sample data is 100% synthetic (`example.invalid`, RFC 5737 `TEST-NET` IPs) — see [`app/examples/README.md`](app/examples/README.md):

1. **[`app/examples/multi-format-org/`](app/examples/multi-format-org/)** *(Flagship 13-Architecture Drop)*: 11 subfolders mixing `.xlsx` (2 sheets), `.eml`, `.html` (public directory), `.csv`, `.tsv`, `.json`, `.jsonl`, `.xml`, `.yaml`, `.sql`, `.log`, `.ini`, and `.md`. Plain code infers cross-format threads (including `emp_ref ↔ uid`, `ip ↔ ip`, and public services ↔ internal `services.yaml`), flags `$225.00/mo` (`$2,700.00/yr`) excess seats + 2 unreturned devices hitting VPN logs + 1 stale offboarded contact + 1 unowned public service (`legacy-portal`) on the public webpage, and honors 1 contractor exception confirmed in email & Markdown.
2. **[`app/examples/renewal-seat-leak/`](app/examples/renewal-seat-leak/)**: Two-file CSV reconciliation flagging 6 excess seats = `$270.00/mo` (`$3,240.00/yr`) with row citations.
3. **[`app/examples/itsm-inventory-drift/`](app/examples/itsm-inventory-drift/)**: Read-only drift check between offboarding tickets and assigned hardware without touching either system of record.

4. **[`app/examples/connector-snapshots/`](app/examples/connector-snapshots/)** *(Modular Read-Only Connector Contract `v0.7.0`)*: Hash-verified `cg-connector-snapshot.v1` JSON bundle (`itsm-cmdb-readonly.cg-snapshot.json`) mixing structured `rows` and UTF-8 `text` items to flag `2` offboarded assets still billed Active (`$120.00/mo`) with zero external SDKs.

---

## Run the Integrity & Security Suite (~2 Seconds)

Requires Python 3.9+ and Node 18+ (zero external packages):

```sh
python3 app/verify.py      # Linux / macOS
python app/verify.py       # Windows
```

Verifies syntax across all `app/*.mjs` and `app/ui.html`; zero external UI URLs in `index.html`, `app/ui.html`, `--save-view`, `--save-map`, and `app/common-ground-portable.html`; `59/59` server/core/UI/security/math/scale checks (including `v0.7.0` `cg-connector.v1` modular read-only connector contract, `snapshot-bundle` SHA-256 verification, symlink/dot/localDir guards, roster RBAC & custom registry adapters); and `26/26` stdio + Streamable HTTP MCP checks (including `cg_list_connectors`, `cg://connectors`, `--grant-bundle`, `--connectors`, ANSI/bidi/fake-fence sanitization, and zero local path leakage).

---

### Mounted SMB Shares & Synced OneDrive / SharePoint Folders

Common Ground connects to team file shares and Teams / OneDrive / SharePoint libraries through your OS's native mount or sync client — **zero OAuth app registration and zero SMB credentials stored in Common Ground**:

- **Mounted SMB shares (macOS / Windows):** Connect in Finder (`Cmd+K` → `smb://fileserver.example.invalid/team-share`) or map a network drive in Windows Explorer. Grant the mounted subfolder read-only via **Files → + Folder / Share** or `node app/mcp.mjs --grant /Volumes/team-share/pilot --label "Team Pilot"`. If the share is unmounted on launch, Common Ground reports an explicit offline reconnect notice instead of silently returning 0 files.
- **OneDrive / SharePoint / Teams synced folders:** Use Microsoft's native sync client (**Sync** or **Add shortcut to OneDrive**) and choose **Always Keep on This Device** on the pilot subfolder, then grant that local folder (e.g., `~/Library/CloudStorage/OneDrive-ExampleOrg/Pilot`). Common Ground auto-detects file updates via its workspace fingerprint and safely skips cloud-only placeholder stubs without triggering surprise background downloads.

### Standalone App Window (`Cmd+Tab` on macOS · `Alt+Tab` on Windows)

`Start Common Ground.command` (macOS) and `Start Common Ground.bat` (Windows) launch with `--open --app` by default, opening Common Ground in a dedicated chromeless standalone app window (using Microsoft Edge, Chrome, Brave, or Chromium with an isolated local profile under `~/.common-ground/local/app-window-profile`) so you can **`Cmd+Tab`** (macOS) or **`Alt+Tab`** (Windows) straight to Common Ground without hunting through browser tabs. If no Chromium browser is installed, it falls back automatically to your default browser (and serves `/manifest.webmanifest` + `/icon.svg` for macOS Safari **File → Add to Dock**). Pass `--browser` or `CG_APP_WINDOW=0` if you prefer a regular browser tab.

---

## Architecture, Security & Wire Spec

- **Architecture & Solo → SMB → VM Storage Split:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- **2-Person & Small-Team Deployment Guide (SMB, Invite Tokens, Reverse-Proxy SSO):** [`docs/TEAM_DEPLOY.md`](docs/TEAM_DEPLOY.md)
- **Security Policy & Threat Model:** [`docs/SECURITY.md`](docs/SECURITY.md)
- **Contributing & Scope Policy:** [`docs/CONTRIBUTING.md`](docs/CONTRIBUTING.md)
- **Wire Protocol Specs (`RFC-0001`, `RFC-0002` & `RFC-0003`):** [`docs/spec/README.md`](docs/spec/README.md) *(Wire protocol IDs such as `grove-packet.v1` intentionally retain their `grove-*` lineage for byte-for-byte conformance with the CC0 public-domain RFC specs; modular read-only connectors use `cg-connector.v1` / `cg-connector-snapshot.v1`.)*

## Licensing

Code is licensed under [`Apache-2.0`](LICENSE). Protocol specifications in [`docs/spec/`](docs/spec/) are dedicated to the public domain (`CC0-1.0`) alongside the patent non-assertion promise in [`docs/PATENTS.md`](docs/PATENTS.md). All sample fixtures are 100% synthetic (`example.invalid`, `TEST-NET` IPs).
