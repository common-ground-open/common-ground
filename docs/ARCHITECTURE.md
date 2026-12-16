# Common Ground — Architecture, Storage & Swappable Host Design

> **Design goal:** Start solo in 60 seconds inside OpenCode, Claude Desktop, Open WebUI, or the built-in local web UI — and scale to a team on a shared SMB/NAS file server or internal VM with zero database migration and zero external dependencies.

## 1. Swappable Host Architecture (`app/core.mjs`)

- **`app/core.mjs`** holds the zero-dependency core: split storage, `realpath`-jailed read-only sources, deterministic row-level CSV reconciliation, integer-cents cost math, `secret-lint` text guards, and `RFC-0001` Ed25519 receipt signing & verification.
- **`app/view.mjs`** renders plain-code reconciliation results into self-contained, strict-CSP (`connect-src 'none'`, zero external URLs) interactive HTML views (**Summary / Table / Cards**).
- **`app/mcp.mjs`** exposes `core.mjs` + `view.mjs` over standard MCP (`stdio` for OpenCode / Claude Desktop / Cherry Studio; `--http` Streamable HTTP for Open WebUI) plus terminal setup/approval commands (`--whoami`, `--grant`, `--enroll`, `--proposals`, `--approve`).
- **`app/demo.mjs`** runs an isolated 3-second zero-config walkthrough of both synthetic demo packs, human-only signing, and 1-byte tamper detection.
- **`app/server.mjs` + `app/ui.html`** exposes the exact same `core.mjs` as a minimal zero-Docker local web workspace.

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
└── sources/
    └── connectors.json               # Registered read-only shared folder sources
```

### Machine-Local Private Directory (`~/.common-ground/local/` — NEVER Shared)
```text
~/.common-ground/local/
├── device-key.json                   # This machine's PRIVATE Ed25519 signing key (0600)
├── compute.json                      # Ollama/LM Studio URLs + optional API keys (0600, masked to UI)
└── disclosures.json                  # Withheld _sd rationales for receipts signed by this machine (0600)
```

Because `device-key.json`, `compute.json`, and `disclosures.json` never enter `CG_DATA_DIR`, placing `CG_DATA_DIR` on a shared file server never exposes any member's private signing key, API keys, or withheld rationales.

## 3. Solo → File Share → Internal VM Growth Path

1. **Solo (Day 1):** Connect `node app/mcp.mjs` to OpenCode / Claude Desktop (or run `node app/server.mjs`). Auto-enrolls this device as the founding member (`role: "founder"`).
2. **Small Team (File Server / SMB):** Point each member's `CG_DATA_DIR` at the same shared folder. Per-member `receipts/` folders and per-thread JSON files avoid SQLite-over-SMB lock corruption; OS/AD ACLs protect raw export folders.

## 4. Wire Protocol Lineage
- Signed receipt envelopes (`grove-packet.v1`) and intake schemas (`grove-intake.v1`) intentionally retain their `grove-*` wire identifiers for byte-for-byte conformance with the CC0 public-domain specifications in `docs/spec/`.
3. **Department / Enterprise (Internal VM):** Run `node app/mcp.mjs --http` (for Open WebUI) or `node app/server.mjs` behind an internal HTTPS + SSO reverse proxy pointing at the exact same `CG_DATA_DIR`, enforcing per-member read-only source access with zero data migration.
