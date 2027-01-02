# Synthetic Read-Only Snapshot Bundle Example (`cg-connector-snapshot.v1`)

This folder contains a 100% synthetic read-only connector snapshot bundle conforming to [`docs/spec/RFC-0003-connector-contract.md`](../../../docs/spec/RFC-0003-connector-contract.md).

- **`itsm-cmdb-readonly.cg-snapshot.json`** — Demonstrates both payload forms in a single bundle:
  - `inventory/cmdb-endpoints.csv` using structured `rows` + `columns` with a verified `sha256` hash over canonical JSON (`jcs(rows)`).
  - `tickets/offboarding-feed.csv` using raw UTF-8 `text` with a verified `sha256` hash over UTF-8 bytes.
  - Flags `2` offboarded assets still marked `Active` (`AST-1003`, `AST-1004` = `$120.00/mo` in plain-code CSV reconciliation).

## Usage

Connect it via CLI:
```sh
node app/mcp.mjs --grant-bundle app/examples/connector-snapshots/itsm-cmdb-readonly.cg-snapshot.json --label "CMDB Snapshot"
node app/mcp.mjs --connectors
```

Or connect it inside the local web workspace (`/deconstruct` → **Files** → **+ Folder / Share** → choose **`Snapshot Bundle (.json)`**).

## One-Way Boundary
Downstream environments may write small exporters that emit `cg-connector-snapshot.v1` JSON bundles (with `readOnly: true` and `sha256` item hashes) from internal tools — without adding third-party SDKs, OAuth credentials, or employer-specific code to Common Ground.
