# RFC-0003: Modular Read-Only Connector Contract (`cg-connector.v1`)

- **Status:** Draft 0.1 (`2027-01-02`)
- **License:** CC0-1.0 (public domain) + [`docs/PATENTS.md`](../PATENTS.md)
- **Wire / Contract Identifiers:** `cg-connector.v1`, `cg-connector-snapshot.v1`

## 1. Purpose

Common Ground reads spreadsheets, exports, emails, configs, and logs strictly read-only without requiring databases or third-party cloud credentials in its core repository. `RFC-0003` defines a minimal, auditable, strictly read-only connector contract so downstream environments can attach:

1. Built-in adapters (`local-folder` for folders, mounted SMB/NAS shares, and synced cloud-drive directories; `snapshot-bundle` for offline, hash-verified JSON snapshot exports); and
2. Custom programmatic adapters registered in trusted host code via `createConnectorRegistry()`.

No third-party SDKs, OAuth flows, or external network services are required by this contract.

---

## 2. Connector Manifest (`cg-connector.v1`)

Every registered connector adapter exposes a validated `manifest` object:

| Field | Type | Constraint |
|---|---|---|
| `contractVersion` | `string` | MUST equal `"cg-connector.v1"` |
| `kind` | `string` | MUST match `/^[a-z][a-z0-9-]{1,31}$/` |
| `label` | `string` | Non-empty sanitized text, `<= 64` chars |
| `description` | `string` | Sanitized text, `<= 240` chars (optional, defaults `""`) |
| `readOnly` | `boolean` | MUST be strictly `true` (any other value is rejected) |
| `capabilities` | `string[]` | Non-empty array; every entry MUST be in `["list", "read", "status", "fingerprint"]` |
| `network` | `string` | `"none"` (default) or `"https-readonly"` |

Any manifest missing `readOnly: true`, declaring unknown or mutating capabilities (such as `"write"`, `"delete"`, or `"exec"`), or using an invalid `contractVersion` or `kind` MUST be rejected with `E_INVALID_CONNECTOR_MANIFEST` (`status: 400`).

### Required Adapter Methods

Programmatic adapters registered through `createConnectorRegistry()` MUST implement:

- `validateConfig(input, opts)` — validates and normalizes connector config and target path/reference before saving to `CG_LOCAL_DIR/connectors.json`.
- `inspectStatus(connector, opts)` — returns `{ id, label, kind, contractVersion, readOnly, mountType, online, hint, code?, provider?, capturedAt?, itemCount? }`.
- `listItems(connector, query, opts)` — returns read-only item descriptors (`{ sourceId, sourceLabel, connectorKind, rel, name, ext, size, mtime, provenance? }`).
- `readItem(connector, relPath, opts)` — returns `{ sourceId, name, rel, kind, connectorKind, readOnly: true, hash, size, text?, sheets?, tables?, slides?, pdf?, dataUrl?, rawBuf?, provenance? }`.
- `fingerprint(connector, opts)` *(optional)* — returns an array of deterministic fingerprint strings (`src:<id>:...`) used to invalidate workspace caches.

Adapters MUST NOT override the built-in kinds (`local-folder` and `snapshot-bundle`).

---

## 3. Read-Only Snapshot Bundle (`cg-connector-snapshot.v1`)

A snapshot bundle is a single UTF-8 JSON file (recommended suffix `.cg-snapshot.json`) representing a point-in-time read-only export produced by an external tool, scheduled script, or downstream connector.

```json
{
  "contractVersion": "cg-connector-snapshot.v1",
  "readOnly": true,
  "provider": "synthetic-cmdb-export",
  "capturedAt": "2027-01-02T00:00:00Z",
  "snapshotId": "snap-cmdb-20270102",
  "provenance": {
    "environment": "staging",
    "generator": "example-exporter-v1"
  },
  "items": [
    {
      "rel": "inventory/cmdb-endpoints.csv",
      "columns": ["Asset ID", "Owner", "Status", "Monthly Cost", "IP"],
      "rows": [
        {
          "Asset ID": "AST-1001",
          "Owner": "alder@example.invalid",
          "Status": "Active",
          "Monthly Cost": "45.00",
          "IP": "192.0.2.10"
        }
      ],
      "sha256": "sha256:<64-lowercase-hex-chars>"
    },
    {
      "rel": "tickets/offboarding-feed.csv",
      "text": "Asset ID,Owner,Ticket Status\nAST-1001,alder@example.invalid,Closed\n",
      "sha256": "sha256:<64-lowercase-hex-chars>"
    }
  ]
}
```

### Top-Level Fields

| Field | Required | Constraint |
|---|---|---|
| `contractVersion` | Yes | MUST equal `"cg-connector-snapshot.v1"` |
| `readOnly` | Yes | MUST be strictly `true` |
| `provider` | Yes | Non-empty sanitized text, `<= 64` chars |
| `capturedAt` | Yes | ISO-8601 UTC timestamp ending in `Z` (`YYYY-MM-DDTHH:MM:SS(.sss)?Z`) |
| `snapshotId` | No | Matches `/^[a-zA-Z0-9._-]{1,64}$/` |
| `provenance` | No | Shallow object (`<= 8` keys matching `/^[a-zA-Z0-9_-]{1,32}$/`; string values sanitized and capped at `160` chars; finite numbers and booleans allowed; prototype keys ignored) |
| `items` | Yes | Array of item objects |

### Item Fields

Each item MUST have:

- `rel`: relative POSIX-style path (`1..180` chars), normalized with `/`, no `..`, no leading `/` or `\`, no `:`, no control/bidi/zero-width characters, no hidden/dot or `~$` segments, and no case-insensitive duplicates across the bundle.
- Extension in the allowed read-only set: `.csv`, `.tsv`, `.json`, `.jsonl`, `.ndjson`, `.md`, `.txt`, `.yaml`, `.yml`, `.xml`, `.ini`, `.log`, `.eml`, `.html`, `.htm`, `.sql` (sensitive key/cert extensions such as `.p12`, `.pfx`, `.pem`, `.key`, `.jks`, `.keystore`, `.kdbx`, `.ppk` are always refused).
- Exactly one payload form:
  - `text`: UTF-8 string; or
  - `rows`: array of plain objects (optional `columns` string array) deterministically materialized into RFC 4180 `.csv`, `.tsv`, `.json`, or `.jsonl`/`.ndjson`.
- Optional `sha256`: MUST match `/^sha256:[a-f0-9]{64}$/`.
  - For `text` items, MUST strictly equal the SHA-256 of the UTF-8 bytes of `text`.
  - For `rows` items, MUST match either the SHA-256 of the materialized UTF-8 text bytes OR the SHA-256 of `jcs(rows)` (RFC 8785 canonical JSON).
  - Any mismatch fails closed with `E_CONNECTOR_HASH_MISMATCH` (`status: 422`).
- Optional `mtime`: ISO-8601 UTC string (defaults to `capturedAt`).
- Optional `provenance`: shallow sanitized record matching the top-level rules.

### Hard Limits

| Limit | Default / Cap |
|---|---|
| Bundle file size | `15 MB` (`15 * 1024 * 1024` bytes) |
| Materialized single item size | `5 MB` (`5 * 1024 * 1024` bytes) |
| Cumulative materialized bundle size | `50 MB` (`50 * 1024 * 1024` bytes) |
| Items per bundle | `500` default, `2,000` hard cap |
| Rows per tabular `rows` item | `25,000` |

---

## 4. Security & Trust Boundaries

1. **Machine-local registrations only:** Granted connector records live strictly in `CG_LOCAL_DIR/connectors.json` (`0600`). Connector paths or definitions MUST NOT be loaded or trusted from shared `CG_DATA_DIR`.
2. **Zero dynamic code loading from shared folders:** The runtime MUST NOT `import()`, `require()`, `eval()`, or execute adapter code discovered inside `CG_DATA_DIR`, drop folders, or connector payloads. Custom adapters are registered exclusively by trusted host code via `createConnectorRegistry()`.
3. **Path, symlink, and secrets protection:** Every `snapshot-bundle` path is checked on every call via `lstat` (rejecting symlinks/junctions with `E_UNSAFE_CONNECTOR_PATH`), `realpath`, `.json` extension validation, hidden/dot-segment rejection, filesystem-root and home-directory-or-parent refusal, and `localDir` path + file-identity (`dev` + `ino`) refusal.
4. **Founder-signed roster RBAC:** Per-member connector visibility is enforced strictly through `allowedConnectorsForMember()` backed by the founder-signed, versioned `members/roster.json`. Non-admin API responses and MCP outputs never expose local host filesystem paths.
5. **Human-only granting & untrusted fencing:** MCP tools and LLMs cannot grant, modify, or revoke connectors. All connector labels, providers, provenance fields, hints, filenames, and payloads are treated as untrusted data: ANSI/control/bidi/zero-width characters are stripped, and MCP/LLM text bodies are wrapped in per-request random-nonce `[BEGIN UNTRUSTED ...]` fences.
6. **Defense-in-depth at the registry boundary:** Even for custom programmatic adapters, the registry re-validates `relPath`, rejects hidden/unsafe paths and sensitive key extensions, enforces the 5 MB per-item read cap, verifies/computes SHA-256 content hashes over the actual returned bytes, strips host `path` fields from status responses, and surfaces `E_CONNECTOR_HASH_MISMATCH` errors rather than silently dropping tampered bundles.
