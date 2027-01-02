# Common Ground — Small-Team & Tiny-VM Deployment Guide (`v0.5.x`)

Common Ground has **zero external dependencies**, **no database**, and a **< 2 MB** code footprint. Two teammates (or a small department) can collaborate in three ways — pick the lightest option that fits how your teammates prefer to connect.

---

## Option 1: Zero-VM Shared Folder (SMB / NAS)

Best when both teammates are comfortable launching Common Ground locally on their own machines:

1. Mount the shared drive via macOS Finder (`Cmd+K` → `smb://fileserver.example.invalid/team-share`) or Windows Explorer.
2. Create two subfolders on the share:
   - `corpus/` — read-only source spreadsheets/documents
   - `shared-data/` — tiny immutable JSON decision overlays & receipts (kilobytes; **zero private keys or API keys ever enter this folder**)
3. Launch on each laptop:
   ```sh
   CG_DATA_DIR="/Volumes/team-share/pilot/shared-data" node app/server.mjs --open --app
   ```
4. Connect `corpus/` once per machine via **Files → + Folder / Share**. Each person keeps their own chat history, Home pins, model preference, and keys locally in `~/.common-ground/local/`.

---

## Option 2: Tiny Low-Storage VM + Named Invite Tokens (Zero Install for Teammates)

Best when a colleague just wants to click an HTTPS link in Chrome or Edge without installing Node:

1. Mount your existing network file share read-only on the VM (e.g., `/mnt/team-share/corpus`), so the VM stores only the app (< 2 MB) plus tiny per-user session/pref JSON files.
2. Issue a named invite token for each teammate — either directly from the web UI (**Settings ⚙ → Team access → Invite / Manage**, visible to admins only) or via CLI (tokens are stored SHA-256 hashed in `CG_LOCAL_DIR/team-users.json` with `0600` permissions — zero password database):
   ```sh
   node app/server.mjs --add-user "Finance Lead"
   node app/server.mjs --add-user "IT Admin" --admin
   node app/server.mjs --list-users
   node app/server.mjs --revoke-user inv-finance-lead
   ```
3. Run Common Ground bound strictly to loopback (`127.0.0.1:4174`) behind your reverse proxy (Caddy / Nginx / IIS) handling TLS:
   ```sh
   CG_ALLOWED_HOSTS="cg.internal.example" \
   CG_DROP_DIR="/mnt/team-share/corpus" \
   node app/server.mjs
   ```
   *(Pass `X-Forwarded-Proto: https` from your TLS proxy so `cg_sid` cookies carry the `Secure` attribute. Note: `CG_ALLOWED_HOSTS` trusts `https://` origins by default; if you test over plain HTTP, pass `CG_ALLOWED_ORIGINS` explicitly.)*
4. Send each teammate their one-time link: `https://cg.internal.example/deconstruct#cg_token=<their-token>`.
   - **Per-user isolation:** Each user gets their own private chat session (`CG_LOCAL_DIR/sessions/<userId>.json`), Home layout/pins (`CG_LOCAL_DIR/prefs/<userId>.json`), and lens preference. Invite tokens stay in `HttpOnly` cookies and are never embedded verbatim in HTML pages.
   - **Least privilege:** Non-admin `member` accounts can explore, filter/export tables, chat, run Team Playbooks, inspect Change Digests, save attributed drafts to `outputs/`, and share attributed team decisions — but **cannot** view/change proxy API keys, grant host folders, create/delete shared Team Playbooks, overwrite/switch shared Baseline Snapshots, read legacy admin endpoints, or run server-side OS folder actions. Ed25519 signing with the host device key stays strictly restricted to local-owner sessions.

---

## Option 3: Tiny VM Behind Reverse-Proxy SSO (`Remote-User` / `X-Forwarded-User`)

If your reverse proxy (Caddy + Authelia, Nginx + OAuth2 Proxy, or IIS Windows Auth) already authenticates users before forwarding to `127.0.0.1:4174`:

```sh
CG_TRUST_PROXY_HEADER="X-Forwarded-User" \
CG_ADMIN_USERS="alder@example.invalid" \
CG_ALLOWED_HOSTS="cg.internal.example" \
node app/server.mjs
```

**Critical reverse-proxy rule:** Your reverse proxy **must** strip or unconditionally overwrite any client-supplied `X-Forwarded-User` / `Remote-User` header on **every** route before forwarding (e.g., Nginx `proxy_set_header X-Forwarded-User $remote_user;` or Caddy `header_up X-Forwarded-User {http.auth.user.id}` — never pass through untrusted client headers). Common Ground refuses to start if `CG_TRUST_PROXY_HEADER` is paired with a non-loopback bind host, **only** trusts the header from loopback TCP sockets (`127.0.0.1` / `::1`), matches `CG_ADMIN_USERS` strictly against exact normalized identity strings, and derives a collision-free per-user HMAC `X-CG-Token` for every API call.

---

## Shared Team Surface vs. Machine-Local Storage (`v0.5.0–v0.6.1`)

| Surface | Location | Who Writes | Notes |
|---|---|---|---|
| **Team Decisions** | `CG_DATA_DIR/overlays/<actorId>/<fp>.json` | Any authenticated member | Immutable per-actor files; source-hash verified (`stale` on file edit, `split` on conflicting votes) |
| **Shared Rooms** | `CG_DATA_DIR/rooms/<room-id>/` | Any authenticated member (`rename` / `pin_files` / `archive` / `redact_meta`: admin or creator; `redact`: admin or author) | Immutable `room.json` + append-only `events/*.json`; SSE on Tiny VM, 4s polling with 60s lookback on SMB/OneDrive; explicit `@cg` / **Ask AI** with `clientRequestId` idempotency; source-hash staleness badges; multi-author untrusted fencing. Local-owner / SMB events are Ed25519-signed and verified against the founder-signed roster; Tiny VM invite-token/SSO events stay `Unsigned`. |
| **Team Playbooks** | `CG_DATA_DIR/playbooks/pb-*.json` | Admins (`POST /api/playbooks`) | Declarative plain-code checklists readable & runnable by all members; badged `Shared (unsigned)` in UI; prompts stage into Chat for human review |
| **Baseline Snapshots** | `CG_LOCAL_DIR/snapshots/*.json` | Admins (`POST /api/snapshots/baseline` or `--set-baseline`) | Workspace-scoped, PII-redacted (zero raw rows/summaries, masked emails); automatically purged on `POST /api/sources/revoke` |
| **Sessions, Prefs & Keys** | `CG_LOCAL_DIR/` (`0600`) | Server host only | Private Ed25519 key, LLM proxy keys, invite token hashes (`team-users.json`), per-user chat sessions, Home layouts, and `roomReadCursors` — **never** enter `CG_DATA_DIR` |

**Trust & storage notes (Shared Rooms, v0.6.1)**
- **Signed local/SMB vs. unsigned Tiny VM events.** Events written by a local-owner session (`authMode === 'local-token'`, including SMB/OneDrive folder users) are signed with that device's Ed25519 key and verified against the founder-signed `members/roster.json`: **`✓ Signed`** (valid signature, trusted roster member; displays the roster name), **`Signer not verified`** (valid signature, but signer is pending approval, replaced, or roster is unavailable), **`⚠ Invalid sig`** (altered or spoofed event — ignored for room state changes), or **`Unsigned`**. Events written by Tiny VM invite-token or reverse-proxy SSO members are intentionally left `Unsigned` (never signed with the host device key). Unsigned events can still be forged by anyone with write access to `CG_DATA_DIR/rooms/`.
- **Redaction hides text from APIs and AI, not append-only disk history.** Redaction covers messages, share cards, AI replies, renames, pin updates, status-event notes (`archive`, `reopen`, `redact`, `redact_meta`), and original room `title` and `topic` (via `redact_meta`). New rooms use random IDs that never contain the title; rooms created before `v0.6.1` keep title-based IDs, so redacting the title does not remove it from the ID. Original immutable files stay on disk until an admin deletes the room's folder under `CG_DATA_DIR/rooms/`. Synced copies and backups may still hold earlier files.
- **Idempotent Ask AI retries.** `POST /api/rooms/:id/ask` accepts a `clientRequestId` (sent automatically by the web UI) to deduplicate both concurrent in-flight requests and post-completion retries so retries do not double-post when a connection drops. Reusing the same `clientRequestId` with a different question returns `409`.

**Known limits (v0.6.1)**
- **Signature stripping (RS-9).** Someone with write access to `CG_DATA_DIR/rooms/` can strip a signature and edit the text. The event then shows `Unsigned`.
- **Large signed rooms first-read cost (RS-10).** The first read of a very large signed room is slow (about 1 second per 5,000 signed messages to verify Ed25519 signatures). The web server caches verified signatures after the first read, while MCP pays this on every call.
- **Email triage limits (RS-11).** `.eml` triage can miss unusual wording, and can flag harmless lines such as `"You do not need to restart."` for manual review.

### Upgrading a Shared Workspace
When upgrading an existing shared folder from v0.5.4, **the founder must upgrade first** so the workspace publishes a versioned signed `members/roster.json`. Devices that upgrade before the founder see `E_ROSTER_UNVERSIONED` and refuse to trust the legacy unversioned roster until the founder upgrades. Previously enrolled teammates move to **pending re-approval** (preserving their previous non-founder role and `allowedSources`) until the founder checks each member's short key fingerprint with that person and re-approves them via the UI banner or `node app/mcp.mjs --enroll --id <member-id> --pubkey ed25519:...`.

### Scheduled / CLI Change Checks & Read-Only Snapshot Bundles (Optional)
Admins can checkpoint diffs or attach hash-verified `cg-connector-snapshot.v1` bundles exported by internal read-only connectors (zero plugin code in `CG_DATA_DIR`, zero third-party SDKs required in Common Ground):
```sh
node app/mcp.mjs --set-baseline --label "Weekly Review"
node app/mcp.mjs --change-digest
node app/mcp.mjs --grant-bundle /path/to/export.cg-snapshot.json --label "CMDB Snapshot"
node app/mcp.mjs --connectors
```
See [`docs/spec/RFC-0003-connector-contract.md`](spec/RFC-0003-connector-contract.md) for the `cg-connector.v1` manifest and `cg-connector-snapshot.v1` bundle schema.
