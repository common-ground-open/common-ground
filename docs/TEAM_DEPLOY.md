# Common Ground — Small-Team & Tiny-VM Deployment Guide (`v0.5.0`)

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
2. Issue a named invite token for each teammate (tokens are stored SHA-256 hashed in `CG_LOCAL_DIR/team-users.json` with `0600` permissions — zero password database):
   ```sh
   node app/server.mjs --add-user "Finance Lead"
   node app/server.mjs --add-user "IT Admin" --admin
   node app/server.mjs --list-users
   node app/server.mjs --revoke-user finance-lead
   ```
3. Run Common Ground bound strictly to loopback (`127.0.0.1:4174`) behind your reverse proxy (Caddy / Nginx / IIS) handling TLS:
   ```sh
   CG_ALLOWED_HOSTS="cg.internal.example" \
   CG_DROP_DIR="/mnt/team-share/corpus" \
   node app/server.mjs
   ```
4. Send each teammate their one-time link: `https://cg.internal.example/deconstruct#cg_token=<their-token>`.
   - **Per-user isolation:** Each user gets their own private chat session (`CG_LOCAL_DIR/sessions/<userId>.json`), Home layout/pins (`CG_LOCAL_DIR/prefs/<userId>.json`), and lens preference.
   - **Least privilege:** Non-admin `member` accounts can explore, filter/export tables, chat, save attributed drafts to `outputs/`, and share attributed team decisions — but **cannot** view/change proxy API keys, grant host folders, or run server-side OS folder actions.

---

## Option 3: Tiny VM Behind Reverse-Proxy SSO (`Remote-User` / `X-Forwarded-User`)

If your reverse proxy (Caddy + Authelia, Nginx + OAuth2 Proxy, or IIS Windows Auth) already authenticates users before forwarding to `127.0.0.1:4174`:

```sh
CG_TRUST_PROXY_HEADER="X-Forwarded-User" \
CG_ADMIN_USERS="alder@example.invalid" \
CG_ALLOWED_HOSTS="cg.internal.example" \
node app/server.mjs
```

**Security invariant:** Common Ground **only** trusts `CG_TRUST_PROXY_HEADER` when the incoming TCP socket is strictly loopback (`127.0.0.1` / `::1`), and still derives a per-user HMAC `X-CG-Token` for every API call to preserve CSRF protection. Never expose port `4174` directly on `0.0.0.0` when `CG_TRUST_PROXY_HEADER` is enabled.
