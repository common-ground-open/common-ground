# Protocol Specifications (`RFC-0001`, `RFC-0002` & `RFC-0003`)

Common Ground emits standard, offline-verifiable decision receipts conforming to **`RFC-0001: grove-packet.v1` Draft 0.2** (`Ed25519` + `RFC 8785` JCS + salted `_sd` selective disclosure), deterministic CSV intake concepts from **`RFC-0002`**, and the modular read-only connector contract in **`RFC-0003`**.

- [`RFC-0001-grove-packet-v1.md`](RFC-0001-grove-packet-v1.md) — Portable signed decision packet envelope (`CC0-1.0` + [`PATENTS.md`](../PATENTS.md))
- [`RFC-0002-grove-intake-profiles.md`](RFC-0002-grove-intake-profiles.md) — Deterministic CSV intake profile draft (`CC0-1.0`)
- [`RFC-0003-connector-contract.md`](RFC-0003-connector-contract.md) — Modular read-only connector manifest & snapshot bundle contract (`cg-connector.v1` / `cg-connector-snapshot.v1`, `CC0-1.0`)

*(Looking for the full multi-version `v1.0`–`v1.2` cross-runtime conformance vector archive? See the archived [`common-ground-open/the-forest`](https://github.com/common-ground-open/the-forest) specification archive — every receipt signed by Common Ground verifies byte-for-byte against its `v1.1` Python and Node `gp_cli` verifiers.)*
