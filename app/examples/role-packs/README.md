# Common Ground — Synthetic Role Packs (100% Synthetic)

Six ready-to-drop synthetic workspaces covering real workplace personas — zero real personal, employer, or customer data (`example.invalid`, RFC 5737 `TEST-NET` IPs).

Use them in **1 click** from the Common Ground Landing screen (**Load Role Sample ▾**), or copy any pack folder into `drop-files-here/`.

## Packs & Ground-Truth Answer Keys

### 1. `budget-office/` — Budget Office & FinOps
- **Key traps:** `fy26-department-budget.xlsx` has a title banner, an accounting negative `($4,250.00)`, and a `Grand Total` row (excluded from sums); `vendor-billing-q3.csv` has a duplicate invoice (`INV-9004` for `elm@example.invalid`), an offboarded seat (`cedar@example.invalid`), an approved contractor exception (`rowan@example.invalid` documented in `procurement-approval.eml`), and a `Total:` row; `eu-vendor-quote.csv` uses European decimals (`€1.234,56` + `€2.000,00` = `3,234.56`, excluding `Subtotal`).
- **Expected lens:** `Spend & Renewals`.

### 2. `helpdesk-itsm/` — Helpdesk & ITSM Manager
- **Key traps:** `itsm-ticket-queue.csv` has **260 rows** (past the 200-row table preview cap); `workstation-inventory.xlsx` is a **10-column workbook** whose columns 9 (`OS Version`) and 10 (`Action`) hold real provisional dispositions on every row (regression test for `G2` evidence truncation); `vpn-auth.log` catches post-offboarding VPN login for `cedar@example.invalid` on `AST-4001`.
- **Expected lens:** `Access & Offboarding` or `Assets & CMDB Drift`.

### 3. `devops-infra/` — DevOps & Infrastructure
- **Key traps:** `cloud-spend-monthly.csv` flags `$156.50/mo` of unattached `legacy-metrics` volumes (`vol-orph-44`, `vol-orph-45`) + `$185.00/mo` idle dev VM (`vm-dev-09`); IP `203.0.113.19` & `203.0.113.25` link `services-registry.yaml` ↔ `monitoring-alerts.log`; `deploy-pipeline.jsonc` tests non-monetary `serverPort: 8443`.

### 4. `web-app-dev/` — Web & App Development
- **Key traps:** `public-team-directory.html` lists stale offboarded contact `cedar@example.invalid` and unowned `legacy-portal`; `lighthouse-audit.csv` + `app-errors.log` flag `/legacy-portal` (500 errors, LCP 6190ms) and `/events` (502 errors); `dependency-licenses.tsv` flags `old-xml-helper` (`GPL-3.0`).

### 5. `ba-team/` — Business Analysis & Delivery
- **Key traps:** `uat-defects.csv` has 1 Blocker (`DEF-502` on `REQ-103`) and 1 High (`DEF-501` on `REQ-102`) gating R1 sign-off (`stakeholder-signoff.eml`); `vendor-rfp-scores.csv` compares 3 vendors against the `$50,000.00` budget cap in `project-charter-brief.pdf` (`Pinecone Cloud` at `$48,000.00` fits).

### 6. `messy-chaos/` — "Everything Drawer" Trust Stress Pack
- **Key traps:** `training-certificate.pdf` contains a stray `$250.00` mention (must classify as `document`, NOT `billing`, verifying `F1`); `room-capacity.csv` has `Enrollment Cap`, `Capability`, and `ServerPort` (0 columns should be mislabeled as `$` money, verifying `F3`); `blank-notes.docx` has 0 tabular rows.
