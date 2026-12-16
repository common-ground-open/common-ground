#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * Common Ground — 3-Second Zero-Config Interactive Walkthrough (`node app/demo.mjs`)
 *
 * Runs both synthetic demo packs in an isolated temp workspace (leaves your real ~/.common-ground
 * untouched), proving:
 *   1. Renewal Seat Leak: plain-code integer-cents cost math ($270/mo = $3,240/yr, 0 AI calls)
 *   2. ITSM vs. Inventory Drift: catches disagreements without touching either system of record
 *   3. Human-Only Signing Fence: AI stages proposal (0 signed receipts) -> human signs locally
 *   4. 1-Byte Tamper Catch: flipping 1 byte in the receipt triggers immediate E_ID failure
 *
 * Optional: pass `--save-view <out.html>` to also write the self-contained interactive HTML view.
 */

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createWorkspaceStore,
  reconcileCsvPair,
  loadFolderFiles,
  deconstructFolder,
  stageDecisionProposal,
  verifyAllMemberReceipts
} from './core.mjs';
import { renderReconcileViewHtml, renderDeconstructionViewHtml } from './view.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const MCP_PATH = path.join(__dirname, 'mcp.mjs');

let saveViewPath = null;
let saveMapPath = null;
for (let i = 2; i < process.argv.length; i++) {
  if (process.argv[i] === '--save-view' && process.argv[i + 1]) {
    saveViewPath = path.resolve(process.argv[++i]);
  } else if (process.argv[i] === '--save-map' && process.argv[i + 1]) {
    saveMapPath = path.resolve(process.argv[++i]);
  }
}

const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-demo-'));
const sharedDir = path.join(tmpBase, 'shared-data');
const localDir = path.join(tmpBase, 'local-secrets');

try {
  const store = createWorkspaceStore(sharedDir, localDir);
  const localKey = store.ensureDeviceKey();
  store.ensureWorkspace(localKey);

  console.log('\n==============================================================');
  console.log('  COMMON GROUND — Plain-Code Deconstruction & Signed Receipt Demo');
  console.log('==============================================================\n');

  // Act 0: Multi-Format Subfolder Deconstruction (13 Architectures · 11 Folders)
  const multiDir = path.join(__dirname, 'examples', 'multi-format-org');
  const multiLoaded = loadFolderFiles(multiDir);
  const deconstructed = deconstructFolder(multiLoaded.files, { rootName: multiLoaded.rootName });
  assert.equal(deconstructed.summary.filesCount, 14);
  assert.equal(deconstructed.summary.formats.length, 13);
  assert.equal(deconstructed.summary.costImpact.annualizedCents, 270000);
  assert.equal(deconstructed.summary.exceptionsCount, 1);
  assert.ok(deconstructed.edges.some(e => e.dimension === 'value_overlap'), 'must infer value-overlap joins across legacy headers');
  assert.ok(deconstructed.findings.some(f => f.kind === 'stale_public_contact' && f.entityKey === 'cedar@example.invalid'), 'must flag stale offboarded contact on public webpage');
  assert.ok(deconstructed.findings.some(f => f.kind === 'unowned_public_service' && f.entityKey === 'legacy-portal'), 'must flag public service with no internal catalog owner');

  console.log('[0/4] Multi-Format Folder Deconstruction (0 AI calls · 13 architectures)');
  console.log(`      Scanned:              ${deconstructed.summary.filesCount} files across ${deconstructed.summary.foldersCount} folders (${deconstructed.summary.formats.join(', ')})`);
  console.log(`      Inferred schema map:  ${deconstructed.summary.linksCount} cross-format threads -> ${deconstructed.summary.entitiesCount} unified entities`);
  console.log(`      Cross-format catches: ${deconstructed.summary.findingsCount} open (${deconstructed.summary.costImpact.monthlyFormatted}/mo = ${deconstructed.summary.costImpact.annualizedFormatted}/yr) · ${deconstructed.summary.exceptionsCount} excused in MD\n`);

  if (saveMapPath) {
    const mapHtml = renderDeconstructionViewHtml(deconstructed, {
      defaultView: 'map',
      skipLanding: false,
      title: 'Common Ground — Portable Deconstruction Interface'
    });
    fs.writeFileSync(saveMapPath, mapHtml, 'utf8');
    console.log(`      Saved portable Deconstruction Interface -> ${saveMapPath}\n`);
  }

  // Act 1: Renewal Seat Leak (Hard Dollar Savings)
  const leakDir = path.join(__dirname, 'examples', 'renewal-seat-leak');
  const leakRecon = reconcileCsvPair(
    { name: 'identity-active.csv', text: fs.readFileSync(path.join(leakDir, 'identity-active.csv'), 'utf8') },
    { name: 'vendor-billing.csv', text: fs.readFileSync(path.join(leakDir, 'vendor-billing.csv'), 'utf8') },
    { keyColumn: 'Account' }
  );
  assert.equal(leakRecon.costImpact.annualizedCents, 324000);

  console.log('[1/4] Renewal Seat Leak (0 AI math · integer cents)');
  console.log(`      Matched active seats: ${leakRecon.exactMatches}`);
  console.log(`      Flagged items:        ${leakRecon.costImpact.flaggedItems} (${leakRecon.fieldMismatches.length} offboarded billed Active, ${leakRecon.onlyInRight.length} ghost seats, ${leakRecon.duplicateKeys.right.length} duplicate line)`);
  console.log(`      Recoverable spend:    ${leakRecon.costImpact.totalPeriodFormatted}/mo (${leakRecon.costImpact.annualizedFormatted}/yr annualized)`);
  console.log(`      Sample citation:      ${leakRecon.onlyInRight[0].key} ${leakRecon.onlyInRight[0].citation}\n`);

  if (saveViewPath) {
    const html = renderReconcileViewHtml(leakRecon, {
      defaultView: 'summary',
      title: 'Renewal Seat Leak — Plain-Code Reconciliation'
    });
    fs.writeFileSync(saveViewPath, html, 'utf8');
    console.log(`      Saved interactive HTML view -> ${saveViewPath}\n`);
  }

  // Act 2: ITSM vs. Inventory Drift (Zero Rip-and-Replace)
  const driftDir = path.join(__dirname, 'examples', 'itsm-inventory-drift');
  const driftRecon = reconcileCsvPair(
    { name: 'itsm-offboarding.csv', text: fs.readFileSync(path.join(driftDir, 'itsm-offboarding.csv'), 'utf8') },
    { name: 'inventory-assigned.csv', text: fs.readFileSync(path.join(driftDir, 'inventory-assigned.csv'), 'utf8') },
    { keyColumn: 'Asset ID' }
  );
  assert.equal(driftRecon.fieldMismatches.length, 3);

  console.log('[2/4] ITSM vs. Inventory Drift (read-only lens · systems untouched)');
  console.log(`      Exact matches:        ${driftRecon.exactMatches}`);
  console.log(`      Field/state drift:    ${driftRecon.fieldMismatches.length} (${driftRecon.fieldMismatches.map(m => m.key).join(', ')})`);
  console.log(`      Orphaned records:     ${driftRecon.onlyInLeft.length} only in ITSM, ${driftRecon.onlyInRight.length} only in Inventory\n`);

  // Act 3: Human-Only Signing Fence
  const prop = stageDecisionProposal(store, {
    question: 'Hold renewal until 6 excess seats ($3,240/yr) are removed?',
    options: { a: 'Renew as-is', b: 'Hold renewal & reclaim 6 seats', c: 'Defer 30 days' },
    recommended: 'b',
    citations: [leakRecon.onlyInRight[0].citation]
  });
  const before = verifyAllMemberReceipts(store);
  assert.equal(before.total, 0);

  console.log('[3/4] Human-Only Signing Fence (AI proposes · Human signs)');
  console.log(`      AI staged proposal:   ${prop.id} (status: ${prop.status})`);
  console.log(`      Signed receipts now:  ${before.total} (AI cannot access local private key)`);

  const env = { ...process.env, CG_DATA_DIR: sharedDir, CG_LOCAL_DIR: localDir };
  const signOut = spawnSync(
    process.execPath,
    [MCP_PATH, '--approve', prop.id, '--choose', 'b', '--rationale', 'Private negotiation note — stays local only'],
    { env, encoding: 'utf8' }
  );
  assert.equal(signOut.status, 0, signOut.stderr);
  const after = verifyAllMemberReceipts(store);
  assert.equal(after.ok, true);
  assert.equal(after.valid, 1);

  const pktPath = path.join(sharedDir, 'members', localKey.memberId, 'receipts', 'seq-000000.json');
  const pktRaw = fs.readFileSync(pktPath, 'utf8');
  assert.ok(!pktRaw.includes('Private negotiation note'));

  console.log(`      Human signed option:  "b" -> ${after.receipts[0].id.slice(0, 32)}…`);
  console.log(`      Withheld rationale:   stays machine-local only (_sd commitment verified)`);
  console.log(`      Team verification:    ${after.valid}/${after.total} valid (Ed25519 + RFC-0001)\n`);

  // Act 4: 1-Byte Tamper Catch
  const tampered = JSON.parse(pktRaw);
  tampered.packet.body.chosen = 'a';
  fs.writeFileSync(pktPath, JSON.stringify(tampered, null, 2) + '\n', 'utf8');
  const vBad = verifyAllMemberReceipts(store);
  assert.equal(vBad.ok, false);
  assert.equal(vBad.receipts[0].code, 'E_ID');

  console.log('[4/4] 1-Byte Tamper Check ("chosen": "b" -> "a")');
  console.log(`      Verification result:  FAILED (${vBad.receipts[0].code}) — tampering caught offline in plain code\n`);

  console.log('Next steps:');
  console.log('  1. Point OpenCode / Claude Desktop at: node app/mcp.mjs (see README.md)');
  console.log('  2. Grant your own exports folder:      node app/mcp.mjs --grant ./app/examples/multi-format-org');
  console.log('  3. Save portable Deconstruction HTML:  node app/demo.mjs --save-map app/common-ground-portable.html\n');
} finally {
  fs.rmSync(tmpBase, { recursive: true, force: true });
}
