#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * Deterministic zero-dependency generator for Common Ground's 6 Synthetic Role Packs.
 * All names, emails (example.invalid), IPs (RFC 5737 TEST-NET), and figures are 100% synthetic.
 */

import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUT_ROOT = path.join(__dirname, 'role-packs');

/* ---------- Minimal Zero-Dep ZIP Writer (for real .xlsx, .docx, .pptx) ---------- */
const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  CRC_TABLE[i] = c >>> 0;
}
function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function makeZip(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const { name, data } of entries) {
    const nameBuf = Buffer.from(name, 'utf8');
    const rawBuf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
    const compBuf = zlib.deflateRawSync(rawBuf);
    const crc = crc32(rawBuf);

    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(0, 6);
    lh.writeUInt16LE(8, 8);
    lh.writeUInt16LE(0, 10);
    lh.writeUInt16LE(0x5421, 12);
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(compBuf.length, 18);
    lh.writeUInt32LE(rawBuf.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    lh.writeUInt16LE(0, 28);
    locals.push(lh, nameBuf, compBuf);

    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4);
    ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(0, 8);
    ch.writeUInt16LE(8, 10);
    ch.writeUInt16LE(0, 12);
    ch.writeUInt16LE(0x5421, 14);
    ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(compBuf.length, 20);
    ch.writeUInt32LE(rawBuf.length, 24);
    ch.writeUInt16LE(nameBuf.length, 28);
    ch.writeUInt16LE(0, 30);
    ch.writeUInt16LE(0, 32);
    ch.writeUInt16LE(0, 34);
    ch.writeUInt16LE(0, 36);
    ch.writeUInt32LE(0, 38);
    ch.writeUInt32LE(offset, 42);
    centrals.push(ch, nameBuf);

    offset += lh.length + nameBuf.length + compBuf.length;
  }
  const cdBuf = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);
  return Buffer.concat([...locals, cdBuf, eocd]);
}

const xmlEsc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;' }[c]));
function colLetter(idx) {
  let n = idx + 1;
  let s = '';
  while (n > 0) {
    const rem = (n - 1) % 26;
    s = String.fromCharCode(65 + rem) + s;
    n = Math.floor((n - 1) / 26);
  }
  return s;
}

function buildXlsx(sheets) {
  const entries = [
    {
      name: '[Content_Types].xml',
      data: '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
        '<Default Extension="xml" ContentType="application/xml"/>' +
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>' +
        sheets.map((_, i) => `<Override PartName="/xl/worksheets/sheet${i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`).join('') +
        '</Types>'
    },
    {
      name: '_rels/.rels',
      data: '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>' +
        '</Relationships>'
    },
    {
      name: 'xl/workbook.xml',
      data: '<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>' +
        sheets.map((sh, i) => `<sheet name="${xmlEsc(sh.name)}" sheetId="${i + 1}" r:id="rId${i + 1}"/>`).join('') +
        '</sheets></workbook>'
    },
    {
      name: 'xl/_rels/workbook.xml.rels',
      data: '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
        sheets.map((_, i) => `<Relationship Id="rId${i + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet${i + 1}.xml"/>`).join('') +
        '</Relationships>'
    }
  ];
  sheets.forEach((sh, si) => {
    const rowsXml = sh.rows.map((row, ri) => {
      const cells = row.map((val, ci) => {
        const ref = `${colLetter(ci)}${ri + 1}`;
        if (val === '' || val == null) return '';
        return `<c r="${ref}" t="inlineStr"><is><t>${xmlEsc(val)}</t></is></c>`;
      }).join('');
      return `<row r="${ri + 1}">${cells}</row>`;
    }).join('');
    entries.push({
      name: `xl/worksheets/sheet${si + 1}.xml`,
      data: `<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>${rowsXml}</sheetData></worksheet>`
    });
  });
  return makeZip(entries);
}

function buildDocx(paragraphs) {
  const body = paragraphs.map(p => `<w:p><w:r><w:t>${xmlEsc(p)}</w:t></w:r></w:p>`).join('');
  return makeZip([
    {
      name: '[Content_Types].xml',
      data: '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
        '<Default Extension="xml" ContentType="application/xml"/>' +
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>' +
        '</Types>'
    },
    {
      name: '_rels/.rels',
      data: '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>' +
        '</Relationships>'
    },
    {
      name: 'word/document.xml',
      data: `<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>${body}</w:body></w:document>`
    }
  ]);
}

function buildPptx(slides) {
  const entries = [
    {
      name: '[Content_Types].xml',
      data: '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
        '<Default Extension="xml" ContentType="application/xml"/>' +
        slides.map((_, i) => `<Override PartName="/ppt/slides/slide${i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>`).join('') +
        '</Types>'
    }
  ];
  slides.forEach((lines, i) => {
    const ps = lines.map(ln => `<a:p><a:r><a:t>${xmlEsc(ln)}</a:t></a:r></a:p>`).join('');
    entries.push({
      name: `ppt/slides/slide${i + 1}.xml`,
      data: `<?xml version="1.0" encoding="UTF-8"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody>${ps}</p:txBody></p:sp></p:spTree></p:cSld></p:sld>`
    });
  });
  return makeZip(entries);
}

function buildPdf(lines) {
  const escPdf = s => String(s).replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)');
  const stream = 'BT\n/F1 11 Tf\n72 740 Td\n14 TL\n' +
    lines.map((ln, i) => `${i === 0 ? '' : 'T* '}(${escPdf(ln)}) Tj`).join('\n') +
    '\nET\n';
  const compressed = zlib.deflateSync(Buffer.from(stream, 'utf8'));
  const parts = [
    '%PDF-1.4\n',
    '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n',
    '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n',
    '3 0 obj << /Type /Page /Parent 2 0 R /Contents 4 0 R /MediaBox [0 0 612 792] >> endobj\n',
    `4 0 obj << /Length ${compressed.length} /Filter /FlateDecode >>\nstream\n`,
    compressed,
    '\nendstream\nendobj\n%%EOF\n'
  ];
  return Buffer.concat(parts.map(p => (Buffer.isBuffer(p) ? p : Buffer.from(p, 'utf8'))));
}

function writePackFile(packId, relPath, content) {
  const full = path.join(OUT_ROOT, packId, relPath);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  if (Buffer.isBuffer(content)) fs.writeFileSync(full, content);
  else fs.writeFileSync(full, String(content).replace(/\r\n/g, '\n'), 'utf8');
}

fs.rmSync(OUT_ROOT, { recursive: true, force: true });
fs.mkdirSync(OUT_ROOT, { recursive: true });

/* ==================== 1. BUDGET OFFICE ==================== */
writePackFile('budget-office', 'fy26-department-budget.xlsx', buildXlsx([
  {
    name: 'Summary',
    rows: [
      ['FY26 Departmental Operating Budget — Q3 Snapshot'],
      ['Cost Center', 'Department', 'Owner', 'Budget', 'Actual', 'Variance'],
      ['CC-1010', 'Academic Systems', 'alder@example.invalid', '$120,000.00', '$112,400.00', '$7,600.00'],
      ['CC-1020', 'Campus Networking', 'birch@example.invalid', '$95,000.00', '$98,500.00', '($3,500.00)'],
      ['CC-1030', 'Research Computing', 'elm@example.invalid', '$84,000.00', '$79,750.00', '$4,250.00'],
      ['CC-1040', 'Student Support', 'hazel@example.invalid', '$62,000.00', '$57,750.00', '$4,250.00'],
      ['CC-1040', 'Vendor Credit Adjustment', 'hazel@example.invalid', '$0.00', '($4,250.00)', '$4,250.00'],
      ['Grand Total', '', '', '$361,000.00', '$344,150.00', '$16,850.00']
    ]
  },
  {
    name: 'Approvers',
    rows: [
      ['Cost Center', 'Approver Email', 'Threshold USD', 'Approved Seats'],
      ['CC-1010', 'alder@example.invalid', '$10,000.00', '4'],
      ['CC-1020', 'birch@example.invalid', '$10,000.00', '3'],
      ['CC-1030', 'elm@example.invalid', '$15,000.00', '3'],
      ['CC-1040', 'hazel@example.invalid', '$7,500.00', '2']
    ]
  }
]));
writePackFile('budget-office', 'vendor-billing-q3.csv', [
  'Account,Cost Center,Service,Status,Monthly USD,Invoice ID',
  'alder@example.invalid,CC-1010,Analytics Pro,Active,$45.00,INV-9001',
  'birch@example.invalid,CC-1020,Analytics Pro,Active,$45.00,INV-9002',
  'cedar@example.invalid,CC-1020,Analytics Pro,Active,$45.00,INV-9003',
  'elm@example.invalid,CC-1030,Analytics Pro,Active,$45.00,INV-9004',
  'elm@example.invalid,CC-1030,Analytics Pro,Active,$45.00,INV-9004',
  'hazel@example.invalid,CC-1040,Analytics Pro,Active,$45.00,INV-9005',
  'rowan@example.invalid,CC-1010,Analytics Pro,Active,$45.00,INV-9006',
  'Total:,,,,$315.00,'
].join('\n') + '\n');
writePackFile('budget-office', 'eu-vendor-quote.csv', [
  'Vendor;Cost Center;Module;Annual Cost',
  'Nordic Analytics Ltd;CC-1010;Core License;€1.234,56',
  'Nordic Analytics Ltd;CC-1030;Compute Add-on;€2.000,00',
  'Subtotal;;;€3.234,56'
].join('\n') + '\n');
writePackFile('budget-office', 'grant-allocations.tsv', [
  'Grant ID\tCost Center\tPrincipal\tRemaining USD',
  'GR-2026-01\tCC-1030\telm@example.invalid\t$18,500.00',
  'GR-2026-02\tCC-1010\talder@example.invalid\t$11,200.00'
].join('\n') + '\n');
writePackFile('budget-office', 'procurement-approval.eml', [
  'From: alder@example.invalid',
  'To: finance-desk@example.invalid',
  'Date: Tue, 15 Dec 2026 14:20:00 +0000',
  'Subject: Approved contractor exception for rowan@example.invalid',
  '',
  'Please note rowan@example.invalid is an approved external contractor on CC-1010 through Q4.',
  'However cedar@example.invalid departed last month and their Analytics Pro license should be reclaimed.'
].join('\n') + '\n');
writePackFile('budget-office', 'q3-budget-memo.pdf', buildPdf([
  'Q3 Budget Office Variance Notes',
  'Prepared by alder@example.invalid for quarterly review.',
  'Note 1: CC-1020 is $3,500.00 over plan due to emergency switch replacement.',
  'Note 2: Vendor credit adjustment of ($4,250.00) posted to CC-1040.',
  'Note 3: Confirm duplicate Analytics Pro invoice INV-9004 for elm@example.invalid.'
]));
writePackFile('budget-office', 'finance-review-notes.rtf',
  '{\\rtf1\\ansi Q3 Review Checklist\\par Check duplicate billing on INV-9004.\\par Confirm EU quote conversion for Nordic Analytics Ltd.\\par}');

/* ==================== 2. HELPDESK / ITSM MANAGER ==================== */
const ticketRows = ['Ticket ID,Requester,Department,Priority,State,SLA Met,Reopens,Assigned Group'];
const depts = ['Operations', 'Finance', 'Facilities', 'Engineering', 'Support'];
const groups = ['Tier-1 Desk', 'Endpoint Ops', 'Identity & Access', 'Network Ops'];
for (let i = 1; i <= 260; i++) {
  const id = `INC-${String(2000 + i)}`;
  const req = i % 25 === 0 ? 'cedar@example.invalid' : `user${(i % 18) + 1}@example.invalid`;
  const dept = depts[i % depts.length];
  const prio = i % 19 === 0 ? 'P1-Critical' : (i % 7 === 0 ? 'P2-High' : 'P3-Standard');
  const state = i % 11 === 0 ? 'Open' : 'Closed';
  const sla = (prio === 'P1-Critical' && i % 38 === 0) ? 'Breached' : 'Met';
  const reopens = (i % 31 === 0) ? '2' : '0';
  const grp = groups[i % groups.length];
  ticketRows.push(`${id},${req},${dept},${prio},${state},${sla},${reopens},${grp}`);
}
writePackFile('helpdesk-itsm', 'itsm-ticket-queue.csv', ticketRows.join('\n') + '\n');
// 10-column workbook specifically testing G2 (columns 9 & 10 carry real OS Version + Action dispositions!)
writePackFile('helpdesk-itsm', 'workstation-inventory.xlsx', buildXlsx([
  {
    name: 'Workstations',
    rows: [
      ['Asset Tag', 'Hostname', 'Assigned User', 'Department', 'Directory Path', 'Serial Number', 'Hardware Model', 'Last Check-In', 'OS Version', 'Action'],
      ['AST-4001', 'wks-ops-01', 'cedar@example.invalid', 'Operations', 'OU=Workstations,OU=Operations,DC=corp,DC=example,DC=invalid', 'SN-9910-ALPHA-4001', 'ProBook 14 Gen 9', '2026-09-14', 'macOS 14.6.1', 'Reclaim — offboarded'],
      ['AST-4002', 'wks-fin-02', 'alder@example.invalid', 'Finance', 'OU=Workstations,OU=Finance,DC=corp,DC=example,DC=invalid', 'SN-9910-ALPHA-4002', 'ProBook 14 Gen 10', '2026-12-17', 'macOS 15.2', 'Keep — active'],
      ['AST-4003', 'wks-eng-03', 'larch@example.invalid', 'Engineering', 'OU=Workstations,OU=Engineering,DC=corp,DC=example,DC=invalid', 'SN-9910-ALPHA-4003', 'Workstation Tower M2', '2026-08-03', 'Ubuntu 22.04 LTS', 'Wipe & redeploy'],
      ['AST-4004', 'wks-sup-04', 'hazel@example.invalid', 'Support', 'OU=Workstations,OU=Support,DC=corp,DC=example,DC=invalid', 'SN-9910-ALPHA-4004', 'ProBook 14 Gen 10', '2026-12-18', 'macOS 15.2', 'Keep — active'],
      ['AST-4005', 'wks-ops-05', 'birch@example.invalid', 'Operations', 'OU=Workstations,OU=Operations,DC=corp,DC=example,DC=invalid', 'SN-9910-ALPHA-4005', 'ProBook 16 Gen 8', '2026-06-11', 'macOS 13.6.7', 'Schedule OS upgrade'],
      ['AST-4006', 'wks-fac-06', 'spruce@example.invalid', 'Facilities', 'OU=Workstations,OU=Facilities,DC=corp,DC=example,DC=invalid', 'SN-9910-ALPHA-4006', 'Desktop Mini G7', '2026-05-02', 'Windows 10 22H2', 'Replace Q1 FY27']
    ]
  }
]));
writePackFile('helpdesk-itsm', 'offboarding-closed.json', JSON.stringify([
  { ticketId: 'OFF-301', email: 'cedar@example.invalid', status: 'Closed', closedAt: '2026-11-15', hardwareReturned: false },
  { ticketId: 'OFF-302', email: 'larch@example.invalid', status: 'Closed', closedAt: '2026-11-28', hardwareReturned: false }
], null, 2) + '\n');
writePackFile('helpdesk-itsm', 'vpn-auth.log', [
  '2026-12-16T08:12:04Z vpn-gw AUTH_OK user=alder@example.invalid ip=198.51.100.12 asset=AST-4002',
  '2026-12-16T22:41:19Z vpn-gw AUTH_OK user=cedar@example.invalid ip=198.51.100.44 asset=AST-4001',
  '2026-12-17T09:05:33Z vpn-gw AUTH_OK user=hazel@example.invalid ip=198.51.100.18 asset=AST-4004'
].join('\n') + '\n');
writePackFile('helpdesk-itsm', 'sla-escalation.eml', [
  'From: maple@example.invalid',
  'To: helpdesk-mgr@example.invalid',
  'Date: Thu, 17 Dec 2026 16:00:00 +0000',
  'Subject: Weekly SLA & offboarding audit reminder',
  '',
  'Flagging two items: AST-4001 (cedar@example.invalid) still appeared on VPN after offboarding ticket OFF-301 closed,',
  'and P1 ticket reopens need review before Monday standup.'
].join('\n') + '\n');
writePackFile('helpdesk-itsm', 'oncall-sop.docx', buildDocx([
  'Helpdesk & ITSM Manager Escalation SOP',
  '1. Any AUTH_OK VPN event from an offboarded account triggers immediate credential revocation.',
  '2. Workstations with stale check-ins older than 90 days must verify Action disposition before archival.'
]));

/* ==================== 3. DEVOPS & INFRASTRUCTURE ==================== */
writePackFile('devops-infra', 'cloud-spend-monthly.csv', [
  'Resource ID,Service,Environment,Owner,State,Monthly USD',
  'vm-prod-01,billing-api,prod,birch@example.invalid,Running,$420.00',
  'vm-dev-09,sandbox-runner,dev,cedar@example.invalid,Idle-30d,$185.00',
  'vol-orph-44,legacy-metrics,prod,,Unattached,$92.50',
  'vol-orph-45,legacy-metrics,staging,,Unattached,$64.00',
  'db-prod-01,billing-api,prod,birch@example.invalid,Running,$610.00',
  'Total:,,,,,$1371.50'
].join('\n') + '\n');
writePackFile('devops-infra', 'services-registry.yaml', [
  'services:',
  '  - name: billing-api',
  '    owner: birch@example.invalid',
  '    host_ip: 203.0.113.10',
  '    tier: critical',
  '  - name: sandbox-runner',
  '    owner: cedar@example.invalid',
  '    host_ip: 203.0.113.19',
  '    tier: dev',
  '  - name: legacy-metrics',
  '    owner: unassigned',
  '    host_ip: 203.0.113.25',
  '    tier: deprecated'
].join('\n') + '\n');
writePackFile('devops-infra', 'db-schema-roles.sql', [
  'CREATE TABLE service_accounts (uid TEXT, emp_ref TEXT, role TEXT);',
  "INSERT INTO service_accounts VALUES ('svc-01', 'birch@example.invalid', 'db_owner');",
  "INSERT INTO service_accounts VALUES ('svc-02', 'cedar@example.invalid', 'deploy_admin');"
].join('\n') + '\n');
writePackFile('devops-infra', 'monitoring-alerts.log', [
  '2026-12-17T03:11:02Z alertmgr WARN host=203.0.113.19 service=sandbox-runner msg="CPU < 1% for 30 days"',
  '2026-12-17T04:00:15Z alertmgr CRIT host=203.0.113.25 service=legacy-metrics msg="Unowned volumes vol-orph-44, vol-orph-45 unattached"'
].join('\n') + '\n');
writePackFile('devops-infra', 'jump-host-prod.rdp', 'full address:s:jump-prod.example.invalid:3389\nusername:s:ops-admin\n');
writePackFile('devops-infra', 'deploy-pipeline.jsonc', '{\n  // Production release settings\n  "cluster": "infra-east-1",\n  "serverPort": 8443,\n  "maxReplicas": 6\n}\n');
writePackFile('devops-infra', 'incident-postmortem.md', [
  '# Postmortem — Legacy Metrics Storage Alert',
  '- Unattached volumes `vol-orph-44` and `vol-orph-45` cost `$156.50/mo` with no active owner.',
  '- Confirm whether `sandbox-runner` (`cedar@example.invalid`) can be powered down.'
].join('\n') + '\n');

/* ==================== 4. WEB & APP DEV ==================== */
writePackFile('web-app-dev', 'public-team-directory.html', [
  '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Web Platform Team</title></head><body>',
  '<h1>Web Platform Services</h1>',
  '<table><tr><th>Service</th><th>Primary Contact</th><th>Status</th></tr>',
  '<tr><td>docs-portal</td><td>ivy@example.invalid</td><td>Active</td></tr>',
  '<tr><td>student-events</td><td>cedar@example.invalid</td><td>Active</td></tr>',
  '<tr><td>legacy-portal</td><td></td><td>Active</td></tr>',
  '</table></body></html>'
].join('\n') + '\n');
writePackFile('web-app-dev', 'api-endpoints.json', JSON.stringify([
  { endpoint: '/api/v2/catalog', owner: 'ivy@example.invalid', p95Ms: 118, status: 'healthy' },
  { endpoint: '/api/v1/events', owner: 'cedar@example.invalid', p95Ms: 840, status: 'degraded' },
  { endpoint: '/api/v1/legacy-portal', owner: 'unassigned', p95Ms: 1420, status: 'deprecated' }
], null, 2) + '\n');
writePackFile('web-app-dev', 'lighthouse-audit.csv', [
  'Route,Performance,Accessibility,SEO,LCP_ms,Owner',
  '/home,96,99,100,1120,ivy@example.invalid',
  '/catalog,91,98,97,1480,ivy@example.invalid',
  '/events,62,84,92,4310,cedar@example.invalid',
  '/legacy-portal,41,72,78,6190,'
].join('\n') + '\n');
writePackFile('web-app-dev', 'app-errors.log', [
  '2026-12-17T11:02:11Z web-edge ERROR status=500 path=/api/v1/legacy-portal upstream=192.0.2.55',
  '2026-12-17T11:04:42Z web-edge ERROR status=502 path=/api/v1/events upstream=192.0.2.51'
].join('\n') + '\n');
writePackFile('web-app-dev', 'dependency-licenses.tsv', [
  'Package\tVersion\tLicense\tAudit Status',
  'acme-router\t4.2.1\tMIT\tApproved',
  'old-xml-helper\t0.9.3\tGPL-3.0\tReview Needed'
].join('\n') + '\n');
writePackFile('web-app-dev', 'architecture-review.pptx', buildPptx([
  ['Web Platform Q1 Roadmap', 'Decommission legacy-portal and migrate /events owner from cedar@example.invalid to ivy@example.invalid.'],
  ['Performance Goals', 'Bring /events LCP under 2500ms and replace GPL-3.0 old-xml-helper.']
]));
writePackFile('web-app-dev', 'release-changelog.md', '# Release 2.14.0\n- Offboarding note: cedar@example.invalid transitioned off the Web team in November.\n- legacy-portal scheduled for sunset pending stakeholder sign-off.\n');

/* ==================== 5. BA TEAM ==================== */
writePackFile('ba-team', 'requirements-matrix.xlsx', buildXlsx([
  {
    name: 'Requirements',
    rows: [
      ['Req ID', 'Capability', 'Owner', 'Priority', 'Status', 'Target Release'],
      ['REQ-101', 'Single-sign-on session timeout notice', 'willow@example.invalid', 'Must', 'Approved', 'R1'],
      ['REQ-102', 'Export budget rollup to CSV', 'alder@example.invalid', 'Must', 'In UAT', 'R1'],
      ['REQ-103', 'Automated vendor invoice duplicate alert', 'willow@example.invalid', 'Should', 'Blocked', 'R1'],
      ['REQ-104', 'Accessibility high-contrast theme', 'ivy@example.invalid', 'Must', 'Approved', 'R1'],
      ['REQ-105', 'Multi-department approval routing', 'pine@example.invalid', 'Could', 'Deferred', 'R2']
    ]
  },
  {
    name: 'Stakeholders',
    rows: [
      ['Name', 'Email', 'Department', 'Sign-Off Role'],
      ['Willow', 'willow@example.invalid', 'Business Analysis', 'Lead BA'],
      ['Alder', 'alder@example.invalid', 'Finance', 'Budget Sponsor'],
      ['Pine', 'pine@example.invalid', 'Operations', 'Process Owner']
    ]
  }
]));
writePackFile('ba-team', 'uat-defects.csv', [
  'Defect ID,Req ID,Severity,Status,Reported By,Summary',
  'DEF-501,REQ-102,High,Open,alder@example.invalid,CSV export includes Grand Total row in sum',
  'DEF-502,REQ-103,Blocker,Open,willow@example.invalid,Duplicate invoice check misses same-day reposts',
  'DEF-503,REQ-104,Low,Closed,ivy@example.invalid,Focus outline contrast in light theme',
  'DEF-504,REQ-101,Medium,Deferred,pine@example.invalid,Banner wording tweak requested'
].join('\n') + '\n');
writePackFile('ba-team', 'vendor-rfp-scores.csv', [
  'Vendor,Functional Score,Security Score,Annual Quote,Recommendation Status',
  'Pinecone Cloud,88,92,$48,000.00,Shortlisted',
  'Redwood Suite,81,86,$54,500.00,Shortlisted',
  'Bramble Legacy,64,70,$39,000.00,Eliminated'
].join('\n') + '\n');
writePackFile('ba-team', 'stakeholder-signoff.eml', [
  'From: pine@example.invalid',
  'To: willow@example.invalid',
  'Date: Thu, 17 Dec 2026 15:10:00 +0000',
  'Subject: UAT Go/No-Go condition for R1',
  '',
  'Operations will sign off on R1 once Blocker DEF-502 (REQ-103) and High DEF-501 (REQ-102) are closed.'
].join('\n') + '\n');
writePackFile('ba-team', 'workshop-notes.docx', buildDocx([
  'Business Analysis Discovery Workshop Notes',
  'Stakeholders confirmed REQ-105 moves to R2 so R1 stays focused on CSV reconciliation and duplicate alerts.'
]));
writePackFile('ba-team', 'project-charter-brief.pdf', buildPdf([
  'R1 Modernization Charter Brief',
  'Lead BA: willow@example.invalid',
  'Budget Cap: $50,000.00 annual software ceiling (Pinecone Cloud fits within cap).'
]));

/* ==================== 6. MESSY CHAOS (F1-F7 / Calm Overview Stress Pack) ==================== */
writePackFile('messy-chaos', 'docs/training-certificate.pdf', buildPdf([
  'Certificate of Completion — Annual Safety Workshop',
  'Awarded to juniper@example.invalid on 2026-11-04.',
  'Continuing education credit value: $250.00 equivalent (non-billing reference).',
  'Certificate ID: 2026110499887766'
]));
writePackFile('messy-chaos', 'ops/room-capacity.csv', [
  'Room Code,Division,Enrollment Cap,Capability,ServerPort,Status',
  'RM-101,LAB-NORTH,32,64,8080,Active',
  'RM-102,LAB-SOUTH,28,62,8443,Active',
  'RM-204,STAFF-WEST,18,0,9000,Active'
].join('\n') + '\n');
writePackFile('messy-chaos', 'ops/blank-notes.docx', buildDocx(['']));
writePackFile('messy-chaos', 'misc/editor-settings.jsonc', '{\n  // Editor config — not tabular financial data\n  "tabSize": 2,\n  "serverPort": 4174\n}\n');
writePackFile('messy-chaos', 'misc/lab-jump.rdp', 'full address:s:lab-01.example.invalid:3389\nusername:s:lab-tech\n');
writePackFile('messy-chaos', 'notes/team-handoff.md', '# Team Handoff\n- Room capacity numbers are headcounts, not dollars.\n- Training certificate PDF is a document, not a billing table.\n');

/* ==================== Ground-Truth Answer Key README ==================== */
fs.writeFileSync(path.join(OUT_ROOT, 'README.md'), `# Common Ground — Synthetic Role Packs (100% Synthetic)

Six ready-to-drop synthetic workspaces covering real workplace personas — zero real personal, employer, or customer data (\`example.invalid\`, RFC 5737 \`TEST-NET\` IPs).

Use them in **1 click** from the Common Ground Landing screen (**Load Role Sample ▾**), or copy any pack folder into \`drop-files-here/\`.

## Packs & Ground-Truth Answer Keys

### 1. \`budget-office/\` — Budget Office & FinOps
- **Key traps:** \`fy26-department-budget.xlsx\` has a title banner, an accounting negative \`($4,250.00)\`, and a \`Grand Total\` row (excluded from sums); \`vendor-billing-q3.csv\` has a duplicate invoice (\`INV-9004\` for \`elm@example.invalid\`), an offboarded seat (\`cedar@example.invalid\`), an approved contractor exception (\`rowan@example.invalid\` documented in \`procurement-approval.eml\`), and a \`Total:\` row; \`eu-vendor-quote.csv\` uses European decimals (\`€1.234,56\` + \`€2.000,00\` = \`3,234.56\`, excluding \`Subtotal\`).
- **Expected lens:** \`Spend & Renewals\`.

### 2. \`helpdesk-itsm/\` — Helpdesk & ITSM Manager
- **Key traps:** \`itsm-ticket-queue.csv\` has **260 rows** (past the 200-row table preview cap); \`workstation-inventory.xlsx\` is a **10-column workbook** whose columns 9 (\`OS Version\`) and 10 (\`Action\`) hold real provisional dispositions on every row (regression test for \`G2\` evidence truncation); \`vpn-auth.log\` catches post-offboarding VPN login for \`cedar@example.invalid\` on \`AST-4001\`.
- **Expected lens:** \`Access & Offboarding\` or \`Assets & CMDB Drift\`.

### 3. \`devops-infra/\` — DevOps & Infrastructure
- **Key traps:** \`cloud-spend-monthly.csv\` flags \`$156.50/mo\` of unattached \`legacy-metrics\` volumes (\`vol-orph-44\`, \`vol-orph-45\`) + \`$185.00/mo\` idle dev VM (\`vm-dev-09\`); IP \`203.0.113.19\` & \`203.0.113.25\` link \`services-registry.yaml\` ↔ \`monitoring-alerts.log\`; \`deploy-pipeline.jsonc\` tests non-monetary \`serverPort: 8443\`.

### 4. \`web-app-dev/\` — Web & App Development
- **Key traps:** \`public-team-directory.html\` lists stale offboarded contact \`cedar@example.invalid\` and unowned \`legacy-portal\`; \`lighthouse-audit.csv\` + \`app-errors.log\` flag \`/legacy-portal\` (500 errors, LCP 6190ms) and \`/events\` (502 errors); \`dependency-licenses.tsv\` flags \`old-xml-helper\` (\`GPL-3.0\`).

### 5. \`ba-team/\` — Business Analysis & Delivery
- **Key traps:** \`uat-defects.csv\` has 1 Blocker (\`DEF-502\` on \`REQ-103\`) and 1 High (\`DEF-501\` on \`REQ-102\`) gating R1 sign-off (\`stakeholder-signoff.eml\`); \`vendor-rfp-scores.csv\` compares 3 vendors against the \`$50,000.00\` budget cap in \`project-charter-brief.pdf\` (\`Pinecone Cloud\` at \`$48,000.00\` fits).

### 6. \`messy-chaos/\` — "Everything Drawer" Trust Stress Pack
- **Key traps:** \`training-certificate.pdf\` contains a stray \`$250.00\` mention (must classify as \`document\`, NOT \`billing\`, verifying \`F1\`); \`room-capacity.csv\` has \`Enrollment Cap\`, \`Capability\`, and \`ServerPort\` (0 columns should be mislabeled as \`$\` money, verifying \`F3\`); \`blank-notes.docx\` has 0 tabular rows.
`, 'utf8');

console.log('Generated 6 synthetic Role Packs in', OUT_ROOT);
