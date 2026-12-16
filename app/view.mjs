// SPDX-License-Identifier: Apache-2.0
/**
 * Common Ground — Deterministic User-Shaped View Generator (Zero External Dependencies)
 *
 * Renders any plain-code reconciliation result into a self-contained, strict-CSP interactive HTML
 * view with:
 * - Clickable Summary KPIs & Cost Breakdown rows that drill straight into filtered issues
 * - Clickable Table rows and Action Cards that open a side-by-side Inspect & Resolve Drawer
 * - Full Left vs. Right field comparison highlighting exact differing cells + citations
 * - Context-aware a / b / c resolution picker, progress tracker, Next Unresolved workflow,
 *   and zero-network Export Action Plan (copy MCP prompt, download JSON / CSV)
 * - Obsidian Charcoal + Paper Light themes and 85%–150% text scaling
 *
 * Security invariants:
 * - Zero external URLs (connect-src 'none', font-src 'none', script-src 'unsafe-inline').
 * - Strict HTML escaping on all dynamic strings and JSON payload (< -> \u003c) so hostile CSV
 *   cells can never execute script or break out of tags.
 */

const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
}[c]));

const safeJsonForScript = obj => JSON.stringify(obj)
  .replace(/</g, '\\u003c')
  .replace(/>/g, '\\u003e')
  .replace(/&/g, '\\u0026')
  .replace(/\u2028/g, '\\u2028')
  .replace(/\u2029/g, '\\u2029');

function defaultOptionsFor(kind, key, leftName, rightName) {
  if (kind === 'mismatch') {
    return {
      a: `Update ${rightName} to match ${leftName} for ${key}`,
      b: `Keep ${rightName} value (document exception for ${key})`,
      c: `Defer — confirm with owner before changing either system`
    };
  }
  if (kind === 'missing_left') {
    return {
      a: `Reclaim / remove ${key} from ${rightName} and request credit`,
      b: `Add ${key} to ${leftName} (authorized exception / contractor)`,
      c: `Defer — verify active usage with department owner`
    };
  }
  if (kind === 'missing_right') {
    return {
      a: `Sync ${key} into ${rightName} so both records match`,
      b: `Close / archive ${key} in ${leftName}`,
      c: `Defer — investigate why ${key} is absent from ${rightName}`
    };
  }
  return {
    a: `Remove duplicate entry for ${key} and credit duplicate charge`,
    b: `Keep both lines (intentional multi-seat allocation)`,
    c: `Defer — confirm with vendor / system owner`
  };
}

export function renderReconcileViewHtml(recon, options = {}) {
  const validViews = new Set(['summary', 'table', 'cards']);
  const defaultView = validViews.has(options.defaultView) ? options.defaultView : 'summary';
  const title = String(options.title || `Reconciliation: ${recon.left.name} vs ${recon.right.name}`).slice(0, 120);

  const items = [];
  let idx = 1;
  for (const m of recon.fieldMismatches || []) {
    items.push({
      id: `item-${idx++}`,
      kind: 'mismatch',
      label: 'Mismatch',
      key: m.key,
      details: m.diffs.map(d => `${d.column}: "${d.leftValue}" vs "${d.rightValue}"`).join('; '),
      diffCols: m.diffs.map(d => d.column),
      citation: (m.citations || []).join(' '),
      leftRecord: m.leftRecord || null,
      rightRecord: m.rightRecord || null,
      costCents: typeof m.costCents === 'number' ? m.costCents : null,
      defaultOpts: defaultOptionsFor('mismatch', m.key, recon.left.name, recon.right.name)
    });
  }
  for (const x of recon.onlyInRight || []) {
    items.push({
      id: `item-${idx++}`,
      kind: 'missing_left',
      label: `Only in ${recon.right.name}`,
      key: x.key,
      details: `Present in ${recon.right.name}, missing from ${recon.left.name}`,
      diffCols: [],
      citation: x.citation || '',
      leftRecord: null,
      rightRecord: x.rightRecord || null,
      costCents: typeof x.costCents === 'number' ? x.costCents : null,
      defaultOpts: defaultOptionsFor('missing_left', x.key, recon.left.name, recon.right.name)
    });
  }
  for (const x of recon.onlyInLeft || []) {
    items.push({
      id: `item-${idx++}`,
      kind: 'missing_right',
      label: `Only in ${recon.left.name}`,
      key: x.key,
      details: `Present in ${recon.left.name}, missing from ${recon.right.name}`,
      diffCols: [],
      citation: x.citation || '',
      leftRecord: x.leftRecord || null,
      rightRecord: null,
      costCents: typeof x.costCents === 'number' ? x.costCents : null,
      defaultOpts: defaultOptionsFor('missing_right', x.key, recon.left.name, recon.right.name)
    });
  }
  for (const d of (recon.duplicateKeys && recon.duplicateKeys.right) || []) {
    items.push({
      id: `item-${idx++}`,
      kind: 'duplicate',
      label: 'Duplicate Key',
      key: d.key,
      details: `Duplicate in ${recon.right.name} at rows ${(d.rows || []).join(', ')}`,
      diffCols: [],
      citation: `[rows ${(d.rows || []).join(', ')} · ${recon.right.name}]`,
      leftRecord: null,
      rightRecord: d.rightRecord || null,
      costCents: typeof d.costCents === 'number' ? d.costCents : null,
      defaultOpts: defaultOptionsFor('duplicate', d.key, recon.left.name, recon.right.name)
    });
  }
  for (const d of (recon.duplicateKeys && recon.duplicateKeys.left) || []) {
    items.push({
      id: `item-${idx++}`,
      kind: 'duplicate',
      label: 'Duplicate Key',
      key: d.key,
      details: `Duplicate in ${recon.left.name} at rows ${(d.rows || []).join(', ')}`,
      diffCols: [],
      citation: `[rows ${(d.rows || []).join(', ')} · ${recon.left.name}]`,
      leftRecord: d.leftRecord || null,
      rightRecord: null,
      costCents: typeof d.costCents === 'number' ? d.costCents : null,
      defaultOpts: defaultOptionsFor('duplicate', d.key, recon.left.name, recon.right.name)
    });
  }

  const payload = {
    title,
    defaultView,
    computedBy: recon.computedBy || 'plain-code (0 AI calls)',
    left: { name: recon.left.name, rows: recon.left.rows, hash: recon.left.hash },
    right: { name: recon.right.name, rows: recon.right.rows, hash: recon.right.hash },
    keyColumn: recon.keyColumn ? recon.keyColumn.left : null,
    exactMatches: recon.exactMatches || 0,
    costImpact: recon.costImpact || null,
    numericFindings: (recon.numericSummary && recon.numericSummary.findings) || [],
    items
  };

  return `<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; font-src 'none'; object-src 'none'; frame-src 'none'; form-action 'none'; base-uri 'none'">
<title>${esc(title)}</title>
<style>
html[data-theme="dark"]{
  color-scheme:dark;
  --canvas:#0b0d0e;--rail:#101213;--surface:#141718;--card:#1a1d1f;--raise:#222629;
  --border:rgba(255,255,255,.09);--border-strong:rgba(255,255,255,.18);
  --text:#eaeeec;--muted:#98a29d;
  --sage:#5ea87e;--sage-soft:rgba(94,168,126,.14);
  --amber:#d8a24a;--amber-soft:rgba(216,162,74,.14);
  --danger:#ee8a7a;--danger-soft:rgba(238,138,122,.12);
  --on-accent:#0b0d0e;--focus:#9ad9b4;--scrim:rgba(0,0,0,.62);--shadow:0 18px 50px rgba(0,0,0,.55);
}
html[data-theme="light"]{
  color-scheme:light;
  --canvas:#f6f5f0;--rail:#eeede6;--surface:#faf9f6;--card:#ffffff;--raise:#f0efe9;
  --border:rgba(0,0,0,.10);--border-strong:rgba(0,0,0,.20);
  --text:#1b2320;--muted:#4f5a55;
  --sage:#286845;--sage-soft:rgba(40,104,69,.10);
  --amber:#8a5812;--amber-soft:rgba(138,88,18,.10);
  --danger:#a3352a;--danger-soft:rgba(163,53,42,.08);
  --on-accent:#ffffff;--focus:#1f5d3c;--scrim:rgba(24,22,18,.42);--shadow:0 16px 40px rgba(30,25,18,.18);
}
*,*::before,*::after{box-sizing:border-box}
html{scrollbar-gutter:stable;min-height:100%;background:var(--canvas);color:var(--text);
  font:400 .9375rem/1.5 system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
body{margin:0;padding:1.25rem;background:var(--canvas);color:var(--text)}
.wrap{width:min(66rem,100%);margin:0 auto}
.mono{font-family:ui-monospace,"Cascadia Mono","SF Mono",Menlo,Consolas,monospace;font-size:.82rem}
button,input,textarea{font:inherit;color:inherit}
button{cursor:pointer}
:focus-visible{outline:2px solid var(--focus);outline-offset:2px}
.top{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.75rem;margin-bottom:1rem;padding-bottom:.8rem;border-bottom:1px solid var(--border)}
.top h1{margin:0;font-size:1.2rem;font-weight:650;letter-spacing:-.01em}
.sub{font-size:.8rem;color:var(--muted);margin-top:.15rem}
.row{display:flex;align-items:center;gap:.45rem;flex-wrap:wrap}
.spacer{flex:1}
.seg{display:inline-flex;background:var(--rail);border:1px solid var(--border);border-radius:9px;padding:2px}
.seg button{border:0;background:transparent;color:var(--muted);padding:.3rem .7rem;border-radius:7px;font-size:.82rem;font-weight:600}
.seg button.on{background:var(--card);color:var(--text)}
.btn{display:inline-flex;align-items:center;gap:.35rem;border:1px solid var(--border-strong);background:var(--card);color:var(--text);border-radius:8px;padding:.32rem .66rem;font-size:.8rem;white-space:nowrap}
.btn:hover{border-color:var(--sage)}
.btn.primary{background:var(--sage);color:var(--on-accent);border-color:transparent;font-weight:650}
.btn.ghost{background:transparent;border-color:transparent;color:var(--muted)}
.btn.ghost:hover{background:var(--surface);color:var(--text)}
.btn:disabled{opacity:.45;cursor:not-allowed}
.chip{border:1px solid var(--border-strong);background:var(--surface);color:var(--muted);border-radius:999px;padding:.22rem .68rem;font-size:.78rem;font-weight:600}
.chip.on{background:var(--sage-soft);color:var(--sage);border-color:var(--sage)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(12rem,1fr));gap:.75rem;margin-bottom:1rem}
.kpi{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:.85rem .95rem;text-align:left;width:100%}
.kpi.click{cursor:pointer;transition:border-color .12s,transform .12s}
.kpi.click:hover{border-color:var(--sage);transform:translateY(-1px)}
.kpi .lbl{font-size:.76rem;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.kpi .val{font-size:1.45rem;font-weight:700;margin-top:.2rem}
.kpi.amber{border-color:var(--amber);background:var(--amber-soft)}
.kpi.sage{border-color:var(--sage);background:var(--sage-soft)}
.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:.9rem 1rem;margin-bottom:.75rem}
.card h2{margin:0 0 .45rem;font-size:.96rem}
.card.act{cursor:pointer;transition:border-color .12s}
.card.act:hover{border-color:var(--sage)}
.card.resolved{border-color:var(--sage);opacity:.88}
.link-row{display:flex;align-items:center;justify-content:space-between;gap:.6rem;width:100%;text-align:left;
  background:var(--surface);border:1px solid var(--border);border-radius:9px;padding:.52rem .75rem;margin-top:.45rem}
.link-row:hover{border-color:var(--sage)}
.badge{display:inline-flex;align-items:center;padding:.12rem .5rem;border-radius:999px;font-size:.74rem;font-weight:600;border:1px solid var(--border-strong);color:var(--muted)}
.badge.warn{color:var(--amber);border-color:var(--amber)}
.badge.bad{color:var(--danger);border-color:var(--danger)}
.badge.ok{color:var(--sage);border-color:var(--sage)}
.tbl-wrap{overflow-x:auto;scrollbar-gutter:stable}
table.dt{width:100%;table-layout:fixed;border-collapse:collapse;font-size:.84rem}
table.dt th,table.dt td{text-align:left;padding:.55rem .55rem;border-bottom:1px solid var(--border);vertical-align:top;word-break:break-word}
table.dt th{color:var(--muted);font-size:.76rem;font-weight:600}
table.dt tbody tr.click{cursor:pointer}
table.dt tbody tr.click:hover td{background:var(--surface)}
table.dt tbody tr.done td{opacity:.78}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(19.5rem,1fr));gap:.75rem}
.muted{color:var(--muted)}
.tiny{font-size:.78rem}
.cta{font-size:.78rem;color:var(--sage);font-weight:600}

/* Inspect & Resolve Drawer */
.scrim{position:fixed;inset:0;background:var(--scrim);z-index:40;display:flex;justify-content:flex-end}
.drawer{width:min(36rem,96vw);height:100vh;background:var(--card);border-left:1px solid var(--border-strong);
  box-shadow:var(--shadow);display:grid;grid-template-rows:auto minmax(0,1fr) auto}
.dr-h{padding:.95rem 1.15rem;border-bottom:1px solid var(--border);display:flex;align-items:flex-start;justify-content:space-between;gap:.75rem}
.dr-b{padding:1rem 1.15rem;overflow-y:auto;scrollbar-gutter:stable}
.dr-f{padding:.8rem 1.15rem;border-top:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;gap:.5rem;flex-wrap:wrap}
.sec-h{font-size:.76rem;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);margin:.9rem 0 .45rem}
.sec-h:first-child{margin-top:0}
table.cmp{width:100%;table-layout:fixed;border-collapse:collapse;font-size:.82rem;border:1px solid var(--border);border-radius:8px;overflow:hidden}
table.cmp th,table.cmp td{text-align:left;padding:.45rem .55rem;border-bottom:1px solid var(--border);word-break:break-word}
table.cmp th{background:var(--surface);color:var(--muted);font-size:.75rem}
table.cmp tr.diff td{background:var(--amber-soft)}
.opt{display:grid;grid-template-columns:2rem minmax(0,1fr);gap:.5rem;align-items:center;padding:.45rem .55rem;
  border:1px solid var(--border);border-radius:10px;background:var(--surface);margin-bottom:.45rem}
.opt.on{border-color:var(--sage);background:var(--sage-soft)}
.opt button{width:2rem;height:2rem;border-radius:7px;border:1px solid var(--border-strong);background:var(--card);
  font-family:ui-monospace,Consolas,monospace;font-weight:700}
.opt.on button{background:var(--sage);color:var(--on-accent);border-color:transparent}
.opt input{border:0;background:transparent;width:100%;font-size:.84rem;outline:none}
textarea.in{width:100%;background:var(--surface);border:1px solid var(--border-strong);border-radius:9px;padding:.48rem .62rem;font-size:.84rem;resize:vertical}
pre.code{margin:.4rem 0 0;background:var(--surface);border:1px solid var(--border);border-radius:9px;padding:.6rem;
  font-size:.77rem;overflow:auto;scrollbar-gutter:stable;max-height:11rem;white-space:pre-wrap;word-break:break-word}
.toast{position:fixed;right:1rem;bottom:1rem;z-index:60;background:var(--raise);border:1px solid var(--border-strong);
  border-left:3px solid var(--sage);border-radius:10px;padding:.55rem .85rem;font-size:.84rem;box-shadow:var(--shadow)}
</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <div>
      <h1>${esc(title)}</h1>
      <div class="sub">${esc(payload.computedBy)} · ${esc(payload.left.name)} (${payload.left.rows} rows) vs ${esc(payload.right.name)} (${payload.right.rows} rows)</div>
    </div>
    <div class="row">
      <div class="seg" role="tablist" aria-label="View mode" id="viewSeg">
        <button type="button" data-view="summary">Summary</button>
        <button type="button" data-view="table">Table</button>
        <button type="button" data-view="cards">Cards</button>
      </div>
      <button type="button" class="btn" id="exportBtn">Export Plan</button>
      <button type="button" class="btn" id="scaleDown" aria-label="Decrease text size">A−</button>
      <button type="button" class="btn" id="scaleUp" aria-label="Increase text size">A+</button>
      <button type="button" class="btn" id="themeBtn">Paper Light</button>
    </div>
  </header>
  <main id="root"></main>
</div>
<div id="drawerRoot"></div>
<div id="toastRoot" aria-live="polite"></div>
<script id="cgData" type="application/json">${safeJsonForScript(payload)}</script>
<script>
'use strict';
(() => {
const D = JSON.parse(document.getElementById('cgData').textContent);
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmtUsd = c => (c < 0 ? '-' : '') + '$' + (Math.abs(c) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });

let view = D.defaultView || 'summary';
let filter = 'all';
let scale = 100;
let activeId = null;
let showExport = false;
// Per-item resolution state: { [id]: { chosen: 'a'|'b'|'c'|null, opts: {a,b,c}, rationale: '', resolved: false } }
const R = {};
for (const it of D.items) {
  R[it.id] = { chosen: 'a', opts: { ...it.defaultOpts }, rationale: '', resolved: false };
}

function toast(msg) {
  const el = document.getElementById('toastRoot');
  el.innerHTML = '<div class="toast">' + esc(msg) + '</div>';
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { el.innerHTML = ''; }, 2600);
}

function resolvedCount() { return D.items.filter(it => R[it.id] && R[it.id].resolved).length; }

function filtered() {
  if (filter === 'all') return D.items;
  if (filter === 'unresolved') return D.items.filter(x => !R[x.id].resolved);
  return D.items.filter(x => x.kind === filter);
}

function badgeCls(k) { return k === 'duplicate' ? 'bad' : 'warn'; }

function buildMcpPrompt(it, st) {
  const optText = st.chosen ? st.opts[st.chosen] : '';
  return 'Use cg_propose_decision for ' + it.key + ' (' + it.citation + '):\\n' +
    'Question: Resolve ' + it.label.toLowerCase() + ' for ' + it.key + '?\\n' +
    'a) ' + st.opts.a + '\\n' +
    'b) ' + st.opts.b + '\\n' +
    'c) ' + st.opts.c + '\\n' +
    'Recommended: ' + (st.chosen || 'a') + (optText ? ' (' + optText + ')' : '');
}

function filterBarHtml() {
  const counts = { all: D.items.length, unresolved: D.items.length - resolvedCount(), mismatch: 0, missing_left: 0, missing_right: 0, duplicate: 0 };
  for (const it of D.items) if (counts[it.kind] !== undefined) counts[it.kind]++;
  const chips = [
    ['all', 'All (' + counts.all + ')'],
    ['unresolved', 'Unresolved (' + counts.unresolved + ')'],
    ['mismatch', 'Mismatches (' + counts.mismatch + ')'],
    ['missing_left', 'Only in ' + D.right.name + ' (' + counts.missing_left + ')'],
    ['missing_right', 'Only in ' + D.left.name + ' (' + counts.missing_right + ')'],
    ['duplicate', 'Duplicates (' + counts.duplicate + ')']
  ].filter(([k]) => k === 'all' || k === 'unresolved' || counts[k] > 0);
  return '<div class="row" style="margin-bottom:.75rem">' + chips.map(([k, lbl]) =>
    '<button type="button" class="chip ' + (filter === k ? 'on' : '') + '" data-filter="' + k + '">' + esc(lbl) + '</button>'
  ).join('') + '</div>';
}

function renderMain() {
  document.querySelectorAll('#viewSeg button').forEach(b => b.classList.toggle('on', b.dataset.view === view));
  const ci = D.costImpact;
  const doneN = resolvedCount();
  const expBtn = document.getElementById('exportBtn');
  if (expBtn) expBtn.textContent = doneN ? ('Export Plan (' + doneN + '/' + D.items.length + ')') : 'Export Plan';

  const kpiHtml = '<section class="kpis">' +
    '<div class="kpi sage"><div class="lbl">Exact Matches</div><div class="val">' + D.exactMatches + '</div><div class="tiny muted">Join key: ' + esc(D.keyColumn || 'none') + '</div></div>' +
    '<button type="button" class="kpi click ' + (D.items.length ? 'amber' : 'sage') + '" data-jump-view="table" data-jump-filter="unresolved"><div class="lbl">Flagged Issues</div><div class="val">' + D.items.length + '</div><div class="tiny cta">Click to inspect &amp; resolve →</div></button>' +
    '<button type="button" class="kpi click ' + (doneN === D.items.length && D.items.length ? 'sage' : '') + '" data-jump-view="table" data-jump-filter="unresolved"><div class="lbl">Resolved Decisions</div><div class="val">' + doneN + ' / ' + D.items.length + '</div><div class="tiny muted">' + (doneN === D.items.length && D.items.length ? 'All items decided ✓' : (D.items.length - doneN) + ' remaining') + '</div></button>' +
    (ci ? '<button type="button" class="kpi click amber" data-jump-view="cards" data-jump-filter="all"><div class="lbl">Flagged Cost (' + esc(ci.period) + ')</div><div class="val">' + esc(ci.totalPeriodFormatted) + '</div><div class="tiny muted">' + (ci.annualizedFormatted ? esc(ci.annualizedFormatted) + '/yr annualized' : esc(ci.column)) + '</div></button>' : '') +
    '</section>';

  let body = kpiHtml;
  if (view === 'summary') {
    if (ci) {
      const per = ci.period === 'monthly' ? '/mo' : ci.period === 'annual' ? '/yr' : '';
      body += '<div class="card"><h2>Cost Variance Breakdown (Click any category to resolve)</h2>' +
        '<p style="margin:.2rem 0"><strong>' + ci.flaggedItems + ' flagged item(s)</strong> totaling <strong>' + esc(ci.totalPeriodFormatted + per) + '</strong>' +
        (ci.annualizedFormatted ? ' (<strong>' + esc(ci.annualizedFormatted) + '/yr annualized</strong>)' : '') + '.</p>' +
        (ci.onlyInSideCents ? '<button type="button" class="link-row" data-jump-view="table" data-jump-filter="missing_left"><span><strong>Unmatched rows</strong> · ' + esc(fmtUsd(ci.onlyInSideCents) + per) + '</span><span class="cta">Review →</span></button>' : '') +
        (ci.mismatchCents ? '<button type="button" class="link-row" data-jump-view="table" data-jump-filter="mismatch"><span><strong>Field / status mismatches</strong> · ' + esc(fmtUsd(ci.mismatchCents) + per) + '</span><span class="cta">Review →</span></button>' : '') +
        (ci.duplicateCents ? '<button type="button" class="link-row" data-jump-view="table" data-jump-filter="duplicate"><span><strong>Duplicate key rows</strong> · ' + esc(fmtUsd(ci.duplicateCents) + per) + '</span><span class="cta">Review →</span></button>' : '') +
        '</div>';
    }
    if (D.items.length) {
      body += '<div class="card"><h2>Actionable Queue (Click any item to inspect &amp; decide)</h2>' +
        D.items.slice(0, 8).map(it => {
          const st = R[it.id];
          return '<button type="button" class="link-row" data-open="' + esc(it.id) + '">' +
            '<span><strong class="mono">' + esc(it.key) + '</strong> · <span class="tiny muted">' + esc(it.details) + '</span></span>' +
            '<span class="row" style="flex:none">' + (st.resolved ? '<span class="badge ok">Decided (' + esc(st.chosen) + ')</span>' : '<span class="badge ' + badgeCls(it.kind) + '">' + esc(it.label) + '</span>') + '<span class="cta">Inspect →</span></span>' +
          '</button>';
        }).join('') + '</div>';
    }
    body += '<div class="card"><h2>Sources Checked</h2>' +
      '<div class="tiny mono muted">' + esc(D.left.name) + ' · ' + D.left.rows + ' rows · ' + esc(D.left.hash.slice(0, 24)) + '…</div>' +
      '<div class="tiny mono muted">' + esc(D.right.name) + ' · ' + D.right.rows + ' rows · ' + esc(D.right.hash.slice(0, 24)) + '…</div></div>';
    if (D.numericFindings.length) {
      body += '<div class="card"><h2>Numeric Totals Variance</h2>' + D.numericFindings.map(f => '<div class="tiny">' + esc(f.summary) + '</div>').join('') + '</div>';
    }
  } else if (view === 'table') {
    const rows = filtered();
    body += filterBarHtml() + '<div class="card tbl-wrap" style="padding:.5rem">' +
      (rows.length ? '<table class="dt"><colgroup><col style="width:22%"><col style="width:16%"><col style="width:30%"><col style="width:20%"><col style="width:12%"></colgroup>' +
        '<thead><tr><th>Key</th><th>Status</th><th>Details</th><th>Citation</th><th>Action</th></tr></thead><tbody>' +
        rows.map(r => {
          const st = R[r.id];
          return '<tr class="click ' + (st.resolved ? 'done' : '') + '" tabindex="0" data-open="' + esc(r.id) + '">' +
            '<td class="mono">' + esc(r.key) + '</td>' +
            '<td>' + (st.resolved ? '<span class="badge ok">Decided (' + esc(st.chosen) + ')</span>' : '<span class="badge ' + badgeCls(r.kind) + '">' + esc(r.label) + '</span>') + '</td>' +
            '<td>' + esc(r.details) + '</td>' +
            '<td class="mono tiny muted">' + esc(r.citation) + '</td>' +
            '<td><span class="cta">' + (st.resolved ? 'Edit →' : 'Resolve →') + '</span></td>' +
          '</tr>';
        }).join('') +
        '</tbody></table>' : '<p class="tiny muted" style="padding:.5rem">No items match this filter.</p>') + '</div>';
  } else {
    const rows = filtered();
    body += filterBarHtml() + (rows.length
      ? '<div class="grid">' + rows.map(r => {
          const st = R[r.id];
          return '<article class="card act ' + (st.resolved ? 'resolved' : '') + '" tabindex="0" data-open="' + esc(r.id) + '">' +
            '<div class="row" style="justify-content:space-between;margin-bottom:.4rem"><strong class="mono">' + esc(r.key) + '</strong>' +
            (st.resolved ? '<span class="badge ok">Decided (' + esc(st.chosen) + ')</span>' : '<span class="badge ' + badgeCls(r.kind) + '">' + esc(r.label) + '</span>') + '</div>' +
            '<div style="font-size:.86rem;margin-bottom:.5rem">' + esc(r.details) + '</div>' +
            '<div class="row" style="justify-content:space-between"><span class="tiny mono muted">' + esc(r.citation) + (r.costCents !== null ? ' · ' + esc(fmtUsd(r.costCents)) : '') + '</span><span class="cta">' + (st.resolved ? 'Review →' : 'Inspect &amp; Decide →') + '</span></div>' +
          '</article>';
        }).join('') + '</div>'
      : '<div class="card tiny muted">No items match this filter.</div>');
  }
  document.getElementById('root').innerHTML = body;
}

function renderDrawer() {
  const root = document.getElementById('drawerRoot');
  if (showExport) {
    const decided = D.items.filter(it => R[it.id].resolved);
    const planObj = {
      title: D.title,
      computedBy: D.computedBy,
      sources: { left: D.left, right: D.right },
      resolvedCount: decided.length,
      totalFlagged: D.items.length,
      decisions: decided.map(it => ({
        key: it.key,
        issue: it.label,
        citation: it.citation,
        chosen: R[it.id].chosen,
        action: R[it.id].opts[R[it.id].chosen],
        rationaleLocalOnly: R[it.id].rationale || undefined
      }))
    };
    const batchPrompt = decided.length
      ? 'Stage these ' + decided.length + ' reviewed decisions via cg_propose_decision (do not sign — hand back --approve commands):\\n' +
        decided.map((it, i) => (i + 1) + '. ' + it.key + ' [' + it.citation + '] -> (' + R[it.id].chosen + ') ' + R[it.id].opts[R[it.id].chosen]).join('\\n')
      : 'Resolve at least one flagged item first to generate a batch MCP handoff prompt.';
    root.innerHTML = '<div class="scrim" data-close-drawer="1"><aside class="drawer" role="dialog" aria-modal="true">' +
      '<div class="dr-h"><div><strong>Export Action Plan (' + decided.length + ' / ' + D.items.length + ' decided)</strong><div class="tiny muted">Zero-network offline export · hand back to OpenCode / MCP to stage RFC-0001 receipts</div></div>' +
      '<button type="button" class="btn ghost" data-close-drawer="1" aria-label="Close">✕</button></div>' +
      '<div class="dr-b">' +
        '<div class="sec-h">OpenCode / MCP Handoff Prompt</div>' +
        '<pre class="code" id="batchPromptBox">' + esc(batchPrompt) + '</pre>' +
        '<div class="row" style="margin-top:.55rem">' +
          '<button type="button" class="btn primary" data-copy-el="batchPromptBox" ' + (decided.length ? '' : 'disabled') + '>Copy MCP Prompt</button>' +
          '<button type="button" class="btn" id="dlJsonBtn">Download Decisions JSON</button>' +
          '<button type="button" class="btn" id="dlCsvBtn">Download Flagged CSV</button>' +
        '</div>' +
        '<div class="sec-h">Structured Action Plan Preview</div>' +
        '<pre class="code">' + esc(JSON.stringify(planObj, null, 2)) + '</pre>' +
      '</div>' +
      '<div class="dr-f"><span class="tiny muted">Plain code verified · connect-src none</span><button type="button" class="btn" data-close-drawer="1">Done</button></div>' +
    '</aside></div>';
    return;
  }
  if (!activeId) { root.innerHTML = ''; return; }
  const it = D.items.find(x => x.id === activeId);
  if (!it) { root.innerHTML = ''; return; }
  const st = R[it.id];
  const allCols = Array.from(new Set([
    ...Object.keys(it.leftRecord || {}),
    ...Object.keys(it.rightRecord || {})
  ]));
  const diffSet = new Set(it.diffCols || []);
  const nextUnresolved = D.items.find(x => x.id !== it.id && !R[x.id].resolved);
  const mcpPrompt = buildMcpPrompt(it, st);

  root.innerHTML = '<div class="scrim" data-close-drawer="1"><aside class="drawer" role="dialog" aria-modal="true">' +
    '<div class="dr-h"><div>' +
      '<div class="row"><strong class="mono">' + esc(it.key) + '</strong>' +
      (st.resolved ? '<span class="badge ok">Decided (' + esc(st.chosen) + ')</span>' : '<span class="badge ' + badgeCls(it.kind) + '">' + esc(it.label) + '</span>') +
      (it.costCents !== null ? '<span class="badge warn">' + esc(fmtUsd(it.costCents)) + '</span>' : '') + '</div>' +
      '<div class="tiny mono muted" style="margin-top:.25rem">' + esc(it.citation) + '</div>' +
    '</div><button type="button" class="btn ghost" data-close-drawer="1" aria-label="Close">✕</button></div>' +
    '<div class="dr-b">' +
      '<div class="sec-h">Side-by-Side Source Evidence</div>' +
      (allCols.length ? '<table class="cmp"><colgroup><col style="width:26%"><col style="width:37%"><col style="width:37%"></colgroup>' +
        '<thead><tr><th>Field</th><th>' + esc(D.left.name) + '</th><th>' + esc(D.right.name) + '</th></tr></thead><tbody>' +
        allCols.map(col => {
          const lv = it.leftRecord && it.leftRecord[col] !== undefined ? it.leftRecord[col] : '— (missing)';
          const rv = it.rightRecord && it.rightRecord[col] !== undefined ? it.rightRecord[col] : '— (missing)';
          return '<tr class="' + (diffSet.has(col) ? 'diff' : '') + '"><td class="muted">' + esc(col) + '</td><td class="mono">' + esc(lv) + '</td><td class="mono">' + esc(rv) + '</td></tr>';
        }).join('') + '</tbody></table>' : '<p class="tiny muted">' + esc(it.details) + '</p>') +

      '<div class="sec-h">Resolve This Item (a / b / c)</div>' +
      ['a', 'b', 'c'].map(k =>
        '<div class="opt ' + (st.chosen === k ? 'on' : '') + '">' +
          '<button type="button" data-pick-opt="' + k + '">' + k + '</button>' +
          '<input type="text" data-edit-opt="' + k + '" value="' + esc(st.opts[k]) + '" aria-label="Option ' + k + '">' +
        '</div>'
      ).join('') +

      '<div class="sec-h">Private Rationale (Local-Only Note)</div>' +
      '<textarea class="in" id="ratBox" rows="2" placeholder="Optional context — stays local (_sd withheld when signed)…">' + esc(st.rationale) + '</textarea>' +

      '<div class="sec-h">Handoff to OpenCode / MCP (Human-Only Signing)</div>' +
      '<pre class="code" id="itemPromptBox">' + esc(mcpPrompt) + '</pre>' +
      '<div class="row" style="margin-top:.45rem"><button type="button" class="btn" data-copy-el="itemPromptBox">Copy MCP Prompt</button></div>' +
    '</div>' +
    '<div class="dr-f">' +
      '<div class="row">' +
        '<button type="button" class="btn primary" id="saveDecisionBtn">' + (st.resolved ? 'Update Decision (' + esc(st.chosen) + ')' : 'Record Decision (' + esc(st.chosen) + ')') + '</button>' +
        (st.resolved ? '<button type="button" class="btn" id="reopenDecisionBtn">Re-open</button>' : '') +
      '</div>' +
      (nextUnresolved ? '<button type="button" class="btn" data-open="' + esc(nextUnresolved.id) + '">Next Unresolved →</button>' : '<button type="button" class="btn" id="openExportFromDrawer">Export Plan →</button>') +
    '</div>' +
  '</aside></div>';
}

function downloadBlob(filename, mime, content) {
  const blob = new Blob([content], { type: mime });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

function renderAll() { renderMain(); renderDrawer(); }

document.addEventListener('click', async e => {
  const closeEl = e.target.closest('[data-close-drawer]');
  if (closeEl && (!closeEl.classList.contains('scrim') || e.target === closeEl)) {
    activeId = null; showExport = false; renderDrawer(); return;
  }
  const jump = e.target.closest('[data-jump-view]');
  if (jump) { view = jump.dataset.jumpView; filter = jump.dataset.jumpFilter || 'all'; renderMain(); return; }
  const vb = e.target.closest('[data-view]');
  if (vb) { view = vb.dataset.view; renderMain(); return; }
  const fb = e.target.closest('[data-filter]');
  if (fb) { filter = fb.dataset.filter; renderMain(); return; }
  const op = e.target.closest('[data-open]');
  if (op) { showExport = false; activeId = op.dataset.open; renderDrawer(); return; }
  const pk = e.target.closest('[data-pick-opt]');
  if (pk && activeId) { R[activeId].chosen = pk.dataset.pickOpt; renderDrawer(); return; }
  const cp = e.target.closest('[data-copy-el]');
  if (cp) {
    const src = document.getElementById(cp.dataset.copyEl);
    if (src && navigator.clipboard) {
      try { await navigator.clipboard.writeText(src.textContent); toast('Copied MCP prompt to clipboard.'); }
      catch { toast('Select and copy from the box above.'); }
    } else { toast('Select and copy from the box above.'); }
    return;
  }
  if (e.target.id === 'saveDecisionBtn' && activeId) {
    R[activeId].resolved = true;
    toast('Decision (' + R[activeId].chosen + ') recorded.');
    renderAll();
    return;
  }
  if (e.target.id === 'reopenDecisionBtn' && activeId) {
    R[activeId].resolved = false;
    toast('Item re-opened.');
    renderAll();
    return;
  }
  if (e.target.id === 'exportBtn' || e.target.id === 'openExportFromDrawer') {
    activeId = null; showExport = true; renderDrawer(); return;
  }
  if (e.target.id === 'dlJsonBtn') {
    const decided = D.items.filter(it => R[it.id].resolved).map(it => ({
      key: it.key, issue: it.label, citation: it.citation, chosen: R[it.id].chosen,
      action: R[it.id].opts[R[it.id].chosen], rationaleLocalOnly: R[it.id].rationale || undefined
    }));
    downloadBlob('common-ground-decisions.json', 'application/json', JSON.stringify({ title: D.title, decisions: decided }, null, 2) + '\\n');
    toast('Downloaded common-ground-decisions.json');
    return;
  }
  if (e.target.id === 'dlCsvBtn') {
    const csvCell = v => '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"';
    const rows = [['Key', 'Issue', 'Details', 'Citation', 'Status', 'Chosen', 'Action']];
    for (const it of D.items) {
      const st = R[it.id];
      rows.push([it.key, it.label, it.details, it.citation, st.resolved ? 'Decided' : 'Unresolved', st.resolved ? st.chosen : '', st.resolved ? st.opts[st.chosen] : '']);
    }
    downloadBlob('common-ground-flagged.csv', 'text/csv', rows.map(r => r.map(csvCell).join(',')).join('\\n') + '\\n');
    toast('Downloaded common-ground-flagged.csv');
    return;
  }
  if (e.target.id === 'themeBtn') {
    const dark = document.documentElement.dataset.theme !== 'light';
    document.documentElement.dataset.theme = dark ? 'light' : 'dark';
    e.target.textContent = dark ? 'Obsidian' : 'Paper Light';
  } else if (e.target.id === 'scaleDown' || e.target.id === 'scaleUp') {
    scale = Math.max(85, Math.min(150, scale + (e.target.id === 'scaleUp' ? 5 : -5)));
    document.documentElement.style.fontSize = scale + '%';
  }
});

document.addEventListener('input', e => {
  if (!activeId) return;
  if (e.target.id === 'ratBox') { R[activeId].rationale = e.target.value; }
  else if (e.target.dataset && e.target.dataset.editOpt) {
    R[activeId].opts[e.target.dataset.editOpt] = e.target.value;
    const pb = document.getElementById('itemPromptBox');
    if (pb) pb.textContent = buildMcpPrompt(D.items.find(x => x.id === activeId), R[activeId]);
  }
});

document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && (activeId || showExport)) { activeId = null; showExport = false; renderDrawer(); return; }
  if ((e.key === 'Enter' || e.key === ' ') && e.target.dataset && e.target.dataset.open) {
    e.preventDefault(); showExport = false; activeId = e.target.dataset.open; renderDrawer();
  }
});

renderAll();
})();
</script>
</body>
</html>
`;
}
