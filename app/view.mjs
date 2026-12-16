// SPDX-License-Identifier: Apache-2.0
/**
 * Common Ground — Deterministic User-Shaped View Generator (Zero External Dependencies)
 *
 * Renders any plain-code reconciliation result into a self-contained, strict-CSP interactive HTML
 * view with Executive Summary / Discrepancy Table / Action Cards switching, filter chips,
 * Obsidian Charcoal + Paper Light themes, and 85%–150% text scaling.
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

export function renderReconcileViewHtml(recon, options = {}) {
  const validViews = new Set(['summary', 'table', 'cards']);
  const defaultView = validViews.has(options.defaultView) ? options.defaultView : 'summary';
  const title = String(options.title || `Reconciliation: ${recon.left.name} vs ${recon.right.name}`).slice(0, 120);

  const items = [];
  for (const m of recon.fieldMismatches || []) {
    items.push({
      kind: 'mismatch',
      label: 'Mismatch',
      key: m.key,
      details: m.diffs.map(d => `${d.column}: "${d.leftValue}" vs "${d.rightValue}"`).join('; '),
      citation: (m.citations || []).join(' '),
      costCents: typeof m.costCents === 'number' ? m.costCents : null
    });
  }
  for (const x of recon.onlyInRight || []) {
    items.push({
      kind: 'missing_left',
      label: `Only in ${recon.right.name}`,
      key: x.key,
      details: `Present in ${recon.right.name}, missing from ${recon.left.name}`,
      citation: x.citation || '',
      costCents: typeof x.costCents === 'number' ? x.costCents : null
    });
  }
  for (const x of recon.onlyInLeft || []) {
    items.push({
      kind: 'missing_right',
      label: `Only in ${recon.left.name}`,
      key: x.key,
      details: `Present in ${recon.left.name}, missing from ${recon.right.name}`,
      citation: x.citation || '',
      costCents: typeof x.costCents === 'number' ? x.costCents : null
    });
  }
  for (const d of (recon.duplicateKeys && recon.duplicateKeys.right) || []) {
    items.push({
      kind: 'duplicate',
      label: 'Duplicate Key',
      key: d.key,
      details: `Duplicate in ${recon.right.name} at rows ${(d.rows || []).join(', ')}`,
      citation: `[rows ${(d.rows || []).join(', ')} · ${recon.right.name}]`,
      costCents: null
    });
  }
  for (const d of (recon.duplicateKeys && recon.duplicateKeys.left) || []) {
    items.push({
      kind: 'duplicate',
      label: 'Duplicate Key',
      key: d.key,
      details: `Duplicate in ${recon.left.name} at rows ${(d.rows || []).join(', ')}`,
      citation: `[rows ${(d.rows || []).join(', ')} · ${recon.left.name}]`,
      costCents: null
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
  --canvas:#0b0d0e;--rail:#101213;--surface:#141718;--card:#1a1d1f;
  --border:rgba(255,255,255,.09);--border-strong:rgba(255,255,255,.18);
  --text:#eaeeec;--muted:#98a29d;
  --sage:#5ea87e;--sage-soft:rgba(94,168,126,.14);
  --amber:#d8a24a;--amber-soft:rgba(216,162,74,.14);
  --danger:#ee8a7a;--on-accent:#0b0d0e;--focus:#9ad9b4;
}
html[data-theme="light"]{
  color-scheme:light;
  --canvas:#f6f5f0;--rail:#eeede6;--surface:#faf9f6;--card:#ffffff;
  --border:rgba(0,0,0,.10);--border-strong:rgba(0,0,0,.20);
  --text:#1b2320;--muted:#4f5a55;
  --sage:#286845;--sage-soft:rgba(40,104,69,.10);
  --amber:#8a5812;--amber-soft:rgba(138,88,18,.10);
  --danger:#a3352a;--on-accent:#ffffff;--focus:#1f5d3c;
}
*,*::before,*::after{box-sizing:border-box}
html{scrollbar-gutter:stable;min-height:100%;background:var(--canvas);color:var(--text);
  font:400 .9375rem/1.5 system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
body{margin:0;padding:1.25rem;background:var(--canvas);color:var(--text)}
.wrap{width:min(64rem,100%);margin:0 auto}
.mono{font-family:ui-monospace,"Cascadia Mono","SF Mono",Menlo,Consolas,monospace;font-size:.82rem}
button{font:inherit;color:inherit;cursor:pointer}
:focus-visible{outline:2px solid var(--focus);outline-offset:2px}
.top{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.75rem;margin-bottom:1rem;padding-bottom:.8rem;border-bottom:1px solid var(--border)}
.top h1{margin:0;font-size:1.2rem;font-weight:650;letter-spacing:-.01em}
.sub{font-size:.8rem;color:var(--muted);margin-top:.15rem}
.row{display:flex;align-items:center;gap:.45rem;flex-wrap:wrap}
.seg{display:inline-flex;background:var(--rail);border:1px solid var(--border);border-radius:9px;padding:2px}
.seg button{border:0;background:transparent;color:var(--muted);padding:.3rem .7rem;border-radius:7px;font-size:.82rem;font-weight:600}
.seg button.on{background:var(--card);color:var(--text)}
.btn{border:1px solid var(--border-strong);background:var(--card);color:var(--text);border-radius:8px;padding:.3rem .62rem;font-size:.8rem}
.btn:hover{border-color:var(--sage)}
.chip{border:1px solid var(--border-strong);background:var(--surface);color:var(--muted);border-radius:999px;padding:.2rem .65rem;font-size:.78rem;font-weight:600}
.chip.on{background:var(--sage-soft);color:var(--sage);border-color:var(--sage)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(12rem,1fr));gap:.75rem;margin-bottom:1rem}
.kpi{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:.85rem .95rem}
.kpi .lbl{font-size:.76rem;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.kpi .val{font-size:1.45rem;font-weight:700;margin-top:.2rem}
.kpi.amber{border-color:var(--amber);background:var(--amber-soft)}
.kpi.sage{border-color:var(--sage);background:var(--sage-soft)}
.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:.9rem 1rem;margin-bottom:.75rem}
.card h2{margin:0 0 .45rem;font-size:.96rem}
.badge{display:inline-flex;align-items:center;padding:.12rem .5rem;border-radius:999px;font-size:.74rem;font-weight:600;border:1px solid var(--border-strong);color:var(--muted)}
.badge.warn{color:var(--amber);border-color:var(--amber)}
.badge.bad{color:var(--danger);border-color:var(--danger)}
.badge.ok{color:var(--sage);border-color:var(--sage)}
.tbl-wrap{overflow-x:auto;scrollbar-gutter:stable}
table.dt{width:100%;table-layout:fixed;border-collapse:collapse;font-size:.84rem}
table.dt th,table.dt td{text-align:left;padding:.52rem .55rem;border-bottom:1px solid var(--border);vertical-align:top;word-break:break-word}
table.dt th{color:var(--muted);font-size:.76rem;font-weight:600}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(19rem,1fr));gap:.75rem}
.muted{color:var(--muted)}
.tiny{font-size:.78rem}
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
      <button type="button" class="btn" id="scaleDown" aria-label="Decrease text size">A−</button>
      <button type="button" class="btn" id="scaleUp" aria-label="Increase text size">A+</button>
      <button type="button" class="btn" id="themeBtn">Paper Light</button>
    </div>
  </header>
  <main id="root"></main>
</div>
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

function filtered() { return filter === 'all' ? D.items : D.items.filter(x => x.kind === filter); }

function badgeCls(k) { return k === 'duplicate' ? 'bad' : 'warn'; }

function filterBarHtml() {
  const counts = { all: D.items.length, mismatch: 0, missing_left: 0, missing_right: 0, duplicate: 0 };
  for (const it of D.items) if (counts[it.kind] !== undefined) counts[it.kind]++;
  const chips = [
    ['all', 'All (' + counts.all + ')'],
    ['mismatch', 'Mismatches (' + counts.mismatch + ')'],
    ['missing_left', 'Only in ' + D.right.name + ' (' + counts.missing_left + ')'],
    ['missing_right', 'Only in ' + D.left.name + ' (' + counts.missing_right + ')'],
    ['duplicate', 'Duplicates (' + counts.duplicate + ')']
  ].filter(([k]) => k === 'all' || counts[k] > 0);
  return '<div class="row" style="margin-bottom:.75rem">' + chips.map(([k, lbl]) =>
    '<button type="button" class="chip ' + (filter === k ? 'on' : '') + '" data-filter="' + k + '">' + esc(lbl) + '</button>'
  ).join('') + '</div>';
}

function render() {
  document.querySelectorAll('#viewSeg button').forEach(b => b.classList.toggle('on', b.dataset.view === view));
  const ci = D.costImpact;
  const kpiHtml = '<section class="kpis">' +
    '<div class="kpi sage"><div class="lbl">Exact Matches</div><div class="val">' + D.exactMatches + '</div><div class="tiny muted">Join key: ' + esc(D.keyColumn || 'none') + '</div></div>' +
    '<div class="kpi ' + (D.items.length ? 'amber' : 'sage') + '"><div class="lbl">Flagged Issues</div><div class="val">' + D.items.length + '</div><div class="tiny muted">Plain code · 0 AI math</div></div>' +
    (ci ? '<div class="kpi amber"><div class="lbl">Flagged Cost (' + esc(ci.period) + ')</div><div class="val">' + esc(ci.totalPeriodFormatted) + '</div><div class="tiny muted">' + (ci.annualizedFormatted ? esc(ci.annualizedFormatted) + '/yr annualized' : esc(ci.column)) + '</div></div>' : '') +
    '</section>';

  let body = kpiHtml;
  if (view === 'summary') {
    body += '<div class="card"><h2>Sources Checked</h2>' +
      '<div class="tiny mono muted">' + esc(D.left.name) + ' · ' + D.left.rows + ' rows · ' + esc(D.left.hash.slice(0, 24)) + '…</div>' +
      '<div class="tiny mono muted">' + esc(D.right.name) + ' · ' + D.right.rows + ' rows · ' + esc(D.right.hash.slice(0, 24)) + '…</div></div>';
    if (ci) {
      const per = ci.period === 'monthly' ? '/mo' : ci.period === 'annual' ? '/yr' : '';
      body += '<div class="card"><h2>Cost Variance Breakdown (Integer Cents)</h2>' +
        '<p style="margin:.2rem 0"><strong>' + ci.flaggedItems + ' flagged item(s)</strong> totaling <strong>' + esc(ci.totalPeriodFormatted + per) + '</strong>' +
        (ci.annualizedFormatted ? ' (<strong>' + esc(ci.annualizedFormatted) + '/yr annualized</strong>)' : '') + '.</p>' +
        '<ul style="margin:.4rem 0 0 1.2rem;padding:0">' +
        (ci.onlyInSideCents ? '<li>Unmatched rows: ' + esc(fmtUsd(ci.onlyInSideCents) + per) + '</li>' : '') +
        (ci.mismatchCents ? '<li>Field/status mismatches: ' + esc(fmtUsd(ci.mismatchCents) + per) + '</li>' : '') +
        (ci.duplicateCents ? '<li>Duplicate key rows: ' + esc(fmtUsd(ci.duplicateCents) + per) + '</li>' : '') +
        '</ul></div>';
    }
    if (D.numericFindings.length) {
      body += '<div class="card"><h2>Numeric Totals Variance</h2>' + D.numericFindings.map(f => '<div class="tiny">' + esc(f.summary) + '</div>').join('') + '</div>';
    }
    if (!D.items.length) {
      body += '<div class="card"><span class="badge ok">Clean</span> No discrepancies detected across compared exports.</div>';
    }
  } else if (view === 'table') {
    const rows = filtered();
    body += filterBarHtml() + '<div class="card tbl-wrap" style="padding:.5rem">' +
      (rows.length ? '<table class="dt"><colgroup><col style="width:24%"><col style="width:16%"><col style="width:36%"><col style="width:24%"></colgroup>' +
        '<thead><tr><th>Key</th><th>Status</th><th>Details</th><th>Citation</th></tr></thead><tbody>' +
        rows.map(r => '<tr><td class="mono">' + esc(r.key) + '</td><td><span class="badge ' + badgeCls(r.kind) + '">' + esc(r.label) + '</span></td><td>' + esc(r.details) + '</td><td class="mono tiny muted">' + esc(r.citation) + '</td></tr>').join('') +
        '</tbody></table>' : '<p class="tiny muted" style="padding:.5rem">No items match this filter.</p>') + '</div>';
  } else {
    const rows = filtered();
    body += filterBarHtml() + (rows.length
      ? '<div class="grid">' + rows.map(r =>
          '<article class="card"><div class="row" style="justify-content:space-between;margin-bottom:.4rem"><strong class="mono">' + esc(r.key) + '</strong><span class="badge ' + badgeCls(r.kind) + '">' + esc(r.label) + '</span></div>' +
          '<div style="font-size:.86rem;margin-bottom:.45rem">' + esc(r.details) + '</div>' +
          '<div class="tiny mono muted">' + esc(r.citation) + (r.costCents !== null ? ' · ' + esc(fmtUsd(r.costCents)) : '') + '</div></article>'
        ).join('') + '</div>'
      : '<div class="card tiny muted">No items match this filter.</div>');
  }
  document.getElementById('root').innerHTML = body;
}

document.addEventListener('click', e => {
  const vb = e.target.closest('[data-view]');
  if (vb) { view = vb.dataset.view; render(); return; }
  const fb = e.target.closest('[data-filter]');
  if (fb) { filter = fb.dataset.filter; render(); return; }
  if (e.target.id === 'themeBtn') {
    const dark = document.documentElement.dataset.theme !== 'light';
    document.documentElement.dataset.theme = dark ? 'light' : 'dark';
    e.target.textContent = dark ? 'Obsidian' : 'Paper Light';
  } else if (e.target.id === 'scaleDown' || e.target.id === 'scaleUp') {
    scale = Math.max(85, Math.min(150, scale + (e.target.id === 'scaleUp' ? 5 : -5)));
    document.documentElement.style.fontSize = scale + '%';
  }
});
render();
})();
</script>
</body>
</html>
`;
}
