// SPDX-License-Identifier: Apache-2.0
/**
 * Common Ground — Deterministic User-Shaped View Generator (Zero External Dependencies)
 *
 * Designed specifically for narrow side panes (Open WebUI Artifacts, MCP Apps, or local browser):
 * - Single ultra-minimal Finder + Explorer toolbar: Back (←), Up (↑), Home (⌂), clickable
 *   breadcrumbs, compact view switcher, Export, and a tucked-away Display popover (Theme / A− A+)
 * - Full-pane in-place drill-down (zero nested drawers)
 * - Clicking anywhere inside an a / b / c option row selects it immediately without losing cursor focus
 *
 * Security invariants:
 * - Zero external URLs (connect-src 'none', font-src 'none', script-src 'unsafe-inline').
 * - Strict HTML escaping on all dynamic strings and embedded JSON (< -> \u003c).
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
      costCurrency: m.costCurrency || null,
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
      costCurrency: x.costCurrency || null,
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
      costCurrency: x.costCurrency || null,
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
      costCurrency: d.costCurrency || null,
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
      costCurrency: d.costCurrency || null,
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
  --on-accent:#0b0d0e;--focus:#9ad9b4;--shadow:0 16px 40px rgba(0,0,0,.5);
}
html[data-theme="light"]{
  color-scheme:light;
  --canvas:#f6f5f0;--rail:#eeede6;--surface:#faf9f6;--card:#ffffff;--raise:#f0efe9;
  --border:rgba(0,0,0,.10);--border-strong:rgba(0,0,0,.20);
  --text:#1b2320;--muted:#4f5a55;
  --sage:#286845;--sage-soft:rgba(40,104,69,.10);
  --amber:#8a5812;--amber-soft:rgba(138,88,18,.10);
  --danger:#a3352a;--danger-soft:rgba(163,53,42,.08);
  --on-accent:#ffffff;--focus:#1f5d3c;--shadow:0 14px 32px rgba(30,25,18,.16);
}
*,*::before,*::after{box-sizing:border-box}
html{scrollbar-gutter:stable;min-height:100%;background:var(--canvas);color:var(--text);
  font:400 .9375rem/1.5 system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
body{margin:0;background:var(--canvas);color:var(--text)}
.mono{font-family:ui-monospace,"Cascadia Mono","SF Mono",Menlo,Consolas,monospace;font-size:.82rem}
button,input,textarea{font:inherit;color:inherit}
button{cursor:pointer}
:focus-visible{outline:2px solid var(--focus);outline-offset:2px}
.row{display:flex;align-items:center;gap:.4rem;flex-wrap:wrap}
.spacer{flex:1}
.muted{color:var(--muted)}
.tiny{font-size:.78rem}
.cta{font-size:.78rem;color:var(--sage);font-weight:600}

/* Single ultra-minimal macOS Finder + Windows Explorer top bar */
.chrome{position:sticky;top:0;z-index:25;background:var(--rail);border-bottom:1px solid var(--border);padding:.45rem .85rem}
.chrome-in{width:min(64rem,100%);margin:0 auto;display:flex;align-items:center;gap:.35rem;flex-wrap:wrap;position:relative}
.nav-grp{display:inline-flex;align-items:center;gap:2px;background:var(--canvas);border:1px solid var(--border);border-radius:8px;padding:2px}
.nav-ic{width:1.75rem;height:1.65rem;display:grid;place-items:center;border:0;border-radius:6px;
  background:transparent;color:var(--text);font-size:.88rem;padding:0}
.nav-ic:hover:not(:disabled){background:var(--card);color:var(--sage)}
.nav-ic:disabled{opacity:.3;cursor:not-allowed}
.crumbs{display:flex;align-items:center;gap:.18rem;flex-wrap:wrap;font-size:.82rem;min-width:0;padding-left:.25rem}
.crumb{border:0;background:transparent;color:var(--muted);padding:.16rem .38rem;border-radius:6px;max-width:14rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.crumb:hover{background:var(--card);color:var(--text)}
.crumb.cur{color:var(--text);font-weight:600;cursor:default}
.crumb.cur:hover{background:transparent}
.sep{color:var(--muted);opacity:.45;font-size:.75rem;user-select:none}

.seg{display:inline-flex;background:var(--canvas);border:1px solid var(--border);border-radius:8px;padding:2px}
.seg button{border:0;background:transparent;color:var(--muted);padding:.22rem .55rem;border-radius:6px;font-size:.77rem;font-weight:600}
.seg button.on{background:var(--card);color:var(--text)}
.icon-btn{height:1.85rem;padding:0 .55rem;display:inline-flex;align-items:center;gap:.3rem;border-radius:8px;
  border:1px solid var(--border);background:var(--card);color:var(--muted);font-size:.78rem;font-weight:550}
.icon-btn:hover{border-color:var(--sage);color:var(--text)}
.icon-btn.has-n{color:var(--sage);border-color:var(--sage)}

.pop{position:absolute;right:0;top:calc(100% + .4rem);z-index:40;width:15.5rem;background:var(--card);
  border:1px solid var(--border-strong);border-radius:12px;padding:.75rem .85rem;box-shadow:var(--shadow)}
.pop-row{display:flex;align-items:center;justify-content:space-between;gap:.5rem;padding:.35rem 0}
.pop-row+.pop-row{border-top:1px solid var(--border)}

.wrap{width:min(64rem,100%);margin:0 auto;padding:1rem .95rem 2.2rem}
.btn{display:inline-flex;align-items:center;gap:.35rem;border:1px solid var(--border-strong);background:var(--card);color:var(--text);border-radius:8px;padding:.32rem .66rem;font-size:.8rem;white-space:nowrap}
.btn:hover:not(:disabled){border-color:var(--sage)}
.btn.primary{background:var(--sage);color:var(--on-accent);border-color:transparent;font-weight:650}
.btn:disabled{opacity:.42;cursor:not-allowed}
.chip{border:1px solid var(--border-strong);background:var(--surface);color:var(--muted);border-radius:999px;padding:.22rem .68rem;font-size:.78rem;font-weight:600}
.chip.on{background:var(--sage-soft);color:var(--sage);border-color:var(--sage)}

.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(11.5rem,1fr));gap:.7rem;margin-bottom:1rem}
.kpi{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:.8rem .95rem;text-align:left;width:100%}
.kpi.click{cursor:pointer;transition:border-color .12s,transform .12s}
.kpi.click:hover{border-color:var(--sage);transform:translateY(-1px)}
.kpi .lbl{font-size:.74rem;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.kpi .val{font-size:1.4rem;font-weight:700;margin-top:.18rem}
.kpi.amber{border-color:var(--amber);background:var(--amber-soft)}
.kpi.sage{border-color:var(--sage);background:var(--sage-soft)}

.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:.9rem 1rem;margin-bottom:.75rem}
.card h2{margin:0 0 .45rem;font-size:.95rem}
.card.act{cursor:pointer;transition:border-color .12s}
.card.act:hover{border-color:var(--sage)}
.card.resolved{border-color:var(--sage);opacity:.9}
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
table.dt tbody tr.done td{opacity:.8}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(19rem,1fr));gap:.75rem}

.sec-h{font-size:.75rem;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);margin:1rem 0 .45rem}
.sec-h:first-child{margin-top:0}
table.cmp{width:100%;table-layout:fixed;border-collapse:collapse;font-size:.84rem;border:1px solid var(--border);border-radius:9px;overflow:hidden}
table.cmp th,table.cmp td{text-align:left;padding:.52rem .6rem;border-bottom:1px solid var(--border);word-break:break-word}
table.cmp th{background:var(--surface);color:var(--muted);font-size:.76rem}
table.cmp tr.diff td{background:var(--amber-soft)}

/* Full-row clickable a/b/c option box */
.opt{display:grid;grid-template-columns:2rem minmax(0,1fr);gap:.55rem;align-items:center;padding:.5rem .6rem;
  border:1px solid var(--border);border-radius:10px;background:var(--surface);margin-bottom:.45rem;cursor:pointer;transition:border-color .12s,background .12s}
.opt:hover{border-color:var(--border-strong)}
.opt.on{border-color:var(--sage);background:var(--sage-soft)}
.opt button{width:2rem;height:2rem;border-radius:7px;border:1px solid var(--border-strong);background:var(--card);
  font-family:ui-monospace,Consolas,monospace;font-weight:700}
.opt.on button{background:var(--sage);color:var(--on-accent);border-color:transparent}
.opt input{border:0;background:transparent;width:100%;font-size:.85rem;outline:none;cursor:pointer}
.opt input:focus{cursor:text}
textarea.in{width:100%;background:var(--surface);border:1px solid var(--border-strong);border-radius:9px;padding:.5rem .65rem;font-size:.85rem;resize:vertical}
pre.code{margin:.4rem 0 0;background:var(--surface);border:1px solid var(--border);border-radius:9px;padding:.65rem;
  font-size:.78rem;overflow:auto;scrollbar-gutter:stable;max-height:13rem;white-space:pre-wrap;word-break:break-word}
.act-foot{display:flex;align-items:center;justify-content:space-between;gap:.6rem;flex-wrap:wrap;
  margin-top:1rem;padding-top:.85rem;border-top:1px solid var(--border)}
.toast{position:fixed;right:1rem;bottom:1rem;z-index:60;background:var(--raise);border:1px solid var(--border-strong);
  border-left:3px solid var(--sage);border-radius:10px;padding:.55rem .85rem;font-size:.84rem;box-shadow:var(--shadow)}
</style>
</head>
<body>
<nav class="chrome" aria-label="Workspace navigation">
  <div class="chrome-in" id="navBar"></div>
</nav>
<main class="wrap" id="root"></main>
<div id="toastRoot" aria-live="polite"></div>
<script id="cgData" type="application/json">${safeJsonForScript(payload)}</script>
<script>
'use strict';
(() => {
const D = JSON.parse(document.getElementById('cgData').textContent);
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmtUsd = (c, cur) => {
  const neg = c < 0 ? '-' : '';
  const num = (Math.abs(c) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  if (cur === 'EUR') return neg + '€' + num;
  if (cur === 'GBP') return neg + '£' + num;
  if (cur === 'JPY') return neg + '¥' + num;
  if (cur === 'INR') return neg + '₹' + num;
  if (cur === 'KRW') return neg + '₩' + num;
  if (cur && cur !== 'USD') return neg + cur + ' ' + num;
  return neg + '$' + num;
};

let cur = { screen: D.defaultView || 'summary', filter: 'all', itemId: null, listMode: 'table' };
const historyStack = [];
let scale = 100;
let showDisplayPop = false;

const R = {};
for (const it of D.items) {
  R[it.id] = { chosen: 'a', opts: { ...it.defaultOpts }, rationale: '', resolved: false };
}

function sameState(a, b) {
  return a.screen === b.screen && a.filter === b.filter && a.itemId === b.itemId && a.listMode === b.listMode;
}

function go(next) {
  const merged = { ...cur, ...next };
  if (merged.screen === 'table' || merged.screen === 'cards') merged.listMode = merged.screen;
  showDisplayPop = false;
  if (sameState(cur, merged)) { renderNavBar(); return; }
  historyStack.push({ ...cur });
  if (historyStack.length > 50) historyStack.shift();
  cur = merged;
  render();
  window.scrollTo({ top: 0, behavior: 'instant' });
}

function goBack() {
  if (!historyStack.length) return;
  showDisplayPop = false;
  cur = historyStack.pop();
  render();
  window.scrollTo({ top: 0, behavior: 'instant' });
}

function canGoUp() { return cur.screen !== 'summary'; }

function goUp() {
  if (!canGoUp()) return;
  if (cur.screen === 'item' || cur.screen === 'export') {
    go({ screen: cur.listMode || 'table', itemId: null });
  } else {
    go({ screen: 'summary', filter: 'all', itemId: null });
  }
}

function goHome() {
  if (cur.screen === 'summary' && cur.filter === 'all' && !cur.itemId) return;
  go({ screen: 'summary', filter: 'all', itemId: null });
}

function toast(msg) {
  const el = document.getElementById('toastRoot');
  el.innerHTML = '<div class="toast">' + esc(msg) + '</div>';
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { el.innerHTML = ''; }, 2400);
}

function resolvedCount() { return D.items.filter(it => R[it.id] && R[it.id].resolved).length; }

function filtered() {
  if (cur.filter === 'all') return D.items;
  if (cur.filter === 'unresolved') return D.items.filter(x => !R[x.id].resolved);
  return D.items.filter(x => x.kind === cur.filter);
}

function filterLabel(f) {
  if (f === 'unresolved') return 'Unresolved';
  if (f === 'mismatch') return 'Mismatches';
  if (f === 'missing_left') return 'Only in ' + D.right.name;
  if (f === 'missing_right') return 'Only in ' + D.left.name;
  if (f === 'duplicate') return 'Duplicates';
  return 'All Flagged';
}

function badgeCls(k) { return k === 'duplicate' ? 'bad' : 'warn'; }

function buildMcpPrompt(it, st) {
  const optText = st.chosen ? st.opts[st.chosen] : '';
  return 'Use cg_propose_decision for ' + it.key + ' (' + it.citation + '):\\n' +
    'Question: Resolve ' + it.label.toLowerCase() + ' for ' + it.key + '?\\n' +
    'a) ' + st.opts.a + '\\n' +
    'b) ' + st.opts.b + '\\n' +
    'c) ' + st.opts.c + '\\n' +
    'Selected: ' + (st.chosen || 'a') + (optText ? ' (' + optText + ')' : '');
}

// Select option in-place without destroying the focused input element
function selectItemOption(k) {
  if (cur.screen !== 'item' || !cur.itemId || !['a', 'b', 'c'].includes(k)) return;
  const st = R[cur.itemId];
  st.chosen = k;
  document.querySelectorAll('.opt[data-pick-opt]').forEach(el => {
    el.classList.toggle('on', el.dataset.pickOpt === k);
  });
  const saveBtn = document.getElementById('saveDecisionBtn');
  if (saveBtn) saveBtn.textContent = (st.resolved ? 'Update Decision (' : 'Record Decision (') + k + ')';
  const pb = document.getElementById('itemPromptBox');
  if (pb) pb.textContent = buildMcpPrompt(D.items.find(x => x.id === cur.itemId), st);
}

function renderNavBar() {
  const doneN = resolvedCount();
  const dark = document.documentElement.dataset.theme !== 'light';
  const crumbs = [{ lbl: 'Summary', act: 'home', current: cur.screen === 'summary' }];
  if (cur.screen === 'table' || cur.screen === 'cards') {
    crumbs.push({ lbl: filterLabel(cur.filter), act: null, current: true });
  } else if (cur.screen === 'item') {
    const it = D.items.find(x => x.id === cur.itemId);
    crumbs.push({ lbl: filterLabel(cur.filter), act: 'up', current: false });
    crumbs.push({ lbl: it ? it.key : 'Item', act: null, current: true });
  } else if (cur.screen === 'export') {
    crumbs.push({ lbl: 'Export', act: null, current: true });
  }

  document.getElementById('navBar').innerHTML =
    '<div class="nav-grp">' +
      '<button type="button" class="nav-ic" id="navBack" title="Back (Alt+Left)" aria-label="Back"' + (historyStack.length ? '' : ' disabled') + '>←</button>' +
      '<button type="button" class="nav-ic" id="navUp" title="Up one level (Alt+Up)" aria-label="Up one level"' + (canGoUp() ? '' : ' disabled') + '>↑</button>' +
      '<button type="button" class="nav-ic" id="navHome" title="Home (Summary)" aria-label="Home"' + (cur.screen === 'summary' ? ' disabled' : '') + '>⌂</button>' +
    '</div>' +
    '<div class="crumbs">' + crumbs.map((c, idx) =>
      (idx > 0 ? '<span class="sep">/</span>' : '') +
      (c.current
        ? '<span class="crumb cur" title="' + esc(c.lbl) + '">' + esc(c.lbl) + '</span>'
        : '<button type="button" class="crumb" data-crumb="' + c.act + '" title="' + esc(c.lbl) + '">' + esc(c.lbl) + '</button>')
    ).join('') + '</div>' +
    '<span class="spacer"></span>' +
    '<div class="seg" role="tablist" aria-label="View mode">' +
      '<button type="button" data-top-view="summary" class="' + (cur.screen === 'summary' ? 'on' : '') + '">Summary</button>' +
      '<button type="button" data-top-view="table" class="' + (cur.screen === 'table' ? 'on' : '') + '">Table</button>' +
      '<button type="button" data-top-view="cards" class="' + (cur.screen === 'cards' ? 'on' : '') + '">Cards</button>' +
    '</div>' +
    '<button type="button" class="icon-btn ' + (doneN ? 'has-n' : '') + '" id="exportBtn" title="Export Action Plan">' +
      (doneN ? ('Export ' + doneN + '/' + D.items.length) : 'Export') +
    '</button>' +
    '<button type="button" class="icon-btn" id="displayBtn" title="Display settings" aria-label="Display settings" aria-expanded="' + (showDisplayPop ? 'true' : 'false') + '">⚙</button>' +
    (showDisplayPop ? '<div class="pop" id="displayPop">' +
      '<div class="pop-row"><span class="tiny muted">Theme</span><button type="button" class="btn" id="themeBtn">' + (dark ? 'Paper Light' : 'Obsidian') + '</button></div>' +
      '<div class="pop-row"><span class="tiny muted">Text (' + scale + '%)</span><div class="row"><button type="button" class="btn" id="scaleDown">A−</button><button type="button" class="btn" id="scaleUp">A+</button></div></div>' +
    '</div>' : '');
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
    '<button type="button" class="chip ' + (cur.filter === k ? 'on' : '') + '" data-filter="' + k + '">' + esc(lbl) + '</button>'
  ).join('') + '</div>';
}

function renderItemScreen(it) {
  const st = R[it.id];
  const allCols = Array.from(new Set([
    ...Object.keys(it.leftRecord || {}),
    ...Object.keys(it.rightRecord || {})
  ]));
  const diffSet = new Set(it.diffCols || []);
  const curIdx = D.items.findIndex(x => x.id === it.id);
  const nextUnresolved = D.items.slice(curIdx + 1).concat(D.items.slice(0, curIdx)).find(x => !R[x.id].resolved);
  const mcpPrompt = buildMcpPrompt(it, st);

  return '<section class="card">' +
    '<div class="row" style="justify-content:space-between;margin-bottom:.35rem">' +
      '<div class="row"><strong class="mono" style="font-size:1rem">' + esc(it.key) + '</strong>' +
      (st.resolved ? '<span class="badge ok">Decided (' + esc(st.chosen) + ')</span>' : '<span class="badge ' + badgeCls(it.kind) + '">' + esc(it.label) + '</span>') +
      (it.costCents !== null ? '<span class="badge warn">' + esc(fmtUsd(it.costCents, it.costCurrency || (D.costImpact && D.costImpact.currency))) + '</span>' : '') + '</div>' +
      '<span class="tiny mono muted">' + esc(it.citation) + '</span>' +
    '</div>' +

    '<div class="sec-h">Side-by-Side Source Evidence</div>' +
    (allCols.length ? '<div class="tbl-wrap"><table class="cmp"><colgroup><col style="width:24%"><col style="width:38%"><col style="width:38%"></colgroup>' +
      '<thead><tr><th>Field</th><th>' + esc(D.left.name) + '</th><th>' + esc(D.right.name) + '</th></tr></thead><tbody>' +
      allCols.map(col => {
        const lv = it.leftRecord && it.leftRecord[col] !== undefined ? it.leftRecord[col] : '— (missing)';
        const rv = it.rightRecord && it.rightRecord[col] !== undefined ? it.rightRecord[col] : '— (missing)';
        return '<tr class="' + (diffSet.has(col) ? 'diff' : '') + '"><td class="muted">' + esc(col) + '</td><td class="mono">' + esc(lv) + '</td><td class="mono">' + esc(rv) + '</td></tr>';
      }).join('') + '</tbody></table></div>' : '<p class="tiny muted">' + esc(it.details) + '</p>') +

    '<div class="sec-h">Resolve This Item (Click anywhere on an option to select)</div>' +
    ['a', 'b', 'c'].map(k =>
      '<div class="opt ' + (st.chosen === k ? 'on' : '') + '" data-pick-opt="' + k + '">' +
        '<button type="button" data-pick-opt="' + k + '" aria-label="Select option ' + k + '">' + k + '</button>' +
        '<input type="text" data-edit-opt="' + k + '" value="' + esc(st.opts[k]) + '" aria-label="Option ' + k + '">' +
      '</div>'
    ).join('') +

    '<div class="sec-h">Private Rationale (Local-Only Note)</div>' +
    '<textarea class="in" id="ratBox" rows="2" placeholder="Optional context — stays local (_sd withheld when signed)…">' + esc(st.rationale) + '</textarea>' +

    '<div class="sec-h">Handoff to OpenCode / MCP (Human-Only Signing)</div>' +
    '<pre class="code" id="itemPromptBox">' + esc(mcpPrompt) + '</pre>' +
    '<div class="row" style="margin-top:.45rem"><button type="button" class="btn" data-copy-el="itemPromptBox">Copy MCP Prompt</button></div>' +

    '<div class="act-foot">' +
      '<div class="row">' +
        '<button type="button" class="btn primary" id="saveDecisionBtn">' + (st.resolved ? 'Update Decision (' + esc(st.chosen) + ')' : 'Record Decision (' + esc(st.chosen) + ')') + '</button>' +
        (st.resolved ? '<button type="button" class="btn" id="reopenDecisionBtn">Re-open</button>' : '') +
      '</div>' +
      '<div class="row">' +
        '<button type="button" class="btn" id="upFromItemBtn">↑ Up to List</button>' +
        (nextUnresolved ? '<button type="button" class="btn" data-open="' + esc(nextUnresolved.id) + '">Next Unresolved →</button>' : '<button type="button" class="btn primary" id="goExportBtn">Export Plan →</button>') +
      '</div>' +
    '</div>' +
  '</section>';
}

function renderExportScreen() {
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

  return '<section class="card">' +
    '<h2>Export Action Plan (' + decided.length + ' / ' + D.items.length + ' decided)</h2>' +
    '<p class="tiny muted" style="margin:0 0 .75rem">Zero-network offline export · paste the prompt into OpenCode / Open WebUI to stage RFC-0001 receipts for human sign-off.</p>' +
    '<div class="sec-h">OpenCode / MCP Handoff Prompt</div>' +
    '<pre class="code" id="batchPromptBox">' + esc(batchPrompt) + '</pre>' +
    '<div class="row" style="margin-top:.55rem">' +
      '<button type="button" class="btn primary" data-copy-el="batchPromptBox" ' + (decided.length ? '' : 'disabled') + '>Copy MCP Prompt</button>' +
      '<button type="button" class="btn" id="dlJsonBtn">Download Decisions JSON</button>' +
      '<button type="button" class="btn" id="dlCsvBtn">Download Flagged CSV</button>' +
    '</div>' +
    '<div class="sec-h">Structured Action Plan Preview</div>' +
    '<pre class="code">' + esc(JSON.stringify(planObj, null, 2)) + '</pre>' +
  '</section>';
}

function render() {
  renderNavBar();
  if (cur.screen === 'item') {
    const it = D.items.find(x => x.id === cur.itemId);
    document.getElementById('root').innerHTML = it ? renderItemScreen(it) : '<div class="card muted">Item not found.</div>';
    return;
  }
  if (cur.screen === 'export') {
    document.getElementById('root').innerHTML = renderExportScreen();
    return;
  }

  const ci = D.costImpact;
  const doneN = resolvedCount();
  const kpiHtml = '<section class="kpis">' +
    '<div class="kpi sage"><div class="lbl">Exact Matches</div><div class="val">' + D.exactMatches + '</div><div class="tiny muted">Join key: ' + esc(D.keyColumn || 'none') + '</div></div>' +
    '<button type="button" class="kpi click ' + (D.items.length ? 'amber' : 'sage') + '" data-jump-view="table" data-jump-filter="unresolved"><div class="lbl">Flagged Issues</div><div class="val">' + D.items.length + '</div><div class="tiny cta">Click to inspect &amp; resolve →</div></button>' +
    '<button type="button" class="kpi click ' + (doneN === D.items.length && D.items.length ? 'sage' : '') + '" data-jump-view="table" data-jump-filter="unresolved"><div class="lbl">Resolved Decisions</div><div class="val">' + doneN + ' / ' + D.items.length + '</div><div class="tiny muted">' + (doneN === D.items.length && D.items.length ? 'All items decided ✓' : (D.items.length - doneN) + ' remaining') + '</div></button>' +
    (ci ? '<button type="button" class="kpi click amber" data-jump-view="cards" data-jump-filter="all"><div class="lbl">Flagged Cost (' + esc(ci.period) + ')</div><div class="val">' + esc(ci.totalPeriodFormatted) + '</div><div class="tiny muted">' + (ci.annualizedFormatted ? esc(ci.annualizedFormatted) + '/yr annualized' : esc(ci.column)) + '</div></button>' : '') +
    '</section>';

  let body = kpiHtml;
  if (cur.screen === 'summary') {
    if (ci) {
      const per = ci.period === 'monthly' ? '/mo' : ci.period === 'annual' ? '/yr' : '';
      body += '<div class="card"><h2>Cost Variance Breakdown</h2>' +
        '<p style="margin:.2rem 0"><strong>' + ci.flaggedItems + ' flagged item(s)</strong> totaling <strong>' + esc(ci.totalPeriodFormatted + per) + '</strong>' +
        (ci.annualizedFormatted ? ' (<strong>' + esc(ci.annualizedFormatted) + '/yr annualized</strong>)' : '') + '.</p>' +
        (ci.onlyInSideCents ? '<button type="button" class="link-row" data-jump-view="table" data-jump-filter="missing_left"><span><strong>Unmatched rows</strong> · ' + esc(fmtUsd(ci.onlyInSideCents, ci.currency) + per) + '</span><span class="cta">Review →</span></button>' : '') +
        (ci.mismatchCents ? '<button type="button" class="link-row" data-jump-view="table" data-jump-filter="mismatch"><span><strong>Field / status mismatches</strong> · ' + esc(fmtUsd(ci.mismatchCents, ci.currency) + per) + '</span><span class="cta">Review →</span></button>' : '') +
        (ci.duplicateCents ? '<button type="button" class="link-row" data-jump-view="table" data-jump-filter="duplicate"><span><strong>Duplicate key rows</strong> · ' + esc(fmtUsd(ci.duplicateCents, ci.currency) + per) + '</span><span class="cta">Review →</span></button>' : '') +
        '</div>';
    }
    if (D.items.length) {
      body += '<div class="card"><h2>Actionable Queue</h2>' +
        D.items.slice(0, 8).map(it => {
          const st = R[it.id];
          return '<button type="button" class="link-row" data-open="' + esc(it.id) + '">' +
            '<span><strong class="mono">' + esc(it.key) + '</strong> · <span class="tiny muted">' + esc(it.details) + '</span></span>' +
            '<span class="row" style="flex:none">' + (st.resolved ? '<span class="badge ok">Decided (' + esc(st.chosen) + ')</span>' : '<span class="badge ' + badgeCls(it.kind) + '">' + esc(it.label) + '</span>') + '<span class="cta">Inspect →</span></span>' +
          '</button>';
        }).join('') + '</div>';
    }
    body += '<div class="card"><h2>' + esc(D.title) + '</h2>' +
      '<div class="tiny muted" style="margin-bottom:.25rem">' + esc(D.computedBy) + '</div>' +
      '<div class="tiny mono muted">' + esc(D.left.name) + ' · ' + D.left.rows + ' rows · ' + esc(D.left.hash.slice(0, 24)) + '…</div>' +
      '<div class="tiny mono muted">' + esc(D.right.name) + ' · ' + D.right.rows + ' rows · ' + esc(D.right.hash.slice(0, 24)) + '…</div></div>';
    if (D.numericFindings.length) {
      body += '<div class="card"><h2>Numeric Totals Variance</h2>' + D.numericFindings.map(f => '<div class="tiny">' + esc(f.summary) + '</div>').join('') + '</div>';
    }
  } else if (cur.screen === 'table') {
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
            '<div class="row" style="justify-content:space-between"><span class="tiny mono muted">' + esc(r.citation) + (r.costCents !== null ? ' · ' + esc(fmtUsd(r.costCents, r.costCurrency || (D.costImpact && D.costImpact.currency))) : '') + '</span><span class="cta">' + (st.resolved ? 'Review →' : 'Inspect &amp; Decide →') + '</span></div>' +
          '</article>';
        }).join('') + '</div>'
      : '<div class="card tiny muted">No items match this filter.</div>');
  }
  document.getElementById('root').innerHTML = body;
}

function downloadBlob(filename, mime, content) {
  const blob = new Blob([content], { type: mime });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

document.addEventListener('click', async e => {
  if (showDisplayPop && !e.target.closest('#displayPop') && !e.target.closest('#displayBtn')) {
    showDisplayPop = false; renderNavBar();
  }
  if (e.target.id === 'displayBtn') { showDisplayPop = !showDisplayPop; renderNavBar(); return; }
  if (e.target.id === 'navBack') { goBack(); return; }
  if (e.target.id === 'navUp' || e.target.id === 'upFromItemBtn') { goUp(); return; }
  if (e.target.id === 'navHome') { goHome(); return; }
  const cr = e.target.closest('[data-crumb]');
  if (cr) { if (cr.dataset.crumb === 'home') goHome(); else if (cr.dataset.crumb === 'up') goUp(); return; }
  const tv = e.target.closest('[data-top-view]');
  if (tv) { go({ screen: tv.dataset.topView, itemId: null }); return; }
  const jump = e.target.closest('[data-jump-view]');
  if (jump) { go({ screen: jump.dataset.jumpView, filter: jump.dataset.jumpFilter || 'all', itemId: null }); return; }
  const fb = e.target.closest('[data-filter]');
  if (fb) { go({ filter: fb.dataset.filter }); return; }
  const op = e.target.closest('[data-open]');
  if (op) { go({ screen: 'item', itemId: op.dataset.open }); return; }
  const pk = e.target.closest('[data-pick-opt]');
  if (pk && cur.screen === 'item' && cur.itemId) { selectItemOption(pk.dataset.pickOpt); return; }
  const cp = e.target.closest('[data-copy-el]');
  if (cp) {
    const src = document.getElementById(cp.dataset.copyEl);
    if (src && navigator.clipboard) {
      try { await navigator.clipboard.writeText(src.textContent); toast('Copied MCP prompt to clipboard.'); }
      catch { toast('Select and copy from the box above.'); }
    } else { toast('Select and copy from the box above.'); }
    return;
  }
  if (e.target.id === 'saveDecisionBtn' && cur.screen === 'item' && cur.itemId) {
    R[cur.itemId].resolved = true;
    toast('Decision (' + R[cur.itemId].chosen + ') recorded.');
    render();
    return;
  }
  if (e.target.id === 'reopenDecisionBtn' && cur.screen === 'item' && cur.itemId) {
    R[cur.itemId].resolved = false;
    toast('Item re-opened.');
    render();
    return;
  }
  if (e.target.id === 'exportBtn' || e.target.id === 'goExportBtn') {
    go({ screen: 'export', itemId: null }); return;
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
    const csvCell = v => {
      let s = String(v == null ? '' : v);
      if (/^[\\t\\r]/.test(s) || (/^[\\t\\r]*[=+\\-@]/.test(s) && !/^-\\d+(\\.\\d+)?$/.test(s))) s = "'" + s;
      return '"' + s.replace(/"/g, '""') + '"';
    };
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
    renderNavBar();
  } else if (e.target.id === 'scaleDown' || e.target.id === 'scaleUp') {
    scale = Math.max(85, Math.min(150, scale + (e.target.id === 'scaleUp' ? 5 : -5)));
    document.documentElement.style.fontSize = scale + '%';
    renderNavBar();
  }
});

document.addEventListener('focusin', e => {
  if (cur.screen === 'item' && cur.itemId && e.target.dataset && e.target.dataset.editOpt) {
    selectItemOption(e.target.dataset.editOpt);
  }
});

document.addEventListener('input', e => {
  if (cur.screen !== 'item' || !cur.itemId) return;
  if (e.target.id === 'ratBox') { R[cur.itemId].rationale = e.target.value; }
  else if (e.target.dataset && e.target.dataset.editOpt) {
    R[cur.itemId].opts[e.target.dataset.editOpt] = e.target.value;
    const pb = document.getElementById('itemPromptBox');
    if (pb) pb.textContent = buildMcpPrompt(D.items.find(x => x.id === cur.itemId), R[cur.itemId]);
  }
});

document.addEventListener('keydown', e => {
  if (e.altKey && e.key === 'ArrowLeft') { e.preventDefault(); goBack(); return; }
  if (e.altKey && e.key === 'ArrowUp') { e.preventDefault(); goUp(); return; }
  if (e.key === 'Escape') {
    if (showDisplayPop) { showDisplayPop = false; renderNavBar(); return; }
    if (cur.screen === 'item' || cur.screen === 'export') { goBack(); return; }
  }
  if ((e.key === 'Enter' || e.key === ' ') && e.target.dataset && e.target.dataset.open) {
    e.preventDefault(); go({ screen: 'item', itemId: e.target.dataset.open });
  }
});

render();
})();
</script>
</body>
</html>
`;
}

export { renderDeconstructionViewHtml } from './deconstruct_view.mjs';
