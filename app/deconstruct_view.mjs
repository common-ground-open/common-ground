// SPDX-License-Identifier: Apache-2.0
/**
 * Common Ground — Portable Self-Contained Deconstruction Interface (Zero External Dependencies)
 *
 * A zero-install, single-file HTML deconstruction workspace:
 * 1. Import Gate & optional First-Launch Connect LLM card: drag-and-drop any local folder/files or
 *    run the bundled 13-format multi-subfolder demo import, with optional 1-click Proxy/Ollama setup.
 * 2. Calm 1-Click Focus Picker (Spend & Renewals, Access & Offboarding, Assets & CMDB Drift,
 *    Data Map & Links, Executive Brief) + Proportional Architecture Treemap + 3-Column X-Ray Flow Map
 *    + Plain-Code Cost Center & Numeric Totals Rollups.
 * 3. 3-Column Workspace: Slim Vertical Nav Rail (far left) | Collapsible Left Chat Pane |
 *    Right-Hand Data & Context Window with minimal Finder/Explorer breadcrumbs (`<-`, `^`, Home),
 *    full-pane drill-down, full-row clickable a/b/c resolution, and 5-Tab Action Pack.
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

export function renderDeconstructionViewHtml(model, options = {}) {
  const validViews = new Set(['map', 'findings', 'files', 'entities']);
  const defaultView = validViews.has(options.defaultView) ? options.defaultView : 'map';
  const skipLanding = Boolean(options.skipLanding);
  const validStages = new Set(['auth', 'import', 'focus', 'ready']);
  const initialStage = validStages.has(options.initialStage) ? options.initialStage : (skipLanding ? 'ready' : 'import');
  const authRequired = Boolean(options.authRequired);
  const liveToken = options.liveToken ? String(options.liveToken) : null;
  const title = String(options.title || `Common Ground — Deconstruction Interface (${model.rootName || 'workspace'})`).slice(0, 120);
  const cspConnect = (liveToken || authRequired) ? "'self'" : "'none'";

  const payload = {
    title,
    defaultView,
    skipLanding,
    initialStage,
    authRequired,
    isDemo: options.isDemo !== undefined ? Boolean(options.isDemo) : true,
    activeRolePack: String(options.activeRolePack || ''),
    rolePacks: Array.isArray(options.rolePacks) ? options.rolePacks : [],
    skippedFiles: Array.isArray(options.skippedFiles) ? options.skippedFiles : [],
    sourceStatuses: Array.isArray(options.sourceStatuses) ? options.sourceStatuses : [],
    workspaceFingerprint: String(options.workspaceFingerprint || ''),
    currentUser: options.currentUser || null,
    localMemberId: options.localMemberId ? String(options.localMemberId) : '',
    teamDecisions: options.teamDecisions || { overlays: [], byFindingId: {} },
    messageTriage: options.messageTriage || model.messageTriage || null,
    isTeamMode: Boolean(options.isTeamMode),
    changeDigest: options.changeDigest || null,
    snapshotHistory: Array.isArray(options.snapshotHistory) ? options.snapshotHistory : [],
    playbooks: Array.isArray(options.playbooks) ? options.playbooks : [],
    verification: options.verification || null,
    liveToken,
    rootName: model.rootName || 'workspace',
    computedBy: model.computedBy || 'plain-code (0 AI calls)',
    summary: model.summary,
    folders: model.folders || [],
    files: model.files || [],
    edges: model.edges || [],
    entities: model.entities || [],
    findings: model.findings || [],
    costCenterRollup: model.costCenterRollup || []
  };

  return `<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src ${liveToken || authRequired ? "'self' data:" : 'data:'}; connect-src ${cspConnect}; manifest-src ${liveToken || authRequired ? "'self'" : "'none'"}; font-src 'none'; object-src 'none'; frame-src 'none'; form-action 'none'; base-uri 'none'">
<meta name="theme-color" content="#0b0d0e">
${liveToken || authRequired ? '<link rel="manifest" href="/manifest.webmanifest">\n<link rel="icon" type="image/svg+xml" href="/icon.svg">' : ''}
<title>${esc(title)}</title>
<style>
html[data-theme="dark"]{
  color-scheme:dark;
  --canvas:#0b0d0e;--rail:#101213;--surface:#141718;--card:#1a1d1f;--raise:#222629;
  --border:rgba(255,255,255,.09);--border-strong:rgba(255,255,255,.20);
  --text:#eaeeec;--muted:#98a29d;
  --sage:#5ea87e;--sage-soft:rgba(94,168,126,.15);
  --amber:#d8a24a;--amber-soft:rgba(216,162,74,.15);
  --danger:#ee8a7a;--danger-soft:rgba(238,138,122,.14);
  --sky:#7ab6d9;--sky-soft:rgba(122,182,217,.15);
  --violet:#b298dc;--violet-soft:rgba(178,152,220,.15);
  --teal:#5ab7b2;--teal-soft:rgba(90,183,178,.15);
  --slate:#8d99a0;--slate-soft:rgba(141,153,160,.15);
  --on-accent:#0b0d0e;--focus:#9ad9b4;--shadow:0 16px 40px rgba(0,0,0,.5);
}
html[data-theme="light"]{
  color-scheme:light;
  --canvas:#f6f5f0;--rail:#eeede6;--surface:#faf9f6;--card:#ffffff;--raise:#f0efe9;
  --border:rgba(0,0,0,.10);--border-strong:rgba(0,0,0,.22);
  --text:#1b2320;--muted:#4f5a55;
  --sage:#286845;--sage-soft:rgba(40,104,69,.11);
  --amber:#8a5812;--amber-soft:rgba(138,88,18,.11);
  --danger:#a3352a;--danger-soft:rgba(163,53,42,.10);
  --sky:#1d5f86;--sky-soft:rgba(29,95,134,.11);
  --violet:#624296;--violet-soft:rgba(98,66,150,.11);
  --teal:#1f6f6a;--teal-soft:rgba(31,111,106,.11);
  --slate:#566066;--slate-soft:rgba(86,96,102,.12);
  --on-accent:#ffffff;--focus:#1f5d3c;--shadow:0 14px 32px rgba(30,25,18,.16);
}
*,*::before,*::after{box-sizing:border-box}
html{scrollbar-gutter:stable;height:100%;overflow:hidden;background:var(--canvas);color:var(--text);
  font:400 .9375rem/1.48 system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
body{margin:0;height:100%;display:flex;flex-direction:column;background:var(--canvas);color:var(--text);overflow:hidden}
body.drag-over::after{content:"Drop files to deconstruct locally (zero install · zero network)";
  position:fixed;inset:.85rem;z-index:95;border:2px dashed var(--sage);border-radius:16px;
  background:rgba(11,13,14,.88);color:#eaeeec;display:grid;place-items:center;font-weight:650;font-size:1.05rem;pointer-events:none}
.mono{font-family:ui-monospace,"Cascadia Mono","SF Mono",Menlo,Consolas,monospace;font-size:.8rem}
button,input,textarea{font:inherit;color:inherit}
button{cursor:pointer}
:focus-visible{outline:2px solid var(--focus);outline-offset:2px}
.row{display:flex;align-items:center;gap:.4rem;flex-wrap:wrap}
.spacer{flex:1}
.muted{color:var(--muted)}
.tiny{font-size:.76rem}
.cta{font-size:.77rem;color:var(--sage);font-weight:600}
.tip-i{display:inline-grid;place-items:center;width:1.05rem;height:1.05rem;border-radius:999px;
  border:1px solid var(--border-strong);color:var(--muted);font-size:.66rem;font-weight:700;cursor:help;vertical-align:middle;margin-left:.25rem}
.tip-i:hover,.tip-i:focus-visible{border-color:var(--sage);color:var(--sage)}

/* 3-Column Shell: Slim Vertical Nav Rail (far left) | Chat Pane (left) | Context Window (right) */
.shell{flex:1;min-height:0;display:flex;overflow:hidden}
.vrail{width:3.9rem;flex:none;background:var(--rail);border-right:1px solid var(--border);
  display:flex;flex-direction:column;align-items:center;padding:.5rem .3rem;gap:.25rem;position:relative;z-index:35}
.vrail[hidden]{display:none}
.r-btn{width:3.25rem;padding:.38rem .15rem;border:1px solid transparent;border-radius:9px;background:transparent;
  color:var(--muted);display:flex;flex-direction:column;align-items:center;gap:.12rem;position:relative;transition:background .12s,color .12s,border-color .12s}
.r-btn:hover{background:var(--card);color:var(--text)}
.r-btn.on{background:var(--sage-soft);border-color:rgba(94,168,126,.4);color:var(--sage)}
.r-ic{font-size:1rem;line-height:1}
.r-lbl{font-size:.61rem;font-weight:600;letter-spacing:.01em;white-space:nowrap}
.r-sep{width:2rem;height:1px;background:var(--border);margin:.2rem 0}
.r-dot{position:absolute;top:.28rem;right:.42rem;width:.42rem;height:.42rem;border-radius:999px;background:var(--sage)}
.r-dot.amber{background:var(--amber)}
.r-pop{position:absolute;left:calc(100% + .45rem);bottom:.45rem;z-index:55;width:16.5rem;background:var(--card);
  border:1px solid var(--border-strong);border-radius:12px;padding:.75rem .85rem;box-shadow:var(--shadow)}
.r-pop.wide-pop{width:22.5rem;max-height:82vh;overflow-y:auto;scrollbar-gutter:stable}
.team-box{margin-top:.35rem;padding:.52rem .58rem;border:1px solid var(--border);border-radius:8px;background:var(--bg);display:flex;flex-direction:column;gap:.45rem}
.team-invite-card{padding:.5rem .55rem;border:1px solid color-mix(in srgb,var(--sage) 45%,var(--border));border-radius:7px;background:var(--sage-soft);display:flex;flex-direction:column;gap:.35rem}
.team-user-row{display:flex;align-items:center;gap:.4rem;padding:.3rem 0;border-top:1px solid var(--border)}
.team-user-row:first-child{border-top:0;padding-top:0}
.chg-card{background:var(--card);border:1px solid color-mix(in srgb,var(--amber) 38%,var(--border));border-radius:11px;padding:.72rem .85rem;margin-bottom:.85rem}
.chg-card.quiet{border-color:var(--border)}
.chg-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(14.5rem,1fr));gap:.55rem;margin-top:.55rem}
.chg-col{background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:.5rem .6rem;min-width:0}
.chg-row{display:flex;align-items:center;gap:.35rem;padding:.24rem 0;border-top:1px solid var(--border);font-size:.77rem;min-width:0}
.chg-row:first-of-type{border-top:0}
.chg-link{background:none;border:0;color:var(--text);font:inherit;cursor:pointer;padding:0;text-align:left;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1;min-width:0}
.chg-link:hover{color:var(--sage);text-decoration:underline}
.pb-panel{background:var(--card);border:1px solid var(--border);border-radius:11px;padding:.78rem .88rem;margin-bottom:.85rem}
.pb-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(15.5rem,1fr));gap:.55rem;margin-top:.55rem}
.pb-card{background:var(--bg);border:1px solid var(--border);border-radius:9px;padding:.6rem .68rem;display:flex;flex-direction:column;gap:.35rem;min-width:0}
.pb-card.active{border-color:color-mix(in srgb,var(--sage) 55%,var(--border))}
.pb-form{margin-top:.6rem;padding:.65rem .72rem;background:var(--bg);border:1px solid var(--border);border-radius:9px;display:flex;flex-direction:column;gap:.48rem}
.pb-run{margin-top:.65rem;padding:.68rem .76rem;background:var(--bg);border:1px solid var(--border-strong);border-radius:9px}
.pb-chk-row{display:flex;align-items:flex-start;gap:.48rem;padding:.4rem 0;border-top:1px solid var(--border);font-size:.8rem}
.pb-chk-row:first-of-type{border-top:0}
.pb-chk-pill{flex-shrink:0;min-width:3.2rem;text-align:center}

.ctx-col{flex:1;min-width:0;display:flex;flex-direction:column;min-height:0;overflow:hidden}
.chrome{flex:none;z-index:25;background:var(--rail);border-bottom:1px solid var(--border);padding:.4rem .8rem}
.chrome-in{width:100%;display:flex;align-items:center;gap:.35rem;flex-wrap:wrap;position:relative}
.nav-grp{display:inline-flex;align-items:center;gap:2px;background:transparent;border:0;border-radius:8px;padding:0}
.nav-ic{width:1.72rem;height:1.62rem;display:grid;place-items:center;border:0;border-radius:6px;
  background:transparent;color:var(--muted);font-size:.86rem;padding:0}
.nav-ic:hover:not(:disabled){background:var(--card);color:var(--text)}
.nav-ic:disabled{opacity:.3;cursor:not-allowed}
.crumbs{display:flex;align-items:center;gap:.16rem;flex-wrap:wrap;font-size:.82rem;min-width:0;padding-left:.2rem}
.crumb{border:0;background:transparent;color:var(--muted);padding:.16rem .38rem;border-radius:6px;max-width:14rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.crumb:hover{background:var(--card);color:var(--text)}
.crumb.cur{color:var(--text);font-weight:600;cursor:default}
.crumb.cur:hover{background:transparent}
.sep{color:var(--muted);opacity:.45;font-size:.75rem;user-select:none}
.seg{display:inline-flex;background:var(--canvas);border:1px solid var(--border);border-radius:8px;padding:2px}
.seg button{border:0;background:transparent;color:var(--muted);padding:.2rem .52rem;border-radius:6px;font-size:.76rem;font-weight:600}
.seg button.on{background:var(--card);color:var(--text)}
.icon-btn{height:1.82rem;padding:0 .54rem;display:inline-flex;align-items:center;gap:.3rem;border-radius:8px;
  border:1px solid transparent;background:transparent;color:var(--muted);font-size:.76rem;font-weight:550;transition:background .12s,border-color .12s,color .12s}
.icon-btn:hover{background:var(--card);border-color:var(--border);color:var(--text)}
.icon-btn.on,.icon-btn.has-n{color:var(--sage);border-color:rgba(94,168,126,.45);background:var(--sage-soft)}
.pop-row{display:flex;align-items:center;justify-content:space-between;gap:.5rem;padding:.35rem 0}
.pop-row+.pop-row{border-top:1px solid var(--border)}

.pane-main{flex:1;min-width:0;overflow-y:auto;scrollbar-gutter:stable;padding:.9rem 1rem 2.2rem}
.pane-inner{width:min(74rem,100%);margin:0 auto}

/* First-Launch Connect LLM Highlight Card */
.llm-banner{width:min(42rem,100%);margin:0 auto 1.1rem;background:var(--surface);border:1px solid rgba(94,168,126,.36);
  border-radius:13px;padding:.82rem 1rem;text-align:left}
.llm-banner.ready{border-color:var(--sage);background:var(--sage-soft)}
.llm-banner h3{margin:0 0 .18rem;font-size:.9rem;font-weight:700;color:var(--text)}
.llm-grid{display:grid;grid-template-columns:1fr 1fr;gap:.5rem;margin-top:.55rem}
.llm-grid label{display:block;font-size:.71rem;color:var(--muted);margin-bottom:.16rem}
.ai-extrap{width:min(54rem,100%);margin:0 auto 1.1rem;background:var(--card);border:1px solid var(--border-strong);
  border-radius:14px;padding:.9rem 1.05rem;text-align:left}
.ai-extrap h3{margin:.15rem 0 .22rem;font-size:.96rem;font-weight:700;color:var(--text)}
.ai-extrap-sub{font-size:.82rem;color:var(--muted);line-height:1.45;margin:0 0 .6rem}
.ai-extrap-sec{margin-top:.55rem}
.ai-extrap-lbl{font-size:.68rem;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);margin-bottom:.32rem}
.ai-sugg-grid{display:flex;flex-wrap:wrap;gap:.42rem}
.ai-sugg-btn{border:1px solid rgba(94,168,126,.35);background:var(--sage-soft);color:var(--text);border-radius:9px;
  padding:.34rem .62rem;font-size:.77rem;font-weight:600;text-align:left;transition:border-color .12s,background .12s}
.ai-sugg-btn:hover{border-color:var(--sage);background:var(--raise)}
.ai-sugg-btn .why{display:block;font-size:.69rem;font-weight:400;color:var(--muted);margin-top:.08rem}

/* Landing / Portable Import Gate (shown before import; zero chat sidebar) */
.landing{min-height:100%;display:grid;place-items:center;padding:1.8rem 1rem}
.drop-card{width:min(38rem,100%);background:transparent;border:0;border-radius:0;
  padding:1.2rem .5rem;box-shadow:none;text-align:center}
.drop-card h1{margin:.5rem 0 .4rem;font-size:1.75rem;letter-spacing:-.025em;font-weight:720}
.drop-card p{margin:0 auto 1.35rem;max-width:32rem;color:var(--muted);font-size:.92rem;line-height:1.52}
.drop-zone{border:1.5px dashed var(--border-strong);border-radius:14px;background:var(--surface);
  padding:1.4rem 1.25rem;margin-bottom:1rem;transition:border-color .15s,background .15s}
.drop-zone.live-zone{border:1px solid var(--border);background:var(--surface)}
.drop-zone:hover{border-color:var(--sage);background:var(--card)}
.fmt-caption{font-size:.76rem;color:var(--muted);margin:.65rem 0 1.05rem;line-height:1.45}
.landing-sub-links{display:flex;justify-content:center;align-items:center;flex-wrap:wrap;gap:.35rem .85rem;margin:.85rem 0 .45rem}
.drop-actions{display:flex;justify-content:center;gap:.55rem;flex-wrap:wrap}
.scan-card{width:min(36rem,100%);background:var(--card);border:1px solid var(--border-strong);border-radius:16px;
  padding:1.4rem 1.6rem;box-shadow:var(--shadow)}
.scan-bar{height:.45rem;border-radius:999px;background:var(--surface);overflow:hidden;margin:.8rem 0}
.scan-fill{height:100%;background:var(--sage);border-radius:999px;transition:width .18s ease}
.scan-log{display:flex;flex-direction:column;gap:.28rem;margin-top:.6rem}
.scan-line{display:flex;align-items:center;gap:.45rem;font-size:.79rem;color:var(--muted)}
.scan-line.done{color:var(--text)}

/* Ultra-Calm Read-Only Breakdown + 1 / 2 / 3 Start Sheet */
.calm-wrap{width:min(42rem,100%);margin:0 auto;padding:1.8rem .5rem 2.4rem}
.calm-sheet{background:transparent;border:0;border-radius:0;padding:.2rem 0;box-shadow:none}
.calm-sheet h1{margin:.65rem 0 .32rem;font-size:1.52rem;letter-spacing:-.025em;font-weight:720}
.calm-summary{margin:0 0 .85rem;color:var(--muted);font-size:.88rem;line-height:1.52}
.calm-stats{display:flex;flex-wrap:wrap;align-items:center;gap:.45rem;padding:0 0 .8rem;background:transparent;border:0;border-bottom:1px solid var(--border);border-radius:0;margin-bottom:1.15rem}
.calm-llm-box{background:var(--surface);border:1px solid rgba(94,168,126,.36);border-radius:11px;padding:.72rem .85rem;margin-bottom:1rem}
.calm-safety-box{background:var(--surface);border:1px solid var(--border-strong);border-radius:11px;padding:.7rem .85rem;margin-bottom:1rem;font-size:.77rem}
.calm-safety-list{display:flex;flex-direction:column;gap:.24rem;max-height:8.5rem;overflow-y:auto;scrollbar-gutter:stable;margin-top:.4rem;padding-right:.2rem}
.calm-safety-row{display:flex;align-items:center;gap:.38rem;font-size:.74rem;padding:.18rem .35rem;border-radius:6px;background:var(--card);border:1px solid var(--border)}
.path-list{display:flex;flex-direction:column;gap:.55rem}
.path-item{width:100%;text-align:left;background:var(--surface);border:1px solid var(--border);border-radius:12px;
  padding:.82rem .95rem;display:flex;align-items:flex-start;gap:.75rem;transition:border-color .14s,background .14s}
button.path-item:hover{border-color:var(--sage);background:var(--raise)}
.path-num{width:1.55rem;height:1.55rem;flex:none;border-radius:999px;display:grid;place-items:center;font-size:.76rem;font-weight:750;
  background:var(--sage-soft);color:var(--sage);border:1px solid rgba(94,168,126,.4);margin-top:.05rem}
.path-body{flex:1;min-width:0}
.path-title{font-size:.92rem;font-weight:700;color:var(--text)}
.path-desc{font-size:.8rem;color:var(--muted);line-height:1.42;margin-top:.14rem}
.path-form{display:flex;gap:.42rem;margin-top:.55rem}
.path-in{flex:1;min-width:0;padding:.44rem .62rem;border-radius:8px;border:1px solid var(--border-strong);background:var(--canvas);color:var(--text);font-size:.84rem}
.calm-foot{display:flex;align-items:center;justify-content:center;flex-wrap:wrap;gap:.35rem .65rem;margin-top:.95rem;font-size:.76rem;color:var(--muted)}
.calm-sheet .starter{text-align:left;border-radius:10px;padding:.34rem .62rem;line-height:1.38}
.calm-link{border:0;background:transparent;color:var(--muted);padding:.12rem .22rem;border-radius:5px;font-size:.76rem;text-decoration:underline;text-underline-offset:2px}
.calm-link:hover{color:var(--sage)}

.cards-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(20rem,1fr));gap:.7rem}
.f-card{width:100%;text-align:left;background:var(--card);border:1px solid var(--border);border-radius:12px;
  padding:.88rem 1rem;display:flex;flex-direction:column;gap:.42rem;transition:border-color .14s,background .14s}
.f-card:hover{border-color:var(--sage);background:var(--raise)}
.f-card-title{font-weight:650;font-size:.9rem;color:var(--text)}
.f-card-desc{font-size:.82rem;color:var(--muted);line-height:1.45}
.cc-panel{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:.9rem 1rem;margin-bottom:.9rem}
.cc-panel h3{margin:0 0 .2rem;font-size:.95rem}
.cc-var-pos{color:var(--amber);font-weight:700}
.cc-var-ok{color:var(--sage);font-weight:650}

/* Format architecture pills — quiet monochrome hairlines so Sage/Amber stay strictly semantic */
.fmt{display:inline-flex;align-items:center;padding:.06rem .38rem;border-radius:5px;font-size:.68rem;font-weight:650;
  letter-spacing:.03em;font-family:ui-monospace,"Cascadia Mono",Menlo,Consolas,monospace;
  background:var(--surface);border:1px solid var(--border);color:var(--muted)}

.pill{display:inline-flex;align-items:center;gap:.22rem;padding:.08rem .44rem;border-radius:999px;font-size:.71rem;font-weight:600}
.p-amber{background:var(--amber-soft);color:var(--amber)}
.p-danger{background:var(--danger-soft);color:var(--danger)}
.p-sage{background:var(--sage-soft);color:var(--sage)}
.p-sky{background:var(--surface);border:1px solid var(--border);color:var(--muted)}
.p-muted{background:var(--surface);border:1px solid var(--border);color:var(--muted)}

/* KPI Strip */
.kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:.55rem;margin-bottom:.75rem}
.kpi{background:var(--card);border:1px solid var(--border);border-radius:11px;padding:.62rem .78rem}
.kpi .k{font-size:.69rem;color:var(--muted);text-transform:uppercase;letter-spacing:.05em}
.kpi .v{font-size:1.18rem;font-weight:700;margin-top:.1rem}
.kpi .s{font-size:.73rem;color:var(--muted);margin-top:.08rem}
.kpi.amber{border-color:rgba(216,162,74,.38)}.kpi.amber .v{color:var(--amber)}
.kpi.sage{border-color:rgba(94,168,126,.38)}.kpi.sage .v{color:var(--sage)}
.kpi.danger{border-color:rgba(238,138,122,.35)}.kpi.danger .v{color:var(--danger)}

/* Proportional BI & Architecture Treemap */
.wds-panel{background:var(--surface);border:1px solid var(--border);border-radius:13px;padding:.75rem .85rem;margin-bottom:.75rem}
.bi-bar{display:flex;align-items:center;gap:.42rem;flex-wrap:wrap;margin-top:.5rem;padding:.46rem .6rem;
  background:var(--card);border:1px solid var(--border);border-radius:10px}
.bi-lbl{font-size:.7rem;font-weight:650;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.bi-word{font-size:.77rem;font-weight:600;color:var(--muted)}
.bi-sel{height:1.82rem;max-width:15.5rem;padding:0 .48rem;border-radius:7px;border:1px solid var(--border-strong);
  background:var(--surface);color:var(--text);font-size:.76rem;font-weight:550}
.whatif-bar{display:flex;align-items:center;gap:.45rem;flex-wrap:wrap;margin-top:.5rem;padding:.46rem .62rem;
  background:var(--amber-soft);border:1px solid rgba(216,162,74,.42);border-radius:10px;font-size:.76rem}
.whatif-delta{font-weight:700;color:var(--amber)}
.wds-grid{display:grid;grid-template-columns:minmax(0,1fr) 13.5rem;gap:.75rem;margin-top:.55rem;align-items:stretch}
.treemap{position:relative;width:100%;height:16.4rem;background:var(--canvas);border:1px solid var(--border);
  border-radius:10px;overflow:hidden}
.tm-folder{position:absolute;border:1px solid var(--border-strong);border-radius:7px;background:rgba(255,255,255,.02);
  overflow:hidden;transition:border-color .14s,opacity .16s}
.tm-folder.dim{opacity:.25}
.tm-folder.lit{border-color:var(--sage)}
.tm-flbl{position:absolute;top:2px;left:5px;right:4px;font-size:.65rem;font-weight:700;color:var(--muted);
  white-space:nowrap;overflow:hidden;text-overflow:ellipsis;pointer-events:none;z-index:2;letter-spacing:.02em}
.tm-block{position:absolute;border:1px solid rgba(0,0,0,.38);border-radius:5px;padding:.22rem .34rem;text-align:left;
  display:flex;flex-direction:column;justify-content:space-between;overflow:hidden;color:var(--text);
  background-image:radial-gradient(circle at 26% 22%,rgba(255,255,255,.20),rgba(0,0,0,.18) 92%);
  transition:transform .12s,opacity .15s,box-shadow .14s,filter .14s}
html[data-theme="light"] .tm-block{border-color:rgba(255,255,255,.65);
  background-image:radial-gradient(circle at 26% 22%,rgba(255,255,255,.45),rgba(0,0,0,.05) 92%)}
.tm-block:hover{z-index:5;box-shadow:0 0 0 2px var(--text);filter:brightness(1.12)}
.tm-block.dim{opacity:.22}
.tm-block.lit{z-index:4;box-shadow:0 0 0 1.5px var(--text)}
.tm-name{font-size:.71rem;font-weight:700;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;line-height:1.2}
.tm-meta{display:flex;align-items:center;justify-content:space-between;gap:.2rem;font-size:.64rem;opacity:.92}
.tm-dot{width:.45rem;height:.45rem;border-radius:999px;flex:none;display:inline-block}
.tm-dot-conflict{background:var(--amber);box-shadow:0 0 0 2px rgba(216,162,74,.32)}
.tm-dot-drift{background:var(--danger);box-shadow:0 0 0 2px rgba(238,138,122,.32)}
.tm-dot-exc{background:var(--sage);box-shadow:0 0 0 2px rgba(94,168,126,.32)}

.bk-CSV{background-color:rgba(94,168,126,.36)}
.bk-TSV{background-color:rgba(90,183,178,.34)}
.bk-XLSX{background-color:rgba(70,152,108,.42)}
.bk-JSON{background-color:rgba(122,182,217,.36)}
.bk-JSONL{background-color:rgba(178,152,220,.36)}
.bk-XML{background-color:rgba(216,162,74,.36)}
.bk-YAML{background-color:rgba(82,152,196,.34)}
.bk-SQL{background-color:rgba(154,126,204,.38)}
.bk-LOG{background-color:rgba(206,136,68,.38)}
.bk-DOCX{background-color:rgba(98,154,202,.36)}
.bk-PPTX{background-color:rgba(216,162,74,.38)}
.bk-PDF{background-color:rgba(238,138,122,.36)}
.bk-RTF{background-color:rgba(178,152,220,.34)}
.bk-RDP{background-color:rgba(90,183,178,.36)}
.bk-JSONC{background-color:rgba(122,182,217,.36)}
.bk-EML{background-color:rgba(216,162,74,.42)}
.bk-HTML{background-color:rgba(90,183,178,.42)}
.bk-INI,.bk-TOML{background-color:rgba(141,153,160,.30)}
.bk-MD,.bk-TEXT{background-color:rgba(238,138,122,.34)}

.legend{display:flex;flex-direction:column;gap:.24rem;background:var(--card);border:1px solid var(--border);
  border-radius:10px;padding:.52rem .54rem;overflow-y:auto;scrollbar-gutter:stable;max-height:16.4rem}
.leg-row{display:flex;align-items:center;gap:.18rem}
.leg-row .leg-item{flex:1;min-width:0}
.leg-item{width:100%;display:flex;align-items:center;gap:.38rem;border:1px solid transparent;background:transparent;
  border-radius:7px;padding:.24rem .34rem;font-size:.74rem;text-align:left}
.leg-item:hover,.leg-item.on{background:var(--raise);border-color:var(--border-strong)}
.leg-x{flex:none;width:1.42rem;height:1.42rem;border-radius:6px;border:1px solid transparent;background:transparent;
  color:var(--muted);display:grid;place-items:center;font-size:.76rem;line-height:1}
.leg-x:hover{background:var(--raise);border-color:var(--border-strong);color:var(--text)}
.leg-row.excluded{opacity:.52}
.leg-row.excluded .leg-name{text-decoration:line-through}
.leg-row.excluded .leg-x{color:var(--sage);border-color:rgba(94,168,126,.38)}
.leg-sw{width:.68rem;height:.68rem;border-radius:3px;flex:none}
.leg-pct{margin-left:auto;font-size:.7rem;color:var(--muted)}
.bi-bars{margin-top:.6rem;background:var(--card);border:1px solid var(--border);border-radius:10px;padding:.58rem .72rem;display:flex;flex-direction:column;gap:.36rem}
.bi-bar-row{width:100%;display:grid;grid-template-columns:minmax(7.5rem,11rem) minmax(0,1fr) 7.5rem;align-items:center;gap:.55rem;
  border:1px solid transparent;background:transparent;border-radius:7px;padding:.24rem .35rem;text-align:left}
.bi-bar-row:hover,.bi-bar-row.on{background:var(--raise);border-color:var(--border-strong)}
.bi-bar-lbl{display:flex;align-items:center;gap:.35rem;font-size:.77rem;font-weight:600;min-width:0}
.bi-bar-lbl span:last-child{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bi-bar-track{height:.62rem;background:var(--surface);border-radius:999px;overflow:hidden;border:1px solid var(--border)}
.bi-bar-fill{height:100%;border-radius:999px;transition:width .18s ease}
.bi-bar-val{font-size:.73rem;text-align:right;white-space:nowrap}

/* Filter & X-Ray Flow Map */
.map-bar{display:flex;align-items:center;gap:.38rem;flex-wrap:wrap;margin-bottom:.6rem}
.chip{border:1px solid var(--border);background:var(--surface);color:var(--muted);border-radius:999px;
  padding:.2rem .58rem;font-size:.75rem;font-weight:550}
.chip:hover{border-color:var(--border-strong);color:var(--text)}
.chip.on{background:var(--sage-soft);border-color:var(--sage);color:var(--sage)}
.xray-hint{font-size:.75rem;color:var(--muted);background:var(--surface);border:1px solid var(--border);
  border-radius:8px;padding:.22rem .58rem;max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.xray-hint strong{color:var(--text)}

.canvas-wrap{position:relative;background:var(--surface);border:1px solid var(--border);border-radius:13px;
  padding:.85rem;overflow:hidden}
.wires{position:absolute;inset:0;width:100%;height:100%;pointer-events:none;z-index:1}
.wires path{fill:none;stroke-linecap:round;transition:opacity .15s,stroke-width .15s}
.map-grid{position:relative;z-index:2;display:grid;grid-template-columns:minmax(9.2rem,.78fr) minmax(14rem,1.22fr) minmax(14rem,1.25fr);
  gap:2.2rem;align-items:start}
.col-head{font-size:.7rem;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);
  margin:0 0 .48rem;display:flex;align-items:center;justify-content:space-between}
.col-stack{display:flex;flex-direction:column;gap:.44rem}
.node{width:100%;text-align:left;background:var(--card);border:1px solid var(--border);border-radius:10px;
  padding:.52rem .66rem;transition:border-color .14s,opacity .15s,background .14s;position:relative}
.node:hover{border-color:var(--sage);background:var(--raise)}
.node.dim{opacity:.23}
.node.lit{border-color:var(--sage);box-shadow:0 0 0 1px var(--sage)}
.node.lit-amber{border-color:var(--amber);box-shadow:0 0 0 1px var(--amber)}
.node.lit-danger{border-color:var(--danger);box-shadow:0 0 0 1px var(--danger)}
.node.sel{border-color:var(--sage);background:var(--sage-soft)}
.node-title{font-weight:650;font-size:.82rem;display:flex;align-items:center;gap:.32rem;flex-wrap:wrap}
.node-sub{font-size:.73rem;color:var(--muted);margin-top:.15rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.node-meta{display:flex;align-items:center;gap:.28rem;flex-wrap:wrap;margin-top:.28rem}

.threads-strip{margin-top:.72rem;background:var(--card);border:1px solid var(--border);border-radius:11px;padding:.62rem .78rem}
.threads-list{display:flex;flex-wrap:wrap;gap:.32rem;margin-top:.4rem}
.thread-pill{border:1px solid var(--border);background:var(--surface);border-radius:8px;padding:.22rem .5rem;
  font-size:.73rem;display:inline-flex;align-items:center;gap:.3rem;color:var(--text)}
.thread-pill:hover{border-color:var(--sage);background:var(--raise)}
.thread-pill.dim{opacity:.24}

/* Left-Hand Sliding Chat / Inquiry Pane (50/50 Default Split + Draggable Resizer) */
.chat-pane{width:calc((100% - 3.9rem) * .5);min-width:17rem;max-width:calc(100% - 21rem);flex:0 0 auto;background:var(--rail);
  border-right:1px solid var(--border);display:flex;flex-direction:column;min-height:0;animation:slideInLeft .22s ease-out}
.chat-pane[hidden]{display:none}
.pane-resizer{width:8px;flex:none;cursor:col-resize;position:relative;background:transparent;user-select:none;touch-action:none;z-index:12;margin-left:-4px;margin-right:-4px}
.pane-resizer[hidden]{display:none}
.pane-resizer::after{content:"";position:absolute;top:0;bottom:0;left:50%;width:2px;transform:translateX(-50%);background:transparent;transition:background .12s}
.pane-resizer:hover::after,.pane-resizer:focus-visible::after,.pane-resizer.dragging::after{background:var(--sage)}
.pane-resizer::before{content:"";position:absolute;top:50%;left:50%;width:4px;height:2.2rem;transform:translate(-50%,-50%);
  border-radius:999px;background:var(--border-strong);opacity:.55;transition:opacity .12s,background .12s}
.pane-resizer:hover::before,.pane-resizer.dragging::before{opacity:1;background:var(--sage)}
body.resizing,body.resizing *{cursor:col-resize!important;user-select:none!important}
@keyframes slideInLeft{from{opacity:0;transform:translateX(-1rem)}to{opacity:1;transform:none}}
.chat-head{flex:none;padding:.55rem .85rem;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:.36rem;flex-wrap:wrap}
.chat-head h2{margin:0;font-size:.86rem;font-weight:650}
.lens-bar{flex:none;padding:.38rem .75rem;border-bottom:1px solid var(--border);display:flex;gap:.26rem;flex-wrap:wrap;background:var(--surface)}
.lens-pill{border:1px solid var(--border);background:var(--card);color:var(--muted);border-radius:999px;padding:.14rem .48rem;font-size:.7rem;font-weight:600}
.lens-pill:hover{border-color:var(--border-strong);color:var(--text)}
.lens-pill.on{background:var(--sage-soft);border-color:var(--sage);color:var(--sage)}
.ai-drawer{flex:none;padding:.62rem .85rem;border-bottom:1px solid var(--border);background:var(--surface);font-size:.77rem}
.ai-drawer label{display:block;font-size:.71rem;color:var(--muted);margin:.38rem 0 .14rem}
.ai-in,.ai-sel{width:100%;border:1px solid var(--border-strong);background:var(--card);color:var(--text);border-radius:7px;padding:.34rem .5rem;font-size:.77rem}
.ai-sel{width:auto;max-width:13.5rem;padding:.18rem .38rem;font-size:.73rem}
.chat-log{flex:1;min-height:0;overflow-y:auto;scrollbar-gutter:stable;padding:.85rem .95rem;display:flex;flex-direction:column;gap:.72rem}
.msg{max-width:96%;padding:.7rem .88rem;border-radius:12px;font-size:.85rem;line-height:1.55;word-wrap:break-word}
.msg.ai{align-self:flex-start;background:var(--card);border:1px solid var(--border);width:min(100%,46rem)}
.msg.ai.thinking{opacity:.82;animation:cgPulse 1.4s ease-in-out infinite}
.msg.user{align-self:flex-end;background:var(--sage-soft);border:1px solid rgba(94,168,126,.35)}
.msg.user > div{white-space:pre-wrap}
@keyframes cgPulse{0%,100%{opacity:.58}50%{opacity:1}}
.chat-busy-line{display:flex;align-items:center;gap:.38rem;font-size:.73rem;color:var(--sage);margin-bottom:.36rem;animation:cgPulse 1.4s ease-in-out infinite}
.chat-menu-wrap,.bi-export-wrap{position:relative;display:inline-flex}
.chat-menu-pop,.bi-export-pop{position:absolute;top:calc(100% + .32rem);right:0;z-index:60;min-width:13.5rem;background:var(--card);
  border:1px solid var(--border-strong);border-radius:11px;padding:.45rem .55rem;box-shadow:var(--shadow);display:flex;flex-direction:column;gap:.2rem}
.menu-item{width:100%;display:flex;align-items:center;justify-content:space-between;gap:.5rem;border:0;background:transparent;color:var(--text);
  border-radius:7px;padding:.38rem .5rem;font-size:.77rem;font-weight:550;text-align:left}
.menu-item:hover:not(:disabled){background:var(--raise);color:var(--sage)}
.menu-item:disabled{opacity:.42;cursor:not-allowed}
.menu-sep{height:1px;background:var(--border);margin:.2rem 0}
.md-body>*:first-child{margin-top:0}
.md-body>*:last-child{margin-bottom:0}
.md-body p{margin:.42rem 0}
.md-h{font-size:.89rem;font-weight:720;color:var(--text);margin:.7rem 0 .32rem;padding-bottom:.2rem;border-bottom:1px solid var(--border);letter-spacing:-.01em}
.md-body>.md-h:first-child{margin-top:0}
.md-ul,.md-ol{margin:.36rem 0 .48rem;padding-left:1.25rem;display:flex;flex-direction:column;gap:.24rem}
.md-ul li::marker{color:var(--sage)}
.md-ol li::marker{color:var(--muted);font-weight:650}
.md-quote{margin:.45rem 0;padding:.36rem .65rem;border-left:3px solid var(--sage);background:var(--surface);border-radius:0 7px 7px 0;color:var(--muted);font-size:.82rem}
.md-code{font-family:ui-monospace,"Cascadia Mono",Menlo,Consolas,monospace;font-size:.78rem;padding:.06rem .32rem;border-radius:5px;
  background:var(--surface);border:1px solid var(--border);color:var(--text)}
.md-pre{margin:.48rem 0;padding:.58rem .7rem;border-radius:8px;background:var(--surface);border:1px solid var(--border);
  overflow-x:auto;scrollbar-gutter:stable;font-size:.76rem;line-height:1.45;white-space:pre}
.md-tbl-wrap{margin:.5rem 0;overflow-x:auto;scrollbar-gutter:stable;border:1px solid var(--border);border-radius:8px;background:var(--surface)}
.md-tbl{width:100%;border-collapse:collapse;table-layout:auto;font-size:.78rem}
.md-tbl th,.md-tbl td{padding:.34rem .55rem;border-bottom:1px solid var(--border);text-align:left;vertical-align:top;font-size:.78rem}
.md-tbl th{background:var(--card);font-size:.69rem;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
.md-money{color:var(--amber);font-weight:700;font-variant-numeric:tabular-nums;background:var(--amber-soft);padding:.03rem .28rem;border-radius:5px}
.md-cite{font-family:ui-monospace,"Cascadia Mono",Menlo,Consolas,monospace;font-size:.72rem;color:var(--sage);background:var(--sage-soft);padding:.04rem .3rem;border-radius:5px}
.md-cite-btn{display:inline-flex;align-items:center;gap:.2rem;font-family:ui-monospace,"Cascadia Mono",Menlo,Consolas,monospace;
  font-size:.72rem;color:var(--sage);background:var(--sage-soft);border:1px solid rgba(94,168,126,.38);
  padding:.04rem .36rem;border-radius:5px;cursor:pointer;vertical-align:baseline;transition:border-color .12s,background .12s}
.md-cite-btn:hover{border-color:var(--sage);background:var(--raise)}
.msg-links{display:flex;flex-wrap:wrap;gap:.3rem;margin-top:.45rem}
.msg-jump{border:1px solid var(--border-strong);background:var(--surface);color:var(--sage);border-radius:7px;
  padding:.18rem .46rem;font-size:.72rem;font-weight:600}
.msg-jump:hover{border-color:var(--sage);background:var(--raise)}
.chat-starters{flex:none;padding:.45rem .8rem .15rem;display:flex;flex-wrap:wrap;gap:.3rem}
.starter{border:1px solid var(--border);background:var(--surface);color:var(--muted);border-radius:999px;
  padding:.18rem .52rem;font-size:.72rem}
.starter:hover:not(:disabled){border-color:var(--sage);color:var(--text)}
.starter:disabled,.msg-jump:disabled{opacity:.42;cursor:not-allowed}
.chat-foot{flex:none;padding:.55rem .8rem .7rem;border-top:1px solid var(--border);background:var(--rail)}
.ctx-pill{display:inline-flex;align-items:center;gap:.35rem;background:var(--sage-soft);border:1px solid rgba(94,168,126,.4);
  color:var(--sage);border-radius:7px;padding:.15rem .45rem;font-size:.72rem;margin-bottom:.4rem;max-width:100%}
.ctx-pill span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ctx-x{border:0;background:transparent;color:inherit;padding:0 .15rem;font-weight:700}
.chat-form{display:flex;gap:.38rem;align-items:flex-end}
.chat-in{flex:1;min-width:0;min-height:2.35rem;max-height:11.5rem;border:1px solid var(--border-strong);background:var(--surface);border-radius:9px;
  padding:.48rem .62rem;font-size:.83rem;line-height:1.45;color:var(--text);resize:none;overflow-y:auto;scrollbar-gutter:stable;font-family:inherit}
.chat-in:focus{border-color:var(--sage);outline:none}

/* v0.6.0 Zero-Cloud Shared Rooms (Inside #chatPane) */
.chat-lane-seg{display:inline-flex;border:1px solid var(--border-strong);border-radius:8px;overflow:hidden;background:var(--surface);flex:none}
.chat-lane-seg button{border:0;background:transparent;color:var(--muted);padding:.22rem .52rem;font-size:.72rem;font-weight:650;display:inline-flex;align-items:center;gap:.28rem;cursor:pointer}
.chat-lane-seg button:hover{color:var(--text)}
.chat-lane-seg button.on{background:var(--sage-soft);color:var(--sage)}
.room-unread-dot{display:inline-flex;align-items:center;justify-content:center;min-width:1.05rem;height:1.05rem;padding:0 .26rem;border-radius:999px;background:var(--amber);color:#141517;font-size:.63rem;font-weight:750;line-height:1}
.room-dir-bar{flex:none;padding:.48rem .8rem;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:.38rem;flex-wrap:wrap;background:var(--surface)}
.room-list{flex:1;min-height:0;overflow-y:auto;scrollbar-gutter:stable;padding:.7rem .8rem;display:flex;flex-direction:column;gap:.5rem}
.room-card{border:1px solid var(--border);background:var(--card);border-radius:10px;padding:.62rem .75rem;display:flex;flex-direction:column;gap:.24rem;cursor:pointer;text-align:left;width:100%;color:var(--text)}
.room-card:hover{border-color:var(--sage);background:var(--raise)}
.room-card.archived{opacity:.72}
.room-head{flex:none;padding:.5rem .8rem;border-bottom:1px solid var(--border);display:flex;flex-direction:column;gap:.32rem;background:var(--surface)}
.room-sync-pill{display:inline-flex;align-items:center;gap:.24rem;font-size:.67rem;font-weight:650;padding:.1rem .42rem;border-radius:999px;border:1px solid var(--border);background:var(--card);color:var(--muted)}
.room-sync-pill.live{border-color:rgba(94,168,126,.45);color:var(--sage);background:var(--sage-soft)}
.room-sync-pill.warn{border-color:rgba(216,162,74,.48);color:var(--amber);background:var(--amber-soft)}
.room-log{flex:1;min-height:0;overflow-y:auto;scrollbar-gutter:stable;padding:.8rem .9rem;display:flex;flex-direction:column;gap:.62rem}
.room-ev{border:1px solid var(--border);background:var(--card);border-radius:11px;padding:.62rem .78rem;font-size:.83rem;line-height:1.5;word-wrap:break-word}
.room-ev.share_card{border-left:3px solid var(--sage);background:var(--surface)}
.room-ev.ai_reply{border-left:3px solid var(--amber);background:var(--card)}
.room-ev.status{padding:.32rem .6rem;background:transparent;border:1px dashed var(--border);font-size:.73rem;color:var(--muted)}
.room-ev.redacted{background:var(--surface);color:var(--muted);font-style:italic;opacity:.82}
.room-ev-meta{display:flex;align-items:center;gap:.35rem;flex-wrap:wrap;font-size:.71rem;color:var(--muted);margin-bottom:.28rem}
.room-ev-body{white-space:pre-wrap}
.room-form-box{flex:none;padding:.65rem .8rem;border-bottom:1px solid var(--border);background:var(--surface);display:flex;flex-direction:column;gap:.4rem}
.room-pin-grid{display:flex;flex-wrap:wrap;gap:.28rem;max-height:5.5rem;overflow-y:auto;scrollbar-gutter:stable}
.room-pin-lbl{display:inline-flex;align-items:center;gap:.24rem;font-size:.71rem;padding:.14rem .4rem;border:1px solid var(--border);border-radius:6px;background:var(--card);cursor:pointer}
.room-cg-pill{display:inline-flex;align-items:center;gap:.28rem;font-size:.7rem;font-weight:650;color:var(--amber);background:var(--amber-soft);border:1px solid rgba(216,162,74,.45);border-radius:6px;padding:.12rem .44rem;margin-bottom:.34rem}
.share-modal-backdrop{position:fixed;inset:0;z-index:120;background:rgba(0,0,0,.58);display:flex;align-items:center;justify-content:center;padding:1rem}
.share-modal{width:min(34rem,100%);max-height:85vh;overflow-y:auto;scrollbar-gutter:stable;background:var(--card);border:1px solid var(--border-strong);border-radius:14px;padding:1rem 1.1rem;box-shadow:var(--shadow);display:flex;flex-direction:column;gap:.65rem}

/* Tables, Full-Pane Drill-Down, Resolution Box */
.panel{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:.85rem .95rem}
.tbl-wrap{overflow:auto;scrollbar-gutter:stable;border:1px solid var(--border);border-radius:11px;background:var(--card)}
table{width:100%;border-collapse:collapse;table-layout:fixed}
th,td{padding:.52rem .68rem;border-bottom:1px solid var(--border);text-align:left;vertical-align:top;font-size:.83rem;word-wrap:break-word}
th{background:var(--surface);font-size:.71rem;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);white-space:nowrap}
tr:last-child td{border-bottom:0}
tbody tr.click-row{cursor:pointer}
tbody tr.click-row:hover td{background:var(--raise)}
tbody tr.row-cited-hl td{background:var(--sage-soft)!important;color:var(--text)}
tbody tr.row-cited-hl td:first-child{box-shadow:inset 3px 0 0 var(--sage);color:var(--sage);font-weight:700}
table.wide-grid{width:max-content;min-width:100%;table-layout:fixed}
th.sort-col{padding:0}
.th-sort-btn{width:100%;height:100%;padding:.52rem .68rem;border:0;background:transparent;color:inherit;font:inherit;text-transform:inherit;letter-spacing:inherit;text-align:left;display:flex;align-items:center;gap:.25rem;overflow:hidden}
.th-sort-btn:hover{color:var(--text);background:var(--raise)}
.th-sort-btn.active{color:var(--sage)}
.th-sort-lbl{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.col-prof-wrap{margin-bottom:.65rem;background:var(--surface);border:1px solid var(--border);border-radius:11px;padding:.5rem .7rem}
.col-prof-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(12rem,1fr));gap:.42rem;margin-top:.45rem}
.col-prof-card{background:var(--card);border:1px solid var(--border);border-radius:9px;padding:.45rem .56rem;display:flex;flex-direction:column;gap:.22rem}
.col-prof-head{display:flex;align-items:center;justify-content:space-between;gap:.3rem;font-size:.74rem;font-weight:650}
.col-prof-head span:first-child{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.col-prof-bar{height:.28rem;background:var(--canvas);border-radius:999px;overflow:hidden;border:1px solid var(--border)}
.col-prof-fill{height:100%;background:var(--slate);border-radius:999px}
.col-prof-fill.sparse{background:var(--amber)}
.col-prof-chips{display:flex;flex-wrap:wrap;gap:.22rem;margin-top:.08rem}
.col-prof-chip{border:1px solid var(--border);background:var(--surface);color:var(--muted);border-radius:6px;
  padding:.08rem .34rem;font-size:.69rem;max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.col-prof-chip:hover,.col-prof-chip.on{border-color:var(--sage);color:var(--sage);background:var(--sage-soft)}
.grid-bar{display:flex;align-items:center;gap:.38rem;flex-wrap:wrap;margin-bottom:.55rem;padding:.44rem .6rem;
  background:var(--surface);border:1px solid var(--border);border-radius:10px}
.grid-bar .ai-in{height:1.82rem;padding:0 .5rem;width:auto;min-width:10rem;flex:1;max-width:17rem}
.grid-bar .btn{height:1.82rem;padding:0 .58rem;font-size:.75rem;display:inline-flex;align-items:center;gap:.25rem}

.hero{background:transparent;border:0;border-bottom:1px solid var(--border);border-radius:0;padding:.15rem 0 .75rem;margin-bottom:.95rem}
.hero h2{margin:.15rem 0 .2rem;font-size:1.18rem;font-weight:700;letter-spacing:-.015em;line-height:1.3}
.ev-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(18.5rem,1fr));gap:.65rem;margin-bottom:.8rem}
.ev-card{background:var(--card);border:1px solid var(--border);border-radius:11px;padding:.72rem .82rem;min-width:0}
.ev-card-head{display:flex;align-items:center;justify-content:space-between;gap:.45rem;margin-bottom:.48rem;padding-bottom:.38rem;border-bottom:1px solid var(--border);min-width:0}
.ev-card-head .row{min-width:0;flex:1;flex-wrap:nowrap}
.ev-card-head .md-cite-btn{white-space:nowrap;flex-shrink:0}
.ev-link{border:0;background:transparent;padding:0;color:var(--text);font-weight:650;font-size:.81rem;text-align:left;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}
.ev-link:hover{color:var(--sage);text-decoration:underline}
.kv{display:grid;grid-template-columns:minmax(5.8rem,.85fr) minmax(0,1.25fr);gap:.22rem .55rem;font-size:.79rem}
.kv .k{overflow-wrap:break-word;min-width:0}
.kv .k{color:var(--muted);word-break:break-word}
.kv .v{word-break:break-word}
.kv .v.hl-amber{color:var(--amber);font-weight:650}
.kv .v.hl-danger{color:var(--danger);font-weight:650}
.kv .v.hl-sage{color:var(--sage);font-weight:650}

.res-box{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:.88rem .98rem}
.sec-lbl{font-size:.71rem;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:0 0 .48rem}
.opt{display:flex;align-items:center;gap:.55rem;padding:.52rem .68rem;border:1px solid var(--border);
  border-radius:10px;background:var(--surface);margin-bottom:.4rem;cursor:pointer;transition:border-color .14s,background .14s}
.opt:hover{border-color:var(--border-strong);background:var(--raise)}
.opt.chosen{border-color:var(--sage);background:var(--sage-soft)}
.opt-k{width:1.68rem;height:1.68rem;border-radius:7px;border:1px solid var(--border-strong);background:var(--card);
  color:var(--text);font-weight:700;font-size:.79rem;display:grid;place-items:center;flex:none;pointer-events:none}
.opt.chosen .opt-k{background:var(--sage);border-color:var(--sage);color:var(--on-accent)}
.opt-in{flex:1;min-width:0;border:0;background:transparent;color:var(--text);font-size:.84rem;padding:.14rem .18rem;border-radius:5px}
.opt-in:focus-visible{outline:2px solid var(--focus);outline-offset:1px}
.rat{width:100%;min-height:3rem;padding:.48rem .62rem;border:1px solid var(--border);border-radius:9px;
  background:var(--surface);color:var(--text);resize:vertical;margin-top:.28rem}
.btn{border:1px solid var(--border);background:var(--card);color:var(--text);border-radius:8px;padding:.44rem .8rem;font-size:.82rem;font-weight:600}
.btn:hover{border-color:var(--sage)}
.btn.primary{background:var(--sage);border-color:var(--sage);color:var(--on-accent)}
.btn.primary:hover{filter:brightness(1.06)}
pre.code{margin:0;padding:.72rem .82rem;background:var(--surface);border:1px solid var(--border);border-radius:9px;
  overflow:auto;scrollbar-gutter:stable;font-size:.78rem;line-height:1.45;white-space:pre-wrap;word-break:break-word}
.diff-box{border:1px solid var(--border);border-radius:10px;background:var(--surface);overflow:auto;scrollbar-gutter:stable;font-size:.78rem}
.diff-ln{display:flex;align-items:baseline;gap:.55rem;padding:.26rem .7rem;border-bottom:1px solid var(--border)}
.diff-ln:last-child{border-bottom:0}
.diff-ln.rem{background:var(--danger-soft);color:var(--danger)}
.diff-ln.keep{color:var(--text)}
.diff-ln.exc{background:var(--sage-soft);color:var(--sage)}
.diff-ln.hdr{background:var(--card);color:var(--muted);font-weight:700}
.diff-sig{width:1rem;flex:none;font-weight:700;text-align:center}
.diff-why{margin-left:auto;font-size:.7rem;opacity:.9;white-space:nowrap}
.tkt-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(18rem,1fr));gap:.65rem;margin-bottom:.75rem}
.tkt-card{background:var(--card);border:1px solid var(--border);border-radius:11px;padding:.78rem .88rem}
.home-custom-bar{display:flex;align-items:center;gap:.38rem;flex-wrap:wrap;margin-top:.55rem;padding:.48rem .62rem;
  background:var(--surface);border:1px solid var(--border);border-radius:10px}
.pin-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(16.5rem,1fr));gap:.62rem;margin-bottom:.8rem}
.pin-card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:.74rem .86rem;
  display:flex;flex-direction:column;gap:.42rem;transition:border-color .14s,background .14s}
.pin-card:hover{border-color:var(--sage);background:var(--raise)}
.pin-head{display:flex;align-items:flex-start;gap:.4rem}
.pin-open{flex:1;min-width:0;border:0;background:transparent;padding:0;text-align:left;color:var(--text)}
.pin-title{font-weight:700;font-size:.86rem;line-height:1.3}
.pin-sub{font-size:.73rem;color:var(--muted);margin-top:.12rem}
.pin-val{font-size:1.05rem;font-weight:720;color:var(--amber);font-variant-numeric:tabular-nums}
.pin-mini{display:flex;flex-direction:column;gap:.24rem;margin-top:.1rem}
.pin-mini-row{display:grid;grid-template-columns:minmax(4rem,1fr) minmax(3rem,.9fr) auto;align-items:center;gap:.38rem;font-size:.72rem}
.pin-mini-lbl{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--muted)}
.pin-mini-track{height:.38rem;background:var(--surface);border-radius:999px;overflow:hidden;border:1px solid var(--border)}
.pin-mini-fill{height:100%;border-radius:999px}
.pin-btn.pinned{background:var(--sage-soft)!important;border-color:var(--sage)!important;color:var(--sage)!important}
.pulse-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:.55rem;margin-bottom:.95rem}
.pulse-card{text-align:left;background:transparent;border:1px solid var(--border);border-radius:10px;padding:.58rem .74rem;transition:border-color .14s,background .14s}
.pulse-card:hover{border-color:var(--border-strong);background:var(--surface)}
.pulse-k{font-size:.67rem;color:var(--muted);text-transform:uppercase;letter-spacing:.05em}
.pulse-v{font-size:1.06rem;font-weight:720;margin-top:.12rem}
.pulse-s{font-size:.71rem;color:var(--muted);margin-top:.06rem;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.key-files-strip{display:flex;align-items:center;gap:.38rem;flex-wrap:wrap;margin-bottom:.75rem}
.key-file-pill{display:inline-flex;align-items:center;gap:.32rem;padding:.24rem .55rem;border-radius:8px;border:1px solid var(--border);
  background:var(--card);color:var(--text);font-size:.75rem;max-width:16.5rem;transition:border-color .14s,background .14s}
.key-file-pill:hover{border-color:var(--sage);background:var(--raise)}
.key-file-name{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-weight:600}
.tpl-panel{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:.78rem .9rem;margin-bottom:.8rem}
.tpl-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(12.5rem,1fr));gap:.52rem;margin-top:.48rem}
.tpl-card{text-align:left;background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:.62rem .74rem;transition:border-color .14s,background .14s}
.tpl-card:hover{border-color:var(--sage);background:var(--raise)}
.tpl-title{font-weight:700;font-size:.83rem;color:var(--text)}
.tpl-desc{font-size:.73rem;color:var(--muted);margin-top:.16rem;line-height:1.38}
.mode-seg{display:inline-flex;border:1px solid var(--border);border-radius:8px;overflow:hidden;background:var(--surface)}
.mode-seg button{border:0;background:transparent;color:var(--muted);padding:.2rem .52rem;font-size:.72rem;font-weight:650}
.mode-seg button.on-explore{background:var(--sage-soft);color:var(--sage)}
.mode-seg button.on-draft{background:var(--amber-soft);color:var(--amber)}
.chat-foot.draft-mode{border-top-color:rgba(216,162,74,.45);background:linear-gradient(180deg,rgba(216,162,74,.06),transparent)}
.chat-foot.draft-mode .chat-in{border-color:rgba(216,162,74,.52)}
.chat-ctx-bar{flex:none;padding:.34rem .82rem;border-bottom:1px solid var(--border);background:var(--surface);display:flex;align-items:center;gap:.4rem;flex-wrap:wrap;font-size:.71rem;color:var(--muted)}
.ctx-meter{display:inline-flex;align-items:center;gap:.36rem}
.ctx-meter-track{width:4.4rem;height:.38rem;border-radius:999px;background:var(--canvas);border:1px solid var(--border);overflow:hidden}
.ctx-meter-fill{height:100%;border-radius:999px;background:var(--sage);transition:width .18s ease}
.ctx-meter-fill.warn{background:var(--amber)}
.ctx-meter-fill.high{background:var(--danger)}
.compacted-box{background:var(--surface);border:1px solid rgba(94,168,126,.32);border-radius:10px;padding:.45rem .65rem;font-size:.76rem}
.ftree{display:flex;flex-direction:column;gap:.45rem}
.ftree-folder{background:var(--surface);border:1px solid var(--border);border-radius:10px;overflow:hidden}
.ftree-head{width:100%;display:flex;align-items:center;gap:.48rem;padding:.55rem .75rem;background:transparent;border:0;color:var(--text);font:inherit;font-size:.82rem;text-align:left;cursor:pointer}
.ftree-head:hover{background:rgba(255,255,255,.03)}
.ftree-body{padding:.25rem .75rem .6rem 1.35rem;border-top:1px solid var(--border);display:flex;flex-direction:column;gap:.32rem}
.ftree-fmt-head{width:100%;display:flex;align-items:center;gap:.42rem;padding:.34rem .45rem;background:transparent;border:0;border-radius:7px;color:var(--text);font:inherit;font-size:.78rem;text-align:left;cursor:pointer}
.ftree-fmt-head:hover{background:rgba(255,255,255,.035)}
.ftree-files{display:flex;flex-direction:column;gap:.2rem;padding:.15rem 0 .25rem 1.15rem}
.ftree-file{display:flex;align-items:center;gap:.45rem;padding:.32rem .5rem;border:1px solid transparent;border-radius:7px;background:transparent;color:var(--text);font:inherit;font-size:.76rem;text-align:left;cursor:pointer;width:100%}
.ftree-file:hover{background:var(--raise);border-color:var(--border)}
.ai-note-pill{display:inline-flex;align-items:center;gap:.35rem;font-size:.72rem;color:var(--muted);margin-bottom:.38rem}
.msg-sources{margin-top:.38rem;font-size:.7rem;color:var(--muted);display:flex;align-items:center;gap:.28rem;flex-wrap:wrap}
.notes-pad{width:100%;min-height:5.5rem;padding:.56rem .68rem;border-radius:9px;border:1px solid var(--border);background:var(--surface);color:var(--text);font-size:.82rem;line-height:1.48;resize:vertical}
.tri-panel{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:.82rem .92rem;margin-bottom:.85rem}
.tri-notice{font-size:.76rem;color:var(--muted);background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:.45rem .62rem;margin-top:.5rem}
.tri-notice.warn{border-color:rgba(216,162,74,.45);background:var(--amber-soft);color:var(--text)}
.tri-sec{margin-top:.72rem}
.tri-card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:.65rem .78rem;margin-top:.42rem;display:flex;flex-direction:column;gap:.38rem}
.tri-card.high{border-color:rgba(216,162,74,.42)}
.tri-card.handled{opacity:.66}
.tri-subj{font-weight:700;font-size:.86rem;line-height:1.35}
.tri-meta{font-size:.74rem;color:var(--muted)}
.tri-reasons{font-size:.78rem;line-height:1.44;color:var(--text)}
.tri-env{background:var(--card);border:1px solid var(--border);border-radius:11px;padding:.76rem .88rem;margin-bottom:.72rem;display:flex;flex-direction:column;gap:.32rem}
.tri-paras{display:flex;flex-direction:column;gap:.44rem}
.tri-para{background:var(--surface);border:1px solid var(--border);border-radius:9px;padding:.58rem .76rem;font-size:.84rem;line-height:1.52;transition:border-color .16s,background .16s}
.tri-para-body{white-space:pre-wrap;word-break:break-word}
.tri-para.hit{border-color:var(--amber);background:var(--amber-soft);box-shadow:0 0 0 1px rgba(216,162,74,.25)}
.tri-para.quoted,.tri-para.footer{opacity:.72;background:var(--canvas)}
.tri-para-head{display:flex;align-items:center;gap:.42rem;margin-bottom:.25rem;font-size:.72rem;color:var(--muted)}
.dc-tabs{display:inline-flex;gap:.2rem;background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:.14rem}
.dc-tabs button{border:0;background:transparent;color:var(--muted);font:inherit;font-size:.74rem;font-weight:600;padding:.24rem .58rem;border-radius:6px;cursor:pointer}
.dc-tabs button.on{background:var(--raise);color:var(--text)}
.dc-grid{display:grid;grid-template-columns:1fr 1fr;gap:.65rem;margin-top:.55rem}
.dc-lbl{display:block;font-size:.74rem;color:var(--muted);margin-bottom:.26rem;font-weight:600}
.dc-ta{width:100%;min-height:7.5rem;padding:.52rem .64rem;border-radius:9px;border:1px solid var(--border);background:var(--surface);color:var(--text);font:inherit;font-size:.8rem;line-height:1.45;resize:vertical}
.dc-ta:focus{outline:none;border-color:var(--sage)}
.dc-card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:.65rem .78rem;margin-top:.6rem}
.dc-warn{font-size:.78rem;line-height:1.42;padding:.4rem .58rem;border-radius:8px;border:1px solid rgba(216,162,74,.4);background:var(--amber-soft);color:var(--text);margin-top:.38rem}
.dc-warn.info{border-color:var(--border);background:var(--canvas);color:var(--muted)}
.dc-tbl-wrap{overflow-x:auto;overflow-y:auto;max-height:20rem;scrollbar-gutter:stable;border:1px solid var(--border);border-radius:8px;margin-top:.45rem}
.dc-tbl{width:100%;table-layout:fixed;border-collapse:collapse;font-size:.76rem}
.dc-tbl th,.dc-tbl td{padding:.38rem .5rem;border-bottom:1px solid var(--border);text-align:left;vertical-align:top;word-break:break-word}
.dc-tbl th{background:var(--canvas);color:var(--muted);font-weight:650;position:sticky;top:0}
.dc-landing-wrap{width:100%;max-width:52rem;margin:.85rem auto 0;text-align:left}
.eph-pill{border-color:rgba(216,162,74,.5);background:var(--amber-soft);color:var(--text)}
@media (max-width: 820px){.dc-grid{grid-template-columns:1fr}}
.toast{position:fixed;bottom:1rem;right:1.25rem;left:auto;z-index:85;background:var(--card);border:1px solid var(--sage);
  color:var(--text);padding:.48rem .82rem;border-radius:10px;box-shadow:var(--shadow);font-size:.81rem;max-width:30rem}

@media (max-width: 1080px){
  .shell{flex-direction:column}
  .vrail{width:100%;height:auto;flex-direction:row;justify-content:flex-start;overflow-x:auto;border-right:0;border-bottom:1px solid var(--border);padding:.32rem .5rem}
  .r-sep{width:1px;height:1.6rem;margin:0 .15rem}
  .r-pop{left:.5rem;top:calc(100% + .35rem);bottom:auto}
  .chat-pane{width:100%!important;max-width:100%;min-width:0;height:20rem;border-right:0;border-bottom:1px solid var(--border)}
  .pane-resizer{display:none!important}
}
@media (max-width: 820px){
  .llm-grid{grid-template-columns:1fr}
  .kpis,.pulse-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
  .wds-grid{grid-template-columns:1fr}
  .legend{max-height:none;flex-direction:row;flex-wrap:wrap}
  .leg-item{width:auto}
  .map-grid{grid-template-columns:1fr;gap:1rem}
  .wires{display:none}
}
@media print{
  html,body,.shell,.ctx-col,.pane-main{height:auto!important;overflow:visible!important;background:#ffffff!important;color:#111111!important}
  .vrail,.chrome,.chat-pane,.pane-resizer,.toast,.btn,.icon-btn,.seg,.map-bar,.llm-banner{display:none!important}
  .hero,.cc-panel,.panel,.f-card,.ev-card,.tbl-wrap{background:#ffffff!important;border-color:#cccccc!important;box-shadow:none!important;break-inside:avoid}
  th{background:#f3f3f3!important;color:#333333!important}
  td,th{color:#111111!important;border-color:#dddddd!important}
}
</style>
</head>
<body>
<input type="file" id="filesPicker" multiple hidden>
<div class="shell" id="shell">
  <nav class="vrail" id="navRail" aria-label="Workspace navigation" hidden></nav>
  <aside class="chat-pane" id="chatPane" hidden></aside>
  <div class="pane-resizer" id="paneResizer" role="separator" aria-orientation="vertical" aria-label="Resize chat and data panes" tabindex="0" title="Drag to resize · Double-click to reset 50/50" hidden></div>
  <div class="ctx-col">
    <header class="chrome" id="chromeBar" hidden></header>
    <main class="pane-main" id="paneMain"><div class="pane-inner" id="app"></div></main>
  </div>
</div>
<div class="toast" id="toast" role="status" aria-live="polite" hidden></div>

<script id="cg-deconstruct-data" type="application/json">${safeJsonForScript(payload)}</script>
<script>
(${clientApp.toString()})();
</script>
</body>
</html>
`;
}

function clientApp() {
const INITIAL = JSON.parse(document.getElementById('cg-deconstruct-data').textContent);
const DEMO_MODEL = INITIAL;
const DEMO_TRIAGE = (INITIAL.messageTriage && typeof INITIAL.messageTriage === 'object') ? INITIAL.messageTriage : null;
function makeEmptyWorkspaceModel() {
  return {
    rootName: 'empty-workspace',
    workspaceFingerprint: 'empty',
    files: [],
    folders: [],
    edges: [],
    entities: [],
    findings: [],
    costCenterRollup: [],
    messageTriage: null,
    summary: { filesCount: 0, foldersCount: 0, formats: [], recordsCount: 0, linksCount: 0, entitiesCount: 0, findingsCount: 0, exceptionsCount: 0, costImpact: null }
  };
}
let stage = INITIAL.initialStage || (INITIAL.skipLanding ? 'ready' : 'import');
let workspaceOpened = Boolean(!INITIAL.isDemo || INITIAL.activeRolePack || INITIAL.skipLanding || stage === 'focus' || stage === 'ready');
let explicitDemoOpened = Boolean(INITIAL.isDemo && !INITIAL.activeRolePack && workspaceOpened);
let D = workspaceOpened ? DEMO_MODEL : makeEmptyWorkspaceModel();
let activeFocus = 'spend';
let focusViewMode = 'cards';
let showFlowMap = false;
let isCustomImport = false;
function hasActiveWorkspace() {
  return Boolean(workspaceOpened && D && Array.isArray(D.files) && D.files.length > 0);
}
function isExplicitDemoActive() {
  return Boolean(workspaceOpened && explicitDemoOpened && !isCustomImport && !INITIAL.activeRolePack);
}
let chatOpen = Boolean(INITIAL.skipLanding);
let chatSplitPct = 50;
try {
  const savedSplit = Number(localStorage.getItem('cg_chat_split_pct'));
  if (Number.isFinite(savedSplit) && savedSplit >= 24 && savedSplit <= 76) chatSplitPct = savedSplit;
} catch {}
function applyChatSplit(pct, persist) {
  chatSplitPct = Math.max(24, Math.min(76, Math.round(pct * 10) / 10));
  const pane = document.getElementById('chatPane');
  if (pane) pane.style.width = 'calc((100% - 3.9rem) * ' + (chatSplitPct / 100).toFixed(4) + ')';
  if (persist) { try { localStorage.setItem('cg_chat_split_pct', String(chatSplitPct)); } catch {} }
}
let scale = 100;
let showDisplayPop = false;
let showTeamAccess = false;
let teamUsersList = null;
let teamUsersLoading = false;
let lastCreatedInvite = null;
let dimFilter = 'all';
let formatFilter = null;
let folderFilter = null;
let treemapGroup = 'folder_file';
let treemapMetric = 'records';
let biGroupFilter = null;
let biFilterCol = '';
let biFilterVal = '';
let biExcluded = new Set();
let lastBiExport = null;
let lastBiBrief = '';
let biVisuals = { treemap: true, bars: false, totals: false, flow: false };
let mapLayout = 'treemap';
let hoverTarget = null;
let fileTabMode = 'table';
let actionTab = 'email';
let localReceiptDigest = null;
let activeCtx = null;
let roleLens = 'budget';
let showAiPanel = false;
let chatLane = 'private';
let roomsList = [];
let roomsTotalUnread = 0;
let roomsLoaded = false;
let roomsLoading = false;
let activeRoomId = '';
let activeRoomMeta = null;
let roomEvents = [];
let roomSeenIds = new Set();
let roomHasMore = false;
let roomTotalEvents = 0;
let roomDraftText = '';
let roomBusy = false;
let roomAskBusy = false;
let roomAskFailed = false;
let roomAskRequestId = '';
let roomAskRequestText = '';
let roomAskRequestRoom = '';
let roomUnloadedOlderIds = new Set();
let roomUnreadableCount = 0;
let roomSyncState = 'idle';
let roomSyncMode = INITIAL.isTeamMode ? 'sse' : 'poll';
let roomError = '';
let showNewRoomForm = false;
let showArchivedRooms = false;
let showRoomMenu = false;
let showRoomRenameForm = false;
let showRoomPinForm = false;
let newRoomTitleDraft = '';
let newRoomTopicDraft = '';
let newRoomPinDraft = [];
let roomRenameDraft = '';
let roomPinEditDraft = [];
let roomStreamAbort = null;
let roomPollTimer = null;
let roomReconnectTimer = null;
let roomSseFailures = 0;
let roomPinnedBottom = true;
let shareToRoomDraft = null;
let shareRoomTargetId = '';
let shareNewRoomTitle = '';
let shareRoomBusy = false;
let showLaunchLlmForm = false;
let showSafetyReceipt = false;
let showCustomizeHome = false;
let showAllRailTools = false;
let showChatMenu = false;
let showBiExportMenu = false;
let showLandingUrl = false;
let showFilesUrl = false;
let showFilesFolderAdd = false;
let chatPinnedBottom = true;
let filesViewMode = (D.files && D.files.length > 15) ? 'tree' : 'table';
let expandedTreeFolders = new Set();
let expandedTreeGroups = new Set();
let chatMode = 'explore';
let chatDraftText = '';
let dynamicFollowUps = [];
let currentUser = INITIAL.currentUser || null;
let localMemberId = String(INITIAL.localMemberId || '');
let teamDecisions = (INITIAL.teamDecisions && typeof INITIAL.teamDecisions === 'object') ? INITIAL.teamDecisions : { overlays: [], byFindingId: {}, allByFindingId: {} };
let messageTriage = workspaceOpened ? DEMO_TRIAGE : null;
let showTriagePanel = false;
let triagePanelTab = 'triage';
let showTriageSkips = false;
let triageBusyRel = '';
let highlightedPara = null;
let showLandingDraftCheck = false;
let draftCheckSubject = '';
let draftCheckText = '';
let draftIncomingText = '';
let draftCheckBusy = false;
let draftCheckResult = null;
let draftCheckRunSeq = 0;
let stagedEphemeral = null;
let stagedPromptActive = false;
const retryEphemeralByMsgId = new Map();
let retryEphSeq = 0;
let changeDigest = (INITIAL.changeDigest && typeof INITIAL.changeDigest === 'object') ? INITIAL.changeDigest : null;
let verificationState = (INITIAL.verification && typeof INITIAL.verification === 'object') ? INITIAL.verification : null;
let showResetForm = false;
let resetConfirmDraft = '';
let resetReasonDraft = '';
let showRecoverForm = false;
let trustActionBusy = false;
let snapshotHistory = Array.isArray(INITIAL.snapshotHistory) ? INITIAL.snapshotHistory : [];
let showChangeDetails = true;
let dismissChangeBanner = false;
let baselineSaveBusy = false;
const BUILTIN_CLIENT_PLAYBOOKS = [
  {
    id: 'builtin-monthly-renewal',
    title: 'Monthly Renewal Check',
    description: 'Verify billing vs. directory seat leaks, fresh team decisions, and baseline spend changes before renewing.',
    lens: 'spend',
    builtIn: true,
    checks: [
      { id: 'chk-1', kind: 'no_open_conflicts', label: 'No undecided billing or seat conflicts', findingKinds: ['offboarded_billed', 'duplicate_seat', 'ghost_seat'] },
      { id: 'chk-2', kind: 'no_stale_decisions', label: 'All prior team decisions still match source hashes' },
      { id: 'chk-3', kind: 'baseline_changes', label: 'Review files and spend totals changed since baseline' },
      { id: 'chk-4', kind: 'prompt_step', label: 'Draft renewal summary with row citations', prompt: 'List every open renewal seat leak with [row N · file] citations and exact monthly and annualized reclaimable spend.' }
    ]
  },
  {
    id: 'builtin-offboarding-sweep',
    title: 'Offboarding & Access Sweep',
    description: 'Catch offboarded accounts still active in billing, unreturned hardware inventories, or public web pages.',
    lens: 'access',
    builtIn: true,
    checks: [
      { id: 'chk-1', kind: 'no_open_conflicts', label: 'No open offboarding, hardware, or stale public listing items', findingKinds: ['offboarded_billed', 'hardware_drift', 'stale_public_contact'] },
      { id: 'chk-2', kind: 'no_stale_decisions', label: 'Prior access decisions still fresh' },
      { id: 'chk-3', kind: 'baseline_changes', label: 'Check for new or modified directory/inventory exports' },
      { id: 'chk-4', kind: 'prompt_step', label: 'Summarize offboarded accounts across all sources', prompt: 'Summarize every offboarded or suspended account that still appears active in billing, hardware inventory, or public pages with [row N · file] citations.' }
    ]
  },
  {
    id: 'builtin-change-review',
    title: 'Weekly Change & Hygiene Check',
    description: 'Spot files added, modified, or removed since your last baseline plus duplicate key rows.',
    lens: '',
    builtIn: true,
    checks: [
      { id: 'chk-1', kind: 'baseline_changes', label: 'Diff current folder against saved baseline snapshot' },
      { id: 'chk-2', kind: 'no_stale_decisions', label: 'Re-check any decisions invalidated by edited files' },
      { id: 'chk-3', kind: 'no_duplicate_keys', label: 'Zero duplicate keys in parsed tables', filePattern: '' },
      { id: 'chk-4', kind: 'prompt_step', label: 'Explain what shifted since last review', prompt: 'What changed since our last baseline snapshot, and which modified files or new findings need attention first?' }
    ]
  },
  {
    id: 'builtin-data-quality',
    title: 'Data Quality & Completeness Gate',
    description: 'Verify full-sheet column fill rates (>=80%), duplicate keys, and cross-file contradictions before reporting.',
    lens: 'architecture',
    builtIn: true,
    checks: [
      { id: 'chk-1', kind: 'column_fill_rate', label: 'Full-sheet column completeness >= 80%', filePattern: '', column: '', minFillPct: 80 },
      { id: 'chk-2', kind: 'no_duplicate_keys', label: 'Zero duplicate key rows across tables', filePattern: '' },
      { id: 'chk-3', kind: 'no_open_conflicts', label: 'No unresolved cross-file contradictions' },
      { id: 'chk-4', kind: 'prompt_step', label: 'Flag tables needing cleanup', prompt: 'Which spreadsheets have low fill rates, missing columns, or duplicate keys that should be cleaned up before sharing a report?' }
    ]
  },
  {
    id: 'builtin-bulletin-triage',
    title: 'Bulletin & Listserv Triage',
    description: 'Read every loaded .eml in full, match it against your inventory and billing files, and clear each message you have handled.',
    lens: '',
    builtIn: true,
    checks: [
      { id: 'chk-1', kind: 'message_triage', label: 'Every applicable or review-needed message is handled' },
      { id: 'chk-2', kind: 'baseline_changes', label: 'Check for newly arrived or modified files since baseline' },
      { id: 'chk-3', kind: 'prompt_step', label: 'Summarize actions and buried deadlines with citations', prompt: 'Summarize every email message that applies to our workspace or contains a buried deadline or unread attachment, citing [¶N · file.eml] for the message paragraph and [row M · file] for the matching inventory rows.' }
    ]
  }
];
let playbooksList = (Array.isArray(INITIAL.playbooks) && INITIAL.playbooks.length) ? INITIAL.playbooks : BUILTIN_CLIENT_PLAYBOOKS;
let showPlaybooksPanel = false;
let showPlaybookForm = false;
let playbookRunBusyId = '';
let lastPlaybookRun = null;
let showColProfiles = false;
let briefViewMode = 'living';
let highlightedRow = null;
let fileGridState = { fileId: '', query: '', filterCol: '', filterVal: '', filterPrefix: false, sortCol: '', sortDir: 'asc', offset: 0, limit: 200, loading: false, liveResult: null };
let fileSearchTimer = null;
let fileGridReqSeq = 0;
let fileGridAbortCtrl = null;
const prefsDirty = { widgets: false, pins: false, notes: false, lens: false };
function isNonAdminMember() {
  return Boolean(currentUser && currentUser.isAdmin === false);
}
function isLocalOwnerSession() {
  return Boolean(!currentUser || currentUser.authMode === 'local-token');
}
async function loadTeamUsersList() {
  if (!INITIAL.liveToken || isNonAdminMember()) return;
  teamUsersLoading = true;
  renderNavRail();
  try {
    const r = await fetch('/api/team-users', { headers: { 'x-cg-token': INITIAL.liveToken } });
    const j = await r.json();
    if (r.ok && j && Array.isArray(j.users)) teamUsersList = j.users;
    else if (j && j.error) notify(j.error);
  } catch (err) {
    notify((err && err.message) || 'Could not load team access list');
  } finally {
    teamUsersLoading = false;
    renderNavRail();
  }
}
function userStoragePrefix() {
  return (currentUser && currentUser.id && currentUser.authMode && currentUser.authMode !== 'local-token') ? (currentUser.id + '::') : '';
}
function extractFollowUpsFromText(text) {
  const out = [];
  const seen = new Set();
  for (const ln of String(text || '').split(/\r?\n/)) {
    const cleaned = ln.replace(/^\s*(?:[-*•]|\d+[.)])\s+/, '').replace(/[*_`]/g, '').trim();
    if (cleaned.length >= 12 && cleaned.length <= 96 && cleaned.endsWith('?')) {
      const k = cleaned.toLowerCase();
      if (!seen.has(k)) { seen.add(k); out.push(cleaned); }
    }
  }
  return out.slice(-3);
}
function autoSizeChatInput(el) {
  if (!el) return;
  el.style.height = 'auto';
  const maxPx = Math.round(parseFloat(getComputedStyle(document.documentElement).fontSize || '16') * 11.5);
  el.style.height = Math.min(el.scrollHeight, maxPx) + 'px';
}
const DEFAULT_HOME_WIDGETS = { pulse: false, keyFiles: false, bi: false, actions: false, totals: false, files: false, flow: false, notes: false };
let homeWidgets = { ...DEFAULT_HOME_WIDGETS };
let homePins = [];
let homeTemplateDismissed = false;
let homeNotesText = '';

function homeScopeSuffix(rootName) {
  return userStoragePrefix() + String(rootName || (D && D.rootName) || 'workspace').toLowerCase();
}
function homeWidgetsKey(rootName) { return 'cg_home_widgets_v3::' + homeScopeSuffix(rootName); }
function homePinsKey(rootName) { return 'cg_home_pins_v2::' + homeScopeSuffix(rootName); }
function homeNotesKey(rootName) { return 'cg_home_notes_v2::' + homeScopeSuffix(rootName); }

function syncUserPrefsToServer(patch) {
  if (!INITIAL.liveToken) return;
  const rootKey = String((D && D.rootName) || 'workspace').toLowerCase();
  fetch('/api/user-prefs', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
    body: JSON.stringify({ rootKey, ...patch })
  }).catch(() => {});
}

function loadHomePrefsForWorkspace(rootName) {
  homeWidgets = { ...DEFAULT_HOME_WIDGETS };
  homePins = [];
  homeNotesText = '';
  try {
    const rawW = localStorage.getItem(homeWidgetsKey(rootName));
    if (rawW) {
      const parsed = JSON.parse(rawW);
      if (parsed && typeof parsed === 'object') homeWidgets = { ...DEFAULT_HOME_WIDGETS, ...parsed };
    } else {
      const defRaw = localStorage.getItem('cg_home_widgets_default_v1') || localStorage.getItem('cg_home_widgets_v2');
      if (defRaw) {
        const parsed = JSON.parse(defRaw);
        if (parsed && typeof parsed === 'object') homeWidgets = { ...DEFAULT_HOME_WIDGETS, ...parsed };
      }
    }
  } catch {}
  try {
    const rawP = localStorage.getItem(homePinsKey(rootName));
    const fallbackP = (rawP === null && !userStoragePrefix()) ? localStorage.getItem('cg_home_pins_v1') : rawP;
    const parsedP = JSON.parse(fallbackP || 'null');
    if (Array.isArray(parsedP)) homePins = parsedP.slice(0, 24);
  } catch {}
  try {
    homeTemplateDismissed = localStorage.getItem('cg_home_tpl_dismissed_v1') === '1';
    const rawN = localStorage.getItem(homeNotesKey(rootName));
    homeNotesText = rawN !== null ? rawN : (!userStoragePrefix() ? (localStorage.getItem('cg_home_notes_v1') || '') : '');
  } catch {}
}
loadHomePrefsForWorkspace(D && D.rootName);

function saveHomeWidgets() {
  prefsDirty.widgets = true;
  try { localStorage.setItem(homeWidgetsKey(D && D.rootName), JSON.stringify(homeWidgets)); } catch {}
  syncUserPrefsToServer({ homeWidgets });
}
function saveHomeWidgetsAsBrowserDefault() {
  prefsDirty.widgets = true;
  try { localStorage.setItem('cg_home_widgets_default_v1', JSON.stringify(homeWidgets)); } catch {}
  syncUserPrefsToServer({ defaultWidgets: homeWidgets });
}
function saveHomePins() {
  prefsDirty.pins = true;
  const sliced = homePins.slice(0, 24);
  try { localStorage.setItem(homePinsKey(D && D.rootName), JSON.stringify(sliced)); } catch {}
  syncUserPrefsToServer({ homePins: sliced });
}
function setHomeTemplateDismissed(val) {
  homeTemplateDismissed = Boolean(val);
  try { localStorage.setItem('cg_home_tpl_dismissed_v1', homeTemplateDismissed ? '1' : '0'); } catch {}
}
function saveHomeNotes(val) {
  prefsDirty.notes = true;
  homeNotesText = String(val || '');
  try { localStorage.setItem(homeNotesKey(D && D.rootName), homeNotesText); } catch {}
  clearTimeout(saveHomeNotes._t);
  saveHomeNotes._t = setTimeout(() => syncUserPrefsToServer({ homeNotes: homeNotesText }), 450);
}

function getUserHomeStateSummary() {
  const activeWidgets = Object.keys(DEFAULT_HOME_WIDGETS).filter(k => Boolean(homeWidgets[k]));
  const pinnedFiles = homePins.filter(p => p && p.kind === 'file').map(p => p.fileRel || p.fileName).filter(Boolean).slice(0, 24);
  const pinnedVisuals = homePins.filter(p => p && p.kind === 'bi').map(p => ({ title: p.title || '', fileRel: p.fileRel || p.fileName || '' })).slice(0, 12);
  return {
    scope: 'workspace:' + homeScopeSuffix(D && D.rootName),
    activeWidgets,
    pinnedFiles,
    pinnedVisuals
  };
}
let currentBiPinSpec = null;
let dismissLaunchLlm = false;
let liveState = { loaded: false, proxyUrl: '', proxyKeyMasked: '', groups: [], selected: { provider: 'offline', model: 'offline' }, modelChosen: false, busy: false };
let modelFilterQuery = '';
let aiSuggest = { status: 'idle', key: '', model: '', data: null, error: '' };
let savedOutputs = [];
let watchDropOnFocus = false;
let messages = [];
let compactedSummary = '';
let showCompactedMem = false;
let compactBusy = false;
const CHAT_CTX_LIMIT_TOKENS = 32000;

function estimateChatTokens() {
  const msgChars = (messages || []).reduce((a, m) => a + String((m && m.text) || '').length, 0);
  const sumChars = String(compactedSummary || '').length;
  const ctxOverhead = Math.min(22000, Math.max(1200, (D.files ? D.files.length : 0) * 65 + 3200));
  return Math.round((msgChars + sumChars + ctxOverhead) / 4);
}

function isPendingPlaceholderMsg(m) {
  if (!m) return true;
  if (m.pending) return true;
  return m.role === 'ai' && /^Thinking with /i.test(String(m.text || '').trim());
}

function persistChatSession() {
  const cleanMessages = messages
    .filter(m => !isPendingPlaceholderMsg(m))
    .slice(-200)
    .map(m => {
      const { _retryEphId, ephemeralAttachment, ...rest } = m;
      return rest;
    });
  const payload = {
    rootName: D.rootName || '',
    chatMode,
    compactedSummary,
    messages: cleanMessages
  };
  if (INITIAL.liveToken) {
    fetch('/api/deconstruct-session', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
      body: JSON.stringify(payload)
    }).catch(() => {});
  } else {
    try { localStorage.setItem('cg_chat_session_v1', JSON.stringify(payload)); } catch {}
  }
}

function buildFullSessionExportMd() {
  const s = D.summary;
  const rolls = buildUniversalNumericRollup();
  const lines = [
    '# Common Ground — Complete Session Report (' + D.rootName + ')',
    '',
    '- **Exported (UTC):** ' + new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
    '- **Workspace Scope:** ' + s.filesCount + ' parsed item(s) across ' + s.foldersCount + ' folder(s) (' + s.formats.join(', ') + ') · ' + s.recordsCount + ' total rows · ' + s.linksCount + ' inferred links',
    '- **Chat Turns:** ' + messages.length + (compactedSummary ? ' (+ compacted earlier memory)' : ''),
    ''
  ];
  if (compactedSummary && compactedSummary.trim()) {
    lines.push('## Compacted Earlier Memory', '', compactedSummary.trim(), '');
  }
  lines.push('## Conversation History', '');
  for (const m of messages) {
    const who = m.role === 'user' ? '### User' : ('### Assistant' + (m.modelTag ? (' (' + m.modelTag + ')') : '') + (m.mode === 'draft' ? ' [Draft]' : ''));
    lines.push(who, '', String(m.text || '').trim());
    if (Array.isArray(m.retrievedFiles) && m.retrievedFiles.length) {
      lines.push('', '_Files read on this turn: ' + m.retrievedFiles.join(', ') + '_');
    }
    if (Array.isArray(m.evidenceAudit) && m.evidenceAudit.length) {
      lines.push('', '**Evidence & Column Coverage Audit:**');
      for (const ea of m.evidenceAudit) {
        const omitNote = Array.isArray(ea.omittedColumns) && ea.omittedColumns.length
          ? (' · omitted/truncated cols: ' + ea.omittedColumns.join(', '))
          : '';
        lines.push('- `' + ea.rel + '` (' + ea.reason + ', ' + ea.shownRows + '/' + ea.totalRows + ' rows shown, visible cols: ' + ((ea.visibleColumns && ea.visibleColumns.join(', ')) || 'text/none') + omitNote + ')');
      }
    }
    lines.push('');
  }
  if (rolls.length) {
    lines.push('## Plain-Code Full-Sheet Numeric Totals', '');
    for (const r of rolls.slice(0, 20)) {
      const cStr = r.cols.map(c => {
        const uns = c.sumCents == null || c.mixedCurrency || c.mixedNumberFormat || c.ambiguousNumberFormat;
        return c.header + ': ' + (uns ? 'not summed (mixed/ambig.)' : (c.isMoney ? (fmtCurrencyCentsClient(c.sumCents, c.currency || 'USD') + (c.fromDocument ? ' [doc mention]' : '')) : (Math.round(c.sumCents / 100).toLocaleString('en-US') + ' [unit-less]')));
      }).join(' · ');
      if (cStr) lines.push('- **' + r.rel + '** (' + r.recordCount + ' rows scanned): ' + cStr);
    }
    lines.push('');
  }
  return lines.join('\n');
}

if (!INITIAL.liveToken) {
  try {
    const savedSess = JSON.parse(localStorage.getItem('cg_chat_session_v1') || 'null');
    if (savedSess && Array.isArray(savedSess.messages) && savedSess.messages.length) {
      messages = savedSess.messages.filter(m => !isPendingPlaceholderMsg(m)).slice(-200);
      compactedSummary = String(savedSess.compactedSummary || '');
      if (savedSess.chatMode === 'draft') chatMode = 'draft';
    }
  } catch {}
}

const ROLE_LENSES = [
  { id: 'spend', label: 'Spend & Renewals', practice: 'FinOps / ITAM', defaultMode: 'cards', desc: 'Cost center budget vs. actuals rollup, numeric totals, duplicate checks, and seat variances.' },
  { id: 'access', label: 'Access & Offboarding', practice: 'Service Desk / IAM', defaultMode: 'cards', desc: 'Closed offboarding tickets leaving active seats/endpoints, stale public webpage contacts, or unowned public services.' },
  { id: 'assets', label: 'Assets & CMDB Drift', practice: 'Endpoint / Config', defaultMode: 'cards', desc: 'Deployed hardware belonging to offboarded users, cross-checked against directory and security logs.' },
  { id: 'architecture', label: 'Data Map & Links', practice: 'BI Treemap / Schema', defaultMode: 'treemap', desc: 'Proportional BI treemap (slice by cost, maintenance, equipment type, or file size), numeric totals, and inferred cross-file links.' },
  { id: 'executive', label: 'Executive Brief', practice: 'Governance / Summary', defaultMode: 'cards', desc: 'One-page rollup of numeric totals, recoverable spend, open risks, and next actions.' }
];

function focusMeta(id) {
  return ROLE_LENSES.find(x => x.id === id) || ROLE_LENSES[0];
}

function lensOverrideKey(rootName) {
  return 'cg_lens_override_v1::' + userStoragePrefix() + String(rootName || 'workspace').toLowerCase();
}

function getSavedLensOverride(rootName) {
  try {
    const v = localStorage.getItem(lensOverrideKey(rootName));
    if (v && ROLE_LENSES.some(x => x.id === v)) return v;
  } catch {}
  return null;
}

function saveLensOverride(rootName, lensId) {
  prefsDirty.lens = true;
  try {
    if (lensId && ROLE_LENSES.some(x => x.id === lensId)) localStorage.setItem(lensOverrideKey(rootName), lensId);
    else localStorage.removeItem(lensOverrideKey(rootName));
  } catch {}
  syncUserPrefsToServer({ roleLens: (lensId && ROLE_LENSES.some(x => x.id === lensId)) ? lensId : '' });
}

function detectRoleLensWithReason(model) {
  const files = (model && model.files) || [];
  const saved = getSavedLensOverride(model && model.rootName);
  if (saved) {
    return { lens: saved, reason: 'Saved manual lens preference (click another lens below to switch)', overridden: true };
  }
  const billingFiles = files.filter(f => f.role === 'billing');
  if (billingFiles.length) {
    return { lens: 'spend', reason: 'Billing table(s) detected: ' + billingFiles.slice(0, 2).map(f => f.name).join(', '), overridden: false };
  }
  const offFiles = files.filter(f => f.role === 'offboarding');
  if (offFiles.length) {
    return { lens: 'access', reason: 'Offboarding/ITSM file(s) detected: ' + offFiles.slice(0, 2).map(f => f.name).join(', '), overridden: false };
  }
  const invFiles = files.filter(f => f.role === 'inventory');
  if (invFiles.length) {
    return { lens: 'assets', reason: 'Inventory/asset file(s) detected: ' + invFiles.slice(0, 2).map(f => f.name).join(', '), overridden: false };
  }
  return { lens: 'architecture', reason: 'Mixed files (' + ((model && model.summary && model.summary.formats && model.summary.formats.length) || 0) + ' formats) with no dedicated billing or offboarding table', overridden: false };
}

function detectRoleLens(model) {
  return detectRoleLensWithReason(model).lens;
}
activeFocus = detectRoleLens(D);
roleLens = activeFocus;

function startersForLens(lens) {
  if (!hasActiveWorkspace()) {
    return ['What can I do here without loading files?', 'How does Draft / Reply Check handle pasted text?'];
  }
  const baseOverview = 'Give me an overview';
  if (aiSuggest && aiSuggest.data && Array.isArray(aiSuggest.data.suggestedQuestions) && aiSuggest.data.suggestedQuestions.length) {
    const aiQs = aiSuggest.data.suggestedQuestions.filter(q => !/^give me an overview/i.test(String(q || '').trim()));
    return [baseOverview, ...aiQs.slice(0, 2)];
  }
  const firstPerson = (D.entities || []).find(e => e.dimension === 'person');
  const firstFile = (D.files || [])[0];
  if (lens === 'spend') {
    return D.summary.costImpact
      ? [baseOverview, 'What is costing us money?', 'Draft vendor credit email']
      : [baseOverview, 'Summarize numeric totals across files', 'What formats are linked?'];
  }
  if (lens === 'access') {
    const pubHits = (D.findings || []).some(f => f.kind === 'stale_public_contact' || f.kind === 'unowned_public_service');
    return [
      baseOverview,
      pubHits ? 'What is stale or unowned on our public site?' : 'Which offboardings left access behind?',
      firstPerson ? ('Trace ' + firstPerson.key) : 'What questions does this folder raise?'
    ];
  }
  if (lens === 'assets') return [baseOverview, 'Unreturned hardware', 'Open ITSM tickets'];
  if (lens === 'architecture') return [baseOverview, 'Show value-match links', firstFile ? ('Summarize ' + firstFile.name) : 'What formats are linked?'];
  return [baseOverview, 'What questions does this folder raise?', D.findings.length ? 'Build Action Pack' : 'What formats are linked?'];
}

function countDiscoveredModels() {
  return (liveState.groups || []).reduce((a, g) => a + (Array.isArray(g.models) ? g.models.length : 0), 0);
}

function buildModelOptionsHtml(filterText) {
  const q = String(filterText || '').trim().toLowerCase();
  const selVal = liveState.selected ? (liveState.selected.provider + '::' + liveState.selected.model) : 'offline::offline';
  const opts = ['<option value="offline::offline"' + (selVal === 'offline::offline' ? ' selected' : '') + '>Plain-Code Local</option>'];
  let seenSelected = selVal === 'offline::offline';
  for (const g of liveState.groups || []) {
    const matched = (g.models || []).filter(m => !q || String(m.label || m.model || '').toLowerCase().includes(q) || String(g.name || '').toLowerCase().includes(q));
    if (!matched.length) continue;
    opts.push('<optgroup label="' + h(g.name) + '">');
    for (const m of matched) {
      const v = m.provider + '::' + m.model;
      if (v === selVal) seenSelected = true;
      opts.push('<option value="' + h(v) + '"' + (selVal === v ? ' selected' : '') + '>' + h(m.label || m.model) + '</option>');
    }
    opts.push('</optgroup>');
  }
  if (!seenSelected && liveState.selected && liveState.selected.provider && liveState.selected.provider !== 'offline') {
    opts.splice(1, 0, '<option value="' + h(selVal) + '" selected>' + h(liveState.selected.model) + ' (saved)</option>');
  }
  return opts.join('');
}

function renderSearchableModelPicker(idPrefix) {
  const total = countDiscoveredModels();
  if (!total) return '';
  return `
    <div style="margin-bottom:.55rem;padding-bottom:.55rem;border-bottom:1px solid var(--border)">
      <div class="row" style="margin-bottom:.25rem">
        <label for="${idPrefix}ModelSel" style="margin:0;font-size:.73rem;font-weight:650;color:var(--text)">Default Model (${total} available)<span class="tip-i" tabindex="0" title="Saved in ~/.common-ground/local/compute.json — sticks automatically between sessions.">?</span></label>
      </div>
      <input class="ai-in" id="${idPrefix}ModelFilter" data-model-filter="${idPrefix}ModelSel" value="${h(modelFilterQuery)}" placeholder="Filter ${total} models (e.g. qwen)..." autocomplete="off" style="margin-bottom:.35rem">
      <select class="ai-sel" id="${idPrefix}ModelSel" data-model-sel="1" style="width:100%;max-width:100%;height:1.95rem" aria-label="Choose default AI model">${buildModelOptionsHtml(modelFilterQuery)}</select>
    </div>
  `;
}

function persistSelectedModel(rawVal) {
  if (!INITIAL.liveToken) return;
  const parts = String(rawVal || 'offline::offline').split('::');
  liveState.selected = { provider: parts[0] || 'offline', model: parts.slice(1).join('::') || 'offline' };
  liveState.modelChosen = true;
  render();
  if (isNonAdminMember()) {
    notify(liveState.selected.provider === 'offline'
      ? 'Switched your chat to Plain-Code Local.'
      : ('Active chat model for this session: ' + liveState.selected.model + '.'));
    return;
  }
  fetch('/api/config', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
    body: JSON.stringify({ selectedModel: liveState.selected })
  }).then(r => {
    if (!r.ok) throw new Error('Could not save default model');
    notify(liveState.selected.provider === 'offline'
      ? 'Default set to Plain-Code Local (sticks across sessions).'
      : ('Default model saved: ' + liveState.selected.model + ' (sticks across sessions).'));
    if (liveState.selected.provider !== 'offline') maybeRunAiSuggest(true);
  }).catch(() => notify('Could not persist default model.'));
}

async function hydrateSessionAndPrefsOnce() {
  if (!INITIAL.liveToken) return;
  try {
    const hdrs = { 'x-cg-token': INITIAL.liveToken };
    const [sesr, prefr, or] = await Promise.all([
      fetch('/api/deconstruct-session', { headers: hdrs }).catch(() => null),
      fetch('/api/user-prefs', { headers: hdrs }).catch(() => null),
      fetch('/api/outputs', { headers: hdrs }).catch(() => null)
    ]);
    let changed = false;
    if (sesr && sesr.ok) {
      const sesj = await sesr.json();
      const s0 = sesj && sesj.session;
      if (s0 && !messages.length) {
        if (Array.isArray(s0.messages) && s0.messages.length) { messages = s0.messages.filter(m => !isPendingPlaceholderMsg(m)).slice(-200); changed = true; }
        if (s0.compactedSummary) { compactedSummary = String(s0.compactedSummary); changed = true; }
        if (s0.chatMode === 'draft') { chatMode = 'draft'; changed = true; }
      }
    }
    if (prefr && prefr.ok) {
      const pj = await prefr.json();
      const prefs = pj && pj.prefs;
      if (prefs && typeof prefs === 'object') {
        const rk = String((D && D.rootName) || 'workspace').toLowerCase();
        const ws = prefs.workspaces && prefs.workspaces[rk];
        if (ws && typeof ws === 'object') {
          if (!prefsDirty.widgets && ws.homeWidgets && typeof ws.homeWidgets === 'object') {
            homeWidgets = { ...DEFAULT_HOME_WIDGETS, ...ws.homeWidgets };
            try { localStorage.setItem(homeWidgetsKey(D && D.rootName), JSON.stringify(homeWidgets)); } catch {}
            changed = true;
          }
          if (!prefsDirty.pins && Array.isArray(ws.homePins)) {
            homePins = ws.homePins.slice(0, 24);
            try { localStorage.setItem(homePinsKey(D && D.rootName), JSON.stringify(homePins)); } catch {}
            changed = true;
          }
          if (!prefsDirty.notes && typeof ws.homeNotes === 'string' && document.activeElement?.id !== 'homeNotesPad') {
            homeNotesText = ws.homeNotes;
            try { localStorage.setItem(homeNotesKey(D && D.rootName), homeNotesText); } catch {}
            changed = true;
          }
          if (!prefsDirty.lens && ws.roleLens && ROLE_LENSES.some(x => x.id === ws.roleLens)) {
            try { localStorage.setItem(lensOverrideKey(D && D.rootName), ws.roleLens); } catch {}
            activeFocus = ws.roleLens;
            roleLens = ws.roleLens;
            changed = true;
          }
        } else if (!prefsDirty.widgets && prefs.defaultWidgets && typeof prefs.defaultWidgets === 'object') {
          let hasLocalWs = false;
          try { hasLocalWs = localStorage.getItem(homeWidgetsKey(D && D.rootName)) !== null; } catch {}
          if (!hasLocalWs) {
            homeWidgets = { ...DEFAULT_HOME_WIDGETS, ...prefs.defaultWidgets };
            changed = true;
          }
        }
      }
    }
    if (or && or.ok) {
      const oj = await or.json();
      savedOutputs = Array.isArray(oj.outputs) ? oj.outputs : [];
      changed = true;
    }
    if (INITIAL.liveToken) {
      loadRoomsList({ silent: true });
    }
    if (changed) render();
  } catch {}
}

/* ==================== v0.6.0 Shared Rooms Sync & Actions (Live Server Only) ==================== */
function ensureShareRoomHost() {
  let host = document.getElementById('shareRoomModalHost');
  if (!host) {
    host = document.createElement('div');
    host.id = 'shareRoomModalHost';
    document.body.appendChild(host);
  }
  return host;
}

function stopRoomSync() {
  if (roomStreamAbort) { try { roomStreamAbort.abort(); } catch {} roomStreamAbort = null; }
  if (roomPollTimer) { clearTimeout(roomPollTimer); roomPollTimer = null; }
  if (roomReconnectTimer) { clearTimeout(roomReconnectTimer); roomReconnectTimer = null; }
}

function mergeRoomEventsIntoState(incoming, replaceAll) {
  const byId = new Map();
  if (!replaceAll) {
    for (const ev of roomEvents) {
      if (ev && ev.eventId) byId.set(ev.eventId, ev);
    }
  }
  const redactMap = new Map();
  for (const ev of (Array.isArray(incoming) ? incoming : [])) {
    if (!ev || !ev.eventId) continue;
    byId.set(ev.eventId, ev);
    if (ev.kind === 'status' && ev.action === 'redact' && ev.targetEventId) {
      redactMap.set(ev.targetEventId, ev);
    }
  }
  for (const [tid, rev] of redactMap.entries()) {
    const t = byId.get(tid);
    const isNoteStatus = t && t.kind === 'status' && (t.action === 'archive' || t.action === 'reopen' || t.action === 'redact' || t.action === 'redact_meta');
    const isRedactable = t && (t.kind !== 'status' || t.action === 'rename' || t.action === 'pin_files' || (isNoteStatus && Boolean(t.note)));
    if (isRedactable) {
      const baseRed = {
        schema: t.schema,
        eventId: t.eventId,
        roomId: t.roomId,
        kind: t.kind,
        createdAt: t.createdAt,
        createdAtMs: t.createdAtMs,
        redacted: true,
        redactedBy: rev.actorName || rev.actorId || 'member',
        redactedById: rev.actorId || '',
        redactedAt: rev.createdAt || '',
        ...(t.signatureStatus ? { signatureStatus: t.signatureStatus } : {}),
        ...(t.signatureReason ? { signatureReason: t.signatureReason } : {}),
        ...(t.signerName ? { signerName: t.signerName } : {}),
        ...(t.signerRole ? { signerRole: t.signerRole } : {})
      };
      if (t.kind === 'message') {
        byId.set(tid, { ...baseRed, authorId: t.authorId, authorName: t.authorName, text: '', refs: [] });
      } else if (t.kind === 'share_card') {
        byId.set(tid, { ...baseRed, authorId: t.authorId, authorName: t.authorName, sourceKind: t.sourceKind, title: '', summary: '', citations: [], sourceHashes: {} });
      } else if (t.kind === 'ai_reply') {
        byId.set(tid, { ...baseRed, triggeredById: t.triggeredById, triggeredByName: t.triggeredByName, modelLabel: t.modelLabel, providerKind: t.providerKind, text: '', evidenceDigest: null, sourceHashes: {} });
      } else if (isNoteStatus) {
        byId.set(tid, {
          ...baseRed,
          actorId: t.actorId,
          actorName: t.actorName,
          action: t.action,
          ...(t.targetEventId ? { targetEventId: t.targetEventId } : {}),
          ...(t.action === 'redact_meta' && Array.isArray(t.value) ? { value: t.value } : {}),
          note: ''
        });
      } else {
        byId.set(tid, { ...baseRed, actorId: t.actorId, actorName: t.actorName, action: t.action, value: t.action === 'pin_files' ? [] : '', note: '' });
      }
    }
  }
  roomEvents = [...byId.values()].sort((a, b) =>
    ((Number(a.createdAtMs) || 0) - (Number(b.createdAtMs) || 0))
    || String(a.eventId || '').localeCompare(String(b.eventId || ''))
  );
  roomSeenIds = new Set(roomEvents.map(e => e.eventId));
}

function latestRoomEventId() {
  return roomEvents.length ? roomEvents[roomEvents.length - 1].eventId : '';
}

function markRoomRead(roomId, eventId) {
  if (!INITIAL.liveToken || !roomId || !eventId) return;
  fetch('/api/rooms/' + encodeURIComponent(roomId) + '/read', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
    body: JSON.stringify({ eventId })
  }).then(r => {
    if (r.ok) {
      const rm = roomsList.find(x => x.roomId === roomId);
      if (rm && rm.unreadCount > 0) {
        roomsTotalUnread = Math.max(0, roomsTotalUnread - rm.unreadCount);
        rm.unreadCount = 0;
        rm.hasUnread = false;
        rm.lastReadEventId = eventId;
        if (chatLane === 'rooms') renderChatPane();
      }
    }
  }).catch(() => {});
}

async function loadRoomsList(opts) {
  if (!INITIAL.liveToken) return;
  const silent = Boolean(opts && opts.silent);
  if (!silent) { roomsLoading = true; renderChatPane(); }
  try {
    const r = await fetch('/api/rooms' + (showArchivedRooms ? '?includeArchived=1' : ''), {
      headers: { 'x-cg-token': INITIAL.liveToken }
    });
    if (!r.ok) throw new Error('Could not load rooms');
    const j = await r.json();
    roomsList = Array.isArray(j.rooms) ? j.rooms : [];
    roomsTotalUnread = Number(j.totalUnread) || 0;
    if (j.syncMode === 'sse' || j.syncMode === 'poll') roomSyncMode = j.syncMode;
    roomsLoaded = true;
    roomError = '';
  } catch (err) {
    if (!silent) roomError = (err && err.message) || 'Could not reach shared rooms folder';
  } finally {
    roomsLoading = false;
    if (chatOpen) renderChatPane();
  }
}

async function syncMissingRoomEvents(roomId, initialServerIds) {
  let serverIds = Array.isArray(initialServerIds) ? initialServerIds : [];
  const attempted = new Set();
  for (let round = 0; round < 100; round++) {
    if (activeRoomId !== roomId) return;
    const missing = serverIds.filter(id =>
      typeof id === 'string' && id && !roomSeenIds.has(id) && !roomUnloadedOlderIds.has(id) && !attempted.has(id)
    );
    if (!missing.length) return;
    const batch = missing.slice(0, 150);
    for (const id of batch) attempted.add(id);
    const qs = new URLSearchParams({ ids: batch.join(',') });
    if (INITIAL.activeRolePack) qs.set('rolePack', INITIAL.activeRolePack);
    if (isExplicitDemoActive()) qs.set('useDemo', '1');
    const r = await fetch('/api/rooms/' + encodeURIComponent(roomId) + '/events?' + qs.toString(), {
      headers: { 'x-cg-token': INITIAL.liveToken }
    });
    if (!r.ok) return;
    const bj = await r.json();
    if (activeRoomId !== roomId) return;
    if (bj.room) activeRoomMeta = bj.room;
    if (typeof bj.unreadableCount === 'number') roomUnreadableCount = bj.unreadableCount;
    if (typeof bj.totalEvents === 'number') roomTotalEvents = bj.totalEvents;
    mergeRoomEventsIntoState(bj.events || [], false);
    if (Array.isArray(bj.eventIds)) serverIds = bj.eventIds;
    else return;
  }
}

// Ask the server for the room's real state and every event ID, then fetch whatever this page is missing.
async function reconcileRoom(roomId) {
  const r = await fetch('/api/rooms/' + encodeURIComponent(roomId) + '/events?limit=1&skipStaleness=1', {
    headers: { 'x-cg-token': INITIAL.liveToken }
  });
  if (!r.ok || activeRoomId !== roomId) return;
  const j = await r.json();
  if (activeRoomId !== roomId) return;
  const before = roomEvents.length;
  if (j.room) activeRoomMeta = j.room;
  roomUnreadableCount = Number(j.unreadableCount) || 0;
  if (typeof j.totalEvents === 'number') roomTotalEvents = j.totalEvents;
  await syncMissingRoomEvents(roomId, j.eventIds);
  if (activeRoomId !== roomId) return;
  if (roomEvents.length !== before) markRoomRead(roomId, latestRoomEventId());
  renderChatPane();
}

function scheduleRoomPoll(roomId) {
  if (roomPollTimer) { clearTimeout(roomPollTimer); roomPollTimer = null; }
  if (!INITIAL.liveToken || !chatOpen || chatLane !== 'rooms' || activeRoomId !== roomId) return;
  const delay = (typeof document !== 'undefined' && document.visibilityState === 'hidden') ? 30000 : 4000;
  roomPollTimer = setTimeout(async () => {
    if (!INITIAL.liveToken || !chatOpen || chatLane !== 'rooms' || activeRoomId !== roomId) return;
    roomSyncState = 'syncing';
    const after = latestRoomEventId();
    try {
      const qs = new URLSearchParams();
      if (after) qs.set('after', after);
      if (INITIAL.activeRolePack) qs.set('rolePack', INITIAL.activeRolePack);
      if (isExplicitDemoActive()) qs.set('useDemo', '1');
      const r = await fetch('/api/rooms/' + encodeURIComponent(roomId) + '/events?' + qs.toString(), {
        headers: { 'x-cg-token': INITIAL.liveToken }
      });
      if (!r.ok) throw new Error('Share offline');
      const j = await r.json();
      if (activeRoomId !== roomId) return;
      const prevCount = roomEvents.length;
      if (j.room) activeRoomMeta = j.room;
      roomUnreadableCount = Number(j.unreadableCount) || 0;
      mergeRoomEventsIntoState(j.events || [], false);
      if (Array.isArray(j.eventIds)) {
        await syncMissingRoomEvents(roomId, j.eventIds);
      }
      if (activeRoomId !== roomId) return;
      roomTotalEvents = Number(j.totalEvents) || roomEvents.length;
      roomSyncState = 'poll';
      roomError = '';
      if (roomEvents.length !== prevCount) {
        const lid = latestRoomEventId();
        if (lid) markRoomRead(roomId, lid);
      }
      renderChatPane();
    } catch {
      roomSyncState = 'offline';
      renderChatPane();
    }
    scheduleRoomPoll(roomId);
  }, delay);
}

async function startRoomSse(roomId) {
  stopRoomSync();
  if (!INITIAL.liveToken || !chatOpen || chatLane !== 'rooms' || activeRoomId !== roomId) return;
  if (roomSyncMode !== 'sse' || roomSseFailures >= 2 || typeof ReadableStream === 'undefined') {
    roomSyncState = 'poll';
    scheduleRoomPoll(roomId);
    return;
  }
  const ac = new AbortController();
  roomStreamAbort = ac;
  const after = latestRoomEventId();
  const hdrs = { 'x-cg-token': INITIAL.liveToken };
  if (after) hdrs['Last-Event-ID'] = after;
  try {
    const r = await fetch('/api/rooms/' + encodeURIComponent(roomId) + '/stream' + (after ? ('?after=' + encodeURIComponent(after)) : ''), {
      headers: hdrs,
      signal: ac.signal
    });
    if (!r.ok || !r.body) throw new Error('SSE unavailable');
    roomSyncState = 'live';
    roomSseFailures = 0;
    reconcileRoom(roomId).catch(() => {});
    if (chatOpen && chatLane === 'rooms' && activeRoomId === roomId) renderChatPane();
    const reader = r.body.getReader();
    const decoder = new TextDecoder();
    let buf = '';
    while (true) {
      const { value, done } = await reader.read();
      if (done || ac.signal.aborted || activeRoomId !== roomId) break;
      buf += decoder.decode(value, { stream: true });
      let sepIdx;
      while ((sepIdx = buf.indexOf('\n\n')) >= 0) {
        const chunk = buf.slice(0, sepIdx);
        buf = buf.slice(sepIdx + 2);
        const dataLines = [];
        for (const ln of chunk.split('\n')) {
          if (ln.startsWith('data:')) dataLines.push(ln.slice(5).trimStart());
        }
        if (!dataLines.length) continue;
        try {
          const ev = JSON.parse(dataLines.join('\n'));
          if (ev && ev.eventId) {
            mergeRoomEventsIntoState([ev], false);
            // Late-synced status events may be older than the current state, so never apply them by hand.
            if (ev.kind === 'status') reconcileRoom(roomId).catch(() => {});
            markRoomRead(roomId, ev.eventId);
            if (chatOpen && chatLane === 'rooms' && activeRoomId === roomId) renderChatPane();
          }
        } catch {}
      }
    }
    if (!ac.signal.aborted && chatOpen && chatLane === 'rooms' && activeRoomId === roomId) {
      roomReconnectTimer = setTimeout(() => startRoomSse(roomId), 2000);
    }
  } catch {
    if (ac.signal.aborted) return;
    roomSseFailures++;
    if (roomSseFailures >= 2) {
      roomSyncState = 'poll';
      scheduleRoomPoll(roomId);
    } else {
      roomSyncState = 'offline';
      roomReconnectTimer = setTimeout(() => startRoomSse(roomId), 3000);
    }
    if (chatOpen && chatLane === 'rooms' && activeRoomId === roomId) renderChatPane();
  }
}

async function openRoom(roomId) {
  if (!INITIAL.liveToken || !roomId) return;
  stopRoomSync();
  activeRoomId = roomId;
  activeRoomMeta = roomsList.find(r => r.roomId === roomId) || null;
  roomEvents = [];
  roomSeenIds = new Set();
  roomUnloadedOlderIds = new Set();
  roomUnreadableCount = 0;
  roomAskFailed = false;
  roomError = '';
  roomSyncState = 'syncing';
  roomSseFailures = 0;
  roomPinnedBottom = true;
  showRoomMenu = false;
  showRoomRenameForm = false;
  showRoomPinForm = false;
  chatLane = 'rooms';
  chatOpen = true;
  renderChatPane();
  try {
    const qs = new URLSearchParams({ limit: '200' });
    if (INITIAL.activeRolePack) qs.set('rolePack', INITIAL.activeRolePack);
    if (isExplicitDemoActive()) qs.set('useDemo', '1');
    const r = await fetch('/api/rooms/' + encodeURIComponent(roomId) + '/events?' + qs.toString(), {
      headers: { 'x-cg-token': INITIAL.liveToken }
    });
    const j = await r.json();
    if (!r.ok || !j.ok) throw new Error((j && j.error) || 'Could not load room');
    if (activeRoomId !== roomId) return;
    activeRoomMeta = j.room || activeRoomMeta;
    mergeRoomEventsIntoState(j.events || [], true);
    roomUnloadedOlderIds = new Set();
    if (j.hasMore && Array.isArray(j.eventIds)) {
      for (const id of j.eventIds) {
        if (!roomSeenIds.has(id)) roomUnloadedOlderIds.add(id);
      }
    }
    roomUnreadableCount = Number(j.unreadableCount) || 0;
    roomHasMore = roomUnloadedOlderIds.size > 0;
    roomTotalEvents = Number(j.totalEvents) || roomEvents.length;
    if (j.syncMode === 'sse' || j.syncMode === 'poll') roomSyncMode = j.syncMode;
    roomSyncState = roomSyncMode === 'sse' ? 'live' : 'poll';
    const lid = latestRoomEventId();
    if (lid) markRoomRead(roomId, lid);
    renderChatPane();
    startRoomSse(roomId);
  } catch (err) {
    roomSyncState = 'offline';
    roomError = (err && err.message) || 'Could not open room';
    renderChatPane();
  }
}

async function submitRoomMessage(opts) {
  if (!INITIAL.liveToken || !activeRoomId || roomBusy || roomAskBusy) return;
  const raw = String(roomDraftText || '');
  const trimmed = raw.trim();
  if (!trimmed) return;
  const isAsk = Boolean(opts && opts.forceAsk) || /^@cg\b/i.test(trimmed);
  const question = trimmed.replace(/^@cg\b[\s:,]*/i, '').trim();
  if (isAsk && !question) {
    notify('Type a question after @cg.');
    return;
  }
  const roomId = activeRoomId;
  roomError = '';
  if (isAsk) {
    roomAskBusy = true;
    roomAskFailed = false;
    if (!roomAskRequestId || roomAskRequestText !== trimmed || roomAskRequestRoom !== roomId) {
      roomAskRequestId = 'req_' + Date.now().toString(36) + '_' + Math.random().toString(36).slice(2, 10);
      roomAskRequestText = trimmed;
      roomAskRequestRoom = roomId;
    }
    const reqIdForCall = roomAskRequestId;
    renderChatPane();
    try {
      const r = await fetch('/api/rooms/' + encodeURIComponent(roomId) + '/ask', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
        body: JSON.stringify({
          question: trimmed,
          postQuestion: true,
          clientRequestId: reqIdForCall,
          selectedModel: liveState.selected,
          rolePack: INITIAL.activeRolePack || '',
          useDemo: isExplicitDemoActive()
        })
      });
      const j = await r.json();
      if (!r.ok || !j.ok) throw new Error((j && j.error) || 'Could not ask AI in room');
      if (j.mode === 'offline' || !j.event) {
        roomError = j.message || 'No AI model connected — connect Ollama or a proxy to ask AI in rooms.';
        roomAskFailed = false;
        if (roomAskRequestId === reqIdForCall) {
          roomAskRequestId = '';
          roomAskRequestText = '';
          roomAskRequestRoom = '';
        }
        notify(roomError);
      } else {
        if (roomAskRequestId === reqIdForCall) {
          roomAskRequestId = '';
          roomAskRequestText = '';
          roomAskRequestRoom = '';
        }
        // Answered: clear this question wherever the user is now, so Enter cannot post it again or into another room.
        if (roomDraftText.trim() === trimmed) roomDraftText = '';
        // The user may have opened another room while the AI was answering.
        if (activeRoomId === roomId) {
          roomAskFailed = false;
          mergeRoomEventsIntoState([j.questionEvent, j.event].filter(Boolean), false);
          markRoomRead(roomId, j.event.eventId);
          roomPinnedBottom = true;
        }
      }
    } catch (err) {
      const msg = (err && err.message) || 'Could not reach room AI';
      if (activeRoomId === roomId) {
        roomError = msg;
        roomAskFailed = true;
      }
      notify(msg);
    } finally {
      roomAskBusy = false;
      renderChatPane();
    }
    return;
  }

  roomBusy = true;
  renderChatPane();
  try {
    const r = await fetch('/api/rooms/' + encodeURIComponent(roomId) + '/events', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
      body: JSON.stringify({ kind: 'message', text: trimmed })
    });
    const j = await r.json();
    if (!r.ok || !j.ok) throw new Error((j && j.error) || 'Could not send message');
    roomDraftText = '';
    if (activeRoomId === roomId) {
      mergeRoomEventsIntoState([j.event], false);
      markRoomRead(roomId, j.event.eventId);
      roomPinnedBottom = true;
    }
  } catch (err) {
    // Keep text in composer on failure
    roomError = (err && err.message) || 'Share offline — your message was kept in the composer.';
    roomSyncState = 'offline';
    notify(roomError);
  } finally {
    roomBusy = false;
    renderChatPane();
  }
}

function buildSourceHashesForFiles(rels) {
  const out = {};
  const byRel = new Map((D && Array.isArray(D.files) ? D.files : []).map(f => [f.rel, f.hash]));
  for (const rel of (rels || [])) {
    if (Object.keys(out).length >= 24) break;
    if (rel && byRel.has(rel) && byRel.get(rel)) out[rel] = byRel.get(rel);
  }
  return out;
}

function openShareToRoomModal(draft) {
  if (!INITIAL.liveToken || !draft) return;
  shareToRoomDraft = draft;
  shareRoomTargetId = activeRoomId || (roomsList[0] ? roomsList[0].roomId : '');
  shareNewRoomTitle = '';
  if (!roomsLoaded) loadRoomsList({ silent: true });
  ensureShareRoomHost().innerHTML = renderShareToRoomModal();
}

function renderShareToRoomModal() {
  if (!INITIAL.liveToken || !shareToRoomDraft) return '';
  const d = shareToRoomDraft;
  const openRooms = roomsList.filter(r => !r.archived);
  return `
    <div class="share-modal-backdrop" id="shareRoomBackdrop">
      <div class="share-modal" role="dialog" aria-modal="true" aria-label="Share to Room">
        <div class="row" style="gap:.4rem">
          <strong style="font-size:.94rem">Share to Room</strong>
          <span class="pill p-sage">${h(d.sourceKind)}</span>
          <div class="spacer"></div>
          <button type="button" class="icon-btn" id="btnCloseShareRoomModal" title="Close">×</button>
        </div>
        <div class="tiny muted">Promotes only this curated summary &amp; citations — never your private chat history or raw pasted drafts.</div>
        <div>
          <label class="dc-lbl" for="shareRoomTitleIn">Title</label>
          <input class="ai-in" id="shareRoomTitleIn" value="${h(d.title)}" maxlength="140">
        </div>
        <div>
          <div class="dc-lbl">Summary preview</div>
          <div class="panel tiny" style="max-height:8rem;overflow-y:auto;scrollbar-gutter:stable;white-space:pre-wrap">${h(d.summary)}</div>
        </div>
        ${openRooms.length ? `
          <div>
            <label class="dc-lbl" for="shareRoomTargetSel">Choose existing room</label>
            <select class="ai-sel" id="shareRoomTargetSel" style="width:100%;max-width:100%;height:2rem">
              ${openRooms.map(r => '<option value="' + h(r.roomId) + '"' + (shareRoomTargetId === r.roomId ? ' selected' : '') + '>' + h(r.title) + ' (' + r.eventCount + ' events)</option>').join('')}
              <option value="__new__"${shareRoomTargetId === '__new__' ? ' selected' : ''}>+ Create a new room…</option>
            </select>
          </div>
        ` : ''}
        ${(!openRooms.length || shareRoomTargetId === '__new__') ? `
          <div>
            <label class="dc-lbl" for="shareNewRoomTitleIn">New room title</label>
            <input class="ai-in" id="shareNewRoomTitleIn" value="${h(shareNewRoomTitle)}" placeholder="e.g. Friday Cutoff Review" maxlength="120">
          </div>
        ` : ''}
        <div class="row" style="gap:.4rem;justify-content:flex-end;margin-top:.2rem">
          <button type="button" class="btn" id="btnCancelShareRoom">Cancel</button>
          <button type="button" class="btn primary" id="btnConfirmShareRoom" ${shareRoomBusy ? 'disabled' : ''}>${shareRoomBusy ? 'Sharing…' : 'Post to Room'}</button>
        </div>
      </div>
    </div>
  `;
}

function renderRoomsPaneInner(isLive, laneToggleHtml) {
  const canManageRoom = Boolean(activeRoomMeta && (!isNonAdminMember() || (currentUser && activeRoomMeta.createdById === currentUser.id)));
  const syncLabel = roomSyncState === 'live' ? 'Live · VM' : (roomSyncState === 'syncing' ? 'Syncing…' : (roomSyncState === 'offline' ? 'Share offline' : 'Folder sync · 4s'));
  const syncCls = roomSyncState === 'live' ? 'live' : (roomSyncState === 'offline' ? 'warn' : '');

  if (!activeRoomId) {
    const fileOpts = (D && Array.isArray(D.files) ? D.files : []).slice(0, 40);
    return `
      <div class="chat-head">
        ${laneToggleHtml}
        <div class="spacer"></div>
        <button type="button" class="icon-btn ${showNewRoomForm ? 'on' : ''}" id="btnToggleNewRoom">${showNewRoomForm ? 'Cancel' : '+ New Room'}</button>
        <button type="button" class="icon-btn" id="btnRefreshRooms" title="Refresh rooms">↻</button>
        <button class="nav-ic" id="btnCloseChat" title="Hide chat">×</button>
      </div>
      <div class="room-dir-bar">
        <span class="tiny muted">${roomsList.length} room${roomsList.length === 1 ? '' : 's'}</span>
        <span class="room-sync-pill ${roomSyncMode === 'sse' ? 'live' : ''}">${roomSyncMode === 'sse' ? 'Live · VM' : 'Folder sync · 4s'}</span>
        <div class="spacer"></div>
        <label class="tiny muted row" style="gap:.22rem;cursor:pointer"><input type="checkbox" id="chkShowArchivedRooms" ${showArchivedRooms ? 'checked' : ''}> Archived</label>
      </div>
      ${roomsList.length >= 50 ? '<div class="dc-warn" style="margin:.45rem .8rem 0">Workspace has ' + roomsList.length + ' rooms — consider archiving finished threads to keep navigation calm.</div>' : ''}
      ${showNewRoomForm ? `
        <form class="room-form-box" id="newRoomForm">
          <input class="ai-in" id="newRoomTitleIn" placeholder="Room title (e.g. BirchVPN Cutoff Review)" value="${h(newRoomTitleDraft)}" maxlength="120" required>
          <input class="ai-in" id="newRoomTopicIn" placeholder="Short topic (optional)" value="${h(newRoomTopicDraft)}" maxlength="400">
          ${fileOpts.length ? `
            <div class="tiny muted">Pin workspace files (optional — prioritized for @cg Ask AI):</div>
            <div class="room-pin-grid">
              ${fileOpts.map(fl => '<label class="room-pin-lbl"><input type="checkbox" data-new-room-pin="' + h(fl.rel) + '"' + (newRoomPinDraft.includes(fl.rel) ? ' checked' : '') + '>' + h(fl.name) + '</label>').join('')}
            </div>
          ` : ''}
          <div class="row" style="gap:.35rem;justify-content:flex-end">
            <button type="submit" class="btn primary">Create Room</button>
          </div>
        </form>
      ` : ''}
      ${roomError ? '<div class="dc-warn" style="margin:.45rem .8rem 0">' + h(roomError) + '</div>' : ''}
      <div class="room-list" id="roomList">
        ${roomsLoading && !roomsList.length ? '<div class="tiny muted">Loading shared rooms…</div>' : ''}
        ${!roomsLoading && !roomsList.length ? '<div class="panel tiny muted">No shared rooms yet. Start one above or use <strong>Share to Room</strong> from a Private Chat reply, Finding, or Draft Check.</div>' : ''}
        ${roomsList.map(rm => `
          <button type="button" class="room-card ${rm.archived ? 'archived' : ''}" data-open-room="${h(rm.roomId)}">
            <div class="row" style="gap:.35rem">
              <strong style="font-size:.85rem;flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${h(rm.title)}</strong>
              ${rm.hasUnread ? '<span class="room-unread-dot">' + Number(rm.unreadCount || 0) + '</span>' : ''}
              ${rm.archived ? '<span class="pill p-muted">Archived</span>' : ''}
            </div>
            ${rm.topic ? '<div class="tiny muted" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + h(rm.topic) + '</div>' : ''}
            <div class="row" style="gap:.3rem;flex-wrap:wrap;margin-top:.12rem">
              <span class="tiny muted">${Number(rm.eventCount || 0)} event${rm.eventCount === 1 ? '' : 's'}</span>
              ${Number(rm.unreadableCount || 0) > 0 ? '<span class="pill p-amber">⚠ ' + Number(rm.unreadableCount) + ' unreadable</span>' : ''}
              ${(Array.isArray(rm.pinnedFiles) ? rm.pinnedFiles : []).slice(0, 2).map(pf => '<span class="pill p-muted mono">' + h(String(pf || '').split('/').pop()) + '</span>').join('')}
              <div class="spacer"></div>
              <span class="tiny mono muted">${h(String(rm.lastEventAt || rm.createdAt || '').slice(0, 10))}</span>
            </div>
          </button>
        `).join('')}
      </div>
    `;
  }

  const rm = activeRoomMeta || { roomId: activeRoomId, title: activeRoomId, topic: '', pinnedFiles: [], archived: false };
  const willAskAi = /^@cg\b/i.test(roomDraftText.trim());
  const fileOpts = (D && Array.isArray(D.files) ? D.files : []).slice(0, 40);
  const canRedactMeta = Boolean(canManageRoom && (!rm.titleRedacted || (rm.topic && !rm.topicRedacted)));
  const isNoteStatusEvent = ev => Boolean(ev && ev.kind === 'status' && (ev.action === 'archive' || ev.action === 'reopen' || ev.action === 'redact' || ev.action === 'redact_meta'));
  const canRedactEvent = ev => Boolean(ev && !ev.redacted && (ev.kind !== 'status' || ev.action === 'rename' || ev.action === 'pin_files' || (isNoteStatusEvent(ev) && Boolean(ev.note))) && (!isNonAdminMember() || (currentUser && (ev.authorId === currentUser.id || ev.triggeredById === currentUser.id || ev.actorId === currentUser.id))));
  const sigBadgeHtml = ev => {
    if (!ev || !ev.signatureStatus) return '';
    if (ev.signatureStatus === 'verified') {
      const who = ev.signerName ? ('Signed by ' + ev.signerName + (ev.signerRole ? ' (' + ev.signerRole + ')' : '')) : 'Verified Ed25519 signature';
      return '<span class="pill p-sage" title="' + h(who) + '">✓ Signed</span>';
    }
    if (ev.signatureStatus === 'unverified') {
      return '<span class="pill p-muted" title="Signer not verified: ' + h(ev.signatureReason || 'untrusted_signer') + '">Signer not verified</span>';
    }
    if (ev.signatureStatus === 'invalid') {
      return '<span class="pill p-amber" title="Invalid signature: ' + h(ev.signatureReason || 'verification failed') + '">⚠ Invalid sig</span>';
    }
    return '<span class="pill p-muted" title="Unsigned room event">Unsigned</span>';
  };

  return `
    <div class="chat-head">
      ${laneToggleHtml}
      <button type="button" class="icon-btn" id="btnBackToRooms" title="Back to rooms directory">← Rooms</button>
      <div class="spacer"></div>
      <div class="chat-menu-wrap">
        <button type="button" class="icon-btn ${showRoomMenu ? 'on' : ''}" id="btnRoomMenu" title="Room options">⋯</button>
        ${showRoomMenu ? `
          <div class="chat-menu-pop" role="menu" aria-label="Room options">
            ${canManageRoom ? '<button type="button" class="menu-item" id="btnRoomRenameToggle" role="menuitem"><span>Rename room…</span></button>' : ''}
            ${canManageRoom ? '<button type="button" class="menu-item" id="btnRoomPinToggle" role="menuitem"><span>Edit pinned files…</span></button>' : ''}
            ${canManageRoom ? '<button type="button" class="menu-item" id="btnRoomArchiveToggle" role="menuitem"><span>' + (rm.archived ? 'Reopen room' : 'Archive room') + '</span></button>' : ''}
            ${canRedactMeta ? '<button type="button" class="menu-item" id="btnRoomRedactMeta" role="menuitem"><span>Redact original title &amp; topic</span></button>' : ''}
            <button type="button" class="menu-item" id="btnRoomForceRefresh" role="menuitem"><span>Sync now</span></button>
          </div>
        ` : ''}
      </div>
      <button class="nav-ic" id="btnCloseChat" title="Hide chat">×</button>
    </div>
    <div class="room-head">
      <div class="row" style="gap:.38rem;flex-wrap:wrap">
        <strong style="font-size:.88rem;flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${h(rm.title)}</strong>
        ${rm.archived ? '<span class="pill p-muted">Archived</span>' : ''}
        <span class="room-sync-pill ${syncCls}">${h(syncLabel)}</span>
      </div>
      ${rm.topic ? '<div class="tiny muted">' + h(rm.topic) + '</div>' : ''}
      ${Array.isArray(rm.pinnedFiles) && rm.pinnedFiles.length ? '<div class="row" style="gap:.26rem;flex-wrap:wrap">' + rm.pinnedFiles.map(pf => {
        const fl = (D.files || []).find(x => x.rel === pf);
        return fl
          ? '<button type="button" class="pill p-sage mono" style="cursor:pointer" data-open-file="' + h(fl.id) + '" title="Open pinned file">📌 ' + h(pf.split('/').pop()) + '</button>'
          : '<span class="pill p-muted mono" title="Not in your loaded folder">📌 ' + h(pf.split('/').pop()) + '</span>';
      }).join('') + '</div>' : ''}
    </div>
    ${showRoomRenameForm ? `
      <form class="room-form-box" id="roomRenameForm">
        <div class="row" style="gap:.35rem">
          <input class="ai-in" id="roomRenameIn" value="${h(roomRenameDraft)}" maxlength="120" required style="flex:1">
          <button type="submit" class="btn primary">Save</button>
          <button type="button" class="btn" id="btnCancelRoomRename">Cancel</button>
        </div>
      </form>
    ` : ''}
    ${showRoomPinForm ? `
      <form class="room-form-box" id="roomPinForm">
        <div class="tiny muted">Select pinned files for this room:</div>
        <div class="room-pin-grid">
          ${fileOpts.map(fl => '<label class="room-pin-lbl"><input type="checkbox" data-edit-room-pin="' + h(fl.rel) + '"' + (roomPinEditDraft.includes(fl.rel) ? ' checked' : '') + '>' + h(fl.name) + '</label>').join('')}
        </div>
        <div class="row" style="gap:.35rem;justify-content:flex-end">
          <button type="button" class="btn" id="btnCancelRoomPin">Cancel</button>
          <button type="submit" class="btn primary">Update Pins</button>
        </div>
      </form>
    ` : ''}
    ${roomUnreadableCount > 0 ? '<div class="dc-warn" style="margin:.45rem .8rem 0">⚠ ' + Number(roomUnreadableCount) + ' event file(s) could not be read (still syncing or damaged) — some messages or redactions may not be shown yet.</div>' : ''}
    ${roomError ? '<div class="dc-warn" style="margin:.45rem .8rem 0">' + h(roomError) + (roomAskFailed ? ' <button type="button" class="calm-link" id="btnRetryRoomAsk">Retry AI</button>' : '') + '</div>' : ''}
    <div class="room-log" id="roomLog">
      ${roomHasMore ? '<button type="button" class="btn" id="btnLoadOlderRoomEvents" style="align-self:center">Load earlier events</button>' : ''}
      ${!roomEvents.length ? '<div class="tiny muted" style="text-align:center;margin:auto 0">No events yet. Post a note to your team or prefix with <span class="mono">@cg</span> / click <strong>Ask AI</strong>.</div>' : ''}
      ${roomEvents.map(ev => {
        const sigHtml = sigBadgeHtml(ev);
        if (ev.redacted) {
          return '<div class="room-ev redacted">Message redacted by ' + h(ev.redactedBy || 'member') + (sigHtml ? ' · ' + sigHtml : '') + '</div>';
        }
        if (ev.kind === 'status') {
          const desc = ev.action === 'rename' ? ('renamed room to "' + (ev.value || '') + '"')
            : ev.action === 'archive' ? 'archived this room'
            : ev.action === 'reopen' ? 'reopened this room'
            : ev.action === 'pin_files' ? ('updated pinned files (' + (Array.isArray(ev.value) ? ev.value.length : 0) + ')')
            : ev.action === 'redact' ? 'redacted a message'
            : ev.action === 'redact_meta' ? 'redacted original room metadata'
            : ev.action;
          const isNoteSt = isNoteStatusEvent(ev);
          const canRedSt = canRedactEvent(ev);
          const noteHtml = ev.note ? (' — "' + h(ev.note) + '"') : '';
          return '<div class="room-ev status">' + h(ev.actorName || ev.actorId || 'member') + ' ' + h(desc) + noteHtml + ' · <span class="mono">' + h(String(ev.createdAt || '').slice(11, 19)) + 'Z</span>' + (sigHtml ? ' ' + sigHtml : '') + (canRedSt ? ' · <button type="button" class="calm-link" data-redact-event="' + h(ev.eventId) + '">' + (isNoteSt ? 'Redact note' : 'Redact') + '</button>' : '') + '</div>';
        }
        const st = ev.staleness || null;
        const staleHtml = st && st.stale
          ? '<span class="pill p-amber" title="Changed file(s): ' + h((st.changedFiles || []).join(', ')) + '">⚠ Stale · ' + h((st.changedFiles || [])[0] ? (String(st.changedFiles[0]).split('/').pop() + ' changed') : 'source changed') + '</span>'
          : (st && st.state === 'missing'
            ? '<span class="pill p-muted" title="Cited file(s) not present or unmatched in your loaded folder">Can\'t check here</span>'
            : (st && st.state === 'partial-missing'
              ? '<span class="pill p-muted" title="Unchecked: ' + h((st.missingFiles || []).join(', ')) + '">Can\'t check some files here</span>'
              : (st && st.state === 'fresh' ? '<span class="pill p-sage">✓ Source files unchanged</span>' : '')));
        if (ev.kind === 'share_card') {
          return `
            <div class="room-ev share_card">
              <div class="room-ev-meta">
                <strong>${h(ev.authorName || ev.authorId || 'member')}</strong>
                <span class="pill p-sage">Shared ${h(ev.sourceKind || 'item')}</span>
                ${sigHtml}
                ${staleHtml}
                <span class="mono" title="${h(ev.createdAt || '')}">${h(String(ev.createdAt || '').slice(11, 16))}Z</span>
                <div class="spacer"></div>
                ${canRedactEvent(ev) ? '<button type="button" class="calm-link" data-redact-event="' + h(ev.eventId) + '">Redact</button>' : ''}
              </div>
              <div style="font-weight:650;margin-bottom:.2rem">${h(ev.title || 'Shared item')}</div>
              <div class="md-body">${renderChatMarkdown(ev.summary || '')}</div>
              ${Array.isArray(ev.citations) && ev.citations.length ? '<div class="tiny mono muted" style="margin-top:.3rem">' + ev.citations.map(c => h(c)).join(' · ') + '</div>' : ''}
            </div>
          `;
        }
        if (ev.kind === 'ai_reply') {
          const dig = ev.evidenceDigest || {};
          return `
            <div class="room-ev ai_reply">
              <div class="room-ev-meta">
                <span class="pill p-amber">AI</span>
                <span class="mono">${h(ev.modelLabel || 'model')}</span>
                <span>(${h(ev.providerKind || 'openai-compatible')})</span>
                <span>· asked by <strong>${h(ev.triggeredByName || ev.triggeredById || 'member')}</strong></span>
                ${sigHtml}
                ${staleHtml}
                <span class="mono" title="${h(ev.createdAt || '')}">${h(String(ev.createdAt || '').slice(11, 16))}Z</span>
                <div class="spacer"></div>
                ${canRedactEvent(ev) ? '<button type="button" class="calm-link" data-redact-event="' + h(ev.eventId) + '">Redact</button>' : ''}
              </div>
              ${dig.roomHistoryTruncated ? '<div class="tiny muted" style="margin-bottom:.25rem">Note: older room events were omitted (20-event / 16 KB context budget).</div>' : ''}
              <div class="md-body">${renderChatMarkdown(ev.text || '')}</div>
              ${st && st.stale ? '<div class="row" style="margin-top:.38rem"><button type="button" class="msg-jump" data-recheck-room-ev="' + h(ev.eventId) + '">↻ Re-check with current files</button></div>' : ''}
            </div>
          `;
        }
        return `
          <div class="room-ev message">
            <div class="room-ev-meta">
              <strong>${h(ev.authorName || ev.authorId || 'member')}</strong>
              ${sigHtml}
              <span class="mono" title="${h(ev.createdAt || '')}">${h(String(ev.createdAt || '').slice(11, 16))}Z</span>
              <div class="spacer"></div>
              ${canRedactEvent(ev) ? '<button type="button" class="calm-link" data-redact-event="' + h(ev.eventId) + '">Redact</button>' : ''}
            </div>
            <div class="room-ev-body">${h(ev.text || '')}</div>
          </div>
        `;
      }).join('')}
    </div>
    <div class="chat-foot">
      ${roomAskBusy ? '<div class="chat-busy-line" role="status"><span>⟳ Asking AI and saving reply to room…</span></div>' : ''}
      ${willAskAi ? '<div class="room-cg-pill">Will ask AI + save reply to room</div>' : ''}
      <form class="chat-form" id="roomForm">
        <textarea class="chat-in" id="roomInput" rows="1" placeholder="${rm.archived ? 'Room is archived — reopen to post' : 'Note to team… (prefix with @cg to ask AI)'}" ${rm.archived || roomBusy || roomAskBusy ? 'disabled' : ''}>${h(roomDraftText)}</textarea>
        <button class="btn" type="submit" id="btnRoomSend" ${rm.archived || roomBusy || roomAskBusy ? 'disabled' : ''}>${roomBusy ? '…' : 'Send'}</button>
        <button class="btn primary" type="button" id="btnRoomAskAi" ${rm.archived || roomBusy || roomAskBusy ? 'disabled' : ''} title="Explicitly ask your AI model using this room + pinned files">${roomAskBusy ? '…' : 'Ask AI'}</button>
      </form>
    </div>
  `;
}

async function fetchLiveModels() {
  if (!INITIAL.liveToken) return;
  try {
    const hdrs = { 'x-cg-token': INITIAL.liveToken };
    const [sr, mr] = await Promise.all([
      fetch('/api/state', { headers: hdrs }),
      fetch('/api/models', { headers: hdrs })
    ]);
    if (sr.ok) {
      const sj = await sr.json();
      if (sj.currentUser && typeof sj.currentUser === 'object') currentUser = sj.currentUser;
      if (typeof sj.localMemberId === 'string') localMemberId = sj.localMemberId;
      liveState.proxyUrl = sj.proxyUrl || '';
      liveState.proxyKeyMasked = (sj.keysMasked && sj.keysMasked.proxy) || '';
    }
    if (mr.ok) {
      const mj = await mr.json();
      liveState.groups = mj.groups || [];
      liveState.selected = mj.selected || { provider: 'offline', model: 'offline' };
      liveState.modelChosen = Boolean(mj.modelChosen) || (liveState.selected.provider !== 'offline');
      liveState.loaded = true;
      render();
      if ((stage === 'focus' || stage === 'ready') && liveState.selected.provider !== 'offline') maybeRunAiSuggest(false);
    } else if (sr.ok) {
      render();
    }
  } catch {}
}
if (INITIAL.liveToken) {
  hydrateSessionAndPrefsOnce();
  fetchLiveModels();
}

async function openLocalFolder(which) {
  if (!INITIAL.liveToken) return;
  try {
    const r = await fetch('/api/open-folder', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
      body: JSON.stringify({ which })
    });
    const j = await r.json();
    if (!r.ok) throw new Error((j && j.error) || 'Could not open folder');
    if (which === 'drop') {
      watchDropOnFocus = true;
      notify('Opened drop-files-here/ — copy files or folders in, then return here or click Re-scan.');
    } else {
      notify('Opened outputs/ folder.');
    }
  } catch (err) {
    notify(err.message || 'Could not open folder');
  }
}

async function collectDroppedFiles(dataTransfer) {
  const items = dataTransfer && dataTransfer.items ? [...dataTransfer.items] : [];
  const entries = items.map(it => (typeof it.webkitGetAsEntry === 'function' ? it.webkitGetAsEntry() : null)).filter(Boolean);
  if (!entries.length) return dataTransfer && dataTransfer.files ? [...dataTransfer.files] : [];

  const out = [];
  const MAX_COLLECT = 400;
  async function walk(entry, prefix) {
    if (!entry || out.length >= MAX_COLLECT) return;
    if (entry.isFile) {
      await new Promise(res => {
        entry.file(f => {
          if (f) {
            try { Object.defineProperty(f, '_cgRel', { value: prefix ? (prefix + '/' + f.name) : f.name }); } catch {}
            out.push(f);
          }
          res();
        }, () => res());
      });
    } else if (entry.isDirectory) {
      const reader = entry.createReader();
      const nextPre = prefix ? (prefix + '/' + entry.name) : entry.name;
      while (out.length < MAX_COLLECT) {
        const batch = await new Promise(res => reader.readEntries(res, () => res([])));
        if (!batch || !batch.length) break;
        for (const child of batch) {
          if (out.length >= MAX_COLLECT) break;
          await walk(child, nextPre);
        }
      }
    }
  }
  for (const en of entries) {
    if (out.length >= MAX_COLLECT) break;
    await walk(en, '');
  }
  return out;
}

async function saveOutputToDisk(filename, content) {
  if (!INITIAL.liveToken) {
    triggerBlobDownload(filename, 'text/plain;charset=utf-8', content);
    notify('Downloaded ' + filename + ' (run locally to save directly into outputs/).');
    return;
  }
  try {
    const r = await fetch('/api/outputs/save', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
      body: JSON.stringify({ filename, content })
    });
    const j = await r.json();
    if (!r.ok) throw new Error((j && j.error) || 'Could not save output');
    if (Array.isArray(j.outputs)) savedOutputs = j.outputs;
    renderNavRail();
    notify('Saved to ' + (j.saved && j.saved.rel ? j.saved.rel : ('outputs/' + filename)) + ' (originals untouched).');
  } catch (err) {
    notify(err.message || 'Could not save to outputs/');
  }
}

function buildSchemaProfile() {
  const bi = discoverBiOptions();
  return (D.files || []).slice(0, 25).map(fl => ({
    fileId: fl.id,
    name: fl.name,
    format: fl.format,
    role: fl.role,
    recordCount: fl.recordCount,
    headers: (fl.headers || []).slice(0, 24),
    numericCols: bi.metrics.filter(m => m.fileId === fl.id).slice(0, 8).map(m => m.col),
    groupCols: bi.groups.filter(g => g.fileId === fl.id).slice(0, 8).map(g => g.col)
  }));
}

function validateSuggestedViews(rawViews) {
  const bi = discoverBiOptions();
  const out = [];
  const seen = new Set();
  for (const v of rawViews || []) {
    if (!v || !v.groupCol) continue;
    const fl = D.files.find(f => f.id === v.fileId)
      || D.files.find(f => f.name.toLowerCase() === String(v.fileId || '').toLowerCase())
      || D.files.find(f => bi.groups.some(g => g.fileId === f.id && g.col.toLowerCase() === String(v.groupCol).toLowerCase()));
    if (!fl) continue;
    const gObj = bi.groups.find(g => g.fileId === fl.id && g.col.toLowerCase() === String(v.groupCol).toLowerCase());
    if (!gObj) continue;
    const mRaw = String(v.metricCol || 'records').trim();
    let mKey = 'records';
    if (mRaw.toLowerCase() !== 'records' && mRaw.toLowerCase() !== 'count') {
      const mObj = bi.metrics.find(m => m.fileId === fl.id && m.col.toLowerCase() === mRaw.toLowerCase());
      if (!mObj) continue;
      mKey = mObj.key;
    }
    const dedup = gObj.key + '|' + mKey;
    if (seen.has(dedup)) continue;
    seen.add(dedup);
    out.push({ label: v.label || (mRaw + ' by ' + gObj.col), group: gObj.key, metric: mKey, why: v.why || '' });
  }
  return out;
}

async function maybeRunAiSuggest(force) {
  if (!INITIAL.liveToken) return;
  if (!liveState.selected || !liveState.selected.provider || liveState.selected.provider === 'offline') return;
  if (!D.files || !D.files.length) return;
  const runKey = D.rootName + '|' + D.files.length + '|' + liveState.selected.provider + '::' + liveState.selected.model;
  if (!force && aiSuggest.key === runKey && (aiSuggest.status === 'loading' || aiSuggest.status === 'ready')) return;

  aiSuggest = { status: 'loading', key: runKey, model: liveState.selected.model, data: null, error: '' };
  render();
  try {
    const r = await fetch('/api/suggest-views', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
      body: JSON.stringify({ selectedModel: liveState.selected, schemaProfile: buildSchemaProfile() })
    });
    const j = await r.json();
    if (aiSuggest.key !== runKey) return;
    if (r.ok && j.mode === 'live' && j.suggestion) {
      const verifiedViews = validateSuggestedViews(j.suggestion.suggestedViews);
      aiSuggest = {
        status: 'ready',
        key: runKey,
        model: j.model || liveState.selected.model,
        data: {
          inferredRole: j.suggestion.inferredRole || 'Operations & Data Analyst',
          summary: j.suggestion.summary || '',
          suggestedViews: verifiedViews,
          suggestedQuestions: j.suggestion.suggestedQuestions || []
        },
        error: ''
      };
    } else {
      aiSuggest = { status: 'error', key: runKey, model: liveState.selected.model, data: null, error: (j && j.error) || 'Could not parse AI suggestions' };
    }
  } catch (err) {
    if (aiSuggest.key !== runKey) return;
    aiSuggest = { status: 'error', key: runKey, model: liveState.selected.model, data: null, error: err.message || 'LLM request failed' };
  }
  render();
}

function buildHeuristicRead() {
  const roles = new Set((D.files || []).map(f => f.role));
  const hdrs = (D.files || []).flatMap(f => f.headers || []).join(' ').toLowerCase();
  let inferredRole = 'Operations & Data Analyst';
  if ((roles.has('billing') || /budget|actual|cost_center|variance|invoice|renewal/.test(hdrs)) && (roles.has('inventory') || /asset|equipment|maint|serial|model/.test(hdrs))) {
    inferredRole = 'Financial Systems & Asset Steward';
  } else if (roles.has('inventory') || /asset|equipment|maint|warranty|serial|hardware/.test(hdrs)) {
    inferredRole = 'Equipment & Inventory Steward';
  } else if (roles.has('billing') || /budget|actual|cost_center|variance|spend|gl_code/.test(hdrs)) {
    inferredRole = 'Budget & Financial Systems Advisor';
  } else if (roles.has('offboarding') || roles.has('identity') || roles.has('public_web')) {
    inferredRole = 'IAM & Service Desk Lead';
  }
  const bi = discoverBiOptions();
  return {
    inferredRole,
    summary: 'Mapped ' + D.summary.filesCount + ' item(s) across ' + D.summary.formats.join(', ') + ' (' + bi.metrics.length + ' numeric/dollar metric column' + (bi.metrics.length === 1 ? '' : 's') + ' and ' + bi.groups.length + ' categorical grouping column' + (bi.groups.length === 1 ? '' : 's') + ' ready for BI slicing).',
    suggestedViews: bi.presets.map(p => ({ label: p.label, group: p.group, metric: p.metric, why: '' })),
    suggestedQuestions: startersForLens(activeFocus)
  };
}

function renderExtrapolationCard() {
  const liveConnected = Boolean(INITIAL.liveToken && liveState.selected && liveState.selected.provider && liveState.selected.provider !== 'offline');
  if (liveConnected && aiSuggest.status === 'loading') {
    return `
      <section class="ai-extrap">
        <div class="row">
          <span class="pill p-sage">✨ Extrapolating from schemas…</span>
          <span class="tiny mono muted">${h(aiSuggest.model || liveState.selected.model)}</span>
          <div class="spacer"></div>
          <span class="tiny muted">Headers &amp; column types only · 0 raw rows sent</span>
        </div>
        <div class="ai-extrap-sub" style="margin:.45rem 0 0">Inferring your likely role, tailored BI treemap slices, and starting questions from ${D.summary.filesCount} mapped items…</div>
      </section>
    `;
  }

  const isAi = liveConnected && aiSuggest.status === 'ready' && aiSuggest.data;
  const heur = buildHeuristicRead();
  const data = isAi ? aiSuggest.data : heur;
  const views = (data.suggestedViews && data.suggestedViews.length) ? data.suggestedViews : heur.suggestedViews;
  const qs = (data.suggestedQuestions && data.suggestedQuestions.length) ? data.suggestedQuestions : heur.suggestedQuestions;

  return `
    <section class="ai-extrap">
      <div class="row">
        <span class="pill ${isAi ? 'p-sage' : 'p-sky'}">${isAi ? '✨ AI Schema Extrapolation' : 'Plain-Code Schema Read'}</span>
        ${isAi ? '<span class="tiny mono muted">via ' + h(aiSuggest.model) + ' · 0 raw rows sent</span>' : '<span class="tiny muted">' + (liveConnected ? 'Click Re-suggest to extrapolate with ' + h(liveState.selected.model) : 'Connect an LLM above for custom AI role &amp; question extrapolation') + '</span>'}
        <div class="spacer"></div>
        ${liveConnected ? '<button class="icon-btn" id="btnResuggestViews" title="Re-run schema-only extrapolation">↻ Re-suggest</button>' : ''}
      </div>
      <h3>Likely hat: ${h(data.inferredRole)}</h3>
      <p class="ai-extrap-sub">${h(data.summary)}</p>
      ${views.length ? `
        <div class="ai-extrap-sec">
          <div class="ai-extrap-lbl">Jump to Suggested BI Treemap Slices</div>
          <div class="ai-sugg-grid">
            ${views.map(v => '<button class="ai-sugg-btn" data-jump-bi-g="' + h(v.group) + '" data-jump-bi-m="' + h(v.metric) + '">' + h(v.label) + ' →' + (v.why ? '<span class="why">' + h(v.why) + '</span>' : '') + '</button>').join('')}
          </div>
        </div>
      ` : ''}
      ${qs.length ? `
        <div class="ai-extrap-sec">
          <div class="ai-extrap-lbl">Suggested Questions to Ask</div>
          <div class="ai-sugg-grid">
            ${qs.map(q => '<button class="starter" data-ask-jump="' + h(q) + '">' + h(q) + '</button>').join('')}
          </div>
        </div>
      ` : ''}
    </section>
  `;
}

let R = {};
function teamOverlayForFinding(fn) {
  if (!fn || !teamDecisions || !teamDecisions.byFindingId) return null;
  return teamDecisions.byFindingId[fn.id] || null;
}

function effectiveDecision(fn) {
  if (!fn) return null;
  const ov = teamOverlayForFinding(fn);
  const res = R[fn.id];
  if (res && res.reopenedLocal) {
    return { status: 'open', chosen: '', chosenText: '', decidedBy: '', decidedAt: '', stale: false, changedFiles: [], hasConflict: false, conflictChoices: [], source: 'none' };
  }
  if (res && res.status === 'resolved' && res.chosen) {
    if (ov && !ov.stale && ov.chosen === res.chosen) {
      return { status: 'resolved', chosen: ov.chosen, chosenText: ov.chosenText || res.opts[res.chosen], decidedBy: ov.decidedBy, decidedAt: ov.decidedAt, stale: false, changedFiles: [], hasConflict: Boolean(ov.hasConflict), conflictChoices: ov.conflictChoices || [], source: 'team' };
    }
    return { status: 'resolved', chosen: res.chosen, chosenText: res.opts[res.chosen] || '', decidedBy: (currentUser && currentUser.displayName) || 'Local', decidedAt: '', stale: false, changedFiles: [], hasConflict: false, conflictChoices: [], source: 'local' };
  }
  if (ov) {
    if (ov.stale) {
      return { status: 'stale', chosen: ov.chosen, chosenText: ov.chosenText || '', decidedBy: ov.decidedBy, decidedAt: ov.decidedAt, stale: true, changedFiles: ov.changedFiles || [], hasConflict: false, conflictChoices: [], source: 'team' };
    }
    return { status: 'resolved', chosen: ov.chosen, chosenText: ov.chosenText || '', decidedBy: ov.decidedBy, decidedAt: ov.decidedAt, stale: false, changedFiles: [], hasConflict: Boolean(ov.hasConflict), conflictChoices: ov.conflictChoices || [], source: 'team' };
  }
  return { status: 'open', chosen: '', chosenText: '', decidedBy: '', decidedAt: '', stale: false, changedFiles: [], hasConflict: false, conflictChoices: [], source: 'none' };
}

function syncTeamDecisionsIntoResolutions(model) {
  for (const f of (model && model.findings) || []) {
    if (!R[f.id]) continue;
    const ov = teamOverlayForFinding(f);
    if (ov && !ov.stale && ['a', 'b', 'c'].includes(ov.chosen) && R[f.id].status !== 'resolved' && !R[f.id].reopenedLocal) {
      R[f.id].chosen = ov.chosen;
      if (ov.chosenText) R[f.id].opts[ov.chosen] = ov.chosenText;
      R[f.id].status = 'resolved';
    }
  }
}

function initResolutions(model, skipTeamHydrate) {
  R = {};
  for (const f of model.findings || []) {
    R[f.id] = {
      chosen: '',
      opts: { a: f.defaultOpts.a, b: f.defaultOpts.b, c: f.defaultOpts.c },
      rationale: '',
      status: 'open',
      reopenedLocal: Boolean(skipTeamHydrate)
    };
  }
  if (!skipTeamHydrate) syncTeamDecisionsIntoResolutions(model);
}

function describeDecisionImpact(fn, chosen) {
  if (!fn || !chosen) return '';
  if (fn.kind === 'offboarded_billed' || fn.kind === 'ghost_seat' || fn.kind === 'duplicate_seat') {
    if (chosen === 'a') {
      const cTxt = fmtFindingCostClient(fn, { suffix: '/mo' });
      return 'Included in Vendor Email & Clean CSV Patch' + (cTxt ? (' (' + cTxt + ')') : '');
    }
    if (chosen === 'b') return 'Held for internal check (excluded from removal patch)';
    return 'Kept active (excluded from removal patch)';
  }
  if (fn.kind === 'hardware_drift') {
    if (chosen === 'a') return 'Routed endpoint retrieval ITSM ticket to cost-center owner';
    if (chosen === 'b') return 'Routed CMDB status-update ticket to cost-center owner';
    return 'Left untouched (no ITSM ticket staged)';
  }
  if (fn.kind === 'stale_public_contact' || fn.kind === 'unowned_public_service') {
    if (chosen === 'c') return 'Left untouched (no webpage update ticket staged)';
    return 'Routed public webpage update ticket in Action Pack';
  }
  if (fn.kind === 'verified_exception') {
    return chosen === 'b'
      ? 'Flagged for exception review in Action Pack'
      : 'Preserved as documented exception in Vendor Email & CSV Patch';
  }
  return 'Recorded in Action Pack & Decision Receipt bundle';
}
initResolutions(D);

let hist = [{ screen: 'root', tab: D.defaultView || 'map' }];
let hIdx = 0;
const cur = () => hist[hIdx];

const h = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
}[c]));
const fmtUsd = c => fmtCurrencyCentsClient(c, 'USD');
function addCurrencyCentsClient(map, currency, cents) {
  if (cents == null || !Number.isFinite(Number(cents))) return map;
  const cur = normalizeCurrencyCodeClient(currency, { allowUnknown: true }) || 'USD';
  map[cur] = (map[cur] || 0) + Number(cents);
  return map;
}
function formatCurrencyMapClient(byCurrency, opts) {
  const o = opts || {};
  const mult = o.multiplier != null ? o.multiplier : 1;
  const suffix = o.suffix || '';
  const keys = sortCurrencyCodesClient(Object.keys(byCurrency || {}).filter(k => (byCurrency[k] || 0) !== 0));
  if (!keys.length) return fmtCurrencyCentsClient(0, o.defaultCurrency || 'USD') + suffix;
  return keys.map(k => fmtCurrencyCentsClient(Math.round(byCurrency[k] * mult), k) + suffix).join(' + ');
}
function fmtFindingCostClient(fn, opts) {
  if (!fn) return '';
  if (fn.costByCurrency && typeof fn.costByCurrency === 'object' && Object.keys(fn.costByCurrency).length) {
    return formatCurrencyMapClient(fn.costByCurrency, opts);
  }
  if (fn.costCents != null && fn.costCents !== 0) {
    const o = opts || {};
    const mult = o.multiplier != null ? o.multiplier : 1;
    return fmtCurrencyCentsClient(Math.round(fn.costCents * mult), fn.costCurrency || 'USD') + (o.suffix || '');
  }
  return '';
}

function resolveFileByRef(fileRef) {
  const want = String(fileRef || '').trim().replace(/^['"`(*_\s]+|['"`)*_,.;:\s]+$/g, '').replace(/\\/g, '/').toLowerCase();
  if (!want || !Array.isArray(D.files)) return null;
  return D.files.find(f => String(f.rel || '').toLowerCase() === want)
    || D.files.find(f => String(f.name || '').toLowerCase() === want)
    || D.files.find(f => String(f.rel || '').toLowerCase().endsWith('/' + want))
    || D.files.find(f => String(f.rel || '').toLowerCase().includes(want) && want.length >= 4)
    || null;
}

function makeCiteSlotHtml(label, fileRef, lineNum) {
  const cleanFile = String(fileRef || '').trim().replace(/^['"`(*_\s]+|['"`)*_,.;:\s]+$/g, '');
  const ln = Number(lineNum) || 0;
  if (!cleanFile || ln <= 0 || cleanFile.includes('\u0000')) return '<span class="md-cite">' + h(label) + '</span>';
  if (typeof D !== 'undefined' && Array.isArray(D.files) && D.files.length && !resolveFileByRef(cleanFile)) {
    return '<span class="md-cite">' + h(label) + '</span>';
  }
  const cleanLbl = String(label || '').replace(/[`*]/g, '');
  return '<button type="button" class="md-cite-btn" data-cite-file="' + h(cleanFile) + '" data-cite-line="' + ln + '" title="Jump to ' + h(cleanFile) + ' row ' + ln + '">↗ ' + h(cleanLbl) + '</button>';
}

function makeParaCiteSlotHtml(label, fileRef, paraNum) {
  const cleanFile = String(fileRef || '').replace(/[`*]/g, '').trim();
  const pn = Number(paraNum) || 0;
  if (!cleanFile || pn <= 0 || cleanFile.includes('\u0000')) return '<span class="md-cite">' + h(label) + '</span>';
  if (typeof D !== 'undefined' && Array.isArray(D.files) && D.files.length && !resolveFileByRef(cleanFile)) {
    return '<span class="md-cite">' + h(label) + '</span>';
  }
  const cleanLbl = String(label || '').replace(/[`*]/g, '');
  return '<button type="button" class="md-cite-btn" data-cite-file="' + h(cleanFile) + '" data-cite-line="' + pn + '" data-cite-para="1" title="Jump to ' + h(cleanFile) + ' paragraph ¶' + pn + '">↗ ' + h(cleanLbl) + '</button>';
}

function formatMdInline(raw, fallbackRel) {
  const srcRaw = String(raw == null ? '' : raw);
  const slots = [];
  const stash = htmlStr => {
    const idx = slots.length;
    slots.push(htmlStr);
    return '\u0000SLOT' + idx + '\u0000';
  };
  let work = srcRaw;
  // 1. Match clickable inline row & paragraph citations BEFORE inline-code backticks so [¶4 · `file.eml`] works cleanly
  work = work.replace(/\[(?:¶|para\s+)(\d+)\s*[·|\-,]\s*([^\]\n\u0000]{1,180})\]/gi, (full, pn, fRef) => stash(makeParaCiteSlotHtml(full, fRef, pn)));
  work = work.replace(/\[(?:row|line)\s+(\d+)\s*[·|\-,]\s*([^\]\n\u0000]{1,180})\]/gi, (full, ln, fRef) => stash(makeCiteSlotHtml(full, fRef, ln)));
  work = work.replace(/\[([^\]\n:·,|\u0000]{1,160}\.[A-Za-z0-9]{2,6}(?:#[^\]\n:·,|\u0000]{1,64})?)(?::|\s*,\s*(?:row|line)\s+|\s*[·|-]\s*(?:row|line)\s+)(\d+)\]/gi, (full, fRef, ln) => stash(makeCiteSlotHtml(full, fRef, ln)));
  if (fallbackRel) {
    work = work.replace(/\[(?:¶|para\s+)(\d+)\]/gi, (full, pn) => stash(makeParaCiteSlotHtml(full, fallbackRel, pn)));
    work = work.replace(/\[(?:row|line)\s+(\d+)\]/gi, (full, ln) => stash(makeCiteSlotHtml(full, fallbackRel, ln)));
  }
  // 2. Stash inline code spans
  work = work.replace(/`([^`]+)`/g, (_, inner) => stash('<code class="md-code">' + h(inner) + '</code>'));
  let s = h(work);
  s = s.replace(/\*\*([^*\n]+)\*\*/g, '<strong>$1</strong>');
  s = s.replace(/__([^_\n]+)__/g, '<strong>$1</strong>');
  s = s.replace(/(^|[\s(])\*([^*\n]+)\*(?=$|[\s).,;:!?])/g, '$1<em>$2</em>');
  s = s.replace(/(^|[\s(>])([+\-−]?\$\d[\d,]*(?:\.\d{1,2})?(?:\/(?:mo|yr|year|month))?)/g, '$1<span class="md-money">$2</span>');
  return s.replace(/\u0000SLOT(\d+)\u0000/g, (_, idx) => slots[Number(idx)] || '');
}

function renderChatMarkdown(raw, fallbackRel) {
  const src = String(raw == null ? '' : raw).replace(/\r\n/g, '\n');
  const blocks = [];
  const fenceRe = /```[a-z0-9_-]*\n([\s\S]*?)```/gi;
  let lastIdx = 0;
  let m;
  const parts = [];
  while ((m = fenceRe.exec(src)) !== null) {
    if (m.index > lastIdx) parts.push({ kind: 'md', text: src.slice(lastIdx, m.index) });
    parts.push({ kind: 'code', text: m[1].replace(/\n$/, '') });
    lastIdx = fenceRe.lastIndex;
  }
  if (lastIdx < src.length) parts.push({ kind: 'md', text: src.slice(lastIdx) });

  for (const part of parts) {
    if (part.kind === 'code') {
      blocks.push('<pre class="md-pre mono">' + h(part.text) + '</pre>');
      continue;
    }
    const lines = part.text.split('\n');
    let i = 0;
    while (i < lines.length) {
      const ln = lines[i];
      if (!ln.trim()) { i++; continue; }

      // Markdown table
      if (ln.includes('|') && i + 1 < lines.length && /^\s*\|?[\s:-]+\|[\s|:-]*$/.test(lines[i + 1])) {
        const parseCells = row => row.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map(c => c.trim());
        const hdrs = parseCells(ln);
        i += 2;
        const bodyRows = [];
        while (i < lines.length && lines[i].trim() && lines[i].includes('|')) {
          bodyRows.push(parseCells(lines[i]));
          i++;
        }
        blocks.push(
          '<div class="md-tbl-wrap"><table class="md-tbl"><thead><tr>' +
          hdrs.map(c => '<th>' + formatMdInline(c, fallbackRel) + '</th>').join('') +
          '</tr></thead><tbody>' +
          bodyRows.map(r => '<tr>' + hdrs.map((_, ci) => '<td>' + formatMdInline(r[ci] || '', fallbackRel) + '</td>').join('') + '</tr>').join('') +
          '</tbody></table></div>'
        );
        continue;
      }

      // Heading
      const hm = ln.match(/^\s*#{1,4}\s+(.+)$/);
      if (hm) {
        blocks.push('<div class="md-h">' + formatMdInline(hm[1].trim(), fallbackRel) + '</div>');
        i++;
        continue;
      }

      // Blockquote
      if (/^\s*>\s?/.test(ln)) {
        const qLines = [];
        while (i < lines.length && /^\s*>\s?/.test(lines[i])) {
          qLines.push(formatMdInline(lines[i].replace(/^\s*>\s?/, ''), fallbackRel));
          i++;
        }
        blocks.push('<div class="md-quote">' + qLines.join('<br>') + '</div>');
        continue;
      }

      // Unordered list
      if (/^\s*[-*•]\s+/.test(ln)) {
        const items = [];
        while (i < lines.length && /^\s*[-*•]\s+/.test(lines[i])) {
          items.push('<li>' + formatMdInline(lines[i].replace(/^\s*[-*•]\s+/, ''), fallbackRel) + '</li>');
          i++;
        }
        blocks.push('<ul class="md-ul">' + items.join('') + '</ul>');
        continue;
      }

      // Ordered list
      if (/^\s*\d+[.)]\s+/.test(ln)) {
        const items = [];
        while (i < lines.length && /^\s*\d+[.)]\s+/.test(lines[i])) {
          items.push('<li>' + formatMdInline(lines[i].replace(/^\s*\d+[.)]\s+/, ''), fallbackRel) + '</li>');
          i++;
        }
        blocks.push('<ol class="md-ol">' + items.join('') + '</ol>');
        continue;
      }

      // Paragraph (join contiguous plain lines)
      const pLines = [];
      while (
        i < lines.length &&
        lines[i].trim() &&
        !/^\s*#{1,4}\s+/.test(lines[i]) &&
        !/^\s*[-*•]\s+/.test(lines[i]) &&
        !/^\s*\d+[.)]\s+/.test(lines[i]) &&
        !/^\s*>\s?/.test(lines[i]) &&
        !(lines[i].includes('|') && i + 1 < lines.length && /^\s*\|?[\s:-]+\|[\s|:-]*$/.test(lines[i + 1]))
      ) {
        pLines.push(formatMdInline(lines[i].trim(), fallbackRel));
        i++;
      }
      if (pLines.length) blocks.push('<p>' + pLines.join('<br>') + '</p>');
    }
  }
  return blocks.join('');
}

function notify(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.hidden = false;
  clearTimeout(notify._t);
  notify._t = setTimeout(() => { el.hidden = true; }, 2600);
}

function seedChatWelcome(focusId) {
  if (!hasActiveWorkspace()) {
    messages = [{
      role: 'ai',
      text: 'No workspace files loaded yet. You can run plain-code or AI-assisted Draft / Reply checks with zero workspace data mixed in — or return to Landing to open a folder, Role Sample, or the built-in demo.',
      links: []
    }];
    return;
  }
  const fid = focusId || activeFocus || detectRoleLens(D);
  const s = D.summary;
  const ccRows = buildCostCenterRollup();
  const ccHasSeats = ccRows.some(r => r.billedSeats > 0);
  const ccHasMoney = ccRows.some(r => r.hasActual || r.budgetCents !== null);
  const ccTableVisible = ccRows.length > 0 && (ccHasSeats || ccHasMoney);
  let line = s.filesCount + ' items · ' + s.formats.length + ' formats · ' + s.linksCount + ' links. Ask anything or inspect a file.';
  let links = [];
  if (fid === 'spend' && s.costImpact) {
    line = s.costImpact.monthlyFormatted + '/mo (' + s.costImpact.annualizedFormatted + '/yr) recoverable' + (ccTableVisible ? (' across ' + ccRows.length + ' cost centers') : '') + '. Ask anything.';
    links = [{ kind: 'export', id: 'email', label: 'Vendor Email →' }, { kind: 'export', id: 'csv', label: 'Clean CSV Patch →' }];
  } else if (fid === 'spend' && ccTableVisible) {
    line = ccRows.length + ' cost centers rolled up across ' + s.filesCount + ' files. Ask anything or click a row.';
  } else if (fid === 'spend' && ccRows.length) {
    line = s.filesCount + ' items · ' + s.formats.length + ' formats · ' + ccRows.length + ' department/group label(s) detected (no budget/actuals columns found). Ask anything.';
  } else if (fid === 'access') {
    const accHits = findingsForFocus('access');
    line = accHits.length ? (accHits.length + ' access/public-listing item(s) across ' + s.formats.join(', ') + '.') : ('0 access conflicts across ' + s.filesCount + ' files.');
    links = accHits.slice(0, 3).map(f => ({ kind: 'finding', id: f.id, label: f.entityKey }));
  } else if (fid === 'assets') {
    const hw = D.findings.filter(f => f.kind === 'hardware_drift');
    line = hw.length ? (hw.length + ' unreturned device(s) still marked active.') : ('0 hardware drift items across ' + s.filesCount + ' files.');
    links = hw.length ? [{ kind: 'export', id: 'tickets', label: 'ITSM Tickets →' }] : [];
  } else if (fid === 'architecture') {
    line = s.formats.length + ' formats · ' + s.linksCount + ' links. Slice with Group by / Size by or ask anything.';
    const ve = (D.edges || []).find(e => e.dimension === 'value_overlap');
    if (ve) links = [{ kind: 'edge', id: ve.id, label: ve.fromField + ' ↔ ' + ve.toField }];
  } else if (fid === 'executive') {
    line = s.filesCount + ' files · ' + (s.costImpact ? (s.costImpact.monthlyFormatted + '/mo · ') : '') + s.findingsCount + ' open item(s).';
    links = [{ kind: 'export', id: 'brief', label: 'Exec Brief →' }];
  }
  if (INITIAL.liveToken && !line.includes('public HTTPS')) {
    line += ' Need a public webpage too? Paste a public HTTPS URL in Files or Landing to snapshot it read-only.';
  }
  messages = [{ role: 'ai', text: line, links }];
}
if (INITIAL.skipLanding) seedChatWelcome(activeFocus);

function syncContextForScreen(st) {
  if (st.screen === 'finding') {
    const fn = D.findings.find(x => x.id === st.id);
    if (fn) activeCtx = { label: fn.entityKey, kind: 'finding', id: fn.id };
  } else if (st.screen === 'file') {
    const fl = D.files.find(x => x.id === st.id);
    if (fl) activeCtx = { label: fl.rel + ' (' + fl.format + ')', kind: 'file', id: fl.id };
  } else if (st.screen === 'entity') {
    const en = D.entities.find(x => x.id === st.id);
    if (en) activeCtx = { label: en.key, kind: 'entity', id: en.id };
  }
}

function go(next) {
  const top = cur();
  if (JSON.stringify(top) === JSON.stringify(next)) { render(); return; }
  hist = hist.slice(0, hIdx + 1);
  hist.push(next);
  hIdx = hist.length - 1;
  hoverTarget = null;
  syncContextForScreen(next);
  render();
  document.getElementById('paneMain').scrollTop = 0;
}

function goBack() {
  if (hIdx > 0) {
    hIdx--; hoverTarget = null; syncContextForScreen(cur()); render();
    document.getElementById('paneMain').scrollTop = 0;
  }
}

function goUp() {
  const st = cur();
  if (st.screen === 'root') {
    if (st.tab === 'files' || st.tab === 'entities' || st.tab === 'focus' || st.tab === 'visuals') go({ screen: 'root', tab: 'home' });
    return;
  }
  if (st.screen === 'entity') go({ screen: 'root', tab: 'entities' });
  else go({ screen: 'root', tab: 'home' });
}

function enterFocus(focusId, persistChoice) {
  activeFocus = focusId;
  roleLens = focusId;
  if (persistChoice !== false) saveLensOverride(D.rootName, focusId);
  const fm = focusMeta(focusId);
  focusViewMode = fm.defaultMode || 'cards';
  showFlowMap = false;
  folderFilter = null; formatFilter = null; dimFilter = 'all';
  stage = 'ready';
  hist = [{ screen: 'root', tab: 'focus' }];
  hIdx = 0;
  seedChatWelcome(focusId);
  render();
  setTimeout(() => {
    chatOpen = true;
    render();
  }, 120);
}

function goHome() {
  folderFilter = null; formatFilter = null; dimFilter = 'all';
  go({ screen: 'root', tab: 'home' });
}

function resolvedCount() {
  return (D.findings || []).filter(fn => {
    const ed = effectiveDecision(fn);
    return ed && ed.status === 'resolved';
  }).length;
}

/* ==================== Progressive Deconstruction Import Animation ==================== */
function runImportSequence(model, customFlag) {
  D = model;
  isCustomImport = customFlag;
  workspaceOpened = true;
  explicitDemoOpened = Boolean(!customFlag && model === DEMO_MODEL && INITIAL.isDemo && !INITIAL.activeRolePack);
  teamDecisions = { overlays: [], byFindingId: {} };
  messageTriage = (model && model.messageTriage) ? model.messageTriage : null;
  showTriagePanel = false;
  triagePanelTab = 'triage';
  showTriageSkips = false;
  highlightedPara = null;
  showLandingDraftCheck = false;
  draftCheckSubject = '';
  draftCheckText = '';
  draftIncomingText = '';
  draftCheckBusy = false;
  draftCheckResult = null;
  draftCheckRunSeq++;
  stagedEphemeral = null;
  stagedPromptActive = false;
  retryEphemeralByMsgId.clear();
  changeDigest = null;
  snapshotHistory = [];
  lastPlaybookRun = null;
  dismissChangeBanner = false;
  showChangeDetails = false;
  initResolutions(D);
  loadHomePrefsForWorkspace(D && D.rootName);
  folderFilter = null; formatFilter = null; dimFilter = 'all';
  treemapGroup = 'folder_file'; treemapMetric = 'records'; biGroupFilter = null; biFilterCol = ''; biFilterVal = ''; biExcluded = new Set(); lastBiExport = null; lastBiBrief = ''; showSafetyReceipt = false; dynamicFollowUps = []; chatDraftText = '';
  filesViewMode = (D.files && D.files.length > 15) ? 'tree' : 'table';
  expandedTreeFolders = new Set(); expandedTreeGroups = new Set();
  aiSuggest = { status: 'idle', key: '', model: '', data: null, error: '' };
  activeCtx = null;
  chatOpen = false;
  stage = 'scanning';
  hist = [{ screen: 'root', tab: 'focus' }];
  hIdx = 0;
  render();

  const totalSteps = Math.min(D.files.length + 1, 8);
  let step = 0;
  const tick = () => {
    step++;
    const fill = document.getElementById('scanFill');
    const pct = Math.min(100, Math.round((step / totalSteps) * 100));
    if (fill) fill.style.width = pct + '%';
    const lines = document.querySelectorAll('.scan-line');
    lines.forEach((el, idx) => { if (idx < step) el.classList.add('done'); });
    if (step < totalSteps) {
      setTimeout(tick, 60);
    } else {
      setTimeout(() => {
        stage = 'focus';
        chatOpen = false;
        render();
        maybeRunAiSuggest(false);
      }, 110);
    }
  };
  setTimeout(tick, 55);
}

/* ==================== Offline Browser Multi-Format Deconstructor ==================== */
function dedupHeadersClient(rawHeaders) {
  const seen = new Map();
  return rawHeaders.map((raw, i) => {
    const base = String(raw || '').trim() || ('Col_' + (i + 1));
    const cnt = (seen.get(base) || 0) + 1;
    seen.set(base, cnt);
    return cnt === 1 ? base : (base + ' (' + cnt + ')');
  });
}

function pickHeaderRowClient(rows) {
  const lim = Math.min(rows.length, 10);
  let maxNonEmpty = 0;
  for (let i = 0; i < lim; i++) {
    const cnt = rows[i].cells.filter(c => c !== undefined && c !== '').length;
    if (cnt > maxNonEmpty) maxNonEmpty = cnt;
  }
  if (maxNonEmpty <= 1) return 0;
  const minW = Math.max(2, Math.ceil(maxNonEmpty * 0.6));
  for (let i = 0; i < lim; i++) {
    const vals = rows[i].cells.filter(c => c !== undefined && c !== '');
    if (vals.length < minW) continue;
    const textLabels = vals.filter(v => parseMoneyClient(v) === null && !/^\d{4}-\d{2}-\d{2}$/.test(v)).length;
    if (textLabels >= Math.ceil(vals.length * 0.6)) return i;
  }
  for (let i = 0; i < lim; i++) {
    if (rows[i].cells.filter(c => c !== undefined && c !== '').length >= minW) return i;
  }
  return 0;
}

function parseCsvClient(text) {
  const rows = []; let row = [], curCell = '', inQ = false;
  const src = String(text || '').replace(/^\uFEFF/, '');
  const sniffLines = src.split(/\r?\n/).filter(l => l.trim()).slice(0, 5);
  let cComma = 0, cSemi = 0, cPipe = 0;
  for (const ln of sniffLines) {
    let q0 = false, atStart = true;
    for (let i = 0; i < ln.length; i++) {
      const ch = ln[i];
      if (q0) {
        if (ch === '"' && ln[i + 1] === '"') { i++; }
        else if (ch === '"') { q0 = false; atStart = false; }
      } else if (ch === '"' && atStart) { q0 = true; atStart = false; }
      else if (ch === ',' || ch === ';' || ch === '|') {
        if (ch === ',') cComma++; else if (ch === ';') cSemi++; else cPipe++;
        atStart = true;
      } else if (!/\s/.test(ch)) { atStart = false; }
    }
  }
  const delim = (cComma >= cSemi && cComma >= cPipe && cComma > 0) ? ',' : (cSemi >= cPipe && cSemi > 0) ? ';' : cPipe > 0 ? '|' : ',';
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (inQ) {
      if (ch === '"' && src[i + 1] === '"') { curCell += '"'; i++; }
      else if (ch === '"') inQ = false;
      else curCell += ch;
    } else if (ch === '"' && curCell === '') inQ = true;
    else if (ch === delim) { row.push(curCell.trim()); curCell = ''; }
    else if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && src[i + 1] === '\n') i++;
      row.push(curCell.trim()); curCell = '';
      if (row.some(c => c !== '')) rows.push(row);
      row = [];
    } else curCell += ch;
  }
  row.push(curCell.trim());
  if (row.some(c => c !== '')) rows.push(row);
  if (!rows.length) return { headers: [], records: [], structurePath: 'rows[]' };
  const hdrIdx = pickHeaderRowClient(rows.map((cells, idx) => ({ rNum: idx + 1, cells })));
  let width = rows[hdrIdx].length;
  for (let ri = hdrIdx + 1; ri < rows.length; ri++) if (rows[ri].length > width) width = rows[ri].length;
  const rawHeaders = [];
  for (let ci = 0; ci < width; ci++) rawHeaders.push(rows[hdrIdx][ci] || ('Col_' + (ci + 1)));
  const headers = dedupHeadersClient(rawHeaders);
  const records = rows.slice(hdrIdx + 1).map((r, i) => {
    const obj = {}; headers.forEach((hd, ci) => { obj[hd] = r[ci] ?? ''; });
    return { line: hdrIdx + i + 2, fields: obj };
  });
  return { headers, records, structurePath: 'rows[]' };
}

async function extractZipBrowser(arrayBuffer) {
  const MAX_ENTRIES = 256, MAX_ENTRY_BYTES = 10 * 1024 * 1024, MAX_TOTAL_BYTES = 25 * 1024 * 1024;
  const isNeeded = nm => nm === 'word/document.xml' || nm === 'xl/workbook.xml' || nm === 'xl/sharedStrings.xml' || nm === 'xl/styles.xml' || nm === 'xl/_rels/workbook.xml.rels' || /^xl\/worksheets\/[^/]+\.xml$/i.test(nm) || /^ppt\/slides\/slide\d+\.xml$/i.test(nm);
  const bytes = new Uint8Array(arrayBuffer);
  const dv = new DataView(arrayBuffer);
  const entries = new Map();
  let eocd = -1;
  for (let i = bytes.length - 22; i >= Math.max(0, bytes.length - 65558); i--) {
    if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) return entries;
  const cdOff = dv.getUint32(eocd + 16, true);
  const cdCnt = Math.min(dv.getUint16(eocd + 10, true), MAX_ENTRIES);
  const dec = new TextDecoder('utf-8');
  let pos = cdOff;
  const candidates = [];
  for (let n = 0; n < cdCnt && pos + 46 <= bytes.length; n++) {
    if (dv.getUint32(pos, true) !== 0x02014b50) break;
    const method = dv.getUint16(pos + 10, true);
    const compSize = dv.getUint32(pos + 20, true);
    const uncompSize = dv.getUint32(pos + 24, true);
    const nameLen = dv.getUint16(pos + 28, true);
    const extraLen = dv.getUint16(pos + 30, true);
    const cmtLen = dv.getUint16(pos + 32, true);
    const locOff = dv.getUint32(pos + 42, true);
    const name = dec.decode(bytes.subarray(pos + 46, pos + 46 + nameLen));
    pos += 46 + nameLen + extraLen + cmtLen;
    if (name.endsWith('/') || !isNeeded(name) || uncompSize > MAX_ENTRY_BYTES || locOff + 30 > bytes.length) continue;
    const isMeta = name === 'xl/workbook.xml' || name === 'xl/_rels/workbook.xml.rels' || name === 'xl/sharedStrings.xml' || name === 'xl/styles.xml' || name === 'word/document.xml';
    candidates.push({ name, method, compSize, uncompSize, locOff, priority: isMeta ? 0 : 1 });
  }
  candidates.sort((a, b) => a.priority - b.priority || a.uncompSize - b.uncompSize);
  let totalOut = 0;
  for (const cand of candidates) {
    const { name, method, compSize, locOff } = cand;
    const lName = dv.getUint16(locOff + 26, true);
    const lExtra = dv.getUint16(locOff + 28, true);
    const start = locOff + 30 + lName + lExtra;
    if (start + compSize > bytes.length) continue;
    const slice = bytes.subarray(start, start + compSize);
    try {
      if (method === 0) {
        if (slice.byteLength <= MAX_ENTRY_BYTES && totalOut + slice.byteLength <= MAX_TOTAL_BYTES) {
          totalOut += slice.byteLength;
          entries.set(name, dec.decode(slice));
        }
      } else if (method === 8 && typeof DecompressionStream === 'function') {
        const stream = new Blob([slice]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
        const reader = stream.getReader();
        const chunks = []; let entryLen = 0; let aborted = false;
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          entryLen += value.byteLength;
          if (entryLen > MAX_ENTRY_BYTES || totalOut + entryLen > MAX_TOTAL_BYTES) {
            aborted = true; try { await reader.cancel(); } catch {} break;
          }
          chunks.push(value);
        }
        if (!aborted) {
          const merged = new Uint8Array(entryLen); let off = 0;
          for (const c of chunks) { merged.set(c, off); off += c.byteLength; }
          totalOut += entryLen;
          entries.set(name, dec.decode(merged));
        }
      }
    } catch {}
  }
  return entries;
}

function parseXlsxBrowserEntries(entries) {
  const MAX_COLS = 1024;
  const unesc = s => String(s || '')
    .replace(/&#x([0-9a-f]+);/gi, (_, hx) => { const n = parseInt(hx, 16); return Number.isFinite(n) && n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : ''; })
    .replace(/&#(\d+);/g, (_, d) => { const n = parseInt(d, 10); return Number.isFinite(n) && n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : ''; })
    .replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'");
  const colIdx = ref => {
    const ls = String(ref || '').replace(/[^A-Z]/gi, '').toUpperCase();
    if (!ls || ls.length > 3) return -1;
    let n = 0; for (let i = 0; i < ls.length; i++) n = n * 26 + (ls.charCodeAt(i) - 64);
    const z = n - 1;
    return (z >= 0 && z < MAX_COLS) ? z : -1;
  };
  const dateStyleIds = new Set();
  const stylesXml = entries.get('xl/styles.xml') || '';
  if (stylesXml) {
    const customFids = new Set();
    for (const nf of findOpenTags(stylesXml, 'numFmt')) {
      const id = Number((nf.attrs.match(/\bnumFmtId="(\d+)"/) || [])[1]);
      const code = ((nf.attrs.match(/\bformatCode="([^"]*)"/) || [])[1] || '').toLowerCase().replace(/"[^"]*"/g, '').replace(/\[[^\]]*\]/g, '');
      if (Number.isInteger(id) && (/[yd]/.test(code) || /m[\/\-]/.test(code))) customFids.add(id);
    }
    const xfsM = findNamedTagBlocks(stylesXml, 'cellXfs', { maxHits: 1 })[0];
    if (xfsM) {
      let xi = 0;
      for (const xf of findNamedTagBlocks(xfsM.body, 'xf', { allowSelfClose: true })) {
        const fid = Number((xf.attrs.match(/\bnumFmtId="(\d+)"/) || [])[1]);
        if ((fid >= 14 && fid <= 22) || customFids.has(fid)) dateStyleIds.add(xi);
        xi++;
      }
    }
  }
  const toIsoDate = ser => {
    const n = Number(ser);
    if (!Number.isFinite(n) || n < 1 || n > 100000) return String(ser);
    const d = new Date(Math.round((n - 25569) * 86400 * 1000));
    return Number.isNaN(d.getTime()) ? String(ser) : d.toISOString().slice(0, 10);
  };
  const ss = [];
  const ssXml = entries.get('xl/sharedStrings.xml') || '';
  if (ssXml) {
    for (const si of findNamedTagBlocks(ssXml, 'si')) {
      const clSi = stripNamedTagBlocks(si.body, 'rPh');
      ss.push(findNamedTagBlocks(clSi, 't').map(t => unesc(t.body)).join(''));
    }
  }
  const relMap = new Map();
  const relXml = entries.get('xl/_rels/workbook.xml.rels') || '';
  for (const rel of findOpenTags(relXml, 'Relationship')) {
    const id = (rel.raw.match(/\bId="([^"]+)"/) || [])[1];
    const tgt = (rel.raw.match(/\bTarget="([^"]+)"/) || [])[1];
    if (id && tgt) { const cl = tgt.replace(/^\/+/, ''); relMap.set(id, cl.startsWith('xl/') ? cl : 'xl/' + cl); }
  }
  const specs = [];
  const wbXml = entries.get('xl/workbook.xml') || '';
  let fi = 1;
  for (const sh of findOpenTags(wbXml, 'sheet')) {
    const nm = unesc((sh.raw.match(/\bname="([^"]+)"/) || [])[1] || ('Sheet' + fi));
    const rid = (sh.raw.match(/\br:id="([^"]+)"/) || [])[1];
    const tgt = (rid && relMap.get(rid)) || ('xl/worksheets/sheet' + fi + '.xml');
    if (entries.has(tgt)) specs.push({ name: nm, target: tgt });
    fi++;
  }
  if (!specs.length) {
    for (const k of [...entries.keys()].filter(x => /^xl\/worksheets\/sheet\d+\.xml$/i.test(x)).sort()) {
      specs.push({ name: k.slice(k.lastIndexOf('/') + 1, -4), target: k });
    }
  }
  const sheets = [];
  for (const sp of specs) {
    const xml = entries.get(sp.target) || '';
    const rows = [];
    for (const rowBlk of findNamedTagBlocks(xml, 'row', { allowSelfClose: true })) {
      if (rowBlk.body === undefined) continue;
      const rNum = Number((rowBlk.attrs.match(/\br="(\d+)"/) || [])[1] || (rows.length + 1));
      const cells = [];
      for (const cBlk of findNamedTagBlocks(rowBlk.body, 'c', { allowSelfClose: true })) {
        if (cBlk.body === undefined) continue;
        const ref = (cBlk.attrs.match(/\br="([A-Z]+\d+)"/i) || [])[1];
        const tp = (cBlk.attrs.match(/\bt="([^"]+)"/) || [])[1] || '';
        const stIdx = Number((cBlk.attrs.match(/\bs="(\d+)"/) || [])[1]);
        const ci = ref ? colIdx(ref) : cells.length;
        if (ci < 0 || ci >= MAX_COLS) continue;
        let v = '';
        if (tp === 'inlineStr') {
          v = findNamedTagBlocks(cBlk.body, 't').map(t => unesc(t.body)).join('');
        } else {
          const vm = findNamedTagBlocks(cBlk.body, 'v', { maxHits: 1 })[0];
          const rv = vm ? unesc(vm.body) : '';
          if (tp === 's') v = ss[Number(rv)] ?? '';
          else if (tp === 'b') v = rv === '1' ? 'true' : 'false';
          else if (tp === '' && Number.isInteger(stIdx) && dateStyleIds.has(stIdx) && /^\d+(?:\.\d+)?$/.test(rv)) v = toIsoDate(rv);
          else v = rv;
        }
        cells[ci] = String(v).trim();
      }
      if (cells.some(c => c !== undefined && c !== '')) rows.push({ rNum, cells });
    }
    if (!rows.length) continue;
    const hdrIdx = pickHeaderRowClient(rows);
    let maxCol = 0;
    for (let ri = hdrIdx; ri < rows.length; ri++) if (rows[ri].cells.length > maxCol) maxCol = rows[ri].cells.length;
    maxCol = Math.min(maxCol, MAX_COLS);
    const rawHeaders = [];
    for (let ci = 0; ci < maxCol; ci++) rawHeaders.push((rows[hdrIdx].cells[ci] && rows[hdrIdx].cells[ci].trim()) || ('Col_' + (ci + 1)));
    const headers = dedupHeadersClient(rawHeaders);
    const records = rows.slice(hdrIdx + 1).map(r => {
      const obj = {};
      for (let ci = 0; ci < headers.length; ci++) obj[headers[ci]] = r.cells[ci] ?? '';
      return { line: r.rNum, fields: obj };
    });
    const preview = [headers.join('\t'), ...records.slice(0, 14).map(r => headers.map(hd => r.fields[hd]).join('\t'))].join('\n');
    sheets.push({ name: sp.name, headers, records, structurePath: 'sheet:' + sp.name, rawPreview: preview });
  }
  return sheets;
}

function parseDocxBrowserEntries(entries) {
  const xml = entries.get('word/document.xml') || '';
  if (!xml) return { headers: [], records: [], structurePath: 'word.document', rawPreview: '' };
  const unesc = s => String(s || '').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'");
  const tbls = findNamedTagBlocks(xml, 'w:tbl');
  const hs = new Set(), records = []; let rn = 1;
  for (const tb of tbls) {
    const trs = findNamedTagBlocks(tb.body, 'w:tr');
    const mat = trs.map(tr => findNamedTagBlocks(tr.body, 'w:tc').map(tc => findNamedTagBlocks(tc.body, 'w:t').map(t => unesc(t.body)).join('').trim())).filter(r => r.some(Boolean));
    if (mat.length < 2) continue;
    const headers = mat[0].map((hd, i) => hd || ('col_' + (i + 1)));
    headers.forEach(hd => hs.add(hd));
    mat.slice(1).forEach(r => {
      const obj = {}; headers.forEach((hd, i) => { obj[hd] = r[i] ?? ''; });
      records.push({ line: ++rn, fields: obj });
    });
  }
  const plain = stripAngleTags(xml.replace(/<\/w:p>/g, '\n'), '').trim();
  return { headers: [...hs], records, structurePath: tbls.length ? 'word.table[]' : 'word.text', rawPreview: plain.split(/\r?\n/).slice(0, 18).join('\n') };
}

function flattenClient(obj, pre = '', out = {}, depth = 0) {
  if (!obj || typeof obj !== 'object' || depth > 32) return out;
  for (const [k, v] of Object.entries(obj)) {
    const key = pre ? pre + '.' + k : k;
    if (v === null || v === undefined) out[key] = '';
    else if (Array.isArray(v)) out[key] = v.every(x => x === null || typeof x !== 'object') ? v.join(', ') : JSON.stringify(v);
    else if (typeof v === 'object') {
      if (depth >= 32) out[key] = JSON.stringify(v).slice(0, 200);
      else flattenClient(v, key, out, depth + 1);
    } else out[key] = String(v);
  }
  return out;
}

const CLIENT_CURRENCY_SYM_RE = /[$€£¥₹₩₺฿₽₱₫₪₴₦₵₸₼₾]|\p{Sc}/u;
function isMoneyEvidenceClient(v) { return CLIENT_CURRENCY_SYM_RE.test(v) || CLIENT_ISO_HDR_SAFE_SET.has(detectCellCurrencyClient(v)); }
const CLIENT_EMPTY_PLACEHOLDER_RE = /^(?:n\/a|-|\u2014|\u2013)$/i;
const CLIENT_FREE_TEXT_COL_RE = /(^|_)(text|body|snippet|content|notes?|desc|description|comment|comments|summary|subject|message|title|name|line|section|slide|path|url|host|hostname|ip|port|capability|capabilities|flags?|bitmask|version|build|hash|sha|uuid|guid|phone|zip|postal|year|date|time|timestamp|ticket|uid|pid|key|id|ids|num|number|no|ref|code)($|_)/i;
const CLIENT_MONEY_HDR_RE = /(^|_)(usd|cost|costs|price|prices|budget|budgets|actual|actuals|variance|amount|amounts|spend|spending|forecast|balance|fee|fees|rate_usd|monthly_cap|budget_cap|spend_cap|cost_cap|target_usd|threshold_usd|revenue|expense|expenses|subtotal|total_usd|unit_cost|annual_cost|monthly_cost)($|_)/i;
const CLIENT_NON_MONEY_HDR_RE = /(^|_)(date|year|id|ids|code|num|number|no|ref|pct|percent|ratio|month_num|day|phone|zip|port|capability|capabilities|seats?|qty|quantity|count|hours?|units?|headcount)($|_)/i;
const CLIENT_TRAILING_COUNT_RE = /(?:^|_)(?:seats?|qty|quantity|count|hours?|units?|headcount|cap|capacity)$/;

function splitWordsClient(h) {
  return String(h || '').replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '');
}

const CLIENT_ISO_4217_CODE_STR = 'AED AFN ALL AMD ANG AOA ARS AUD AWG AZN BAM BBD BDT BGN BHD BIF BMD BND BOB BOV BRL BSD BTN BWP BYN BZD CAD CDF CHE CHF CHW CLF CLP CNY COP COU CRC CUC CUP CVE CZK DJF DKK DOP DZD EGP ERN ETB EUR FJD FKP GBP GEL GHS GIP GMD GNF GTQ GYD HKD HNL HRK HTG HUF IDR ILS INR IQD IRR ISK JMD JOD JPY KES KGS KHR KMF KPW KRW KWD KYD KZT LAK LBP LKR LRD LSL LYD MAD MDL MGA MKD MMK MNT MOP MRU MUR MVR MWK MXN MXV MYR MZN NAD NGN NIO NOK NPR NZD OMR PAB PEN PGK PHP PKR PLN PYG QAR RMB RON RSD RUB RWF SAR SBD SCR SDG SEK SGD SHP SLE SLL SOS SRD SSP STN SVC SYP SZL THB TJS TMT TND TOP TRY TTD TWD TZS UAH UGX USD USN UYI UYU UYW UZS VED VES VND VUV WST XAF XCD XCG XDR XOF XPF XSU XUA YER ZAR ZMW ZWG ZWL';
const CLIENT_ISO_4217_CODES = new Set(CLIENT_ISO_4217_CODE_STR.split(' '));
const CLIENT_ISO_4217_AMBIGUOUS_STR = 'ALL AMD ANG BAM CHE CHW CLF COU CUP ERN GEL GIP MOP SCR SOS SSP STN SVC TOP USN XDR XSU XUA';
const CLIENT_ISO_4217_AMBIGUOUS_CODES = new Set(CLIENT_ISO_4217_AMBIGUOUS_STR.split(' '));
const CLIENT_ISO_4217_INFER_CODES = new Set([...CLIENT_ISO_4217_CODES].filter(c => !CLIENT_ISO_4217_AMBIGUOUS_CODES.has(c)));
const CLIENT_ISO_HDR_SAFE_SET = new Set(['USD', 'EUR', 'GBP', 'JPY', 'CHF']);
const CLIENT_ISO_LEAD_3_RE = /^([A-Za-z]{3})(?:\s+|(?=[(\-+\u2212\u2013.\d]))/;
const CLIENT_ISO_TRAIL_3_RE = /(?:^|[\s\d.)])([A-Za-z]{3})$/;
const CLIENT_ISO_HDR_PAREN_3_RE = /\(\s*([A-Za-z]{3})\s*\)/g;
const CLIENT_DEC_COMMA_CURS = new Set(['EUR', 'CHF', 'SEK', 'NOK', 'DKK', 'PLN', 'BRL', 'TRY', 'IDR', 'VND', 'ARS', 'CLP', 'COP']);
const CLIENT_SYM_MAP = {
  '$': 'USD', '€': 'EUR', '£': 'GBP', '¥': 'JPY', '₹': 'INR', '₩': 'KRW',
  '₺': 'TRY', '฿': 'THB', '₽': 'RUB', '₱': 'PHP', '₫': 'VND', '₪': 'ILS',
  '₴': 'UAH', '₦': 'NGN', '₵': 'GHS', '₸': 'KZT', '₼': 'AZN', '₾': 'GEL'
};
const CLIENT_CUR_NAME_MAP = {
  'us dollar': 'USD', 'us dollars': 'USD', 'u.s. dollar': 'USD', 'u.s. dollars': 'USD', 'dollar': 'USD', 'dollars': 'USD', 'american dollar': 'USD',
  'euro': 'EUR', 'euros': 'EUR',
  'british pound': 'GBP', 'british pounds': 'GBP', 'pound': 'GBP', 'pounds': 'GBP', 'pound sterling': 'GBP', 'pounds sterling': 'GBP',
  'japanese yen': 'JPY', 'yen': 'JPY',
  'thai baht': 'THB', 'baht': 'THB',
  'turkish lira': 'TRY', 'lira': 'TRY',
  'swiss franc': 'CHF', 'swiss francs': 'CHF',
  'canadian dollar': 'CAD', 'canadian dollars': 'CAD',
  'australian dollar': 'AUD', 'australian dollars': 'AUD',
  'new zealand dollar': 'NZD', 'new zealand dollars': 'NZD',
  'singapore dollar': 'SGD', 'singapore dollars': 'SGD',
  'hong kong dollar': 'HKD', 'hong kong dollars': 'HKD',
  'chinese yuan': 'CNY', 'yuan': 'CNY', 'renminbi': 'CNY', 'rmb': 'CNY',
  'indian rupee': 'INR', 'indian rupees': 'INR', 'rupee': 'INR', 'rupees': 'INR',
  'south korean won': 'KRW', 'korean won': 'KRW', 'won': 'KRW',
  'mexican peso': 'MXN', 'mexican pesos': 'MXN',
  'brazilian real': 'BRL', 'brazilian reais': 'BRL', 'reais': 'BRL',
  'swedish krona': 'SEK', 'swedish kronor': 'SEK',
  'norwegian krone': 'NOK', 'norwegian kroner': 'NOK',
  'danish krone': 'DKK', 'danish kroner': 'DKK',
  'polish zloty': 'PLN', 'south african rand': 'ZAR',
  'taiwan dollar': 'TWD', 'taiwan dollars': 'TWD',
  'philippine peso': 'PHP', 'philippine pesos': 'PHP',
  'indonesian rupiah': 'IDR', 'malaysian ringgit': 'MYR',
  'vietnamese dong': 'VND', 'israeli shekel': 'ILS', 'israeli shekels': 'ILS',
  'uae dirham': 'AED', 'uae dirhams': 'AED', 'saudi riyal': 'SAR', 'saudi riyals': 'SAR'
};
const CLIENT_MULTI_DOLLAR = [
  ['NZ$', 'NZD'], ['HK$', 'HKD'], ['MX$', 'MXN'], ['CA$', 'CAD'], ['AU$', 'AUD'],
  ['US$', 'USD'], ['R$', 'BRL'], ['S$', 'SGD'], ['C$', 'CAD'], ['A$', 'AUD']
];

function sortCurrencyCodesClient(codes) {
  return [...new Set((codes || []).filter(Boolean))].sort((a, b) => (a === 'USD' ? -1 : b === 'USD' ? 1 : String(a).localeCompare(String(b))));
}

function stripIsoLeadClient(s) {
  const str = String(s || '');
  if (str.length < 3) return str;
  const c0 = str.charCodeAt(0);
  if (!((c0 >= 65 && c0 <= 90) || (c0 >= 97 && c0 <= 122))) return str;
  const m = CLIENT_ISO_LEAD_3_RE.exec(str);
  if (!m || !CLIENT_ISO_4217_INFER_CODES.has(m[1].toUpperCase())) return str;
  return str.slice(m[0].length).trim();
}

function stripIsoTrailClient(s) {
  const str = String(s || '');
  if (str.length < 3) return str;
  const cl = str.charCodeAt(str.length - 1);
  if (!((cl >= 65 && cl <= 90) || (cl >= 97 && cl <= 122))) return str;
  const m = CLIENT_ISO_TRAIL_3_RE.exec(str);
  if (!m || !CLIENT_ISO_4217_INFER_CODES.has(m[1].toUpperCase())) return str;
  return str.slice(0, -m[1].length).trim();
}

const CLIENT_CUR_COL_NON_MONEY_REJECT_RE = /(?:^|_)(?:rate|exchange|fx|factor|multiplier|conversion|pair)(?:$|_)/;
const CLIENT_CUR_COL_MONEY_WORD_RE = /(?:^|_)(?:amount|amounts|amt|cost|costs|price|prices|total|totals|subtotal|value|values|val|spend|spending|fee|fees|budget|budgets|balance|salary|revenue|expense|expenses|charge|charges|payment|payments|net|gross|tax|discount|margin|profit|loss|cap|actual|actuals|forecast|variance)(?:$|_)/;
const CLIENT_CUR_COL_MONEY_IN_CUR_RE = /(?:^|_)(?:amount|amounts|amt|cost|costs|price|prices|total|totals|subtotal|value|values|val|spend|spending|fee|fees|budget|budgets|balance|salary|revenue|expense|expenses|charge|charges|payment|payments|net|gross|tax|discount|margin|profit|loss|actual|actuals|forecast|variance)_in_(?:[a-z0-9]+_)*(?:currency|ccy|cur)(?:_code|_iso)?(?:_\d+)?$/;
const CLIENT_CUR_COL_END_RE = /(?:^|_)(?:currency|ccy)(?:_code|_iso)?(?:_\d+)?$/;
const CLIENT_NUMERIC_LIKE_RE = /^[(\s+\-\u2212\u2013]*(?:[A-Za-z]{3}\s+)?[$€£¥₹₩₺฿₽₱₫₪₴₦₵₸₼₾]?\s*(?:\d[\d,.'\s\u00a0\u202f]*|\.\d+)(?:%|\s+[A-Za-z]{3})?[)\-]*$/;
const CLIENT_DOLLAR_SYM_CURS = { USD: 1, CAD: 1, AUD: 1, NZD: 1, SGD: 1, HKD: 1, MXN: 1 };
const CLIENT_YEN_SYM_CURS = { JPY: 1, CNY: 1 };
const CLIENT_CUR_STRIP_WORDS = new Set(['currency', 'currencies', 'ccy', 'cur', 'curr', 'iso', 'code', 'in', 'of', 'the', 'by', 'for']);
const CLIENT_AMT_GENERIC_WORDS = new Set(['amount', 'amounts', 'amt', 'value', 'values', 'val']);
const CLIENT_MONEY_GENERIC_WORDS = new Set([
  'amount', 'amounts', 'amt', 'value', 'values', 'val', 'cost', 'costs', 'price', 'prices',
  'total', 'totals', 'subtotal', 'spend', 'spending', 'fee', 'fees', 'budget', 'budgets',
  'balance', 'salary', 'revenue', 'expense', 'expenses', 'charge', 'charges', 'payment',
  'payments', 'net', 'gross', 'tax', 'discount', 'actual', 'actuals', 'forecast', 'monthly',
  'annual', 'unit'
]);
const CLIENT_PAIRING_EXTRA_MONEY_HDR_RE = /(?:^|_)(?:total|totals|subtotal|payment|payments|charge|charges|salary|net|gross|tax|discount|value|values|amt)(?:$|_)/;
const CLIENT_CUR_QUAL_GROUPS = {
  lc: 'local', loc: 'local', local: 'local', company: 'local', comp: 'local', co: 'local',
  func: 'local', functional: 'local', home: 'local', dom: 'local', domestic: 'local', base: 'local', lcy: 'local',
  doc: 'document', document: 'document', dc: 'document', trans: 'document', transaction: 'document',
  txn: 'document', orig: 'document', original: 'document', source: 'document', src: 'document', dcy: 'document',
  gc: 'group', grp: 'group', group: 'group', reporting: 'group', rep: 'group', rpt: 'group',
  global: 'group', consol: 'group', consolidated: 'group', gcy: 'group',
  bill: 'billing', billing: 'billing', inv: 'billing', invoice: 'billing',
  pay: 'payment', payment: 'payment', pmt: 'payment', settle: 'payment', settlement: 'payment',
  fc: 'foreign', foreign: 'foreign', fcy: 'foreign'
};
const CLIENT_BARE_DOLLAR_QUAL_RE = /(?:US|CA|AU|NZ|HK|MX|R|S|C|A)\$|\bUSD\b/i;
const CLIENT_BARE_YEN_QUAL_RE = /\bJPY\b/i;

function resolveEffectiveCellCurClient(raw, cellCur, rowCur, headerCur) {
  const s = String(raw ?? '');
  if (cellCur === 'USD' && s.indexOf('$') >= 0 && !CLIENT_BARE_DOLLAR_QUAL_RE.test(s)) {
    if (rowCur && CLIENT_DOLLAR_SYM_CURS[rowCur]) return rowCur;
    if (!rowCur && headerCur && CLIENT_DOLLAR_SYM_CURS[headerCur]) return headerCur;
  }
  if (cellCur === 'JPY' && s.indexOf('¥') >= 0 && !CLIENT_BARE_YEN_QUAL_RE.test(s)) {
    if (rowCur && CLIENT_YEN_SYM_CURS[rowCur]) return rowCur;
    if (!rowCur && headerCur && CLIENT_YEN_SYM_CURS[headerCur]) return headerCur;
  }
  return cellCur;
}

function getHeaderQualGroupsClient(hd) {
  const w = splitWordsClient(hd);
  const out = new Set();
  if (!w) return out;
  const parts = w.split('_');
  for (let i = 0; i < parts.length; i++) {
    const grp = CLIENT_CUR_QUAL_GROUPS[parts[i]];
    if (grp) out.add(grp);
  }
  return out;
}

function normalizeCurrencyCodeClient(raw, opts) {
  const trimmed = String(raw ?? '').trim().replace(/\s+/g, ' ');
  if (!trimmed || CLIENT_EMPTY_PLACEHOLDER_RE.test(trimmed)) return null;
  if (CLIENT_SYM_MAP[trimmed]) return CLIENT_SYM_MAP[trimmed];
  const low = trimmed.toLowerCase();
  if (CLIENT_CUR_NAME_MAP[low]) return CLIENT_CUR_NAME_MAP[low];
  const up = trimmed.toUpperCase();
  if (up.indexOf('$') >= 0) {
    for (const [tok, iso] of CLIENT_MULTI_DOLLAR) {
      if (up === tok.toUpperCase()) return iso;
    }
  }
  if (up.length === 3 && CLIENT_ISO_4217_CODES.has(up)) return up === 'RMB' ? 'CNY' : up;
  if (opts && opts.allowUnknown) {
    if (/\d/.test(trimmed) || !/[A-Za-z\p{Sc}]/u.test(trimmed)) return null;
    return up.slice(0, 24);
  }
  return null;
}

function isCurColMostlyNumericClient(col, rows) {
  if (!Array.isArray(rows) || !rows.length) return false;
  let nonEmpty = 0, numCount = 0;
  for (let i = 0; i < rows.length && nonEmpty < 50; i++) {
    const r = rows[i];
    const obj = r && r.fields && typeof r.fields === 'object' ? r.fields : r;
    const raw = String((obj && obj[col]) ?? '').trim();
    if (!raw || CLIENT_EMPTY_PLACEHOLDER_RE.test(raw)) continue;
    nonEmpty++;
    if (CLIENT_NUMERIC_LIKE_RE.test(raw)) numCount++;
  }
  return nonEmpty > 0 && numCount * 2 >= nonEmpty;
}

function detectCurrencyColsClient(headers, rows) {
  const out = [];
  for (const hd of headers || []) {
    const w = splitWordsClient(hd);
    const isExact = w === 'cur' || w === 'curr' || w === 'ccy' || w === 'currency';
    const isEnding = CLIENT_CUR_COL_END_RE.test(w) && !CLIENT_CUR_COL_NON_MONEY_REJECT_RE.test(w) && !CLIENT_CUR_COL_MONEY_IN_CUR_RE.test(w);
    const isOther = /(?:^|_)(?:currency|ccy)(?:$|_)/.test(w) && !CLIENT_CUR_COL_NON_MONEY_REJECT_RE.test(w) && !CLIENT_CUR_COL_MONEY_WORD_RE.test(w);
    if (!(isExact || isEnding || isOther)) continue;
    if (isCurColMostlyNumericClient(hd, rows)) continue;
    out.push(hd);
  }
  return out;
}

function detectCurrencyColClient(headers, rows) {
  const cols = detectCurrencyColsClient(headers, rows);
  return cols.length ? cols[0] : null;
}

function getPairingHeaderTokenSetsClient(hd) {
  const w = splitWordsClient(hd);
  const all = new Set();
  const spec = new Set();
  const nonMoney = new Set();
  if (!w) return { all, spec, nonMoney };
  const parts = w.split('_');
  for (let i = 0; i < parts.length; i++) {
    const raw = parts[i];
    if (!raw || CLIENT_CUR_STRIP_WORDS.has(raw)) continue;
    const norm = CLIENT_CUR_QUAL_GROUPS[raw] || raw;
    all.add(norm);
    if (!CLIENT_AMT_GENERIC_WORDS.has(raw)) spec.add(norm);
    if (!CLIENT_MONEY_GENERIC_WORDS.has(raw)) nonMoney.add(norm);
  }
  return { all, spec, nonMoney };
}

function buildCurrencyColPairingClient(headers, curCols, rows) {
  const map = new Map();
  const hdrs = Array.isArray(headers) ? headers : [];
  const cCols = Array.isArray(curCols) ? curCols : [];
  if (!cCols.length) {
    for (const h of hdrs) map.set(h, { curCol: null, ambiguous: false });
    return map;
  }
  const cSet = new Set(cCols);
  if (cCols.length === 1) {
    for (const h of hdrs) {
      if (!cSet.has(h)) map.set(h, { curCol: cCols[0], ambiguous: false });
    }
    return map;
  }
  const isCandAmt = h => {
    const w = splitWordsClient(h);
    if (CLIENT_FREE_TEXT_COL_RE.test(w) || CLIENT_NON_MONEY_HDR_RE.test(w)) return false;
    if (CLIENT_MONEY_HDR_RE.test(w) || CLIENT_PAIRING_EXTRA_MONEY_HDR_RE.test(w) || detectHeaderCurrencyClient(h)) return true;
    if (!Array.isArray(rows) || !rows.length) return false;
    let nonEmpty = 0, numCount = 0;
    for (let i = 0; i < rows.length && nonEmpty < 25; i++) {
      const r = rows[i];
      const obj = r && r.fields && typeof r.fields === 'object' ? r.fields : r;
      const raw = String((obj && obj[h]) ?? '').trim();
      if (!raw || CLIENT_EMPTY_PLACEHOLDER_RE.test(raw)) continue;
      nonEmpty++;
      if (CLIENT_NUMERIC_LIKE_RE.test(raw)) numCount++;
    }
    return nonEmpty > 0 && numCount * 2 >= nonEmpty;
  };
  const curTokMap = new Map(cCols.map(c => [c, getPairingHeaderTokenSetsClient(c)]));
  const amtCols = [];
  for (let i = 0; i < hdrs.length; i++) {
    const h = hdrs[i];
    if (cSet.has(h)) continue;
    if (isCandAmt(h)) amtCols.push({ h, idx: i, toks: getPairingHeaderTokenSetsClient(h) });
  }
  const claimedCur = new Set();
  const pass1Paired = new Map();
  for (const ac of amtCols) {
    let bestScore = 0;
    let bestMatches = [];
    for (const cc of cCols) {
      if (claimedCur.has(cc)) continue;
      const ct = curTokMap.get(cc).all;
      if (!ct.size) continue;
      let score = 0;
      for (const t of ct) {
        if (ac.toks.spec.has(t)) score += 10;
        else if (ac.toks.all.has(t)) score += 1;
      }
      if (score > bestScore) {
        bestScore = score;
        bestMatches = [cc];
      } else if (score > 0 && score === bestScore) {
        bestMatches.push(cc);
      }
    }
    if (bestScore > 0 && bestMatches.length === 1) {
      pass1Paired.set(ac.h, bestMatches[0]);
      claimedCur.add(bestMatches[0]);
    }
  }
  const pass2Paired = new Map();
  const hdrIdxMap = new Map(hdrs.map((h, i) => [h, i]));
  const unpairedAmt = amtCols.filter(ac => !pass1Paired.has(ac.h));
  const unclaimedCur = cCols.filter(cc => !claimedCur.has(cc));
  if (unpairedAmt.length > 0 && unclaimedCur.length > 0) {
    const p1Dirs = new Set();
    for (const [ah, ch] of pass1Paired.entries()) {
      const d = hdrIdxMap.get(ch) - hdrIdxMap.get(ah);
      if (d === 1 || d === -1) p1Dirs.add(d);
    }
    const hasQualifierConflict = (ac, cc) => {
      const aNm = ac.toks.nonMoney;
      const cNm = curTokMap.get(cc).nonMoney;
      if (!aNm.size || !cNm.size) return false;
      for (const t of aNm) { if (cNm.has(t)) return false; }
      return true;
    };
    const canMatchDir = dir => {
      if (p1Dirs.size > 0 && (p1Dirs.size !== 1 || !p1Dirs.has(dir))) return false;
      if (unpairedAmt.length !== unclaimedCur.length) return false;
      const seenCur = new Set();
      for (const ac of unpairedAmt) {
        const cand = hdrs[ac.idx + dir];
        if (!cand || !cSet.has(cand) || claimedCur.has(cand) || seenCur.has(cand)) return false;
        if (hasQualifierConflict(ac, cand)) return false;
        seenCur.add(cand);
      }
      return true;
    };
    const canRight = canMatchDir(1);
    const canLeft = canMatchDir(-1);
    if (canRight && !canLeft) {
      for (const ac of unpairedAmt) {
        const cand = hdrs[ac.idx + 1];
        pass2Paired.set(ac.h, cand);
        claimedCur.add(cand);
      }
    } else if (canLeft && !canRight) {
      for (const ac of unpairedAmt) {
        const cand = hdrs[ac.idx - 1];
        pass2Paired.set(ac.h, cand);
        claimedCur.add(cand);
      }
    }
  }
  const ambigCurs = [];
  if (unpairedAmt.length > pass2Paired.size && Array.isArray(rows) && rows.length) {
    const s = new Set();
    for (const col of cCols) {
      for (let i = 0; i < rows.length; i++) {
        const r = rows[i];
        const obj = r && r.fields && typeof r.fields === 'object' ? r.fields : r;
        const c = normalizeCurrencyCodeClient(obj && obj[col], { allowUnknown: true });
        if (c) s.add(c);
      }
    }
    for (const c of sortCurrencyCodesClient([...s])) ambigCurs.push(c);
  }
  for (const h of hdrs) {
    if (cSet.has(h)) continue;
    if (pass1Paired.has(h)) map.set(h, { curCol: pass1Paired.get(h), ambiguous: false });
    else if (pass2Paired.has(h)) map.set(h, { curCol: pass2Paired.get(h), ambiguous: false });
    else if (amtCols.some(ac => ac.h === h)) map.set(h, { curCol: null, ambiguous: true, ambiguousCurrencies: ambigCurs });
    else map.set(h, { curCol: null, ambiguous: false });
  }
  return map;
}

function detectHeaderCurrencyClient(header) {
  const raw = String(header || '');
  if (!raw) return null;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch !== '$' && CLIENT_SYM_MAP[ch]) return CLIENT_SYM_MAP[ch];
  }
  if (/\(\s*\$\s*\)/.test(raw)) return 'USD';
  CLIENT_ISO_HDR_PAREN_3_RE.lastIndex = 0;
  let pm;
  while ((pm = CLIENT_ISO_HDR_PAREN_3_RE.exec(raw)) !== null) {
    const up = pm[1].toUpperCase();
    if (CLIENT_ISO_4217_INFER_CODES.has(up)) return up === 'RMB' ? 'CNY' : up;
  }
  const w = splitWordsClient(raw);
  if (!w) return null;
  const tokens = w.split('_');
  for (let i = tokens.length - 1; i >= 0; i--) {
    const tok = tokens[i];
    if (tok.length !== 3) continue;
    if (i > 0 && tokens[i - 1] === 'per') continue;
    const up = tok.toUpperCase();
    if (CLIENT_ISO_HDR_SAFE_SET.has(up)) return up;
  }
  if (CLIENT_MONEY_HDR_RE.test(w) && !CLIENT_NON_MONEY_HDR_RE.test(w)) {
    for (let i = tokens.length - 1; i >= 0; i--) {
      const tok = tokens[i];
      if (tok.length !== 3) continue;
      if (i > 0 && tokens[i - 1] === 'per') continue;
      const up = tok.toUpperCase();
      if (CLIENT_ISO_4217_INFER_CODES.has(up)) return up === 'RMB' ? 'CNY' : up;
    }
  }
  return null;
}

function detectCellCurrencyClient(raw) {
  const SYM = (typeof CLIENT_SYM_MAP !== 'undefined') ? CLIENT_SYM_MAP : (detectCellCurrencyClient._sym || (detectCellCurrencyClient._sym = {
    '$': 'USD', '€': 'EUR', '£': 'GBP', '¥': 'JPY', '₹': 'INR', '₩': 'KRW',
    '₺': 'TRY', '฿': 'THB', '₽': 'RUB', '₱': 'PHP', '₫': 'VND', '₪': 'ILS',
    '₴': 'UAH', '₦': 'NGN', '₵': 'GHS', '₸': 'KZT', '₼': 'AZN', '₾': 'GEL'
  }));
  const MULTI = (typeof CLIENT_MULTI_DOLLAR !== 'undefined') ? CLIENT_MULTI_DOLLAR : (detectCellCurrencyClient._multi || (detectCellCurrencyClient._multi = [
    ['NZ$', 'NZD'], ['HK$', 'HKD'], ['MX$', 'MXN'], ['CA$', 'CAD'], ['AU$', 'AUD'],
    ['US$', 'USD'], ['R$', 'BRL'], ['S$', 'SGD'], ['C$', 'CAD'], ['A$', 'AUD']
  ]));
  const ISO_INFER = (typeof CLIENT_ISO_4217_INFER_CODES !== 'undefined') ? CLIENT_ISO_4217_INFER_CODES : (detectCellCurrencyClient._infer || (detectCellCurrencyClient._infer = (() => {
    const all = new Set('AED AFN ALL AMD ANG AOA ARS AUD AWG AZN BAM BBD BDT BGN BHD BIF BMD BND BOB BOV BRL BSD BTN BWP BYN BZD CAD CDF CHE CHF CHW CLF CLP CNY COP COU CRC CUC CUP CVE CZK DJF DKK DOP DZD EGP ERN ETB EUR FJD FKP GBP GEL GHS GIP GMD GNF GTQ GYD HKD HNL HRK HTG HUF IDR ILS INR IQD IRR ISK JMD JOD JPY KES KGS KHR KMF KPW KRW KWD KYD KZT LAK LBP LKR LRD LSL LYD MAD MDL MGA MKD MMK MNT MOP MRU MUR MVR MWK MXN MXV MYR MZN NAD NGN NIO NOK NPR NZD OMR PAB PEN PGK PHP PKR PLN PYG QAR RMB RON RSD RUB RWF SAR SBD SCR SDG SEK SGD SHP SLE SLL SOS SRD SSP STN SVC SYP SZL THB TJS TMT TND TOP TRY TTD TWD TZS UAH UGX USD USN UYI UYU UYW UZS VED VES VND VUV WST XAF XCD XCG XDR XOF XPF XSU XUA YER ZAR ZMW ZWG ZWL'.split(' '));
    for (const c of 'ALL AMD ANG BAM CHE CHW CLF COU CUP ERN GEL GIP MOP SCR SOS SSP STN SVC TOP USN XDR XSU XUA'.split(' ')) all.delete(c);
    return all;
  })()));
  const ISO_LEAD_3 = (typeof CLIENT_ISO_LEAD_3_RE !== 'undefined') ? CLIENT_ISO_LEAD_3_RE : (detectCellCurrencyClient._lead || (detectCellCurrencyClient._lead = /^([A-Za-z]{3})(?:\s+|(?=[(\-+\u2212\u2013.\d]))/));
  const ISO_TRAIL_3 = (typeof CLIENT_ISO_TRAIL_3_RE !== 'undefined') ? CLIENT_ISO_TRAIL_3_RE : (detectCellCurrencyClient._trail || (detectCellCurrencyClient._trail = /(?:^|[\s\d.)])([A-Za-z]{3})$/));
  const rawStr = String(raw ?? '').trim();
  if (!rawStr) return null;
  if (SYM[rawStr[0]] && rawStr.length >= 2) {
    const c1 = rawStr.charCodeAt(1);
    if (c1 >= 48 && c1 <= 57) return SYM[rawStr[0]];
  }
  const s = rawStr.replace(/^[(\s+\-\u2212\u2013]+|[)\s+\-\u2212\u2013]+$/g, '').trim();
  if (!s) return null;
  if (s.indexOf('$') >= 0) {
    const up = s.toUpperCase();
    for (let i = 0; i < MULTI.length; i++) {
      const t = MULTI[i][0].toUpperCase();
      if (up.startsWith(t) || up.endsWith(t)) return MULTI[i][1];
    }
  }
  if (SYM[s[0]]) return SYM[s[0]];
  if (SYM[s[s.length - 1]]) return SYM[s[s.length - 1]];
  const c0 = s.charCodeAt(0);
  if ((c0 >= 65 && c0 <= 90) || (c0 >= 97 && c0 <= 122)) {
    const isoLead = ISO_LEAD_3.exec(s);
    if (isoLead && ISO_INFER.has(isoLead[1].toUpperCase())) {
      const c = isoLead[1].toUpperCase(); return c === 'RMB' ? 'CNY' : c;
    }
  }
  const cl = s.charCodeAt(s.length - 1);
  if ((cl >= 65 && cl <= 90) || (cl >= 97 && cl <= 122)) {
    const isoTrail = ISO_TRAIL_3.exec(s);
    if (isoTrail && ISO_INFER.has(isoTrail[1].toUpperCase())) {
      const c = isoTrail[1].toUpperCase(); return c === 'RMB' ? 'CNY' : c;
    }
  }
  if (c0 > 127 && /^\p{Sc}/u.test(s)) return s[0];
  if (cl > 127 && /\p{Sc}$/u.test(s)) return s[s.length - 1];
  return null;
}

function analyzeColNumFmtClient(values, opts) {
  const SYM = {
    '$': 'USD', '€': 'EUR', '£': 'GBP', '¥': 'JPY', '₹': 'INR', '₩': 'KRW',
    '₺': 'TRY', '฿': 'THB', '₽': 'RUB', '₱': 'PHP', '₫': 'VND', '₪': 'ILS',
    '₴': 'UAH', '₦': 'NGN', '₵': 'GHS', '₸': 'KZT', '₼': 'AZN', '₾': 'GEL'
  };
  const MULTI = [
    ['NZ$', 'NZD'], ['HK$', 'HKD'], ['MX$', 'MXN'], ['CA$', 'CAD'], ['AU$', 'AUD'],
    ['US$', 'USD'], ['R$', 'BRL'], ['S$', 'SGD'], ['C$', 'CAD'], ['A$', 'AUD']
  ];
  const NAMES = {
    'us dollar': 'USD', 'us dollars': 'USD', 'u.s. dollar': 'USD', 'u.s. dollars': 'USD', 'dollar': 'USD', 'dollars': 'USD', 'american dollar': 'USD',
    'euro': 'EUR', 'euros': 'EUR', 'british pound': 'GBP', 'british pounds': 'GBP', 'pound': 'GBP', 'pounds': 'GBP', 'pound sterling': 'GBP', 'pounds sterling': 'GBP',
    'japanese yen': 'JPY', 'yen': 'JPY', 'thai baht': 'THB', 'baht': 'THB', 'turkish lira': 'TRY', 'lira': 'TRY',
    'swiss franc': 'CHF', 'swiss francs': 'CHF', 'canadian dollar': 'CAD', 'canadian dollars': 'CAD',
    'australian dollar': 'AUD', 'australian dollars': 'AUD', 'new zealand dollar': 'NZD', 'new zealand dollars': 'NZD',
    'singapore dollar': 'SGD', 'singapore dollars': 'SGD', 'hong kong dollar': 'HKD', 'hong kong dollars': 'HKD',
    'chinese yuan': 'CNY', 'yuan': 'CNY', 'renminbi': 'CNY', 'rmb': 'CNY', 'indian rupee': 'INR', 'indian rupees': 'INR', 'rupee': 'INR', 'rupees': 'INR',
    'south korean won': 'KRW', 'korean won': 'KRW', 'won': 'KRW', 'mexican peso': 'MXN', 'mexican pesos': 'MXN',
    'brazilian real': 'BRL', 'brazilian reais': 'BRL', 'reais': 'BRL', 'swedish krona': 'SEK', 'swedish kronor': 'SEK',
    'norwegian krone': 'NOK', 'norwegian kroner': 'NOK', 'danish krone': 'DKK', 'danish kroner': 'DKK',
    'polish zloty': 'PLN', 'south african rand': 'ZAR', 'taiwan dollar': 'TWD', 'taiwan dollars': 'TWD',
    'philippine peso': 'PHP', 'philippine pesos': 'PHP', 'indonesian rupiah': 'IDR', 'malaysian ringgit': 'MYR',
    'vietnamese dong': 'VND', 'israeli shekel': 'ILS', 'israeli shekels': 'ILS', 'uae dirham': 'AED', 'uae dirhams': 'AED', 'saudi riyal': 'SAR', 'saudi riyals': 'SAR'
  };
  const ISO_CODES = (typeof CLIENT_ISO_4217_CODES !== 'undefined') ? CLIENT_ISO_4217_CODES : (analyzeColNumFmtClient._iso || (analyzeColNumFmtClient._iso = new Set('AED AFN ALL AMD ANG AOA ARS AUD AWG AZN BAM BBD BDT BGN BHD BIF BMD BND BOB BOV BRL BSD BTN BWP BYN BZD CAD CDF CHE CHF CHW CLF CLP CNY COP COU CRC CUC CUP CVE CZK DJF DKK DOP DZD EGP ERN ETB EUR FJD FKP GBP GEL GHS GIP GMD GNF GTQ GYD HKD HNL HRK HTG HUF IDR ILS INR IQD IRR ISK JMD JOD JPY KES KGS KHR KMF KPW KRW KWD KYD KZT LAK LBP LKR LRD LSL LYD MAD MDL MGA MKD MMK MNT MOP MRU MUR MVR MWK MXN MXV MYR MZN NAD NGN NIO NOK NPR NZD OMR PAB PEN PGK PHP PKR PLN PYG QAR RMB RON RSD RUB RWF SAR SBD SCR SDG SEK SGD SHP SLE SLL SOS SRD SSP STN SVC SYP SZL THB TJS TMT TND TOP TRY TTD TWD TZS UAH UGX USD USN UYI UYU UYW UZS VED VES VND VUV WST XAF XCD XCG XDR XOF XPF XSU XUA YER ZAR ZMW ZWG ZWL'.split(' '))));
  const ISO_INFER = (typeof CLIENT_ISO_4217_INFER_CODES !== 'undefined') ? CLIENT_ISO_4217_INFER_CODES : (analyzeColNumFmtClient._infer || (analyzeColNumFmtClient._infer = (() => {
    const all = new Set(ISO_CODES);
    for (const c of 'ALL AMD ANG BAM CHE CHW CLF COU CUP ERN GEL GIP MOP SCR SOS SSP STN SVC TOP USN XDR XSU XUA'.split(' ')) all.delete(c);
    return all;
  })()));
  const ISO_HDR_SAFE = (typeof CLIENT_ISO_HDR_SAFE_SET !== 'undefined') ? CLIENT_ISO_HDR_SAFE_SET : (analyzeColNumFmtClient._safe || (analyzeColNumFmtClient._safe = new Set(['USD', 'EUR', 'GBP', 'JPY', 'CHF'])));
  const ISO_LEAD_3 = (typeof CLIENT_ISO_LEAD_3_RE !== 'undefined') ? CLIENT_ISO_LEAD_3_RE : (analyzeColNumFmtClient._lead || (analyzeColNumFmtClient._lead = /^([A-Za-z]{3})(?:\s+|(?=[(\-+\u2212\u2013.\d]))/));
  const ISO_TRAIL_3 = (typeof CLIENT_ISO_TRAIL_3_RE !== 'undefined') ? CLIENT_ISO_TRAIL_3_RE : (analyzeColNumFmtClient._trail || (analyzeColNumFmtClient._trail = /(?:^|[\s\d.)])([A-Za-z]{3})$/));
  const ISO_PAREN_3 = (typeof CLIENT_ISO_HDR_PAREN_3_RE !== 'undefined') ? CLIENT_ISO_HDR_PAREN_3_RE : (analyzeColNumFmtClient._paren || (analyzeColNumFmtClient._paren = /\(\s*([A-Za-z]{3})\s*\)/g));
  const MONEY_HDR = /(^|_)(usd|cost|costs|price|prices|budget|budgets|actual|actuals|variance|amount|amounts|spend|spending|forecast|balance|fee|fees|rate_usd|monthly_cap|budget_cap|spend_cap|cost_cap|target_usd|threshold_usd|revenue|expense|expenses|subtotal|total_usd|unit_cost|annual_cost|monthly_cost)($|_)/i;
  const NON_MONEY_HDR = /(^|_)(date|year|id|ids|code|num|number|no|ref|pct|percent|ratio|month_num|day|phone|zip|port|capability|capabilities|seats?|qty|quantity|count|hours?|units?|headcount)($|_)/i;
  const EMPTY_PH = /^(?:n\/a|-|\u2014|\u2013)$/i;
  const SYM_LEAD = /^[$€£¥₹₩₺฿₽₱₫₪₴₦₵₸₼₾]/;
  const SYM_TRAIL = /[$€£¥₹₩₺฿₽₱₫₪₴₦₵₸₼₾]$/;
  const FAST_FMT = /^([+-]?)([$€£¥₹₩₺฿₽₱₫₪₴₦₵₸₼₾])?(\d+)(?:\.(\d{1,2}))?$/;
  const decCommaCurs = { EUR: 1, CHF: 1, SEK: 1, NOK: 1, DKK: 1, PLN: 1, BRL: 1, TRY: 1, IDR: 1, VND: 1, ARS: 1, CLP: 1, COP: 1 };
  const isLet = c => (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  const normCur = raw => {
    const t = String(raw ?? '').trim().replace(/\s+/g, ' ');
    if (!t || EMPTY_PH.test(t)) return null;
    if (SYM[t]) return SYM[t];
    const lo = t.toLowerCase();
    if (NAMES[lo]) return NAMES[lo];
    const u = t.toUpperCase();
    if (u.indexOf('$') >= 0) {
      for (let i = 0; i < MULTI.length; i++) if (u === MULTI[i][0].toUpperCase()) return MULTI[i][1];
    }
    if (u.length === 3 && ISO_CODES.has(u)) return u === 'RMB' ? 'CNY' : u;
    if (/\d/.test(t) || !/[A-Za-z\p{Sc}]/u.test(t)) return null;
    return u.slice(0, 24);
  };
  const hdrCurOf = h => {
    const raw = String(h || '');
    if (!raw) return null;
    for (let i = 0; i < raw.length; i++) {
      const ch = raw[i];
      if (ch !== '$' && SYM[ch]) return SYM[ch];
    }
    if (/\(\s*\$\s*\)/.test(raw)) return 'USD';
    ISO_PAREN_3.lastIndex = 0;
    let pm;
    while ((pm = ISO_PAREN_3.exec(raw)) !== null) {
      const up = pm[1].toUpperCase();
      if (ISO_INFER.has(up)) return up === 'RMB' ? 'CNY' : up;
    }
    const w = raw.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '');
    if (!w) return null;
    const tokens = w.split('_');
    for (let i = tokens.length - 1; i >= 0; i--) {
      const tok = tokens[i];
      if (tok.length !== 3) continue;
      if (i > 0 && tokens[i - 1] === 'per') continue;
      const up = tok.toUpperCase();
      if (ISO_HDR_SAFE.has(up)) return up;
    }
    if (MONEY_HDR.test(w) && !NON_MONEY_HDR.test(w)) {
      for (let i = tokens.length - 1; i >= 0; i--) {
        const tok = tokens[i];
        if (tok.length !== 3) continue;
        if (i > 0 && tokens[i - 1] === 'per') continue;
        const up = tok.toUpperCase();
        if (ISO_INFER.has(up)) return up === 'RMB' ? 'CNY' : up;
      }
    }
    return null;
  };
  const BARE_DOL_Q = /(?:US|CA|AU|NZ|HK|MX|R|S|C|A)\$|\bUSD\b/i;
  const BARE_YEN_Q = /\bJPY\b/i;
  const DOL_CURS = { USD: 1, CAD: 1, AUD: 1, NZD: 1, SGD: 1, HKD: 1, MXN: 1 };
  const YEN_CURS = { JPY: 1, CNY: 1 };
  const resEffCur = (rawS, cc, rc, hc) => {
    if (cc === 'USD' && rawS.indexOf('$') >= 0 && !BARE_DOL_Q.test(rawS)) {
      if (rc && DOL_CURS[rc]) return rc;
      if (!rc && hc && DOL_CURS[hc]) return hc;
    }
    if (cc === 'JPY' && rawS.indexOf('¥') >= 0 && !BARE_YEN_Q.test(rawS)) {
      if (rc && YEN_CURS[rc]) return rc;
      if (!rc && hc && YEN_CURS[hc]) return hc;
    }
    return cc;
  };
  let euHits = 0, usHits = 0, ambigDot3 = 0, ambigComma3 = 0;
  let bareCount = 0, taggedCount = 0, placeholderCount = 0, blankCount = 0;
  const currencies = new Set();
  const rowCurrencies = opts && Array.isArray(opts.rowCurrencies) ? opts.rowCurrencies : null;
  const headerCur = opts && opts.header ? hdrCurOf(opts.header) : null;
  const ambigCurCol = Boolean(opts && opts.ambiguousCurrencyColumn && !headerCur);
  const ambigCurs = ambigCurCol && Array.isArray(opts.ambiguousCurrencies) ? opts.ambiguousCurrencies : [];
  const resolveCtx = Boolean(rowCurrencies || headerCur);
  const valsArr = Array.isArray(values) ? values : [];
  for (let i = 0; i < valsArr.length; i++) {
    const rawVal = valsArr[i];
    if (rawVal == null || rawVal === '') { blankCount++; continue; }
    const rawStr = typeof rawVal === 'string' ? rawVal.trim() : String(rawVal).trim();
    if (!rawStr) { blankCount++; continue; }
    if (EMPTY_PH.test(rawStr)) { placeholderCount++; continue; }
    const fm = FAST_FMT.exec(rawStr);
    if (fm) {
      let cellCur = fm[2] ? SYM[fm[2]] : null;
      const rowCur = rowCurrencies ? normCur(rowCurrencies[i]) : null;
      if (resolveCtx && cellCur && (fm[2] === '$' || fm[2] === '¥')) {
        cellCur = resEffCur(rawStr, cellCur, rowCur, headerCur);
      }
      if (cellCur && rowCur && cellCur !== rowCur) {
        currencies.add(cellCur);
        currencies.add(rowCur);
        taggedCount++;
      } else {
        const cur = cellCur || rowCur || null;
        if (cur) { currencies.add(cur); taggedCount++; }
        else { bareCount++; }
      }
      if (fm[4] !== undefined) usHits++;
      continue;
    }
    let cellCur = detectCellCurrencyClient(rawStr);
    const rowCur = rowCurrencies ? normCur(rowCurrencies[i]) : null;
    if (resolveCtx && cellCur) cellCur = resEffCur(rawStr, cellCur, rowCur, headerCur);
    const cur = cellCur || rowCur || null;
    if (cellCur && rowCur && cellCur !== rowCur) {
      currencies.add(cellCur);
      currencies.add(rowCur);
      taggedCount++;
    } else if (cur) { currencies.add(cur); taggedCount++; }
    else { bareCount++; }
    if (rawStr.indexOf('@') >= 0 || !/\d/.test(rawStr)) continue;
    let s = rawStr.indexOf('\u2212') >= 0 || rawStr.indexOf('\u2013') >= 0 ? rawStr.replace(/[\u2212\u2013]/g, '-') : rawStr;
    for (let pass = 0; pass < 4; pass++) {
      const prev = s;
      s = s.trim();
      if (s.startsWith('(') && s.endsWith(')')) s = s.slice(1, -1).trim();
      if (s.endsWith('-')) s = s.slice(0, -1).trim();
      if (s.length && (s[0] === '-' || s[0] === '+')) s = s.slice(1).trim();
      if (s.length >= 3 && isLet(s.charCodeAt(0))) {
        const lm = ISO_LEAD_3.exec(s);
        if (lm && ISO_INFER.has(lm[1].toUpperCase())) s = s.slice(lm[0].length).trim();
      }
      if (s.length >= 3 && isLet(s.charCodeAt(s.length - 1))) {
        const tm = ISO_TRAIL_3.exec(s);
        if (tm && ISO_INFER.has(tm[1].toUpperCase())) s = s.slice(0, -tm[1].length).trim();
      }
      if (s.indexOf('$') >= 0) {
        for (let j = 0; j < MULTI.length; j++) {
          const tok = MULTI[j][0];
          const up = s.toUpperCase();
          const t = tok.toUpperCase();
          if (up.startsWith(t)) s = s.slice(tok.length).trim();
          else if (up.endsWith(t)) s = s.slice(0, -tok.length).trim();
        }
      }
      if (s.length && (SYM_LEAD.test(s) || (s.charCodeAt(0) > 127 && /^\p{Sc}/u.test(s)))) s = s.slice(1).trim();
      if (s.length && (SYM_TRAIL.test(s) || (s.charCodeAt(s.length - 1) > 127 && /\p{Sc}$/u.test(s)))) s = s.slice(0, -1).trim();
      if (s === prev) break;
    }
    if (!s) continue;
    if (/^\d{1,3}(?:'\d{3})+\.\d{1,4}$/.test(s) || /^\d{1,3}(?:[ \u00a0\u202f]\d{3})+\.\d{1,4}$/.test(s)) usHits++;
    else if (/^\d{1,3}(?:'\d{3})+,\d{1,4}$/.test(s) || /^\d{1,3}(?:[ \u00a0\u202f]\d{3})+,\d{1,4}$/.test(s)) euHits++;
    else if (/^\d{1,3}(?:\.\d{3})+,\d{1,4}$/.test(s) || /^\d+,\d{1,2}$/.test(s)) euHits++;
    else if (/^\d{1,3}(?:,\d{3})+\.\d{1,4}$/.test(s) || /^\d+\.\d{1,2}$/.test(s)) usHits++;
    else if (/^\d{1,3}\.\d{3}$/.test(s) && cur !== 'USD' && cur !== 'GBP' && cur !== 'CAD' && cur !== 'AUD') ambigDot3++;
    else if (/^\d{1,3},\d{3}$/.test(s)) ambigComma3++;
  }
  const hasHeaderConflict = Boolean(headerCur && currencies.size > 0 && (!currencies.has(headerCur) || currencies.size > 1));
  if (hasHeaderConflict) currencies.add(headerCur);
  else if (currencies.size === 0 && headerCur) currencies.add(headerCur);
  if (ambigCurCol) {
    for (let ai = 0; ai < ambigCurs.length; ai++) currencies.add(ambigCurs[ai]);
  }
  const decimalComma = (euHits > 0 && usHits === 0) ? true : ((usHits > 0 && euHits === 0) ? false : undefined);
  const curList = [...currencies].sort((a, b) => (a === 'USD' ? -1 : b === 'USD' ? 1 : String(a).localeCompare(String(b))));
  const hasNonUsd = curList.some(c => c !== 'USD');
  const bareMixed = (hasNonUsd && taggedCount > 0 && bareCount > 0 && !headerCur)
    || (Boolean(rowCurrencies) && taggedCount > 0 && bareCount > 0 && !headerCur);
  const mixedCurrency = curList.length > 1 || bareMixed || hasHeaderConflict || ambigCurCol;
  const singleCur = curList.length === 1 && !mixedCurrency ? curList[0] : (curList.length === 0 ? (headerCur || 'USD') : null);
  const ambigCommaCur = singleCur && Boolean(decCommaCurs[singleCur]);
  return {
    decimalComma,
    currencies: curList,
    currency: singleCur,
    headerCurrency: headerCur || null,
    hasExplicitCurrency: curList.length > 0,
    mixedCurrency,
    ...(ambigCurCol ? { ambiguousCurrencyColumn: true } : {}),
    mixedNumberFormat: euHits > 0 && usHits > 0,
    ambiguousNumberFormat: (euHits === 0 && usHits === 0 && ambigDot3 > 0) || (euHits > 0 && usHits === 0 && ambigComma3 > 0) || (euHits === 0 && usHits === 0 && ambigComma3 > 0 && Boolean(ambigCommaCur)),
    ...(placeholderCount > 0 ? { placeholderCount } : {}),
    ...(blankCount > 0 ? { blankCount } : {})
  };
}

function fmtCurrencyCentsClient(cents, currency) {
  const neg = cents < 0 ? '-' : '';
  const rounded = Math.round(Math.abs(cents));
  const whole = Math.floor(rounded / 100);
  const frac = rounded % 100;
  const fStr = frac < 10 ? '0' + frac : String(frac);
  let num = whole + '.' + fStr;
  if (whole >= 1000) {
    const ws = String(whole);
    let out = '';
    const rem = ws.length % 3;
    if (rem > 0) out = ws.slice(0, rem);
    for (let i = rem; i < ws.length; i += 3) out += (out ? ',' : '') + ws.slice(i, i + 3);
    num = out + '.' + fStr;
  }
  if (currency === 'EUR') return neg + '€' + num;
  if (currency === 'GBP') return neg + '£' + num;
  if (currency === 'JPY') return neg + '¥' + num;
  if (currency === 'INR') return neg + '₹' + num;
  if (currency === 'KRW') return neg + '₩' + num;
  if (currency === 'TRY') return neg + '₺' + num;
  if (currency === 'THB') return neg + '฿' + num;
  if (currency && currency !== 'USD') return neg + currency + ' ' + num;
  return neg + '$' + num;
}

function detectColDecCommaClient(values) {
  return analyzeColNumFmtClient(values).decimalComma;
}

function parseMoneyClient(v, opts) {
  if (v == null || v === '') return null;
  const s0 = typeof v === 'string' ? v.trim() : String(v).trim();
  if (!s0) return null;
  const FAST = /^([+-]?)([$€£¥₹₩₺฿₽₱₫₪₴₦₵₸₼₾])?(\d{1,12})(?:\.(\d{1,2}))?$/;
  const fm = FAST.exec(s0);
  if (fm) {
    const intRaw = fm[3].replace(/^0+(?=\d)/, '') || '0';
    if (intRaw.length > 12) return null;
    const intVal = Number(intRaw);
    if (!Number.isSafeInteger(intVal)) return null;
    const frac = fm[4] || '';
    const d1 = frac.length >= 1 ? frac.charCodeAt(0) - 48 : 0;
    const d2 = frac.length >= 2 ? frac.charCodeAt(1) - 48 : 0;
    const c = intVal * 100 + d1 * 10 + d2;
    if (!Number.isSafeInteger(c)) return null;
    return fm[1] === '-' ? -c : c;
  }
  if (s0.length > 64 || s0.indexOf('@') >= 0 || !/\d/.test(s0)) return null;
  const MULTI = (typeof CLIENT_MULTI_DOLLAR !== 'undefined') ? CLIENT_MULTI_DOLLAR : (parseMoneyClient._multi || (parseMoneyClient._multi = [
    ['NZ$', 'NZD'], ['HK$', 'HKD'], ['MX$', 'MXN'], ['CA$', 'CAD'], ['AU$', 'AUD'],
    ['US$', 'USD'], ['R$', 'BRL'], ['S$', 'SGD'], ['C$', 'CAD'], ['A$', 'AUD']
  ]));
  const ISO_INFER = (typeof CLIENT_ISO_4217_INFER_CODES !== 'undefined') ? CLIENT_ISO_4217_INFER_CODES : (parseMoneyClient._infer || (parseMoneyClient._infer = (() => {
    const all = new Set('AED AFN ALL AMD ANG AOA ARS AUD AWG AZN BAM BBD BDT BGN BHD BIF BMD BND BOB BOV BRL BSD BTN BWP BYN BZD CAD CDF CHE CHF CHW CLF CLP CNY COP COU CRC CUC CUP CVE CZK DJF DKK DOP DZD EGP ERN ETB EUR FJD FKP GBP GEL GHS GIP GMD GNF GTQ GYD HKD HNL HRK HTG HUF IDR ILS INR IQD IRR ISK JMD JOD JPY KES KGS KHR KMF KPW KRW KWD KYD KZT LAK LBP LKR LRD LSL LYD MAD MDL MGA MKD MMK MNT MOP MRU MUR MVR MWK MXN MXV MYR MZN NAD NGN NIO NOK NPR NZD OMR PAB PEN PGK PHP PKR PLN PYG QAR RMB RON RSD RUB RWF SAR SBD SCR SDG SEK SGD SHP SLE SLL SOS SRD SSP STN SVC SYP SZL THB TJS TMT TND TOP TRY TTD TWD TZS UAH UGX USD USN UYI UYU UYW UZS VED VES VND VUV WST XAF XCD XCG XDR XOF XPF XSU XUA YER ZAR ZMW ZWG ZWL'.split(' '));
    for (const c of 'ALL AMD ANG BAM CHE CHW CLF COU CUP ERN GEL GIP MOP SCR SOS SSP STN SVC TOP USN XDR XSU XUA'.split(' ')) all.delete(c);
    return all;
  })()));
  const ISO_LEAD_3 = (typeof CLIENT_ISO_LEAD_3_RE !== 'undefined') ? CLIENT_ISO_LEAD_3_RE : (parseMoneyClient._lead || (parseMoneyClient._lead = /^([A-Za-z]{3})(?:\s+|(?=[(\-+\u2212\u2013.\d]))/));
  const ISO_TRAIL_3 = (typeof CLIENT_ISO_TRAIL_3_RE !== 'undefined') ? CLIENT_ISO_TRAIL_3_RE : (parseMoneyClient._trail || (parseMoneyClient._trail = /(?:^|[\s\d.)])([A-Za-z]{3})$/));
  const SYM_LEAD = /^[$€£¥₹₩₺฿₽₱₫₪₴₦₵₸₼₾]/;
  const SYM_TRAIL = /[$€£¥₹₩₺฿₽₱₫₪₴₦₵₸₼₾]$/;
  const isLet = c => (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  let s = s0.indexOf('\u2212') >= 0 || s0.indexOf('\u2013') >= 0 ? s0.replace(/[\u2212\u2013]/g, '-') : s0;
  let neg = false;
  for (let pass = 0; pass < 6; pass++) {
    const prev = s;
    s = s.trim();
    if (s.startsWith('(') && s.endsWith(')')) { neg = !neg; s = s.slice(1, -1).trim(); }
    if (s.endsWith('-')) { neg = !neg; s = s.slice(0, -1).trim(); }
    if (s.length && (s[0] === '-' || s[0] === '+')) { if (s[0] === '-') neg = !neg; s = s.slice(1).trim(); }
    if (s.length >= 3 && isLet(s.charCodeAt(0))) {
      const lm = ISO_LEAD_3.exec(s);
      if (lm && ISO_INFER.has(lm[1].toUpperCase())) s = s.slice(lm[0].length).trim();
    }
    if (s.length >= 3 && isLet(s.charCodeAt(s.length - 1))) {
      const tm = ISO_TRAIL_3.exec(s);
      if (tm && ISO_INFER.has(tm[1].toUpperCase())) s = s.slice(0, -tm[1].length).trim();
    }
    if (s.indexOf('$') >= 0) {
      for (let j = 0; j < MULTI.length; j++) {
        const tok = MULTI[j][0];
        const up = s.toUpperCase();
        const t = tok.toUpperCase();
        if (up.startsWith(t)) s = s.slice(tok.length).trim();
        else if (up.endsWith(t)) s = s.slice(0, -tok.length).trim();
      }
    }
    if (s.length && (SYM_LEAD.test(s) || (s.charCodeAt(0) > 127 && /^\p{Sc}/u.test(s)))) { s = s.slice(1).trim(); }
    if (s.length && (SYM_TRAIL.test(s) || (s.charCodeAt(s.length - 1) > 127 && /\p{Sc}$/u.test(s)))) { s = s.slice(0, -1).trim(); }
    if (s === prev) break;
  }
  if (!s) return null;
  if (/^\d{1,3}(?:'\d{3})+(?:[.,]\d{1,4})?$/.test(s)) {
    s = s.replace(/'/g, '');
  } else if (/^\d{1,3}(?:[ \u00a0\u202f]\d{3})+(?:[.,]\d{1,4})?$/.test(s)) {
    s = s.replace(/[ \u00a0\u202f]/g, '');
  } else if (/\d\s+\d/.test(s)) {
    return null;
  }
  const decComma = opts && opts.decimalComma;
  const hasDot = s.includes('.'), hasComma = s.includes(',');
  if (hasDot && hasComma) {
    if (s.lastIndexOf(',') > s.lastIndexOf('.')) {
      if (!/^\d{1,3}(?:\.\d{3})*,\d{1,4}$/.test(s)) return null;
      s = s.replace(/\./g, '').replace(',', '.');
    } else {
      if (!/^\d{1,3}(?:,\d{3})*\.\d{1,4}$/.test(s)) return null;
      s = s.replace(/,/g, '');
    }
  } else if (hasComma) {
    if (decComma === true) {
      if (/^\d+,\d{1,4}$/.test(s)) s = s.replace(',', '.');
      else return null;
    } else if (decComma === false) {
      if (/^\d{1,3}(?:,\d{3})+$/.test(s)) s = s.replace(/,/g, '');
      else return null;
    } else if (/^\d+,\d{1,2}$/.test(s)) {
      s = s.replace(',', '.');
    } else if (/^\d{1,3}(?:,\d{3})+$/.test(s)) {
      s = s.replace(/,/g, '');
    } else return null;
  } else if (hasDot) {
    if (decComma === true && /^\d{1,3}(?:\.\d{3})+$/.test(s)) s = s.replace(/\./g, '');
    else if (!/^(?:\d+\.?\d*|\.\d+)$/.test(s)) return null;
  }
  if (!/^(?:\d+\.?\d*|\.\d+)$/.test(s)) return null;
  const parts = s.split('.');
  const intRaw = (parts[0] || '0').replace(/^0+(?=\d)/, '') || '0';
  const fracRaw = parts[1] || '';
  if (intRaw.length > 12) return null;
  const intVal = Number(intRaw);
  if (!Number.isSafeInteger(intVal)) return null;
  const d1 = Number(fracRaw[0] || '0'), d2 = Number(fracRaw[1] || '0'), d3 = Number(fracRaw[2] || '0');
  let c = intVal * 100 + d1 * 10 + d2;
  if (d3 >= 5) c += 1;
  if (!Number.isSafeInteger(c)) return null;
  return neg ? -c : c;
}

// Linear-time equivalents of the inline email regex. Running that regex directly over untrusted text is
// quadratic on long runs with no "@", so anchor on each "@" and expand outward instead.
function findEmails(text, maxHits = Infinity) {
  const src = String(text ?? '');
  const out = [];
  const domainRe = /@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/y;
  let minStart = 0;
  for (let at = src.indexOf('@'); at >= 0 && out.length < maxHits; at = src.indexOf('@', Math.max(at + 1, minStart))) {
    let start = at;
    while (start > minStart && /[A-Za-z0-9._%+-]/.test(src[start - 1])) start--;
    if (start === at) continue;
    domainRe.lastIndex = at;
    const dm = domainRe.exec(src);
    if (!dm) continue;
    minStart = at + dm[0].length;
    out.push(src.slice(start, minStart));
  }
  return out;
}

function firstEmail(text) {
  return findEmails(text, 1)[0] || '';
}

function isWholeEmail(text) {
  const s = String(text ?? '');
  const at = s.indexOf('@');
  if (at < 1 || s.indexOf('@', at + 1) >= 0 || /\s/.test(s)) return false;
  const dot = s.indexOf('.', at + 2);
  return dot > 0 && dot < s.length - 1;
}

// Linear-time equivalent of matching key=value with a regex: anchor on each "=" and expand the key leftward.
function findKeyValues(text) {
  const src = String(text ?? '');
  const out = [];
  const valueRe = /"([^"]*)"|'([^']*)'|([^\s]+)/y;
  let minStart = 0;
  for (let eq = src.indexOf('='); eq >= 0; eq = src.indexOf('=', Math.max(eq + 1, minStart))) {
    let start = eq;
    while (start > minStart && /[\w.-]/.test(src[start - 1])) start--;
    while (start < eq && !(/[A-Za-z_]/.test(src[start]) && (start === 0 || !/\w/.test(src[start - 1])))) start++;
    if (start === eq) continue;
    valueRe.lastIndex = eq + 1;
    const vm = valueRe.exec(src);
    if (!vm) continue;
    minStart = valueRe.lastIndex;
    out.push([src.slice(start, eq), vm[1] ?? vm[2] ?? vm[3] ?? '']);
  }
  return out;
}

function replaceEmails(text, replacer) {
  const src = String(text ?? '');
  if (src.indexOf('@') < 0) return src;
  const domainRe = /@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/y;
  let out = '';
  let minStart = 0;
  for (let at = src.indexOf('@'); at >= 0; at = src.indexOf('@', Math.max(at + 1, minStart))) {
    let start = at;
    while (start > minStart && /[A-Za-z0-9._%+-]/.test(src[start - 1])) start--;
    if (start === at) continue;
    domainRe.lastIndex = at;
    const dm = domainRe.exec(src);
    if (!dm) continue;
    const end = at + dm[0].length;
    out += src.slice(minStart, start) + replacer(src.slice(start, end), src.slice(start, at), dm[0].slice(1));
    minStart = end;
  }
  return out + src.slice(minStart);
}

function stripAngleTags(s, replacement = '') {
  const src = String(s || '');
  let out = '';
  let i = 0;
  while (i < src.length) {
    const lt = src.indexOf('<', i);
    if (lt < 0) { out += src.slice(i); break; }
    const gt = src.indexOf('>', lt + 1);
    if (gt < 0) { out += src.slice(i); break; }
    if (gt === lt + 1) { out += src.slice(i, gt + 1); i = gt + 1; continue; }
    out += src.slice(i, lt) + replacement;
    i = gt + 1;
  }
  return out;
}

function stripDelimitedBlocks(src, openStr, closeStr, keepLines = false) {
  const s = String(src || '');
  let out = '';
  let i = 0;
  while (i < s.length) {
    const start = s.indexOf(openStr, i);
    if (start < 0) { out += s.slice(i); break; }
    const end = s.indexOf(closeStr, start + openStr.length);
    if (end < 0) { out += s.slice(i); break; }
    const stop = end + closeStr.length;
    out += s.slice(i, start);
    if (keepLines) out += s.slice(start, stop).replace(/[^\n]/g, ' ');
    i = stop;
  }
  return out;
}

function isXmlTagBoundary(ch) {
  return ch === '>' || ch === '/' || ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r';
}

function findNamedTagBlocks(src, tagName, opts = {}) {
  const s = String(src || '');
  const { caseInsensitive = false, allowSelfClose = false, innermost = false, maxHits = Infinity } = opts;
  const hay = caseInsensitive ? s.toLowerCase() : s;
  const tagKey = caseInsensitive ? tagName.toLowerCase() : tagName;
  const openNeedle = '<' + tagKey;
  const closeNeedle = '</' + tagKey + '>';
  const out = [];
  let pos = 0;
  while (pos < hay.length && out.length < maxHits) {
    let openPos = hay.indexOf(openNeedle, pos);
    if (openPos < 0) break;
    if (!isXmlTagBoundary(hay[openPos + openNeedle.length])) {
      pos = openPos + openNeedle.length;
      continue;
    }
    let openEnd = hay.indexOf('>', openPos + openNeedle.length);
    if (openEnd < 0) break;
    if (allowSelfClose && hay[openEnd - 1] === '/') {
      out.push({ start: openPos, end: openEnd + 1, tag: tagName, attrs: s.slice(openPos + openNeedle.length, openEnd - 1), bodyStart: openEnd + 1, body: undefined });
      pos = openEnd + 1;
      continue;
    }
    const closePos = hay.indexOf(closeNeedle, openEnd + 1);
    if (closePos < 0) break;
    if (innermost) {
      let scan = openEnd + 1;
      while (scan < closePos) {
        const nextOpen = hay.indexOf(openNeedle, scan);
        if (nextOpen < 0 || nextOpen >= closePos) break;
        if (!isXmlTagBoundary(hay[nextOpen + openNeedle.length])) {
          scan = nextOpen + openNeedle.length;
          continue;
        }
        const nextEnd = hay.indexOf('>', nextOpen + openNeedle.length);
        if (nextEnd < 0 || nextEnd >= closePos) break;
        openPos = nextOpen;
        openEnd = nextEnd;
        scan = nextEnd + 1;
      }
    }
    out.push({ start: openPos, end: closePos + closeNeedle.length, tag: tagName, attrs: s.slice(openPos + openNeedle.length, openEnd), bodyStart: openEnd + 1, body: s.slice(openEnd + 1, closePos) });
    pos = closePos + closeNeedle.length;
  }
  return out;
}

function stripNamedTagBlocks(src, tagName, opts = {}) {
  const s = String(src || '');
  const blocks = findNamedTagBlocks(s, tagName, opts);
  if (!blocks.length) return s;
  const keepLines = Boolean(opts.keepLines);
  let out = '';
  let i = 0;
  for (const b of blocks) {
    out += s.slice(i, b.start);
    if (keepLines) out += s.slice(b.start, b.end).replace(/[^\n]/g, ' ');
    i = b.end;
  }
  return out + s.slice(i);
}

function findAnyTagBlocks(src, tagNames, opts = {}) {
  const s = String(src || '');
  const { caseInsensitive = false, maxHits = Infinity } = opts;
  const hay = caseInsensitive ? s.toLowerCase() : s;
  const keys = caseInsensitive ? tagNames.map(t => t.toLowerCase()) : tagNames.slice();
  const deadTags = new Set();
  const out = [];
  let pos = 0;
  let cachedGt = -1;
  while (pos < hay.length && out.length < maxHits) {
    const lt = hay.indexOf('<', pos);
    if (lt < 0) break;
    let matchedKey = '';
    for (const k of keys) {
      if (deadTags.has(k)) continue;
      if (hay.startsWith(k, lt + 1) && isXmlTagBoundary(hay[lt + 1 + k.length])) {
        matchedKey = k;
        break;
      }
    }
    if (!matchedKey) { pos = lt + 1; continue; }
    const afterName = lt + 1 + matchedKey.length;
    const openEnd = afterName <= cachedGt ? cachedGt : (cachedGt = hay.indexOf('>', afterName));
    if (openEnd < 0) break;
    const closeNeedle = '</' + matchedKey + '>';
    const closePos = hay.indexOf(closeNeedle, openEnd + 1);
    if (closePos < 0) {
      deadTags.add(matchedKey);
      if (deadTags.size === keys.length) break;
      pos = lt + 1;
      continue;
    }
    out.push({ start: lt, end: closePos + closeNeedle.length, tag: matchedKey, attrs: s.slice(afterName, openEnd), bodyStart: openEnd + 1, body: s.slice(openEnd + 1, closePos) });
    pos = closePos + closeNeedle.length;
  }
  return out;
}

function findOpenTags(src, tagName) {
  const s = String(src || '');
  const needle = '<' + tagName;
  const out = [];
  let pos = 0;
  while (pos < s.length) {
    const openPos = s.indexOf(needle, pos);
    if (openPos < 0) break;
    if (!isXmlTagBoundary(s[openPos + needle.length])) {
      pos = openPos + needle.length;
      continue;
    }
    const openEnd = s.indexOf('>', openPos + needle.length);
    if (openEnd < 0) break;
    const end = openEnd + 1;
    out.push({ start: openPos, end, raw: s.slice(openPos, end), attrs: s.slice(openPos + needle.length, openEnd) });
    pos = end;
  }
  return out;
}

function buildLineIndex(src) {
  const offs = [0];
  for (let i = 0; i < src.length; i++) {
    if (src.charCodeAt(i) === 10) offs.push(i + 1);
  }
  return idx => {
    let lo = 0, hi = offs.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (offs[mid] <= idx) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };
}

function buildCloseTagIndex(src) {
  const map = new Map();
  const re = /<\/([A-Za-z_][\w:.-]*)>/g;
  let m;
  while ((m = re.exec(src)) !== null) {
    let arr = map.get(m[1]);
    if (!arr) { arr = []; map.set(m[1], arr); }
    arr.push(m.index);
  }
  return map;
}

function firstCloseAfter(closeMap, tag, minIdx) {
  const arr = closeMap.get(tag);
  if (!arr || !arr.length) return -1;
  let lo = 0;
  let hi = arr.length - 1;
  let ans = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (arr[mid] >= minIdx) { ans = arr[mid]; hi = mid - 1; }
    else lo = mid + 1;
  }
  return ans;
}

function findXmlAttrs(attrStr) {
  const s = String(attrStr || '');
  const out = [];
  let pos = 0;
  while (pos < s.length) {
    const eq = s.indexOf('=', pos);
    if (eq < 0) break;
    let vStart = eq + 1;
    while (vStart < s.length && /\s/.test(s[vStart])) vStart++;
    if (vStart >= s.length || s[vStart] !== '"') { pos = eq + 1; continue; }
    const vEnd = s.indexOf('"', vStart + 1);
    if (vEnd < 0) break;
    let kEnd = eq;
    while (kEnd > pos && /\s/.test(s[kEnd - 1])) kEnd--;
    let kStart = kEnd;
    while (kStart > pos && /[\w:.-]/.test(s[kStart - 1])) kStart--;
    while (kStart < kEnd && !/[A-Za-z_]/.test(s[kStart])) kStart++;
    if (kStart < kEnd) out.push([s.slice(kStart, kEnd), s.slice(vStart + 1, vEnd)]);
    pos = vEnd + 1;
  }
  return out;
}

function findXmlLeaves(body) {
  const s = String(body || '');
  const out = [];
  const openTagRe = /<([A-Za-z_][\w:.-]*)/y;
  let pos = 0;
  let cachedGt = -1;
  let cachedNextLt = -1;
  while (pos < s.length) {
    const lt = s.indexOf('<', pos);
    if (lt < 0) break;
    openTagRe.lastIndex = lt;
    const tm = openTagRe.exec(s);
    if (!tm) { pos = lt + 1; continue; }
    const tag = tm[1];
    const afterName = lt + tm[0].length;
    const ch = s[afterName];
    if (ch !== '>' && !/\s/.test(ch || '')) { pos = lt + 1; continue; }
    const gt = afterName <= cachedGt ? cachedGt : (cachedGt = s.indexOf('>', afterName));
    if (gt < 0) break;
    const nextLt = gt + 1 <= cachedNextLt ? cachedNextLt : (cachedNextLt = s.indexOf('<', gt + 1));
    if (nextLt < 0) break;
    const closeTag = '</' + tag + '>';
    if (s.startsWith(closeTag, nextLt)) {
      out.push([tag, s.slice(gt + 1, nextLt)]);
      pos = nextLt + closeTag.length;
    } else {
      pos = nextLt;
    }
  }
  return out;
}

function findPdfTextBlocks(streamStr) {
  const s = String(streamStr || '');
  const out = [];
  let pos = 0;
  while (pos < s.length) {
    const bt = s.indexOf('BT', pos);
    if (bt < 0) break;
    const afterBt = s[bt + 2];
    if (afterBt && /\w/.test(afterBt)) { pos = bt + 2; continue; }
    let search = bt + 2;
    let et = -1;
    while (search < s.length) {
      const cand = s.indexOf('ET', search);
      if (cand < 0) break;
      const afterEt = s[cand + 2];
      if (!afterEt || !/\w/.test(afterEt)) { et = cand; break; }
      search = cand + 2;
    }
    if (et < 0) break;
    out.push(s.slice(bt + 2, et));
    pos = et + 2;
  }
  return out;
}

/* ===================== Whole-Message .eml Parser & Conservative Message Triage (shared server/browser, 0 AI) ===================== */
const EML_MAX_PARTS = 16;
const EML_MAX_DEPTH = 3;
const EML_MAX_RAW_PART = 256 * 1024;
const EML_MAX_DECODED = 64 * 1024;
const EML_MAX_PARAS = 200;
const EML_MAX_PARA_CHARS = 1200;
const EML_SLIM_FILE_THRESHOLD = 40;
const EML_HANDLED_REL_MAX = 1024;
const MSG_TRIAGE_ACRONYMS = new Set(['AWS', 'SAP', 'IIS', 'VPN', 'SSO', 'DNS', 'SSL', 'TLS', 'SSH', 'SQL', 'SMB', 'MFA', 'RDP', 'GIT', 'PHP', 'JDK', 'JVM', 'NPM', 'CLI', 'API', 'ERP', 'CRM', 'HRIS', 'MDM', 'EDR', 'SIEM', 'SOC']);
const MSG_TRIAGE_STOP = new Set(['core', 'office', 'edge', 'cloud', 'standard', 'enterprise', 'basic', 'active', 'update', 'server', 'servers', 'windows', 'linux', 'system', 'systems', 'service', 'services', 'support', 'finance', 'admin', 'user', 'users', 'team', 'data', 'test', 'none', 'true', 'false', 'mail', 'email', 'file', 'files', 'note', 'notes', 'list', 'info', 'help', 'work', 'open', 'free', 'view', 'network', 'portal', 'default', 'client', 'agent', 'platform', 'package', 'product', 'vendor', 'application', 'software', 'host', 'hostname', 'tool', 'unknown', 'other', 'internal', 'external', 'production', 'staging', 'primary', 'secondary', 'manager', 'owner', 'status', 'name', 'type', 'home', 'main', 'level', 'group', 'local', 'global', 'online', 'offline', 'manual', 'automatic', 'general', 'access', 'security', 'campus', 'student', 'students', 'faculty', 'staff', 'lab', 'labs', 'class', 'room', 'rooms', 'desktop', 'mobile', 'version']);
const MSG_SHORT_STOP = new Set(['a', 'an', 'am', 'as', 'at', 'be', 'by', 'do', 'go', 'he', 'hi', 'if', 'in', 'is', 'it', 'me', 'my', 'no', 'of', 'oh', 'ok', 'on', 'or', 'so', 'to', 'up', 'us', 'we', 'all', 'and', 'any', 'are', 'but', 'can', 'day', 'did', 'for', 'get', 'got', 'had', 'has', 'her', 'him', 'his', 'how', 'its', 'let', 'may', 'new', 'not', 'now', 'off', 'old', 'one', 'our', 'out', 'own', 'per', 'put', 'run', 'say', 'see', 'set', 'she', 'the', 'too', 'try', 'two', 'use', 'via', 'was', 'way', 'who', 'why', 'yes', 'yet', 'you', 'pro', 'app', 'box', 'web', 'net', 'org', 'com', 'inc', 'llc', 'ltd', 'jan', 'feb', 'mar', 'apr', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun', 'end', 'due', 'low', 'top', 'big', 'bad', 'add', 'cut', 'far', 'few', 'fix', 'job', 'key', 'log', 'lot', 'map', 'max', 'min', 'mix', 'pay', 'pre', 'raw', 'red', 'row', 'sub', 'sum', 'tag', 'tax', 'tip', 'url', 'hub', 'kit', 'lab', 'hr', 'it']);
const MSG_EN_STOP = new Set(['the', 'and', 'for', 'that', 'this', 'with', 'from', 'are', 'our', 'your', 'is', 'was', 'were', 'will', 'have', 'has', 'had', 'not', 'all', 'you', 'we', 'to', 'of', 'in', 'on', 'at', 'by', 'be', 'as', 'it', 'an', 'or', 'can', 'but', 'if', 'they', 'their', 'about', 'more', 'than', 'who', 'what', 'when', 'where', 'how', 'please', 'thank', 'thanks', 'hello', 'warm', 'join', 'new', 'now', 'been', 'being', 'does', 'did', 'into', 'over', 'near', 'here', 'there', 'along', 'through', 'today', 'tomorrow', 'before', 'after', 'its', 'his', 'her', 'she', 'he', 'would', 'should', 'could', 'must', 'may', 'might', 'shall', 'each', 'every', 'some', 'any', 'many', 'much', 'very', 'just', 'also', 'only', 'both', 'such', 'between', 'under', 'during', 'without', 'within', 'across', 'around', 'behind', 'below', 'above', 'against', 'among', 'until', 'while', 'because', 'since', 'although', 'though', 'unless', 'whether', 'am', 'us', 'me', 'my', 'so', 'do', 'no', 'up', 'out', 'off', 'too', 'own', 'get', 'got', 'see', 'say', 'one', 'two', 'yes', 'yet', 'per', 'via', 'why', 'try', 'let', 'way', 'day', 'run', 'put', 'set', 'use']);
const MSG_EN_LOANWORDS = new Set(['café', 'cafés', 'crème', 'brûlée', 'jalapeño', 'jalapeños', 'résumé', 'résumés', 'naïve', 'façade', 'entrée', 'entrées', 'sauté', 'sautéed', 'éclair', 'éclairs', 'soufflé', 'soufflés', 'purée', 'cliché', 'clichés', 'fiancé', 'fiancée', 'décor', 'soirée', 'protégé', 'attaché', 'exposé', 'pâté', 'matinée', 'consommé', 'flambé', 'risqué', 'déjà', 'piñata', 'piñatas', 'über', 'résume', 'voilà', 'crêpe', 'crêpes', 'garçon', 'niño', 'piña', 'colada', 'siesta', 'fête', 'à', 'vis', 'tête']);
const MSG_LANG_WORDS = [
  ['de', new Set(['der', 'das', 'den', 'dem', 'des', 'ein', 'eine', 'einen', 'einem', 'einer', 'eines', 'und', 'oder', 'aber', 'nicht', 'kein', 'keine', 'keinen', 'ich', 'du', 'wir', 'ihr', 'ihre', 'ihren', 'ihrem', 'ihrer', 'sie', 'sich', 'mich', 'dich', 'uns', 'euch', 'ist', 'sind', 'wird', 'werden', 'wurde', 'kann', 'können', 'muss', 'müssen', 'soll', 'sollen', 'bitte', 'danke', 'sofort', 'dringend', 'heute', 'morgen', 'gestern', 'jetzt', 'hier', 'dort', 'auch', 'noch', 'nur', 'sehr', 'schon', 'wieder', 'alle', 'alles', 'bei', 'bis', 'für', 'mit', 'nach', 'seit', 'über', 'um', 'unter', 'von', 'vom', 'vor', 'zu', 'zum', 'zur', 'auf', 'aus', 'ohne', 'gegen', 'durch', 'montag', 'dienstag', 'mittwoch', 'donnerstag', 'freitag', 'samstag', 'sonntag', 'uhr', 'konto', 'zugang', 'passwort', 'benutzer', 'alten', 'alte', 'neue', 'neuen', 'dieser', 'diese', 'dieses', 'diesem', 'läuft', 'endet', 'aktualisieren', 'ändern', 'prüfen', 'bestätigen'])],
  ['es', new Set(['el', 'la', 'los', 'las', 'un', 'una', 'unos', 'unas', 'del', 'al', 'de', 'en', 'por', 'para', 'con', 'sin', 'sobre', 'entre', 'hasta', 'desde', 'hacia', 'según', 'pero', 'sino', 'aunque', 'porque', 'cuando', 'donde', 'como', 'qué', 'quién', 'cual', 'este', 'esta', 'estos', 'estas', 'ese', 'esa', 'su', 'sus', 'tu', 'tus', 'mi', 'mis', 'nuestro', 'nuestra', 'usted', 'ustedes', 'ellos', 'ellas', 'nosotros', 'nos', 'les', 'es', 'son', 'está', 'están', 'fue', 'será', 'tiene', 'tienen', 'debe', 'deben', 'puede', 'pueden', 'muy', 'más', 'menos', 'también', 'tampoco', 'nunca', 'siempre', 'ahora', 'hoy', 'mañana', 'ayer', 'antes', 'después', 'lunes', 'martes', 'miércoles', 'miercoles', 'jueves', 'viernes', 'sábado', 'sabado', 'domingo', 'favor', 'gracias', 'actualizar', 'cambiar', 'cambie', 'verificar', 'confirmar', 'contraseña', 'contrasena', 'clave', 'cuenta', 'acceso', 'usuario', 'servicio', 'sistema', 'noche', 'mismo'])],
  ['fr', new Set(['le', 'la', 'les', 'un', 'une', 'des', 'du', 'au', 'aux', 'de', 'dans', 'par', 'pour', 'avec', 'sans', 'sur', 'sous', 'chez', 'vers', 'entre', 'jusqu', 'mais', 'donc', 'car', 'ni', 'que', 'qui', 'quoi', 'dont', 'où', 'quand', 'comment', 'si', 'ne', 'pas', 'plus', 'jamais', 'rien', 'tout', 'tous', 'toute', 'toutes', 'je', 'tu', 'il', 'elle', 'nous', 'vous', 'ils', 'elles', 'mon', 'ton', 'son', 'votre', 'vos', 'notre', 'nos', 'leur', 'leurs', 'ce', 'cet', 'cette', 'ces', 'est', 'sont', 'être', 'sera', 'ont', 'avoir', 'doit', 'doivent', 'peut', 'peuvent', 'veuillez', 'merci', 'avant', 'après', 'maintenant', 'demain', 'hier', 'aujourd', 'lundi', 'mardi', 'mercredi', 'jeudi', 'vendredi', 'samedi', 'dimanche', 'soir', 'matin', 'mettre', 'jour', 'changer', 'changez', 'mot', 'passe', 'compte', 'accès', 'ferme', 'portail', 'codes'])],
  ['nl', new Set(['de', 'het', 'een', 'van', 'voor', 'met', 'naar', 'op', 'uit', 'aan', 'bij', 'tot', 'over', 'onder', 'door', 'zonder', 'tegen', 'tussen', 'tijdens', 'maar', 'want', 'dus', 'omdat', 'indien', 'als', 'dat', 'die', 'dit', 'deze', 'niet', 'geen', 'ook', 'nog', 'wel', 'al', 'alle', 'meer', 'zeer', 'heel', 'uw', 'ons', 'onze', 'jullie', 'hun', 'zijn', 'haar', 'wij', 'zij', 'u', 'ik', 'jij', 'wordt', 'worden', 'heeft', 'hebben', 'kan', 'kunnen', 'moet', 'moeten', 'zal', 'zullen', 'alstublieft', 'graag', 'bedankt', 'morgen', 'vandaag', 'gisteren', 'nu', 'hier', 'daar', 'maandag', 'dinsdag', 'woensdag', 'donderdag', 'vrijdag', 'zaterdag', 'zondag', 'werk', 'bij', 'bijwerken', 'wijzig', 'wijzigen', 'wachtwoord', 'verloopt', 'toegang', 'behouden', 'account'])],
  ['it', new Set(['il', 'lo', 'la', 'gli', 'le', 'un', 'uno', 'una', 'dei', 'degli', 'delle', 'del', 'dello', 'della', 'nel', 'nella', 'al', 'allo', 'alla', 'alle', 'dal', 'dalla', 'di', 'da', 'per', 'con', 'senza', 'su', 'tra', 'fra', 'non', 'più', 'mai', 'sempre', 'ancora', 'anche', 'molto', 'poco', 'tutto', 'tutti', 'tutte', 'che', 'chi', 'cui', 'dove', 'quando', 'come', 'perché', 'questo', 'questa', 'questi', 'queste', 'quello', 'quella', 'io', 'tu', 'lui', 'lei', 'noi', 'voi', 'loro', 'mio', 'tuo', 'suo', 'nostro', 'vostro', 'sono', 'essere', 'sarà', 'hanno', 'deve', 'devono', 'può', 'possono', 'favore', 'grazie', 'oggi', 'domani', 'ieri', 'subito', 'sera', 'mattina', 'lunedì', 'lunedi', 'martedì', 'mercoledì', 'giovedì', 'venerdì', 'venerdi', 'sabato', 'domenica', 'aggiornare', 'cambiare', 'chiude', 'portale', 'vecchio', 'accesso', 'utente', 'otto', 'precise'])],
  ['pt', new Set(['os', 'as', 'um', 'uma', 'uns', 'umas', 'do', 'da', 'dos', 'das', 'no', 'na', 'nos', 'nas', 'ao', 'aos', 'à', 'às', 'pelo', 'pela', 'de', 'em', 'para', 'por', 'com', 'sem', 'sobre', 'entre', 'até', 'desde', 'mas', 'porém', 'porque', 'quando', 'onde', 'como', 'que', 'quem', 'qual', 'este', 'esta', 'estes', 'estas', 'esse', 'essa', 'seu', 'sua', 'seus', 'suas', 'meu', 'minha', 'nosso', 'nossa', 'você', 'vocês', 'eles', 'elas', 'não', 'nao', 'sim', 'mais', 'menos', 'muito', 'também', 'nunca', 'sempre', 'agora', 'hoje', 'amanhã', 'amanha', 'ontem', 'antes', 'depois', 'segunda', 'terça', 'quarta', 'quinta', 'sexta', 'feira', 'sábado', 'domingo', 'obrigado', 'favor', 'atualize', 'atualizar', 'altere', 'alterar', 'senha', 'cliente', 'acesso', 'manter', 'conta', 'sistema'])],
  ['pl', new Set(['i', 'oraz', 'lub', 'albo', 'ale', 'że', 'ze', 'żeby', 'aby', 'dla', 'bez', 'przed', 'po', 'pod', 'nad', 'przy', 'przez', 'między', 'od', 'do', 'w', 'na', 'z', 'o', 'u', 'nie', 'tak', 'już', 'jeszcze', 'tylko', 'bardzo', 'wszystkie', 'wszystkich', 'ten', 'ta', 'to', 'te', 'tego', 'tej', 'tym', 'tych', 'swój', 'swoje', 'twój', 'twoje', 'nasz', 'nasze', 'jest', 'są', 'będzie', 'będą', 'ma', 'mają', 'musi', 'muszą', 'można', 'proszę', 'prosze', 'dziękuję', 'pilne', 'teraz', 'dziś', 'dzisiaj', 'jutro', 'wczoraj', 'poniedziałek', 'wtorek', 'środa', 'czwartek', 'piątek', 'piatkiem', 'sobota', 'niedziela', 'zaktualizuj', 'zmień', 'hasło', 'haslo', 'dostęp', 'dostep', 'klienta', 'zachowac', 'zachować', 'konto'])],
  ['sv', new Set(['och', 'eller', 'men', 'för', 'med', 'utan', 'från', 'till', 'av', 'på', 'hos', 'mot', 'efter', 'före', 'innan', 'under', 'över', 'mellan', 'att', 'som', 'om', 'när', 'var', 'hur', 'inte', 'ej', 'också', 'bara', 'redan', 'nu', 'här', 'där', 'idag', 'imorgon', 'igår', 'alla', 'allt', 'den', 'det', 'de', 'ett', 'en', 'din', 'ditt', 'dina', 'er', 'ert', 'era', 'vår', 'vårt', 'våra', 'min', 'mitt', 'mina', 'sin', 'sitt', 'sina', 'jag', 'vi', 'ni', 'är', 'varit', 'blir', 'kommer', 'måste', 'ska', 'kan', 'annars', 'helt', 'måndag', 'tisdag', 'onsdag', 'torsdag', 'fredag', 'lördag', 'söndag', 'vänligen', 'tack', 'uppdatera', 'klienten', 'lösenord', 'inloggning', 'stoppas', 'konto'])],
  ['da', new Set(['og', 'eller', 'men', 'med', 'uden', 'fra', 'til', 'på', 'af', 'hos', 'mod', 'efter', 'før', 'inden', 'ikke', 'også', 'kun', 'nu', 'her', 'der', 'i', 'morgen', 'dag', 'alle', 'den', 'det', 'de', 'et', 'en', 'din', 'dit', 'dine', 'jeres', 'vores', 'jeg', 'vi', 'er', 'bliver', 'skal', 'kan', 'må', 'venligst', 'tak', 'mandag', 'tirsdag', 'onsdag', 'torsdag', 'fredag', 'lørdag', 'søndag', 'opdater', 'adgangskode', 'konto', 'adgang'])]
];
const MSG_LANG_PARTICLES = new Set(['de', 'du', 'des', 'la', 'le', 'les', 'el', 'los', 'las', 'al', 'au', 'aux', 'con', 'di', 'da', 'do', 'dos', 'das', 'del', 'dello', 'della', 'dei', 'degli', 'delle', 'alla', 'alle', 'en', 'et', 'y', 'van', 'von', 'der', 'den', 'dem']);
const MSG_PROPER_CONN = new Set([...MSG_LANG_PARTICLES, 'of', 'the', 'and', 'in']);
const MSG_NON_LATIN_RE = /[\u0400-\u052F\u0600-\u06FF\u0900-\u097F\u3040-\u30FF\u4E00-\u9FFF\uAC00-\uD7AF]/;
const MSG_ACCENTED_LATIN_RE = /[\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F]/g;
const MSG_PLACEHOLDER_ALT_RE = /^(?:(?:image|img|photo|pic|picture|screenshot|banner|flyer|poster|notice|attachment|graphic|untitled|clip_image|logo|header|icon|spacer|cid)[\s_-]*\d*(?:\.[a-z0-9]{2,5})?|\S+\.(?:png|jpe?g|gif|webp|bmp|svg|tiff?))$/i;
const MSG_PRODUCT_COL_RE = /(?:^|_)(?:software|app|application|product|vendor|service|system|package|platform|tool|host|hostname|client|agent|ip|ip_address|os|operating_system|model|serial|serial_number|asset_tag)(?:$|_)|^(?:name|item_name|app_name|service_name|product_name|software_name|system_name|host_name)$/i;
const MSG_STRICT_PERSON_COL_RE = /^(?:first_?name|last_?name|full_?name|username|user_?name|login|uid|netid|employee_?id|student_?id|hire_?date|term_?date|offboard|job_?title|supervisor)$/i;
const MSG_AMBIGUOUS_PERSON_COL_RE = /^(?:email|e_?mail|mail|contact_?email|department|dept|role|title|manager|owner|phone|mobile|cell|office|division|team)$/i;
const MSG_STRICT_PRODUCT_COL_RE = /^(?:software|app|application|product|vendor|vendor_name|product_name|service_name|system_name|package|package_name|tool|version|app_version|software_version|license_type|license_key|license_count|licenses|seats?|seat_count|asset_tag|hostname|host_name|ip_address|operating_system|serial_number|annual_cost|monthly_cost|unit_cost|unit_price|annual_spend|monthly_spend|sku|cve|patch_level|eol_date|support_tier)$/i;
const MSG_CTA_NEGATION_RE = /(?:^\s*(?:(?:although|though|because|since|while|as|if|that|there\s+is|there\s+are)\s+)?(?:no|neither|none|nothing)\b(?!\s+(?:later|exceptions?)\b)|\b(?:not|never|no\s+longer|neither|nor)\s+(?:[a-z]+ly\s+)?$)/i;
const MSG_CTA_NEGATABLE_RE = /^(?:(?:is|are|becomes?|becoming|will\s+be(?:come)?|has\s+become)\s+(?:mandatory|required|compulsory|needed|due|overdue|enforced)|(?:mandatory|compulsory)\b)/i;
const MSG_CTA_RE = /\b(?:action (?:is )?required|(?:immediate|urgent|mandatory) action|(?:please|kindly)\s+(?:update|upgrade|patch|migrate|submit|review|confirm|complete|verify|reply|respond|rotate|disable|check|approve|sign|install|configure|renew|send|acknowledge|ensure|make sure|remember to|take|let (?:me|us) know|return|read|attend|claim|act|rsvp|re-?enroll|enroll|reset|change|back ?up|register|remove|uninstall|enable|turn\s+on|turn\s+off|log\s?in|sign\s?in|fill\s+(?:in|out)|upload|export|reboot|restart|reconnect|re-?authenticate|opt\s+in|pick\s+up|drop\s+off|report|notify)|asking\s+(?:[a-z]+\s+){0,3}?to\s+(?:update|upgrade|patch|migrate|submit|review|confirm|complete|verify|reply|respond|rotate|disable|check|approve|sign|install|configure|renew|send|acknowledge|return|read|attend|claim|act|re-?enroll|enroll|reset|change|remove|uninstall|enable|fill\s+(?:in|out)|upload|export|reboot|restart|reconnect|re-?authenticate|opt\s+in|pick\s+up|drop\s+off|report|notify)|(?:are|is)\s+(?:asked|requested|instructed|advised|required)\s+to\b|were\s+(?:asked|requested|instructed|advised|required)\s+to\s+(?:update|upgrade|patch|migrate|submit|review|confirm|complete|verify|reply|respond|rotate|disable|check|approve|sign|install|configure|renew|send|acknowledge|return|attend|claim|act|re-?enroll|enroll|reset|change|back ?up|register|remove|uninstall|enable|fill\s+(?:in|out)|upload|export|reboot|restart|reconnect|re-?authenticate|opt\s+in|pick\s+up|drop\s+off|report|notify)|(?:must|should|need to|needs to|have to|has to|required to|are required to|will need to)\s+(?:be\s+)?(?:\w+\s+){0,2}?(?:update[d]?|upgrade[d]?|patch(?:ed)?|migrate[d]?|rotate[d]?|submit(?:ted)?|complete[d]?|respond|confirm(?:ed)?|review(?:ed)?|renew(?:ed)?|disable[d]?|install(?:ed)?|uninstall(?:ed)?|remove[d]?|replace[d]?|reset|change[d]?|re-?enroll(?:ed)?|enroll(?:ed)?|register(?:ed)?|sign(?:ed)?|move[d]?|stop|back ?up|reply|send|approve[d]?|verif(?:y|ied)|attend|return(?:ed)?|claim(?:ed)?|act|enable[d]?|turn(?:ed)?\s+on|turn(?:ed)?\s+off|fill(?:ed)?\s+(?:in|out)|upload(?:ed)?|export(?:ed)?|reboot(?:ed)?|restart(?:ed)?|reconnect(?:ed)?|re-?authenticate[d]?|opt(?:ed)?\s+in|pick(?:ed)?\s+up|drop(?:ped)?\s+off|report(?:ed)?|notified|notify)|(?:be sure to|make sure to|don['’]t forget to|do not forget to|remember to|click here to)\b|(?:log\s?in|sign\s?in|click\s+here|visit|go\s+to|open)\s+to\s+(?:keep|maintain|confirm|verify|complete|update|renew|reset|protect|secure|activate|retain|avoid|prevent)\b|(?:stop|cease|discontinue|avoid)\s+using\b|required\s+(?:by|before)|if you\s+(?:run|use|manage|own|administer|still|have|are|need)|will lose access|will\s+(?:be\s+)?(?:disabled|revoked|suspended|decommissioned|expire[ds]?|cut off|retired|removed|deleted|shut ?down|stop working|no longer|go away|unavailable|offline|down\s+(?:for|from|until|during|on|starting|between|tonight|tomorrow|today|this|next)|locked|inaccessible|migrated)|(?:going to|about to|scheduled to|set to)\s+(?:stop working|be\s+(?:disabled|revoked|suspended|decommissioned|expired|cut off|retired|removed|deleted|shut ?down|closed|locked|unavailable)|go away)|(?:(?:vpn|system|service|portal|tool|app|application|client|agent|server|platform|product|version|software|cluster|gateway|queue|share|drive(?!-in\b)|api|endpoint|site|host|db|database|module|feature|plan|tier|edition|v\d)\b|(?:legacy|old|current|classic)\b(?!(?:\s+[\w.'-]+){0,3}?\s+(?:(?:friend|colleague|co-?worker|neighbou?r|boss|director|officer|professor|dean|provost|president|coach|dj|mayor|judge|captain|sergeant)(?:\s+(?!(?:vpn|system|service|portal|tool|app|client|server|platform|cluster|gateway|queue|share|api|endpoint|site|database|login|page|interface|console|dashboard|mailbox|network|token|key|badge|device|router|switch|printer|laptop|workstation|intranet|wiki|directory|line|fax|phone|pager|form|list|sheet|calendar|gradebook|handbook|cms|finder|feed|archive|library|folder|drive|account|program|process)s?\b)[\w.'-]+){0,2}|drive-in|theat(?:er|re)|house|horse)\s+retires?\b))[^.!?\n]{0,30}\bretires?\b|(?:retiring|sunsetting|decommissioning|discontinuing|deprecating|phasing\s+out)\s+(?:the|our|all|legacy|old|v\d|version)|is\s+(?:unsupported|deprecated|obsolete|retired|decommissioned|discontinued)|has\s+(?:reached|entered)\s+(?:end[- ]of[- ](?:life|support|service)|eol|eos)|(?:support|service|access|hosting|maintenance|coverage|compatibility)\s+(?:for\s+[^.!?\n]{1,50}\s+)?(?:ends?|stops?|ceases?|terminates?|will\s+(?:end|stop|cease|terminate))\b|no longer\s+(?:supported|available|active|valid|accessible|working|accepted|maintained)|(?:switching off|turning off|shutting down|taking offline)|(?:moves to|moving to|migrating to|migrates to|switching to|transitioning to)\s+(?:a new|the new)\s+(?:address|url|domain|server|host|portal|system|platform|service|provider|tool|client|version|drive|share|folder|site|login|sign-?in|sso|mfa|network|gateway|cluster|database|queue|vpn|endpoint|app|account|process|workflow|form|environment|tenant)\b|(?:mailbox|inbox|quota|storage|disk)\s+(?:is\s+)?(?:almost full|nearly full|full(?!\s+of\b)|exceeded|over (?:limit|quota))|(?:registration|enrollment|submission|applications?|nominations?|voting|proposals?|bids?|orders?|requests?|surveys?|forms?|timesheets?|payroll|expenses?|reimbursements?|claims?|benefits?|sign-?ups?|portal|access|migration|window)\s+(?:closes?|ends?|locks?|expires?)(?=\s*(?:$|[.,!?;:\n]|on\b|at\b|by\b|today\b|tomorrow\b|tonight\b|monday\b|tuesday\b|wednesday\b|thursday\b|friday\b|saturday\b|sunday\b|\d))|(?:submission|registration|enrollment|maintenance|application|voting|change|open|renewal|order|feedback)\s+window\s+(?:closes?|ends?)|(?:closes?|closed|closing|shut(?:s|ting)?\s+down|out\s+of\s+service)\b[^.!?\n]{0,36}\bfor\s+(?:repairs?|maintenance|upgrades?|renovations?|construction|service|inspection|testing|patching|work)\b|(?:password|passphrase|credential|token|certificate|cert|key|license|licence|subscription|membership|account|access|badge|permit|session|contract|trial|domain)s?\b[^.!?\n]{0,24}\b(?:has\s+expired|have\s+expired|is\s+expired|expired|expires?|lapsed?|lapses?|expiring|run\s+out|ran\s+out|been\s+(?:revoked|disabled|locked|suspended|deactivated|compromised))|(?:critical\s+(?:flaw|vulnerability|bug|patch|update)|zero[- ]day|actively exploited|being exploited|under active exploitation|exploitation\s+(?:is\s+)?(?:under\s?way|active|ongoing|confirmed)|security advisory|malware|ransomware|spyware|trojan|backdoor|data\s+breach|security\s+breach|unauthorized\s+access|phishing\s+(?:campaign|attack|alert|attempt)|credential\s+theft)|(?:is|are|becomes?|becoming|will\s+be(?:come)?|has\s+become)\s+(?:mandatory|required|compulsory|overdue|due|enforced)\b|(?:mandatory|compulsory)\s+(?:update|upgrade|patch|migration|training|review|change|reset|action|compliance|enrollment|registration|attestation|submission|policy)\b|goes away|stops working|shuts down|ends on\s+(?:\d{1,2}\s+[a-z]{3,9}|[a-z]{3,9}\s+\d{1,2}|\d{4}-\d{2}-\d{2})|end[- ]of[- ](?:life|support|service)|do not\s+(?:open|click|run|download|forward|share|use|ignore)|(?:last|final)\s+day\s+to|act on\s+(?:section|step|item|this|the)|rsvp\b|immediately\b|asap\b|see attached|attached (?:is|are|for|please)|deadline|no later than|cut-?off|expires?\s+(?:on|in|by|before|tomorrow|today|tonight|soon|next|this)|before\s+(?:monday|tuesday|wednesday|thursday|friday|saturday|sunday|end of|eod|cob|noon|midnight)|by\s+(?:monday|tuesday|wednesday|thursday|friday|saturday|sunday|eod|cob|end of|noon|midnight|\d{1,2}(?::\d{2})?\s*(?:am|pm)))\b/i;
const MSG_CTA_IMP_START_RE = /(?:^|[.!?\n]\s*(?:[-*\u2022]\s+|\d+[.)]\s+)?)(?:(?:update|upgrade|patch|rotate|reset|change|migrate|install|uninstall|remove|reinstall|enable|disable|turn\s+on|turn\s+off|switch\s+on|switch\s+off|submit|complete|verify|confirm|back\s?up|renew|register|enroll|re-?enroll|review|return|sign|approve|activate|deactivate|revoke|replace|delete|clear|run|download|apply|configure|set\s+up|fill\s+(?:in|out)|upload|export|reboot|restart|reconnect|re-?authenticate|opt\s+in|pick\s+up|drop\s+off|report|notify)\s+(?:your|all|any|the|this|these|version\s+\d|v\d|multi-?factor|two-?factor|2fa|mfa|sso|now|immediately)\b|patch\s+now\b|(?:opt\s+(?:in|out)\s+(?:to|of|by)|reconnect\s+to|(?:restart|reboot)\s+(?!is\b|was\b|of\b|needed\b|required\b|times?\b)[a-z]+|drop\s+off\s+[a-z]+|report\s+(?:suspicious|phishing|lost|stolen|issues?|problems?|outages?))\b)/i;
const MSG_DEADLINE_RE = /\b(?:(?:by|before|until|due|deadline|cut-?off|no later than|expires?\s+(?:on|by|before)|ends\s+on)\s+(?:the\s+)?(?:\d{4}-\d{2}-\d{2}|(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\.?\s+\d{1,2}(?:st|nd|rd|th)?(?:,?\s*\d{4})?|\d{1,2}(?:st|nd|rd|th)?\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*(?:,?\s*\d{4})?|\d{1,2}\/\d{1,2}(?:\/\d{2,4})?|\d{1,2}(?::\d{2})?\s*(?:am|pm)(?:\s+(?:on\s+)?(?:monday|tuesday|wednesday|thursday|friday|saturday|sunday))?|(?:next\s+|this\s+)?(?:monday|tuesday|wednesday|thursday|friday|saturday|sunday)(?:\s+\d{1,2}\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*)?|eod|cob|noon|midnight|end of (?:day|week|month|quarter|year)|tomorrow|today|tonight|\d{1,2}(?:st|nd|rd|th)\b)|expires?\s+(?:tomorrow|today|tonight|this week|next week)|within\s+\d+\s+(?:hour|hr|day|week|minute)s?|(?:last|final)\s+day\s+to|(?:registration|enrollment|submission|applications?)\s+(?:closes|ends)\s+(?:on\s+|at\s+)?(?:noon\s+)?(?:monday|tuesday|wednesday|thursday|friday|saturday|sunday|\d{1,2}\s+[a-z]{3,9}|[a-z]{3,9}\s+\d{1,2}))\b/i;

function emlFindCtaRaw(text) {
  const s = String(text || '');
  if (!s) return null;
  const gRe = new RegExp(MSG_CTA_RE.source, 'gi');
  let m;
  let guard = 0;
  while ((m = gRe.exec(s)) !== null && guard++ < 40) {
    if (MSG_CTA_NEGATABLE_RE.test(m[0])) {
      let cStart = Math.max(0, m.index - 60);
      for (let i = m.index - 1; i >= cStart; i--) {
        const ch = s[i];
        if (ch === '.' || ch === '!' || ch === '?' || ch === '\n' || ch === ';' || ch === ':' || ch === ',' || ch === '(' || ch === '/' || ch === '\u2014' || ch === '\u2013') { cStart = i + 1; break; }
      }
      const prefix = s.slice(cStart, m.index).split(/\b(?:and|but|so|yet|however|though|because|while|since)\b|\s+-\s+/i).pop();
      if (MSG_CTA_NEGATION_RE.test(prefix)) continue;
    }
    return m;
  }
  const imp = MSG_CTA_IMP_START_RE.exec(s);
  if (imp) {
    const raw = imp[0];
    const leadTrim = raw.replace(/^(?:[.!?\n]\s*(?:[-*\u2022]\s+|\d+[.)]\s+)?)/, '');
    const off = raw.length - leadTrim.length;
    const res = [leadTrim];
    res.index = imp.index + off;
    res.input = s;
    return res;
  }
  return null;
}

function emlFindCta(text) {
  const s0 = String(text || '');
  if (!s0) return null;
  const direct = emlFindCtaRaw(s0);
  if (direct) return direct;
  if (s0.indexOf('\n') < 0) return null;
  let flat = '';
  const map = [];
  let i = 0;
  while (i < s0.length) {
    if (s0[i] === '\n') {
      map.push(i);
      flat += ' ';
      i++;
      while (i < s0.length && (s0[i] === ' ' || s0[i] === '\t' || s0[i] === '>')) i++;
    } else {
      map.push(i);
      flat += s0[i];
      i++;
    }
  }
  map.push(s0.length);
  const m = emlFindCtaRaw(flat);
  if (!m) return null;
  const origStart = map[m.index];
  const origEnd = map[m.index + m[0].length];
  const mapped = [s0.slice(origStart, origEnd)];
  mapped.index = origStart;
  mapped.input = s0;
  return mapped;
}

function emlClean(s, maxLen) {
  return String(s == null ? '' : s)
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen || 400);
}

function emlNormalizeForSignal(s) {
  return String(s == null ? '' : s)
    .replace(/[\u200b-\u200d\u00ad\ufeff]/g, '')
    .replace(/\u00a0/g, ' ');
}

function emlStripBoilerplateSpans(text) {
  let s = emlNormalizeForSignal(text).replace(/\r\n?/g, '\n');
  if (!s.trim()) return '';
  const MARK = '\n\u0001BP\u0001';
  const hasLegalAnchor = /\b(?:confidentiality\s+notice|intended\s+(?:solely\s+|only\s+|exclusively\s+)?for\s+(?:the\s+)?(?:addressee|named\s+recipient|intended\s+recipient)|intended\s+recipient|addressee|received\s+this\s+(?:e-?mail|message|communication)(?:\s+or\s+any\s+attachments?)?\s+in\s+error)\b/i.test(s);
  const strip = re => { s = s.replace(re, MARK); };
  strip(/\b(?:confidentiality\s+notice|disclaimer)\s*:\s*/gi);
  strip(/\bthis\s+(?:e-?mail|message|communication)(?:\s+and\s+any\s+(?:files|attachments?|documents?))?\s+(?:is|are)\s+(?:(?:legally\s+)?privileged(?:\s+and\s+confidential)?|confidential(?:\s+and\s+(?:legally\s+)?privileged)?)(?:\s+and\s+intended\s+(?:solely|only|exclusively)\s+for\s+(?:the\s+)?(?:addressee|named\s+recipient|intended\s+recipient)s?)?\.?/gi);
  strip(/\bthis\s+(?:e-?mail|message|communication)(?:\s+and\s+any\s+(?:files|attachments?|documents?))?\s+(?:is|are)\s+intended\s+(?:solely|only|exclusively)\s+for\s+(?:the\s+)?(?:addressee|named\s+recipient|intended\s+recipient)s?\.?/gi);
  strip(/\bif\s+you\s+(?:are\s+not\s+the\s+intended\s+recipient|have\s+received\s+this\s+(?:e-?mail|message|communication)(?:\s+or\s+any\s+attachments?)?\s+in\s+error)\s*,?/gi);
  if (hasLegalAnchor) {
    strip(/\b(?:you\s+(?:must|may|should)\s+not|do\s+not)\s+(?:copy|forward|disclose|distribute|use|print|read|disseminate)(?:(?:,\s*|\s+or\s+)(?:copy|forward|disclose|distribute|use|print|read|disseminate))*\s+(?:it|this\s+(?:e-?mail|message|communication)|any\s+(?:part\s+of\s+it|attachments?))(?:\s+(?:to\s+anyone|in\s+any\s+way))?\.?/gi);
    strip(/(?:\bplease\s+)?(?:\b(?:immediately|promptly)\s+)?\b(?:notify|contact|inform|alert|reply\s+to)\s+the\s+sender(?:\s+(?:by\s+(?:e-?mail|reply\s+e-?mail|return\s+e-?mail)|immediately|at\s+once|promptly))?\.?/gi);
    strip(/(?:\band\s+)?(?:\bthen\s+)?(?:\bpermanently\s+)?(?:\bimmediately\s+)?\b(?:delete|destroy|remove|erase)\s+(?:it|this\s+(?:e-?mail|message|communication)|the\s+original(?:\s+(?:message|e-?mail|communication))?|all\s+copies(?:\s+of\s+(?:it|this\s+(?:e-?mail|message|communication)))?)(?:\s+from\s+your\s+(?:system|computer|mailbox|inbox))?(?:\s+(?:immediately|at\s+once))?\.?/gi);
  }
  strip(/\b(?:caution|warning)\s*:?\s*(?:this\s+(?:e-?mail|message)\s+)?(?:originated(?:\s+from)?\s+outside(?:\s+of)?\s+(?:the\s+|our\s+)?(?:organization|org|company|network|university|institution)|is\s+(?:an\s+)?external(?:\s+(?:e-?mail|message))?|external\s+e-?mail)[.!:]?/gi);
  strip(/(?:\bexternal\s+e-?mail\s*:\s*)?\bdo\s+not\s+(?:click(?:\s+on)?\s+(?:any\s+)?links?(?:\s+or\s+open\s+(?:any\s+)?attachments?)?|open\s+(?:any\s+)?attachments?(?:\s+or\s+click(?:\s+on)?\s+(?:any\s+)?links?)?)\s+unless\s+you\s+(?:recognize|recognise|trust|know)\s+the\s+sender(?:\s+and\s+(?:know|are\s+sure)(?:\s+that)?\s+the\s+content\s+is\s+safe)?\.?/gi);
  if (/\b(?:unsubscribe|opt\s*out|view\s+(?:this\s+(?:e-?mail|message)\s+)?in\s+(?:your\s+|a\s+)?browser)\b/i.test(s)) {
    s = s.replace(/(^|[|\u2022\u00b7]|\bor\b)([ \t]*)(?:update|edit|change)\s+(?:your\s+)?(?:e-?mail\s+)?(?:subscriptions?|preferences?|notifications?)(?:\s+(?:settings?|preferences?))?(?=[ \t]*(?:$|[|\u2022\u00b7]|\.\s*$|or\s+(?:unsubscribe|opt\s*out)\b))/gim, (m0, pre) => pre + MARK);
  }
  strip(/\b(?:click\s+here\s+to\s+|to\s+)?(?:unsubscribe|opt\s*out)(?:\s+from\s+(?:this|these|our|future)\s+(?:mailing\s+)?(?:lists?|newsletters?|digests?|groups?|e-?mails?|messages?|mailings?))?(?:\s*,?\s*(?:click\s+here|visit\s+(?:the\s+|your\s+|our\s+)?(?:[a-z]+\s+){0,2}(?:page|settings|portal|link|site)|use\s+(?:the\s+)?(?:link(?:\s+in\s+(?:your\s+)?(?:[a-z]+\s+){0,2}settings)?|(?:[a-z]+\s+){0,2}(?:page|link|settings))|reply\s+with\s+unsubscribe))?\.?/gi);
  strip(/\bmanage\s+(?:your\s+)?(?:e-?mail\s+)?(?:subscriptions?|preferences?|notification\s+settings?)(?:\s+(?:at|on|in|via)\s+(?:the\s+|your\s+|our\s+)?(?:[a-z]+\s+){0,2}(?:page|settings|portal|link|site))?\.?/gi);
  strip(/\bview\s+(?:this\s+(?:e-?mail|message)\s+)?(?:in\s+(?:your\s+|a\s+)?browser|online)\b\.?/gi);
  strip(/\byou\s+are\s+receiving\s+this\s+(?:e-?mail|message)\s+because\b/gi);
  strip(/(?:\bplease\s+)?\bdo\s+not\s+reply\s+to\s+this\s+(?:automated\s+)?(?:e-?mail|message)(?:\s+(?:as\s+)?(?:this\s+(?:mailbox|inbox|address)\s+is\s+(?:not\s+monitored|unmonitored)|replies\s+are\s+not\s+monitored))?\.?/gi);
  const rawLines = s.split('\n');
  const kept = [];
  for (const rawLn of rawLines) {
    let ln = rawLn;
    const afterBp = ln.indexOf('\u0001BP\u0001') === 0;
    if (afterBp) {
      ln = ln.replace(/\u0001BP\u0001/g, '');
      ln = ln.replace(/^[\s.,;:|—–\-()[\]]+/, '').replace(/^and\s+/i, '');
    } else {
      ln = ln.replace(/\u0001BP\u0001/g, '');
    }
    ln = ln.replace(/[\s]+/g, ' ').trim();
    if (!ln || !/[a-z0-9]/i.test(ln)) continue;
    kept.push(ln);
  }
  return kept.join('\n');
}

function emlTextToByteString(text) {
  const bytes = new TextEncoder().encode(String(text || ''));
  let out = '';
  for (let i = 0; i < bytes.length; i += 8192) out += String.fromCharCode.apply(null, bytes.subarray(i, Math.min(bytes.length, i + 8192)));
  return out;
}

function emlByteStringToBytes(s) {
  const u = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) u[i] = s.charCodeAt(i) & 255;
  return u;
}

function emlDecodeBytes(bytes, charset) {
  const cs = String(charset || '').trim().toLowerCase().replace(/^["']+|["']+$/g, '');
  const tryDec = (label, fatal) => { try { return new TextDecoder(label, { fatal }).decode(bytes); } catch { return null; } };
  if (cs && cs !== 'us-ascii' && cs !== 'ascii') {
    const r = tryDec(cs, false);
    if (r !== null) return r;
  }
  const strict = tryDec('utf-8', true);
  if (strict !== null) return strict;
  const w = tryDec('windows-1252', false);
  if (w !== null) return w;
  const lenient = tryDec('utf-8', false);
  return lenient === null ? '' : lenient;
}

function emlIsHex(ch) {
  return ch !== undefined && ((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F'));
}

function emlDecodeQuotedPrintable(s) {
  const out = [];
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 61) {
      const a = s[i + 1];
      const b = s[i + 2];
      if (a === '\r' && b === '\n') { i += 2; continue; }
      if (a === '\n') { i += 1; continue; }
      if (emlIsHex(a) && emlIsHex(b)) { out.push(parseInt(a + b, 16)); i += 2; continue; }
      out.push(61);
      continue;
    }
    out.push(c & 255);
  }
  return Uint8Array.from(out);
}

function emlDecodeBase64(s) {
  let clean = String(s || '').replace(/[^A-Za-z0-9+/]/g, '');
  if (clean.length % 4 === 1) clean = clean.slice(0, -1);
  while (clean.length % 4) clean += '=';
  try { return emlByteStringToBytes(atob(clean)); } catch { return new Uint8Array(0); }
}

function emlDecodePercentBytes(s) {
  const out = [];
  for (let i = 0; i < s.length; i++) {
    if (s[i] === '%' && emlIsHex(s[i + 1]) && emlIsHex(s[i + 2])) {
      out.push(parseInt(s.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      out.push(s.charCodeAt(i) & 255);
    }
  }
  return Uint8Array.from(out);
}

function emlDecodeRfc2231Value(rawVal) {
  const s = String(rawVal || '').trim().replace(/^["']|["']$/g, '');
  const q1 = s.indexOf("'");
  const q2 = q1 >= 0 ? s.indexOf("'", q1 + 1) : -1;
  if (q1 >= 0 && q2 > q1) {
    const charset = s.slice(0, q1).trim();
    const encoded = s.slice(q2 + 1);
    return emlDecodeBytes(emlDecodePercentBytes(encoded), charset);
  }
  return emlDecodeBytes(emlDecodePercentBytes(s), 'utf-8');
}

function emlRawHeaderParam(v, low, key) {
  let from = 0;
  for (let guard = 0; guard < 24; guard++) {
    const at = low.indexOf(key, from);
    if (at < 0) return '';
    const prev = at === 0 ? ';' : low[at - 1];
    if (prev === ';' || prev === ' ' || prev === '\t') {
      let i = at + key.length;
      while (i < v.length && (v[i] === ' ' || v[i] === '\t')) i++;
      if (v[i] === '"') {
        const e = v.indexOf('"', i + 1);
        return v.slice(i + 1, e < 0 ? v.length : e);
      }
      let e = i;
      while (e < v.length && v[e] !== ';' && v[e] !== '\r' && v[e] !== '\n') e++;
      return v.slice(i, e).trim();
    }
    from = at + key.length;
  }
  return '';
}

function emlHeaderParam(value, name) {
  const v = String(value || '');
  const low = v.toLowerCase();
  const base = String(name).toLowerCase();
  const direct = emlRawHeaderParam(v, low, base + '=');
  if (direct) return direct;
  const star = emlRawHeaderParam(v, low, base + '*=');
  if (star) return emlDecodeRfc2231Value(star);
  let joined = '';
  let anyEncoded = false;
  let charset = '';
  for (let idx = 0; idx < 12; idx++) {
    const encPart = emlRawHeaderParam(v, low, base + '*' + idx + '*=');
    const plainPart = encPart ? '' : emlRawHeaderParam(v, low, base + '*' + idx + '=');
    if (!encPart && !plainPart) break;
    if (encPart) {
      anyEncoded = true;
      let seg = encPart;
      if (idx === 0) {
        const q1 = seg.indexOf("'");
        const q2 = q1 >= 0 ? seg.indexOf("'", q1 + 1) : -1;
        if (q1 >= 0 && q2 > q1) { charset = seg.slice(0, q1).trim(); seg = seg.slice(q2 + 1); }
      }
      joined += seg;
    } else {
      joined += plainPart;
    }
  }
  if (joined) return anyEncoded ? emlDecodeBytes(emlDecodePercentBytes(joined), charset || 'utf-8') : joined;
  return '';
}

function emlDecodeEncodedWords(s) {
  const src = String(s || '').slice(0, 2000);
  if (src.indexOf('=?') < 0) return src;
  let out = '';
  let i = 0;
  let prevEncoded = false;
  while (i < src.length) {
    const st = src.indexOf('=?', i);
    if (st < 0) { out += src.slice(i); break; }
    const q1 = src.indexOf('?', st + 2);
    const q2 = q1 < 0 ? -1 : src.indexOf('?', q1 + 1);
    const end = q2 < 0 ? -1 : src.indexOf('?=', q2 + 1);
    if (q1 < 0 || q2 < 0 || end < 0 || q2 - q1 !== 2) {
      out += src.slice(i, st + 2);
      i = st + 2;
      prevEncoded = false;
      continue;
    }
    const gap = src.slice(i, st);
    if (!(prevEncoded && gap.trim() === '')) out += gap;
    const charset = src.slice(st + 2, q1);
    const enc = src[q1 + 1].toLowerCase();
    const payload = src.slice(q2 + 1, end);
    let bytes = null;
    if (enc === 'b') bytes = emlDecodeBase64(payload);
    else if (enc === 'q') bytes = emlDecodeQuotedPrintable(payload.replace(/_/g, ' '));
    if (bytes) out += emlDecodeBytes(bytes, charset.split('*')[0]);
    else out += src.slice(st, end + 2);
    i = end + 2;
    prevEncoded = true;
  }
  return out;
}

function emlParseHeaders(headByteStr) {
  const text = emlDecodeBytes(emlByteStringToBytes(headByteStr), '');
  const hdrs = {};
  let lastKey = '';
  for (const ln of text.split(/\r?\n/)) {
    if (/^\s+/.test(ln) && lastKey) {
      if (hdrs[lastKey].length < 4000) hdrs[lastKey] = (hdrs[lastKey] + ' ' + ln.trim()).trim();
      continue;
    }
    const idx = ln.indexOf(':');
    if (idx > 0) {
      lastKey = ln.slice(0, idx).trim().toLowerCase();
      hdrs[lastKey] = ln.slice(idx + 1).trim().slice(0, 4000);
    }
  }
  return { hdrs, text };
}

function emlSplitEntity(byteStr) {
  if (/^\r?\n/.test(byteStr)) return { hdrs: {}, headText: '', body: byteStr.replace(/^\r?\n/, '') };
  const m = /\r?\n\r?\n/.exec(byteStr);
  const headBytes = m ? byteStr.slice(0, m.index) : byteStr;
  const body = m ? byteStr.slice(m.index + m[0].length) : '';
  const ph = emlParseHeaders(headBytes);
  return { hdrs: ph.hdrs, headText: ph.text, body };
}

function emlSplitMultipart(body, boundary) {
  const delim = '--' + boundary;
  const parts = [];
  let pos = 0;
  let partStart = -1;
  let closed = false;
  const n = body.length;
  while (pos <= n) {
    const nl = body.indexOf('\n', pos);
    const lineEnd = nl < 0 ? n : nl;
    let line = body.slice(pos, lineEnd);
    if (line.endsWith('\r')) line = line.slice(0, -1);
    if (line.startsWith(delim)) {
      const rest = line.slice(delim.length);
      const isEnd = rest.startsWith('--') && /^[ \t]*$/.test(rest.slice(2));
      const isSep = /^[ \t]*$/.test(rest);
      if (isEnd || isSep) {
        if (partStart >= 0) {
          let segEnd = pos;
          if (segEnd > partStart && body[segEnd - 1] === '\n') segEnd--;
          if (segEnd > partStart && body[segEnd - 1] === '\r') segEnd--;
          parts.push(body.slice(partStart, segEnd));
          if (parts.length >= EML_MAX_PARTS + 4) { closed = true; break; }
        }
        if (isEnd) { closed = true; break; }
        partStart = nl < 0 ? n : nl + 1;
      }
    }
    if (nl < 0) break;
    pos = nl + 1;
  }
  if (partStart >= 0 && !closed && partStart < n) parts.push(body.slice(partStart));
  return parts;
}

function emlWalkEntity(hdrs, body, depth, ctx) {
  if (ctx.parts >= EML_MAX_PARTS) { ctx.truncated = true; return; }
  ctx.parts++;
  const ct = String(hdrs['content-type'] || 'text/plain');
  const type = ct.split(';')[0].trim().toLowerCase() || 'text/plain';
  const cte = String(hdrs['content-transfer-encoding'] || '').trim().toLowerCase();
  const disp = String(hdrs['content-disposition'] || '');
  const dispKind = disp.split(';')[0].trim().toLowerCase();
  const rawFilename = emlHeaderParam(disp, 'filename') || emlHeaderParam(ct, 'name');
  const filename = rawFilename ? emlDecodeEncodedWords(rawFilename) : '';
  if (type.startsWith('multipart/')) {
    if (depth >= EML_MAX_DEPTH) { ctx.truncated = true; return; }
    const boundary = emlHeaderParam(ct, 'boundary');
    if (!boundary) { ctx.truncated = true; return; }
    const segs = emlSplitMultipart(body, boundary);
    let childParts = 0;
    for (let i = 0; i < segs.length && i < EML_MAX_PARTS + 2; i++) {
      childParts++;
      const ent = emlSplitEntity(segs[i]);
      emlWalkEntity(ent.hdrs, ent.body, depth + 1, ctx);
    }
    if (childParts === 0) ctx.truncated = true;
    if (segs.length > EML_MAX_PARTS + 2) ctx.truncated = true;
    return;
  }
  const isText = type === 'text/plain' || type === 'text/html';
  if (!isText || dispKind === 'attachment') {
    if (!isText && dispKind !== 'attachment' && type.startsWith('image/') && hdrs['content-id']) {
      ctx.inlineImages++;
      return;
    }
    ctx.attachmentCount++;
    if (ctx.attachments.length < 16) ctx.attachments.push({ filename: emlClean(filename || '(unnamed)', 120), contentType: emlClean(type, 60) });
    return;
  }
  let raw = body;
  if ((cte === 'quoted-printable' || cte === 'base64') && raw.length > EML_MAX_RAW_PART) { raw = raw.slice(0, EML_MAX_RAW_PART); ctx.truncated = true; }
  let bytes;
  if (cte === 'quoted-printable') bytes = emlDecodeQuotedPrintable(raw);
  else if (cte === 'base64') bytes = emlDecodeBase64(raw);
  else bytes = emlByteStringToBytes(raw);
  let text = emlDecodeBytes(bytes, emlHeaderParam(ct, 'charset'));
  ctx.scan.push(text);
  const room = EML_MAX_DECODED - ctx.decoded;
  if (text.length > room) { text = text.slice(0, Math.max(0, room)); ctx.truncated = true; }
  ctx.decoded += text.length;
  if (type === 'text/html') ctx.htmls.push(text);
  else ctx.texts.push(text);
}

const EML_HTML_ENTITIES = {
  nbsp: ' ', quot: '"', apos: "'", lt: '<', gt: '>', amp: '&',
  rsquo: '\u2019', lsquo: '\u2018', rdquo: '\u201d', ldquo: '\u201c',
  mdash: '\u2014', ndash: '\u2013', hellip: '\u2026', bull: '\u2022',
  middot: '\u00b7', copy: '\u00a9', reg: '\u00ae', trade: '\u2122',
  euro: '\u20ac', pound: '\u00a3', yen: '\u00a5', times: '\u00d7', minus: '\u2212',
  aacute: '\u00e1', agrave: '\u00e0', acirc: '\u00e2', auml: '\u00e4', atilde: '\u00e3', aring: '\u00e5', aelig: '\u00e6',
  ccedil: '\u00e7', eacute: '\u00e9', egrave: '\u00e8', ecirc: '\u00ea', euml: '\u00eb',
  iacute: '\u00ed', igrave: '\u00ec', icirc: '\u00ee', iuml: '\u00ef', ntilde: '\u00f1',
  oacute: '\u00f3', ograve: '\u00f2', ocirc: '\u00f4', ouml: '\u00f6', otilde: '\u00f5', oslash: '\u00f8',
  uacute: '\u00fa', ugrave: '\u00f9', ucirc: '\u00fb', uuml: '\u00fc', yacute: '\u00fd', yuml: '\u00ff', szlig: '\u00df',
  Aacute: '\u00c1', Agrave: '\u00c0', Acirc: '\u00c2', Auml: '\u00c4', Atilde: '\u00c3', Aring: '\u00c5', AElig: '\u00c6',
  Ccedil: '\u00c7', Eacute: '\u00c9', Egrave: '\u00c8', Ecirc: '\u00ca', Euml: '\u00cb',
  Iacute: '\u00cd', Igrave: '\u00cc', Icirc: '\u00ce', Iuml: '\u00cf', Ntilde: '\u00d1',
  Oacute: '\u00d3', Ograve: '\u00d2', Ocirc: '\u00d4', Ouml: '\u00d6', Otilde: '\u00d5', Oslash: '\u00d8',
  Uacute: '\u00da', Ugrave: '\u00d9', Ucirc: '\u00db', Uuml: '\u00dc', Yacute: '\u00dd'
};

function emlDecodeHtmlEntities(s) {
  return String(s || '')
    .replace(/&#(\d{1,7});/g, (_, d) => { const n = parseInt(d, 10); return n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : ''; })
    .replace(/&#x([0-9a-f]{1,6});/gi, (_, h) => { const n = parseInt(h, 16); return n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : ''; })
    .replace(/&([A-Za-z]{2,8});/g, (m, name) => {
      const exact = EML_HTML_ENTITIES[name];
      if (exact !== undefined) return exact;
      const low = EML_HTML_ENTITIES[name.toLowerCase()];
      return low !== undefined ? low : m;
    });
}

function emlExtractHtmlAttr(tagBody, attrName) {
  const low = tagBody.toLowerCase();
  const key = attrName.toLowerCase();
  let pos = 0;
  for (let g = 0; g < 16; g++) {
    const at = low.indexOf(key, pos);
    if (at < 0) return '';
    const prev = at === 0 ? ' ' : low[at - 1];
    if (prev !== ' ' && prev !== '\t' && prev !== '\n' && prev !== '\r') { pos = at + key.length; continue; }
    let i = at + key.length;
    while (i < tagBody.length && (tagBody[i] === ' ' || tagBody[i] === '\t')) i++;
    if (tagBody[i] !== '=') { pos = i; continue; }
    i++;
    while (i < tagBody.length && (tagBody[i] === ' ' || tagBody[i] === '\t')) i++;
    const q = tagBody[i];
    if (q === '"' || q === "'") {
      const end = tagBody.indexOf(q, i + 1);
      return tagBody.slice(i + 1, end < 0 ? tagBody.length : end);
    }
    let e = i;
    while (e < tagBody.length && !/[\s>]/.test(tagBody[e])) e++;
    return tagBody.slice(i, e);
  }
  return '';
}

function emlParseImageDims(tagAttrs) {
  const parsePx = raw => {
    const s = String(raw || '').trim().toLowerCase();
    if (!s) return null;
    const m = /^(\d+(?:\.\d+)?)(?:px)?$/.exec(s);
    if (!m) return null;
    return parseFloat(m[1]);
  };
  const parsePct = raw => {
    const s = String(raw || '').trim().toLowerCase();
    if (!s) return null;
    const m = /^(\d+(?:\.\d+)?)%$/.exec(s);
    if (!m) return null;
    return parseFloat(m[1]);
  };
  const rawW = emlExtractHtmlAttr(tagAttrs, 'width');
  const rawH = emlExtractHtmlAttr(tagAttrs, 'height');
  let w = parsePx(rawW);
  let h = parsePx(rawH);
  let pctW = parsePct(rawW);
  let pctH = parsePct(rawH);
  let maxW = null;
  let minW = null;
  let hidden = false;
  const st = emlExtractHtmlAttr(tagAttrs, 'style');
  if (st) {
    for (const decl of st.split(';')) {
      const col = decl.indexOf(':');
      if (col < 0) continue;
      const prop = decl.slice(0, col).trim().toLowerCase();
      const val = decl.slice(col + 1).trim().toLowerCase().replace(/\s*!important\s*$/, '');
      if (prop === 'display' && val === 'none') hidden = true;
      else if (prop === 'visibility' && val === 'hidden') hidden = true;
      else if (prop === 'width') {
        const n = parsePx(val);
        const p = parsePct(val);
        if (n !== null) { w = n; pctW = null; }
        else if (p !== null) { pctW = p; w = null; }
      } else if (prop === 'height') {
        const n = parsePx(val);
        const p = parsePct(val);
        if (n !== null) { h = n; pctH = null; }
        else if (p !== null) { pctH = p; h = null; }
      } else if (prop === 'max-width') {
        const n = parsePx(val);
        if (n !== null) maxW = n;
        else { const p = parsePct(val); if (p !== null && p >= 50) pctW = Math.max(pctW || 0, p); }
      } else if (prop === 'min-width') {
        const n = parsePx(val);
        if (n !== null) minW = n;
        else { const p = parsePct(val); if (p !== null && p >= 50) pctW = Math.max(pctW || 0, p); }
      }
    }
  }
  const isPixel = hidden || (w !== null && h !== null && w <= 1 && h <= 1) || w === 0 || h === 0;
  const isLarge = (w !== null && w >= 200) || (h !== null && h >= 200) || (maxW !== null && maxW >= 200) || (minW !== null && minW >= 200) || (pctW !== null && pctW >= 50) || (pctH !== null && pctH >= 50);
  const isSmall = !isPixel && !isLarge && ((w !== null && w < 200) || (h !== null && h < 200));
  return { isPixel, isLarge, isSmall, width: w, height: h };
}

function emlStyleHasBgImage(styleStr) {
  if (!styleStr) return false;
  for (const decl of styleStr.split(';')) {
    const col = decl.indexOf(':');
    if (col < 0) continue;
    const prop = decl.slice(0, col).trim().toLowerCase();
    const val = decl.slice(col + 1).trim().toLowerCase();
    if ((prop === 'background-image' || prop === 'background') && /url\s*\(/.test(val)) return true;
  }
  return false;
}

function emlHtmlToText(html, stats) {
  let s = String(html || '');
  s = stripNamedTagBlocks(s, 'script', { caseInsensitive: true });
  s = stripNamedTagBlocks(s, 'style', { caseInsensitive: true });
  s = stripNamedTagBlocks(s, 'head', { caseInsensitive: true });
  s = stripDelimitedBlocks(s, '<!--', '-->');
  const para = new Set(['p', 'div', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'table', 'ul', 'ol', 'blockquote', 'hr', 'section', 'article']);
  const line = new Set(['br', 'li', 'tr']);
  let out = '';
  let i = 0;
  while (i < s.length) {
    const lt = s.indexOf('<', i);
    if (lt < 0) { out += s.slice(i); break; }
    const gt = s.indexOf('>', lt + 1);
    if (gt < 0) { out += s.slice(i); break; }
    out += s.slice(i, lt);
    let j = lt + 1;
    const closing = s[j] === '/';
    if (closing) j++;
    let k = j;
    while (k < gt && k - j < 12 && /[A-Za-z0-9]/.test(s[k])) k++;
    const name = s.slice(j, k).toLowerCase();
    const attrs = closing ? '' : s.slice(k, gt);
    if (!closing && name === 'img') {
      const alt = emlDecodeHtmlEntities(emlExtractHtmlAttr(attrs, 'alt')).trim();
      const srcPath = emlExtractHtmlAttr(attrs, 'src').split(/[?#]/)[0];
      const dims = emlParseImageDims(attrs);
      const isLikelyLogo = !dims.isLarge && (
        /(?:^|[/_.-])(?:logo|crest|seal|emblem|brand|wordmark|masthead|icon|avatar|badge|favicon)(?:[._-]|$)/i.test(srcPath) ||
        /\b(?:logo|wordmark|crest|emblem|masthead|icon)\b/i.test(alt)
      );
      if (stats && !dims.isPixel) {
        stats.imageCount = (stats.imageCount || 0) + 1;
        if (!alt) stats.imgNoAltCount = (stats.imgNoAltCount || 0) + 1;
        else if (MSG_PLACEHOLDER_ALT_RE.test(alt)) stats.imgPlaceholderAltCount = (stats.imgPlaceholderAltCount || 0) + 1;
        else stats.imgDescriptiveAltCount = (stats.imgDescriptiveAltCount || 0) + 1;
        if (dims.isLarge) stats.largeImgCount = (stats.largeImgCount || 0) + 1;
        if (!dims.isLarge && !dims.isSmall && !isLikelyLogo) stats.unsizedNonLogoImgCount = (stats.unsizedNonLogoImgCount || 0) + 1;
        if (alt) stats.altTextChars = (stats.altTextChars || 0) + alt.length;
      }
      if (alt) out += ' ' + alt + ' ';
    } else if (!closing && name === 'input') {
      const tp = emlExtractHtmlAttr(attrs, 'type').trim().toLowerCase();
      if (tp === 'submit' || tp === 'button') {
        const val = emlDecodeHtmlEntities(emlExtractHtmlAttr(attrs, 'value')).trim();
        if (val) out += ' ' + val + ' ';
      }
    } else {
      if (!closing && stats && name && name !== 'script' && name !== 'style') {
        const bg = emlExtractHtmlAttr(attrs, 'background').trim();
        const st = emlExtractHtmlAttr(attrs, 'style');
        if (bg || emlStyleHasBgImage(st)) {
          stats.bgImageCount = (stats.bgImageCount || 0) + 1;
        }
      }
      if (para.has(name)) out += '\n\n';
      else if (line.has(name)) out += '\n';
      else if (name === 'td' || name === 'th') out += ' ';
    }
    i = gt + 1;
  }
  return emlDecodeHtmlEntities(out)
    .replace(/\r\n?/g, '\n')
    .replace(/[ \t\f\v\u00a0]+/g, ' ')
    .replace(/ ?\n ?/g, '\n')
    .trim();
}

function emlSplitLongChunk(text, maxLen) {
  const s = String(text || '').trim();
  if (!s) return [];
  if (s.length <= maxLen) return [s];
  const out = [];
  if (s.indexOf('\n') >= 0) {
    const lines = s.split('\n');
    let cur = '';
    for (const rawLn of lines) {
      const ln = rawLn.trim();
      if (!ln) continue;
      if (ln.length > maxLen) {
        if (cur) { out.push(cur); cur = ''; }
        for (const sub of emlSplitLongChunk(ln, maxLen)) out.push(sub);
        continue;
      }
      if (!cur) { cur = ln; continue; }
      if (cur.length + 1 + ln.length <= maxLen) { cur += '\n' + ln; }
      else { out.push(cur); cur = ln; }
    }
    if (cur) out.push(cur);
    return out;
  }
  let pos = 0;
  while (pos < s.length) {
    if (s.length - pos <= maxLen) { out.push(s.slice(pos).trim()); break; }
    let cut = s.lastIndexOf(' ', pos + maxLen);
    if (cut <= pos + Math.floor(maxLen * 0.5)) cut = pos + maxLen;
    const piece = s.slice(pos, cut).trim();
    if (piece) out.push(piece);
    pos = cut;
    while (pos < s.length && s[pos] === ' ') pos++;
  }
  return out.filter(Boolean);
}

function emlBuildParagraphs(fullText, subject) {
  const norm = String(fullText || '').replace(/\r\n?/g, '\n');
  const rawParas = norm.split(/\n[ \t]*\n/).map(p => p.trim()).filter(Boolean);
  const fwdMarkerRe = /^(?:-{2,}\s*forwarded message\s*-{2,}|begin forwarded message)/i;
  const origMarkerRe = /^(?:-{2,}\s*original message\s*-{2,}|_{5,}$|from:[^\n]{0,300}\n(?:sent|date):)/i;
  const wroteRe = /^on\b[\s\S]{0,280}\bwrote:\s*$/i;
  const footerRe = /(?:this (?:e-?mail|message|communication)[\s\S]{0,100}(?:confidential|privileged|intended (?:solely )?for)|if you (?:are not|have received)[\s\S]{0,140}(?:intended recipient|in error)|please (?:(?:immediately|promptly)\s+)?(?:notify|contact|reply to) the sender|caution:?\s*(?:this )?(?:e-?mail )?(?:originated|is external|external\s*e-?mail)|external\s+e-?mail:\s*do not|\bunsubscribe\b|(?:manage|update|edit|change) your (?:e-?mail )?(?:subscription|preference|notification)|view (?:this (?:e-?mail|message) )?(?:in (?:your |a )?browser|online)|you are receiving this (?:e-?mail|message) because|(?:please\s+)?do not reply to this (?:e-?mail|automated|message))/i;
  const fwdCueRe = /\b(?:fyi|fwd|fw|forwarding|forwarded|see below|below|passing along|heads up|for your (?:info|awareness|review|attention)|for the team)\b/i;
  let hasFwdMarker = false;
  let origMarkerIdx = -1;
  for (let i = 0; i < rawParas.length; i++) {
    const head = rawParas[i].slice(0, 400);
    if (fwdMarkerRe.test(head)) { hasFwdMarker = true; break; }
    if (origMarkerIdx < 0 && origMarkerRe.test(head)) origMarkerIdx = i;
  }
  let introWords = 0;
  let introText = '';
  if (origMarkerIdx > 0) {
    introText = rawParas.slice(0, origMarkerIdx).join(' ');
    introWords = introText.split(/\s+/).filter(Boolean).length;
  }
  const subjFwd = /^\s*(?:fwd?|fw)\s*:/i.test(String(subject || ''));
  const isForwarded = subjFwd || hasFwdMarker || (origMarkerIdx > 0 && introWords <= 60 && fwdCueRe.test(introText));
  const remCharsAfter = new Array(rawParas.length).fill(0);
  for (let i = rawParas.length - 2; i >= 0; i--) remCharsAfter[i] = remCharsAfter[i + 1] + rawParas[i + 1].length;

  let state = 'body';
  const paragraphs = [];
  let truncated = false;
  const pushWithZone = (chunkText, zone) => {
    const parts = emlSplitLongChunk(chunkText, EML_MAX_PARA_CHARS);
    for (let pi = 0; pi < parts.length; pi++) {
      if (paragraphs.length >= EML_MAX_PARAS) { truncated = true; return false; }
      const entry = { para: paragraphs.length + 1, zone, text: parts[pi] };
      if (pi > 0) entry._splitCont = true;
      paragraphs.push(entry);
    }
    return true;
  };
  for (let i = 0; i < rawParas.length; i++) {
    if (paragraphs.length >= EML_MAX_PARAS) { truncated = true; break; }
    const text = rawParas[i];
    const head = text.slice(0, 400);
    const lines = text.split('\n');
    let quotedLines = 0;
    for (const ln of lines) if (ln.charAt(0) === '>') quotedLines++;

    if (state === 'after-wrote') {
      if (quotedLines > 0) {
        if (!pushWithZone(text, 'quoted')) break;
        continue;
      }
      state = 'body';
    }

    if (state === 'body') {
      if (!isForwarded && origMarkerRe.test(head)) {
        state = 'quoted';
        if (!pushWithZone(text, 'quoted')) break;
        continue;
      }
      if (!isForwarded && wroteRe.test(head)) {
        state = 'after-wrote';
        if (!pushWithZone(text, 'quoted')) break;
        continue;
      }
      if (!isForwarded && lines.length > 0 && quotedLines >= Math.ceil(lines.length * 0.6)) {
        if (!pushWithZone(text, 'quoted')) break;
        continue;
      }
      const isDashSig = /^--\s*$/.test(lines[0]) || /^-- ?\n/.test(text);
      const nearEnd = (rawParas.length - 1 - i) <= 1 && remCharsAfter[i] <= 240;
      if (isDashSig && nearEnd) {
        state = 'footer';
        if (!pushWithZone(text, 'footer')) break;
        continue;
      }
      const nonBoiler = emlStripBoilerplateSpans(text);
      if (footerRe.test(text.slice(0, 1200)) && !nonBoiler) {
        if (!pushWithZone(text, 'footer')) break;
        continue;
      }
      if (lines.length > 1) {
        let anyFooterLine = false;
        let allFooterLines = true;
        const lineKinds = lines.map(ln => {
          const lnNonBoiler = emlStripBoilerplateSpans(ln);
          const isF = footerRe.test(ln.slice(0, 600)) && !lnNonBoiler;
          if (isF) anyFooterLine = true;
          else if (ln.trim()) allFooterLines = false;
          return isF ? 'footer' : 'body';
        });
        if (anyFooterLine && !allFooterLines) {
          let runKind = lineKinds[0];
          let runLines = [lines[0]];
          let ok = true;
          for (let li = 1; li < lines.length; li++) {
            if (lineKinds[li] === runKind) runLines.push(lines[li]);
            else {
              ok = pushWithZone(runLines.join('\n'), runKind);
              if (!ok) break;
              runKind = lineKinds[li];
              runLines = [lines[li]];
            }
          }
          if (!ok) break;
          if (runLines.length && !pushWithZone(runLines.join('\n'), runKind)) break;
          continue;
        }
      }
      if (!pushWithZone(text, 'body')) break;
    } else {
      if (!pushWithZone(text, state)) break;
    }
  }
  const totalParaCount = Math.max(rawParas.length, paragraphs.length);
  const bodyParaCount = paragraphs.filter(p => p.zone === 'body').length;
  return { paragraphs, totalParaCount, bodyParaCount, truncated, isForwarded, ignored: paragraphs.length - bodyParaCount };
}

function emlSnippet(text, idx, len) {
  return emlClean(text.slice(Math.max(0, idx - 60), idx + (len || 160)), 220);
}

function emlLooksNonEnglish(paragraphs) {
  const titleRe = /^[A-Z\u00C0-\u00D6\u00D8-\u00DE][a-z\u00DF-\u00F6\u00F8-\u024F]+$/;
  for (const p of paragraphs) {
    if (p.zone !== 'body') continue;
    const t = String(p.text || '');
    if (MSG_NON_LATIN_RE.test(t)) return true;
    const tokRe = /[A-Za-z\u00C0-\u024F]{2,}/g;
    const toks = [];
    let tm;
    let prevEnd = 0;
    while ((tm = tokRe.exec(t)) !== null) {
      const gap = t.slice(prevEnd, tm.index);
      const raw = tm[0];
      toks.push({
        raw,
        low: raw.toLowerCase(),
        isTitle: titleRe.test(raw),
        gap,
        sentStart: toks.length === 0 || /[.!?\n]/.test(gap)
      });
      prevEnd = tm.index + raw.length;
    }
    if (toks.length < 3) continue;
    const skipWord = new Array(toks.length).fill(false);
    const skipAcc = new Array(toks.length).fill(false);
    let i = 0;
    while (i < toks.length) {
      if (!toks[i].isTitle) { i++; continue; }
      let j = i + 1;
      let titleCount = 1;
      let hasConn = false;
      while (j < toks.length) {
        if (!/^[ \t-]+$/.test(toks[j].gap)) break;
        if (toks[j].isTitle) {
          titleCount++;
          j++;
          continue;
        }
        if (MSG_PROPER_CONN.has(toks[j].low) && j + 1 < toks.length && /^[ \t-]+$/.test(toks[j + 1].gap)) {
          if (toks[j + 1].isTitle) {
            hasConn = true;
            titleCount++;
            j += 2;
            continue;
          }
          if (MSG_PROPER_CONN.has(toks[j + 1].low) && j + 2 < toks.length && /^[ \t-]+$/.test(toks[j + 2].gap) && toks[j + 2].isTitle) {
            hasConn = true;
            titleCount++;
            j += 3;
            continue;
          }
        }
        break;
      }
      if (titleCount >= 2 && (!toks[i].sentStart || hasConn)) {
        for (let k = i; k < j; k++) { skipWord[k] = true; skipAcc[k] = true; }
      } else if (!toks[i].sentStart) {
        skipAcc[i] = true;
      }
      i = j;
    }
    let totalCountedWords = 0;
    let enHits = 0;
    let nonLoanAcc = 0;
    const langSets = MSG_LANG_WORDS.map(() => new Set());
    const langSubSets = MSG_LANG_WORDS.map(() => new Set());
    for (let k = 0; k < toks.length; k++) {
      if (skipWord[k]) continue;
      totalCountedWords++;
      const w = toks[k].low;
      if (MSG_EN_STOP.has(w)) { enHits++; continue; }
      for (let li = 0; li < MSG_LANG_WORDS.length; li++) {
        if (MSG_LANG_WORDS[li][1].has(w)) {
          langSets[li].add(w);
          if (!MSG_LANG_PARTICLES.has(w)) langSubSets[li].add(w);
        }
      }
      if (!skipAcc[k] && !MSG_EN_LOANWORDS.has(w)) {
        const am = w.match(MSG_ACCENTED_LATIN_RE);
        if (am) nonLoanAcc += am.length;
      }
    }
    if (totalCountedWords < 3) continue;
    const enRatio = enHits / totalCountedWords;
    for (let li = 0; li < MSG_LANG_WORDS.length; li++) {
      const hits = langSets[li].size;
      const sub = langSubSets[li].size;
      if (hits >= 2 && sub >= 1 && (enHits <= 1 || hits > enHits * 2) && (enRatio < 0.15 || (hits >= 3 && enHits <= 1))) return true;
      if (hits >= 1 && nonLoanAcc >= 1 && enHits === 0) return true;
    }
    if (nonLoanAcc >= 3 && enHits === 0 && totalCountedWords >= 4) return true;
  }
  return false;
}

function emlExtractSignals(paragraphs, bodyParaCount) {
  const ctas = [];
  const deadlines = [];
  const questions = [];
  const cves = [];
  const nonBodyCtas = [];
  const nonBodyDeadlines = [];
  const nonBodyCves = [];
  const seenCve = new Set();
  const seenNbCve = new Set();
  let ctaCount = 0;
  let deadlineCount = 0;
  let questionCount = 0;
  let nonBodyActionCount = 0;
  let bodyOrdinal = 0;
  for (let pi = 0; pi < paragraphs.length; pi++) {
    const p = paragraphs[pi];
    const rawNorm = emlNormalizeForSignal(p.text);
    const scanNorm = emlStripBoilerplateSpans(rawNorm);
    if (p.zone !== 'body') {
      let cmNb = scanNorm ? emlFindCta(scanNorm) : null;
      let cmNbFromSeam = false;
      let dmNb = scanNorm ? MSG_DEADLINE_RE.exec(scanNorm) : null;
      let seamNb = '';
      if (p._splitCont && pi > 0 && paragraphs[pi - 1].zone === p.zone) {
        seamNb = emlStripBoilerplateSpans(paragraphs[pi - 1].text.slice(-140) + ' ' + rawNorm.slice(0, 140).replace(/^>+\s*/, ''));
        if (!cmNb && seamNb) { cmNb = emlFindCta(seamNb); if (cmNb) cmNbFromSeam = true; }
        if (!dmNb && seamNb) dmNb = MSG_DEADLINE_RE.exec(seamNb);
      }
      if (cmNb) {
        const src = cmNbFromSeam ? seamNb : scanNorm;
        nonBodyActionCount++;
        if (nonBodyCtas.length < 6) nonBodyCtas.push({ para: p.para, zone: p.zone, snippet: emlSnippet(src, cmNb.index, 160) });
      }
      if (dmNb) {
        const src = (scanNorm && MSG_DEADLINE_RE.test(scanNorm)) ? scanNorm : seamNb;
        nonBodyActionCount++;
        if (nonBodyDeadlines.length < 6) nonBodyDeadlines.push({ para: p.para, zone: p.zone, snippet: emlSnippet(src, dmNb.index, 140) });
      }
      const cveSrcNb = seamNb ? (scanNorm + ' ' + seamNb) : scanNorm;
      if (cveSrcNb) {
        const cveReNb = /\bCVE-\d{4}-\d{4,7}\b/gi;
        let cvNb;
        let cvGuardNb = 0;
        while ((cvNb = cveReNb.exec(cveSrcNb)) !== null && cvGuardNb++ < 10) {
          const key = cvNb[0].toUpperCase();
          if (!seenNbCve.has(key) && nonBodyCves.length < 6) { seenNbCve.add(key); nonBodyCves.push({ id: key, para: p.para, zone: p.zone }); }
        }
      }
      continue;
    }
    bodyOrdinal++;
    const buried = p.para >= 3 || (bodyParaCount >= 3 && bodyOrdinal / bodyParaCount >= 0.4);
    const text = scanNorm;
    let cm = text ? emlFindCta(text) : null;
    let cmFromSeam = false;
    let dm = text ? MSG_DEADLINE_RE.exec(text) : null;
    let seamText = '';
    if (p._splitCont && pi > 0 && paragraphs[pi - 1].zone === 'body') {
      seamText = emlStripBoilerplateSpans(paragraphs[pi - 1].text.slice(-140) + ' ' + rawNorm.slice(0, 140));
      if (!cm && seamText) { cm = emlFindCta(seamText); if (cm) cmFromSeam = true; }
      if (!dm && seamText) dm = MSG_DEADLINE_RE.exec(seamText);
    }
    if (cm) {
      const srcForSnip = cmFromSeam ? seamText : text;
      ctaCount++;
      if (ctas.length < 12) ctas.push({ para: p.para, snippet: emlSnippet(srcForSnip, cm.index, 180), buried });
    }
    if (dm) {
      const srcForSnip = (text && MSG_DEADLINE_RE.test(text)) ? text : seamText;
      deadlineCount++;
      if (deadlines.length < 8) deadlines.push({ para: p.para, snippet: emlSnippet(srcForSnip, dm.index, 140), buried });
    }
    let q = text.indexOf('?');
    let guard = 0;
    while (q >= 0 && guard++ < 6) {
      let st = q;
      while (st > 0 && q - st < 300 && text[st - 1] !== '.' && text[st - 1] !== '!' && text[st - 1] !== '\n') st--;
      const seg = text.slice(st, q + 1);
      if (seg.indexOf('://') < 0 && seg.indexOf('=') < 0 && seg.trim().length > 3) {
        questionCount++;
        if (questions.length < 8) questions.push({ para: p.para, snippet: emlClean(seg, 200), buried });
      }
      q = text.indexOf('?', q + 1);
    }
    const cveRe = /\bCVE-\d{4}-\d{4,7}\b/gi;
    let cv;
    let cvGuard = 0;
    const cveSrc = seamText ? (text + ' ' + seamText) : text;
    while ((cv = cveRe.exec(cveSrc)) !== null && cvGuard++ < 20) {
      const key = cv[0].toUpperCase();
      if (!seenCve.has(key) && cves.length < 12) { seenCve.add(key); cves.push({ id: key, para: p.para }); }
    }
  }
  return { ctas, ctaCount, deadlines, deadlineCount, questions, questionCount, cves, nonBodyActionCount, nonBodyCtas, nonBodyDeadlines, nonBodyCves };
}

function emlSignalWeight(sg) {
  return (sg.ctaCount || 0) * 3 + (sg.deadlineCount || 0) * 3 + (sg.cves ? sg.cves.length : 0) * 3 + (sg.questionCount || 0) * 2 + (sg.nonBodyActionCount || 0);
}

function emlParseMessage(byteSrcIn) {
  let byteSrc = String(byteSrcIn || '');
  if (byteSrc.charCodeAt(0) === 0xef && byteSrc.charCodeAt(1) === 0xbb && byteSrc.charCodeAt(2) === 0xbf) byteSrc = byteSrc.slice(3);
  const ent = emlSplitEntity(byteSrc);
  const hdrs = ent.hdrs;
  const ctx = { parts: 0, texts: [], htmls: [], scan: [], attachments: [], attachmentCount: 0, inlineImages: 0, truncated: false, decoded: 0 };
  emlWalkEntity(hdrs, ent.body, 0, ctx);
  const plain = ctx.texts.join('\n\n');
  const htmlStats = { imageCount: 0, imgNoAltCount: 0, imgPlaceholderAltCount: 0, imgDescriptiveAltCount: 0, largeImgCount: 0, unsizedNonLogoImgCount: 0, altTextChars: 0, bgImageCount: 0 };
  const htmlText = ctx.htmls.length ? emlHtmlToText(ctx.htmls.join('\n\n'), htmlStats) : '';
  const subject = emlClean(emlDecodeEncodedWords(hdrs.subject || ''), 240) || '(no subject)';
  const from = emlClean(emlDecodeEncodedWords(hdrs.from || ''), 240);

  const plainTrim = plain.trim();
  const htmlStubRe = /(?:sent in html format|does not display html|does not support html|view (?:this|it) in (?:a |your )?browser|enable html)/i;
  let fullText = plain;
  let altText = htmlText;
  if (!plainTrim || (htmlText && (htmlStubRe.test(plainTrim) || (plainTrim.length < 80 && htmlText.length > plainTrim.length * 2)))) {
    fullText = htmlText || plain;
    altText = fullText === htmlText ? plain : htmlText;
  }
  let built = emlBuildParagraphs(fullText, subject);
  let signals = emlExtractSignals(built.paragraphs, built.bodyParaCount);
  let altPartHasUnreadSignals = false;
  let altNonEnglish = false;
  if (altText && altText.trim()) {
    const altBuilt = emlBuildParagraphs(altText, subject);
    const altSignals = emlExtractSignals(altBuilt.paragraphs, altBuilt.bodyParaCount);
    altNonEnglish = emlLooksNonEnglish(altBuilt.paragraphs);
    const mainW = emlSignalWeight(signals);
    const altW = emlSignalWeight(altSignals);
    if (altW > mainW && fullText === plain) {
      fullText = htmlText;
      altText = plain;
      built = altBuilt;
      signals = altSignals;
    } else if (altW > 0 && mainW === 0) {
      altPartHasUnreadSignals = true;
    }
  }

  const listId = emlClean(hdrs['list-id'] || '', 160);
  const listUnsub = emlClean(hdrs['list-unsubscribe'] || '', 160);
  const precedence = emlClean(hdrs.precedence || '', 40).toLowerCase();
  const isBroadcast = Boolean(listId || listUnsub || precedence === 'list' || precedence === 'bulk');
  const isReply = Boolean(hdrs['in-reply-to'] || hdrs.references || /^\s*re\s*:/i.test(subject));
  const nonEnglish = emlLooksNonEnglish(built.paragraphs) || altNonEnglish;
  const readableBodyChars = built.paragraphs.filter(p => p.zone === 'body').reduce((a, p) => a + p.text.length, 0);
  const proseBodyChars = Math.max(0, readableBodyChars - (fullText === htmlText ? (htmlStats.altTextChars || 0) : 0));
  const hasUnreadImages = Boolean(
    ctx.inlineImages > 0 ||
    ((htmlStats.imgNoAltCount > 0 || htmlStats.imgPlaceholderAltCount > 0 || htmlStats.largeImgCount > 0 || htmlStats.unsizedNonLogoImgCount > 0 || htmlStats.bgImageCount > 0) && proseBodyChars < 120) ||
    (htmlStats.imageCount > 0 && proseBodyChars < 30)
  );
  const bodyTruncated = Boolean(ctx.truncated || built.truncated);
  return {
    hdrs,
    headText: ent.headText,
    fullText,
    scanText: ctx.scan.join('\n\n'),
    subject,
    from,
    messageMeta: {
      subject,
      from,
      to: emlClean(emlDecodeEncodedWords(hdrs.to || ''), 300),
      date: emlClean(hdrs.date || '', 80),
      listId,
      hasListUnsubscribe: Boolean(listUnsub),
      precedence,
      autoSubmitted: emlClean(hdrs['auto-submitted'] || '', 40).toLowerCase(),
      isBroadcast,
      isReply,
      isForwarded: built.isForwarded,
      nonEnglish,
      hasUnreadImages,
      htmlImageCount: htmlStats.imageCount,
      altPartHasUnreadSignals,
      bodyTruncated,
      bodyParaCount: built.bodyParaCount,
      totalParaCount: built.totalParaCount,
      ignoredBoilerplateCount: built.ignored,
      attachments: ctx.attachments,
      attachmentCount: ctx.attachmentCount,
      inlineImageCount: ctx.inlineImages,
      paragraphs: built.paragraphs,
      signals,
      _altScanText: altText && altText.trim() ? altText : ''
    }
  };
}

function emlSlimMessageMeta(mm, large, triageItem) {
  if (!mm) return null;
  const base = { ...mm };
  delete base._altScanText;
  const stripMeta = p => ({ para: p.para, zone: p.zone, text: p.text });
  if (!large) {
    return { ...base, paragraphs: mm.paragraphs.map(stripMeta), paragraphsClipped: false, omittedParaCount: 0 };
  }
  const cited = new Set();
  const sg = mm.signals || {};
  for (const list of [sg.ctas, sg.deadlines, sg.questions, sg.cves, sg.nonBodyCtas, sg.nonBodyDeadlines, sg.nonBodyCves]) {
    if (Array.isArray(list)) for (const x of list) if (x && Number(x.para) > 0) cited.add(Number(x.para));
  }
  if (triageItem && Array.isArray(triageItem.workspaceMatches)) {
    for (const m of triageItem.workspaceMatches) if (m && Number(m.para) > 0) cited.add(Number(m.para));
  }
  const maxParas = 60;
  const maxChars = 400;
  const kept = [];
  let textShortened = false;
  for (let i = 0; i < mm.paragraphs.length; i++) {
    const p = mm.paragraphs[i];
    const isCited = cited.has(Number(p.para));
    if (i < maxParas || isCited) {
      const lim = isCited ? EML_MAX_PARA_CHARS : maxChars;
      const txt = p.text.length > lim ? p.text.slice(0, lim) : p.text;
      if (txt.length < p.text.length) textShortened = true;
      kept.push({ para: p.para, zone: p.zone, text: txt });
    }
  }
  const omittedParaCount = Math.max(0, mm.paragraphs.length - kept.length);
  const clipped = omittedParaCount > 0 || textShortened;
  return { ...base, paragraphs: kept, paragraphsClipped: clipped, omittedParaCount };
}

function msgNormHeader(h) {
  return String(h || '').replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '');
}

function msgNormValue(v) {
  return String(v || '').toLowerCase().replace(/[^a-z0-9._-]+/g, ' ').replace(/\s+/g, ' ').trim();
}

function msgTokenizeWords(text, maxWords = 20000) {
  const low = String(text || '').toLowerCase();
  const words = [];
  let i = 0;
  const n = low.length;
  let capped = false;
  while (i < n) {
    const c = low.charCodeAt(i);
    const isAlnum = (c >= 48 && c <= 57) || (c >= 97 && c <= 122);
    if (!isAlnum) { i++; continue; }
    let j = i;
    while (j < n) {
      const d = low.charCodeAt(j);
      if ((d >= 48 && d <= 57) || (d >= 97 && d <= 122) || d === 46 || d === 45 || d === 95) j++;
      else break;
    }
    let end = j;
    while (end > i && (low[end - 1] === '.' || low[end - 1] === '-' || low[end - 1] === '_')) end--;
    const tok = low.slice(i, end);
    if (tok && tok.length <= 64) {
      if (words.length >= maxWords) { capped = true; break; }
      words.push(tok);
    }
    i = j;
  }
  words._capped = capped;
  return words;
}

function msgCandidateTerms(text, wordsIn) {
  const words = wordsIn || msgTokenizeWords(text);
  const out = new Set();
  for (let k = 0; k < words.length; k++) {
    const w = words[k];
    if (w.length >= 2 && !/^\d+$/.test(w)) {
      if (w.length >= 4 || (!MSG_SHORT_STOP.has(w) && /[a-z]/.test(w))) {
        if (!MSG_TRIAGE_STOP.has(w)) out.add(w);
      }
      if (/[._-]/.test(w)) {
        for (const sub of w.split(/[._-]+/)) {
          if (sub.length >= 2 && !/^\d+$/.test(sub) && !MSG_TRIAGE_STOP.has(sub) && (sub.length >= 4 || !MSG_SHORT_STOP.has(sub))) {
            out.add(sub);
          }
        }
      }
    }
    if (k + 1 < words.length) {
      const w2 = words[k + 1];
      const sp2 = w + ' ' + w2;
      if (sp2.length >= 5) out.add(sp2);
      const join2 = w + w2;
      if (join2.length >= 6 && /[a-z]/.test(join2) && !/^\d+$/.test(w2) && !MSG_TRIAGE_STOP.has(join2)) out.add(join2);
    }
  }
  const acr = /\b[A-Z][A-Z0-9]{1,3}\b/g;
  let am;
  let g = 0;
  const src = String(text || '');
  while ((am = acr.exec(src)) !== null && g++ < 60) {
    const low = am[0].toLowerCase();
    if (MSG_TRIAGE_ACRONYMS.has(am[0]) || (/[0-9]/.test(am[0]) && /[A-Z]/.test(am[0])) || !MSG_SHORT_STOP.has(low)) {
      out.add(low);
    }
  }
  return out;
}

function msgIdTerms(text, includeEmails = true) {
  const src = String(text || '');
  const out = new Set();
  const cc = src.match(/\bCC-\d+\b/gi) || [];
  for (const x of cc.slice(0, 40)) out.add('id:' + x.toUpperCase());
  const assets = src.match(/\b(?!CC-|OFF-)[A-Z]{2,6}-\d{2,7}\b/gi) || [];
  for (const x of assets.slice(0, 60)) out.add('id:' + x.toUpperCase());
  const serials = src.match(/\b(?=[A-Z0-9]*[A-Z])(?=[A-Z0-9]*\d)[A-Z0-9]{6,24}\b/gi) || [];
  for (const x of serials.slice(0, 60)) out.add('id:' + x.toUpperCase());
  for (const x of (src.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []).slice(0, 40)) out.add('ip:' + x);
  if (includeEmails) for (const em of findEmails(src, 40)) out.add('em:' + em.toLowerCase());
  return out;
}

function emlSafeEncodeUriComponent(s) {
  const str = String(s || '');
  let clean = '';
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code >= 0xD800 && code <= 0xDBFF) {
      const next = i + 1 < str.length ? str.charCodeAt(i + 1) : 0;
      if (next >= 0xDC00 && next <= 0xDFFF) { clean += str[i] + str[i + 1]; i++; }
      else clean += '\uFFFD';
    } else if (code >= 0xDC00 && code <= 0xDFFF) {
      clean += '\uFFFD';
    } else {
      clean += str[i];
    }
  }
  try { return encodeURIComponent(clean); } catch { return clean.replace(/::/g, '%3A%3A'); }
}

function triageHandledKey(rel, hash) {
  const cleanRel = String(rel || '').replace(/\\/g, '/').slice(0, EML_HANDLED_REL_MAX);
  const cleanHash = String(hash || '').slice(0, 120);
  if (cleanRel.indexOf('::') >= 0 || cleanHash.indexOf('::') >= 0) {
    return 'enc::' + emlSafeEncodeUriComponent(cleanRel) + '::' + emlSafeEncodeUriComponent(cleanHash);
  }
  return cleanRel + '::' + cleanHash;
}

const DRAFT_CHECK_MAX_CHARS = 128 * 1024;
const REPLY_COVERAGE_MAX_POINTS = 30;
const DRAFT_AUDIENCE_GATE_RE = /\b(?:applies\s+to|only\s+applies\s+to|this\s+(?:applies|notice\s+applies|message\s+applies|affects|impacts)|(?:affected|impacted|target)\s+(?:users|teams|groups|systems|hosts|departments|owners|staff|faculty|students)|who\s+(?:is\s+affected|needs\s+to\s+act|this\s+affects)|if\s+you\s+(?:run|use|manage|own|administer|are|still|have\s+(?!(?:any\s+)?(?:questions?|concerns?|feedback|trouble|issues?|problems?|comments?|thoughts?)\b|a\s+(?:question|concern|moment|minute|second)\b))|all\s+[a-z0-9_-]{2,24}(?:\s+[a-z0-9_-]{2,24}){0,2}\s+(?:owners|admins|administrators|users|teams|managers|maintainers|operators|leads|staff)|action\s+required\s+(?:for|by|from)\b|no\s+action\s+(?:is\s+)?(?:required|needed)|for\s+(?:your\s+)?(?:info|information|awareness)\s+only|\bfyi\s+only\b|scope\s*:|audience\s*:|who\s+must\s+act\s*:)|(?:^|\n)\s*(?:attention|attn)\s*:?\s*[a-z0-9][^\n:]{1,64}:|(?:^|\n)\s*for\s+[a-z0-9][^\n:.!?]{1,64}\s+only\b|(?:^|\n)\s*(?:to|for)\s*:\s*[a-z0-9]|(?:^|\n)\s*[a-z0-9][a-z0-9/._ -]{1,48}\s+(?:users|owners|admins|administrators|managers|maintainers|operators|leads|staff|faculty|students|teams|holders|coordinators)\s*:/i;
const REPLY_ASK_RE = /\b(?:please|kindly)\s+[a-z]{3,}|\b(?:let\s+(?:me|us)\s+know|keep\s+(?:me|us)\s+posted|get\s+back\s+to\s+(?:me|us)|i\s+(?:still\s+|also\s+|really\s+)?need\b|we\s+(?:still\s+|also\s+)?need\b|(?:looking|waiting)\s+for\s+(?:your|the|an?|confirmation|approval|sign-?off|feedback|numbers?|figures?|counts?|totals?|updates?)|(?:would|we'd|i'd)\s+appreciate\s+(?:your|the|an?|if\s+you))|(?:^|[;:]\s+)(?:(?:could|would|can|will)\s+you\s+(?:please\s+|kindly\s+)?[a-z]{3,}|(?:send|share|provide|confirm|verify|forward|supply|submit|upload|attach|include|specify|clarify|outline|list|report|check|review|approve|update|complete|fill\s+out|tell|give|drop)\s+(?:me\b|us\b|over\b|along\b|back\b|the\b|your\b|our\b|a\b|an\b|any\b|all\b|each\b|these\b|those\b|this\b|that\b|updated\b|current\b|final\b|latest\b|revised\b|whether\b|if\b|what\b|when\b|where\b|who\b|which\b|how\b|[a-z0-9_-]+\s+(?:count|counts|number|numbers|figure|figures|total|totals|budget|status|list|report|file|sheet|table|plan|date|dates|window|schedule)))/i;
const REPLY_CONTENT_EXTRA_STOP = new Set(['please', 'thanks', 'thank', 'hello', 'hi', 'dear', 'regards', 'best', 'team', 'everyone', 'let', 'know', 'sure', 'need', 'needs', 'want', 'question', 'questions', 'email', 'message', 'attached', 'below', 'above', 'could', 'would', 'should', 'will', 'also', 'just', 'still', 'back', 'make', 'take', 'give', 'tell', 'send', 'confirm', 'check', 'review', 'reply', 'respond', 'share', 'provide']);

function msgModelToEntries(model) {
  if (!model) return { entries: [], entities: [] };
  if (Array.isArray(model)) return { entries: model, entities: [] };
  const files = Array.isArray(model.files) ? model.files : [];
  const entries = [];
  for (const fl of files) {
    if (!fl || fl.messageMeta) continue;
    const headers = Array.isArray(fl.headers) ? fl.headers : [];
    const totalRecs = Number(fl.recordCount) || 0;
    let rows = null;
    let truncated = Boolean(fl.truncated);
    if (Array.isArray(fl.rows)) {
      rows = fl.rows;
      truncated = Boolean(fl.truncated || (totalRecs > 0 && rows.length < totalRecs));
    } else if (fl.biData && Array.isArray(fl.biData.cols) && Array.isArray(fl.biData.rows) && fl.biData.rows.length > (Array.isArray(fl.records) ? fl.records.length : 0)) {
      const cols = fl.biData.cols;
      const cap = Math.min(fl.biData.rows.length, 20000);
      rows = new Array(cap);
      for (let i = 0; i < cap; i++) {
        const arr = fl.biData.rows[i];
        const fields = {};
        for (let ci = 0; ci < cols.length; ci++) fields[cols[ci]] = arr[ci + 1] ?? '';
        rows[i] = { line: arr[0] || (i + 1), fields };
      }
      truncated = Boolean(fl.biData.truncatedBi || fl.biData.rows.length > 20000 || (totalRecs > 0 && cap < totalRecs) || headers.length > cols.length);
    } else {
      rows = Array.isArray(fl.records) ? fl.records : [];
      truncated = Boolean(fl.truncated || (totalRecs > 0 && rows.length < totalRecs));
    }
    entries.push({ id: fl.id, rel: fl.rel, format: fl.format, hash: fl.hash, headers, fieldDims: fl.fieldDims, rows, truncated });
  }
  return { entries, entities: Array.isArray(model.entities) ? model.entities : [] };
}

function msgClassifyTableCols(headers, dims) {
  const d = dims || {};
  const normHdrs = headers.map(h => msgNormHeader(h));
  const hasStrictPersonCol = headers.some((h, idx) => MSG_STRICT_PERSON_COL_RE.test(normHdrs[idx]) || (d[h] === 'person' && !MSG_AMBIGUOUS_PERSON_COL_RE.test(normHdrs[idx]) && !/email|mail/i.test(normHdrs[idx])));
  const hasAmbiguousPersonCol = headers.some((h, idx) => d[h] === 'person' || MSG_AMBIGUOUS_PERSON_COL_RE.test(normHdrs[idx]));
  const hasStrictProductCol = normHdrs.some(nh => MSG_STRICT_PRODUCT_COL_RE.test(nh));
  const kinds = new Array(headers.length);
  for (let hi = 0; hi < headers.length; hi++) {
    const hd = headers[hi];
    const dm = d[hd];
    const nh = normHdrs[hi];
    let nameKind = '';
    if (nh === 'name') {
      if (hasStrictPersonCol && !hasStrictProductCol) { kinds[hi] = ''; continue; }
      if (hasStrictProductCol && !hasStrictPersonCol && !hasAmbiguousPersonCol) nameKind = 'term';
      else nameKind = 'partialTerm';
    }
    const isPersonCol = dm === 'person' || /^(?:full_?name|first_?name|last_?name|employee_?name|user_?name|person|owner|contact|email)$/i.test(nh);
    kinds[hi] = nameKind
      ? nameKind
      : isPersonCol ? 'email'
      : (dm === 'asset' || dm === 'cost_center' || /(?:^|_)(?:asset_tag|serial|serial_number)(?:$|_)/.test(nh)) ? 'id'
      : (MSG_PRODUCT_COL_RE.test(nh) && dm !== 'money' && dm !== 'status' && dm !== 'date') ? 'term'
      : '';
  }
  return { normHdrs, kinds };
}

function msgCanonTermKey(term) {
  return String(term || '').toLowerCase().replace(/[-\s]+/g, '').trim();
}

function msgBuildWorkspaceIndex(entries, extraEntities) {
  const list = Array.isArray(entries) ? entries : [];
  const exactIdx = new Map();
  const partialIdx = new Map();
  const partialPhraseIdx = new Map();
  const phraseIdx = new Map();
  const termRowCounts = new Map();
  const knownIdPrefixes = new Set();
  let exactSize = 0;
  let partialSize = 0;
  let partialPhraseSize = 0;
  let phraseSize = 0;
  let indexCapped = false;
  let hasTruncatedTable = false;
  let tabularFileCount = 0;
  const MAX_DISTINCT_PER_COL = 20000;
  const MAX_EXACT_KEYS = 120000;
  const MAX_PARTIAL_KEYS = 120000;
  const MAX_PARTIAL_PHRASES = 120000;
  const MAX_PHRASE_ENTRIES = 60000;
  const bumpRowCount = (key, fileRel, col, capped, delta) => {
    const k = key + '\x00' + fileRel + '\x00' + col;
    const prev = termRowCounts.get(k);
    if (prev) {
      prev.count += delta;
      if (capped) prev.capped = true;
    } else if (termRowCounts.size < MAX_EXACT_KEYS) {
      termRowCounts.set(k, { count: delta, capped: Boolean(capped) });
    }
  };
  const addExact = (key, rec) => {
    if (key.startsWith('id:')) {
      const pm = /^id:([A-Z]{2,6})-\d+$/.exec(key);
      if (pm) knownIdPrefixes.add(pm[1]);
    }
    let arr = exactIdx.get(key);
    if (!arr) {
      if (exactSize >= MAX_EXACT_KEYS) { indexCapped = true; return; }
      arr = [];
      exactIdx.set(key, arr);
      exactSize++;
    }
    if (arr.length < 2) arr.push(rec);
  };
  const addPartial = (key, rec) => {
    let arr = partialIdx.get(key);
    if (!arr) {
      if (partialSize >= MAX_PARTIAL_KEYS) { indexCapped = true; return; }
      arr = [];
      partialIdx.set(key, arr);
      partialSize++;
    }
    if (arr.length < 2) arr.push(rec);
  };
  const addPartialPhrase = (key, rec) => {
    let arr = partialPhraseIdx.get(key);
    if (!arr) {
      if (partialPhraseSize >= MAX_PARTIAL_PHRASES) { indexCapped = true; return; }
      arr = [];
      partialPhraseIdx.set(key, arr);
      partialPhraseSize++;
    }
    if (arr.length < 2) arr.push(rec);
  };
  const addPhrase = (wordsArr, rec) => {
    if (wordsArr.length < 2) return;
    const pKey = wordsArr[0] + ' ' + wordsArr[1];
    let arr = phraseIdx.get(pKey);
    if (!arr) {
      if (phraseSize >= MAX_PHRASE_ENTRIES) { indexCapped = true; return; }
      arr = [];
      phraseIdx.set(pKey, arr);
    }
    if (arr.length >= 512) { indexCapped = true; return; }
    const sig = wordsArr.join(' ');
    if (arr.some(x => x.sig === sig)) return;
    if (phraseSize >= MAX_PHRASE_ENTRIES) { indexCapped = true; return; }
    arr.push({ words: wordsArr, sig, rec });
    phraseSize++;
  };
  const indexPartialPairs = (parts, rec, allowExactTwoWord) => {
    for (let pi = 0; pi + 1 < parts.length; pi++) {
      if (!allowExactTwoWord && parts.length === 2) continue;
      const w1 = parts[pi];
      const w2 = parts[pi + 1];
      if (w1.length < 2 || w2.length < 2 || /^\d+$/.test(w1) || /^\d+$/.test(w2)) continue;
      if (!/[a-z]/.test(w1) || !/[a-z]/.test(w2)) continue;
      if (MSG_SHORT_STOP.has(w1) || MSG_SHORT_STOP.has(w2)) continue;
      const pair = w1 + ' ' + w2;
      if (pair.length >= 6) addPartialPhrase(pair, { ...rec, matchedWord: pair });
    }
  };
  const trackCounts = Array.isArray(extraEntities);
  for (const e of list) {
    if (!e || e.messageMeta || !Array.isArray(e.rows) || !Array.isArray(e.headers)) continue;
    tabularFileCount++;
    if (e.truncated) hasTruncatedTable = true;
    const dims = e.fieldDims || {};
    const { kinds } = msgClassifyTableCols(e.headers, dims);
    for (let hi = 0; hi < e.headers.length; hi++) {
      const hd = e.headers[hi];
      const kind = kinds[hi];
      if (!kind) continue;
      const seen = new Set();
      const rawKeyMap = trackCounts ? new Map() : null;
      const maxRows = Math.min(e.rows.length, 100000);
      const rowCapped = Boolean(e.truncated || e.rows.length > maxRows);
      if (rowCapped) hasTruncatedTable = true;
      if (e.rows.length > maxRows) indexCapped = true;
      for (let ri = 0; ri < maxRows; ri++) {
        const r = e.rows[ri];
        const raw = String((r.fields && r.fields[hd]) ?? '').trim();
        if (!raw || raw.length > 200) continue;
        if (seen.has(raw)) {
          if (trackCounts) {
            const keys = rawKeyMap.get(raw);
            if (keys) for (const k of keys) bumpRowCount(k, e.rel, hd, rowCapped, 1);
          }
          continue;
        }
        if (seen.size >= MAX_DISTINCT_PER_COL) { indexCapped = true; hasTruncatedTable = true; break; }
        seen.add(raw);
        const rec = { fileId: e.id, fileRel: e.rel, rowLine: r.line || 0, col: hd };
        const regKeys = trackCounts ? [] : null;
        if ((kind === 'term' || kind === 'partialTerm') && /^(?:\d{1,3}\.){3}\d{1,3}$/.test(raw)) {
          if (kind === 'term') {
            const k = 'ip:' + raw;
            addExact(k, { ...rec, term: raw });
            if (regKeys) regKeys.push(k);
          }
          if (rawKeyMap && regKeys.length) { rawKeyMap.set(raw, regKeys); for (const k of regKeys) bumpRowCount(k, e.rel, hd, rowCapped, 1); }
          continue;
        }
        if (kind === 'email') {
          for (const em of findEmails(raw, 2)) {
            const k = 'em:' + em.toLowerCase();
            addExact(k, { ...rec, term: em.toLowerCase() });
            if (regKeys) regKeys.push(k);
          }
        } else if (kind === 'id') {
          const k = 'id:' + raw.toUpperCase();
          addExact(k, { ...rec, term: raw.toUpperCase() });
          if (regKeys) regKeys.push(k);
        } else {
          const parts = msgTokenizeWords(raw, 32);
          if (!parts.length || (parts.length === 1 && /^\d+$/.test(parts[0]))) continue;
          const hasHyphen = parts.some(p => p.indexOf('-') >= 0);
          const splitParts = hasHyphen ? parts.flatMap(p => p.split('-').filter(Boolean)).slice(0, 32) : null;
          if (kind === 'partialTerm') {
            if (parts.length === 1 && (!splitParts || splitParts.length === 1)) {
              const w = parts[0];
              if (w.length >= 2 && !/^\d+$/.test(w) && /[a-z]/.test(w) && !MSG_TRIAGE_STOP.has(w) && (w.length >= 4 || !MSG_SHORT_STOP.has(w))) {
                addPartial('p:' + w, { ...rec, term: raw, matchedWord: w });
              }
            } else {
              if (parts.length >= 2) indexPartialPairs(parts, { ...rec, term: raw }, true);
              if (splitParts && splitParts.length >= 2) indexPartialPairs(splitParts, { ...rec, term: raw }, true);
              const idxWords = splitParts ? [...parts, ...splitParts] : parts;
              for (const pw of idxWords) {
                if (pw.length >= 2 && !/^\d+$/.test(pw) && /[a-z]/.test(pw) && !MSG_TRIAGE_STOP.has(pw) && !(pw.length <= 3 && MSG_SHORT_STOP.has(pw))) {
                  addPartial('p:' + pw, { ...rec, term: raw, matchedWord: pw });
                }
              }
            }
          } else if (parts.length === 1) {
            const w = parts[0];
            if (w.length >= 2 && !MSG_TRIAGE_STOP.has(w) && (w.length >= 4 || !MSG_SHORT_STOP.has(w))) {
              const k = 't:' + w;
              addExact(k, { ...rec, term: raw });
              if (regKeys) regKeys.push(k);
            }
            if (splitParts && splitParts.length >= 2) {
              addPhrase(splitParts, { ...rec, term: raw });
              if (regKeys) regKeys.push('ph:' + splitParts.join(' '));
              if (trackCounts) {
                const joinedSplit = splitParts.join('');
                if (joinedSplit.length >= 6 && !MSG_TRIAGE_STOP.has(joinedSplit)) {
                  const jk = 't:' + joinedSplit;
                  addExact(jk, { ...rec, term: raw });
                  if (regKeys) regKeys.push(jk);
                }
              }
              indexPartialPairs(splitParts, { ...rec, term: raw }, false);
              for (const pw of splitParts) {
                if (pw.length >= 2 && !/^\d+$/.test(pw) && /[a-z]/.test(pw) && !MSG_TRIAGE_STOP.has(pw) && !(pw.length <= 3 && MSG_SHORT_STOP.has(pw))) {
                  addPartial('p:' + pw, { ...rec, term: raw, matchedWord: pw });
                }
              }
            }
          } else {
            addPhrase(parts, { ...rec, term: raw });
            if (regKeys) regKeys.push('ph:' + parts.join(' '));
            indexPartialPairs(parts, { ...rec, term: raw }, false);
            if (splitParts && splitParts.length >= 2) {
              addPhrase(splitParts, { ...rec, term: raw });
              if (regKeys) regKeys.push('ph:' + splitParts.join(' '));
              indexPartialPairs(splitParts, { ...rec, term: raw }, false);
            }
            const joined = parts.join('');
            if (joined.length >= 6 && !MSG_TRIAGE_STOP.has(joined)) {
              const k = 't:' + joined;
              addExact(k, { ...rec, term: raw });
              if (regKeys) regKeys.push(k);
            }
            const idxWords = splitParts ? [...parts, ...splitParts] : parts;
            for (const pw of idxWords) {
              if (pw.length >= 2 && !/^\d+$/.test(pw) && /[a-z]/.test(pw) && !MSG_TRIAGE_STOP.has(pw) && !(pw.length <= 3 && MSG_SHORT_STOP.has(pw))) {
                addPartial('p:' + pw, { ...rec, term: raw, matchedWord: pw });
              }
            }
          }
        }
        if (rawKeyMap && regKeys.length) {
          rawKeyMap.set(raw, regKeys);
          for (const k of regKeys) bumpRowCount(k, e.rel, hd, rowCapped, 1);
        }
      }
    }
  }
  if (Array.isArray(extraEntities)) {
    for (const ent of extraEntities) {
      if (!ent || !ent.key) continue;
      const src = Array.isArray(ent.sources) && ent.sources[0] ? ent.sources[0] : null;
      if (!src || !src.fileRel) continue;
      const rawKey = String(ent.key).trim();
      let idxKey = '';
      if (ent.dimension === 'person' && rawKey.indexOf('@') > 0) idxKey = 'em:' + rawKey.toLowerCase();
      else if (ent.dimension === 'cost_center' || ent.dimension === 'asset' || /^CC-\d+$/i.test(rawKey) || /^(?!CC-|OFF-)[A-Z]{2,6}-\d{2,7}$/i.test(rawKey)) idxKey = 'id:' + rawKey.toUpperCase();
      if (idxKey && !exactIdx.has(idxKey)) {
        addExact(idxKey, { fileId: src.fileId || '', fileRel: src.fileRel, rowLine: src.line || 1, col: src.field || ent.dimension || 'entity', term: idxKey.slice(3) });
      }
    }
  }
  return { exactIdx, partialIdx, partialPhraseIdx, phraseIdx, indexCapped, hasTruncatedTable, knownIdPrefixes, tabularFileCount, termRowCounts };
}

const MSG_DRAFT_INDEX_CACHE = new WeakMap();
const MSG_DRAFT_PLAN_CACHE = new WeakMap();

function msgGetDraftModelPlan(model) {
  const isArr = Array.isArray(model);
  if (!isArr && model && typeof model === 'object') {
    const filesRef = Array.isArray(model.files) ? model.files : null;
    const filesLen = filesRef ? filesRef.length : 0;
    const entLen = Array.isArray(model.entities) ? model.entities.length : 0;
    const fp = String(model.workspaceFingerprint || '');
    const rootName = String(model.rootName || '');
    const cached = MSG_DRAFT_PLAN_CACHE.get(model);
    if (cached && cached.filesRef === filesRef && cached.filesLen === filesLen && cached.entLen === entLen && cached.fp === fp && cached.rootName === rootName) {
      return cached.plan;
    }
    const plan = msgBuildDraftModelPlan(model);
    MSG_DRAFT_PLAN_CACHE.set(model, { filesRef, filesLen, entLen, fp, rootName, plan });
    return plan;
  }
  return msgBuildDraftModelPlan(model);
}

function msgBuildDraftModelPlan(model) {
  const files = [];
  let tabularFileCount = 0;
  let totalRows = 0;
  let hasTruncatedTable = false;
  const rawList = Array.isArray(model) ? model : (model && Array.isArray(model.files) ? model.files : []);
  for (const fl of rawList) {
    if (!fl || fl.messageMeta) continue;
    const headers = Array.isArray(fl.headers) ? fl.headers : [];
    const totalRecs = Number(fl.recordCount) || 0;
    let mode = 'records';
    let rowArr = null;
    let cap = 0;
    let truncated = Boolean(fl.truncated);
    let colNames = headers;
    if (Array.isArray(fl.rows)) {
      mode = 'rows';
      rowArr = fl.rows;
      cap = Math.min(rowArr.length, 100000);
      truncated = Boolean(fl.truncated || (totalRecs > 0 && rowArr.length < totalRecs) || rowArr.length > cap);
    } else if (fl.biData && Array.isArray(fl.biData.cols) && Array.isArray(fl.biData.rows) && fl.biData.rows.length > (Array.isArray(fl.records) ? fl.records.length : 0)) {
      mode = 'bi';
      rowArr = fl.biData.rows;
      colNames = fl.biData.cols;
      cap = Math.min(rowArr.length, 20000);
      truncated = Boolean(fl.biData.truncatedBi || rowArr.length > 20000 || (totalRecs > 0 && cap < totalRecs) || headers.length > colNames.length);
    } else {
      mode = 'records';
      rowArr = Array.isArray(fl.records) ? fl.records : [];
      cap = Math.min(rowArr.length, 100000);
      truncated = Boolean(fl.truncated || (totalRecs > 0 && rowArr.length < totalRecs) || rowArr.length > cap);
    }
    tabularFileCount++;
    totalRows += cap;
    if (truncated) hasTruncatedTable = true;
    const { kinds } = msgClassifyTableCols(colNames, fl.fieldDims || {});
    const idCols = [];
    const emailCols = [];
    const termCols = [];
    for (let ci = 0; ci < colNames.length; ci++) {
      const k = kinds[ci];
      if (!k) continue;
      const spec = { col: colNames[ci], key: mode === 'bi' ? (ci + 1) : colNames[ci], kind: k };
      if (k === 'id') idCols.push(spec);
      else if (k === 'email') emailCols.push(spec);
      else termCols.push(spec);
    }
    files.push({ id: fl.id, rel: fl.rel, mode, rowArr, cap, truncated, idCols, emailCols, termCols });
  }
  const plan = { tabularFileCount, totalRows, hasTruncatedTable, files, knownIdPrefixes: null };
  plan.ensureKnownIdPrefixes = () => {
    if (plan.knownIdPrefixes) return plan.knownIdPrefixes;
    const pset = new Set();
    const prefixRe = /^[A-Z]{2,6}-\d+$/i;
    for (const f of files) {
      if (!f.idCols.length) continue;
      const isBi = f.mode === 'bi';
      const rows = f.rowArr;
      const cap = f.cap;
      for (let c = 0; c < f.idCols.length; c++) {
        const key = f.idCols[c].key;
        for (let ri = 0; ri < cap; ri++) {
          const raw = isBi ? rows[ri][key] : (rows[ri].fields && rows[ri].fields[key]);
          if (raw == null) continue;
          const s = typeof raw === 'string' ? raw.trim() : String(raw).trim();
          if (!s || s.length > 200) continue;
          const dash = s.indexOf('-');
          if (dash < 2 || dash > 6) continue;
          const pref = s.slice(0, dash).toUpperCase();
          if (!pset.has(pref) && prefixRe.test(s)) pset.add(pref);
        }
      }
    }
    const ents = (!Array.isArray(model) && model && Array.isArray(model.entities)) ? model.entities : [];
    for (const ent of ents) {
      if (!ent || !ent.key) continue;
      const src = Array.isArray(ent.sources) && ent.sources[0] ? ent.sources[0] : null;
      if (!src || !src.fileRel) continue;
      const rawKey = String(ent.key).trim();
      if (ent.dimension === 'cost_center' || ent.dimension === 'asset' || /^CC-\d+$/i.test(rawKey) || /^(?!CC-|OFF-)[A-Z]{2,6}-\d{2,7}$/i.test(rawKey)) {
        const pm = /^([A-Z]{2,6})-\d+$/i.exec(rawKey);
        if (pm) pset.add(pm[1].toUpperCase());
      }
    }
    plan.knownIdPrefixes = pset;
    return pset;
  };
  return plan;
}

function msgScanModelDirectForDraft(plan, model, draftSegments) {
  const idMap = new Map();
  const ipMap = new Map();
  const emMap = new Map();
  const exactTermMap = new Map();
  const partialWordMap = new Map();
  const pairParaMap = new Map();
  const pairSeqsByKey = new Map();
  const joinedHints = new Set();
  let scanCapped = false;
  const maxExact = 12;
  const maxPartial = 6;
  const escRe = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

  const recordPairs = (wList, para) => {
    for (let k = 0; k + 1 < wList.length; k++) {
      const pk = wList[k] + ' ' + wList[k + 1];
      if (!pairParaMap.has(pk)) pairParaMap.set(pk, para);
      let seqs = pairSeqsByKey.get(pk);
      if (!seqs) { seqs = []; pairSeqsByKey.set(pk, seqs); }
      if (seqs.length < 16) seqs.push({ words: wList.slice(k, Math.min(wList.length, k + 32)), para });
    }
  };

  for (const seg of draftSegments) {
    const text = seg.text;
    const para = seg.para;
    const words = msgTokenizeWords(text);
    if (words._capped) scanCapped = true;
    for (const idKey of msgIdTerms(text, true)) {
      if (idKey.startsWith('id:')) { const k = idKey.slice(3); if (!idMap.has(k)) idMap.set(k, para); }
      else if (idKey.startsWith('ip:')) { const k = idKey.slice(3); if (!ipMap.has(k)) ipMap.set(k, para); }
      else if (idKey.startsWith('em:')) { const k = idKey.slice(3); if (!emMap.has(k)) emMap.set(k, para); }
    }
    recordPairs(words, para);
    if (words.some(w => w.indexOf('-') >= 0)) {
      const splitWords = [];
      for (let wi = 0; wi < words.length && splitWords.length < 20000; wi++) {
        const w = words[wi];
        if (w.indexOf('-') >= 0) {
          for (const part of w.split('-')) if (part && splitWords.length < 20000) splitWords.push(part);
        } else splitWords.push(w);
      }
      recordPairs(splitWords, para);
    }
    for (const w of words) {
      if (w.length >= 6 && /^[a-z0-9]+$/.test(w) && !MSG_TRIAGE_STOP.has(w)) joinedHints.add(w);
    }
    for (const t of msgCandidateTerms(text, words)) {
      if (!exactTermMap.has(t)) exactTermMap.set(t, para);
      if (t.indexOf(' ') < 0 && !partialWordMap.has(t)) partialWordMap.set(t, para);
    }
  }

  const singleTokens = new Set();
  const branchSet = new Set();
  const multiBranchSet = new Set();
  for (const t of exactTermMap.keys()) {
    if (t.indexOf(' ') < 0) { singleTokens.add(t); branchSet.add(escRe(t)); }
  }
  for (const w of partialWordMap.keys()) {
    singleTokens.add(w);
    branchSet.add(escRe(w));
  }
  for (const pk of pairParaMap.keys()) {
    const sp = pk.indexOf(' ');
    const w1 = pk.slice(0, sp);
    const w2 = pk.slice(sp + 1);
    const pairPat = escRe(w1) + '[^a-z0-9]{1,6}' + escRe(w2);
    multiBranchSet.add(pairPat);
    if (!singleTokens.has(w1) && !singleTokens.has(w2)) branchSet.add(pairPat);
  }
  for (const jt of joinedHints) {
    const pLen = Math.min(jt.length, 6);
    let pat = escRe(jt[0]);
    for (let j = 1; j < pLen; j++) pat += '[\\s._-]{0,2}' + escRe(jt[j]);
    branchSet.add(pat);
    multiBranchSet.add(pat);
  }
  if (branchSet.size > 600) return null;
  const branches = [...branchSet];
  const preRes = [];
  for (let i = 0; i < branches.length; i += 120) {
    preRes.push(new RegExp('(?:' + branches.slice(i, i + 120).join('|') + ')', 'i'));
  }
  const multiPairsAndHints = [...multiBranchSet];
  let multiPreRes = [];
  const activePartialWords = new Set(partialWordMap.keys());
  const rebuildMultiPre = (includePartials) => {
    const list = includePartials ? [...multiPairsAndHints] : multiPairsAndHints;
    if (includePartials) {
      for (const pw of activePartialWords) list.push(escRe(pw));
    }
    const next = [];
    for (let i = 0; i < list.length; i += 120) {
      next.push(new RegExp('(?:' + list.slice(i, i + 120).join('|') + ')', 'i'));
    }
    multiPreRes = next;
  };
  rebuildMultiPre(true);
  const ipRe = ipMap.size ? /^(?:\d{1,3}\.){3}\d{1,3}$/ : null;
  const testTermPre = (s) => {
    for (let i = 0; i < preRes.length; i++) if (preRes[i].test(s)) return true;
    return false;
  };
  const testMultiPre = (s) => {
    for (let i = 0; i < multiPreRes.length; i++) if (multiPreRes[i].test(s)) return true;
    return false;
  };

  const matches = [];
  const partialMatches = [];
  const exactByCanon = new Map();
  const seenExactKey = new Set();
  const partialByKey = new Map();
  const matchedIdSet = new Set();
  const matchedExactTermSet = new Set();

  const recordExact = (fileId, fileRel, rowLine, col, term, para, capped, delta, exactKey) => {
    const ck = fileRel + '\x00' + col + '\x00' + msgCanonTermKey(term);
    const existing = exactByCanon.get(ck);
    if (existing) {
      existing.rowCount = (existing.rowCount || 0) + delta;
      if (capped) existing.rowCountCapped = true;
      return;
    }
    if (exactKey && seenExactKey.has(exactKey)) return;
    if (matches.length >= maxExact) return;
    if (exactKey) seenExactKey.add(exactKey);
    const item = { fileId, fileRel, rowLine, col, term, para, rowCount: delta, rowCountCapped: Boolean(capped) };
    exactByCanon.set(ck, item);
    matches.push(item);
  };
  const recordPartial = (fileId, fileRel, rowLine, col, term, matchedWord, para, pKey) => {
    if (partialByKey.has(pKey) || partialMatches.length >= maxPartial) return;
    const item = { fileId, fileRel, rowLine, col, term, matchedWord, para };
    partialByKey.set(pKey, item);
    partialMatches.push(item);
    if (pKey.startsWith('p:')) {
      activePartialWords.delete(pKey.slice(2));
      rebuildMultiPre(partialMatches.length < maxPartial);
    } else if (partialMatches.length >= maxPartial) {
      rebuildMultiPre(false);
    }
  };

  const evalTermCell = (raw, kind, needPartial) => {
    if (ipRe && ipRe.test(raw)) {
      const p = ipMap.get(raw);
      if (p !== undefined) {
        if (kind === 'term') return { exact: [{ term: raw, para: p, eKey: 'ip:' + raw }], partial: [] };
        return { exact: [], partial: [] };
      }
    }
    if (kind === 'partialTerm') {
      if (!needPartial || !preRes.length || !testTermPre(raw)) return null;
    } else if (raw.indexOf(' ') >= 0 || raw.indexOf('-') >= 0) {
      if (!multiPreRes.length || !testMultiPre(raw)) return null;
    } else if (!preRes.length || !testTermPre(raw)) return null;
    const parts = msgTokenizeWords(raw, 32);
    if (!parts.length || (parts.length === 1 && /^\d+$/.test(parts[0]))) return null;
    const hasHyphen = parts.some(p => p.indexOf('-') >= 0);
    const splitParts = hasHyphen ? parts.flatMap(p => p.split('-').filter(Boolean)).slice(0, 32) : null;
    const exact = [];
    const partial = [];
    const checkPartialPairs = (wList, allowExactTwoWord) => {
      if (!needPartial) return;
      for (let pi = 0; pi + 1 < wList.length; pi++) {
        if (!allowExactTwoWord && wList.length === 2) continue;
        const w1 = wList[pi];
        const w2 = wList[pi + 1];
        if (w1.length < 2 || w2.length < 2 || /^\d+$/.test(w1) || /^\d+$/.test(w2)) continue;
        if (!/[a-z]/.test(w1) || !/[a-z]/.test(w2)) continue;
        if (MSG_SHORT_STOP.has(w1) || MSG_SHORT_STOP.has(w2)) continue;
        const pair = w1 + ' ' + w2;
        if (pair.length >= 6) {
          const pp = pairParaMap.get(pair);
          if (pp !== undefined) partial.push({ term: raw, matchedWord: pair, para: pp, key: 'pp:' + pair });
        }
      }
    };
    const checkPhraseSeq = (wList) => {
      if (wList.length < 2) return null;
      const pk = wList[0] + ' ' + wList[1];
      const seqs = pairSeqsByKey.get(pk);
      if (!seqs) return null;
      for (let si = 0; si < seqs.length; si++) {
        const sw = seqs[si].words;
        if (sw.length < wList.length) continue;
        let ok = true;
        for (let j = 2; j < wList.length; j++) if (sw[j] !== wList[j]) { ok = false; break; }
        if (ok) return seqs[si].para;
      }
      return null;
    };
    if (kind === 'partialTerm') {
      if (parts.length === 1 && (!splitParts || splitParts.length === 1)) {
        const w = parts[0];
        if (w.length >= 2 && !/^\d+$/.test(w) && /[a-z]/.test(w) && !MSG_TRIAGE_STOP.has(w) && (w.length >= 4 || !MSG_SHORT_STOP.has(w))) {
          const pp = partialWordMap.get(w);
          if (pp !== undefined) partial.push({ term: raw, matchedWord: w, para: pp, key: 'p:' + w });
        }
      } else {
        if (parts.length >= 2) checkPartialPairs(parts, true);
        if (splitParts && splitParts.length >= 2) checkPartialPairs(splitParts, true);
        const idxWords = splitParts ? [...parts, ...splitParts] : parts;
        for (const pw of idxWords) {
          if (pw.length >= 2 && !/^\d+$/.test(pw) && /[a-z]/.test(pw) && !MSG_TRIAGE_STOP.has(pw) && !(pw.length <= 3 && MSG_SHORT_STOP.has(pw))) {
            const pp = partialWordMap.get(pw);
            if (pp !== undefined) partial.push({ term: raw, matchedWord: pw, para: pp, key: 'p:' + pw });
          }
        }
      }
    } else if (parts.length === 1) {
      const w = parts[0];
      if (w.length >= 2 && !MSG_TRIAGE_STOP.has(w) && (w.length >= 4 || !MSG_SHORT_STOP.has(w))) {
        const ep = exactTermMap.get(w);
        if (ep !== undefined) exact.push({ term: raw, para: ep, tKey: w });
      }
      if (splitParts && splitParts.length >= 2) {
        const phPara = checkPhraseSeq(splitParts);
        if (phPara !== null) exact.push({ term: raw, para: phPara });
        const joinedSplit = splitParts.join('');
        if (joinedSplit.length >= 6 && !MSG_TRIAGE_STOP.has(joinedSplit)) {
          const ep2 = exactTermMap.get(joinedSplit);
          if (ep2 !== undefined) exact.push({ term: raw, para: ep2, tKey: joinedSplit });
        }
        checkPartialPairs(splitParts, false);
        if (needPartial) {
          for (const pw of splitParts) {
            if (pw.length >= 2 && !/^\d+$/.test(pw) && /[a-z]/.test(pw) && !MSG_TRIAGE_STOP.has(pw) && !(pw.length <= 3 && MSG_SHORT_STOP.has(pw))) {
              const pp = partialWordMap.get(pw);
              if (pp !== undefined) partial.push({ term: raw, matchedWord: pw, para: pp, key: 'p:' + pw });
            }
          }
        }
      }
    } else {
      const phPara = checkPhraseSeq(parts);
      if (phPara !== null) exact.push({ term: raw, para: phPara });
      checkPartialPairs(parts, false);
      if (splitParts && splitParts.length >= 2) {
        const phPara2 = checkPhraseSeq(splitParts);
        if (phPara2 !== null) exact.push({ term: raw, para: phPara2 });
        checkPartialPairs(splitParts, false);
      }
      const joined = parts.join('');
      if (joined.length >= 6 && !MSG_TRIAGE_STOP.has(joined)) {
        const ep = exactTermMap.get(joined);
        if (ep !== undefined) exact.push({ term: raw, para: ep, tKey: joined });
      }
      if (needPartial) {
        const idxWords = splitParts ? [...parts, ...splitParts] : parts;
        for (const pw of idxWords) {
          if (pw.length >= 2 && !/^\d+$/.test(pw) && /[a-z]/.test(pw) && !MSG_TRIAGE_STOP.has(pw) && !(pw.length <= 3 && MSG_SHORT_STOP.has(pw))) {
            const pp = partialWordMap.get(pw);
            if (pp !== undefined) partial.push({ term: raw, matchedWord: pw, para: pp, key: 'p:' + pw });
          }
        }
      }
    }
    return (exact.length || partial.length) ? { exact, partial } : null;
  };

  for (const f of plan.files) {
    const isBi = f.mode === 'bi';
    const rows = f.rowArr;
    const cap = f.cap;
    const rowCapped = f.truncated;
    if (idMap.size > 0 && f.idCols.length > 0) {
      for (let c = 0; c < f.idCols.length; c++) {
        const spec = f.idCols[c];
        const key = spec.key;
        for (let ri = 0; ri < cap; ri++) {
          const rawVal = isBi ? rows[ri][key] : (rows[ri].fields && rows[ri].fields[key]);
          if (!rawVal) continue;
          const up = (typeof rawVal === 'string' ? rawVal.trim() : String(rawVal).trim()).toUpperCase();
          const p = idMap.get(up);
          if (p !== undefined) {
            matchedIdSet.add(up);
            const rLine = isBi ? (rows[ri][0] || (ri + 1)) : (rows[ri].line || 0);
            recordExact(f.id, f.rel, rLine, spec.col, up, p, rowCapped, 1, 'id:' + up);
          }
        }
      }
    }
    if (emMap.size > 0 && f.emailCols.length > 0) {
      for (let c = 0; c < f.emailCols.length; c++) {
        const spec = f.emailCols[c];
        const key = spec.key;
        for (let ri = 0; ri < cap; ri++) {
          const rawVal = isBi ? rows[ri][key] : (rows[ri].fields && rows[ri].fields[key]);
          if (!rawVal) continue;
          const s = typeof rawVal === 'string' ? rawVal : String(rawVal);
          if (s.indexOf('@') < 0) continue;
          for (const em of findEmails(s, 2)) {
            const low = em.toLowerCase();
            const p = emMap.get(low);
            if (p !== undefined) {
              const rLine = isBi ? (rows[ri][0] || (ri + 1)) : (rows[ri].line || 0);
              recordExact(f.id, f.rel, rLine, spec.col, low, p, rowCapped, 1, 'em:' + low);
            }
          }
        }
      }
    }
    if ((preRes.length > 0 || ipRe) && f.termCols.length > 0) {
      for (let c = 0; c < f.termCols.length; c++) {
        const spec = f.termCols[c];
        const key = spec.key;
        const hitCache = new Map();
        for (let ri = 0; ri < cap; ri++) {
          const rawVal = isBi ? rows[ri][key] : (rows[ri].fields && rows[ri].fields[key]);
          if (!rawVal) continue;
          const raw = typeof rawVal === 'string' ? rawVal.trim() : String(rawVal).trim();
          if (!raw || raw.length > 200) continue;
          let res = hitCache.get(raw);
          if (res === undefined) {
            res = evalTermCell(raw, spec.kind, partialMatches.length < maxPartial);
            if (res && hitCache.size < 4096) hitCache.set(raw, res);
          }
          if (!res) continue;
          const rLine = isBi ? (rows[ri][0] || (ri + 1)) : (rows[ri].line || 0);
          if (res.exact.length) {
            const ex = res.exact[0];
            for (const x of res.exact) if (x.tKey) matchedExactTermSet.add(x.tKey);
            recordExact(f.id, f.rel, rLine, spec.col, ex.term, ex.para, rowCapped, 1, ex.eKey || '');
          }
          for (let pi = 0; pi < res.partial.length; pi++) {
            const pr = res.partial[pi];
            recordPartial(f.id, f.rel, rLine, spec.col, pr.term, pr.matchedWord, pr.para, pr.key);
          }
        }
      }
    }
  }
  const ents = (!Array.isArray(model) && model && Array.isArray(model.entities)) ? model.entities : [];
  for (const ent of ents) {
    if (!ent || !ent.key) continue;
    const src = Array.isArray(ent.sources) && ent.sources[0] ? ent.sources[0] : null;
    if (!src || !src.fileRel) continue;
    const rawKey = String(ent.key).trim();
    if (ent.dimension === 'person' && rawKey.indexOf('@') > 0) {
      const low = rawKey.toLowerCase();
      const p = emMap.get(low);
      if (p !== undefined) recordExact(src.fileId || '', src.fileRel, src.line || 1, src.field || ent.dimension || 'entity', low, p, false, 1, 'em:' + low);
    } else if (ent.dimension === 'cost_center' || ent.dimension === 'asset' || /^CC-\d+$/i.test(rawKey) || /^(?!CC-|OFF-)[A-Z]{2,6}-\d{2,7}$/i.test(rawKey)) {
      const up = rawKey.toUpperCase();
      const p = idMap.get(up);
      if (p !== undefined) {
        matchedIdSet.add(up);
        recordExact(src.fileId || '', src.fileRel, src.line || 1, src.field || ent.dimension || 'entity', up, p, false, 1, 'id:' + up);
      }
    }
  }
  return { matches, partialMatches, scanCapped, matchedIdSet, matchedExactTermSet, knownIdPrefixes: plan.ensureKnownIdPrefixes() };
}

function msgGetDraftWorkspaceIndex(model) {
  if (!model || typeof model !== 'object' || Array.isArray(model)) {
    const { entries, entities } = msgModelToEntries(model);
    return msgBuildWorkspaceIndex(entries, entities);
  }
  const filesRef = Array.isArray(model.files) ? model.files : null;
  const filesLen = filesRef ? filesRef.length : 0;
  const entLen = Array.isArray(model.entities) ? model.entities.length : 0;
  const fp = String(model.workspaceFingerprint || '');
  const rootName = String(model.rootName || '');
  const cached = MSG_DRAFT_INDEX_CACHE.get(model);
  if (cached && cached.filesRef === filesRef && cached.filesLen === filesLen && cached.entLen === entLen && cached.fp === fp && cached.rootName === rootName) {
    return cached.idx;
  }
  const { entries, entities } = msgModelToEntries(model);
  const idx = msgBuildWorkspaceIndex(entries, entities);
  MSG_DRAFT_INDEX_CACHE.set(model, { filesRef, filesLen, entLen, fp, rootName, idx });
  return idx;
}

function msgUnwrapHdrEmphasis(line) {
  const tr = String(line || '').trim();
  if (!tr || (tr[0] !== '*' && tr[0] !== '_')) return tr;
  const m = /^([*_]{1,2})\s*([A-Za-z\u00C0-\u024F][A-Za-z\u00C0-\u024F -]{0,20}?)\s*(:)?\s*\1\s*(:)?(?=\s|$)/.exec(tr);
  if (!m || (!m[3] && !m[4])) return tr;
  return m[2].trim() + ':' + tr.slice(m[0].length);
}

function msgStripLeadingEmailHeaders(rawText, existingSubject) {
  const src = String(rawText == null ? '' : rawText).replace(/\r\n?/g, '\n');
  const lines = src.split('\n');
  let i = 0;
  while (i < lines.length && !lines[i].trim()) i++;
  const startIdx = i;
  const hdrRe = /^(from|sent|date|to|cc|bcc|subject|reply-to|sender|delivered-to|message-id|importance|priority|von|gesendet|datum|an|betreff|de|envoy[eé]|[aà]|objet|enviado|fecha|para|asunto|van|verzonden|onderwerp|da|inviato|oggetto)\s*:\s*(.*)$/i;
  const subjKeyRe = /^(?:subject|betreff|objet|asunto|onderwerp|oggetto)$/i;
  let headerCount = 0;
  let sawSubject = false;
  let extractedSubject = '';
  let prevHeaderText = '';
  while (i < lines.length) {
    const rawLn = lines[i];
    if (!rawLn.trim()) break;
    const hm = /^[ \t]/.test(rawLn) ? null : hdrRe.exec(msgUnwrapHdrEmphasis(rawLn));
    if (hm) {
      headerCount++;
      prevHeaderText = hm[2] || '';
      if (subjKeyRe.test(hm[1])) {
        sawSubject = true;
        if (!extractedSubject && prevHeaderText.trim()) extractedSubject = prevHeaderText.trim();
      }
      i++;
      continue;
    }
    if (headerCount > 0 && /^[ \t]+\S/.test(rawLn)) {
      let allowFold = /[,;]\s*$/.test(prevHeaderText);
      if (!allowFold) {
        for (let k = i + 1; k < lines.length && k <= i + 12; k++) {
          if (!lines[k].trim()) { allowFold = true; break; }
          if (!/^[ \t]+\S/.test(lines[k]) && !hdrRe.test(lines[k])) break;
        }
      }
      if (allowFold) {
        prevHeaderText = rawLn.trim();
        i++;
        continue;
      }
    }
    break;
  }
  if (headerCount >= 2 || (headerCount === 1 && sawSubject)) {
    while (i < lines.length && !lines[i].trim()) i++;
    return {
      bodyText: lines.slice(i).join('\n'),
      subject: String(existingSubject || '').trim() || extractedSubject
    };
  }
  return {
    bodyText: startIdx > 0 ? lines.slice(startIdx).join('\n') : src,
    subject: String(existingSubject || '').trim()
  };
}

function msgIsGreetingOnlyPara(text) {
  const raw = String(text || '').trim();
  if (!raw || raw.indexOf('?') >= 0) return false;
  if (emlFindCta(raw) || MSG_DEADLINE_RE.test(raw) || DRAFT_AUDIENCE_GATE_RE.test(raw)) return false;
  const cleaned = raw.replace(/[,:!.\-\u2013\u2014\s]+$/, '').trim();
  if (!cleaned) return false;
  const words = cleaned.split(/\s+/).filter(Boolean);
  if (words.length < 1 || words.length > 9) return false;
  return /^(?:hi|hello|hey|dear|good\s+(?:morning|afternoon|evening|day)|greetings|welcome|happy\s+(?:monday|tuesday|wednesday|thursday|friday|weekend|new\s+year|holidays?))(?:\s+[a-z0-9'._/-]+){0,6}$/i.test(cleaned);
}

function msgIsBulletListPara(text) {
  const rawLines = String(text || '').split('\n');
  const lines = [];
  for (const ln of rawLines) {
    const tr = ln.trim();
    if (tr) lines.push(tr);
  }
  if (lines.length < 3) return false;
  const listRe = /^(?:[-*\u2022]|\d+[.)]|[a-z][.)])\s+/i;
  let bulletLines = 0;
  let introWords = 0;
  let inList = false;
  let curItemWords = 0;
  let maxItemWords = 0;
  for (const ln of lines) {
    if (listRe.test(ln)) {
      if (inList && curItemWords > maxItemWords) maxItemWords = curItemWords;
      inList = true;
      bulletLines++;
      curItemWords = ln.replace(listRe, '').split(/\s+/).filter(Boolean).length;
    } else if (!inList) {
      introWords += ln.split(/\s+/).filter(Boolean).length;
    } else {
      curItemWords += ln.split(/\s+/).filter(Boolean).length;
    }
  }
  if (inList && curItemWords > maxItemWords) maxItemWords = curItemWords;
  return Boolean(bulletLines >= 3 && bulletLines / lines.length >= 0.7 && maxItemWords <= 40 && introWords <= 45);
}

function msgScanTextAgainstIndex(idx, text, para, isBody, state) {
  const words = msgTokenizeWords(text);
  if (words._capped) state.scanCapped = true;
  const pushMatch = (targetArr, seenSet, key, r, pNum, maxN) => {
    if (seenSet.has(key)) return;
    const cnt = idx.termRowCounts ? idx.termRowCounts.get(key + '\x00' + r.fileRel + '\x00' + r.col) : null;
    if (state.dedupByCanon) {
      const ck = r.fileRel + '\x00' + r.col + '\x00' + msgCanonTermKey(r.term);
      for (let ei = 0; ei < targetArr.length; ei++) {
        const ex = targetArr[ei];
        if (ex.fileRel + '\x00' + ex.col + '\x00' + msgCanonTermKey(ex.term) === ck) {
          if (cnt) {
            ex.rowCount = Math.max(ex.rowCount || 0, cnt.count);
            ex.rowCountCapped = Boolean(ex.rowCountCapped || cnt.capped);
          }
          seenSet.add(key);
          return;
        }
      }
    }
    if (targetArr.length >= maxN) return;
    seenSet.add(key);
    const item = { fileId: r.fileId, fileRel: r.fileRel, rowLine: r.rowLine, col: r.col, term: r.term, ...(r.matchedWord ? { matchedWord: r.matchedWord } : {}), para: pNum };
    if (cnt) { item.rowCount = cnt.count; item.rowCountCapped = Boolean(cnt.capped); }
    targetArr.push(item);
  };
  for (const idKey of msgIdTerms(text, isBody)) {
    const recs = idx.exactIdx.get(idKey);
    if (recs) {
      if (isBody) pushMatch(state.matches, state.seenTerm, idKey, recs[0], para, state.maxExact || 8);
      else if (!state.seenTerm.has(idKey) && state.nonBodyMatches) pushMatch(state.nonBodyMatches, state.seenNbMatch, idKey, recs[0], para, 6);
    }
  }
  const scanPhraseList = (wList) => {
    for (let k = 0; k + 1 < wList.length; k++) {
      const pairKey = wList[k] + ' ' + wList[k + 1];
      const cands = idx.phraseIdx.get(pairKey);
      if (cands) {
        for (const c of cands) {
          const pl = c.words.length;
          if (k + pl > wList.length) continue;
          let ok = true;
          for (let j = 2; j < pl; j++) if (wList[k + j] !== c.words[j]) { ok = false; break; }
          if (ok) {
            const pKey = 'ph:' + c.sig;
            if (isBody) pushMatch(state.matches, state.seenTerm, pKey, c.rec, para, state.maxExact || 8);
            else if (!state.seenTerm.has(pKey) && state.nonBodyMatches) pushMatch(state.nonBodyMatches, state.seenNbMatch, pKey, c.rec, para, 6);
          }
        }
      }
      const pp = idx.partialPhraseIdx.get(pairKey);
      if (pp) {
        const ppKey = 'pp:' + pairKey;
        if (isBody) pushMatch(state.partialMatches, state.seenPartial, ppKey, pp[0], para, state.maxPartial || 4);
        else if (!state.seenTerm.has('ph:' + pairKey) && !state.seenPartial.has(ppKey) && state.nonBodyMatches) pushMatch(state.nonBodyMatches, state.seenNbMatch, ppKey, pp[0], para, 6);
      }
    }
  };
  scanPhraseList(words);
  if (words.some(w => w.indexOf('-') >= 0)) {
    const splitWords = [];
    for (let wi = 0; wi < words.length && splitWords.length < 20000; wi++) {
      const w = words[wi];
      if (w.indexOf('-') >= 0) {
        for (const part of w.split('-')) {
          if (part && splitWords.length < 20000) splitWords.push(part);
        }
      } else {
        splitWords.push(w);
      }
    }
    scanPhraseList(splitWords);
  }
  for (const t of msgCandidateTerms(text, words)) {
    const ex = idx.exactIdx.get('t:' + t);
    if (ex) {
      if (isBody) pushMatch(state.matches, state.seenTerm, 't:' + t, ex[0], para, state.maxExact || 8);
      else if (!state.seenTerm.has('t:' + t) && state.nonBodyMatches) pushMatch(state.nonBodyMatches, state.seenNbMatch, 't:' + t, ex[0], para, 6);
    }
    if (t.indexOf(' ') < 0) {
      const pr = idx.partialIdx.get('p:' + t);
      if (pr) {
        if (isBody) pushMatch(state.partialMatches, state.seenPartial, 'p:' + t, pr[0], para, state.maxPartial || 4);
        else if (!state.seenTerm.has('t:' + t) && !state.seenPartial.has('p:' + t) && state.nonBodyMatches) pushMatch(state.nonBodyMatches, state.seenNbMatch, 'p:' + t, pr[0], para, 6);
      }
    }
  }
}

function buildMessageTriage(entries) {
  const list = Array.isArray(entries) ? entries : [];
  const emls = list.filter(e => e && e.messageMeta);
  const out = { schema: 'cg-message-triage.v1', messageCount: emls.length, counts: { applies: 0, needsReview: 0, likelySkip: 0 }, indexCapped: false, items: [] };
  if (!emls.length) return out;
  const idx = msgBuildWorkspaceIndex(list, null);
  const indexCapped = idx.indexCapped;
  out.indexCapped = indexCapped;
  const items = [];
  for (const e of emls) {
    const mm = e.messageMeta;
    const sg = mm.signals || { ctas: [], ctaCount: 0, deadlines: [], deadlineCount: 0, questions: [], questionCount: 0, cves: [], nonBodyActionCount: 0, nonBodyCtas: [], nonBodyDeadlines: [], nonBodyCves: [] };
    const scanState = {
      matches: [],
      partialMatches: [],
      nonBodyMatches: [],
      seenTerm: new Set(),
      seenPartial: new Set(),
      seenNbMatch: new Set(),
      scanCapped: false,
      maxExact: 8,
      maxPartial: 4
    };
    msgScanTextAgainstIndex(idx, mm.subject, 0, true, scanState);
    for (let pi = 0; pi < mm.paragraphs.length; pi++) {
      const p = mm.paragraphs[pi];
      if (p.zone === 'body') {
        msgScanTextAgainstIndex(idx, p.text, p.para, true, scanState);
        if (p._splitCont && pi > 0 && mm.paragraphs[pi - 1].zone === 'body') {
          msgScanTextAgainstIndex(idx, mm.paragraphs[pi - 1].text.slice(-140) + ' ' + p.text.slice(0, 140), p.para, true, scanState);
        }
      } else {
        msgScanTextAgainstIndex(idx, p.text, p.para, false, scanState);
        if (p._splitCont && pi > 0 && mm.paragraphs[pi - 1].zone === p.zone) {
          msgScanTextAgainstIndex(idx, mm.paragraphs[pi - 1].text.slice(-140) + ' ' + p.text.slice(0, 140).replace(/^>+\s*/, ''), p.para, false, scanState);
        }
      }
    }
    if (mm._altScanText) msgScanTextAgainstIndex(idx, mm._altScanText, 0, true, scanState);
    const { matches, partialMatches, nonBodyMatches, scanCapped } = scanState;
    const attachments = mm.attachments || [];
    const hasAttach = (mm.attachmentCount || attachments.length) > 0;
    const hasAction = sg.ctaCount > 0 || sg.deadlineCount > 0;
    const hasNonBodyAction = (sg.nonBodyActionCount || 0) > 0 || (Array.isArray(sg.nonBodyCves) && sg.nonBodyCves.length > 0);
    const reasons = [];
    let bucket;
    let priority = 'normal';
    if (matches.length) {
      bucket = 'applies';
      if (hasAction || sg.cves.length || hasAttach || hasNonBodyAction) priority = 'high';
      reasons.push('Mentions ' + matches.slice(0, 3).map(m => m.term + ' (' + m.fileRel + ' row ' + m.rowLine + ')').join(', ') + (matches.length > 3 ? ' +' + (matches.length - 3) + ' more' : '') + ' from your loaded files.');
    } else if (
      mm.isBroadcast && !mm.isReply && !mm.nonEnglish && !mm.hasUnreadImages && !mm.altPartHasUnreadSignals && !indexCapped && !scanCapped &&
      !hasAction && !hasNonBodyAction && sg.questionCount === 0 && sg.cves.length === 0 && !hasAttach && !mm.bodyTruncated &&
      mm.bodyParaCount >= 1 && partialMatches.length === 0 && nonBodyMatches.length === 0
    ) {
      bucket = 'likely-skip';
      reasons.push('Verified broadcast (list headers) · 0 workspace matches · 0 actions or deadlines detected (confirm if unsure).');
    } else {
      bucket = 'needs-review';
      if (hasAction) reasons.push('Action or deadline detected with 0 exact workspace matches — verify manually (product names or unindexed systems may differ).');
      if (hasNonBodyAction) {
        const nbPara = (sg.nonBodyCtas && sg.nonBodyCtas[0] && sg.nonBodyCtas[0].para) || (sg.nonBodyDeadlines && sg.nonBodyDeadlines[0] && sg.nonBodyDeadlines[0].para) || (sg.nonBodyCves && sg.nonBodyCves[0] && sg.nonBodyCves[0].para) || 0;
        reasons.push('Action, deadline, or CVE detected in quoted or footer text' + (nbPara ? ' (¶' + nbPara + ')' : '') + ' — verify manually.');
      }
      if (nonBodyMatches.length) {
        reasons.push('Mentions workspace item in quoted or footer text (' + nonBodyMatches.slice(0, 2).map(m => m.term + (m.para ? ' ¶' + m.para : '')).join(', ') + ') — verify manually.');
      }
      if (partialMatches.length) {
        reasons.push('Partial word overlap with multi-word workspace entry (' + partialMatches.slice(0, 2).map(m => m.term + ' via "' + m.matchedWord + '"').join(', ') + ') — verify manually.');
      }
      if (sg.cves.length) reasons.push('Mentions ' + sg.cves.slice(0, 3).map(c => c.id).join(', ') + '.');
      if (hasAttach) reasons.push('Unread attachment(s): ' + attachments.slice(0, 3).map(a => a.filename).join(', ') + ' — attachment contents are not read.');
      if (mm.hasUnreadImages) reasons.push('Contains embedded or remote image(s) whose visual contents are not read.');
      if (mm.altPartHasUnreadSignals) reasons.push('Alternate MIME part (HTML/plain) contains signals not shown in the primary text view.');
      if (sg.questionCount) reasons.push(sg.questionCount + ' question(s) addressed to you.');
      if (mm.bodyTruncated || scanCapped) reasons.push('Message body was only partly read (size or structure cap).');
      if (mm.isReply) reasons.push('Message is a reply (In-Reply-To / References / Re:) — verify manually.');
      if (mm.nonEnglish) reasons.push('Message contains non-English text — keyword action checks are English-only; verify manually.');
      if (indexCapped) reasons.push('Workspace inventory index hit its distinct-value cap — some inventory items were not indexed; verify manually.');
      if (!mm.isBroadcast) reasons.push('Not a verified broadcast (no List-Id, List-Unsubscribe, or Precedence: list/bulk header).');
      if (mm.bodyParaCount < 1) reasons.push('No readable message text found.');
    }
    items.push({
      fileId: e.id, rel: e.rel, hash: e.hash || '', subject: mm.subject, from: mm.from, date: mm.date,
      bucket, priority, reasons,
      ctas: sg.ctas, ctaCount: sg.ctaCount, deadlines: sg.deadlines, deadlineCount: sg.deadlineCount,
      questions: sg.questions, questionCount: sg.questionCount, cves: sg.cves,
      attachments, attachmentCount: mm.attachmentCount || attachments.length,
      workspaceMatches: matches, partialMatches, nonBodyMatches,
      isBroadcast: mm.isBroadcast, isReply: Boolean(mm.isReply), isForwarded: mm.isForwarded,
      nonEnglish: Boolean(mm.nonEnglish), hasUnreadImages: Boolean(mm.hasUnreadImages),
      bodyTruncated: Boolean(mm.bodyTruncated || scanCapped),
      bodyParaCount: mm.bodyParaCount, ignoredBoilerplateCount: mm.ignoredBoilerplateCount
    });
  }
  const order = { applies: 0, 'needs-review': 1, 'likely-skip': 2 };
  items.sort((a, b) => order[a.bucket] - order[b.bucket] || (a.priority === 'high' ? 0 : 1) - (b.priority === 'high' ? 0 : 1) || String(a.rel).localeCompare(String(b.rel)));
  for (const it of items) {
    if (it.bucket === 'applies') out.counts.applies++;
    else if (it.bucket === 'needs-review') out.counts.needsReview++;
    else out.counts.likelySkip++;
  }
  out.items = items;
  return out;
}

function msgIdsPresentInModel(model, ids) {
  const found = new Set();
  if (!model || !ids.length) return found;
  const escId = id => String(id).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const pats = ids.map(id => ({ id, re: new RegExp('(?:^|[^A-Za-z0-9])' + escId(id) + '(?![A-Za-z0-9])', 'i') }));
  const anyPat = pats.length === 1
    ? pats[0].re
    : new RegExp('(?:^|[^A-Za-z0-9])(?:' + ids.map(escId).join('|') + ')(?![A-Za-z0-9])', 'i');
  const scan = val => {
    if (!val) return;
    const s = typeof val === 'string' ? val : String(val);
    if (s.indexOf('-') < 0 || !anyPat.test(s)) return;
    for (const p of pats) if (!found.has(p.id) && p.re.test(s)) found.add(p.id);
  };
  const files = Array.isArray(model) ? model : (Array.isArray(model.files) ? model.files : []);
  for (const fl of files) {
    if (!fl || fl.messageMeta) continue;
    if (Array.isArray(fl.rows)) {
      const rows = fl.rows;
      for (let ri = 0; ri < rows.length; ri++) {
        const f = rows[ri] && rows[ri].fields;
        if (!f) continue;
        for (const k in f) scan(f[k]);
        if (found.size === pats.length) return found;
      }
    } else if (fl.biData && Array.isArray(fl.biData.cols) && Array.isArray(fl.biData.rows) && fl.biData.rows.length > (Array.isArray(fl.records) ? fl.records.length : 0)) {
      const rows = fl.biData.rows;
      const nCols = fl.biData.cols.length;
      const cap = Math.min(rows.length, 20000);
      for (let ri = 0; ri < cap; ri++) {
        const row = rows[ri];
        for (let ci = 1; ci <= nCols; ci++) scan(row[ci]);
        if (found.size === pats.length) return found;
      }
    } else {
      const rows = Array.isArray(fl.records) ? fl.records : [];
      for (let ri = 0; ri < rows.length; ri++) {
        const f = rows[ri] && rows[ri].fields;
        if (!f) continue;
        for (const k in f) scan(f[k]);
        if (found.size === pats.length) return found;
      }
    }
  }
  for (const fl of files) {
    const mm = fl && fl.messageMeta;
    if (!mm) continue;
    scan(mm.subject);
    for (const p of mm.paragraphs || []) scan(p && p.text);
  }
  return found;
}

function analyzeDraftMessage(draftText, model, opts = {}) {
  const raw = String(draftText == null ? '' : draftText);
  const inputTruncated = raw.length > DRAFT_CHECK_MAX_CHARS;
  const rawNorm = (inputTruncated ? raw.slice(0, DRAFT_CHECK_MAX_CHARS) : raw).replace(/\r\n?/g, '\n');
  const hdrStrip = msgStripLeadingEmailHeaders(rawNorm, emlClean((opts && opts.subject) || '', 240));
  const bodySrc = hdrStrip.bodyText;
  const subject = emlClean(hdrStrip.subject || '', 240);
  const built = emlBuildParagraphs(bodySrc, subject);
  const signals = emlExtractSignals(built.paragraphs, built.bodyParaCount);
  const bodyParas = built.paragraphs.filter(p => p.zone === 'body');
  const paraToBodyOrd = new Map();
  let wordCount = 0;
  const wallOfTextParagraphs = [];
  for (let i = 0; i < bodyParas.length; i++) {
    const p = bodyParas[i];
    paraToBodyOrd.set(p.para, i + 1);
    const wc = p.text.split(/\s+/).filter(Boolean).length;
    wordCount += wc;
    if (wc > 90 && !msgIsBulletListPara(p.text) && wallOfTextParagraphs.length < 12) {
      wallOfTextParagraphs.push({ para: p.para, wordCount: wc, snippet: emlClean(p.text, 160) });
    }
  }
  const estimatedReadSeconds = wordCount === 0 ? 0 : Math.max(5, Math.round((wordCount / 200) * 60));
  const estimatedReadLabel = estimatedReadSeconds === 0
    ? '0 sec'
    : (estimatedReadSeconds < 60 ? ('~' + estimatedReadSeconds + ' sec') : ('~' + Math.max(1, Math.round(estimatedReadSeconds / 60)) + ' min'));
  const loadLevel = wordCount === 0
    ? 'empty'
    : (wordCount <= 120 && wallOfTextParagraphs.length === 0 ? 'light' : (wordCount <= 300 && wallOfTextParagraphs.length <= 1 ? 'moderate' : 'heavy'));

  const contentStartIdx = (bodyParas.length > 1 && msgIsGreetingOnlyPara(bodyParas[0].text)) ? 1 : 0;
  const firstCtaPara = signals.ctas.length ? signals.ctas[0].para : null;
  const firstDeadlinePara = signals.deadlines.length ? signals.deadlines[0].para : null;
  let firstActionPara = null;
  if (firstCtaPara !== null && firstDeadlinePara !== null) firstActionPara = Math.min(firstCtaPara, firstDeadlinePara);
  else if (firstCtaPara !== null) firstActionPara = firstCtaPara;
  else if (firstDeadlinePara !== null) firstActionPara = firstDeadlinePara;
  const firstActionBodyOrd = firstActionPara !== null ? (paraToBodyOrd.get(firstActionPara) || 0) : 0;
  const effectiveActionOrd = firstActionBodyOrd > 0 ? Math.max(1, firstActionBodyOrd - contentStartIdx) : 0;
  let wordsBeforeFirstAction = 0;
  if (effectiveActionOrd > 1) {
    for (let i = contentStartIdx; i < firstActionBodyOrd - 1 && i < bodyParas.length; i++) {
      wordsBeforeFirstAction += bodyParas[i].text.split(/\s+/).filter(Boolean).length;
    }
  }
  const buriedAction = Boolean(
    (effectiveActionOrd >= 3 && wordsBeforeFirstAction >= 35) ||
    (effectiveActionOrd === 2 && wordsBeforeFirstAction >= 60)
  );
  const hasLaterBuriedAction = Boolean(signals.ctas.some(c => c.buried) || signals.deadlines.some(d => d.buried));
  const gatePara = bodyParas[contentStartIdx] || bodyParas[0] || null;
  const firstBodyText = (subject ? subject + '\n' : '') + (gatePara ? gatePara.text : '');
  const hasAudienceGate = DRAFT_AUDIENCE_GATE_RE.test(firstBodyText);
  const contentParaCount = Math.max(0, bodyParas.length - contentStartIdx);
  const missingAudienceGate = Boolean(wordCount >= 40 && !hasAudienceGate && (signals.ctaCount > 0 || signals.deadlineCount > 0 || contentParaCount >= 2));

  const plan = msgGetDraftModelPlan(model);
  const workspaceLoaded = plan.tabularFileCount > 0;
  let matches = [];
  let rawPartials = [];
  let scanCapped = false;
  let idxCapped = false;
  let hasTruncated = plan.hasTruncatedTable;
  let knownIdPrefixes = null;
  let hasExactId = null;
  let hasExactTerm = null;
  if (workspaceLoaded) {
    const draftSegments = [];
    if (subject) draftSegments.push({ text: subject, para: 0 });
    for (let pi = 0; pi < built.paragraphs.length; pi++) {
      const p = built.paragraphs[pi];
      if (p.zone !== 'body') continue;
      draftSegments.push({ text: p.text, para: p.para });
      if (p._splitCont && pi > 0 && built.paragraphs[pi - 1].zone === 'body') {
        draftSegments.push({ text: built.paragraphs[pi - 1].text.slice(-140) + ' ' + p.text.slice(0, 140), para: p.para });
      }
    }
    const directRes = plan.totalRows > 2000 ? msgScanModelDirectForDraft(plan, model, draftSegments) : null;
    if (directRes) {
      matches = directRes.matches;
      rawPartials = directRes.partialMatches;
      scanCapped = directRes.scanCapped;
      knownIdPrefixes = directRes.knownIdPrefixes;
      hasExactId = up => directRes.matchedIdSet.has(up);
      hasExactTerm = low => directRes.matchedExactTermSet.has(low);
    } else {
      const idx = msgGetDraftWorkspaceIndex(model);
      idxCapped = Boolean(idx.indexCapped);
      hasTruncated = Boolean(idx.hasTruncatedTable);
      knownIdPrefixes = idx.knownIdPrefixes;
      hasExactId = up => idx.exactIdx.has('id:' + up);
      hasExactTerm = low => idx.exactIdx.has('t:' + low);
      const scanState = {
        matches: [],
        partialMatches: [],
        nonBodyMatches: null,
        seenTerm: new Set(),
        seenPartial: new Set(),
        seenNbMatch: new Set(),
        scanCapped: false,
        dedupByCanon: true,
        maxExact: 12,
        maxPartial: 6
      };
      for (const seg of draftSegments) msgScanTextAgainstIndex(idx, seg.text, seg.para, true, scanState);
      matches = scanState.matches;
      rawPartials = scanState.partialMatches;
      scanCapped = scanState.scanCapped;
    }
  }
  const exactDisplaySet = new Set(matches.map(m => m.fileRel + '\x00' + m.col + '\x00' + msgCanonTermKey(m.term)));
  const filteredPartials = rawPartials.filter(m => !exactDisplaySet.has(m.fileRel + '\x00' + m.col + '\x00' + msgCanonTermKey(m.term)));
  const unmatchedIds = [];
  const seenUnmatched = new Set();
  if (workspaceLoaded && !idxCapped && !hasTruncated && knownIdPrefixes && knownIdPrefixes.size > 0) {
    const checkIds = (txt, para) => {
      const s = String(txt || '');
      const idMatches = s.match(/\b(?:CC-\d+|(?!CC-|OFF-|CVE-)[A-Z]{2,6}-\d{2,7})\b/gi) || [];
      for (const rawId of idMatches.slice(0, 40)) {
        if (!/^[A-Z]{2,6}-\d+$/.test(rawId) && /^(?:mid|late|early|pre|post|page|pages|line|lines|row|rows|step|steps|part|parts|item|items|sec|chap|fig|vol|ver|rev|room|bldg|floor|jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)-/i.test(rawId)) continue;
        const up = rawId.toUpperCase();
        if (/^CVE-\d{4}-\d{4,7}$/.test(up) || seenUnmatched.has(up) || unmatchedIds.length >= 8) continue;
        const dashAt = up.indexOf('-');
        const prefix = dashAt > 0 ? up.slice(0, dashAt) : '';
        if (!prefix || !knownIdPrefixes.has(prefix)) continue;
        if (!hasExactId(up) && !hasExactTerm(up.toLowerCase())) {
          seenUnmatched.add(up);
          unmatchedIds.push({ id: up, kind: /^CC-/.test(up) ? 'cost_center' : 'asset_or_ticket', para });
        }
      }
    };
    if (subject) checkIds(subject, 0);
    for (const p of bodyParas) checkIds(p.text, p.para);
    if (unmatchedIds.length) {
      const present = msgIdsPresentInModel(model, unmatchedIds.map(u => u.id));
      for (let i = unmatchedIds.length - 1; i >= 0; i--) if (present.has(unmatchedIds[i].id)) unmatchedIds.splice(i, 1);
    }
  }

  const warnings = [];
  if (buriedAction) {
    warnings.push({ code: 'buried_action', severity: 'warn', message: 'First action or deadline appears in ¶' + firstActionPara + ' (' + firstActionBodyOrd + ' of ' + built.bodyParaCount + ' body paragraphs). Consider lifting it into ¶1 so skimmers do not miss it.' });
  }
  if (missingAudienceGate) {
    warnings.push({ code: 'missing_audience_gate', severity: 'warn', message: '¶1 does not state who this applies to (e.g. "Applies to: ...", "If you manage ...", or "FYI only"). Adding a scope gate helps readers decide fast.' });
  }
  if (wallOfTextParagraphs.length > 0) {
    warnings.push({ code: 'wall_of_text', severity: 'warn', message: wallOfTextParagraphs.length + ' paragraph(s) exceed 90 words (' + wallOfTextParagraphs.map(w => '¶' + w.para + ': ' + w.wordCount + 'w').join(', ') + '). Split into short bullets or 2-3 sentence blocks.' });
  }
  if (unmatchedIds.length > 0) {
    warnings.push({ code: 'unmatched_workspace_id', severity: 'warn', message: 'ID(s) not found in loaded workspace tables: ' + unmatchedIds.map(u => u.id).join(', ') + '. Verify spelling or confirm whether those systems live outside this folder.' });
  }
  if (workspaceLoaded && (idxCapped || hasTruncated || scanCapped)) {
    warnings.push({ code: 'workspace_check_partial', severity: 'info', message: 'Large folder: only part of the loaded data was cross-checked, so missing IDs are not flagged and some real IDs may not show as matched. Verify IDs by eye.' });
  }
  if (emlLooksNonEnglish(built.paragraphs)) {
    warnings.push({ code: 'non_english_draft', severity: 'info', message: 'Draft contains non-English text — keyword action and deadline checks are English-only.' });
  }
  if (inputTruncated) {
    warnings.push({ code: 'input_truncated', severity: 'info', message: 'Draft exceeded 128 KB — only the first 128 KB was analyzed.' });
  }
  const status = wordCount === 0
    ? 'empty'
    : (warnings.some(w => w.severity === 'warn') ? 'needs-tightening' : 'looks-scannable');

  return {
    schema: 'cg-draft-audit.v1',
    status,
    subject,
    inputTruncated,
    readingLoad: {
      wordCount,
      paragraphCount: bodyParas.length,
      totalParagraphCount: built.paragraphs.length,
      quotedOrFooterCount: built.ignored,
      estimatedReadSeconds,
      estimatedReadLabel,
      loadLevel,
      wallOfTextParagraphs
    },
    structure: {
      firstCtaPara,
      firstDeadlinePara,
      firstActionPara,
      buriedAction,
      hasLaterBuriedAction,
      hasAudienceGate,
      missingAudienceGate,
      ctaCount: signals.ctaCount,
      deadlineCount: signals.deadlineCount,
      questionCount: signals.questionCount,
      ctas: signals.ctas,
      deadlines: signals.deadlines,
      questions: signals.questions,
      cves: signals.cves
    },
    workspaceCheck: {
      workspaceLoaded,
      tabularFileCount: plan.tabularFileCount,
      indexCapped: Boolean(idxCapped || hasTruncated || scanCapped),
      matchedItems: matches,
      partialMatches: filteredPartials,
      unmatchedIds,
      note: workspaceLoaded ? '' : 'No workspace tables loaded — drop a folder or pick a Role Sample to cross-check IDs and systems.'
    },
    warnings
  };
}

function msgStemToken(w) {
  let s = String(w || '').toLowerCase();
  if (s.length >= 6) {
    if (s.endsWith('ies') && s.length - 3 >= 4) s = s.slice(0, -3) + 'y';
    else if (s.endsWith('ied') && s.length - 3 >= 4) s = s.slice(0, -3) + 'y';
    else if (s.endsWith('ing') && s.length - 3 >= 4) s = s.slice(0, -3);
    else if (s.endsWith('ed') && s.length - 2 >= 4) s = s.slice(0, -2);
    else if (s.endsWith('es') && s.length - 2 >= 4) s = s.slice(0, -2);
    else if (s.endsWith('s') && !s.endsWith('ss') && s.length - 1 >= 4) s = s.slice(0, -1);
  } else if (s.length === 5 && s.endsWith('s') && !s.endsWith('ss') && !s.endsWith('is') && !s.endsWith('us')) {
    s = s.slice(0, -1);
  }
  return s;
}

function msgReplyKeyTerms(str) {
  const s = String(str || '');
  const ids = new Set(msgIdTerms(s, true));
  const cves = s.match(/\bCVE-\d{4}-\d{4,7}\b/gi) || [];
  for (const c of cves.slice(0, 20)) ids.add('cve:' + c.toUpperCase());
  const words = new Set();
  const rawByStem = new Map();
  for (const tok of msgTokenizeWords(s, 4000)) {
    if (tok.length < 3 || /^\d+$/.test(tok)) continue;
    const subToks = tok.indexOf('-') >= 0 ? [tok, ...tok.split('-')] : [tok];
    for (const part of subToks) {
      if (part.length < 3 || /^\d+$/.test(part)) continue;
      if (MSG_EN_STOP.has(part) || MSG_SHORT_STOP.has(part) || REPLY_CONTENT_EXTRA_STOP.has(part)) continue;
      const st = msgStemToken(part);
      if (st.length < 3 || MSG_EN_STOP.has(st) || MSG_SHORT_STOP.has(st) || REPLY_CONTENT_EXTRA_STOP.has(st)) continue;
      if (!words.has(st)) {
        words.add(st);
        rawByStem.set(st, part);
      }
    }
  }
  return { words, rawByStem, ids };
}

function msgSplitSentencesLinear(text) {
  const s = String(text || '');
  const out = [];
  const abbrevRe = /\b(?:mr|mrs|ms|dr|prof|sr|jr|vs|etc|jan|feb|mar|apr|jun|jul|aug|sep|sept|oct|nov|dec|dept|approx|est|fig|no|e\.g|i\.e)$/i;
  let start = 0;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch !== '.' && ch !== '!' && ch !== '?') continue;
    if (ch === '.') {
      const prev = i > 0 ? s[i - 1] : '';
      const next = i + 1 < s.length ? s[i + 1] : '';
      if (/\d/.test(prev) && /\d/.test(next)) continue;
      if (/[a-z0-9]/i.test(prev) && /[a-z0-9]/i.test(next)) continue;
      const beforeSeg = s.slice(Math.max(start, i - 16), i);
      if (abbrevRe.test(beforeSeg)) continue;
    }
    if (ch === '?') {
      const nextAfterQ = i + 1 < s.length ? s[i + 1] : '';
      if (nextAfterQ && !/[\s"'\u201d\u2019\u00bb)\]}*_`~]/.test(nextAfterQ)) continue;
    }
    const nextChar = i + 1 < s.length ? s[i + 1] : '';
    if (nextChar && !/[\s"'\u201d\u2019\u00bb)\]}*_`~]/.test(nextChar)) continue;
    let end = i + 1;
    while (end < s.length && (s[end] === '.' || s[end] === '!' || s[end] === '?')) end++;
    while (end < s.length && /["'\u201d\u2019\u00bb)\]}*_`~]/.test(s[end])) end++;
    const seg = s.slice(start, end).trim();
    if (seg) out.push(seg);
    start = end;
    i = end - 1;
  }
  const tail = s.slice(start).trim();
  if (tail) out.push(tail);
  return out;
}

function msgIsQuestionSentence(rawSent) {
  const full = String(rawSent || '').replace(/\s+/g, ' ').trim();
  const core = full.replace(/[\s"'\u201d\u2019\u00bb)\]}*_`~]+$/, '');
  if (!core.endsWith('?')) return false;
  const toks = core.split(/\s+/);
  const lastTok = toks[toks.length - 1] || '';
  if (/^(?:https?:\/\/|www\.)\S*\?$/i.test(lastTok) && !/^(?:can|could|would|will|should|shall|may|might|do|does|did|is|are|was|were|have|has|had|who|what|when|where|why|how|which|whose|whom|any|anyone|anybody)\b/i.test(core)) {
    return false;
  }
  return true;
}

function msgExtractReplyBody(repSrc) {
  const stripped = msgStripLeadingEmailHeaders(repSrc, '').bodyText;
  const lines = stripped.split('\n');
  const keptLines = [];
  let extraIgnored = 0;
  let sawGtLine = false;
  const isQuoteAttrLine = (s) => {
    if (s.length < 10 || s.length > 320 || !/:\s*$/.test(s)) return false;
    if (/^on\s+.{3,200}\bwrote\s*:\s*$/i.test(s)) return true;
    if (!/(?:\d|<[^>\s]+@[^>\s]+>)/.test(s)) return false;
    return /^(?:am\s+.{3,180}\bschrieb\s+.{1,120}|le\s+.{3,220}\ba\s+[eé]crit|el\s+.{3,220}\bescribi[oó]|il(?:\s+giorno)?\s+.{3,220}\bha\s+scritto|op\s+.{3,180}\bschreef\s+.{1,120}|em\s+.{3,220}\bescreveu|(?:dnia|w\s+dniu)\s+.{3,220}\bnapisa[lł](?:a|\(a\))?|den\s+.{3,180}\bskrev\s+.{1,120})\s*:\s*$/i.test(s);
  };
  const attrLeadRe = /^(?:on|am|le|el|il|op|em|dnia|w\s+dniu|den)\s+/i;
  const outlookDivRe = /^-{2,}\s*(?:original message|forwarded message|reply message|urspr[uü]ngliche nachricht|message d['’]origine|mensaje original|messaggio originale|oorspronkelijk bericht)\s*-{2,}$/i;
  const fromHdrRe = /^(?:from|von|de|van|da)\s*:\s*.+/i;
  const outlookHdrRe = /^(?:sent|date|to|cc|subject|gesendet|datum|an|betreff|envoy[eé]|[aà]|objet|enviado|fecha|para|asunto|verzonden|onderwerp|inviato|oggetto)\s*:/i;

  for (let i = 0; i < lines.length; i++) {
    const ln = lines[i];
    const tr = ln.trim();
    if (outlookDivRe.test(tr) || /^_{4,}\s*$/.test(tr)) {
      extraIgnored++;
      break;
    }
    if (fromHdrRe.test(msgUnwrapHdrEmphasis(tr))) {
      let nonEmptyChecked = 0;
      let looksLikeBlock = false;
      for (let k = i + 1; k < lines.length && nonEmptyChecked < 6; k++) {
        const nt = lines[k].trim();
        if (!nt) continue;
        nonEmptyChecked++;
        if (outlookHdrRe.test(msgUnwrapHdrEmphasis(nt))) { looksLikeBlock = true; break; }
      }
      if (looksLikeBlock) {
        extraIgnored++;
        break;
      }
    }
    let onEndIdx = -1;
    if (isQuoteAttrLine(tr)) onEndIdx = i;
    else if (i + 1 < lines.length && attrLeadRe.test(tr) && tr.length <= 200 && lines[i + 1].trim() && !/^\s*>/.test(lines[i + 1]) && isQuoteAttrLine(tr + ' ' + lines[i + 1].trim())) onEndIdx = i + 1;
    if (onEndIdx >= 0) {
      let hasGtBelow = false;
      for (let k = onEndIdx + 1; k < lines.length; k++) {
        if (/^\s*>/.test(lines[k])) { hasGtBelow = true; break; }
      }
      extraIgnored++;
      if (!hasGtBelow) break;
      keptLines.push('');
      i = onEndIdx;
      continue;
    }
    if (/^\s*>/.test(ln)) {
      sawGtLine = true;
      keptLines.push('');
      continue;
    }
    keptLines.push(ln);
  }
  const built = emlBuildParagraphs(keptLines.join('\n'), '');
  return {
    paragraphs: built.paragraphs,
    ignored: built.ignored + extraIgnored + (sawGtLine ? 1 : 0)
  };
}

function checkReplyCoverage(incomingText, replyText, opts = {}) {
  const rawInc = String(incomingText == null ? '' : incomingText);
  const rawRep = String(replyText == null ? '' : replyText);
  const incTrunc = rawInc.length > DRAFT_CHECK_MAX_CHARS;
  const repTrunc = rawRep.length > DRAFT_CHECK_MAX_CHARS;
  const incNorm = (incTrunc ? rawInc.slice(0, DRAFT_CHECK_MAX_CHARS) : rawInc).replace(/\r\n?/g, '\n');
  const repSrc = (repTrunc ? rawRep.slice(0, DRAFT_CHECK_MAX_CHARS) : rawRep).replace(/\r\n?/g, '\n');

  const incHdr = msgStripLeadingEmailHeaders(incNorm, '');
  let incBuilt = emlBuildParagraphs(incHdr.bodyText, incHdr.subject);
  if (incBuilt.bodyParaCount === 0 && /^\s*>/m.test(incHdr.bodyText)) {
    const unquoted = incHdr.bodyText.split('\n').map(l => l.replace(/^\s*>\s?/, '')).join('\n');
    const incHdr2 = msgStripLeadingEmailHeaders(unquoted, incHdr.subject);
    incBuilt = emlBuildParagraphs(incHdr2.bodyText, incHdr2.subject);
  }
  const repBuilt = msgExtractReplyBody(repSrc);
  const allPoints = [];
  const seenPoint = new Set();
  const listMarkerRe = /^\s*(?:[-*\u2022]|\d+[.)]|[a-z][.)])\s+/i;

  const pushCandidate = (para, text, isList) => {
    const fullClean = emlClean(text, 2400);
    if (fullClean.length < 8) return;
    if (fullClean.split(/\s+/).filter(Boolean).length < 2) return;
    const isQuestion = msgIsQuestionSentence(fullClean);
    const isAction = Boolean(emlFindCta(fullClean) || MSG_DEADLINE_RE.test(fullClean) || REPLY_ASK_RE.test(fullClean));
    let kind = '';
    if (isQuestion) kind = 'question';
    else if (isList) {
      if (isAction || /\b(?:tbd|todo|to-do|action|pending|needed|missing|blocker|follow[- ]?up|owner\s*:)\b/i.test(fullClean)) kind = 'list-item';
    } else if (isAction) kind = 'action';
    if (!kind) return;
    const normKey = fullClean.toLowerCase();
    if (seenPoint.has(normKey)) return;
    seenPoint.add(normKey);
    const dispText = fullClean.length <= 260 ? fullClean : (fullClean.slice(0, 150).trimEnd() + ' \u2026 ' + fullClean.slice(-105).trimStart());
    allPoints.push({ para, kind, text: dispText, fullText: fullClean });
  };

  for (const p of incBuilt.paragraphs) {
    if (p.zone !== 'body') continue;
    const stripped = emlStripBoilerplateSpans(p.text);
    if (!stripped) continue;
    const lines = stripped.split('\n');
    let buf = [];
    const flushBuf = () => {
      if (!buf.length) return;
      const joined = buf.join(' ');
      buf = [];
      for (const sent of msgSplitSentencesLinear(joined)) pushCandidate(p.para, sent, false);
    };
    for (const rawLn of lines) {
      const ln = rawLn.trim();
      if (!ln) { flushBuf(); continue; }
      if (listMarkerRe.test(ln)) {
        flushBuf();
        const itemTxt = ln.replace(listMarkerRe, '').trim();
        const sents = msgSplitSentencesLinear(itemTxt);
        if (sents.length > 1) {
          for (let si = 0; si < sents.length; si++) pushCandidate(p.para, sents[si], si === 0);
        } else {
          pushCandidate(p.para, itemTxt, true);
        }
      } else {
        buf.push(ln);
        if (/[?][\s"'\u201d\u2019\u00bb)\]}*_`~]*$/.test(ln)) flushBuf();
      }
    }
    flushBuf();
  }

  const totalDetectedPoints = allPoints.length;
  const maxPoints = (opts && Number(opts.maxPoints) > 0) ? Math.min(Number(opts.maxPoints), REPLY_COVERAGE_MAX_POINTS) : REPLY_COVERAGE_MAX_POINTS;
  const pointsTruncated = totalDetectedPoints > maxPoints;
  const keptPoints = allPoints.slice(0, maxPoints);

  const replyBodyText = repBuilt.paragraphs.filter(p => p.zone === 'body').map(p => p.text).join('\n');
  const hasReply = Boolean(replyBodyText.trim());
  const replyTerms = hasReply ? msgReplyKeyTerms(replyBodyText) : { words: new Set(), rawByStem: new Map(), ids: new Set() };

  let matchedCount = 0;
  let partialCount = 0;
  let unaddressedCount = 0;
  const points = keptPoints.map((pt, i) => {
    const ptTerms = msgReplyKeyTerms(pt.fullText || pt.text);
    if (!hasReply) {
      unaddressedCount++;
      return {
        index: i + 1,
        para: pt.para,
        kind: pt.kind,
        text: pt.text,
        status: 'unaddressed-in-draft',
        matchedTerms: [],
        missingIds: [...ptTerms.ids].map(x => x.replace(/^[a-z]+:/, '')).slice(0, 6)
      };
    }
    const matchedIds = [];
    const missingIds = [];
    for (const id of ptTerms.ids) {
      if (replyTerms.ids.has(id)) matchedIds.push(id);
      else missingIds.push(id);
    }
    const matchedWords = [];
    for (const st of ptTerms.words) {
      if (replyTerms.words.has(st)) matchedWords.push(st);
    }
    const matchedTerms = [];
    const seenTerm = new Set();
    for (const id of matchedIds) {
      const disp = id.replace(/^[a-z]+:/, '');
      if (!seenTerm.has(disp.toLowerCase())) { seenTerm.add(disp.toLowerCase()); matchedTerms.push(disp); }
    }
    for (const st of matchedWords) {
      const disp = ptTerms.rawByStem.get(st) || st;
      if (!seenTerm.has(disp.toLowerCase()) && matchedTerms.length < 8) { seenTerm.add(disp.toLowerCase()); matchedTerms.push(disp); }
    }
    const totalTerms = ptTerms.ids.size + ptTerms.words.size;
    const hitCount = matchedIds.length + matchedWords.length;
    let status = 'unaddressed-in-draft';
    if (ptTerms.ids.size > 0) {
      if (matchedIds.length === 0) status = 'unaddressed-in-draft';
      else if (missingIds.length > 0) status = 'partial-terms';
      else status = 'matched-terms';
    } else if (hitCount >= 2 || (totalTerms <= 3 && hitCount >= 1) || (totalTerms > 0 && hitCount / totalTerms >= 0.35)) {
      status = 'matched-terms';
    }
    if (status === 'matched-terms') matchedCount++;
    else if (status === 'partial-terms') partialCount++;
    else unaddressedCount++;
    return {
      index: i + 1,
      para: pt.para,
      kind: pt.kind,
      text: pt.text,
      status,
      matchedTerms: matchedTerms.slice(0, 8),
      missingIds: missingIds.map(x => x.replace(/^[a-z]+:/, '')).slice(0, 6)
    };
  });

  return {
    schema: 'cg-reply-coverage.v1',
    method: 'lexical-baseline',
    disclaimer: 'Plain-code keyword and ID overlap only (not semantic proof). Paraphrases or synonyms may appear unaddressed — use "Verify Reply Coverage in Chat" for meaning-level review.',
    incomingPointCount: points.length,
    totalDetectedPoints,
    pointsTruncated,
    noPointsDetected: Boolean(incNorm.trim() && points.length === 0),
    matchedCount,
    partialCount,
    unaddressedCount,
    ignoredIncomingZones: incBuilt.ignored,
    ignoredReplyQuotedZones: repBuilt.ignored,
    inputTruncated: Boolean(incTrunc || repTrunc),
    points
  };
}

function applyTriageHandled(triage, handledMap, skippedFiles) {
  const t = triage && Array.isArray(triage.items) ? triage : { schema: 'cg-message-triage.v1', messageCount: 0, counts: { applies: 0, needsReview: 0, likelySkip: 0 }, items: [] };
  const hm = handledMap && typeof handledMap === 'object' ? handledMap : {};
  const items = t.items.map(it => {
    const k = triageHandledKey(it.rel, it.hash);
    const legacyK = String(it.rel) + '::' + String(it.hash);
    const h = hm[k] || hm[legacyK];
    return { ...it, handled: Boolean(h), handledAt: h && h.handledAt ? String(h.handledAt) : '' };
  });
  const open = { applies: 0, highApplies: 0, needsReview: 0 };
  for (const it of items) {
    if (it.handled) continue;
    if (it.bucket === 'applies') { open.applies++; if (it.priority === 'high') open.highApplies++; }
    else if (it.bucket === 'needs-review') open.needsReview++;
  }
  const skipped = (Array.isArray(skippedFiles) ? skippedFiles : []).filter(f => f && (String(f.ext || '').toLowerCase() === '.eml' || /\.eml$/i.test(String(f.name || ''))));
  return { ...t, items, open, skippedEmlCount: skipped.length, skippedEml: skipped.slice(0, 10).map(f => ({ name: emlClean(f.name || '', 120), reason: String(f.reason || '') })) };
}

function parseHtmlClient(text) {
  const src = String(text || '').replace(/^\uFEFF/, '');
  const lineAt = buildLineIndex(src);
  const unesc = s => String(s || '')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&#39;|&#x27;|&apos;/gi, "'")
    .replace(/&quot;/gi, '"')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&amp;/gi, '&');
  const stripT = s => unesc(stripAngleTags(s, ' ')).replace(/\s+/g, ' ').trim();
  const titleBlk = findNamedTagBlocks(src, 'title', { caseInsensitive: true, maxHits: 1 })[0];
  const pageTitle = titleBlk ? stripT(titleBlk.body).slice(0, 80) : '';

  const ldHs = new Set(), ldRecs = [];
  for (const sBlk of findNamedTagBlocks(src, 'script', { caseInsensitive: true })) {
    if (!/\btype\s*=\s*["']application\/ld\+json["']/i.test(sBlk.attrs)) continue;
    const ln = lineAt(sBlk.start);
    try {
      const j = JSON.parse(sBlk.body.trim());
      const items = [];
      const collect = (nd, dp = 0) => {
        if (!nd || typeof nd !== 'object' || dp > 24) return;
        if (Array.isArray(nd)) { nd.forEach(x => collect(x, dp + 1)); return; }
        let nested = false;
        for (const k of ['@graph', 'department', 'member', 'employee', 'subOrganization', 'itemListElement', 'contactPoint']) {
          if (Array.isArray(nd[k]) && nd[k].some(x => x && typeof x === 'object')) {
            nested = true;
            nd[k].forEach(x => { if (x && typeof x === 'object') items.push(x); });
          }
        }
        if (!nested) items.push(nd);
      };
      collect(j, 0);
      items.forEach(it => {
        const fl = flattenClient(it);
        Object.keys(fl).forEach(k => ldHs.add(k));
        if (Object.keys(fl).length) ldRecs.push({ line: ln, fields: fl });
      });
    } catch {}
  }

  const cl = stripDelimitedBlocks(
    stripNamedTagBlocks(
      stripNamedTagBlocks(src, 'script', { caseInsensitive: true, keepLines: true }),
      'style',
      { caseInsensitive: true, keepLines: true }
    ),
    '<!--',
    '-->',
    true
  );

  const parsedTables = [];
  for (const tbl of findNamedTagBlocks(cl, 'table', { caseInsensitive: true, innermost: true, maxHits: 24 })) {
    const rawRows = [];
    for (const tr of findNamedTagBlocks(tbl.body, 'tr', { caseInsensitive: true, maxHits: 2000 })) {
      const cells = []; let hasTh = false;
      for (const cell of findAnyTagBlocks(tr.body, ['th', 'td'], { caseInsensitive: true })) {
        if (cell.tag === 'th') hasTh = true;
        let val = stripT(cell.body);
        const mm = cell.body.match(/href\s*=\s*["']mailto:([^"'?\s]+)/i);
        if (mm && !val.includes('@')) val = mm[1].toLowerCase();
        cells.push(val);
      }
      if (cells.length) rawRows.push({ cells, hasTh, lineNo: lineAt(tbl.bodyStart + tr.start) });
    }
    if (rawRows.length < 2) continue;
    const hdrIdx = rawRows.findIndex(r => r.hasTh);
    const useIdx = hdrIdx >= 0 ? hdrIdx : 0;
    if (rawRows[useIdx].cells.length < 2) continue;
    const headers = dedupHeadersClient(rawRows[useIdx].cells);
    const recs = [];
    for (let ri = useIdx + 1; ri < rawRows.length; ri++) {
      const obj = {};
      headers.forEach((hd, idx) => { obj[hd] = rawRows[ri].cells[idx] ?? ''; });
      if (Object.values(obj).some(Boolean)) recs.push({ line: rawRows[ri].lineNo, fields: obj });
    }
    if (recs.length) parsedTables.push({ headers, records: recs });
  }
  if (parsedTables.length) {
    parsedTables.sort((a, b) => (b.records.length * b.headers.length) - (a.records.length * a.headers.length));
    return { headers: parsedTables[0].headers, records: parsedTables[0].records, structurePath: pageTitle ? ('html:table (' + pageTitle.slice(0, 44) + ')') : 'html:table[]' };
  }
  if (ldRecs.length) {
    return { headers: [...ldHs], records: ldRecs, structurePath: pageTitle ? ('html:json-ld (' + pageTitle.slice(0, 44) + ')') : 'html:json-ld[]' };
  }

  const cRecs = [], seenE = new Set(), lines = cl.split(/\r?\n/);
  let curH = pageTitle || 'Page Body';
  lines.forEach((ln, idx) => {
    const hBlk = findAnyTagBlocks(ln, ['h1', 'h2', 'h3'], { caseInsensitive: true, maxHits: 1 })[0];
    if (hBlk) { const ht = stripT(hBlk.body); if (ht) curH = ht.slice(0, 80); }
    findEmails(ln).forEach(em => {
      const lowE = em.toLowerCase();
      if (seenE.has(lowE)) return;
      seenE.add(lowE);
      cRecs.push({ line: idx + 1, fields: { page_title: pageTitle || 'Webpage', section: curH, email: lowE, excerpt: stripT(ln).slice(0, 140) } });
    });
  });
  if (cRecs.length) return { headers: ['page_title', 'section', 'email', 'excerpt'], records: cRecs, structurePath: 'html:contacts[]' };

  const hRecs = [];
  for (const hBlk of findAnyTagBlocks(cl, ['h1', 'h2', 'h3'], { caseInsensitive: true, maxHits: 60 })) {
    const txt = stripT(hBlk.body);
    if (txt) hRecs.push({ line: lineAt(hBlk.start), fields: { page_title: pageTitle || 'Webpage', level: hBlk.tag.toUpperCase(), heading: txt.slice(0, 120) } });
  }
  return { headers: hRecs.length ? ['page_title', 'level', 'heading'] : [], records: hRecs, structurePath: pageTitle ? ('html:outline (' + pageTitle.slice(0, 44) + ')') : 'html:outline' };
}

function deconstructClientFiles(fileObjs, rootName) {
  const ccRe = /^CC-\d+/i;
  const assetRe = /^[A-Z]{2,5}-\d{3,6}$/;
  const sumRowRe = /^(?:grand\s+)?(?:sub-?\s*)?totals?$/i;
  const normH = s => String(s || '').trim().toLowerCase().replace(/[^a-z0-9]+/g, '_');
  const getEmail = raw => {
    const s = String(raw ?? '').trim();
    if (!s) return '';
    if (isWholeEmail(s)) return s.toLowerCase();
    return (firstEmail(s) || s).toLowerCase();
  };
  const totSumRe = /\b(?:grand\s+|sub-?\s*)?totals?\b:?/i;
  const fastSumNumRe = /^[+-]?[$€£¥₹₩₺฿₽₱₫₪₴₦₵₸₼₾]?\d{1,12}(?:\.\d{1,2})?$/;
  const isSumRow = (fields, headers) => {
    let checked = 0;
    for (const hd of headers || []) {
      const raw = fields && fields[hd];
      if (raw == null || raw === '') continue;
      const v = typeof raw === 'string' ? raw.trim() : String(raw).trim();
      if (!v) continue;
      if (fastSumNumRe.test(v)) continue;
      if (v.length <= 48 && totSumRe.test(v)) return true;
      if (parseMoneyClient(v) !== null) continue;
      checked++;
      if (checked >= 3) break;
    }
    return false;
  };

  const files = [];
  const folderMap = new Map();

  for (let i = 0; i < fileObjs.length; i++) {
    const f = fileObjs[i];
    const rel = String(f.rel || f.name).replace(/\\/g, '/');
    const baseRel = rel.includes('#') ? rel.slice(0, rel.indexOf('#')) : rel;
    const dot = baseRel.lastIndexOf('.');
    const ext = f.ext || (dot >= 0 ? baseRel.slice(dot).toLowerCase() : '');
    const folder = baseRel.includes('/') ? baseRel.slice(0, baseRel.lastIndexOf('/')) : '.';
    const name = baseRel.includes('/') ? baseRel.slice(baseRel.lastIndexOf('/') + 1) : baseRel;
    const text = String(f.text || '');

    let format = 'TEXT';
    let parsed = { headers: [], records: [], structurePath: 'text' };

    if (ext === '.csv') {
      format = 'CSV'; parsed = parseCsvClient(text);
    } else if (ext === '.tsv') {
      format = 'TSV';
      const ls = text.replace(/^\uFEFF/, '').split(/\r?\n/).filter(l => l.trim());
      if (ls.length) {
        const headers = ls[0].split('\t').map(x => x.trim());
        const records = ls.slice(1).map((l, idx) => {
          const cs = l.split('\t').map(x => x.trim());
          const obj = {}; headers.forEach((hd, ci) => { obj[hd] = cs[ci] ?? ''; });
          return { line: idx + 2, fields: obj };
        });
        parsed = { headers, records, structurePath: 'tab-rows[]' };
      }
    } else if (ext === '.json' || ext === '.jsonc') {
      format = ext === '.jsonc' ? 'JSONC' : 'JSON';
      try {
        let jSrc = text.replace(/^\uFEFF/, '');
        if (ext === '.jsonc') {
          let out = '', inS = false, esc = false;
          for (let ci = 0; ci < jSrc.length; ci++) {
            const ch = jSrc[ci], nx = jSrc[ci + 1];
            if (inS) { out += ch; if (esc) esc = false; else if (ch === '\\') esc = true; else if (ch === '"') inS = false; continue; }
            if (ch === '"') { inS = true; out += ch; continue; }
            if (ch === '/' && nx === '/') { while (ci < jSrc.length && jSrc[ci] !== '\n') ci++; out += '\n'; continue; }
            if (ch === '/' && nx === '*') { ci += 2; while (ci + 1 < jSrc.length && !(jSrc[ci] === '*' && jSrc[ci + 1] === '/')) ci++; ci++; continue; }
            out += ch;
          }
          jSrc = out.replace(/,\s*([}\]])/g, '$1');
        }
        const j = JSON.parse(jSrc);
        let best = null, bp = '$';
        const walk = (n, p) => {
          if (Array.isArray(n)) {
            const os = n.filter(x => x && typeof x === 'object' && !Array.isArray(x));
            if (os.length && (!best || os.length > best.length)) { best = os; bp = p + '[]'; }
            return;
          }
          if (n && typeof n === 'object') for (const [k, v] of Object.entries(n)) walk(v, p === '$' ? k : p + '.' + k);
        };
        walk(j, '$');
        const list = best || (j && typeof j === 'object' ? [j] : []);
        const hs = new Set();
        const records = list.map((it, idx) => {
          const fl = flattenClient(it); Object.keys(fl).forEach(k => hs.add(k));
          return { line: idx + 1, fields: fl };
        });
        parsed = { headers: [...hs], records, structurePath: best ? bp : 'root' };
      } catch {}
    } else if (ext === '.rdp') {
      format = 'RDP';
      const kv = {};
      for (const raw of text.replace(/^\uFEFF/, '').split(/\r?\n/)) {
        const m = raw.trim().match(/^([^:]+):[a-z]:(.*)$/i);
        if (m) kv[m[1].trim().toLowerCase()] = m[2].trim();
      }
      const host = kv['full address'] || kv['alternate full address'] || '';
      const user = kv['username'] || '';
      const dom = kv['domain'] || '';
      parsed = {
        headers: ['Host', 'Gateway', 'Username', 'Alternate Shell', 'Keys Count'],
        records: Object.keys(kv).length ? [{ line: 1, fields: { Host: host, Gateway: kv['gatewayhostname'] || '', Username: dom && user && !user.includes('\\') ? (dom + '\\' + user) : user, 'Alternate Shell': kv['alternate shell'] || '', 'Keys Count': String(Object.keys(kv).length) } }] : [],
        structurePath: 'rdp.connection'
      };
    } else if (ext === '.rtf') {
      format = 'RTF';
      const skipD = new Set(['fonttbl', 'colortbl', 'stylesheet', 'info', 'pict', 'header', 'footer', 'listtable', 'listoverridetable', 'revtbl', 'rsidtbl']);
      let out = '', skD = 0, ri = 0;
      while (ri < text.length) {
        const ch = text[ri];
        if (ch === '{') { if (skD > 0) skD++; ri++; if (text[ri] === '\\' && text[ri + 1] === '*') { if (skD === 0) skD = 1; ri += 2; } continue; }
        if (ch === '}') { if (skD > 0) skD--; ri++; continue; }
        if (ch === '\r' || ch === '\n') { ri++; continue; }
        if (ch === '\\') {
          ri++; if (ri >= text.length) break;
          const c = text[ri];
          if (c === '\\' || c === '{' || c === '}') { if (!skD) out += c; ri++; continue; }
          if (c === "'") { const hx = text.slice(ri + 1, ri + 3); if (/^[0-9a-f]{2}$/i.test(hx)) { const cd = parseInt(hx, 16); if (!skD && cd >= 32) out += String.fromCharCode(cd); ri += 3; } else ri++; continue; }
          if (c === '~') { if (!skD) out += ' '; ri++; continue; }
          let w = ''; while (ri < text.length && /[a-z]/i.test(text[ri])) w += text[ri++];
          let pr = ''; if (text[ri] === '-' || /\d/.test(text[ri])) { if (text[ri] === '-') pr += text[ri++]; while (ri < text.length && /\d/.test(text[ri])) pr += text[ri++]; }
          if (text[ri] === ' ') ri++;
          if (skipD.has(w.toLowerCase()) && skD === 0) { skD = 1; continue; }
          if (!skD) { if (w === 'par' || w === 'line') out += '\n'; else if (w === 'tab') out += '\t'; else if (w === 'u' && pr) { let cp = Number(pr); if (cp < 0) cp += 65536; if (cp >= 32 && cp <= 0xffff) out += String.fromCharCode(cp); if (text[ri] === '?') ri++; } }
          continue;
        }
        if (!skD) out += ch;
        ri++;
      }
      const rLines = out.split(/\r?\n/).map(l => l.replace(/\s+/g, ' ').trim()).filter(Boolean);
      parsed = {
        headers: ['Line', 'Text', 'Email', 'Amount'],
        records: rLines.slice(0, 300).map((ln, idx) => ({ line: idx + 1, fields: { Line: String(idx + 1), Text: ln.slice(0, 320), Email: firstEmail(ln), Amount: (ln.match(/-?\$[\d,]+(?:\.\d{2})?/) || [''])[0] } })),
        structurePath: 'rtf.paragraphs[]'
      };
    } else if (ext === '.jsonl' || ext === '.ndjson') {
      format = 'JSONL';
      const ls = text.replace(/^\uFEFF/, '').split(/\r?\n/);
      const hs = new Set(), records = [];
      ls.forEach((l, idx) => {
        if (!l.trim()) return;
        try {
          const o = JSON.parse(l.trim());
          if (o && typeof o === 'object' && !Array.isArray(o)) {
            const fl = flattenClient(o); Object.keys(fl).forEach(k => hs.add(k));
            records.push({ line: idx + 1, fields: fl });
          }
        } catch {}
      });
      parsed = { headers: [...hs], records, structurePath: 'lines[]' };
    } else if (ext === '.xml') {
      format = 'XML';
      const cl = stripDelimitedBlocks(stripDelimitedBlocks(text, '<?', '?>'), '<!--', '-->');
      const rootCloseMap = buildCloseTagIndex(cl);
      const openTagRe = /<([A-Za-z_][\w:.-]*)/y;
      let rootTag = '', innerStart = -1, innerEnd = -1, rp = 0, rootCachedGt = -1;
      while (rp < cl.length) {
        const lt = cl.indexOf('<', rp);
        if (lt < 0) break;
        openTagRe.lastIndex = lt;
        const tm = openTagRe.exec(cl);
        if (!tm) { rp = lt + 1; continue; }
        const tag = tm[1];
        const afterName = lt + tm[0].length;
        const ch = cl[afterName];
        if (ch !== '>' && !/\s/.test(ch || '')) { rp = lt + 1; continue; }
        const gt = afterName <= rootCachedGt ? rootCachedGt : (rootCachedGt = cl.indexOf('>', afterName));
        if (gt < 0) break;
        const arr = rootCloseMap.get(tag);
        if (arr && arr[arr.length - 1] > gt) {
          rootTag = tag;
          innerStart = gt + 1;
          innerEnd = arr[arr.length - 1];
          break;
        }
        rp = lt + 1;
      }
      if (rootTag) {
        const inner = cl.slice(innerStart, innerEnd);
        const lineAt = buildLineIndex(cl);
        const innerCloseMap = buildCloseTagIndex(inner);
        const blocks = [], counts = new Map();
        let pos = 0, cachedGt = -1;
        while (pos < inner.length) {
          const lt = inner.indexOf('<', pos);
          if (lt < 0) break;
          openTagRe.lastIndex = lt;
          const tm = openTagRe.exec(inner);
          if (!tm) { pos = lt + 1; continue; }
          const tag = tm[1];
          const afterName = lt + tm[0].length;
          const ch = inner[afterName];
          if (ch !== '>' && !/\s/.test(ch || '')) { pos = lt + 1; continue; }
          const gt = afterName <= cachedGt ? cachedGt : (cachedGt = inner.indexOf('>', afterName));
          if (gt < 0) break;
          const closePos = firstCloseAfter(innerCloseMap, tag, gt + 1);
          if (closePos < 0) { pos = lt + 1; continue; }
          counts.set(tag, (counts.get(tag) || 0) + 1);
          blocks.push({ tag, attrs: inner.slice(afterName, gt), body: inner.slice(gt + 1, closePos), line: lineAt(innerStart + lt) });
          pos = closePos + tag.length + 3;
        }
        let bt = blocks[0] ? blocks[0].tag : '', bc = 0;
        for (const [t, c] of counts.entries()) if (c > bc) { bt = t; bc = c; }
        const hs = new Set(), records = [];
        for (const b of blocks.filter(x => x.tag === bt)) {
          const obj = {};
          for (const [ak, av] of findXmlAttrs(b.attrs)) { obj[ak] = av.trim(); hs.add(ak); }
          for (const [lk, lv] of findXmlLeaves(b.body)) { obj[lk] = lv.trim(); hs.add(lk); }
          if (Object.keys(obj).length) records.push({ line: b.line, fields: obj });
        }
        parsed = { headers: [...hs], records, structurePath: rootTag + '.' + bt + '[]' };
      }
    } else if (ext === '.yaml' || ext === '.yml') {
      format = 'YAML';
      const ls = text.replace(/^\uFEFF/, '').split(/\r?\n/);
      const hs = new Set(), records = []; let sec = 'root', curRec = null;
      const unq = v => String(v || '').trim().replace(/^["']|["']$/g, '');
      ls.forEach((raw, idx) => {
        const tr = raw.trim(); if (!tr || tr.startsWith('#')) return;
        const ind = raw.match(/^\s*/)[0].length;
        if (ind === 0 && /^[A-Za-z0-9_.-]+\s*:\s*$/.test(tr)) {
          if (curRec) { records.push(curRec); curRec = null; }
          sec = tr.replace(/:\s*$/, ''); return;
        }
        const li = raw.match(/^\s*-\s+([A-Za-z0-9_.-]+)\s*:\s*(.*)$/);
        if (li) { if (curRec) records.push(curRec); curRec = { line: idx + 1, fields: { [li[1].trim()]: unq(li[2]) } }; hs.add(li[1].trim()); return; }
        const kv = raw.match(/^\s+([A-Za-z0-9_.-]+)\s*:\s*(.*)$/);
        if (kv && curRec) { curRec.fields[kv[1].trim()] = unq(kv[2]); hs.add(kv[1].trim()); }
      });
      if (curRec) records.push(curRec);
      parsed = { headers: [...hs], records, structurePath: sec + '[]' };
    } else if (ext === '.ini' || ext === '.toml') {
      format = ext === '.toml' ? 'TOML' : 'INI';
      const ls = text.replace(/^\uFEFF/, '').split(/\r?\n/);
      const records = []; let sec = 'default';
      ls.forEach((l, idx) => {
        const tr = l.trim(); if (!tr || tr.startsWith(';') || tr.startsWith('#')) return;
        const sm = tr.match(/^\[([^\]]+)\]$/); if (sm) { sec = sm[1].trim(); return; }
        const eq = tr.indexOf('=');
        if (eq > 0) records.push({ line: idx + 1, fields: { section: sec, key: tr.slice(0, eq).trim(), value: tr.slice(eq + 1).trim().replace(/^["']|["']$/g, '') } });
      });
      parsed = { headers: records.length ? ['section', 'key', 'value'] : [], records, structurePath: '[sections]' };
    } else if (ext === '.md') {
      format = 'MD';
      const ls = text.replace(/^\uFEFF/, '').split(/\r?\n/);
      const hs = new Set(), records = [];
      const splitR = l => l.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map(c => c.trim());
      for (let li = 0; li < ls.length; li++) {
        if (ls[li].trim().startsWith('|') && li + 1 < ls.length && /^\|?[\s:-]+\|[\s|:-]*$/.test(ls[li + 1].trim())) {
          const headers = splitR(ls[li]); headers.forEach(x => hs.add(x));
          li += 2;
          while (li < ls.length && ls[li].trim().startsWith('|')) {
            const cols = splitR(ls[li]); const obj = {};
            headers.forEach((hd, ci) => { obj[hd] = cols[ci] ?? ''; });
            records.push({ line: li + 1, fields: obj }); li++;
          }
          li--;
        }
      }
      parsed = { headers: [...hs], records, structurePath: 'md-table' };
    } else if (ext === '.sql') {
      format = 'SQL';
      const schemas = new Map();
      let cm; const cre = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`"[]?([A-Za-z_][\w.-]*)[`"\]]?\s*\(([\s\S]*?)\)\s*;/gi;
      while ((cm = cre.exec(text)) !== null) {
        const cols = [];
        cm[2].split(/\r?\n/).forEach(ln => {
          const tr = ln.trim().replace(/,$/, '');
          if (!tr || /^(PRIMARY|FOREIGN|UNIQUE|KEY|INDEX|CONSTRAINT|CHECK|--)/i.test(tr)) return;
          const mm = tr.match(/^[`"[]?([A-Za-z_][\w]*)[`"\]]?\s+/);
          if (mm) cols.push(mm[1]);
        });
        if (cols.length) schemas.set(cm[1].toLowerCase(), cols);
      }
      const hs = new Set(), records = []; let tblName = '';
      let im; const ire = /INSERT\s+INTO\s+[`"[]?([A-Za-z_][\w.-]*)[`"\]]?\s*(?:\(([^)]*)\))?\s*VALUES\s*([\s\S]*?);/gi;
      while ((im = ire.exec(text)) !== null) {
        if (!tblName) tblName = im[1];
        const cols = im[2] ? im[2].split(',').map(c => c.trim().replace(/^[`"[]|[`"\]]$/g, '')) : (schemas.get(im[1].toLowerCase()) || []);
        const baseLn = text.slice(0, im.index).split(/\r?\n/).length;
        const tups = []; let inQ = false, dp = 0, curT = '';
        for (let ci = 0; ci < im[3].length; ci++) {
          const ch = im[3][ci];
          if (inQ) { curT += ch; if (ch === "'" && im[3][ci + 1] === "'") { curT += "'"; ci++; } else if (ch === "'") inQ = false; }
          else if (ch === "'") { inQ = true; curT += ch; }
          else if (ch === '(') { if (dp === 0) curT = ''; else curT += ch; dp++; }
          else if (ch === ')') { dp--; if (dp === 0) tups.push(curT); else curT += ch; }
          else if (dp > 0) curT += ch;
        }
        tups.forEach((tp, ti) => {
          const vals = []; let iq = false, cv = '';
          for (let ci = 0; ci < tp.length; ci++) {
            const ch = tp[ci];
            if (iq) { if (ch === "'" && tp[ci + 1] === "'") { cv += "'"; ci++; } else if (ch === "'") iq = false; else cv += ch; }
            else if (ch === "'") iq = true;
            else if (ch === ',') { const v = cv.trim(); vals.push(/^null$/i.test(v) ? '' : v); cv = ''; }
            else cv += ch;
          }
          const lv = cv.trim(); vals.push(/^null$/i.test(lv) ? '' : lv);
          const rh = cols.length ? cols : vals.map((_, k) => 'col_' + (k + 1));
          const obj = {}; rh.forEach((hd, k) => { hs.add(hd); obj[hd] = vals[k] ?? ''; });
          records.push({ line: baseLn + ti, fields: obj });
        });
      }
      parsed = { headers: [...hs], records, structurePath: tblName ? ('sql:' + tblName + '[]') : 'sql' };
    } else if (ext === '.eml') {
      format = 'EML';
      const msg = emlParseMessage(text, f.rawBytes || null);
      const mm = msg.messageMeta;
      const scanAll = msg.headText + '\n\n' + msg.scanText;
      const ems = [...new Set(findEmails(scanAll).map(x => x.toLowerCase()))];
      const ccs = [...new Set((scanAll.match(/\bCC-\d+\b/gi) || []).map(x => x.toUpperCase()))];
      const ass = [...new Set((scanAll.match(/\b(?!CC-|OFF-)[A-Z]{2,5}-\d{3,6}\b/g) || []))];
      const fromAddr = (firstEmail(msg.from) || msg.from || '').toLowerCase();
      const base = { from: fromAddr, to: mm.to || '', date: mm.date || '', subject: msg.subject || '(no subject)', cost_center: ccs[0] || '', asset_tag: ass[0] || '', excerpt: (msg.fullText || '').replace(/\s+/g, ' ').trim().slice(0, 220) };
      const records = [{ line: 1, fields: { ...base, person: fromAddr || ems[0] || '' } }];
      ems.filter(e => e !== fromAddr).slice(0, 8).forEach(e => records.push({ line: 1, fields: { ...base, person: e } }));
      parsed = { headers: ['person', 'from', 'to', 'date', 'subject', 'cost_center', 'asset_tag', 'excerpt'], records, structurePath: 'rfc822:email', messageMeta: mm };
    } else if (ext === '.html' || ext === '.htm') {
      format = 'HTML';
      parsed = parseHtmlClient(text);
    } else if (ext === '.log' || ext === '.txt') {
      format = ext === '.log' ? 'LOG' : 'TEXT';
      const ls = text.replace(/^\uFEFF/, '').split(/\r?\n/);
      const hs = new Set(), records = [];
      ls.forEach((ln, idx) => {
        const tr = ln.trim(); if (!tr || tr.startsWith('#')) return;
        const obj = {};
        const tm = tr.match(/^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+/);
        if (tm) { obj.timestamp = tm[1]; hs.add('timestamp'); }
        let gotKv = false;
        for (const [k, v] of findKeyValues(tr)) { gotKv = true; obj[k] = v; hs.add(k); }
        if (!gotKv) {
          const em = firstEmail(tr);
          const ip = tr.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
          const as = tr.match(/\b[A-Z]{2,5}-\d{3,6}\b/);
          if (em) { obj.email = em; hs.add('email'); }
          if (ip) { obj.ip = ip[0]; hs.add('ip'); }
          if (as) { obj.asset = as[0]; hs.add('asset'); }
          obj.message = tr.slice(0, 160); hs.add('message');
        }
        if (Object.keys(obj).length) records.push({ line: idx + 1, fields: obj });
      });
      parsed = { headers: [...hs], records, structurePath: 'log-events[]' };
    } else if (f.preParsed) {
      format = f.format || 'XLSX';
      parsed = f.preParsed;
    }

    const isDocPseudo = format === 'PDF' || format === 'RTF' || format === 'PPTX' || /^(pdf|rtf|pptx)\./i.test(String(parsed.structurePath || ''));
    const fieldDims = {}, joinFields = {};
    let moneyRowCount = 0;
    const curCols = isDocPseudo ? [] : detectCurrencyColsClient(parsed.headers, parsed.records);
    const curColsSet = new Set(curCols);
    const curPairing = buildCurrencyColPairingClient(parsed.headers, curCols, parsed.records);
    const rowCursByCol = new Map();
    for (const cc of curCols) rowCursByCol.set(cc, parsed.records.map(r => r.fields[cc]));
    const isTabular = !isDocPseudo && format !== 'EML' && format !== 'TEXT' && format !== 'LOG' && format !== 'INI' && format !== 'TOML';
    const colCache = new Map();
    for (const hd of parsed.headers) {
      if (curColsSet.has(hd)) { fieldDims[hd] = 'attribute'; continue; }
      const rawVals = parsed.records.map(r => String(r.fields[hd] ?? '').trim());
      const vals = rawVals.filter(v => v && !CLIENT_EMPTY_PLACEHOLDER_RE.test(v));
      const nh = normH(hd);
      const w = splitWordsClient(hd);
      let dim = 'attribute';
      const emailHits = vals.filter(v => firstEmail(v)).length;
      if (emailHits > 0 && (isDocPseudo ? w === 'email' : emailHits >= Math.ceil(vals.length * 0.5))) dim = 'person';
      else if (!isDocPseudo && /^(email|person|assigned_to|owner_email|billing_contact|user_email|profile_email|upn|samaccountname|approver_email|finance_lead|published_contact)$/.test(nh)) dim = 'person';
      else if (!isDocPseudo && (vals.filter(v => ccRe.test(v)).length >= Math.max(1, Math.ceil(vals.length * 0.5)) || /(cost_center|gl_code|gl_account|account_code|fund_code|^fund$|^dept$|^department$|dept_code|org_unit|budget_code|division|program)/.test(nh))) dim = 'cost_center';
      else if (!isDocPseudo && (vals.filter(v => assetRe.test(v) && !ccRe.test(v) && !/^OFF-/i.test(v)).length >= Math.max(1, Math.ceil(vals.length * 0.5)) || /^(asset_tag|asset_id|device_id|serial|serial_number)$/.test(nh))) dim = 'asset';
      else if (!CLIENT_FREE_TEXT_COL_RE.test(w) && !CLIENT_NON_MONEY_HDR_RE.test(w) && vals.length > 0) {
        const hdrCur = detectHeaderCurrencyClient(hd);
        const pInfo = curPairing.get(hd) || { curCol: null, ambiguous: false };
        const hRowCurs = pInfo.curCol ? (rowCursByCol.get(pInfo.curCol) || null) : null;
        const colFmt = analyzeColNumFmtClient(rawVals, {
          header: hd,
          rowCurrencies: hRowCurs,
          ...(pInfo.ambiguous ? { ambiguousCurrencyColumn: true, ambiguousCurrencies: pInfo.ambiguousCurrencies } : {})
        });
        const dc = colFmt.decimalComma;
        let mHits = 0, dHits = 0;
        for (let vi = 0; vi < vals.length; vi++) {
          const v = vals[vi];
          if (parseMoneyClient(v, { decimalComma: dc }) !== null) {
            mHits++;
            if (isMoneyEvidenceClient(v)) dHits++;
          }
        }
        colCache.set(hd, { rawVals, colFmt });
        const ratioOk = mHits >= Math.ceil(vals.length * 0.6);
        if (isDocPseudo ? (w === 'amount' && dHits > 0 && ratioOk) : (ratioOk && (CLIENT_MONEY_HDR_RE.test(w) || hdrCur || dHits >= Math.ceil(vals.length * 0.6)))) {
          dim = 'money';
          if (mHits > moneyRowCount) moneyRowCount = mHits;
        }
      }
      if (!colCache.has(hd)) colCache.set(hd, { rawVals, colFmt: null });
      if (dim === 'attribute' && !isDocPseudo && /(^|_)(status|state|action)$/.test(nh)) dim = 'status';
      fieldDims[hd] = dim;
      if ((dim === 'person' || dim === 'asset' || dim === 'cost_center') && !joinFields[dim]) joinFields[dim] = hd;
    }

    const low = rel.toLowerCase();
    const dset = new Set(Object.values(fieldDims));
    let role = 'reference';
    if (format === 'HTML' || /\.html?$/i.test(low)) role = 'public_web';
    else if (format === 'EML' || /\.eml$/.test(low)) role = 'email';
    else if (format === 'LOG' || /security|auth|audit|vpn|\.log$/.test(low)) role = 'security_log';
    else if (format === 'SQL') role = 'database';
    else if (/exception|waiver|contractor/.test(low)) role = 'exception';
    else if (format === 'RDP') role = 'inventory';
    else if (isDocPseudo) role = 'document';
    else if (format === 'INI' || /policy|config|rule/.test(low)) role = 'policy';
    else if (/offboard|ticket|itsm/.test(low)) role = 'offboarding';
    else if (/billing|seat|invoice|vendor/.test(low) && dset.has('person') && dset.has('money')) role = 'billing';
    else if (/budget|approver|ledger|catalog|service|department|actuals|forecast/.test(low)) role = 'catalog';
    else if (/sso|identity|directory|hr/.test(low) && dset.has('person')) role = 'identity';
    else if (/inventory|endpoint|device|hardware|asset/.test(low) && dset.has('asset')) role = 'inventory';
    else if (dset.has('person') && dset.has('money') && moneyRowCount >= 2) role = 'billing';
    else if (dset.has('asset')) role = 'inventory';
    else if (dset.has('cost_center')) role = 'catalog';

    const id = 'file-' + (i + 1);
    const moneyField = parsed.headers.find(hd => fieldDims[hd] === 'money') || null;
    const statusField = parsed.headers.find(hd => fieldDims[hd] === 'status') || null;

    // Pre-compute full-dataset numeric totals & duplicate checks before slicing preview to 200 rows
    const dataRows = []; let excludedSummaryRows = 0;
    for (const r of parsed.records) {
      if (isSumRow(r.fields, parsed.headers)) { excludedSummaryRows++; continue; }
      dataRows.push(r);
    }
    const numCols = [];
    const dataRowCursByCol = new Map();
    for (const cc of curCols) dataRowCursByCol.set(cc, excludedSummaryRows === 0 ? rowCursByCol.get(cc) : dataRows.map(r => r.fields[cc]));
    for (const hd of parsed.headers) {
      if (curColsSet.has(hd)) continue;
      const dm = fieldDims[hd];
      if (dm === 'person' || dm === 'asset' || dm === 'cost_center' || dm === 'status') continue;
      const w = splitWordsClient(hd);
      if (CLIENT_FREE_TEXT_COL_RE.test(w)) continue;
      if (isDocPseudo && w !== 'amount') continue;
      const cachedCol = excludedSummaryRows === 0 ? colCache.get(hd) : null;
      const rawAligned = (cachedCol && cachedCol.rawVals) ? cachedCol.rawVals : dataRows.map(r => String(r.fields[hd] ?? '').trim());
      let nonEmpty = 0, placeholderCount = 0, blankCount = 0;
      const colVals = [];
      for (let ri = 0; ri < rawAligned.length; ri++) {
        const rv = rawAligned[ri];
        if (!rv) { blankCount++; continue; }
        if (CLIENT_EMPTY_PLACEHOLDER_RE.test(rv)) { placeholderCount++; continue; }
        colVals.push(rv);
        nonEmpty++;
      }
      if (!nonEmpty) continue;
      const pInfo = curPairing.get(hd) || { curCol: null, ambiguous: false };
      const dataRowCurs = pInfo.curCol ? (dataRowCursByCol.get(pInfo.curCol) || null) : null;
      const numFmt = (cachedCol && cachedCol.colFmt) ? cachedCol.colFmt : analyzeColNumFmtClient(rawAligned, {
        header: hd,
        rowCurrencies: dataRowCurs,
        ...(pInfo.ambiguous ? { ambiguousCurrencyColumn: true, ambiguousCurrencies: pInfo.ambiguousCurrencies } : {})
      });
      let sumCents = 0, cnt = 0, dollarCount = 0;
      for (let ri = 0; ri < colVals.length; ri++) {
        const raw = colVals[ri];
        if (isMoneyEvidenceClient(raw)) dollarCount++;
        const c = parseMoneyClient(raw, { decimalComma: numFmt.decimalComma });
        if (c !== null) {
          sumCents += c;
          cnt++;
        }
      }
      const skippedCount = placeholderCount + blankCount;
      const hasMoneyHeader = CLIENT_MONEY_HDR_RE.test(w) && !CLIENT_NON_MONEY_HDR_RE.test(w);
      const mixedCurMoney = numFmt.mixedCurrency && (hasMoneyHeader || dollarCount >= 2 || dm === 'money');
      const unreadableMoney = isTabular && (hasMoneyHeader || dollarCount >= 2) && (cnt === 0 || cnt < nonEmpty);
      if (!cnt && !mixedCurMoney && !unreadableMoney) continue;
      const parseRatio = cnt / nonEmpty;
      const dollarRatio = cnt ? (dollarCount / cnt) : (dollarCount / nonEmpty);
      const isMoney = mixedCurMoney || (isTabular && hasMoneyHeader && cnt === 0) || (parseRatio >= 0.6 && (dollarRatio >= 0.5 || (dm === 'money' && hasMoneyHeader) || (numFmt.headerCurrency && hasMoneyHeader)));
      const isCountHint = !isMoney && CLIENT_TRAILING_COUNT_RE.test(w);
      if (isMoney) {
        const unparsedCount = nonEmpty - cnt;
        const unsummable = numFmt.mixedCurrency || numFmt.mixedNumberFormat || numFmt.ambiguousNumberFormat || (isTabular && unparsedCount > 0) || (isTabular && cnt === 0);
        if (unsummable) {
          numCols.push({
            header: hd, sumCents: null, isMoney: true, unitVerified: false, fromDocument: isDocPseudo,
            count: cnt, unparsedCount,
            ...(skippedCount > 0 ? { skippedCount, skippedPlaceholderCount: placeholderCount } : {}),
            currency: numFmt.mixedCurrency ? null : numFmt.currency,
            currencies: numFmt.currencies,
            mixedCurrency: numFmt.mixedCurrency,
            mixedNumberFormat: numFmt.mixedNumberFormat,
            ambiguousNumberFormat: numFmt.ambiguousNumberFormat,
            ...(unparsedCount > 0 ? { unreadableMoney: true } : {})
          });
        } else {
          numCols.push({ header: hd, sumCents, isMoney: true, currency: numFmt.currency, unitVerified: !isDocPseudo, fromDocument: isDocPseudo, count: cnt, unparsedCount, ...(skippedCount > 0 ? { skippedCount, skippedPlaceholderCount: placeholderCount } : {}), ...(unparsedCount > 0 ? { unreadableMoney: true } : {}) });
        }
      } else if (unreadableMoney && dollarCount >= 2) {
        numCols.push({
          header: hd, sumCents: null, isMoney: true, unitVerified: false, fromDocument: false,
          count: cnt, unparsedCount: nonEmpty - cnt,
          ...(skippedCount > 0 ? { skippedCount, skippedPlaceholderCount: placeholderCount } : {}),
          currency: numFmt.mixedCurrency ? null : numFmt.currency,
          currencies: numFmt.currencies,
          mixedCurrency: numFmt.mixedCurrency,
          mixedNumberFormat: numFmt.mixedNumberFormat,
          ambiguousNumberFormat: numFmt.ambiguousNumberFormat,
          unreadableMoney: true
        });
      } else if (isCountHint && cnt >= 2 && parseRatio >= 0.6 && cnt >= Math.ceil(dataRows.length * 0.5)) {
        const unsummable = numFmt.mixedNumberFormat || numFmt.ambiguousNumberFormat;
        numCols.push({
          header: hd, sumCents: unsummable ? null : sumCents, isMoney: false,
          unitVerified: !unsummable, fromDocument: false, count: cnt, unparsedCount: nonEmpty - cnt,
          ...(skippedCount > 0 ? { skippedCount, skippedPlaceholderCount: placeholderCount } : {}),
          ...(unsummable ? { mixedNumberFormat: numFmt.mixedNumberFormat, ambiguousNumberFormat: numFmt.ambiguousNumberFormat } : {})
        });
      }
    }
    let dupCount = 0, dupCol = '';
    const nonDupFmts = format === 'EML' || format === 'INI' || format === 'TOML' || format === 'LOG' || format === 'TEXT' || isDocPseudo || String(parsed.structurePath || '') === 'html:outline';
    let keyCol = (joinFields && (joinFields.person || joinFields.asset)) || '';
    if (!keyCol && parsed.headers && parsed.headers[0]) {
      const h0Dim = fieldDims && fieldDims[parsed.headers[0]];
      if (h0Dim !== 'cost_center' && h0Dim !== 'status' && h0Dim !== 'money') keyCol = parsed.headers[0];
    }
    if (keyCol && !nonDupFmts) {
      const seen = new Set();
      for (const r of dataRows) {
        const v = String(r.fields[keyCol] ?? '').trim().toLowerCase();
        if (!v) continue;
        if (seen.has(v)) dupCount++;
        else seen.add(v);
      }
      if (dupCount > 0) dupCol = keyCol;
    }

    let biData = null;
    if (parsed.records.length > 200) {
      const numSet = new Set(numCols.map(c => c.header));
      const keepCols = [];
      for (const hd of parsed.headers) {
        const dm = fieldDims[hd];
        if (numSet.has(hd) || dm === 'money' || dm === 'cost_center' || dm === 'status' || dm === 'person' || dm === 'asset' || keepCols.length < 18) keepCols.push(hd);
        if (keepCols.length >= 24) break;
      }
      const MAX_BI_CLIENT = 25000;
      const bRows = [];
      for (const r of dataRows) {
        if (bRows.length >= MAX_BI_CLIENT) break;
        bRows.push([r.line, ...keepCols.map(hd => (r.fields[hd] == null ? '' : String(r.fields[hd])))]);
      }
      biData = { cols: keepCols, rows: bRows, excludedSummaryRows, totalDataRows: dataRows.length, truncatedBi: dataRows.length > MAX_BI_CLIENT };
    }

    let clientHash = f.hash || '';
    if (!clientHash) {
      let hh = 2166136261 >>> 0;
      const sampleH = text.length > 16384 ? (text.slice(0, 8192) + text.slice(-8192)) : text;
      for (let hi = 0; hi < sampleH.length; hi++) { hh ^= sampleH.charCodeAt(hi); hh = Math.imul(hh, 16777619) >>> 0; }
      clientHash = 'fnv-' + hh.toString(16).padStart(8, '0') + '-' + text.length;
    }

    files.push({
      id, rel, folder, name: f.displayName || name, ext, format, role, structurePath: parsed.structurePath,
      hash: clientHash,
      size: text.length || (f.rawPreview ? f.rawPreview.length : 0), recordCount: parsed.records.length,
      truncated: parsed.records.length > 200, headers: parsed.headers,
      fieldDims, joinFields, moneyField, statusField,
      numericSummary: { cols: numCols, dupCount, dupCol, excludedSummaryRows, totalRowsScanned: parsed.records.length },
      biData,
      ...(parsed.messageMeta ? { messageMeta: parsed.messageMeta } : {}),
      _allRecords: parsed.records,
      records: parsed.records.slice(0, 200), rawPreview: f.rawPreview || text.split(/\r?\n/).slice(0, 18).join('\n')
    });
    if (!folderMap.has(folder)) folderMap.set(folder, { path: folder, fileIds: [], formats: new Set(), recordCount: 0 });
    const fm = folderMap.get(folder);
    fm.fileIds.push(id); fm.formats.add(format); fm.recordCount += parsed.records.length;
  }

  const folders = [...folderMap.values()].sort((a, b) => a.path.localeCompare(b.path))
    .map(f => ({ path: f.path, fileIds: f.fileIds, fileCount: f.fileIds.length, formats: [...f.formats], recordCount: f.recordCount }));

  const fDimSets = new Map(), entMap = new Map();
  for (const pf of files) {
    const ds = {};
    for (const [dim, field] of Object.entries(pf.joinFields)) {
      const s = new Set();
      for (const r of pf._allRecords) {
        const rv = String(r.fields[field] ?? '').trim(); if (!rv) continue;
        const nv = dim === 'person' ? getEmail(rv) : rv.toUpperCase();
        if (!nv) continue;
        s.add(nv);
        const ek = dim + ':' + nv;
        if (!entMap.has(ek)) entMap.set(ek, { id: 'ent-' + (entMap.size + 1), key: dim === 'person' ? nv : rv, normKey: nv, dimension: dim, sources: [] });
        entMap.get(ek).sources.push({ fileId: pf.id, rel: pf.rel, folder: pf.folder, name: pf.name, format: pf.format, role: pf.role, line: r.line, citation: '[line ' + r.line + ' · ' + pf.rel + ']', matchedField: field, fields: r.fields });
      }
      ds[dim] = s;
    }
    fDimSets.set(pf.id, ds);
  }

  const edges = [];
  const genericW = new Set(['active', 'inactive', 'suspended', 'deployed', 'returned', 'true', 'false', 'yes', 'no', 'pro', 'info', 'warn', 'error', 'engineering', 'operations', 'field systems', 'internal', 'production', 'edge', 'former', 'maintainer', 'lead', 'engineer', 'specialist', 'offboard_complete']);
  const colVals = new Map();
  for (const pf of files) {
    const cm = new Map();
    for (const hd of pf.headers) {
      const dm = pf.fieldDims[hd];
      if (dm === 'money' || dm === 'status' || dm === 'person' || dm === 'asset' || dm === 'cost_center') continue;
      const vs = new Set();
      for (const r of pf.records) {
        const rv = String(r.fields[hd] ?? '').trim();
        if (!rv || rv.length < 3 || /^\$?\d+(\.\d+)?$/.test(rv)) continue;
        const lw = rv.toLowerCase();
        if (!genericW.has(lw)) vs.add(lw);
      }
      if (vs.size >= 2) cm.set(hd, vs);
    }
    colVals.set(pf.id, cm);
  }

  for (let i = 0; i < files.length; i++) {
    for (let j = i + 1; j < files.length; j++) {
      const a = files[i], b = files[j];
      const as = fDimSets.get(a.id) || {}, bs = fDimSets.get(b.id) || {};
      for (const dim of ['person', 'asset', 'cost_center']) {
        if (!as[dim] || !bs[dim]) continue;
        const shared = [...as[dim]].filter(v => bs[dim].has(v)).sort();
        if (shared.length) edges.push({ id: 'edge-' + (edges.length + 1), fromId: a.id, toId: b.id, fromRel: a.rel, toRel: b.rel, fromFormat: a.format, toFormat: b.format, dimension: dim, fromField: a.joinFields[dim], toField: b.joinFields[dim], sharedCount: shared.length, sharedKeys: shared.slice(0, 25) });
      }
      const ac = colVals.get(a.id) || new Map(), bc = colVals.get(b.id) || new Map();
      for (const [af, av] of ac.entries()) {
        for (const [bf, bv] of bc.entries()) {
          const shared = [...av].filter(v => bv.has(v)).sort();
          if (shared.length >= 2 && shared.length / Math.max(1, Math.min(av.size, bv.size)) >= 0.35) {
            edges.push({ id: 'edge-' + (edges.length + 1), fromId: a.id, toId: b.id, fromRel: a.rel, toRel: b.rel, fromFormat: a.format, toFormat: b.format, dimension: 'value_overlap', fromField: af, toField: bf, sharedCount: shared.length, sharedKeys: shared.slice(0, 25) });
            if (!a.joinFields.value_overlap) a.joinFields.value_overlap = af;
            if (!b.joinFields.value_overlap) b.joinFields.value_overlap = bf;
          }
        }
      }
    }
  }

  const entities = [...entMap.values()].map(e => ({
    ...e, fileCount: new Set(e.sources.map(s => s.fileId)).size,
    formats: [...new Set(e.sources.map(s => s.format))], fileIds: [...new Set(e.sources.map(s => s.fileId))]
  })).sort((a, b) => (b.fileCount - a.fileCount) || a.key.localeCompare(b.key));

  const findings = [];
  const recoverableByCurrency = {};
  const inactiveRe = /^(suspended|inactive|disabled|terminated|offboarded|revoked)$/i;
  const activeRe = /^(active|enabled|deployed|assigned)$/i;
  const idMap = new Map(), offMap = new Map(), excMap = new Map();
  files.filter(f => f.role === 'identity' && f.joinFields.person).forEach(f => f._allRecords.forEach(r => {
    const k = getEmail(r.fields[f.joinFields.person]);
    if (k) idMap.set(k, { file: f, rec: r, status: f.statusField ? String(r.fields[f.statusField] || '') : '' });
  }));
  files.filter(f => f.role === 'offboarding' && f.joinFields.person).forEach(f => f._allRecords.forEach(r => {
    const k = getEmail(r.fields[f.joinFields.person]);
    if (k) offMap.set(k, { file: f, rec: r });
  }));
  files.filter(f => f.role === 'exception' && f.joinFields.person).forEach(f => f._allRecords.forEach(r => {
    const k = getEmail(r.fields[f.joinFields.person]);
    if (k) excMap.set(k, { file: f, rec: r });
  }));
  const pSrcs = p => (entMap.get('person:' + p) ? entMap.get('person:' + p).sources : []);

  files.filter(f => f.role === 'billing' && f.joinFields.person).forEach(bf => {
    const bfDataRows = bf._allRecords.filter(r => !isSumRow(r.fields, bf.headers));
    const bfCurCols = detectCurrencyColsClient(bf.headers, bfDataRows);
    const bfCurPair = bf.moneyField ? buildCurrencyColPairingClient(bf.headers, bfCurCols, bfDataRows).get(bf.moneyField) : null;
    const bfCurCol = bfCurPair && bfCurPair.curCol ? bfCurPair.curCol : null;
    const bfRowCurs = bfCurCol ? bfDataRows.map(r => r.fields[bfCurCol]) : null;
    const bfHdrCur = bf.moneyField ? detectHeaderCurrencyClient(bf.moneyField) : null;
    const bfMoneyFmt = bf.moneyField
      ? analyzeColNumFmtClient(bfDataRows.map(r => r.fields[bf.moneyField]), {
          header: bf.moneyField,
          rowCurrencies: bfRowCurs,
          ...(bfCurPair && bfCurPair.ambiguous ? { ambiguousCurrencyColumn: true, ambiguousCurrencies: bfCurPair.ambiguousCurrencies } : {})
        })
      : null;
    const bfMoneyDc = bfMoneyFmt ? bfMoneyFmt.decimalComma : undefined;
    const bfBadFmt = Boolean(bfMoneyFmt && (bfMoneyFmt.mixedNumberFormat || bfMoneyFmt.ambiguousNumberFormat || bfMoneyFmt.ambiguousCurrencyColumn));
    const rowCur = rec => {
      if (!bf.moneyField) return 'USD';
      const rawVal = rec.fields[bf.moneyField];
      const cellC = detectCellCurrencyClient(rawVal);
      const sibC = bfCurCol ? normalizeCurrencyCodeClient(rec.fields[bfCurCol], { allowUnknown: true }) : null;
      if (cellC) return resolveEffectiveCellCurClient(rawVal, cellC, sibC, bfHdrCur);
      if (sibC) return sibC;
      if (bfHdrCur) return bfHdrCur;
      if (bfMoneyFmt && !bfMoneyFmt.mixedCurrency && bfMoneyFmt.currency) return bfMoneyFmt.currency;
      return (bfCurCol || (bfCurPair && bfCurPair.ambiguous)) ? 'UNKNOWN' : 'USD';
    };
    const seen = new Map();
    bf._allRecords.forEach(rec => {
      if (isSumRow(rec.fields, bf.headers)) return;
      const p = getEmail(rec.fields[bf.joinFields.person]); if (!p) return;
      const rawMoneyVal = bf.moneyField ? rec.fields[bf.moneyField] : null;
      const cellCurRaw = bf.moneyField ? detectCellCurrencyClient(rawMoneyVal) : null;
      const rowCurRaw = bfCurCol ? normalizeCurrencyCodeClient(rec.fields[bfCurCol], { allowUnknown: true }) : null;
      const effCellCur = cellCurRaw ? resolveEffectiveCellCurClient(rawMoneyVal, cellCurRaw, rowCurRaw, bfHdrCur) : null;
      const hasRowHdrCurConflict = Boolean(bfHdrCur && effCellCur && effCellCur !== bfHdrCur);
      const cents = (bf.moneyField && !bfBadFmt && !hasRowHdrCurConflict) ? parseMoneyClient(rawMoneyVal, { decimalComma: bfMoneyDc }) : null;
      const cur = rowCur(rec);
      const st = bf.statusField ? String(rec.fields[bf.statusField] || '') : 'Active';
      const cnt = (seen.get(p) || 0) + 1; seen.set(p, cnt);
      if (cnt >= 2) {
        const srcs = pSrcs(p); if (cents !== null) addCurrencyCentsClient(recoverableByCurrency, cur, cents);
        findings.push({ id: 'find-' + (findings.length + 1), kind: 'duplicate_seat', severity: 'conflict', label: 'Duplicate Billing Line', entityKey: p, dimension: 'person', costCents: cents, costCurrency: cents !== null ? cur : null, ...(cents !== null ? { costByCurrency: { [cur]: cents } } : {}), summary: p + ' is billed ' + (cnt === 2 ? 'twice' : cnt + ' times') + ' in ' + bf.rel + (cents !== null ? (' (+' + fmtCurrencyCentsClient(cents, cur) + '/mo extra)') : ''), fileIds: [...new Set(srcs.map(s => s.fileId))], formats: [...new Set(srcs.map(s => s.format))], citations: srcs.map(s => s.citation), sources: srcs, defaultOpts: { a: 'Remove duplicate line for ' + p, b: 'Keep both lines', c: 'Defer — confirm with owner' } });
        return;
      }
      const ie = idMap.get(p), oe = offMap.get(p), ee = excMap.get(p);
      if ((!st || activeRe.test(st)) && ((ie && inactiveRe.test(ie.status)) || oe)) {
        const srcs = pSrcs(p); if (cents !== null) addCurrencyCentsClient(recoverableByCurrency, cur, cents);
        findings.push({ id: 'find-' + (findings.length + 1), kind: 'offboarded_billed', severity: 'conflict', label: 'Offboarded Account Billed Active', entityKey: p, dimension: 'person', costCents: cents, costCurrency: cents !== null ? cur : null, ...(cents !== null ? { costByCurrency: { [cur]: cents } } : {}), summary: p + ' is billed Active (' + (cents !== null ? fmtCurrencyCentsClient(cents, cur) + '/mo' : 'seat') + ') while suspended/offboarded', fileIds: [...new Set(srcs.map(s => s.fileId))], formats: [...new Set(srcs.map(s => s.format))], citations: srcs.map(s => s.citation), sources: srcs, defaultOpts: { a: 'Cancel seat for ' + p, b: 'Keep temporarily & document exception', c: 'Defer — confirm revocation date' } });
      } else if (idMap.size > 0 && !ie) {
        const srcs = pSrcs(p);
        if (ee) {
          findings.push({ id: 'find-' + (findings.length + 1), kind: 'verified_exception', severity: 'exception', label: 'Documented Exception', entityKey: p, dimension: 'person', costCents: null, costCurrency: null, summary: p + ' excused in ' + ee.file.rel, fileIds: [...new Set(srcs.map(s => s.fileId))], formats: [...new Set(srcs.map(s => s.format))], citations: srcs.map(s => s.citation), sources: srcs, defaultOpts: { a: 'Keep approved exception active', b: 'Revoke exception & remove seat', c: 'Defer — verify with sponsor' } });
        } else {
          if (cents !== null) addCurrencyCentsClient(recoverableByCurrency, cur, cents);
          findings.push({ id: 'find-' + (findings.length + 1), kind: 'ghost_seat', severity: 'conflict', label: 'Ghost Billed Seat', entityKey: p, dimension: 'person', costCents: cents, costCurrency: cents !== null ? cur : null, ...(cents !== null ? { costByCurrency: { [cur]: cents } } : {}), summary: p + ' billed in ' + bf.format + ' (' + (cents !== null ? fmtCurrencyCentsClient(cents, cur) + '/mo' : 'seat') + ') with no SSO record', fileIds: [...new Set(srcs.map(s => s.fileId))], formats: [...new Set(srcs.map(s => s.format))], citations: srcs.map(s => s.citation), sources: srcs, defaultOpts: { a: 'Remove ghost seat for ' + p, b: 'Document approved exception', c: 'Defer — confirm owner' } });
        }
      }
    });
  });

  files.filter(f => f.role === 'inventory' && f.joinFields.asset).forEach(inv => inv._allRecords.forEach(rec => {
    const asset = String(rec.fields[inv.joinFields.asset] || '').trim();
    const st = inv.statusField ? String(rec.fields[inv.statusField] || '') : '';
    const p = inv.joinFields.person ? getEmail(rec.fields[inv.joinFields.person]) : '';
    if (!asset || !activeRe.test(st)) return;
    const ie = p ? idMap.get(p) : null, oe = p ? offMap.get(p) : null;
    if ((ie && inactiveRe.test(ie.status)) || oe) {
      const ae = entMap.get('asset:' + asset.toUpperCase());
      const combined = [...(ae ? ae.sources : []), ...(p ? pSrcs(p) : [])];
      const dedup = [], seenC = new Set();
      combined.forEach(s => { const k = s.fileId + ':' + s.line; if (!seenC.has(k)) { seenC.add(k); dedup.push(s); } });
      findings.push({ id: 'find-' + (findings.length + 1), kind: 'hardware_drift', severity: 'drift', label: 'Unreturned Hardware', entityKey: asset + (p ? ' · ' + p : ''), dimension: 'asset', costCents: null, summary: asset + ' still marked ' + st + ' while ' + p + ' is offboarded', fileIds: [...new Set(dedup.map(s => s.fileId))], formats: [...new Set(dedup.map(s => s.format))], citations: dedup.map(s => s.citation), sources: dedup, defaultOpts: { a: 'Start hardware retrieval & remote lock for ' + asset, b: 'Update inventory to Returned', c: 'Defer — verify with manager' } });
    }
  }));

  const pubFiles = files.filter(f => f.role === 'public_web');
  const seenPubStale = new Set();
  pubFiles.filter(f => f.joinFields.person).forEach(pf => pf._allRecords.forEach(rec => {
    const p = getEmail(rec.fields[pf.joinFields.person]);
    if (!p || !isWholeEmail(p) || seenPubStale.has(pf.id + ':' + p)) return;
    const ie = idMap.get(p), oe = offMap.get(p);
    if ((ie && inactiveRe.test(ie.status)) || oe) {
      seenPubStale.add(pf.id + ':' + p);
      const srcs = pSrcs(p);
      const secVal = rec.fields['Page Section'] || rec.fields.section || rec.fields.Department || rec.fields.department || pf.name;
      findings.push({
        id: 'find-' + (findings.length + 1),
        kind: 'stale_public_contact',
        severity: 'drift',
        label: 'Stale Public Web Listing',
        entityKey: p,
        dimension: 'person',
        costCents: null,
        summary: p + ' is still listed publicly in ' + pf.rel + ' (' + secVal + ') while offboarded/suspended',
        fileIds: [...new Set(srcs.map(s => s.fileId))],
        formats: [...new Set(srcs.map(s => s.format))],
        citations: srcs.map(s => s.citation),
        sources: srcs,
        defaultOpts: {
          a: 'Open webmaster ticket to remove ' + p + ' from ' + pf.name + ' (' + secVal + ')',
          b: 'Replace ' + p + ' with active department owner on ' + pf.name,
          c: 'Defer — confirm public listing handoff with team lead'
        }
      });
    }
  }));

  // 4. Public Services with No Internal Owner (gated on having internal catalog + >=1 matched service)
  const catFiles = files.filter(f => f.role === 'catalog');
  if (pubFiles.length && catFiles.length) {
    const knownSvcs = new Set();
    catFiles.forEach(cf => {
      const sc = cf.headers.find(hd => /^(service|name|service_name|app|application|system|product|platform)$/i.test(normH(hd)));
      if (!sc) return;
      cf._allRecords.forEach(r => { const sv = String(r.fields[sc] ?? '').trim().toLowerCase(); if (sv && sv.length >= 2) knownSvcs.add(sv); });
    });
    const blankRe = /^(|tbd|unassigned|none|n\/a|unknown|-|—)$/i;
    const seenUnowned = new Set();
    pubFiles.forEach(pf => {
      const sc = pf.headers.find(hd => /(public_service|service|program|system|product|platform)/i.test(normH(hd)));
      if (!sc || !knownSvcs.size) return;
      if (!pf._allRecords.some(r => knownSvcs.has(String(r.fields[sc] ?? '').trim().toLowerCase()))) return;
      const cc = pf.joinFields.person || pf.headers.find(hd => /(contact|owner|email|lead)/i.test(normH(hd)));
      pf._allRecords.forEach(rec => {
        const svcRaw = String(rec.fields[sc] ?? '').trim(), svcLow = svcRaw.toLowerCase();
        if (!svcLow || seenUnowned.has(pf.id + ':' + svcLow)) return;
        const cRaw = cc ? String(rec.fields[cc] ?? '').trim() : '';
        const cEmail = cRaw ? getEmail(cRaw) : '';
        const hasCat = knownSvcs.has(svcLow);
        const hasAct = cEmail && isWholeEmail(cEmail) && idMap.has(cEmail) && !inactiveRe.test(idMap.get(cEmail).status);
        const isBlank = blankRe.test(cRaw);
        if (!hasCat && (isBlank || !hasAct)) {
          seenUnowned.add(pf.id + ':' + svcLow);
          const srcE = { fileId: pf.id, rel: pf.rel, folder: pf.folder, name: pf.name, format: pf.format, role: pf.role, line: rec.line, citation: '[line ' + rec.line + ' · ' + pf.rel + ']', matchedField: sc, fields: rec.fields };
          const secVal = rec.fields['Page Section'] || rec.fields.section || pf.name;
          findings.push({
            id: 'find-' + (findings.length + 1), kind: 'unowned_public_service', severity: 'drift', label: 'Unowned Public Service', entityKey: svcRaw, dimension: 'service', costCents: null,
            summary: svcRaw + ' is advertised publicly in ' + pf.rel + ' (' + secVal + ') with ' + (isBlank ? 'no listed contact' : ('unmatched contact ' + cRaw)) + ' and no owner in internal service catalog',
            fileIds: [pf.id, ...catFiles.slice(0, 1).map(c => c.id)], formats: [...new Set([pf.format, ...catFiles.slice(0, 1).map(c => c.format)])],
            citations: [srcE.citation], sources: [srcE],
            defaultOpts: { a: 'Assign an internal cost-center owner for ' + svcRaw + ' and add to service catalog', b: 'Open webmaster ticket to retire or remove ' + svcRaw + ' from ' + pf.name, c: 'Defer — verify external/partner ownership' }
          });
        }
      });
    });
  }
  files.forEach(pf => {
    const isDocP = pf.format === 'PDF' || pf.format === 'RTF' || pf.format === 'PPTX' || /^(pdf|rtf|pptx)\./i.test(String(pf.structurePath || ''));
    if (!isDocP && Array.isArray(pf.headers) && pf.headers.length && Array.isArray(pf._allRecords) && pf._allRecords.length) {
      const dataR = pf._allRecords.filter(r => !isSumRow(r.fields, pf.headers));
      const tRows = dataR.length;
      const profs = [];
      if (tRows > 0) {
        for (const hd of pf.headers.slice(0, 24)) {
          const cnts = new Map();
          let fillN = 0, cap = false;
          for (const r of dataR) {
            const raw = String((r.fields && r.fields[hd]) ?? '').replace(/\s+/g, ' ').trim();
            if (!raw) continue;
            fillN++;
            const k = raw.length > 160 ? raw.slice(0, 160) : raw;
            if (cnts.has(k)) cnts.set(k, cnts.get(k) + 1);
            else if (cnts.size < 2500) cnts.set(k, 1);
            else cap = true;
          }
          const topV = [...cnts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 3).map(([rawV, c]) => ({
            value: rawV,
            label: rawV.length > 48 ? (rawV.slice(0, 47) + '…') : rawV,
            truncated: rawV.length >= 160,
            count: c,
            pct: fillN ? Math.round((c / fillN) * 100) : 0
          }));
          profs.push({ header: hd, totalRows: tRows, filledCount: fillN, nonEmpty: fillN, fillPct: Math.round((fillN / tRows) * 100), distinctCount: cnts.size, distinctCapped: cap, topValues: topV });
        }
      }
      pf.columnProfiles = profs;
    } else {
      pf.columnProfiles = [];
    }
  });
  const messageTriageClient = buildMessageTriage(files.map(pf => ({
    id: pf.id, rel: pf.rel, hash: pf.hash, headers: pf.headers, fieldDims: pf.fieldDims,
    rows: pf._allRecords, messageMeta: pf.messageMeta
  })));
  const triClientById = new Map((messageTriageClient.items || []).map(it => [it.fileId, it]));
  const isLargeClientDrop = files.length > EML_SLIM_FILE_THRESHOLD;
  files.forEach(pf => {
    if (pf.messageMeta) pf.messageMeta = emlSlimMessageMeta(pf.messageMeta, isLargeClientDrop, triClientById.get(pf.id));
    delete pf._allRecords;
  });

  const formats = [...new Set(files.map(f => f.format))];
  const recCurs = sortCurrencyCodesClient(Object.keys(recoverableByCurrency).filter(k => recoverableByCurrency[k] > 0));
  const annByCur = {};
  recCurs.forEach(k => { annByCur[k] = recoverableByCurrency[k] * 12; });
  const singleCur = recCurs.length === 1 ? recCurs[0] : null;
  const monthlyCents = singleCur ? recoverableByCurrency[singleCur] : null;
  return {
    title: 'Common Ground — ' + rootName,
    defaultView: 'map',
    rootName,
    computedBy: 'plain-code (0 AI calls · browser local)',
    summary: {
      rootName,
      foldersCount: folders.length,
      filesCount: files.length,
      formats,
      recordsCount: files.reduce((a, f) => a + f.recordCount, 0),
      linksCount: edges.length,
      entitiesCount: entities.length,
      findingsCount: findings.filter(f => f.severity !== 'exception').length,
      exceptionsCount: findings.filter(f => f.severity === 'exception').length,
      costImpact: recCurs.length ? {
        currency: singleCur,
        currencies: recCurs,
        mixedCurrency: recCurs.length > 1,
        byCurrency: recoverableByCurrency,
        annualizedByCurrency: annByCur,
        monthlyCents,
        annualizedCents: singleCur ? monthlyCents * 12 : null,
        monthlyFormatted: formatCurrencyMapClient(recoverableByCurrency),
        annualizedFormatted: formatCurrencyMapClient(annByCur)
      } : null
    },
    folders, files, edges, entities, findings, messageTriage: messageTriageClient
  };
}

function parsePptxBrowserEntries(entries) {
  const unesc = s => String(s || '').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'");
  const slideKeys = [...entries.keys()]
    .filter(k => /^ppt\/slides\/slide\d+\.xml$/i.test(k))
    .sort((a, b) => Number(a.match(/(\d+)/)[1]) - Number(b.match(/(\d+)/)[1]));
  const records = [];
  const preview = [];
  for (let i = 0; i < slideKeys.length; i++) {
    const xml = String(entries.get(slideKeys[i]) || '');
    const paras = [];
    for (const pBlk of findNamedTagBlocks(xml, 'a:p')) {
      const runs = findNamedTagBlocks(pBlk.body, 'a:t').map(t => unesc(t.body));
      const ln = runs.join('').replace(/\s+/g, ' ').trim();
      if (ln) paras.push(ln);
    }
    const title = paras[0] || ('Slide ' + (i + 1));
    const full = paras.join(' ');
    records.push({
      line: i + 1,
      fields: {
        Slide: 'Slide ' + (i + 1),
        Title: title.slice(0, 140),
        Content: paras.slice(1).join(' · ').slice(0, 320),
        Email: firstEmail(full),
        Amount: (full.match(/-?\$[\d,]+(?:\.\d{2})?/) || [''])[0]
      }
    });
    preview.push('Slide ' + (i + 1) + ': ' + title);
  }
  return { headers: ['Slide', 'Title', 'Content', 'Email', 'Amount'], records, structurePath: 'pptx.slides[]', rawPreview: preview.slice(0, 18).join('\n') };
}

async function parsePdfBrowserBuffer(ab) {
  const bytes = new Uint8Array(ab);
  let latin = '';
  for (let i = 0; i < bytes.length; i += 32768) latin += String.fromCharCode.apply(null, bytes.subarray(i, Math.min(bytes.length, i + 32768)));
  const outLines = [];
  const decodeLit = s => s.replace(/\\([nrtbf()\\]|[0-7]{1,3})/g, (_, k) => {
    if (k === 'n') return '\n'; if (k === 'r') return '\r'; if (k === 't') return '\t';
    if (k === '(' || k === ')' || k === '\\') return k;
    const c = parseInt(k, 8); return (c >= 32 && c <= 126) ? String.fromCharCode(c) : ' ';
  });
  const extractOps = str => {
    for (const blk of findPdfTextBlocks(str)) {
      const lits = [];
      const litRe = /\(([^()\\]*(?:\\.[^()\\]*)*)\)/g;
      let lm;
      while ((lm = litRe.exec(blk)) !== null) lits.push(decodeLit(lm[1]));
      const joined = lits.join(' ').replace(/\s+/g, ' ').trim();
      if (joined) outLines.push(joined);
    }
  };
  let pos = 0, sc = 0;
  while (pos < latin.length && sc < 200 && outLines.length < 400) {
    const sIdx = latin.indexOf('stream', pos);
    if (sIdx < 0) break;
    const after = sIdx + 6;
    if (latin[after] !== '\n' && !(latin[after] === '\r' && latin[after + 1] === '\n')) { pos = after; continue; }
    const dStart = latin[after] === '\r' ? after + 2 : after + 1;
    const eIdx = latin.indexOf('endstream', dStart);
    if (eIdx < 0) break;
    sc++;
    const dictW = latin.slice(Math.max(0, sIdx - 380), sIdx);
    if (!/\/Subtype\s*\/Image\b/i.test(dictW)) {
      let dEnd = eIdx;
      while (dEnd > dStart && (bytes[dEnd - 1] === 10 || bytes[dEnd - 1] === 13)) dEnd--;
      const slice = bytes.subarray(dStart, dEnd);
      if (/\/FlateDecode\b/i.test(dictW) && typeof DecompressionStream === 'function') {
        try {
          const ds = new DecompressionStream('deflate');
          const w = ds.writable.getWriter();
          w.write(slice); w.close();
          const buf = await new Response(ds.readable).arrayBuffer();
          const u = new Uint8Array(buf);
          let dec = '';
          for (let j = 0; j < u.length; j += 32768) dec += String.fromCharCode.apply(null, u.subarray(j, Math.min(u.length, j + 32768)));
          if (dec.includes('BT')) extractOps(dec);
        } catch {}
      } else {
        const rawStr = latin.slice(dStart, dEnd);
        if (rawStr.includes('BT')) extractOps(rawStr);
      }
    }
    pos = eIdx + 9;
  }
  const text = outLines.join('\n').trim();
  if (text.replace(/[^a-z0-9]/gi, '').length < 12) {
    return {
      headers: ['Section', 'Text'],
      records: [{ line: 1, fields: { Section: 'Notice', Text: 'Scanned or image-only PDF (no embedded text layer detected)' } }],
      structurePath: 'pdf.scanned',
      rawPreview: 'Scanned or image-only PDF (no embedded text layer detected)'
    };
  }
  const records = outLines.slice(0, 300).map((ln, idx) => {
    const kv = ln.match(/^([A-Za-z][A-Za-z0-9 #/._-]{1,36}):\s+(.+)$/);
    return {
      line: idx + 1,
      fields: {
        Section: kv ? kv[1].trim() : ('Line ' + (idx + 1)),
        Text: (kv ? kv[2].trim() : ln).slice(0, 320),
        Email: firstEmail(ln),
        Amount: (ln.match(/-?\$[\d,]+(?:\.\d{2})?/) || [''])[0]
      }
    };
  });
  return { headers: ['Section', 'Text', 'Email', 'Amount'], records, structurePath: 'pdf.text[]', rawPreview: outLines.slice(0, 18).join('\n') };
}

async function handleImportedFiles(fileList) {
  const allowed = new Set(['.csv', '.tsv', '.xlsx', '.docx', '.pptx', '.pdf', '.rtf', '.rdp', '.html', '.htm', '.json', '.jsonc', '.jsonl', '.ndjson', '.xml', '.yaml', '.yml', '.sql', '.log', '.eml', '.ini', '.toml', '.md', '.txt']);
  const sensitiveExts = new Set(['.p12', '.pfx', '.pem', '.key', '.jks', '.keystore', '.kdbx', '.ppk']);
  const allArr = [...fileList];
  const skipped = [];
  const picked = allArr.filter(f => {
    const nm = f.name || '';
    if (nm.startsWith('.') || nm.startsWith('~$')) return false;
    const dot = nm.lastIndexOf('.');
    const ext = dot >= 0 ? nm.slice(dot).toLowerCase() : '';
    if (sensitiveExts.has(ext)) {
      skipped.push({ name: nm, ext, reason: 'sensitive-key' });
      return false;
    }
    if (!allowed.has(ext)) {
      if (nm) skipped.push({ name: nm, ext, reason: 'unsupported' });
      return false;
    }
    if (f.size > 5 * 1024 * 1024) {
      skipped.push({ name: nm, ext, reason: 'over-5mb' });
      return false;
    }
    return true;
  }).slice(0, 300);
  if (!picked.length) {
    const hasOldXls = skipped.some(x => x.ext === '.xls');
    const hasMsg = skipped.some(x => x.ext === '.msg');
    const hint = hasOldXls ? ' Tip: save .xls as .xlsx or .csv.' : hasMsg ? ' Tip: save Outlook .msg as .eml.' : '';
    notify('No supported files found (CSV, TSV, XLSX, DOCX, PPTX, PDF, RTF, RDP, EML, HTML, JSON/JSONC, XML, YAML, SQL, LOG, INI, MD).' + hint);
    return;
  }
  if (skipped.length) {
    const sensN = skipped.filter(x => x.reason === 'sensitive-key').length;
    const sample = skipped[0];
    const hint = sensN ? (' (' + sensN + ' sensitive key/cert intentionally never read)') : (sample.ext === '.xls' ? ' (save .xls as .xlsx/.csv)' : sample.ext === '.msg' ? ' (save .msg as .eml)' : '');
    setTimeout(() => notify('Skipped ' + skipped.length + ' file(s)' + hint), 700);
  }

  const expanded = [];
  for (const f of picked) {
    const rel = f._cgRel || f.webkitRelativePath || f.name;
    const ext = f.name.slice(f.name.lastIndexOf('.')).toLowerCase();
    if (ext === '.xlsx' || ext === '.docx' || ext === '.pptx') {
      try {
        const ab = await f.arrayBuffer();
        const zEntries = await extractZipBrowser(ab);
        if (ext === '.xlsx') {
          const sheets = parseXlsxBrowserEntries(zEntries);
          for (const sh of sheets) {
            expanded.push({ name: f.name, displayName: f.name + ' · ' + sh.name, rel: rel + '#' + sh.name, ext: '.xlsx', format: 'XLSX', preParsed: { headers: sh.headers, records: sh.records, structurePath: sh.structurePath }, rawPreview: sh.rawPreview, text: '' });
          }
        } else if (ext === '.pptx') {
          const pp = parsePptxBrowserEntries(zEntries);
          expanded.push({ name: f.name, rel, ext: '.pptx', format: 'PPTX', preParsed: { headers: pp.headers, records: pp.records, structurePath: pp.structurePath }, rawPreview: pp.rawPreview, text: '' });
        } else {
          const dp = parseDocxBrowserEntries(zEntries);
          expanded.push({ name: f.name, rel, ext: '.docx', format: 'DOCX', preParsed: { headers: dp.headers, records: dp.records, structurePath: dp.structurePath }, rawPreview: dp.rawPreview, text: '' });
        }
      } catch {}
    } else if (ext === '.pdf') {
      try {
        const ab = await f.arrayBuffer();
        const pf = await parsePdfBrowserBuffer(ab);
        expanded.push({ name: f.name, rel, ext: '.pdf', format: 'PDF', preParsed: { headers: pf.headers, records: pf.records, structurePath: pf.structurePath }, rawPreview: pf.rawPreview, text: '' });
      } catch {}
    } else if (ext === '.eml') {
      try {
        const ab = await f.arrayBuffer();
        const rawBytes = new Uint8Array(ab);
        const txt = new TextDecoder('utf-8').decode(rawBytes);
        expanded.push({ name: f.name, rel, ext: '.eml', text: txt, rawBytes });
      } catch {}
    } else {
      const txt = await new Promise(res => {
        const fr = new FileReader();
        fr.onload = () => res(String(fr.result || ''));
        fr.onerror = () => res(null);
        fr.readAsText(f);
      });
      if (txt !== null) expanded.push({ name: f.name, rel, text: txt });
    }
  }
  let rootName = 'imported-drop';
  if (expanded[0] && expanded[0].rel.includes('/')) {
    const firstSeg = expanded[0].rel.split('/')[0];
    if (expanded.every(x => x.rel.startsWith(firstSeg + '/'))) {
      rootName = firstSeg;
      expanded.forEach(x => { x.rel = x.rel.slice(firstSeg.length + 1); });
    }
  }
  const built = deconstructClientFiles(expanded, rootName);
  const emlSkipped = skipped.filter(s => s && (String(s.ext || '').toLowerCase() === '.eml' || /\.eml$/i.test(String(s.name || ''))));
  const otherSkipped = skipped.filter(s => !(s && (String(s.ext || '').toLowerCase() === '.eml' || /\.eml$/i.test(String(s.name || '')))));
  built.skippedFiles = [...emlSkipped, ...otherSkipped].slice(0, Math.max(100, emlSkipped.length));
  runImportSequence(built, true);
}

const OVERVIEW_PII_HDR_RE = /(?:^|_)(user_?name|login|full_?name|first_?name|last_?name|ulid|dlid|ssn|sin|dob|birth|phone|mobile|cell|home_?addr|street|email|person|employee_?id|student_?id|netid|upn|samaccountname)(?:$|_)/i;
const OVERVIEW_NON_TABULAR_FMT = new Set(['PDF', 'RTF', 'PPTX', 'INI', 'JSONC', 'LOG', 'EML']);

function formatOverviewColumnsSummary(fl) {
  const isDocPseudo = fl.format === 'PDF' || fl.format === 'RTF' || fl.format === 'PPTX' || fl.role === 'document' || /^(pdf|rtf|pptx)\./i.test(String(fl.structurePath || ''));
  if (isDocPseudo) return ''; // Never present fabricated PDF/RTF/PPTX pseudo-table fields as real columns
  const hdrs = (fl.headers || []).filter(Boolean);
  if (!hdrs.length) return '';
  const safeCols = [];
  let hiddenPii = 0;
  for (const hd of hdrs) {
    const w = splitWordsClient(hd);
    if (OVERVIEW_PII_HDR_RE.test(w) || (fl.fieldDims && fl.fieldDims[hd] === 'person')) {
      hiddenPii++;
    } else {
      safeCols.push(hd);
    }
  }
  const preview = safeCols.slice(0, 5).join(', ');
  if (hiddenPii > 0) {
    return ' — ' + hdrs.length + ' columns (' + (preview ? ('`' + preview + '`, ') : '') + '+' + hiddenPii + ' identity field' + (hiddenPii === 1 ? '' : 's') + ' masked in overview)';
  }
  return preview ? (' — columns: `' + preview + '`' + (safeCols.length > 5 ? (' (+' + (safeCols.length - 5) + ' more)') : '')) : '';
}

function humanizeLlmError(rawErr) {
  const s = String(rawErr || '').trim();
  if (!s) return "The AI model wasn't available — showing your exact plain-code breakdown below instead.";
  if (/abort|timeout|timed out|504|did not finish within/i.test(s)) {
    return "The AI summary didn't finish in time — showing your exact plain-code breakdown below instead.";
  }
  if (/failed to fetch|econnrefused|network|enotfound|502|503/i.test(s)) {
    return "Couldn't reach the configured AI endpoint — showing your exact plain-code breakdown below instead.";
  }
  if (/401|403|missing api key|unauthorized/i.test(s)) {
    return 'Your AI endpoint rejected the key or request — showing your exact plain-code breakdown below instead.';
  }
  return 'The AI endpoint returned an error — showing your exact plain-code breakdown below instead.';
}

/* ==================== Offline Local Chat Query Engine ==================== */
function answerChatQuestion(rawQ) {
  const q = String(rawQ || '').trim();
  const low = q.toLowerCase();
  if (!hasActiveWorkspace()) {
    return {
      text: 'No workspace files are loaded right now, so no demo or file data is included in this chat. Use **Check Draft / Reply** (envelope icon) to audit pasted text in plain code — or stage it to Chat with an AI model.',
      links: []
    };
  }
  const scopedText = activeCtx ? (low + ' ' + activeCtx.label.toLowerCase()) : low;

  // 0. Active filtered File Detail subset (plain-code local summary when scoped to filtered rows)
  if (activeCtx && activeCtx.kind === 'file-filter' && activeCtx.filter && !/overview|what did i share/.test(low)) {
    const af = activeCtx.filter;
    const fl = D.files.find(x => x.id === af.fileId || x.rel === af.rel);
    if (fl) {
      const g = getDisplayedFileRows(fl);
      const rowsSrc = g.allFiltered || g.rows || [];
      const predBits = [];
      if (af.filterCol && af.filterVal) predBits.push('`' + af.filterCol + ' = ' + af.filterVal + '`');
      if (af.query) predBits.push('search `' + af.query + '`');
      const sampleLines = rowsSrc.slice(0, 6).map(r => {
        const vals = (fl.headers || []).slice(0, 5).map(hd => hd + '=' + String((r.fields && r.fields[hd]) ?? '').trim().slice(0, 40)).filter(x => !x.endsWith('=')).join(' · ');
        return '- [row ' + r.line + ' · ' + fl.rel + '] ' + vals;
      });
      return {
        text: '### Filtered Subset: `' + fl.rel + '`\n\n- **Matched:** **' + g.matchedRows.toLocaleString('en-US') + '** of ' + g.totalRows.toLocaleString('en-US') + ' rows' + (predBits.length ? (' (' + predBits.join(' and ') + ')') : '') + '\n' + (sampleLines.length ? ('\n' + sampleLines.join('\n')) : ''),
        links: [{ kind: 'file', id: fl.id, label: 'Open ' + fl.name + ' →' }]
      };
    }
  }

  // 0a. Plain-English Overview confirming what the user shared
  if (/overview|what did i share|what.*in (here|this)|confirm.*shared|describe.*files|walk me through/.test(low)) {
    const s = D.summary;
    const rolls = buildUniversalNumericRollup();
    const numRolls = rolls.filter(r => Array.isArray(r.cols) && r.cols.length > 0);
    const totalBullets = [];
    for (const r of numRolls.slice(0, 5)) {
      const cStr = r.cols.slice(0, 3).map(c => {
        const uns = c.sumCents == null || c.mixedCurrency || c.mixedNumberFormat || c.ambiguousNumberFormat;
        return c.header + ': **' + (uns ? (c.unreadableMoney && c.unparsedCount > 0 ? ('not summed (' + c.unparsedCount + ' unreadable)') : 'not summed (mixed/ambig.)') : (c.isMoney ? (fmtCurrencyCentsClient(c.sumCents, c.currency || 'USD') + (c.fromDocument ? ' (doc)' : '')) : Math.round(c.sumCents / 100).toLocaleString('en-US')) + (c.skippedCount > 0 ? (' (' + c.skippedCount + ' skipped)') : '')) + '**';
      }).join(' · ');
      if (cStr) totalBullets.push('- **' + r.rel + '**: ' + cStr);
    }

    // Group formats with file counts + total rows so 100% of a large drop is visible at a glance
    const fmtStats = new Map();
    for (const fl of D.files || []) {
      const curF = fmtStats.get(fl.format) || { format: fl.format, count: 0, rows: 0 };
      curF.count++;
      curF.rows += fl.recordCount || 0;
      fmtStats.set(fl.format, curF);
    }
    const fmtSummary = [...fmtStats.values()]
      .sort((a, b) => b.count - a.count || b.rows - a.rows)
      .slice(0, 8)
      .map(f => '**' + f.format + '** ×' + f.count + (f.rows > 0 ? (' (' + f.rows.toLocaleString('en-US') + ' rows)') : ''))
      .join(' · ');

    // Top folders breakdown when multi-folder
    const topFolders = [...(D.folders || [])]
      .sort((a, b) => (b.fileCount || 0) - (a.fileCount || 0))
      .slice(0, 5)
      .map(f => '`' + f.path + '` (' + f.fileCount + ')');

    // Pick 3-5 representative tabular datasets (skip 0-row files, document pseudo-tables, and config files when datasets exist)
    const numericFileIds = new Set(numRolls.map(r => r.fileId));
    const tabularCandidates = (D.files || []).filter(fl =>
      fl.recordCount > 0 && !OVERVIEW_NON_TABULAR_FMT.has(fl.format) && fl.role !== 'document' && fl.role !== 'policy'
    );
    const repPool = tabularCandidates.length
      ? tabularCandidates
      : (D.files || []).filter(fl => fl.recordCount > 0);
    const repFiles = [...repPool]
      .sort((a, b) => ((numericFileIds.has(b.id) ? 1 : 0) - (numericFileIds.has(a.id) ? 1 : 0)) || (b.recordCount - a.recordCount))
      .slice(0, 5);

    const out = [
      '### Overview of `' + D.rootName + '`',
      'You shared **' + s.filesCount.toLocaleString('en-US') + ' item' + (s.filesCount === 1 ? '' : 's') + '** across **' + s.foldersCount + ' folder' + (s.foldersCount === 1 ? '' : 's') + '** and **' + s.formats.length + ' format' + (s.formats.length === 1 ? '' : 's') + '**, totaling **' + s.recordsCount.toLocaleString('en-US') + ' rows** and **' + s.linksCount.toLocaleString('en-US') + ' inferred cross-file link' + (s.linksCount === 1 ? '' : 's') + '** (matching values across files that suggest they describe the same items).',
      '',
      '### Grouped Structure (Read-Only)',
      '- **By format:** ' + (fmtSummary || 'No parsed files yet'),
      ...(topFolders.length > 1 ? ['- **Top folders:** ' + topFolders.join(' · ') + (D.folders.length > 5 ? (' · +' + (D.folders.length - 5) + ' more in the File Tree') : '')] : [])
    ];
    if (repFiles.length) {
      out.push('', '### Representative Datasets (' + repFiles.length + ' of ' + s.filesCount + ')');
      for (const fl of repFiles) {
        out.push('- **' + fl.name + '** (`' + fl.format + '` · ' + fl.recordCount.toLocaleString('en-US') + ' rows)' + formatOverviewColumnsSummary(fl));
      }
      if (s.filesCount > repFiles.length) {
        out.push('- Browse all **' + s.filesCount.toLocaleString('en-US') + ' files** grouped by folder and format in **Files → Tree**.');
      }
    }
    if (totalBullets.length) {
      out.push('', '### Plain-Code Numeric Totals (verified math — no AI guesswork)', ...totalBullets);
    }
    if (D.findings.length) {
      out.push('', '### Items Flagged for Review');
      out.push('- **' + s.findingsCount + ' open item(s)**' + (s.costImpact ? (' totaling **' + s.costImpact.monthlyFormatted + '/mo** (**' + s.costImpact.annualizedFormatted + '/yr**)') : '') + (s.exceptionsCount ? (' · ' + s.exceptionsCount + ' documented exception(s) honored') : '') + '.');
    }
    out.push('', 'Ask a follow-up about any file, column, or total — or explore **BI Visuals** (interactive charts & breakdowns) or the **File Tree**.');
    return {
      text: out.join('\n'),
      links: [
        { kind: 'tab', id: 'files', label: 'Browse File Tree' },
        ...(numRolls.length ? [{ kind: 'tab', id: 'visuals', label: 'Slice in BI Visuals' }] : []),
        ...repFiles.slice(0, 2).map(f => ({ kind: 'file', id: f.id, label: f.format + ' · ' + f.name })),
        ...(D.findings.length ? [{ kind: 'export', id: 'brief', label: 'Exec Brief' }] : [])
      ],
      followUps: [
        totalBullets.length ? 'Summarize numeric totals across files' : 'What formats are linked?',
        D.summary.costImpact ? 'What is costing us money?' : (repFiles[0] ? ('Walk me through ' + repFiles[0].name) : 'What questions does this folder raise?'),
        D.edges.some(e => e.dimension === 'value_overlap') ? 'Show value-match links' : 'What questions does this folder raise?'
      ].slice(0, 3)
    };
  }

  // 0. Curiosity / Role-framed "what questions does this folder raise?" & value-match links
  if (/question|raise|wonder|dream|curious|start|where.*go/.test(low)) {
    const valEdges = D.edges.filter(e => e.dimension === 'value_overlap');
    const qs = [
      D.summary.costImpact ? ('1) Why is ' + D.summary.costImpact.monthlyFormatted + '/mo still billed for inactive/missing seats while approved budgets sit in Excel?') : null,
      D.findings.some(f => f.kind === 'hardware_drift') ? '2) Why are offboarded laptops still marked Deployed in XML and showing denied VPN hits in security logs?' : null,
      valEdges.length ? ('3) What else connects across legacy columns we auto-linked (' + valEdges.map(e => e.fromField + ' ↔ ' + e.toField).join(', ') + ')?') : null,
      '4) If these ' + D.summary.formats.length + ' silos stayed linked continuously, what handoffs could your team stop doing by hand?'
    ].filter(Boolean);
    return {
      text: 'Questions this map raises (' + roleLens + ' lens): ' + qs.join(' '),
      links: [
        { kind: 'export', id: 'brief', label: 'Exec Brief →' },
        ...(valEdges[0] ? [{ kind: 'edge', id: valEdges[0].id, label: 'Inspect ' + valEdges[0].fromField + ' ↔ ' + valEdges[0].toField }] : [])
      ]
    };
  }
  if (/value[- ]?match|legacy|overlap|emp_ref|uid/.test(low)) {
    const valEdges = D.edges.filter(e => e.dimension === 'value_overlap');
    if (!valEdges.length) return { text: 'No cross-header value-overlap links were detected in this drop.', links: [] };
    return {
      text: 'Value-overlap fingerprinting inferred ' + valEdges.length + ' cross-format link(s) without matching column names: ' + valEdges.map(e => e.fromRel + ' [' + e.fromField + '] ↔ ' + e.toRel + ' [' + e.toField + '] (' + e.sharedCount + ' shared)').join('; ') + '.',
      links: valEdges.slice(0, 3).map(e => ({ kind: 'edge', id: e.id, label: e.fromField + ' ↔ ' + e.toField }))
    };
  }
  if (/offboard|access behind|left behind|handoff/.test(low)) {
    const hits = D.findings.filter(f => f.kind === 'offboarded_billed' || f.kind === 'hardware_drift' || f.kind === 'stale_public_contact' || f.kind === 'unowned_public_service');
    return {
      text: hits.length
        ? ('Found ' + hits.length + ' offboarding or public-listing handoff gap(s): ' + hits.map(f => f.entityKey + ' (' + f.label + ')').join('; ') + '.')
        : 'No offboarding or public-listing handoff gaps were flagged in this workspace.',
      links: hits.slice(0, 3).map(f => ({ kind: 'finding', id: f.id, label: f.label + ': ' + f.entityKey }))
    };
  }
  if (/public|website|webpage|html|webmaster|unowned/.test(low)) {
    const pubFinds = D.findings.filter(f => f.kind === 'stale_public_contact' || f.kind === 'unowned_public_service');
    const pubFiles = D.files.filter(f => f.role === 'public_web');
    if (pubFinds.length) {
      return {
        text: 'Cross-checked ' + pubFiles.length + ' public webpage(s) against internal identity & service catalog: ' + pubFinds.map(f => f.summary).join('; ') + '.',
        links: [
          ...pubFinds.map(f => ({ kind: 'finding', id: f.id, label: f.label + ': ' + f.entityKey })),
          { kind: 'export', id: 'tickets', label: 'Webmaster Tickets →' }
        ]
      };
    }
    if (pubFiles.length) {
      return {
        text: 'Parsed ' + pubFiles.length + ' public webpage(s) (' + pubFiles.map(f => f.rel).join(', ') + ') with 0 stale contacts or unowned services detected.',
        links: pubFiles.slice(0, 2).map(f => ({ kind: 'file', id: f.id, label: f.rel }))
      };
    }
  }
  // 0b. "What changed since last review / baseline?" (0 AI math deterministic digest — checked before numeric/entity routing)
  if (/(what\s+changed|since\s+last|baseline|change\s+digest|delta|new\s+files|modified\s+files|removed\s+files|diff\s+since)/.test(low)) {
    if (!changeDigest || !changeDigest.hasBaseline) {
      return {
        text: 'No saved baseline snapshot is active for this view yet (open a live workspace drop as an admin to automatically capture an initial baseline).',
        links: [{ kind: 'tab', id: 'files', label: 'Browse Files' }]
      };
    }
    const cd = changeDigest;
    const links = [];
    if (cd.files.modified[0]) {
      const mf = D.files.find(x => x.rel === cd.files.modified[0].rel);
      if (mf) links.push({ kind: 'file', id: mf.id, label: 'Inspect ' + mf.name });
    }
    if (cd.findings.added[0]) {
      const af0 = cd.findings.added[0];
      const af = D.findings.find(x => x.id === af0.id || (x.entityKey === af0.entityKey && x.kind === af0.kind));
      if (af) links.push({ kind: 'finding', id: af.id, label: 'New: ' + af.entityKey });
    }
    links.push({ kind: 'export', id: 'brief', label: 'Open Living Brief' });
    return {
      text: cd.markdown || cd.headline,
      links: links.slice(0, 3)
    };
  }
  if (/numeric|total|sum|rollup/.test(low)) {
    const rolls = buildUniversalNumericRollup();
    if (!rolls.length) return { text: 'No numeric columns were detected in the current workspace.', links: [] };
    return {
      text: 'Plain-code totals across ' + rolls.length + ' tabular item(s): ' + rolls.slice(0, 4).map(r => r.rel + ' (' + r.cols.map(c => {
        const uns = c.sumCents == null || c.mixedCurrency || c.mixedNumberFormat || c.ambiguousNumberFormat;
        return c.header + '=' + (uns ? 'not summed' : (c.isMoney ? fmtCurrencyCentsClient(c.sumCents, c.currency || 'USD') : Math.round(c.sumCents / 100)));
      }).join(', ') + ')').join('; ') + '.',
      links: rolls.slice(0, 3).map(r => ({ kind: 'file', id: r.fileId, label: r.rel }))
    };
  }

  // 1. Direct entity match (email, asset tag, cost center, or short name like cedar / hazel / elm)
  const matchedEnt = D.entities.find(e => {
    const k = e.key.toLowerCase();
    const shortName = k.includes('@') ? k.split('@')[0] : k;
    return low.includes(k) || (shortName.length >= 3 && new RegExp('\\b' + shortName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\b').test(low));
  }) || (activeCtx && activeCtx.kind === 'entity' ? D.entities.find(e => e.id === activeCtx.id) : null);

  if (matchedEnt) {
    const relFinds = D.findings.filter(f => f.entityKey.toLowerCase().includes(matchedEnt.normKey.toLowerCase()));
    const lines = matchedEnt.sources.map(s => s.format + ' (' + s.rel + ' line ' + s.line + ')').join(', ');
    const findSummary = relFinds.length ? (' Findings: ' + relFinds.map(f => { const fc = fmtFindingCostClient(f, { suffix: '/mo' }); return f.label + (fc ? ' (' + fc + ')' : ''); }).join('; ') + '.') : ' No conflicts flagged for this entity.';
    return {
      text: matchedEnt.key + ' appears across ' + matchedEnt.fileCount + ' files (' + matchedEnt.formats.join(' + ') + '): ' + lines + '.' + findSummary,
      links: [
        ...relFinds.map(f => ({ kind: 'finding', id: f.id, label: 'Resolve: ' + f.label })),
        { kind: 'entity', id: matchedEnt.id, label: 'Stitch view: ' + matchedEnt.key }
      ]
    };
  }

  // 1b. Whole-message .eml triage & buried-paragraph lookup (0 AI math)
  const triNow = getActiveMessageTriage();
  if (triNow && triNow.messageCount > 0 && /triage|bulletin|listserv|inbox|eml|message|deadline|buried|action required|skip|attachment/.test(low)) {
    const c = triNow.counts || {};
    const handledN = (triNow.items || []).filter(it => it.handled).length;
    const openItems = (triNow.items || []).filter(it => !it.handled && it.bucket !== 'likely-skip');
    const lines = [
      '### Whole-Message Triage (' + triNow.messageCount + ' `.eml` parsed · 0 AI math)',
      '- **Applies to Workspace:** ' + (c.applies || 0) + ' · **Needs Review:** ' + (c.needsReview || 0) + ' · **Likely Skip (Verified Broadcasts):** ' + (c.likelySkip || 0) + (handledN ? (' · **Handled:** ' + handledN) : ''),
      ...(triNow.skippedEmlCount ? ['- **Notice:** ' + triNow.skippedEmlCount + ' `.eml` file(s) were skipped (e.g. >5 MB) and not read.'] : []),
      ...openItems.slice(0, 6).map(it => {
        const bits = [];
        if (it.ctas && it.ctas[0]) bits.push('CTA [¶' + it.ctas[0].para + ' · ' + it.rel + ']');
        else if (it.deadlines && it.deadlines[0]) bits.push('deadline [¶' + it.deadlines[0].para + ' · ' + it.rel + ']');
        else if (it.questions && it.questions[0]) bits.push(it.questions.length + ' question(s) [¶' + it.questions[0].para + ' · ' + it.rel + ']');
        if (it.workspaceMatches && it.workspaceMatches[0]) bits.push('matches ' + it.workspaceMatches[0].term + ' ([row ' + it.workspaceMatches[0].rowLine + ' · ' + it.workspaceMatches[0].fileRel + '])');
        if (it.attachments && it.attachments.length) bits.push('unread attachment: ' + (it.attachments[0].filename || 'attachment'));
        return '- **' + it.rel + '** (' + it.bucket + ') — ' + it.subject + (bits.length ? (' · ' + bits.join(' · ')) : '');
      })
    ];
    return {
      text: lines.join('\n'),
      links: openItems.slice(0, 3).map(it => ({ kind: 'file', id: it.fileId, label: it.rel }))
    };
  }
  const emlFilesWithParas = (D.files || []).filter(f => f.messageMeta && Array.isArray(f.messageMeta.paragraphs) && f.messageMeta.paragraphs.length);
  if (emlFilesWithParas.length) {
    const qToks = low.split(/[^a-z0-9._-]+/).filter(t => t.length >= 3 && !/^(the|and|for|that|this|with|from|what|which|when|where|have|does|about|any|all|are|our|your|show|list|find|tell|give)$/.test(t)).slice(0, 8);
    if (qToks.length) {
      const paraHits = [];
      for (const fl of emlFilesWithParas) {
        for (const p of fl.messageMeta.paragraphs) {
          const pLow = String(p.text || '').toLowerCase();
          let hits = 0;
          for (const tk of qToks) if (pLow.includes(tk)) hits++;
          if (hits > 0) paraHits.push({ hits, fl, p });
        }
      }
      if (paraHits.length) {
        paraHits.sort((a, b) => b.hits - a.hits || (a.p.zone === 'body' ? -1 : 1) || a.p.para - b.p.para);
        const top = paraHits.slice(0, 4);
        return {
          text: 'Matched ' + paraHits.length + ' message paragraph(s) across your loaded `.eml` files:\n' + top.map(x => '- [¶' + x.p.para + ' · ' + x.fl.rel + '] (' + x.p.zone + '): ' + x.p.text.slice(0, 220)).join('\n'),
          links: top.slice(0, 3).map(x => ({ kind: 'file', id: x.fl.id, label: x.fl.name }))
        };
      }
    }
  }

  // 2. Cost / savings / billing / money
  if (/cost|money|spend|save|saving|dollar|price|waste|renew|billing/.test(scopedText)) {
    const billed = D.findings.filter(f => (f.costByCurrency && Object.keys(f.costByCurrency).length) || f.costCents);
    if (!billed.length) return { text: 'No recurring cost waste was detected in the current drop.', links: [] };
    const total = D.summary.costImpact;
    const parts = billed.map(f => f.entityKey + ' (' + f.label + ': ' + fmtFindingCostClient(f, { suffix: '/mo' }) + ')').join('; ');
    return {
      text: 'Plain-code integer-cents math found ' + total.monthlyFormatted + '/mo (' + total.annualizedFormatted + '/yr annualized) across ' + billed.length + ' items: ' + parts + '.',
      links: billed.slice(0, 3).map(f => ({ kind: 'finding', id: f.id, label: f.entityKey + ' (' + fmtFindingCostClient(f, { suffix: '/mo' }) + ')' }))
    };
  }

  // 3. Exceptions / excused / markdown / contractor
  if (/excuse|exception|markdown|md|contractor|waiver/.test(scopedText)) {
    const excs = D.findings.filter(f => f.severity === 'exception');
    if (!excs.length) return { text: 'No documented exception notes were detected in this folder.', links: [] };
    return {
      text: excs.map(e => e.summary).join(' '),
      links: excs.map(e => ({ kind: 'finding', id: e.id, label: 'Inspect ' + e.entityKey }))
    };
  }

  // 4. Hardware / laptop / asset / xml / unreturned
  if (/hardware|laptop|device|tablet|asset|xml|return/.test(scopedText)) {
    const hw = D.findings.filter(f => f.kind === 'hardware_drift');
    if (!hw.length) return { text: 'No unreturned hardware drift was detected.', links: [] };
    return {
      text: 'Found ' + hw.length + ' unreturned devices marked Deployed after offboarding: ' + hw.map(x => x.summary).join('; ') + '.',
      links: hw.map(x => ({ kind: 'finding', id: x.id, label: x.entityKey }))
    };
  }

  // 5. Agency / Action Pack intents (email, tickets, clean csv patch, exec brief, receipts)
  if (/email|vendor|credit|reclaim|draft/.test(low)) {
    return {
      text: 'Ready to synthesize the Vendor Seat Reclaim & Credit Email from your a / b / c decisions (auto-citing billing rows, integer-cents savings, cost-center owners from YAML/TSV, and preserved Markdown exceptions).',
      links: [{ kind: 'export', id: 'email', label: 'Open Vendor Email →' }, { kind: 'export', id: 'csv', label: 'Open Clean CSV Patch →' }]
    };
  }
  if (/ticket|itsm|servicenow|jira|retriev/.test(low)) {
    return {
      text: 'ITSM Retrieval Ticket payloads are ready — auto-enriched with XML device IPs, JSONL offboarding ticket IDs, and cost-center owners from YAML/TSV.',
      links: [{ kind: 'export', id: 'tickets', label: 'Open ITSM Tickets →' }]
    };
  }
  if (/patch|clean csv|reconciled csv|diff/.test(low)) {
    return {
      text: 'Clean CSV Patch reconstructs the reconciled billing table with your chosen removals applied and documented Markdown exceptions preserved.',
      links: [{ kind: 'export', id: 'csv', label: 'Open Clean CSV Patch →' }]
    };
  }
  if (/brief|cto|exec|summary|action|agency|receipt|sign|export/.test(low)) {
    return {
      text: 'Open the Reconstructed Action Pack to turn your a / b / c decisions into a Vendor Credit Email, ITSM Tickets, a Clean CSV Patch, a CTO Exec Brief, and RFC-0001 Decision Receipts.',
      links: [
        { kind: 'export', id: 'email', label: 'Action Pack: Vendor Email →' },
        { kind: 'export', id: 'brief', label: 'Action Pack: Exec Brief →' },
        { kind: 'export', id: 'receipts', label: 'Decision Receipts →' }
      ]
    };
  }

  // 6. Files / formats / folders / treemap / architecture
  if (/format|file|folder|arch|schema|link|thread|map/.test(scopedText)) {
    return {
      text: 'Scanned ' + D.summary.filesCount + ' files across ' + D.summary.foldersCount + ' subfolders (' + D.summary.formats.join(', ') + '), inferring ' + D.summary.linksCount + ' cross-format schema threads across ' + D.summary.entitiesCount + ' entities.',
      links: D.files.slice(0, 3).map(f => ({ kind: 'file', id: f.id, label: f.format + ' · ' + f.name }))
    };
  }

  // 7. Status / open / resolved
  const open = D.findings.filter(f => f.severity !== 'exception' && R[f.id] && R[f.id].status !== 'resolved');
  return {
    text: 'Workspace "' + D.rootName + '" has ' + open.length + ' open finding(s) (' + resolvedCount() + ' resolved) across ' + D.summary.formats.length + ' format(s). Ask about an entity, numeric totals, or files' + (INITIAL.liveToken ? ' — or click Proxy ▾ above to connect an LLM.' : '.'),
    links: [
      ...open.slice(0, 2).map(f => ({ kind: 'finding', id: f.id, label: f.label + ': ' + f.entityKey })),
      ...(D.findings.length ? [{ kind: 'export', id: 'email', label: 'Open Action Pack →' }] : [])
    ]
  };
}

function buildWorkspaceChatContext() {
  if (!hasActiveWorkspace()) {
    return 'Workspace: none loaded (0 files, 0 tables).';
  }
  const s = D.summary;
  const rolls = buildUniversalNumericRollup();
  const ccRows = buildCostCenterRollup();
  const lensInfo = detectRoleLensWithReason(D);
  const homeSt = getUserHomeStateSummary();
  const wsFp = String(D.workspaceFingerprint || INITIAL.workspaceFingerprint || 'offline');
  const homeDesc = (!homeSt.activeWidgets.length && !homeSt.pinnedFiles.length && !homeSt.pinnedVisuals.length)
    ? 'blank slate (0 widgets enabled, 0 items pinned)'
    : ('widgets=[' + (homeSt.activeWidgets.join(', ') || 'none') + '] · user-pinned files=[' + (homeSt.pinnedFiles.join(', ') || 'none') + '] · user-pinned visuals=[' + (homeSt.pinnedVisuals.map(v => v.title).join(', ') || 'none') + ']');
  const fileLines = (D.files || []).slice(0, 18).map(fl => {
    const hdrs = (fl.headers || []).slice(0, 10).join(', ');
    const r0 = fl.records && fl.records[0] && fl.records[0].fields;
    const sample = r0
      ? (fl.headers || []).slice(0, 5).map(hd => hd + '=' + String(r0[hd] ?? '').replace(/\s+/g, ' ').trim().slice(0, 32)).filter(x => !x.endsWith('=')).join(', ')
      : '';
    return '- ' + fl.rel + ' (' + fl.format + ', role: ' + fl.role + ', ' + fl.recordCount + ' rows)' +
      (hdrs ? (' | cols: ' + hdrs) : '') +
      (sample ? (' | row1: ' + sample) : '');
  });
  const rollLines = rolls.slice(0, 10).map(r => {
    const cStr = r.cols.slice(0, 5).map(c => {
      const uns = c.sumCents == null || c.mixedCurrency || c.mixedNumberFormat || c.ambiguousNumberFormat;
      return c.header + '=' + (uns ? 'not summed' : (c.isMoney ? fmtCurrencyCentsClient(c.sumCents, c.currency || 'USD') : Math.round(c.sumCents / 100)));
    }).join(', ');
    return cStr ? ('- ' + r.rel + ': ' + cStr + (r.dupCount ? (' (' + r.dupCount + ' duplicate(s) in ' + r.dupCol + ')') : '')) : '';
  }).filter(Boolean);
  const ccLines = ccRows.slice(0, 10).map(r =>
    '- ' + r.costCenter + (r.department ? ' (' + r.department + ')' : '') + ': spend ' + r.spendFormatted + (r.budgetByCur !== null ? (', budget ' + r.budgetFormatted) : '')
  );
  const lines = [
    'Workspace: ' + D.rootName + ' (' + s.filesCount + ' items, ' + s.foldersCount + ' folders, formats: ' + s.formats.join(', ') + ', ' + s.recordsCount + ' total rows, ' + s.linksCount + ' inferred links) · index fingerprint: ' + wsFp,
    'Role Lens Provenance: ' + lensInfo.lens + ' (' + (lensInfo.overridden ? 'user-selected' : 'auto-suggested') + ' — ' + lensInfo.reason + ')',
    'User Home State (' + homeSt.scope + '): ' + homeDesc,
    s.costImpact ? ('Recoverable Spend (plain-code integer cents): ' + s.costImpact.monthlyFormatted + '/mo (' + s.costImpact.annualizedFormatted + '/yr)') : '',
    activeCtx ? ('Currently Focused Item: ' + activeCtx.label + ' (' + activeCtx.kind + ')') : '',
    fileLines.length ? ('Loaded Files (Read-Only):\n' + fileLines.join('\n')) : '',
    rollLines.length ? ('Plain-Code Full-Sheet Numeric Totals:\n' + rollLines.join('\n')) : '',
    ccLines.length ? ('Cost Center Rollup:\n' + ccLines.join('\n')) : '',
    D.findings.length ? ('Findings:\n' + D.findings.slice(0, 12).map(f => '- ' + f.label + ' (' + f.entityKey + '): ' + f.summary + ' ' + f.citations.slice(0, 2).join(' ')).join('\n')) : '',
    D.edges.filter(e => e.dimension === 'value_overlap').length
      ? ('Inferred Value-Overlap Joins:\n' + D.edges.filter(e => e.dimension === 'value_overlap').slice(0, 8).map(e => '- ' + e.fromRel + '[' + e.fromField + '] <-> ' + e.toRel + '[' + e.toField + '] (' + e.sharedCount + ' shared)').join('\n'))
      : ''
  ];
  return lines.filter(Boolean).join('\n\n');
}

async function submitChat(text, opts = {}) {
  if (liveState.busy) return;
  const clean = String(text || '').trim();
  if (!clean) return;
  chatPinnedBottom = true;
  const isLiveLlm = Boolean(INITIAL.liveToken && liveState.selected && liveState.selected.provider && liveState.selected.provider !== 'offline');
  let ephToSend = null;
  if (opts && opts.retryEphId) {
    const savedEph = retryEphemeralByMsgId.get(opts.retryEphId);
    if (!savedEph) {
      notify('Pasted text is no longer in memory — stage your draft again to retry.');
      return;
    }
    ephToSend = { ...savedEph };
    retryEphemeralByMsgId.delete(opts.retryEphId);
    for (const prevM of messages) {
      if (prevM && prevM._retryEphId === opts.retryEphId) delete prevM._retryEphId;
    }
  } else if (opts && opts.useStagedEphemeral && stagedEphemeral) {
    ephToSend = { ...stagedEphemeral };
    stagedEphemeral = null;
    stagedPromptActive = false;
  }
  const userMsg = { role: 'user', text: clean, ...(ephToSend && isLiveLlm ? { ephemeralUsed: true } : {}) };
  messages.push(userMsg);
  const localAns = answerChatQuestion(clean);
  if (ephToSend && !isLiveLlm) {
    localAns.statusNote = 'Ephemeral draft/message was not sent (offline mode). Plain-code checks run in Draft / Reply Check; connect a local or proxy model for AI rewrite & semantic coverage.';
  }
  const isOverviewQuery = hasActiveWorkspace() && /overview|what did i share|what.*in (here|this)|confirm.*shared|describe.*files/.test(clean.toLowerCase());

  if (isLiveLlm) {
    liveState.busy = true;
    const lensInfo = detectRoleLensWithReason(D);
    const homeSt = getUserHomeStateSummary();
    // For overview-class questions, show the verified plain-code overview IMMEDIATELY and enrich asynchronously
    const placeholderMsg = isOverviewQuery
      ? { role: 'ai', pending: true, text: localAns.text, links: localAns.links || [], mode: chatMode, statusNote: '✨ Adding AI summary with ' + liveState.selected.model + '…' }
      : { role: 'ai', pending: true, text: 'Thinking with ' + liveState.selected.model + '…', links: [] };
    messages.push(placeholderMsg);
    if (isOverviewQuery && Array.isArray(localAns.followUps) && localAns.followUps.length) dynamicFollowUps = localAns.followUps.slice(0, 3);
    renderChatPane();
    const keepRetryEph = () => {
      if (!ephToSend) return {};
      const rid = 'reph-' + (++retryEphSeq);
      retryEphemeralByMsgId.set(rid, ephToSend);
      return { _retryEphId: rid, retryRequiresEphemeral: true };
    };
    try {
      const r = await fetch('/api/deconstruct-chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
        body: JSON.stringify({
          text: clean,
          selectedModel: liveState.selected,
          roleLens,
          roleLensInfo: lensInfo,
          rolePack: INITIAL.activeRolePack || '',
          useDemo: isExplicitDemoActive(),
          workspaceFingerprint: hasActiveWorkspace() ? (D.workspaceFingerprint || INITIAL.workspaceFingerprint || '') : '',
          userHomeState: homeSt,
          chatMode,
          compactedSummary,
          activeContextLabel: activeCtx ? activeCtx.label : '',
          activeFilter: (activeCtx && activeCtx.kind === 'file-filter' && activeCtx.filter) ? activeCtx.filter : null,
          history: messages.slice(0, -1).filter(m => !isPendingPlaceholderMsg(m)).slice(-16),
          workspaceContext: hasActiveWorkspace() ? buildWorkspaceChatContext() : 'Workspace: none loaded (0 files, 0 tables).',
          ...(ephToSend ? { ephemeralAttachment: ephToSend } : {})
        })
      });
      const j = await r.json();
      if (messages.length && messages[messages.length - 1].pending) messages.pop();
      if (r.ok && j.reply) {
        const truncFields = Array.isArray(j.ephemeralTruncatedFields) ? j.ephemeralTruncatedFields : [];
        if (j.ephemeralTruncated) {
          userMsg.ephemeralTruncated = true;
          userMsg.ephemeralTruncatedFields = truncFields;
        }
        messages.push({
          role: 'ai',
          text: j.reply,
          links: localAns.links || [],
          modelTag: j.model,
          mode: chatMode,
          retrievedFiles: Array.isArray(j.retrievedFiles) ? j.retrievedFiles : undefined,
          retrievedMeta: Array.isArray(j.retrievedMeta) ? j.retrievedMeta : undefined,
          evidenceAudit: Array.isArray(j.evidenceAudit) ? j.evidenceAudit : undefined,
          coverage: j.coverage || undefined,
          ...(j.ephemeralTruncated ? { ephemeralTruncated: true, ephemeralTruncatedFields: truncFields } : {})
        });
        const nextFu = (Array.isArray(j.followUps) && j.followUps.length) ? j.followUps : extractFollowUpsFromText(j.reply);
        if (nextFu.length) dynamicFollowUps = nextFu.slice(0, 3);
      } else {
        messages.push({ role: 'ai', text: localAns.text, links: localAns.links || [], mode: chatMode, statusNote: humanizeLlmError(j && j.error), retryPrompt: clean, ...keepRetryEph() });
        if (Array.isArray(localAns.followUps) && localAns.followUps.length) dynamicFollowUps = localAns.followUps.slice(0, 3);
      }
      persistChatSession();
    } catch (err) {
      if (messages.length && messages[messages.length - 1].pending) messages.pop();
      messages.push({ role: 'ai', text: localAns.text, links: localAns.links || [], mode: chatMode, statusNote: humanizeLlmError(err && err.message), retryPrompt: clean, ...keepRetryEph() });
      if (Array.isArray(localAns.followUps) && localAns.followUps.length) dynamicFollowUps = localAns.followUps.slice(0, 3);
      persistChatSession();
    } finally {
      liveState.busy = false;
      renderChatPane();
    }
    return;
  }

  messages.push({ role: 'ai', text: localAns.text, links: localAns.links || [], mode: chatMode, ...(localAns.statusNote ? { statusNote: localAns.statusNote } : {}) });
  if (Array.isArray(localAns.followUps) && localAns.followUps.length) dynamicFollowUps = localAns.followUps.slice(0, 3);
  else {
    const parsedFu = extractFollowUpsFromText(localAns.text);
    if (parsedFu.length) dynamicFollowUps = parsedFu;
  }
  persistChatSession();
  renderChatPane();
}

/* ==================== Proportional BI & Architecture Treemap ==================== */
const BI_PALETTE = ['CSV', 'JSON', 'XML', 'TSV', 'JSONL', 'MD', 'YAML', 'INI', 'SQL', 'LOG'];

function fmtBytes(b) {
  const n = Math.max(0, Number(b) || 0);
  if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
  if (n >= 1024) return (n / 1024).toFixed(1) + ' KB';
  return n + ' B';
}

function isSummaryRowBi(fields, headers) {
  const re = /\b(?:grand\s+|sub-?\s*)?totals?\b:?/i;
  let checked = 0;
  for (const hd of headers || []) {
    const v = String((fields && fields[hd]) ?? '').trim();
    if (!v) continue;
    if (parseMoneyClient(v) !== null) continue;
    checked++;
    if (v.length <= 48 && re.test(v)) return true;
    if (checked >= 3) break;
  }
  return false;
}

function getBiSourceRows(fl) {
  if (!fl) return { rows: [], excludedSummaryRows: 0, fullCoverage: true, truncatedBi: false, totalDataRows: 0 };
  if (fl.biData && Array.isArray(fl.biData.cols) && Array.isArray(fl.biData.rows)) {
    if (!fl._biRowsCache) {
      const cols = fl.biData.cols;
      fl._biRowsCache = fl.biData.rows.map(arr => {
        const fields = {};
        for (let i = 0; i < cols.length; i++) fields[cols[i]] = arr[i + 1] ?? '';
        return { line: arr[0], fields };
      });
    }
    return {
      rows: fl._biRowsCache,
      excludedSummaryRows: fl.biData.excludedSummaryRows || 0,
      fullCoverage: !fl.biData.truncatedBi,
      truncatedBi: Boolean(fl.biData.truncatedBi),
      totalDataRows: fl.biData.totalDataRows || fl._biRowsCache.length
    };
  }
  const rows = [];
  let excludedSummaryRows = 0;
  for (const r of fl.records || []) {
    if (isSummaryRowBi(r.fields, fl.headers)) { excludedSummaryRows++; continue; }
    rows.push(r);
  }
  return {
    rows,
    excludedSummaryRows: (fl.numericSummary && fl.numericSummary.excludedSummaryRows) || excludedSummaryRows,
    fullCoverage: !fl.truncated,
    truncatedBi: false,
    totalDataRows: rows.length
  };
}

function discoverBiOptions() {
  const metrics = [];
  const groups = [];
  const moneyRe = /(usd|cost|price|budget|actual|variance|amount|cap|target|spend|forecast|balance|maint|maintenance|replace|replacement|value|fee|deprec|annual|monthly)/i;
  const countRe = /(seat|qty|count|hours|units|devices|assets)/i;
  const badNumRe = /(date|year|_id$|_code$|pct|percent|phone|zip|^id$)/i;
  const prefCatRe = /(cost_center|dept|department|type|category|equipment|model|vendor|service|tier|status|location|division|program|class|owner|role|fund|region)/i;

  for (const fl of D.files || []) {
    if (!fl.headers || !fl.headers.length || (!fl.records || !fl.records.length) && !fl.biData) continue;
    const biSrc = getBiSourceRows(fl);
    const dataRows = biSrc.rows;
    if (!dataRows.length) continue;

    // 1. Discover numeric / dollar metrics in this file
    const seenCols = new Set();
    if (fl.numericSummary && Array.isArray(fl.numericSummary.cols)) {
      for (const c of fl.numericSummary.cols) {
        if (!c || !c.header || seenCols.has(c.header)) continue;
        seenCols.add(c.header);
        metrics.push({
          key: 'num:' + fl.id + '::' + c.header,
          fileId: fl.id, fileName: fl.name, rel: fl.rel,
          col: c.header, isMoney: Boolean(c.isMoney),
          label: c.header + (c.isMoney ? ' ($)' : '') + ' · ' + fl.name
        });
      }
    }
    for (const hd of fl.headers) {
      if (seenCols.has(hd)) continue;
      const dm = fl.fieldDims && fl.fieldDims[hd];
      if (dm === 'person' || dm === 'asset' || dm === 'cost_center' || dm === 'status') continue;
      if (badNumRe.test(hd.toLowerCase().replace(/[^a-z0-9]+/g, '_'))) continue;
      const mVals = dataRows.map(r => String(r.fields[hd] ?? '').trim()).filter(Boolean);
      const mFmt = analyzeColNumFmtClient(mVals, { header: hd });
      let cnt = 0, hasDollar = false;
      for (const raw of mVals) {
        if (detectCellCurrencyClient(raw) !== null || /[$€£]/.test(raw)) hasDollar = true;
        if (parseMoneyClient(raw, { decimalComma: mFmt.decimalComma }) !== null) cnt++;
      }
      const isMoney = dm === 'money' || hasDollar || moneyRe.test(hd);
      if ((isMoney && (cnt >= 1 || mFmt.mixedCurrency)) || (countRe.test(hd) && cnt >= 2)) {
        seenCols.add(hd);
        metrics.push({
          key: 'num:' + fl.id + '::' + hd,
          fileId: fl.id, fileName: fl.name, rel: fl.rel,
          col: hd, isMoney,
          currency: mFmt.currency,
          mixedCurrency: mFmt.mixedCurrency,
          mixedNumberFormat: mFmt.mixedNumberFormat || mFmt.ambiguousNumberFormat,
          label: hd + (isMoney ? (mFmt.mixedCurrency ? ' (mixed)' : (' (' + (mFmt.currency === 'EUR' ? '€' : mFmt.currency === 'GBP' ? '£' : mFmt.currency === 'JPY' ? '¥' : mFmt.currency === 'USD' ? '$' : mFmt.currency) + ')')) : '') + ' · ' + fl.name
        });
      }
    }

    // 2. Discover categorical grouping dimensions in this file
    for (const hd of fl.headers) {
      if (seenCols.has(hd)) continue;
      const dm = fl.fieldDims && fl.fieldDims[hd];
      if (dm === 'money') continue;
      const vals = dataRows.map(r => String(r.fields[hd] ?? '').trim()).filter(Boolean);
      if (!vals.length) continue;
      const avgLen = vals.reduce((a, v) => a + v.length, 0) / vals.length;
      if (avgLen > 48) continue;
      const uniq = new Set(vals);
      if (uniq.size > 40) continue;
      // Skip pure unique IDs unless it is a preferred category or small table
      const nh = hd.toLowerCase().replace(/[^a-z0-9]+/g, '_');
      const isPref = dm === 'cost_center' || dm === 'status' || prefCatRe.test(nh);
      if (!isPref && uniq.size === vals.length && vals.length > 8) continue;
      const score = (isPref ? 100 : 0) + (uniq.size >= 2 && uniq.size <= 12 ? 40 : 0) - Math.abs(uniq.size - 5);
      groups.push({
        key: 'col:' + fl.id + '::' + hd,
        fileId: fl.id, fileName: fl.name, rel: fl.rel,
        col: hd, distinctCount: uniq.size, score,
        label: hd + ' · ' + fl.name
      });
    }
  }

  groups.sort((a, b) => (b.score - a.score) || a.label.localeCompare(b.label));

  // Build up to 3 smart 1-click BI presets from the user's actual loaded files
  const presets = [];
  const usedFiles = new Set();
  for (const m of metrics.filter(x => x.isMoney)) {
    if (presets.length >= 2) break;
    if (usedFiles.has(m.fileId)) continue;
    const bestG = groups.find(g => g.fileId === m.fileId);
    if (bestG) {
      usedFiles.add(m.fileId);
      presets.push({ label: m.col + ' by ' + bestG.col, group: bestG.key, metric: m.key });
    }
  }
  if (presets.length < 2) {
    const invG = groups.find(g => !usedFiles.has(g.fileId) && /(model|type|category|equipment|asset|status|department|cost_center)/i.test(g.col));
    if (invG) presets.push({ label: 'Count by ' + invG.col, group: invG.key, metric: 'records' });
  }
  presets.push({ label: 'File Size (Bytes)', group: 'folder_file', metric: 'bytes' });

  return { metrics, groups, presets };
}

function layoutRects(items, x, y, w, hBox, horizontal) {
  const total = items.reduce((a, it) => a + it.weight, 0) || 1;
  const out = [];
  let cursor = horizontal ? x : y;
  for (const it of items) {
    const frac = it.weight / total;
    if (horizontal) {
      const rw = w * frac;
      out.push({ item: it, x: cursor, y, w: rw, h: hBox });
      cursor += rw;
    } else {
      const rh = hBox * frac;
      out.push({ item: it, x, y: cursor, w, h: rh });
      cursor += rh;
    }
  }
  return out;
}

function buildTreemapHtml(vFiles) {
  const bi = discoverBiOptions();
  const validGroups = new Set(['folder_file', 'format', ...bi.groups.map(g => g.key)]);
  const validMetrics = new Set(['records', 'bytes', ...bi.metrics.map(m => m.key)]);
  if (!validGroups.has(treemapGroup)) { treemapGroup = 'folder_file'; biGroupFilter = null; }
  if (!validMetrics.has(treemapMetric)) { treemapMetric = 'records'; }

  const isDataBi = treemapGroup.startsWith('col:') || treemapMetric.startsWith('num:');

  const groupOptsHtml = [
    '<option value="folder_file"' + (treemapGroup === 'folder_file' ? ' selected' : '') + '>Folder → File (Architecture)</option>',
    '<option value="format"' + (treemapGroup === 'format' ? ' selected' : '') + '>File Format / Type</option>',
    ...(bi.groups.length ? [
      '<optgroup label="Data Columns (BI)">',
      ...bi.groups.slice(0, 40).map(g => '<option value="' + h(g.key) + '"' + (treemapGroup === g.key ? ' selected' : '') + '>' + h(g.label) + '</option>'),
      '</optgroup>'
    ] : [])
  ].join('');

  const metricOptsHtml = [
    '<option value="records"' + (treemapMetric === 'records' ? ' selected' : '') + '>Record Count</option>',
    '<option value="bytes"' + (treemapMetric === 'bytes' ? ' selected' : '') + '>File Size (Bytes)</option>',
    ...(bi.metrics.length ? [
      '<optgroup label="Dollar &amp; Numeric Columns">',
      ...bi.metrics.slice(0, 40).map(m => '<option value="' + h(m.key) + '"' + (treemapMetric === m.key ? ' selected' : '') + '>' + h(m.label) + '</option>'),
      '</optgroup>'
    ] : [])
  ].join('');

  const presetChips = bi.presets.map(p => {
    const active = treemapGroup === p.group && treemapMetric === p.metric;
    return '<button class="chip ' + (active ? 'on' : '') + '" data-bi-preset-g="' + h(p.group) + '" data-bi-preset-m="' + h(p.metric) + '">' + h(p.label) + '</button>';
  }).join('');

  let innerCanvasHtml = '';
  let legendTitle = 'Architectures';
  let legendHtml = '';
  let summaryMeta = '';
  let titleText = '';
  let barRows = [];
  let whereSentenceHtml = '';
  let whatIfHtml = '';

  if (isDataBi) {
    // BI Column Mode: scope cleanly to a single source file/sheet so metrics never double-count
    const metricObj = treemapMetric.startsWith('num:') ? bi.metrics.find(m => m.key === treemapMetric) : null;
    const groupObj = treemapGroup.startsWith('col:') ? bi.groups.find(g => g.key === treemapGroup) : null;
    const targetFileId = (metricObj && metricObj.fileId) || (groupObj && groupObj.fileId) || null;
    const fl = D.files.find(x => x.id === targetFileId) || null;
    const activeGroupObj = (groupObj && fl && groupObj.fileId === fl.id) ? groupObj : (fl ? bi.groups.find(g => g.fileId === fl.id) : null);
    const gCol = activeGroupObj ? activeGroupObj.col : (fl && fl.headers ? fl.headers[0] : '');
    const mCol = (metricObj && fl && metricObj.fileId === fl.id) ? metricObj.col : null;
    const isMoney = Boolean(metricObj && metricObj.isMoney);

    if (fl && gCol) {
      const biSrc = getBiSourceRows(fl);
      const baseRows = biSrc.rows;

      // Discover optional plain-English "where [Column] is [Value]" filter columns on this file
      const filterCols = [];
      const seenFCol = new Set();
      for (const hd of fl.headers || []) {
        if (hd === gCol || hd === mCol || seenFCol.has(hd)) continue;
        const vals = new Set();
        for (const r of baseRows) {
          const v = String(r.fields[hd] ?? '').trim();
          if (v) vals.add(v);
        }
        if (vals.size >= 2 && vals.size <= 30) {
          seenFCol.add(hd);
          filterCols.push({ col: hd, vals: [...vals].sort((a, b) => a.localeCompare(b)) });
        }
      }
      if (biFilterCol && !filterCols.some(c => c.col === biFilterCol)) {
        biFilterCol = '';
        biFilterVal = '';
      }
      const activeFilterObj = biFilterCol ? filterCols.find(c => c.col === biFilterCol) : null;
      if (activeFilterObj && biFilterVal && !activeFilterObj.vals.includes(biFilterVal)) {
        biFilterVal = '';
      }

      if (filterCols.length) {
        const fcOpts = [
          '<option value=""' + (!biFilterCol ? ' selected' : '') + '>All rows</option>',
          ...filterCols.map(c => '<option value="' + h(c.col) + '"' + (biFilterCol === c.col ? ' selected' : '') + '>' + h(c.col) + '</option>')
        ].join('');
        whereSentenceHtml = '<span class="bi-word">where</span><select class="bi-sel" id="biFilterColSel" aria-label="Filter column">' + fcOpts + '</select>';
        if (activeFilterObj) {
          const fvOpts = [
            '<option value=""' + (!biFilterVal ? ' selected' : '') + '>All (' + activeFilterObj.vals.length + ')</option>',
            ...activeFilterObj.vals.map(v => '<option value="' + h(v) + '"' + (biFilterVal === v ? ' selected' : '') + '>' + h(v) + '</option>')
          ].join('');
          whereSentenceHtml += '<span class="bi-word">is</span><select class="bi-sel" id="biFilterValSel" aria-label="Filter value">' + fvOpts + '</select>';
        }
      }

      const dataRows = (biFilterCol && biFilterVal)
        ? baseRows.filter(r => String(r.fields[biFilterCol] ?? '').trim() === biFilterVal)
        : baseRows;

      // Choose an informative item-label column for inner sub-blocks
      const itemCol = fl.headers.find(hd => hd !== gCol && hd !== mCol && (fl.fieldDims[hd] === 'person' || fl.fieldDims[hd] === 'asset' || /(name|email|asset|tag|service|title|item|device|id)/i.test(hd)))
        || fl.headers.find(hd => hd !== gCol && hd !== mCol)
        || gCol;

      const byGrp = new Map();
      let grandSigned = 0, grandAbs = 0, rowCountUsed = 0, skippedNonNum = 0;
      const mFmt = mCol ? analyzeColNumFmtClient(dataRows.map(r => r.fields[mCol])) : null;
      const mDc = mFmt ? mFmt.decimalComma : undefined;
      const mCur = (mFmt && mFmt.currency) || 'USD';
      const mUnsummable = Boolean(mFmt && (mFmt.mixedCurrency || mFmt.mixedNumberFormat || mFmt.ambiguousNumberFormat));

      for (const r of dataRows) {
        const gVal = String(r.fields[gCol] ?? '').trim() || '(Blank)';
        let val = 1;
        if (mCol) {
          const parsed = parseMoneyClient(r.fields[mCol], { decimalComma: mDc });
          if (parsed === null) { skippedNonNum++; continue; }
          val = parsed; // integer cents (or *100 for counts)
        }
        const absW = Math.max(1, Math.abs(val));
        rowCountUsed++;
        grandSigned += val;
        grandAbs += absW;
        if (!byGrp.has(gVal)) byGrp.set(gVal, { name: gVal, signed: 0, weight: 0, count: 0, items: [] });
        const bucket = byGrp.get(gVal);
        bucket.signed += val;
        bucket.weight += absW;
        bucket.count++;
        const lbl = String(r.fields[itemCol] ?? '').trim() || ('Line ' + r.line);
        bucket.items.push({ label: lbl, line: r.line, signed: val, weight: absW });
      }

      const fmtVal = v => mCol ? (isMoney ? (mUnsummable ? 'mixed/ambig.' : fmtCurrencyCentsClient(v, mCur)) : (Math.round(v) % 100 === 0 ? String(Math.round(v / 100)) : (v / 100).toFixed(2))) : (v + (v === 1 ? ' row' : ' rows'));
      if (mUnsummable) {
        const reasons = [];
        if (mFmt.mixedCurrency) reasons.push('mixed currencies (' + mFmt.currencies.join('/') + ')');
        if (mFmt.mixedNumberFormat) reasons.push('mixed EU/US number formats');
        if (mFmt.ambiguousNumberFormat) reasons.push('ambiguous 3-digit separator format');
        whatIfHtml = '<div class="whatif-bar" style="border-color:var(--amber);color:var(--amber)" role="alert">' +
          '<span class="pill p-amber">Not Summed</span>' +
          '<span>Column <strong>' + h(mCol) + '</strong> contains ' + h(reasons.join(' and ')) + ' — totals are withheld to prevent misleading math.</span>' +
        '</div>' + whatIfHtml;
      }
      const allGroups = [...byGrp.values()].sort((a, b) => b.weight - a.weight);
      allGroups.forEach((g, idx) => { g.colorKey = BI_PALETTE[idx % BI_PALETTE.length]; });

      // Live What-If Sandbox: zero-risk exclusion with instant Before -> After delta
      const excludedGroups = allGroups.filter(g => biExcluded.has(g.name));
      const includedGroups = allGroups.filter(g => !biExcluded.has(g.name));
      const hasWhatIf = excludedGroups.length > 0;
      const afterSigned = includedGroups.reduce((a, g) => a + g.signed, 0);
      const afterAbs = includedGroups.reduce((a, g) => a + g.weight, 0);

      if (hasWhatIf) {
        const diffSigned = afterSigned - grandSigned;
        const signCh = diffSigned > 0 ? '+' : (diffSigned < 0 ? '−' : '');
        const deltaStr = signCh + fmtVal(Math.abs(diffSigned));
        const pctDelta = grandSigned !== 0 ? Math.round(((afterSigned - grandSigned) / Math.abs(grandSigned)) * 100) : 0;
        const pctStr = (pctDelta > 0 ? '+' : '') + pctDelta + '%';
        const exNames = excludedGroups.slice(0, 3).map(g => g.name).join(', ') + (excludedGroups.length > 3 ? (' +' + (excludedGroups.length - 3) + ' more') : '');
        whatIfHtml = '<div class="whatif-bar" aria-label="What-If sandbox delta">' +
          '<span class="pill p-amber">What-If</span>' +
          '<span>Excluding <strong>' + excludedGroups.length + '</strong> (' + h(exNames) + '):</span>' +
          '<span class="mono">Before: <strong>' + h(fmtVal(grandSigned)) + '</strong> → After: <strong>' + h(fmtVal(afterSigned)) + '</strong></span>' +
          '<span class="whatif-delta mono">(' + h(deltaStr) + ' / ' + h(pctStr) + ')</span>' +
          '<div class="spacer"></div>' +
          '<button class="icon-btn" data-bi-action="copy-brief" title="Copy a concise plain-text What-If brief for email or chat">Copy Brief</button>' +
          '<button class="icon-btn" id="btnResetWhatIf" title="Restore all excluded groups">↺ Reset What-If</button>' +
          (INITIAL.liveToken
            ? '<button class="icon-btn" data-bi-action="save-out" title="Save this What-If scenario CSV into outputs/ without touching source files">Save Scenario to outputs/</button>'
            : '<button class="icon-btn" data-bi-action="dl-csv" title="Download this What-If scenario as CSV">Download Scenario CSV</button>') +
        '</div>';
      }

      const queryLine = 'Show ' + (mCol || 'Record Count') + ' by ' + gCol + (biFilterCol && biFilterVal ? (' where ' + biFilterCol + ' is ' + biFilterVal) : '');
      const scopeLine = rowCountUsed + ' data rows' +
        (biSrc.excludedSummaryRows ? (' · ' + biSrc.excludedSummaryRows + ' summary/Total row(s) excluded') : '') +
        (skippedNonNum ? (' · ' + skippedNonNum + ' blank/non-numeric skipped') : '') +
        (biSrc.truncatedBi ? (' (capped at first 25,000 of ' + biSrc.totalDataRows + ')') : ' · full sheet');
      const briefLines = [
        'Common Ground — Plain-Code Breakdown (' + fl.name + ')',
        'Query: ' + queryLine,
        'Scope: ' + scopeLine
      ];
      if (hasWhatIf) {
        const diffS = afterSigned - grandSigned;
        const sCh = diffS > 0 ? '+' : (diffS < 0 ? '-' : '');
        const pD = grandSigned !== 0 ? Math.round(((afterSigned - grandSigned) / Math.abs(grandSigned)) * 100) : 0;
        briefLines.push(
          'What-If: Excluding ' + excludedGroups.map(g => g.name).join(', ') +
          ' | Before: ' + fmtVal(grandSigned) + ' -> After: ' + fmtVal(afterSigned) +
          ' (' + sCh + fmtVal(Math.abs(diffS)) + ' / ' + (pD > 0 ? '+' : '') + pD + '%)'
        );
      } else {
        briefLines.push('Total: ' + fmtVal(grandSigned));
      }
      briefLines.push('', 'Breakdown:');
      const bDenom = hasWhatIf ? afterAbs : grandAbs;
      for (const g of includedGroups.slice(0, 12)) {
        const gp = bDenom ? ((g.weight / bDenom) * 100).toFixed(1) : '0.0';
        briefLines.push('- ' + g.name + ': ' + fmtVal(g.signed) + ' (' + gp + '% · ' + g.count + ' item' + (g.count === 1 ? '' : 's') + ')');
      }
      if (includedGroups.length > 12) briefLines.push('- ... +' + (includedGroups.length - 12) + ' more groups');
      if (hasWhatIf) {
        briefLines.push('Excluded (What-If): ' + excludedGroups.map(g => g.name + ' (' + fmtVal(g.signed) + ')').join(', '));
      }
      briefLines.push('', 'Source: ' + fl.rel + ' (read-only) · Plain-code integer math (0 AI math)');
      lastBiBrief = briefLines.join('\n');

      const fileSlug = ((hasWhatIf ? 'whatif-' : 'bi-') + gCol + '-by-' + (mCol || 'count') + (biFilterCol && biFilterVal ? ('-' + biFilterVal) : '')).toLowerCase().replace(/[^a-z0-9-]+/g, '-') + '.csv';
      lastBiExport = hasWhatIf ? {
        filename: fileSlug,
        headers: [gCol, 'Status', 'Items', mCol || 'Record Count', 'Before Share %', 'After Share %', 'Filter', 'Source File'],
        rows: allGroups.map(g => {
          const isEx = biExcluded.has(g.name);
          return [
            g.name,
            isEx ? 'Excluded (What-If)' : 'Included',
            g.count,
            fmtVal(g.signed),
            (grandAbs ? ((g.weight / grandAbs) * 100).toFixed(1) : '0.0') + '%',
            isEx ? '0.0%' : ((afterAbs ? ((g.weight / afterAbs) * 100).toFixed(1) : '0.0') + '%'),
            (biFilterCol && biFilterVal) ? (biFilterCol + ' = ' + biFilterVal) : 'All rows',
            fl.rel
          ];
        })
      } : {
        filename: fileSlug,
        headers: [gCol, 'Items', mCol || 'Record Count', 'Share %', 'Filter', 'Source File'],
        rows: allGroups.map(g => [
          g.name,
          g.count,
          fmtVal(g.signed),
          (grandAbs ? ((g.weight / grandAbs) * 100).toFixed(1) : '0.0') + '%',
          (biFilterCol && biFilterVal) ? (biFilterCol + ' = ' + biFilterVal) : 'All rows',
          fl.rel
        ])
      };

      const activeDenom = hasWhatIf ? afterAbs : grandAbs;
      const shownGroups = biGroupFilter ? includedGroups.filter(g => g.name === biGroupFilter) : includedGroups;
      const rowA = [], rowB = [];
      let wA = 0, wB = 0;
      for (const g of shownGroups) {
        if (wA <= wB) { rowA.push(g); wA += g.weight; }
        else { rowB.push(g); wB += g.weight; }
      }
      const rows = [rowA, rowB].filter(r => r.length);
      const rowTotals = rows.map(r => ({ items: r, weight: r.reduce((a, x) => a + x.weight, 0) }));
      const rowBoxes = layoutRects(rowTotals, 0, 0, 100, 100, false);

      const groupHtml = [];
      for (const rb of rowBoxes) {
        const gBoxes = layoutRects(rb.item.items, rb.x, rb.y, rb.w, rb.h, true);
        for (const gb of gBoxes) {
          const g = gb.item;
          const pct = activeDenom ? Math.max(1, Math.round((g.weight / activeDenom) * 100)) : 0;
          const sortedItems = [...g.items].sort((a, b) => b.weight - a.weight);
          const displayItems = sortedItems.length > 14
            ? [
                ...sortedItems.slice(0, 13),
                {
                  label: '+' + (sortedItems.length - 13) + ' more items',
                  line: sortedItems[13].line,
                  signed: sortedItems.slice(13).reduce((a, x) => a + x.signed, 0),
                  weight: sortedItems.slice(13).reduce((a, x) => a + x.weight, 0)
                }
              ]
            : sortedItems;
          const horiz = gb.w >= gb.h * 0.9;
          const innerBoxes = layoutRects(displayItems, 0, 0, 100, 100, horiz);
          const grpEnt = D.entities.find(e => e.normKey.toLowerCase() === g.name.toLowerCase());
          const blocks = innerBoxes.map(ib => {
            const it = ib.item;
            const itemEnt = D.entities.find(e => e.normKey.toLowerCase() === it.label.toLowerCase()) || grpEnt;
            const clickAttr = itemEnt ? ('data-open-entity="' + h(itemEnt.id) + '"') : ('data-open-file="' + h(fl.id) + '"');
            const ctxStr = g.name + ' · ' + it.label + ' (' + (mCol || 'Rows') + ': ' + fmtVal(it.signed) + ')';
            return '<button class="tm-block bk-' + h(g.colorKey) + '" ' + clickAttr + ' data-bi-ctx="' + h(ctxStr) + '" style="left:' + ib.x.toFixed(2) + '%;top:' + ib.y.toFixed(2) + '%;width:' + ib.w.toFixed(2) + '%;height:' + ib.h.toFixed(2) + '%" title="' + h(g.name + ' — ' + it.label + ': ' + fmtVal(it.signed) + ' (line ' + it.line + ')') + '">' +
              '<div class="tm-name">' + h(it.label) + '</div>' +
              '<div class="tm-meta"><span class="mono">' + h(fmtVal(it.signed)) + '</span></div>' +
            '</button>';
          }).join('');
          groupHtml.push(
            '<div class="tm-folder" style="left:calc(' + gb.x.toFixed(2) + '% + 2px);top:calc(' + gb.y.toFixed(2) + '% + 2px);width:calc(' + gb.w.toFixed(2) + '% - 4px);height:calc(' + gb.h.toFixed(2) + '% - 4px)">' +
              '<div class="tm-flbl" title="' + h(g.name + ' · ' + fmtVal(g.signed) + ' (' + pct + '%)') + '">' + h(g.name) + ' · ' + h(fmtVal(g.signed)) + ' (' + pct + '%)</div>' +
              '<div style="position:absolute;left:3px;right:3px;top:17px;bottom:3px">' + blocks + '</div>' +
            '</div>'
          );
        }
      }

      innerCanvasHtml = groupHtml.length
        ? groupHtml.join('')
        : (hasWhatIf
          ? '<div style="display:grid;place-items:center;height:100%" class="tiny muted">All groups excluded in What-If sandbox — click <strong>Reset What-If</strong> above to restore.</div>'
          : '<div style="display:grid;place-items:center;height:100%" class="tiny muted">No non-empty numeric values in this slice.</div>');
      legendTitle = gCol + ' (' + includedGroups.length + (hasWhatIf ? ('/' + allGroups.length) : '') + ') · × What-If';
      const maxBarW = includedGroups.length ? Math.max(...includedGroups.map(x => x.weight)) : 1;
      barRows = includedGroups.map(g => {
        const pct = activeDenom ? Math.max(1, Math.round((g.weight / activeDenom) * 100)) : 0;
        const barPct = maxBarW ? Math.max(2, Math.round((g.weight / maxBarW) * 100)) : 0;
        const ctxStr = g.name + ' (' + gCol + ' · ' + (mCol || 'Rows') + ': ' + fmtVal(g.signed) + ', ' + pct + '%)';
        return { label: g.name, colorKey: g.colorKey, valText: fmtVal(g.signed), pct, barPct, active: biGroupFilter === g.name, attr: 'data-bi-group="' + h(g.name) + '" data-bi-ctx="' + h(ctxStr) + '"' };
      });
      const orderedLegend = [...includedGroups, ...excludedGroups];
      legendHtml = orderedLegend.map(g => {
        const isEx = biExcluded.has(g.name);
        const pct = isEx ? 0 : (activeDenom ? Math.max(1, Math.round((g.weight / activeDenom) * 100)) : 0);
        const ctxStr = g.name + ' (' + gCol + ' · ' + (mCol || 'Rows') + ': ' + fmtVal(g.signed) + ', ' + pct + '%)';
        const mainBtnAttr = isEx
          ? ('data-bi-exclude="' + h(g.name) + '" title="Restore ' + h(g.name) + ' into What-If total"')
          : ('data-bi-group="' + h(g.name) + '" data-bi-ctx="' + h(ctxStr) + '" title="Isolate ' + h(g.name) + ' &amp; set Chat context"');
        return '<div class="leg-row' + (isEx ? ' excluded' : '') + '">' +
          '<button class="leg-item ' + (!isEx && biGroupFilter === g.name ? 'on' : '') + '" ' + mainBtnAttr + '>' +
            '<span class="leg-sw bk-' + h(g.colorKey) + '"></span>' +
            '<span class="leg-name" style="font-weight:650;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + h(g.name) + '</span>' +
            '<span class="tiny mono muted" style="white-space:nowrap">' + h(fmtVal(g.signed)) + '</span>' +
            '<span class="leg-pct">' + (isEx ? 'off' : (pct + '%')) + '</span>' +
          '</button>' +
          '<button class="leg-x" data-bi-exclude="' + h(g.name) + '" aria-label="' + (isEx ? ('Restore ' + h(g.name)) : ('Exclude ' + h(g.name) + ' in What-If')) + '" title="' + (isEx ? 'Restore into What-If total' : 'Exclude from What-If total (source file untouched)') + '">' + (isEx ? '+' : '×') + '</button>' +
        '</div>';
      }).join('');
      titleText = (mCol ? (mCol + ' by ' + gCol) : ('Items by ' + gCol)) + (biFilterCol && biFilterVal ? (' · where ' + biFilterCol + ' = ' + biFilterVal) : '') + ' · ' + fl.name;
      const biPinId = 'bi:' + fl.rel + '|' + gCol + '|' + (mCol || 'records') + '|' + (biFilterCol || '') + '=' + (biFilterVal || '') + '|' + [...biExcluded].sort().join(',');
      currentBiPinSpec = {
        id: biPinId,
        kind: 'bi',
        title: (mCol ? (mCol + ' by ' + gCol) : ('Count by ' + gCol)) + (biFilterCol && biFilterVal ? (' (' + biFilterCol + ' = ' + biFilterVal + ')') : ''),
        fileRel: fl.rel,
        fileName: fl.name,
        gCol,
        mCol: mCol || null,
        isMoney,
        filterCol: biFilterCol || '',
        filterVal: biFilterVal || '',
        excluded: [...biExcluded].sort()
      };
      const isBiPinned = homePins.some(p => p.id === biPinId);
      const proofTip = 'Full-sheet plain-code integer math: ' + rowCountUsed + ' data row(s) summed' +
        (biSrc.excludedSummaryRows ? (' · ' + biSrc.excludedSummaryRows + ' summary/Total row(s) excluded') : '') +
        (skippedNonNum ? (' · ' + skippedNonNum + ' blank/non-numeric cell(s) skipped') : '') +
        ' · Source file strictly read-only.';
      const proofPill = biSrc.truncatedBi
        ? '<span class="pill p-sky" title="' + h(proofTip) + '">First 25,000 of ' + biSrc.totalDataRows + ' rows</span>'
        : '<span class="pill p-sage" title="' + h(proofTip) + '">✓ All ' + rowCountUsed + ' rows' + (biSrc.excludedSummaryRows ? (' · ' + biSrc.excludedSummaryRows + ' Total skipped') : '') + '</span>';
      summaryMeta = '<span class="pill p-amber">' + (hasWhatIf ? 'After: ' : 'Total: ') + h(fmtVal(hasWhatIf ? afterSigned : grandSigned)) + '</span>' +
        proofPill +
        '<span class="pill p-muted">' + h(fl.rel) + '</span>' +
        (biFilterCol && biFilterVal ? '<button class="chip on" id="clearBiWhereChip">' + h(biFilterCol) + ': ' + h(biFilterVal) + ' ×</button>' : '') +
        (biGroupFilter ? '<button class="chip on" id="clearBiGrpChip">' + h(gCol) + ': ' + h(biGroupFilter) + ' ×</button>' : '') +
        '<button class="icon-btn pin-btn ' + (isBiPinned ? 'pinned' : '') + '" id="btnPinBiHome" title="' + (isBiPinned ? 'Remove this BI slice from Home' : 'Pin this live BI slice to your Home dashboard') + '">' + (isBiPinned ? '★ On Home' : '☆ Show on Home') + '</button>' +
        '<div class="bi-export-wrap">' +
          '<button class="icon-btn ' + (showBiExportMenu ? 'on' : '') + '" id="btnBiExportMenu" aria-expanded="' + (showBiExportMenu ? 'true' : 'false') + '" title="Copy brief, download CSV, or save to outputs/">Export ▾</button>' +
          (showBiExportMenu ? (
            '<div class="bi-export-pop" role="menu" aria-label="Export BI breakdown">' +
              '<button class="menu-item" id="btnCopyBiBrief" role="menuitem" title="Copy a concise plain-text summary of this breakdown for email or chat"><span>Copy Brief</span></button>' +
              '<button class="menu-item" id="btnDlBiCsv" role="menuitem" title="Download this BI breakdown as CSV"><span>Download CSV</span></button>' +
              (INITIAL.liveToken ? '<button class="menu-item" id="btnSaveBiOut" role="menuitem" title="Save this BI breakdown into outputs/ without touching source files"><span>Save to outputs/</span></button>' : '') +
            '</div>'
          ) : '') +
        '</div>';
    }
  } else {
    currentBiPinSpec = null;
    // Architectural Mode: Folder -> File OR File Format -> File, sized by Record Count or File Size (Bytes)
    const byBytes = treemapMetric === 'bytes';
    const fileW = f => byBytes ? Math.max(64, f.size || 64) : Math.max(2, f.recordCount);
    const fileLbl = f => byBytes ? fmtBytes(f.size || 0) : (f.recordCount + ' rows');
    const byContainer = new Map();
    for (const fl of vFiles) {
      const k = treemapGroup === 'format' ? fl.format : fl.folder;
      if (!byContainer.has(k)) byContainer.set(k, []);
      byContainer.get(k).push(fl);
    }
    const containerNodes = [...byContainer.entries()].map(([k, fls]) => ({
      key: k,
      label: treemapGroup === 'format' ? (k + ' (' + fls.length + ')') : (k === '.' ? '(root)' : k + '/'),
      files: fls,
      weight: fls.reduce((a, f) => a + fileW(f), 0)
    })).sort((a, b) => b.weight - a.weight);

    const rowA = [], rowB = [];
    let wA = 0, wB = 0;
    for (const cn of containerNodes) {
      if (wA <= wB) { rowA.push(cn); wA += cn.weight; }
      else { rowB.push(cn); wB += cn.weight; }
    }
    const rows = [rowA, rowB].filter(r => r.length);
    const rowTotals = rows.map(r => ({ items: r, weight: r.reduce((a, x) => a + x.weight, 0) }));
    const rowBoxes = layoutRects(rowTotals, 0, 0, 100, 100, false);

    const findingCountByFile = new Map();
    const sevByFile = new Map();
    for (const fn of D.findings) {
      for (const fid of fn.fileIds) {
        findingCountByFile.set(fid, (findingCountByFile.get(fid) || 0) + 1);
        const prev = sevByFile.get(fid);
        if (fn.severity === 'drift' || prev !== 'conflict') {
          if (!prev || fn.severity === 'conflict') sevByFile.set(fid, fn.severity);
        }
      }
    }

    const folderHtml = [];
    for (const rb of rowBoxes) {
      const fBoxes = layoutRects(rb.item.items, rb.x, rb.y, rb.w, rb.h, true);
      for (const fb of fBoxes) {
        const fls = fb.item.files.map(f => ({ file: f, weight: fileW(f) })).sort((a, b) => b.weight - a.weight);
        const horiz = fb.w >= fb.h * 0.9;
        const innerBoxes = layoutRects(fls, 0, 0, 100, 100, horiz);
        const blocks = innerBoxes.map(ib => {
          const fl = ib.item.file;
          const cnt = findingCountByFile.get(fl.id) || 0;
          const sev = sevByFile.get(fl.id);
          const dot = cnt
            ? '<span class="tm-dot ' + (sev === 'exception' ? 'tm-dot-exc' : sev === 'drift' ? 'tm-dot-drift' : 'tm-dot-conflict') + '" title="' + cnt + ' cross-format item(s)"></span>'
            : '';
          return '<button class="tm-block bk-' + h(fl.format) + '" data-file-node="' + h(fl.id) + '" data-open-file="' + h(fl.id) + '" style="left:' + ib.x.toFixed(2) + '%;top:' + ib.y.toFixed(2) + '%;width:' + ib.w.toFixed(2) + '%;height:' + ib.h.toFixed(2) + '%" aria-label="' + h(fl.rel + ' (' + fl.format + ', ' + fileLbl(fl) + ')') + '" title="' + h(fl.rel) + ' (' + h(fl.format) + ', ' + fileLbl(fl) + ')">' +
            '<div class="tm-name">' + h(fl.name) + '</div>' +
            '<div class="tm-meta"><span class="mono">' + h(fl.format) + ' · ' + h(fileLbl(fl)) + '</span>' + dot + '</div>' +
          '</button>';
        }).join('');
        folderHtml.push(
          '<div class="tm-folder" ' + (treemapGroup === 'folder_file' ? ('data-folder-node="' + h(fb.item.key) + '"') : '') + ' style="left:calc(' + fb.x.toFixed(2) + '% + 2px);top:calc(' + fb.y.toFixed(2) + '% + 2px);width:calc(' + fb.w.toFixed(2) + '% - 4px);height:calc(' + fb.h.toFixed(2) + '% - 4px)">' +
            '<div class="tm-flbl">' + h(fb.item.label) + '</div>' +
            '<div style="position:absolute;left:3px;right:3px;top:17px;bottom:3px">' + blocks + '</div>' +
          '</div>'
        );
      }
    }

    const fmtTotals = new Map();
    let grand = 0;
    for (const fl of D.files) {
      const w = byBytes ? Math.max(1, fl.size || 1) : Math.max(1, fl.recordCount);
      grand += w;
      const prev = fmtTotals.get(fl.format) || { format: fl.format, files: 0, total: 0 };
      prev.files++; prev.total += byBytes ? (fl.size || 0) : fl.recordCount;
      fmtTotals.set(fl.format, prev);
    }
    const sortedFmts = [...fmtTotals.values()].sort((a, b) => b.total - a.total);
    lastBiExport = {
      filename: byBytes ? 'architecture-file-sizes.csv' : 'architecture-record-counts.csv',
      headers: ['Format', 'Files', byBytes ? 'Bytes' : 'Records', 'Share %'],
      rows: sortedFmts.map(it => [it.format, it.files, it.total, Math.max(1, Math.round((Math.max(1, it.total) / Math.max(1, grand)) * 100)) + '%'])
    };

    innerCanvasHtml = folderHtml.join('');
    legendTitle = 'Architectures (' + fmtTotals.size + ')';
    const maxFmtW = sortedFmts.length ? Math.max(...sortedFmts.map(x => Math.max(1, x.total))) : 1;
    barRows = sortedFmts.map(it => {
      const pct = Math.max(1, Math.round((Math.max(1, it.total) / Math.max(1, grand)) * 100));
      const barPct = Math.max(2, Math.round((Math.max(1, it.total) / maxFmtW) * 100));
      return { label: it.format, colorKey: it.format, valText: byBytes ? fmtBytes(it.total) : (it.total + 'r'), pct, barPct, active: formatFilter === it.format, attr: 'data-fmt-filter="' + h(it.format) + '"' };
    });
    legendHtml = sortedFmts.map(it => {
      const pct = Math.max(1, Math.round((Math.max(1, it.total) / Math.max(1, grand)) * 100));
      return '<button class="leg-item ' + (formatFilter === it.format ? 'on' : '') + '" data-fmt-filter="' + h(it.format) + '">' +
        '<span class="leg-sw bk-' + h(it.format) + '"></span>' +
        '<span class="mono" style="font-weight:700">' + h(it.format) + '</span>' +
        '<span class="tiny muted">' + h(byBytes ? fmtBytes(it.total) : (it.total + 'r')) + '</span>' +
        '<span class="leg-pct">' + pct + '%</span>' +
      '</button>';
    }).join('');
    titleText = 'Architecture Treemap · Proportional by ' + (byBytes ? 'File Size (Bytes)' : 'Records');
    summaryMeta = (formatFilter ? '<button class="chip on" id="clearFmtChip">Format: ' + h(formatFilter) + ' ×</button>' : '') +
      '<span class="tiny muted">' + vFiles.length + ' file' + (vFiles.length === 1 ? '' : 's') + ' · ' + h(byBytes ? fmtBytes(grand) : (D.summary.recordsCount + ' rows')) + '</span>';
  }

  const barsHtml = biVisuals.bars && barRows.length ? `
    <div class="bi-bars" aria-label="Ranked bar chart">
      ${barRows.map(r => `
        <button class="bi-bar-row ${r.active ? 'on' : ''}" ${r.attr}>
          <span class="bi-bar-lbl"><span class="leg-sw bk-${h(r.colorKey)}"></span><span>${h(r.label)}</span></span>
          <span class="bi-bar-track"><span class="bi-bar-fill bk-${h(r.colorKey)}" style="display:block;width:${r.barPct}%"></span></span>
          <span class="bi-bar-val mono">${h(r.valText)} <span class="muted">(${r.pct}%)</span></span>
        </button>
      `).join('')}
    </div>
  ` : '';

  return `
    <section class="wds-panel">
      <div class="row">
        <span class="sec-lbl" style="margin:0">${h(titleText)}</span>
        <div class="spacer"></div>
        ${summaryMeta}
      </div>
      <div class="bi-bar" aria-label="Plain-English BI sentence controls">
        <span class="bi-word">Show</span>
        <select class="bi-sel" id="biMetricSel" aria-label="Metric to show">${metricOptsHtml}</select>
        <span class="bi-word">by</span>
        <select class="bi-sel" id="biGroupSel" aria-label="Group by column">${groupOptsHtml}</select>
        ${whereSentenceHtml}
        <div class="spacer"></div>
        ${presetChips}
      </div>
      ${whatIfHtml}
      ${biVisuals.treemap ? `
        <div class="wds-grid">
          <div class="treemap" id="treemapBox">${innerCanvasHtml}</div>
          <div class="legend" aria-label="Treemap breakdown legend">
            <div class="tiny muted" style="padding:0 .3rem .2rem;font-weight:650">${h(legendTitle)}</div>
            ${legendHtml}
          </div>
        </div>
      ` : ''}
      ${barsHtml}
      ${!biVisuals.treemap && !biVisuals.bars ? '<div class="tiny muted" style="padding:.6rem .2rem 0">Toggle <strong>Treemap</strong> or <strong>Bars</strong> above to display a chart.</div>' : ''}
    </section>
  `;
}

function buildSanitizedContextBrief() {
  const maskEmails = s => replaceEmails(s, (_, local, dom) => local[0] + '***@' + dom);
  const s = D.summary;
  const rolls = buildUniversalNumericRollup();
  const ccRows = buildCostCenterRollup();
  const lines = [
    '# Common Ground — Sanitized Context Brief (' + D.rootName + ')',
    '',
    '> Generated offline in plain code (0 raw rows included; email addresses masked). Paste into any AI chat to brainstorm questions and next steps.',
    '',
    '## Overview',
    '- **Items Mapped:** ' + s.filesCount + ' across ' + s.foldersCount + ' folder(s) (' + s.formats.join(', ') + ')',
    '- **Cross-Format Links:** ' + s.linksCount + ' inferred joins across ' + s.entitiesCount + ' entities',
    '- **Flagged Items:** ' + s.findingsCount + ' open · ' + s.exceptionsCount + ' documented exception(s)' + (s.costImpact ? (' · ' + s.costImpact.monthlyFormatted + '/mo (' + s.costImpact.annualizedFormatted + '/yr) recoverable') : ''),
    '',
    '## File Schemas (Headers Only)',
    ...D.files.slice(0, 20).map(fl => '- **' + fl.name + '** (' + fl.format + ', ' + fl.recordCount + ' rows): ' + (fl.headers.slice(0, 12).join(', ') || fl.structurePath))
  ];
  if (ccRows.length) {
    lines.push('', '## Plain-Code Cost Center / Department Rollup');
    for (const r of ccRows.slice(0, 15)) {
      lines.push('- **' + r.costCenter + '**' + (r.department ? ' (' + r.department + ')' : '') + ': spend ' + r.spendFormatted + (r.budgetByCur !== null ? (', budget/cap ' + r.budgetFormatted) : '') + (r.hasReclaim ? (', reclaimable ' + r.reclaimFormatted + '/mo') : ''));
    }
  }
  if (rolls.length) {
    lines.push('', '## Plain-Code Numeric Column Totals');
    for (const r of rolls.slice(0, 12)) {
      const colStr = r.cols.map(c => {
        const uns = c.sumCents == null || c.mixedCurrency || c.mixedNumberFormat || c.ambiguousNumberFormat;
        return c.header + '=' + (uns ? 'not summed' : (c.isMoney ? fmtCurrencyCentsClient(c.sumCents, c.currency || 'USD') : Math.round(c.sumCents / 100)));
      }).join(', ');
      if (colStr || r.dupCount) lines.push('- **' + r.rel + '** (' + r.recordCount + ' rows): ' + (colStr || 'no numeric cols') + (r.dupCount ? (' · ' + r.dupCount + ' duplicate(s) in ' + r.dupCol) : ''));
    }
  }
  if (D.findings.length) {
    lines.push('', '## Flagged Cross-File Items (Masked)');
    for (const f of D.findings.slice(0, 12)) {
      const fc = fmtFindingCostClient(f, { suffix: '/mo' });
      lines.push('- **' + f.label + '**: ' + maskEmails(f.summary) + (fc ? (' (' + fc + ')') : ''));
    }
  }
  lines.push(
    '',
    '## Starter Prompts',
    '1. Based on these file schemas and totals, what are the highest-value questions I should investigate first?',
    '2. Which columns or tables look like they belong together, and what recurring manual work could be simplified?',
    '3. What anomalies or cost drivers stand out from these plain-code rollups?'
  );
  return lines.join('\n') + '\n';
}

/* ==================== Slim Left Vertical Rail & Finder Chrome ==================== */
function renderNavRail() {
  const rail = document.getElementById('navRail');
  if (stage !== 'ready') { rail.hidden = true; return; }
  rail.hidden = false;

  const st = cur();
  const resN = resolvedCount();
  const dark = document.documentElement.dataset.theme !== 'light';
  const liveConnected = Boolean(INITIAL.liveToken && liveState.selected && liveState.selected.provider && liveState.selected.provider !== 'offline');
  const onHome = stage === 'focus' || (stage === 'ready' && st.screen === 'root' && st.tab === 'home');
  const onReview = stage === 'ready' && ((st.screen === 'root' && st.tab === 'focus') || st.screen === 'finding');
  const onVisuals = stage === 'ready' && st.screen === 'root' && st.tab === 'visuals';
  const onFiles = stage === 'ready' && (st.screen === 'file' || (st.screen === 'root' && st.tab === 'files'));
  const onLinks = stage === 'ready' && (st.screen === 'entity' || st.screen === 'edge' || (st.screen === 'root' && st.tab === 'entities'));
  const onOutputs = stage === 'ready' && st.screen === 'export';

  const openFindingsN = (D.findings || []).filter(f => { const ed = effectiveDecision(f); return !ed || ed.status !== 'resolved'; }).length;
  const showReviewBtn = showAllRailTools || onReview || (D.findings && D.findings.length > 0);
  const hasNumericOrTabular = (D.files || []).some(fl => (fl.numericSummary && fl.numericSummary.cols && fl.numericSummary.cols.length > 0) || (fl.recordCount > 0 && !OVERVIEW_NON_TABULAR_FMT.has(fl.format)));
  const showVisualsBtn = showAllRailTools || onVisuals || hasNumericOrTabular;
  const showLinksBtn = showAllRailTools || onLinks || (D.summary && D.summary.linksCount > 0);
  const showOutputsBtn = showAllRailTools || onOutputs || (D.findings && D.findings.length > 0) || resN > 0 || savedOutputs.length > 0 || chatMode === 'draft';

  rail.innerHTML = `
    <button class="r-btn ${onHome ? 'on' : ''}" data-tab="home" title="Customizable Home workbench (${h(D.rootName)})">
      <span class="r-ic">⌂</span><span class="r-lbl">Home</span>
    </button>
    <button class="r-btn ${onFiles ? 'on' : ''}" data-tab="files" title="Browse all ${D.files.length} parsed files in a collapsible Folder → Format → File tree or table">
      <span class="r-ic">▤</span><span class="r-lbl">Files</span>
    </button>
    ${showReviewBtn ? `<button class="r-btn ${onReview ? 'on' : ''}" data-tab="focus" title="Items to Review (${openFindingsN} open of ${(D.findings || []).length} flagged)">
      ${openFindingsN > 0 ? '<span class="r-dot amber" title="' + openFindingsN + ' open item(s) to review"></span>' : ((D.findings || []).length ? '<span class="r-dot" title="All flagged items decided"></span>' : '')}
      <span class="r-ic">⚑</span><span class="r-lbl">Review</span>
    </button>` : ''}
    ${showVisualsBtn ? `<button class="r-btn ${onVisuals ? 'on' : ''}" data-tab="visuals" title="Interactive charts &amp; breakdowns (BI Visuals, Treemap, Bars, What-If Sandbox)">
      <span class="r-ic">◫</span><span class="r-lbl">Visuals</span>
    </button>` : ''}
    ${showLinksBtn ? `<button class="r-btn ${onLinks ? 'on' : ''}" data-tab="entities" title="Matching values across files (${D.summary.linksCount} links)">
      <span class="r-ic">◎</span><span class="r-lbl">Links</span>
    </button>` : ''}
    ${showOutputsBtn ? `<button class="r-btn ${onOutputs ? 'on' : ''}" id="btnExport" title="Saved outputs/ drafts &amp; Action Pack (emails, tickets, clean CSV patches, receipts)">
      ${resN || savedOutputs.length ? '<span class="r-dot" title="' + (resN ? (resN + ' decided') : (savedOutputs.length + ' saved output(s)')) + '"></span>' : ''}
      <span class="r-ic">✓</span><span class="r-lbl">Outputs</span>
    </button>` : ''}
    <div class="r-sep"></div>
    <button class="r-btn ${stage === 'ready' && chatOpen ? 'on' : ''}" id="btnToggleChat" title="${liveConnected ? ('Toggle Chat (' + h(liveState.selected.model) + ')') : 'Toggle left chat pane'}">
      ${liveConnected ? '<span class="r-dot" title="Connected: ' + h(liveState.selected.model) + '"></span>' : ''}
      <span class="r-ic">💬</span><span class="r-lbl">Chat</span>
    </button>
    <div class="spacer"></div>
    ${INITIAL.liveToken ? '<button class="r-btn" id="btnRescanDrop" title="Re-scan drop-files-here/ and granted sources"><span class="r-ic">↻</span><span class="r-lbl">Re-scan</span></button>' : ''}
    <button class="r-btn ${showDisplayPop ? 'on' : ''}" id="btnDisplay" title="Settings: theme, text size, files &amp; workspace options" aria-expanded="${showDisplayPop}">
      <span class="r-ic">⚙</span><span class="r-lbl">Settings</span>
    </button>
    ${showDisplayPop ? `
      <div class="r-pop ${showTeamAccess ? 'wide-pop' : ''}" role="dialog" aria-label="Settings">
        ${currentUser && currentUser.authMode !== 'local-token' ? '<div class="pop-row"><span class="tiny muted">Signed in</span><span class="pill p-sage">' + h(currentUser.displayName) + ' (' + h(currentUser.role) + ')</span></div>' : ''}
        ${INITIAL.liveToken
          ? (isLocalOwnerSession() ? '<div class="pop-row"><span class="tiny muted">Inputs</span><button class="icon-btn" id="btnOpenDropDir">Open drop-files-here/</button></div>' : '')
          : '<div class="pop-row"><span class="tiny muted">Add files</span><button class="icon-btn" id="btnImportFiles">Choose Files…</button></div>'}
        ${INITIAL.liveToken && !isNonAdminMember() ? '<div class="pop-row"><span class="tiny muted">AI model</span><button class="icon-btn" id="btnSettingsLlm">Model &amp; Proxy…</button></div>' : ''}
        ${INITIAL.liveToken && isLocalOwnerSession() ? '<div class="pop-row"><span class="tiny muted">Outputs</span><button class="icon-btn" id="btnOpenOutputsDir">Open outputs/ (' + savedOutputs.length + ')</button></div>' : ''}
        ${INITIAL.liveToken && !isNonAdminMember() ? `
          <div class="pop-row"><span class="tiny muted">Team access</span><button class="icon-btn ${showTeamAccess ? 'on' : ''}" id="btnToggleTeamAccess" aria-expanded="${showTeamAccess}">${showTeamAccess ? 'Hide invites ▴' : 'Invite / Manage ▾'}</button></div>
          ${showTeamAccess ? `
            <div class="team-box" id="teamAccessPanel">
              <div class="tiny muted">Create named invite links (SHA-256 hashed at rest; separate chat &amp; Home per person).</div>
              <form id="teamAddUserForm" class="row" style="gap:.3rem">
                <input class="ai-in" id="teamAddNameIn" placeholder="Name (e.g. Budget Lead)" maxlength="80" style="flex:1;min-width:0" aria-label="Teammate display name">
                <select class="ai-sel" id="teamAddRoleSel" aria-label="Teammate role" style="max-width:5.4rem">
                  <option value="member">Member</option>
                  <option value="admin">Admin</option>
                </select>
                <button type="submit" class="btn primary" id="btnTeamAddUser">Invite</button>
              </form>
              ${lastCreatedInvite ? `
                <div class="team-invite-card" id="teamInviteCard">
                  <div class="tiny"><strong>${h(lastCreatedInvite.user.displayName)}</strong> (${h(lastCreatedInvite.user.role)}) — 1-time invite link:</div>
                  <input class="ai-in mono" id="teamInviteLinkOut" readonly value="${h(lastCreatedInvite.link)}" aria-label="One-time invite link">
                  <div class="row" style="gap:.35rem">
                    <button type="button" class="btn primary" id="btnCopyTeamInvite">Copy Link</button>
                    <button type="button" class="btn" id="btnDismissTeamInvite">Done</button>
                  </div>
                  <div class="tiny muted">Shown once — stored SHA-256 hashed on host only.</div>
                </div>
              ` : ''}
              <div id="teamUsersListWrap">
                ${teamUsersLoading ? '<div class="tiny muted">Loading team members…</div>' : (() => {
                  const active = (teamUsersList || []).filter(u => u.active !== false);
                  if (!active.length) return '<div class="tiny muted">No active invites yet. Only this local host owner has access.</div>';
                  return active.map(u => '<div class="team-user-row"><span class="tiny" style="flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="' + h(u.id) + '">' + h(u.displayName) + '</span><span class="pill ' + (u.role === 'admin' ? 'p-sage' : 'p-slate') + '">' + h(u.role) + '</span><button type="button" class="icon-btn" data-revoke-team-user="' + h(u.id) + '" title="Immediately revoke access for ' + h(u.displayName) + '">Revoke</button></div>').join('');
                })()}
              </div>
            </div>
          ` : ''}
        ` : ''}
        ${INITIAL.liveToken && !isNonAdminMember() ? '<div class="pop-row" style="flex-direction:column;align-items:stretch;gap:.35rem"><span class="tiny muted">Public site snapshot (HTTPS)</span><div class="row" style="gap:.3rem"><input class="ai-in mono" id="publicUrlIn" style="flex:1;min-width:0" placeholder="company.com/team"><button class="icon-btn" id="btnFetchPublicUrl">Fetch</button></div></div>' : ''}
        <div class="pop-row"><span class="tiny muted">Sidebar tools</span><button class="icon-btn" id="btnToggleAllRailTools">${showAllRailTools ? 'Auto (calm)' : 'Show all tools'}</button></div>
        ${isCustomImport ? '<div class="pop-row"><span class="tiny muted">Reset</span><button class="icon-btn" id="btnResetDemo">' + (INITIAL.isDemo !== false ? 'Load Demo' : 'Reload Workspace') + '</button></div>' : ''}
        <div class="pop-row"><span class="tiny muted">Theme</span><button class="icon-btn" id="themeBtn">${dark ? 'Light mode' : 'Dark mode'}</button></div>
        <div class="pop-row"><span class="tiny muted">Text size (${scale}%)</span><div class="row"><button class="icon-btn" id="scaleDown">A−</button><button class="icon-btn" id="scaleUp">A+</button></div></div>
        ${!INITIAL.liveToken ? '<div class="pop-row"><span class="tiny muted" title="Copies a sanitized schema &amp; plain-code totals brief (emails masked, 0 raw rows) for any external AI chat.">AI brief</span><button class="icon-btn" id="btnCopyOfflineBrief">Copy Context Brief</button></div>' : ''}
        <div class="pop-row"><span class="tiny muted">Run offline</span><button class="icon-btn" id="btnDlPortable">Save .html copy</button></div>
        ${INITIAL.liveToken && Array.isArray(INITIAL.rolePacks) && INITIAL.rolePacks.length ? '<div class="pop-row"><span class="tiny muted">Role sample</span><select class="ai-sel" id="settingsRolePackSel" data-role-pack-sel="1" style="max-width:9.5rem" aria-label="Load synthetic role sample"><option value="">My workspace</option>' + INITIAL.rolePacks.map(p => '<option value="' + h(p.id) + '"' + (INITIAL.activeRolePack === p.id ? ' selected' : '') + '>' + h(p.label) + '</option>').join('') + '</select></div>' : ''}
        <div class="pop-row"><span class="tiny muted">Start over</span><button class="icon-btn" id="btnReplayLanding">Import screen</button></div>
        <div class="pop-row"><span class="tiny muted" title="Clears browser UI preferences (Home layout, pins, lens overrides, split width) and chat history to preview the clean first-run experience. Keeps your source files, outputs/, and saved proxy/model key intact.">Fresh start</span><button class="icon-btn" id="btnResetLocalUi">Reset UI &amp; chat</button></div>
      </div>
    ` : ''}
  `;
}

function renderNavBar() {
  const bar = document.getElementById('chromeBar');
  if (stage !== 'ready') { bar.hidden = true; return; }
  bar.hidden = false;

  const st = cur();
  const canBack = hIdx > 0;
  const canUp = st.screen !== 'root' || st.tab === 'files' || st.tab === 'entities' || st.tab === 'focus' || st.tab === 'visuals';
  const fm = focusMeta(activeFocus);
  const isHomeTab = st.screen === 'root' && st.tab === 'home';
  const crumbs = [
    { label: 'Home', act: 'home-dash', cur: isHomeTab && !folderFilter && !formatFilter, title: 'Home · Source: ' + D.rootName }
  ];

  if (st.screen === 'root' && st.tab === 'focus') {
    crumbs.push({ label: fm.label, act: 'focus-root', cur: !folderFilter && !formatFilter });
  }
  if (st.screen === 'root' && st.tab === 'visuals') crumbs.push({ label: 'Visuals', act: null, cur: true });
  else if (st.screen === 'root' && st.tab === 'files') crumbs.push({ label: 'Files', act: null, cur: true });
  else if (st.screen === 'root' && st.tab === 'entities') crumbs.push({ label: 'Links', act: null, cur: true });
  else if (st.screen === 'root' && folderFilter) crumbs.push({ label: folderFilter + '/', act: null, cur: true });
  else if (st.screen === 'root' && formatFilter) crumbs.push({ label: formatFilter, act: null, cur: true });
  else if (st.screen === 'finding') {
    const fn = D.findings.find(x => x.id === st.id);
    crumbs.push({ label: fn ? fn.entityKey : 'Finding', act: null, cur: true });
  } else if (st.screen === 'file') {
    const fl = D.files.find(x => x.id === st.id);
    crumbs.push({ label: fl ? fl.rel : 'File', act: null, cur: true });
  } else if (st.screen === 'entity') {
    const en = D.entities.find(x => x.id === st.id);
    crumbs.push({ label: en ? en.key : 'Match', act: null, cur: true });
  } else if (st.screen === 'edge') {
    const eg = D.edges.find(x => x.id === st.id);
    crumbs.push({ label: eg ? (eg.fromField + ' ↔ ' + eg.toField) : 'Link Thread', act: null, cur: true });
  } else if (st.screen === 'export') {
    crumbs.push({ label: 'Outputs', act: null, cur: true });
  }

  const onFocusRoot = st.screen === 'root' && st.tab === 'focus';

  bar.innerHTML = `
    <div class="chrome-in">
      <div class="nav-grp" role="group" aria-label="Navigation">
        <button class="nav-ic" id="btnBack" title="Back (Alt+Left)" ${canBack ? '' : 'disabled'}>←</button>
        <button class="nav-ic" id="btnUp" title="Up one level (Alt+Up)" ${canUp ? '' : 'disabled'}>↑</button>
      </div>
      <nav class="crumbs" aria-label="Breadcrumb">
        ${crumbs.map((c, i) => (i ? '<span class="sep">›</span>' : '') + (c.cur
          ? '<span class="crumb cur"' + (c.title ? (' title="' + h(c.title) + '"') : '') + '>' + h(c.label) + '</span>'
          : '<button class="crumb" data-crumb="' + h(c.act) + '"' + (c.title ? (' title="' + h(c.title) + '"') : '') + '>' + h(c.label) + '</button>')).join('')}
      </nav>
      <div class="spacer"></div>
      ${onFocusRoot ? `
        <div class="seg" role="tablist" aria-label="Layout">
          <button class="${focusViewMode === 'cards' ? 'on' : ''}" data-focus-mode="cards">Cards</button>
          <button class="${focusViewMode === 'table' ? 'on' : ''}" data-focus-mode="table">Table</button>
          <button class="${focusViewMode === 'treemap' ? 'on' : ''}" data-focus-mode="treemap">Treemap</button>
        </div>
      ` : ''}
    </div>
  `;
}

/* ==================== Hover X-Ray & Dynamic SVG Wires ==================== */
function visibleFiles() {
  let list = D.files;
  if (folderFilter) list = list.filter(f => f.folder === folderFilter);
  if (formatFilter) list = list.filter(f => f.format === formatFilter);
  if (dimFilter === 'person' || dimFilter === 'asset' || dimFilter === 'cost_center' || dimFilter === 'value_overlap') {
    list = list.filter(f => Boolean(f.joinFields && f.joinFields[dimFilter]));
  } else if (dimFilter === 'conflicts') {
    const ids = new Set(D.findings.filter(x => x.severity !== 'exception').flatMap(x => x.fileIds));
    list = list.filter(f => ids.has(f.id));
  }
  return list;
}

function visibleFindings() {
  const vf = new Set(visibleFiles().map(f => f.id));
  let list = D.findings.filter(fn => fn.fileIds.some(id => vf.has(id)));
  if (dimFilter === 'conflicts') list = list.filter(fn => fn.severity !== 'exception');
  else if (dimFilter === 'asset') list = list.filter(fn => fn.dimension === 'asset');
  else if (dimFilter === 'person') list = list.filter(fn => fn.dimension === 'person');
  return list;
}

function visibleEdges() {
  const vf = new Set(visibleFiles().map(f => f.id));
  let list = D.edges.filter(e => vf.has(e.fromId) && vf.has(e.toId));
  if (dimFilter === 'person' || dimFilter === 'asset' || dimFilter === 'cost_center' || dimFilter === 'value_overlap') {
    list = list.filter(e => e.dimension === dimFilter);
  }
  return list;
}

function connectedForHover() {
  if (!hoverTarget) return null;
  const fIds = new Set(), foldSet = new Set(), findIds = new Set(), edgeIds = new Set();
  let hint = '';

  if (hoverTarget.type === 'folder') {
    foldSet.add(hoverTarget.id);
    const fls = D.files.filter(f => f.folder === hoverTarget.id);
    fls.forEach(f => fIds.add(f.id));
    D.edges.forEach(e => { if (fIds.has(e.fromId) || fIds.has(e.toId)) { edgeIds.add(e.id); fIds.add(e.fromId); fIds.add(e.toId); } });
    D.findings.forEach(fn => { if (fn.fileIds.some(id => fls.some(f => f.id === id))) findIds.add(fn.id); });
    hint = '<strong>' + h(hoverTarget.id) + '/</strong> → ' + fls.length + ' file(s), ' + findIds.size + ' linked finding(s)';
  } else if (hoverTarget.type === 'file') {
    const file = D.files.find(f => f.id === hoverTarget.id);
    if (file) {
      fIds.add(file.id); foldSet.add(file.folder);
      const peers = [];
      D.edges.forEach(e => {
        if (e.fromId === file.id || e.toId === file.id) {
          edgeIds.add(e.id);
          const pid = e.fromId === file.id ? e.toId : e.fromId;
          fIds.add(pid);
          const pf = D.files.find(x => x.id === pid);
          if (pf) foldSet.add(pf.folder);
          peers.push(e.fromId === file.id ? (e.fromField + ' ↔ ' + e.toField) : (e.toField + ' ↔ ' + e.fromField));
        }
      });
      D.findings.forEach(fn => { if (fn.fileIds.includes(file.id)) findIds.add(fn.id); });
      hint = '<strong>' + h(file.rel) + '</strong> (' + h(file.format) + ') · ' + edgeIds.size + ' cross-format links' + (peers.length ? ' · ' + h(peers.slice(0, 2).join(', ')) : '');
    }
  } else if (hoverTarget.type === 'finding') {
    const fn = D.findings.find(x => x.id === hoverTarget.id);
    if (fn) {
      findIds.add(fn.id);
      fn.fileIds.forEach(fid => {
        fIds.add(fid);
        const fl = D.files.find(x => x.id === fid);
        if (fl) foldSet.add(fl.folder);
      });
      hint = '<strong>' + h(fn.entityKey) + '</strong> stitched across <strong>' + h(fn.formats.join(' + ')) + '</strong> (' + fn.sources.length + ' records)';
    }
  }
  return { fIds, foldSet, findIds, edgeIds, hint };
}

function drawWires() {
  const wrap = document.getElementById('mapCanvas');
  const svg = document.getElementById('wireSvg');
  if (!wrap || !svg) return;
  const wr = wrap.getBoundingClientRect();
  if (!wr.width || !wr.height) return;
  svg.setAttribute('viewBox', '0 0 ' + Math.round(wr.width) + ' ' + Math.round(wr.height));

  const conn = connectedForHover();
  const pos = (sel, side) => {
    const el = wrap.querySelector(sel);
    if (!el) return null;
    const r = el.getBoundingClientRect();
    return { x: side === 'right' ? (r.right - wr.left) : (r.left - wr.left), y: (r.top - wr.top) + r.height / 2 };
  };
  const paths = [];
  const curve = (p1, p2, stroke, width, opacity, dash) => {
    const dx = Math.max(24, Math.abs(p2.x - p1.x) * 0.48);
    const d = 'M ' + p1.x.toFixed(1) + ' ' + p1.y.toFixed(1) + ' C ' + (p1.x + dx).toFixed(1) + ' ' + p1.y.toFixed(1) + ', ' + (p2.x - dx).toFixed(1) + ' ' + p2.y.toFixed(1) + ', ' + p2.x.toFixed(1) + ' ' + p2.y.toFixed(1);
    return '<path d="' + d + '" stroke="' + stroke + '" stroke-width="' + width + '" stroke-opacity="' + opacity + '"' + (dash ? ' stroke-dasharray="' + dash + '"' : '') + ' />';
  };

  for (const fl of visibleFiles()) {
    const p1 = pos('[data-folder-node="' + CSS.escape(fl.folder) + '"]', 'right');
    const p2 = pos('[data-file-node="' + CSS.escape(fl.id) + '"]', 'left');
    if (!p1 || !p2) continue;
    const hot = conn && conn.foldSet.has(fl.folder) && conn.fIds.has(fl.id);
    const dim = conn && !hot;
    paths.push(curve(p1, p2, hot ? 'var(--sage)' : 'var(--muted)', hot ? 2.2 : 1.2, dim ? 0.08 : (hot ? 0.85 : 0.28), ''));
  }

  for (const fn of visibleFindings()) {
    const p2 = pos('[data-finding-node="' + CSS.escape(fn.id) + '"]', 'left');
    if (!p2) continue;
    const col = fn.severity === 'exception' ? 'var(--sage)' : fn.severity === 'drift' ? 'var(--danger)' : 'var(--amber)';
    const dash = fn.severity === 'exception' ? '4 4' : '';
    for (const fid of fn.fileIds) {
      const p1 = pos('[data-file-node="' + CSS.escape(fid) + '"]', 'right');
      if (!p1) continue;
      const hot = conn && conn.findIds.has(fn.id) && conn.fIds.has(fid);
      const dim = conn && !hot;
      paths.push(curve(p1, p2, col, hot ? 2.4 : 1.35, dim ? 0.07 : (hot ? 0.92 : 0.42), dash));
    }
  }
  svg.innerHTML = paths.join('');
}

function applyHoverStyles() {
  const conn = connectedForHover();
  const hint = document.getElementById('xrayHint');
  if (hint) hint.innerHTML = conn && conn.hint ? conn.hint : 'Hover any block, folder, or finding to X-ray threads · <strong>Click to peel open</strong>';

  document.querySelectorAll('[data-folder-node]').forEach(el => {
    const id = el.dataset.folderNode;
    el.classList.toggle('dim', Boolean(conn && !conn.foldSet.has(id)));
    el.classList.toggle('lit', Boolean(conn && conn.foldSet.has(id)));
  });
  document.querySelectorAll('[data-file-node]').forEach(el => {
    const id = el.dataset.fileNode;
    el.classList.toggle('dim', Boolean(conn && !conn.fIds.has(id)));
    el.classList.toggle('lit', Boolean(conn && conn.fIds.has(id)));
  });
  document.querySelectorAll('[data-finding-node]').forEach(el => {
    const id = el.dataset.findingNode;
    const fn = D.findings.find(x => x.id === id);
    el.classList.toggle('dim', Boolean(conn && !conn.findIds.has(id)));
    el.classList.toggle('lit', Boolean(conn && conn.findIds.has(id) && fn && fn.severity === 'exception'));
    el.classList.toggle('lit-amber', Boolean(conn && conn.findIds.has(id) && fn && fn.severity === 'conflict'));
    el.classList.toggle('lit-danger', Boolean(conn && conn.findIds.has(id) && fn && fn.severity === 'drift'));
  });
  document.querySelectorAll('[data-edge-pill]').forEach(el => {
    el.classList.toggle('dim', Boolean(conn && conn.edgeIds.size && !conn.edgeIds.has(el.dataset.edgePill)));
  });
  drawWires();
}

/* ==================== First-Launch Connect LLM Highlight Card ==================== */
function renderConnectLlmCard() {
  if (!INITIAL.liveToken) return '';
  const liveConnected = Boolean(liveState.selected && liveState.selected.provider && liveState.selected.provider !== 'offline');
  if (!liveConnected && dismissLaunchLlm && !showLaunchLlmForm) return '';

  const formHtml = showLaunchLlmForm ? `
    <div style="margin-top:.6rem">
      ${renderSearchableModelPicker('land')}
      <div class="llm-grid">
        <div>
          <label for="launchProxyUrlIn">Proxy URL</label>
          <input class="ai-in mono" id="launchProxyUrlIn" value="${h(liveState.proxyUrl)}" placeholder="proxy-host.internal/v1">
        </div>
        <div>
          <label for="launchProxyKeyIn">Proxy Key ${liveState.proxyKeyMasked ? '<span class="pill p-sage">Saved ' + h(liveState.proxyKeyMasked) + '</span>' : ''}</label>
          <input class="ai-in mono" id="launchProxyKeyIn" type="password" placeholder="Paste key (machine-local)">
        </div>
      </div>
      <div class="row" style="margin-top:.55rem">
        <button class="btn primary" id="btnSaveLaunchProxy">Save &amp; Load Models</button>
        <button class="btn" id="btnRefreshModels">Refresh</button>
      </div>
    </div>
  ` : '';

  const totalModels = countDiscoveredModels();
  if (liveConnected || totalModels > 0) {
    return `
      <section class="llm-banner ${liveConnected ? 'ready' : ''}">
        <div class="row">
          <span class="pill ${liveConnected ? 'p-sage' : 'p-sky'}">${liveConnected ? '✓ Default LLM' : (totalModels + ' Models Ready')}</span>
          <select class="ai-sel" data-model-sel="1" style="max-width:15rem" aria-label="Select default AI model">${buildModelOptionsHtml('')}</select>
          <span class="tip-i" tabindex="0" title="Your chosen model saves automatically in ~/.common-ground/local/compute.json and sticks between sessions.">?</span>
          <div class="spacer"></div>
          <button class="btn" id="btnToggleLaunchLlm">${showLaunchLlmForm ? 'Hide' : 'Search / Proxy'}</button>
        </div>
        ${formHtml}
      </section>
    `;
  }

  return `
    <section class="llm-banner">
      <div class="row">
        <div style="min-width:12rem;flex:1">
          <h3>Connect your LLM to ask across all files <span class="pill p-muted" style="margin-left:.25rem">Optional</span><span class="tip-i" tabindex="0" title="Plain-code mapping and math already run with 0 AI calls. Add your proxy URL and key once (or start local Ollama) to query everything together.">?</span></h3>
        </div>
        <div class="row">
          <button class="btn primary" id="btnToggleLaunchLlm">${showLaunchLlmForm ? 'Hide' : 'Connect →'}</button>
          <button class="btn" id="btnDismissLaunchLlm">Plain Code</button>
        </div>
      </div>
      ${formHtml}
    </section>
  `;
}

/* ==================== Render Landing, Scan, Map, Tables & Drill-Downs ==================== */
function renderAuthGate(errMsg) {
  return `
    <section class="landing" id="cgAuthGate">
      <div class="drop-card">
        <span class="pill p-sage">Common Ground · Session Gate</span>
        <h1>Unlock Common Ground</h1>
        <p class="muted">Paste your session or personal invite token (or open your tokenized link) to unlock your private workspace session.</p>
        <form class="path-form" id="cgUnlockForm" style="max-width:32rem;margin:.85rem auto 0">
          <input class="path-in mono" id="cgTokenInput" type="password" aria-label="Session or personal invite token" placeholder="Paste session or personal invite token…" autocomplete="off">
          <button class="btn primary" id="btnUnlockSession" type="submit">Unlock →</button>
        </form>
        ${errMsg ? '<div class="tiny" role="alert" style="color:var(--danger);margin-top:.55rem">' + h(errMsg) + '</div>' : ''}
        <div class="tiny muted" style="margin-top:.85rem">This gate prevents unauthorized processes or cross-site requests from reading workspace files or your private session.</div>
      </div>
    </section>
  `;
}

function submitAuthToken(rawTok) {
  const tok = String(rawTok || '').trim();
  if (!tok) return;
  fetch('/api/auth/session', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-cg-token': tok },
    body: '{}'
  }).then(r => {
    if (!r.ok) throw new Error('Invalid or revoked token — check your invite link or ask your workspace admin.');
    window.location.reload();
  }).catch(err => {
    const app = document.getElementById('app');
    if (app) app.innerHTML = renderAuthGate(err.message || 'Unlock failed');
    setTimeout(() => { const el = document.getElementById('cgTokenInput'); if (el) el.focus(); }, 20);
  });
}

function isExternalModelSelected() {
  if (!INITIAL.liveToken) return false;
  const sel = liveState && liveState.selected;
  if (!sel || !sel.provider || sel.provider === 'offline') return false;
  if (sel.provider === 'ollama' || sel.provider === 'lmstudio') return false;
  if (sel.provider === 'proxy') {
    const pu = String(liveState.proxyUrl || '').trim();
    const sep = ':' + String.fromCharCode(47, 47);
    const idx = pu.indexOf(sep);
    const hostPart = (idx >= 0 ? pu.slice(idx + 3) : pu).split('/')[0].toLowerCase();
    return !/^(127\.0\.0\.1|localhost|\[::1\])(?::\d+)?$/.test(hostPart);
  }
  return true;
}

function renderSourceStatusBanner() {
  const statuses = Array.isArray(D.sourceStatuses) ? D.sourceStatuses : (Array.isArray(INITIAL.sourceStatuses) ? INITIAL.sourceStatuses : []);
  const offline = statuses.filter(s => s && s.online === false);
  const skipped = D.skippedFiles || INITIAL.skippedFiles || [];
  const cloudStubs = skipped.filter(sk => sk && sk.reason === 'cloud-placeholder');
  if (!offline.length && !cloudStubs.length) return '';
  const blocks = [];
  for (const s of offline) {
    const isIntegrity = s.code === 'E_CONNECTOR_HASH_MISMATCH';
    blocks.push(
      '<div class="panel" data-source-offline="' + h(s.id) + '" style="padding:.52rem .75rem;margin-bottom:.65rem;border-color:rgba(216,162,74,.45)">' +
        '<div class="row" style="gap:.45rem">' +
          '<span class="pill p-amber">' + (isIntegrity ? '⚠ Integrity error' : '⚠ Source offline') + '</span>' +
          '<strong>' + h(s.label) + '</strong>' +
          '<span class="tiny muted">' + h(s.hint || 'Reconnect the network share or synced folder, then click Re-scan.') + '</span>' +
          '<div class="spacer"></div>' +
          (INITIAL.liveToken ? '<button class="icon-btn" id="btnRescanDrop">↻ Re-scan</button>' : '') +
        '</div>' +
      '</div>'
    );
  }
  if (cloudStubs.length) {
    blocks.push(
      '<div class="panel" data-cloud-placeholders="' + cloudStubs.length + '" style="padding:.52rem .75rem;margin-bottom:.65rem;border-color:rgba(216,162,74,.38)">' +
        '<div class="row" style="gap:.45rem">' +
          '<span class="pill p-amber">☁ ' + cloudStubs.length + ' cloud-only file' + (cloudStubs.length === 1 ? '' : 's') + ' skipped</span>' +
          '<span class="tiny muted">Skipped to avoid triggering surprise cloud downloads — right-click the synced folder and choose <strong>Always Keep on This Device</strong>, then click Re-scan.</span>' +
        '</div>' +
      '</div>'
    );
  }
  return blocks.join('');
}

function renderFilesFolderConnectorPanel() {
  if (!INITIAL.liveToken) return '';
  const isAdmin = !isNonAdminMember();
  const statuses = Array.isArray(D.sourceStatuses) ? D.sourceStatuses : (Array.isArray(INITIAL.sourceStatuses) ? INITIAL.sourceStatuses : []);
  const mountLabel = s => s && s.kind === 'snapshot-bundle'
    ? 'Snapshot Bundle'
    : (s && s.mountType === 'smb-volume' ? 'SMB / Volume' : (s && s.mountType === 'cloud-sync' ? 'Synced Folder' : (s && s.kind && s.kind !== 'local-folder' ? s.kind : 'Local Folder')));
  const existingRows = statuses.length
    ? '<div style="display:flex;flex-direction:column;gap:.3rem;margin-bottom:.6rem">' + statuses.map(s => {
        const isIntegrity = s && s.code === 'E_CONNECTOR_HASH_MISMATCH';
        const pillCls = s.online ? 'p-sage' : 'p-amber';
        const pillTxt = s.online ? 'online' : (isIntegrity ? 'integrity error' : 'offline');
        const bundleMeta = (s.kind === 'snapshot-bundle' && (s.provider || s.capturedAt))
          ? '<span class="tiny muted">' + h([s.provider, s.capturedAt].filter(Boolean).join(' · ')) + '</span>'
          : '';
        return '<div class="row" style="padding:.28rem .45rem;border:1px solid var(--border);border-radius:8px;background:var(--surface);flex-wrap:wrap">' +
          '<span class="pill ' + pillCls + '">' + pillTxt + '</span>' +
          '<strong class="tiny">' + h(s.label) + '</strong>' +
          '<span class="pill p-muted">' + h(mountLabel(s)) + '</span>' +
          '<span class="pill p-muted">read-only</span>' +
          bundleMeta +
          (!s.online && s.hint ? '<span class="tiny muted">' + h(s.hint) + '</span>' : '') +
          '<div class="spacer"></div>' +
          (isAdmin ? '<button class="calm-link" data-revoke-source="' + h(s.id) + '" title="Remove this read-only source pointer from this device">Remove</button>' : '') +
        '</div>';
      }).join('') + '</div>'
    : '<div class="tiny muted" style="margin-bottom:.55rem">No external folders or mounted shares granted yet (currently reading <span class="mono">drop-files-here/</span>).</div>';
  const addForm = isAdmin
    ? '<div class="row" style="gap:.4rem;flex-wrap:wrap">' +
        '<select class="ai-sel" id="grantConnectorKindSel" aria-label="Connector type" style="min-width:11rem">' +
          '<option value="local-folder">Folder / Share</option>' +
          '<option value="snapshot-bundle">Snapshot Bundle (.json)</option>' +
        '</select>' +
        '<input class="ai-in mono" id="grantFolderPathIn" style="flex:2;min-width:15rem" placeholder="/Volumes/TeamShare/pilot  or  ~/Library/CloudStorage/OneDrive-Org/Pilot">' +
        '<input class="ai-in" id="grantFolderLabelIn" style="flex:1;min-width:9rem" placeholder="Label (optional)">' +
        '<button class="btn primary" id="btnGrantFolderSubmit">Connect Read-Only</button>' +
      '</div>' +
      '<div class="tiny muted" style="margin-top:.4rem">SMB auth is handled by macOS Finder (<strong>Cmd+K</strong>) or Windows Explorer. For OneDrive/SharePoint synced folders, choose <strong>Always Keep on This Device</strong>. Snapshot bundles (<span class="mono">cg-connector-snapshot.v1</span>) are verified with SHA-256 on every read. Paths stay strictly machine-local.</div>'
    : '<div class="tiny muted">Read-only sources are managed by your workspace admin.</div>';
  return '<div class="panel" id="filesFolderPanel" style="padding:.68rem .8rem;margin-bottom:.75rem">' +
    '<div class="row" style="margin-bottom:.42rem">' +
      '<strong class="tiny">Read-Only Folders, Mounted SMB Shares, Cloud Sync &amp; Snapshot Bundles</strong>' +
      '<span class="pill p-muted">cg-connector.v1</span>' +
    '</div>' +
    existingRows +
    addForm +
  '</div>';
}

function renderPublicUrlIntakeRow(inputId, compact) {
  const tip = 'Fetches one public static HTTPS page on port 443 (SSRF & DNS-pinning guarded, 2 MB / 5s cap, anonymous) and saves a read-only local snapshot in public-snapshots/. Works best on static docs, wikis, and vendor pages (JS-heavy SPAs may capture as near-empty shells).';
  if (!INITIAL.liveToken) {
    return '<div class="tiny muted" style="margin-top:' + (compact ? '0;margin-bottom:.65rem' : '.55rem') + '">Public HTTPS webpage snapshots require the local launcher (<strong>Start Common Ground</strong>) — this portable HTML stays 100% network-disabled (<span class="mono">connect-src \'none\'</span>).</div>';
  }
  if (compact) {
    return '<div class="panel" style="padding:.55rem .75rem;margin-bottom:.75rem"><div class="row" style="gap:.45rem"><span class="tiny muted" style="white-space:nowrap">🌐 Public HTTPS snapshot</span><span class="tip-i" tabindex="0" title="' + h(tip) + '">?</span><input class="ai-in mono" id="' + h(inputId) + '" data-url-input="1" style="flex:1;min-width:12rem" placeholder="company.com/docs-or-team-page"><button class="btn" data-url-fetch="' + h(inputId) + '">Fetch Snapshot</button></div></div>';
  }
  return '<div style="margin-top:.7rem;padding-top:.7rem;border-top:1px solid var(--border)"><div class="row" style="gap:.4rem;justify-content:center;margin-bottom:.38rem"><span class="tiny muted">Or paste a public HTTPS webpage to snapshot as a read-only source</span><span class="tip-i" tabindex="0" title="' + h(tip) + '">?</span></div><div class="row" style="gap:.4rem;max-width:34rem;margin:0 auto"><input class="ai-in mono" id="' + h(inputId) + '" data-url-input="1" style="flex:1;min-width:0" placeholder="company.com/docs-or-team-page"><button class="btn" data-url-fetch="' + h(inputId) + '">Fetch Snapshot</button></div></div>';
}

function renderLanding() {
  const s = DEMO_MODEL.summary;
  const isDemoInitial = INITIAL.isDemo !== false;
  const isLive = Boolean(INITIAL.liveToken);
  const extModel = isExternalModelSelected();
  const selProv = (liveState && liveState.selected && liveState.selected.provider) || 'offline';
  const liveConnected = Boolean(isLive && liveState.selected && liveState.selected.provider && liveState.selected.provider !== 'offline');
  const topBadgeCls = !isLive ? 'p-sage' : (extModel ? 'p-amber' : 'p-sage');
  const topBadgeText = !isLive
    ? 'Offline · Zero Uploads'
    : (extModel ? ('External Model: ' + selProv + ' · Read-Only Files') : 'Local · Read-Only');
  const topBadgeTip = !isLive
    ? "Runs 100% offline in your browser (CSP: connect-src 'none'). Zero data leaves your device."
    : (extModel
      ? ('Source files stay read-only locally. Schema-only suggestions and active Chat excerpts (file directory + up to 12 files\' matched/sample rows) are sent to ' + selProv + '.')
      : 'Runs strictly on 127.0.0.1 with local plain-code or local model execution. Source files stay read-only.');
  const llmLinkLabel = liveConnected
    ? ('✓ Model: ' + liveState.selected.model)
    : (countDiscoveredModels() > 0 ? ('⚡ Choose LLM (' + countDiscoveredModels() + ' ready)') : '⚡ Connect LLM (optional)');
  return `
    <section class="landing">
      <div class="drop-card">
        <span class="pill ${topBadgeCls}" title="${h(topBadgeTip)}">${h(topBadgeText)}</span>
        <h1>Common Ground</h1>
        <p>${isLive
          ? 'Read the whole packet first — spreadsheets, bulletins, emails, and notes — in <strong>drop-files-here/</strong> without skimming past buried details.'
          : 'Read the whole packet locally — drop spreadsheets, bulletins, emails, and notes — or explore the built-in sample workspace.'}</p>
        <div class="drop-zone ${isLive ? 'live-zone' : ''}">
          <div class="tiny muted" title="${isLive ? 'Reads drop-files-here/, any folders you explicitly grant, and public URL snapshots you fetch — always strictly read-only.' : 'Drop any local folder or files — 100% in-browser, zero uploads.'}">${h(isLive ? (isLocalOwnerSession() ? '1. Copy files or folders into drop-files-here/   ·   2. Scan' : 'Workspace files are managed by your admin   ·   Click Scan to refresh or try a Role Sample') : 'Drop files or a folder anywhere on this window')}</div>
          <div class="fmt-caption">CSV, XLSX, PDF, DOCX, PPTX, EML, HTML, JSON, SQL, logs &amp; more</div>
          <div class="drop-actions">
            ${isLive
              ? (isDemoInitial
                ? ((isLocalOwnerSession() ? '<button class="btn primary" id="btnOpenDropDir">Open drop-files-here/</button>' : '') + '<button class="btn" id="btnRescanDrop">↻ Scan</button><button class="calm-link" id="btnRunDemoImport" style="padding:.4rem .5rem">Try ' + s.formats.length + '-format demo</button>')
                : ('<button class="btn primary" id="btnRunDemoImport">Open Workspace (' + s.filesCount + ')</button>' + (isLocalOwnerSession() ? '<button class="btn" id="btnOpenDropDir">Open drop-files-here/</button>' : '') + '<button class="calm-link" id="btnRescanDrop" style="padding:.4rem .5rem">↻ Re-scan</button>'))
              : '<button class="btn primary" id="btnRunDemoImport">Try ' + s.formats.length + '-Format Demo</button><button class="btn" id="btnLandingFiles">Choose Files…</button><button class="calm-link" id="btnDlPortable" style="padding:.4rem .5rem">Save offline copy</button>'}
          </div>
          ${showLandingUrl && !isNonAdminMember() ? renderPublicUrlIntakeRow('landingUrlIn', false) : ''}
        </div>
        <div class="landing-sub-links">
          ${isLive && !isNonAdminMember() ? '<button class="calm-link" id="btnToggleLaunchLlm">' + h(llmLinkLabel) + '</button>' : ''}
          ${!isNonAdminMember() ? '<button class="calm-link" id="btnToggleLandingUrl">' + (showLandingUrl ? 'Hide public URL' : '🌐 Add public HTTPS URL') + '</button>' : ''}
          <button class="calm-link" id="btnLandingDraftCheck">${showLandingDraftCheck ? 'Hide Draft / Reply Check' : '✉ Check a Draft or Reply'}</button>
          ${isLive && Array.isArray(INITIAL.rolePacks) && INITIAL.rolePacks.length ? '<select class="ai-sel" id="rolePackSelect" data-role-pack-sel="1" style="max-width:13.5rem" aria-label="Load synthetic role sample"><option value="">Load Role Sample ▾</option>' + INITIAL.rolePacks.map(p => '<option value="' + h(p.id) + '"' + (INITIAL.activeRolePack === p.id ? ' selected' : '') + '>' + h(p.label) + '</option>').join('') + '</select>' : ''}
        </div>
        ${showLaunchLlmForm && !isNonAdminMember() ? renderConnectLlmCard() : ''}
        <div class="tiny muted" style="margin-top:.65rem" title="${isLive ? (INITIAL.isTeamMode ? 'Shared team workspace managed by your admin; source files stay read-only.' : 'Leave the small terminal window open while working; closing it stops the local server.') : "Best run locally on your machine via Start Common Ground. Runs strictly offline (connect-src 'none')."}">${h(!isLive ? "100% offline (connect-src 'none')" : (INITIAL.isTeamMode ? (extModel ? ('Team workspace · External model (' + selProv + ') · Originals stay read-only') : 'Team workspace · Local execution · Originals stay read-only') : (extModel ? ('127.0.0.1 · External model (' + selProv + ') · Originals stay read-only') : '127.0.0.1 · Local only · Originals stay read-only')))}</div>
      </div>
      ${showLandingDraftCheck ? '<div class="dc-landing-wrap">' + renderDraftCheckCard(true) + '</div>' : ''}
    </section>
  `;
}

function renderScanning() {
  return `
    <section class="landing">
      <div class="scan-card">
        <div class="row">
          <span class="pill p-sage">Deconstructing ${h(D.rootName)}…</span>
          <div class="spacer"></div>
          <span class="tiny mono muted">${D.summary.filesCount} files · ${D.summary.formats.length} architectures</span>
        </div>
        <div class="scan-bar"><div class="scan-fill" id="scanFill" style="width:12%"></div></div>
        <div class="scan-log">
          ${D.files.slice(0, 8).map(fl => '<div class="scan-line"><span class="fmt fmt-' + h(fl.format) + '">' + h(fl.format) + '</span><span class="mono">' + h(fl.rel) + '</span><span class="spacer"></span><span class="tiny">' + fl.recordCount + ' records</span></div>').join('')}
          <div class="scan-line"><span class="pill p-sky">X-Ray</span><span>Inferring ${D.summary.linksCount} cross-format schema threads &amp; ${D.summary.findingsCount} findings…</span></div>
        </div>
      </div>
    </section>
  `;
}

function renderKpis() {
  const s = D.summary;
  const openCount = D.findings.filter(f => {
    if (f.severity === 'exception') return false;
    const ed = effectiveDecision(f);
    return !ed || ed.status !== 'resolved';
  }).length;
  return `
    <section class="kpis">
      <div class="kpi sage">
        <div class="k">Architectures Mapped</div>
        <div class="v">${s.formats.length} formats</div>
        <div class="s">${s.filesCount} files · ${s.foldersCount} folders · ${s.recordsCount} records</div>
      </div>
      <div class="kpi">
        <div class="k">Cross-Format Threads</div>
        <div class="v">${s.linksCount} links</div>
        <div class="s">${s.entitiesCount} unified entities across schemas</div>
      </div>
      <div class="kpi ${openCount ? 'danger' : 'sage'}">
        <div class="k">Findings</div>
        <div class="v">${openCount} open</div>
        <div class="s">${resolvedCount()} resolved · ${s.exceptionsCount} documented exception${s.exceptionsCount === 1 ? '' : 's'}</div>
      </div>
      <div class="kpi amber">
        <div class="k">Recoverable Spend</div>
        <div class="v">${s.costImpact ? h(s.costImpact.monthlyFormatted) + '/mo' : '$0.00/mo'}</div>
        <div class="s">${s.costImpact ? h(s.costImpact.annualizedFormatted) + '/yr · integer cents' : 'No cost variance detected'}</div>
      </div>
    </section>
  `;
}

/* ==================== Cost Center Variance Rollup & Focus Views ==================== */
function findingsForFocus(focusId) {
  const all = D.findings || [];
  if (focusId === 'spend') return all.filter(f => f.kind === 'offboarded_billed' || f.kind === 'ghost_seat' || f.kind === 'duplicate_seat' || f.kind === 'verified_exception');
  if (focusId === 'access') return all.filter(f => f.kind === 'offboarded_billed' || f.kind === 'stale_public_contact' || f.kind === 'unowned_public_service' || f.kind === 'hardware_drift' || f.kind === 'verified_exception');
  if (focusId === 'assets') return all.filter(f => f.kind === 'hardware_drift');
  return all;
}

function buildCostCenterRollup() {
  const map = new Map();
  const sumRowRe = /^(?:grand\s+)?(?:sub-?\s*)?totals?$/i;
  const ensure = cc => {
    const k = String(cc || '').trim().toUpperCase();
    if (!k || sumRowRe.test(k)) return null;
    if (!map.has(k)) {
      map.set(k, {
        costCenter: k, department: '', service: '', owner: '',
        approvedSeats: null, targetCents: null, capCents: null, signThresholdCents: null,
        billedSeats: 0, billedCents: 0, actualCents: 0, hasActual: false,
        targetByCurrency: {}, capByCurrency: {}, billedByCurrency: {}, actualByCurrency: {}, reclaimByCurrency: {},
        reclaimSeats: 0, reclaimCents: 0, sources: new Set()
      });
    }
    return map.get(k);
  };

  let globalSignCents = null;
  for (const fl of D.files) {
    if (fl.format === 'INI') {
      for (const r of fl.records) {
        if (/signed_decision_over_usd/i.test(String(r.fields.key || ''))) {
          const c = parseMoneyClient(r.fields.value);
          if (c !== null) globalSignCents = c;
        }
      }
    }
  }

  if (Array.isArray(D.costCenterRollup) && D.costCenterRollup.length) {
    for (const src of D.costCenterRollup) {
      const row = ensure(src.costCenter);
      if (!row) continue;
      row.department = src.department || '';
      row.service = src.service || '';
      row.owner = src.owner || '';
      row.approvedSeats = src.approvedSeats;
      row.targetCents = src.targetCents;
      row.capCents = src.capCents;
      row.signThresholdCents = src.signThresholdCents;
      row.billedSeats = src.billedSeats || 0;
      row.billedCents = src.billedCents;
      row.actualCents = src.actualCents;
      row.hasActual = Boolean(src.hasActual);
      row.targetByCurrency = src.targetByCurrency && typeof src.targetByCurrency === 'object' ? { ...src.targetByCurrency } : (src.targetCents != null ? { USD: src.targetCents } : {});
      row.capByCurrency = src.capByCurrency && typeof src.capByCurrency === 'object' ? { ...src.capByCurrency } : (src.capCents != null ? { USD: src.capCents } : {});
      row.billedByCurrency = src.billedByCurrency && typeof src.billedByCurrency === 'object' ? { ...src.billedByCurrency } : (src.billedCents ? { USD: src.billedCents } : {});
      row.actualByCurrency = src.actualByCurrency && typeof src.actualByCurrency === 'object' ? { ...src.actualByCurrency } : (src.actualCents ? { USD: src.actualCents } : {});
      for (const fmt of src.formats || []) row.sources.add(fmt);
    }
  } else {
  for (const fl of D.files) {
    const ccField = fl.joinFields && fl.joinFields.cost_center;
    if (!ccField) continue;
    const normMap = new Map((fl.headers || []).map(hd => [hd.toLowerCase().replace(/[^a-z0-9]+/g, '_'), hd]));
    const findH = re => { for (const [nh, orig] of normMap.entries()) if (re.test(nh)) return orig; return null; };
    const deptH = findH(/^(department|dept|division|org_unit)$/);
    const svcH = findH(/^(service|program|system|category)$/);
    const ownH = findH(/(owner_email|finance_lead|approver_email|billing_contact|^owner$)/);
    const apprH = findH(/approved_seats/);
    const targetH = findH(/(q\d_target|target_usd|forecast)/);
    const capH = findH(/(monthly_cap|monthly_budget|^budget$|budget_usd|annual_budget|allocated)/);
    const actualH = findH(/(^actual$|^actuals$|actual_usd|actual_spend|^spend$|^amount$|ytd_actual|total_spend)/);
    const signH = findH(/sign_threshold/);
    const flCurCols = detectCurrencyColsClient(fl.headers, fl.records);
    const flCurPairing = buildCurrencyColPairingClient(fl.headers, flCurCols, fl.records);
    const flRowCursByCol = new Map();
    for (const cc of flCurCols) flRowCursByCol.set(cc, fl.records.map(r => r.fields[cc]));
    const fmtForCol = colH => {
      if (!colH) return null;
      const pi = flCurPairing.get(colH) || { curCol: null, ambiguous: false };
      return analyzeColNumFmtClient(fl.records.map(r => r.fields[colH]), {
        header: colH,
        rowCurrencies: pi.curCol ? flRowCursByCol.get(pi.curCol) : null,
        ...(pi.ambiguous ? { ambiguousCurrencyColumn: true, ambiguousCurrencies: pi.ambiguousCurrencies } : {})
      });
    };
    const targetFmt = fmtForCol(targetH);
    const capFmt = fmtForCol(capH);
    const signFmt = fmtForCol(signH);
    const moneyFmt = fmtForCol(fl.moneyField);
    const actualFmt = fmtForCol(actualH);
    const cellCur = (rec, colH, colFmt) => {
      const pi = flCurPairing.get(colH) || { curCol: null, ambiguous: false };
      const hdrC = detectHeaderCurrencyClient(colH);
      const rawV = rec.fields[colH];
      const cellC = detectCellCurrencyClient(rawV);
      const sibC = pi.curCol ? normalizeCurrencyCodeClient(rec.fields[pi.curCol], { allowUnknown: true }) : null;
      if (cellC) return resolveEffectiveCellCurClient(rawV, cellC, sibC, hdrC);
      if (sibC) return sibC;
      if (hdrC) return hdrC;
      if (colFmt && !colFmt.mixedCurrency && colFmt.currency) return colFmt.currency;
      return (pi.curCol || pi.ambiguous) ? 'UNKNOWN' : 'USD';
    };
    const badColFmt = fmt => Boolean(fmt && (fmt.mixedNumberFormat || fmt.ambiguousNumberFormat || fmt.ambiguousCurrencyColumn));
    for (const r of fl.records) {
      const firstVal = Object.values(r.fields || {}).find(v => String(v ?? '').trim() !== '');
      if (firstVal && sumRowRe.test(String(firstVal).trim())) continue;
      const row = ensure(r.fields[ccField]);
      if (!row) continue;
      row.sources.add(fl.format);
      if (deptH && r.fields[deptH] && !row.department) row.department = r.fields[deptH];
      if (svcH && r.fields[svcH] && !row.service) row.service = r.fields[svcH];
      if (ownH && r.fields[ownH] && !row.owner) row.owner = r.fields[ownH];
      if (apprH && r.fields[apprH] != null && r.fields[apprH] !== '') {
        const n = Number(r.fields[apprH]);
        if (Number.isFinite(n)) row.approvedSeats = n;
      }
      if (targetH && r.fields[targetH] && !badColFmt(targetFmt)) {
        const c = parseMoneyClient(r.fields[targetH], { decimalComma: targetFmt && targetFmt.decimalComma });
        if (c !== null) addCurrencyCentsClient(row.targetByCurrency, cellCur(r, targetH, targetFmt), c);
      }
      if (capH && r.fields[capH] && !badColFmt(capFmt)) {
        const c = parseMoneyClient(r.fields[capH], { decimalComma: capFmt && capFmt.decimalComma });
        if (c !== null) addCurrencyCentsClient(row.capByCurrency, cellCur(r, capH, capFmt), c);
      }
      if (signH && r.fields[signH]) {
        const c = parseMoneyClient(r.fields[signH], { decimalComma: signFmt && signFmt.decimalComma });
        if (c !== null) row.signThresholdCents = c;
      }
      if (fl.role === 'billing') {
        row.billedSeats++;
        const mc = (fl.moneyField && !badColFmt(moneyFmt))
          ? parseMoneyClient(r.fields[fl.moneyField], { decimalComma: moneyFmt && moneyFmt.decimalComma })
          : null;
        if (mc !== null) addCurrencyCentsClient(row.billedByCurrency, cellCur(r, fl.moneyField, moneyFmt), mc);
      } else if (actualH && r.fields[actualH] && !badColFmt(actualFmt)) {
        const ac = parseMoneyClient(r.fields[actualH], { decimalComma: actualFmt && actualFmt.decimalComma });
        if (ac !== null) { addCurrencyCentsClient(row.actualByCurrency, cellCur(r, actualH, actualFmt), ac); row.hasActual = true; }
      }
    }
  }
  }

  for (const fn of D.findings) {
    const hasCost = (fn.costByCurrency && Object.keys(fn.costByCurrency).length) || fn.costCents;
    if (!hasCost) continue;
    const ed = effectiveDecision(fn);
    const willReclaim = !ed || ed.status !== 'resolved' ? true : ed.chosen === 'a';
    if (!willReclaim) continue;
    const srcWithCc = (fn.sources || []).find(s => s.fields && (s.fields['Cost Center'] || s.fields.cost_center));
    if (!srcWithCc) continue;
    const row = ensure(srcWithCc.fields['Cost Center'] || srcWithCc.fields.cost_center);
    if (row) {
      row.reclaimSeats++;
      if (fn.costByCurrency && typeof fn.costByCurrency === 'object') {
        for (const [ck, cv] of Object.entries(fn.costByCurrency)) addCurrencyCentsClient(row.reclaimByCurrency, ck, cv);
      } else if (fn.costCents) {
        addCurrencyCentsClient(row.reclaimByCurrency, fn.costCurrency || 'USD', fn.costCents);
      }
    }
  }

  const singleOrNull = byCur => {
    const ks = Object.keys(byCur || {}).filter(k => byCur[k] !== 0);
    return ks.length === 1 ? byCur[ks[0]] : (ks.length === 0 ? 0 : null);
  };
  return [...map.values()].sort((a, b) => a.costCenter.localeCompare(b.costCenter)).map(r => {
    const threshold = r.signThresholdCents ?? globalSignCents;
    const spendByCur = r.billedSeats > 0 ? { ...r.billedByCurrency } : (r.hasActual ? { ...r.actualByCurrency } : {});
    const budgetByCur = Object.keys(r.capByCurrency).length ? { ...r.capByCurrency } : (Object.keys(r.targetByCurrency).length ? { ...r.targetByCurrency } : null);
    const postByCur = {};
    if (r.billedSeats > 0) {
      const allK = sortCurrencyCodesClient([...Object.keys(spendByCur), ...Object.keys(r.reclaimByCurrency)]);
      for (const k of allK) postByCur[k] = Math.max(0, (spendByCur[k] || 0) - (r.reclaimByCurrency[k] || 0));
    } else if (budgetByCur) {
      const allK = sortCurrencyCodesClient([...Object.keys(budgetByCur), ...Object.keys(spendByCur)]);
      for (const k of allK) postByCur[k] = (budgetByCur[k] || 0) - (spendByCur[k] || 0);
    } else {
      Object.assign(postByCur, spendByCur);
    }
    const spendCents = singleOrNull(spendByCur);
    const budgetCents = budgetByCur ? singleOrNull(budgetByCur) : null;
    const postCents = singleOrNull(postByCur);
    const reclaimCents = singleOrNull(r.reclaimByCurrency);
    const hasReclaim = Object.keys(r.reclaimByCurrency).some(k => r.reclaimByCurrency[k] !== 0);
    const seatDiff = r.approvedSeats !== null ? (r.billedSeats - r.approvedSeats) : null;
    const needsSign = threshold !== null && reclaimCents !== null && reclaimCents >= threshold;
    return {
      ...r,
      spendByCur, budgetByCur, postByCur,
      spendFormatted: formatCurrencyMapClient(spendByCur),
      budgetFormatted: budgetByCur ? formatCurrencyMapClient(budgetByCur) : '',
      postFormatted: formatCurrencyMapClient(postByCur),
      reclaimFormatted: hasReclaim ? formatCurrencyMapClient(r.reclaimByCurrency) : fmtCurrencyCentsClient(0, Object.keys(spendByCur)[0] || 'USD'),
      hasReclaim,
      spendCents, budgetCents, postCents, reclaimCents, seatDiff, threshold, needsSign, formats: [...r.sources]
    };
  });
}

function renderCostCenterTable() {
  const rows = buildCostCenterRollup();
  const hasSeats = rows.some(r => r.billedSeats > 0);
  const hasMoney = rows.some(r => r.hasActual || r.budgetByCur !== null);
  if (!rows.length || (!hasSeats && !hasMoney)) return '';
  const fmtsUsed = [...new Set(rows.flatMap(r => r.formats))].join(', ');
  return `
    <section class="cc-panel">
      <div class="row" style="margin-bottom:.5rem">
        <h3>Cost Center / Department Budget vs. Actuals<span class="tip-i" tabindex="0" title="Plain-code integer-cents rollup stitched across ${h(fmtsUsed || 'tabular')} sources (0 AI math).">?</span></h3>
        <div class="spacer"></div>
        <button class="btn" id="btnDlCcCsv">Download CSV</button>
        ${INITIAL.liveToken ? '<button class="btn" id="btnSaveCcOut">Save to outputs/</button>' : ''}
        ${hasSeats ? '<button class="btn primary" data-jump-kind="export" data-jump-id="email">Draft Vendor Email →</button>' : ''}
      </div>
      <div class="tbl-wrap">
        <table>
          <colgroup><col style="width:14%"><col style="width:18%"><col style="width:12%"><col style="width:14%"><col style="width:14%"><col style="width:14%"><col style="width:14%"></colgroup>
          <thead><tr><th>Cost Center / Dept</th><th>Owner / Service</th><th>${hasSeats ? 'Seats (Act / Appr)' : 'Sources'}</th><th>${hasSeats ? 'Billed / mo' : 'Actual / Spend'}</th><th>${hasSeats ? 'Cap / mo' : 'Budget / Cap'}</th><th>${hasSeats ? 'Post-Reclaim' : 'Remaining'}</th><th>${hasSeats ? 'Reclaimable' : 'Status'}</th></tr></thead>
          <tbody>
            ${rows.map(r => {
              const ent = D.entities.find(e => e.dimension === 'cost_center' && e.normKey === r.costCenter);
              const overBudget = !hasSeats && r.budgetCents !== null && r.spendCents !== null && r.spendCents > r.budgetCents;
              return `
                <tr class="${ent ? 'click-row' : ''}" ${ent ? 'data-open-entity="' + h(ent.id) + '"' : ''}>
                  <td><strong class="mono">${h(r.costCenter)}</strong><div class="tiny muted">${h(r.department || '')}</div></td>
                  <td><div class="mono tiny">${h(r.owner || '—')}</div><div class="tiny muted">${h(r.service || '')}</div></td>
                  <td class="${r.seatDiff > 0 ? 'cc-var-pos' : 'cc-var-ok'}">${hasSeats ? (r.billedSeats + (r.approvedSeats !== null ? (' / ' + r.approvedSeats + (r.seatDiff > 0 ? ' (+' + r.seatDiff + ')' : '')) : '')) : h(r.formats.join(' · '))}</td>
                  <td class="mono">${h(r.spendFormatted)}</td>
                  <td class="mono muted">${r.budgetByCur !== null ? h(r.budgetFormatted) : '—'}</td>
                  <td class="mono ${overBudget ? 'cc-var-pos' : 'cc-var-ok'}">${h(r.postFormatted)}</td>
                  <td>
                    ${hasSeats
                      ? ('<span class="pill ' + (r.hasReclaim ? 'p-amber' : 'p-sage') + '">' + h(r.reclaimFormatted) + '/mo</span>' + (r.needsSign ? '<div class="tiny muted" style="margin-top:.15rem">Sign-off req.</div>' : ''))
                      : ('<span class="pill ' + (overBudget ? 'p-amber' : 'p-sage') + '">' + (overBudget ? 'Over budget' : 'Within cap') + '</span>')}
                  </td>
                </tr>
              `;
            }).join('')}
          </tbody>
        </table>
      </div>
    </section>
  `;
}

function buildUniversalNumericRollup() {
  const rollups = [];
  for (const fl of D.files) {
    if (fl.numericSummary && (fl.numericSummary.cols.length || fl.numericSummary.dupCount > 0)) {
      rollups.push({
        fileId: fl.id, rel: fl.rel, format: fl.format, recordCount: fl.recordCount,
        cols: fl.numericSummary.cols, dupCount: fl.numericSummary.dupCount, dupCol: fl.numericSummary.dupCol,
        excludedSummaryRows: fl.numericSummary.excludedSummaryRows || 0
      });
      continue;
    }
    if (!fl.records || !fl.records.length) continue;
    const cols = [];
    const isDocPseudo = fl.format === 'PDF' || fl.format === 'RTF' || fl.format === 'PPTX' || /^(pdf|rtf|pptx)\./i.test(String(fl.structurePath || ''));
    const fbCurCol = isDocPseudo ? null : detectCurrencyColClient(fl.headers, fl.records);
    const fbRowCurs = fbCurCol ? fl.records.map(r => r.fields[fbCurCol]) : null;
    const fbIsTabular = !isDocPseudo && fl.format !== 'EML' && fl.format !== 'TEXT' && fl.format !== 'LOG' && fl.format !== 'INI' && fl.format !== 'TOML';
    for (const hd of fl.headers || []) {
      if (fbCurCol && hd === fbCurCol) continue;
      const dm = fl.fieldDims && fl.fieldDims[hd];
      if (dm === 'person' || dm === 'asset' || dm === 'cost_center' || dm === 'status') continue;
      const w = splitWordsClient(hd);
      if (CLIENT_FREE_TEXT_COL_RE.test(w)) continue;
      if (isDocPseudo && w !== 'amount') continue;
      const rawAligned = fl.records.map(r => String(r.fields[hd] ?? '').trim());
      let nonEmpty = 0, placeholderCount = 0, blankCount = 0;
      const colVals = [];
      for (let ri = 0; ri < rawAligned.length; ri++) {
        const rv = rawAligned[ri];
        if (!rv) { blankCount++; continue; }
        if (CLIENT_EMPTY_PLACEHOLDER_RE.test(rv)) { placeholderCount++; continue; }
        colVals.push(rv);
        nonEmpty++;
      }
      if (!nonEmpty) continue;
      const numFmt = analyzeColNumFmtClient(rawAligned, { header: hd, rowCurrencies: fbRowCurs });
      let sumCents = 0, cnt = 0, dollarCount = 0;
      for (let ri = 0; ri < colVals.length; ri++) {
        const raw = colVals[ri];
        if (isMoneyEvidenceClient(raw)) dollarCount++;
        const c = parseMoneyClient(raw, { decimalComma: numFmt.decimalComma });
        if (c !== null) { sumCents += c; cnt++; }
      }
      const skippedCount = placeholderCount + blankCount;
      const hasMoneyHeader = CLIENT_MONEY_HDR_RE.test(w) && !CLIENT_NON_MONEY_HDR_RE.test(w);
      const mixedCurMoney = numFmt.mixedCurrency && (hasMoneyHeader || dollarCount >= 2 || dm === 'money');
      const unreadableMoney = fbIsTabular && (hasMoneyHeader || dollarCount >= 2) && (cnt === 0 || cnt < nonEmpty);
      if (!cnt && !mixedCurMoney && !unreadableMoney) continue;
      const parseRatio = cnt / nonEmpty;
      const dollarRatio = cnt ? (dollarCount / cnt) : (dollarCount / nonEmpty);
      const isMoney = mixedCurMoney || (fbIsTabular && hasMoneyHeader && cnt === 0) || (parseRatio >= 0.6 && (dollarRatio >= 0.5 || (dm === 'money' && hasMoneyHeader) || (numFmt.headerCurrency && hasMoneyHeader)));
      const isCountHint = !isMoney && CLIENT_TRAILING_COUNT_RE.test(w);
      if (isMoney) {
        const unparsedCount = nonEmpty - cnt;
        const unsummable = numFmt.mixedCurrency || numFmt.mixedNumberFormat || numFmt.ambiguousNumberFormat || (fbIsTabular && unparsedCount > 0) || (fbIsTabular && cnt === 0);
        if (unsummable) {
          cols.push({
            header: hd, sumCents: null, isMoney: true, unitVerified: false, fromDocument: isDocPseudo,
            count: cnt, unparsedCount,
            ...(skippedCount > 0 ? { skippedCount, skippedPlaceholderCount: placeholderCount } : {}),
            currency: numFmt.mixedCurrency ? null : numFmt.currency,
            currencies: numFmt.currencies,
            mixedCurrency: numFmt.mixedCurrency,
            mixedNumberFormat: numFmt.mixedNumberFormat,
            ambiguousNumberFormat: numFmt.ambiguousNumberFormat,
            ...(unparsedCount > 0 ? { unreadableMoney: true } : {})
          });
        } else {
          cols.push({ header: hd, sumCents, isMoney: true, currency: numFmt.currency, unitVerified: !isDocPseudo, fromDocument: isDocPseudo, count: cnt, unparsedCount, ...(skippedCount > 0 ? { skippedCount, skippedPlaceholderCount: placeholderCount } : {}) });
        }
      } else if (isCountHint && cnt >= 2 && parseRatio >= 0.6 && cnt >= Math.ceil(fl.records.length * 0.5)) {
        const unsummable = numFmt.mixedNumberFormat || numFmt.ambiguousNumberFormat;
        cols.push({
          header: hd, sumCents: unsummable ? null : sumCents, isMoney: false,
          unitVerified: !unsummable, fromDocument: false, count: cnt, unparsedCount: nonEmpty - cnt,
          ...(skippedCount > 0 ? { skippedCount, skippedPlaceholderCount: placeholderCount } : {}),
          ...(unsummable ? { mixedNumberFormat: numFmt.mixedNumberFormat, ambiguousNumberFormat: numFmt.ambiguousNumberFormat } : {})
        });
      }
    }
    let dupCount = 0, dupCol = '';
    const nonDupFmts = fl.format === 'EML' || fl.format === 'INI' || fl.format === 'TOML' || fl.format === 'LOG' || fl.format === 'TEXT' || isDocPseudo || String(fl.structurePath || '') === 'html:outline';
    let keyCol = (fl.joinFields && (fl.joinFields.person || fl.joinFields.asset)) || '';
    if (!keyCol && fl.headers && fl.headers[0]) {
      const h0Dim = fl.fieldDims && fl.fieldDims[fl.headers[0]];
      if (h0Dim !== 'cost_center' && h0Dim !== 'status' && h0Dim !== 'money') keyCol = fl.headers[0];
    }
    if (keyCol && !nonDupFmts) {
      const seen = new Set();
      for (const r of fl.records) {
        const v = String(r.fields[keyCol] ?? '').trim().toLowerCase();
        if (!v) continue;
        if (seen.has(v)) dupCount++;
        else seen.add(v);
      }
      if (dupCount > 0) dupCol = keyCol;
    }
    if (cols.length || dupCount > 0) {
      rollups.push({ fileId: fl.id, rel: fl.rel, format: fl.format, recordCount: fl.recordCount, cols, dupCount, dupCol, excludedSummaryRows: 0 });
    }
  }
  return rollups;
}

function renderUniversalRollupPanel() {
  const rollups = buildUniversalNumericRollup();
  if (!rollups.length) return '';
  return `
    <section class="cc-panel" style="margin-top:.85rem">
      <div class="row" style="margin-bottom:.5rem">
        <h3>Numeric Totals &amp; Duplicates<span class="tip-i" tabindex="0" title="Computed deterministically across all rows of every tabular sheet/file (0 AI math; Total/Subtotal rows excluded).">?</span></h3>
        <div class="spacer"></div>
        <button class="btn" id="btnDlNumericCsv">Download Totals CSV</button>
        ${INITIAL.liveToken ? '<button class="btn" id="btnSaveNumOut">Save to outputs/</button>' : ''}
      </div>
      <div class="tbl-wrap">
        <table>
          <colgroup><col style="width:5.4rem"><col style="width:32%"><col style="width:42%"><col style="width:16%"></colgroup>
          <thead><tr><th>Format</th><th>File / Sheet</th><th>Column Totals</th><th>Duplicates</th></tr></thead>
          <tbody>
            ${rollups.map(r => `
              <tr class="click-row" data-open-file="${h(r.fileId)}">
                <td><span class="fmt fmt-${h(r.format)}">${h(r.format)}</span></td>
                <td class="mono">${h(r.rel)}<div class="tiny muted">${r.recordCount} rows scanned${r.recordCount > 200 ? ' (preview shows first 200)' : ''}${r.excludedSummaryRows ? (' · ' + r.excludedSummaryRows + ' summary row(s) excluded') : ''}</div></td>
                <td><div class="row">${r.cols.map(c => {
                  const unsummable = c.sumCents == null || c.mixedCurrency || c.mixedNumberFormat || c.ambiguousNumberFormat;
                  const lbl = unsummable
                    ? (c.mixedCurrency
                      ? ('mixed currencies' + (Array.isArray(c.currencies) && c.currencies.length ? ' (' + c.currencies.join('/') + ')' : '') + ' — not summed')
                      : (c.unreadableMoney && c.unparsedCount > 0 ? ('not summed (' + c.unparsedCount + ' unreadable value(s))') : 'mixed/ambiguous format — not summed'))
                    : ((c.isMoney ? (fmtCurrencyCentsClient(c.sumCents, c.currency || 'USD') + (c.fromDocument ? ' (doc)' : '')) : Math.round(c.sumCents / 100).toLocaleString('en-US')) + (c.skippedCount > 0 ? (' (' + c.skippedCount + ' skipped)') : ''));
                  return '<span class="pill ' + (unsummable ? 'p-amber' : (c.isMoney ? 'p-amber' : 'p-muted')) + '" title="' + h(unsummable ? 'Not summed to prevent misleading mixed/ambiguous totals' : (c.isMoney ? (c.fromDocument ? 'Document currency mentions extracted from text' : 'Verified currency column total') : 'Unit-less numeric sum (not currency)')) + '">' + h(c.header) + ': ' + h(lbl) + '</span>';
                }).join('') || '<span class="tiny muted">—</span>'}</div></td>
                <td>${r.dupCount ? '<span class="pill p-amber">' + r.dupCount + ' dup (' + h(r.dupCol) + ')</span>' : '<span class="pill p-sage">None</span>'}</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>
    </section>
  `;
}

function renderFocusPicker() {
  const s = D.summary;
  const skipped = D.skippedFiles || INITIAL.skippedFiles || [];
  const isLive = Boolean(INITIAL.liveToken);
  const liveConnected = Boolean(isLive && liveState.selected && liveState.selected.provider && liveState.selected.provider !== 'offline');
  const isAi = liveConnected && aiSuggest.status === 'ready' && aiSuggest.data;
  const heur = buildHeuristicRead();
  const extrap = isAi ? aiSuggest.data : heur;
  const views = (extrap.suggestedViews && extrap.suggestedViews.length) ? extrap.suggestedViews : heur.suggestedViews;
  const rawQs = (extrap.suggestedQuestions && extrap.suggestedQuestions.length) ? extrap.suggestedQuestions : heur.suggestedQuestions;
  const domainQs = rawQs.filter(q => !/^give me an overview/i.test(String(q || '').trim())).slice(0, 3);

  const lensInfo = detectRoleLensWithReason(D);
  const baseId = lensInfo.lens;
  const baseFm = focusMeta(baseId);
  const baseHits = findingsForFocus(baseId);
  const deepView = views[0] || { label: 'BI Treemap & Links', group: 'folder_file', metric: 'records', why: '' };
  const hasConflictFocus = baseHits.length > 0 && baseId !== 'architecture';
  const path2Title = hasConflictFocus
    ? (baseFm.label + (baseId === 'spend' && s.costImpact ? (' · ' + s.costImpact.monthlyFormatted + '/mo') : ''))
    : ('BI Visuals: ' + deepView.label);
  const path2Desc = hasConflictFocus
    ? (baseHits.length + ' cross-file item' + (baseHits.length === 1 ? '' : 's') + ' · ' + s.linksCount + ' links')
    : (s.linksCount + ' links · Treemap, Bars, Totals & Flow');
  const path2Attr = hasConflictFocus
    ? ('data-pick-focus="' + h(baseId) + '" title="' + h(baseFm.desc) + '"')
    : ('data-jump-bi-g="' + h(deepView.group) + '" data-jump-bi-m="' + h(deepView.metric) + '" title="' + h(deepView.why || 'Interactive BI Treemap, Ranked Bars, Totals, and Flow Map.') + '"');

  const sensitiveSkipped = skipped.filter(sk => sk.reason === 'sensitive-key');
  const skipCounts = new Map();
  for (const sk of skipped) {
    const k = sk.reason === 'sensitive-key' ? ('sensitive ' + (sk.ext || 'key')) : sk.reason === 'over-5mb' ? 'over 5 MB' : (sk.ext || sk.reason || 'other');
    skipCounts.set(k, (skipCounts.get(k) || 0) + 1);
  }
  const skipBreakdown = [...skipCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 4).map(([k, n]) => n + ' ' + k).join(', ');

  const totalModels = countDiscoveredModels();
  const llmPill = isLive
    ? (liveConnected || totalModels > 0
      ? '<div class="row" style="gap:.3rem">' +
          '<select class="ai-sel" id="startModelSel" data-model-sel="1" style="max-width:13.5rem" aria-label="AI model" title="' + (isNonAdminMember() ? 'Session chat model (resets on reload)' : 'Default model (sticks between sessions)') + '">' + buildModelOptionsHtml('') + '</select>' +
          (!isNonAdminMember() ? '<button class="icon-btn ' + (showLaunchLlmForm ? 'on' : '') + '" id="btnToggleLaunchLlm" title="Search models or edit Proxy URL &amp; key">⚙</button>' : '') +
        '</div>'
      : (!isNonAdminMember() ? '<button class="icon-btn" id="btnToggleLaunchLlm" title="Connect your LLM or proxy (optional). Plain-code mapping runs with 0 AI calls.">⚡ Connect LLM</button>' : ''))
    : '';

  const inlineLlmForm = isLive && showLaunchLlmForm ? `
    <div class="calm-llm-box">
      <div class="row" style="margin-bottom:.35rem">
        <strong style="font-size:.82rem">Model &amp; Proxy Setup</strong>
        <span class="tip-i" tabindex="0" title="Plain-code mapping runs with 0 AI calls. Selected default model and keys stay machine-local and stick across sessions.">?</span>
        <div class="spacer"></div>
        <button class="calm-link" data-toggle-launch-llm="1">Close</button>
      </div>
      ${renderSearchableModelPicker('start')}
      <div class="llm-grid">
        <div>
          <label for="launchProxyUrlIn">Proxy URL</label>
          <input class="ai-in mono" id="launchProxyUrlIn" value="${h(liveState.proxyUrl)}" placeholder="proxy-host.internal/v1">
        </div>
        <div>
          <label for="launchProxyKeyIn">Proxy Key ${liveState.proxyKeyMasked ? '<span class="pill p-sage">Saved ' + h(liveState.proxyKeyMasked) + '</span>' : ''}</label>
          <input class="ai-in mono" id="launchProxyKeyIn" type="password" placeholder="Paste key (machine-local)">
        </div>
      </div>
      <div class="row" style="margin-top:.5rem">
        <button class="btn primary" id="btnSaveLaunchProxy">Save &amp; Load Models</button>
        <button class="btn" id="btnRefreshModels">Refresh</button>
      </div>
    </div>
  ` : '';

  const safetyReceiptHtml = showSafetyReceipt ? `
    <div class="calm-safety-box" aria-label="Safety and scope receipt">
      <div class="row" style="margin-bottom:.38rem">
        <strong>Safety &amp; Scope Receipt</strong>
        <span class="pill p-sage">0 source files modified</span>
        <span class="pill p-muted">${isLive ? 'Writes only to outputs/' : '0 network requests (offline)'}</span>
        <div class="spacer"></div>
        <button class="calm-link" data-toggle-safety-receipt="1">Close</button>
      </div>
      <div class="tiny muted">
        ${isLive
          ? (liveConnected
            ? ('Role &amp; view suggestions: file &amp; column schemas only sent to ' + h(liveState.selected.provider + ' / ' + liveState.selected.model) + ' (0 raw rows).<br>Active Chat: sends compact file directory, plain-code totals, and up to 12 files\' excerpts (≤8 matched rows, or 3 sample rows / 360-char snippet) to ' + h(liveState.selected.provider + ' / ' + liveState.selected.model) + (isExternalModelSelected() ? ' <strong>(external endpoint)</strong>' : ' (local)') + '.')
            : 'AI posture: Plain-Code Local · 0 AI calls · 0 bytes leave this machine.')
          : 'AI posture: 100% offline in your browser (connect-src none) · 0 bytes leave this machine.'}
      </div>
      <div class="calm-safety-list">
        ${(D.files || []).map(fl => {
          const exSum = (fl.numericSummary && fl.numericSummary.excludedSummaryRows) || 0;
          return '<div class="calm-safety-row">' +
            '<span class="fmt fmt-' + h(fl.format) + '">' + h(fl.format) + '</span>' +
            '<span class="mono" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + h(fl.rel) + '</span>' +
            '<div class="spacer"></div>' +
            '<span class="tiny muted" style="white-space:nowrap">' + fl.recordCount + ' rows' + (exSum ? (' · ' + exSum + ' Total skipped') : '') + '</span>' +
          '</div>';
        }).join('')}
      </div>
      ${sensitiveSkipped.length
        ? '<div class="row" style="margin-top:.45rem"><span class="pill p-sage">🔒 Protected: ' + sensitiveSkipped.length + ' sensitive key/cert file' + (sensitiveSkipped.length === 1 ? '' : 's') + ' intentionally never read (' + h([...new Set(sensitiveSkipped.map(x => x.ext || x.name))].join(', ')) + ')</span></div>'
        : ''}
      ${skipped.filter(x => x && x.reason === 'cloud-placeholder').length
        ? '<div class="row" style="margin-top:.4rem"><span class="pill p-amber">☁ ' + skipped.filter(x => x && x.reason === 'cloud-placeholder').length + ' cloud-only placeholder file(s) skipped — set folder to Always Keep on This Device</span></div>'
        : ''}
      ${skipped.length
        ? '<div class="tiny muted" style="margin-top:.42rem"><strong>Skipped (' + skipped.length + '):</strong> ' + h(skipped.map(x => {
            const rLabel = x.reason === 'connector-hash-mismatch' ? 'integrity mismatch (bundle refused)' : x.reason;
            return x.name + (rLabel ? (' (' + rLabel + ')') : '');
          }).join(', ')) + '</div>'
        : '<div class="tiny muted" style="margin-top:.42rem"><strong>Skipped:</strong> 0 files</div>'}
    </div>
  ` : '';

  return `
    <section class="calm-wrap">
      <div class="calm-sheet">
        <div class="row">
          <span class="pill p-sage" title="${isLive ? 'Source files stay strictly read-only. Exports and AI drafts save cleanly into outputs/.' : 'Read-only local breakdown.'}">Read-Only Breakdown · ${h(D.rootName)}</span>
          ${INITIAL.activeRolePack ? '<button class="calm-link" id="btnExitRolePack" title="Return to your own workspace files">Exit sample</button>' : ''}
          <button class="icon-btn ${showSafetyReceipt ? 'on' : ''}" id="btnToggleSafetyReceipt" aria-expanded="${showSafetyReceipt ? 'true' : 'false'}" title="Inspect exact files read, skipped files, and local-only guarantees">Safety &amp; Scope ${showSafetyReceipt ? '▴' : '▾'}</button>
          <div class="spacer"></div>
          ${llmPill}
        </div>
        <h1>Where do you want to start?</h1>
        ${isAi && extrap.summary ? '<p class="calm-summary">' + h(extrap.summary) + '</p>' : ''}
        <div class="calm-stats" aria-label="Detected dataset summary">
          <span class="tiny muted">${s.filesCount} items · ${s.formats.length} formats · ${s.linksCount} links</span>
          <span class="tiny muted" title="${h('Why this lens: ' + lensInfo.reason)}">· Lens: ${h(baseFm.label)} <span class="pill ${lensInfo.overridden ? 'p-sage' : 'p-muted'}" style="margin-left:.15rem">${lensInfo.overridden ? 'user-selected' : 'auto-suggested'}</span></span>
          ${s.findingsCount ? '<span class="pill p-amber">' + s.findingsCount + ' to review</span>' : ''}
          ${s.costImpact ? '<span class="pill p-amber">' + h(s.costImpact.monthlyFormatted) + '/mo</span>' : ''}
          ${liveConnected && aiSuggest.status === 'loading' ? '<span class="tiny muted">· ✨ Reading schemas…</span>' : (isAi ? '<span class="tiny muted" title="Inferred from file and column schemas only (0 raw rows sent).">· ✨ ' + h(extrap.inferredRole) + '</span><button class="calm-link" id="btnResuggestViews" title="Re-run schema-only extrapolation">↻</button>' : '')}
        </div>
        ${s.linksCount === 0 && s.filesCount > 0 ? '<div class="tiny muted" style="margin:-.6rem 0 .85rem">0 cross-file links yet — drop a second sheet sharing an email, asset ID, or cost center to connect them.</div>' : ''}
        ${skipped.length && !showSafetyReceipt ? '<div class="tiny muted" style="margin:-.6rem 0 .85rem"><button class="calm-link" data-toggle-safety-receipt="1" style="padding:0">Skipped ' + skipped.length + ' file' + (skipped.length === 1 ? '' : 's') + (skipBreakdown ? (' (' + h(skipBreakdown) + ')') : '') + ' · inspect list ▾</button></div>' : ''}
        ${renderSourceStatusBanner()}
        ${safetyReceiptHtml}
        ${inlineLlmForm}
        <div class="path-list">
          <button class="path-item" id="btnStartOverview" data-ask-jump="Give me an overview" title="Open the 50/50 chat workspace and get a plain-English confirmation of what you shared">
            <span class="path-num">1</span>
            <div class="path-body">
              <div class="path-title">Give me an overview</div>
              <div class="path-desc">${liveConnected ? ('Plain-English read of your ' + s.filesCount + ' items via ' + h(liveState.selected.model)) : ('Plain-English summary of your ' + s.filesCount + ' items, totals &amp; links')}</div>
            </div>
            <span class="cta" style="align-self:center">→</span>
          </button>

          <button class="path-item" ${path2Attr}>
            <span class="path-num">2</span>
            <div class="path-body">
              <div class="path-title">${h(path2Title)}</div>
              <div class="path-desc">${h(path2Desc)}</div>
            </div>
            <span class="cta" style="align-self:center">→</span>
          </button>

          <div class="path-item">
            <span class="path-num">3</span>
            <div class="path-body">
              <div class="path-title">Ask your own question</div>
              <form class="path-form" id="startAskForm">
                <input class="path-in" id="startAskInput" placeholder="${h(domainQs[0] || 'Ask about this data...')}" autocomplete="off">
                <button class="btn primary" type="submit" id="btnChatAllFiles">Go →</button>
              </form>
              ${domainQs.length ? '<div class="row" style="margin-top:.5rem;gap:.38rem">' + domainQs.slice(0, 2).map(q => '<button type="button" class="starter" data-ask-jump="' + h(q) + '">' + h(q) + '</button>').join('') + '</div>' : ''}
            </div>
          </div>
        </div>
        <div class="calm-foot">
          <button class="calm-link" data-pick-focus="spend">Spend</button>
          <button class="calm-link" data-pick-focus="access">Access</button>
          <button class="calm-link" data-pick-focus="assets">Assets</button>
          <button class="calm-link" data-tab="visuals">BI Visuals</button>
          <button class="calm-link" data-pick-focus="executive">Exec Brief</button>
          <span>·</span>
          ${isLive
            ? ((!isNonAdminMember() ? '<button class="calm-link" id="btnOpenDropDir">Open drop-files-here/</button>' : '') + '<button class="calm-link" id="btnRescanDrop">↻ Re-scan</button>' + (!isNonAdminMember() ? '<button class="calm-link" id="btnPickerUrlToggle">+ URL</button>' : ''))
            : '<button class="calm-link" id="btnLandingFiles">Files…</button>'}
        </div>
      </div>
    </section>
  `;
}

function renderTeamDecisionPill(fn, fallbackHtml) {
  const ed = effectiveDecision(fn);
  if (ed && ed.status === 'stale') {
    const chg = Array.isArray(ed.changedFiles) && ed.changedFiles.length ? (' · changed: ' + ed.changedFiles.join(', ')) : '';
    return '<span class="pill p-amber" title="Underlying file(s) changed since ' + h(ed.decidedBy) + ' chose Option ' + h(ed.chosen) + h(chg) + '">⚠ Stale · ' + h(ed.decidedBy) + ' (' + h(ed.chosen) + ')</span>';
  }
  if (ed && ed.status === 'resolved') {
    if (ed.hasConflict) {
      return '<span class="pill p-amber" title="Teammates recorded differing choices (' + h((ed.conflictChoices || []).join(' vs ')) + ') · latest by ' + h(ed.decidedBy) + '">⚠ Split · ' + h(ed.decidedBy) + ' (' + h(ed.chosen) + ')</span>';
    }
    if (ed.source === 'team') {
      return '<span class="pill p-sage" title="Decided by ' + h(ed.decidedBy) + ' at ' + h(ed.decidedAt || '') + '">✓ ' + h(ed.decidedBy) + ' (' + h(ed.chosen) + ')</span>';
    }
    return '<span class="pill p-sage">✓ Option ' + h(ed.chosen) + '</span>';
  }
  return fallbackHtml !== undefined ? fallbackHtml : '<span class="cta">Inspect →</span>';
}

function renderFindingCards(list) {
  if (!list.length) {
    return '<div class="panel tiny muted">No flagged contradictions in this focus. Switch to <strong>Treemap</strong> or <strong>Files</strong> to browse the parsed data directly.</div>';
  }
  return `
    <div class="cards-grid">
      ${list.map(fn => {
        const cls = fn.severity === 'exception' ? 'p-sage' : fn.severity === 'drift' ? 'p-danger' : 'p-amber';
        return `
          <button class="f-card" data-open-finding="${h(fn.id)}">
            <div class="row">
              <span class="pill ${cls}">${h(fn.label)}</span>
              ${fmtFindingCostClient(fn, { suffix: '/mo' }) ? '<span class="pill p-amber">' + h(fmtFindingCostClient(fn, { suffix: '/mo' })) + '</span>' : ''}
              <div class="spacer"></div>
              ${renderTeamDecisionPill(fn, '<span class="cta">Inspect →</span>')}
            </div>
            <div class="f-card-title mono">${h(fn.entityKey)}</div>
            <div class="f-card-desc">${h(fn.summary)}</div>
            <div class="row" style="margin-top:auto;padding-top:.2rem">
              ${fn.formats.map(ft => '<span class="fmt fmt-' + h(ft) + '">' + h(ft) + '</span>').join('')}
            </div>
          </button>
        `;
      }).join('')}
    </div>
  `;
}

function evaluateBiPin(pin) {
  const fl = (D.files || []).find(f => f.rel === pin.fileRel) || (D.files || []).find(f => f.name === pin.fileName);
  if (!fl) return null;
  const biSrc = getBiSourceRows(fl);
  const dataRows = (pin.filterCol && pin.filterVal)
    ? biSrc.rows.filter(r => String(r.fields[pin.filterCol] ?? '').trim() === pin.filterVal)
    : biSrc.rows;
  const exSet = new Set(Array.isArray(pin.excluded) ? pin.excluded : []);
  const byGrp = new Map();
  let totalSigned = 0, totalAbs = 0, used = 0;
  const pinFmt = pin.mCol ? analyzeColNumFmtClient(dataRows.map(r => r.fields[pin.mCol])) : null;
  const pinDc = pinFmt ? pinFmt.decimalComma : undefined;
  const pinCur = (pinFmt && pinFmt.currency) || 'USD';
  const pinUnsummable = Boolean(pinFmt && (pinFmt.mixedCurrency || pinFmt.mixedNumberFormat || pinFmt.ambiguousNumberFormat));
  for (const r of dataRows) {
    const gv = String(r.fields[pin.gCol] ?? '').trim() || '(Blank)';
    let v = 1;
    if (pin.mCol) {
      const p = parseMoneyClient(r.fields[pin.mCol], { decimalComma: pinDc });
      if (p === null) continue;
      v = p;
    }
    used++;
    if (exSet.has(gv)) continue;
    const aw = Math.max(1, Math.abs(v));
    totalSigned += v;
    totalAbs += aw;
    if (!byGrp.has(gv)) byGrp.set(gv, { name: gv, signed: 0, weight: 0 });
    const b = byGrp.get(gv);
    b.signed += v;
    b.weight += aw;
  }
  const top = [...byGrp.values()].sort((a, b) => b.weight - a.weight);
  const fmtV = v => pin.mCol ? (pin.isMoney ? (pinUnsummable ? 'mixed/ambig.' : fmtCurrencyCentsClient(v, pinCur)) : (Math.round(v) % 100 === 0 ? String(Math.round(v / 100)) : (v / 100).toFixed(2))) : (v + (v === 1 ? ' row' : ' rows'));
  return { fl, totalText: fmtV(totalSigned), totalAbs, used, top: top.slice(0, 3).map((g, idx) => ({ name: g.name, val: fmtV(g.signed), pct: totalAbs ? Math.max(2, Math.round((g.weight / totalAbs) * 100)) : 0, colorKey: BI_PALETTE[idx % BI_PALETTE.length] })), excludedCount: exSet.size };
}

function renderHomePinsHtml() {
  if (!homePins.length) return '';
  const cards = homePins.map(pin => {
    if (pin.kind === 'file') {
      const fl = (D.files || []).find(f => f.rel === pin.fileRel) || (D.files || []).find(f => f.name === pin.fileName);
      if (!fl) {
        return '<div class="pin-card"><div class="pin-head"><div class="pin-open"><div class="pin-title">★ ' + h(pin.title || pin.fileRel) + '</div><div class="pin-sub">Not in current drop · click × to remove</div></div><button class="leg-x" data-unpin-home="' + h(pin.id) + '" title="Remove from Home">×</button></div></div>';
      }
      const topCol = fl.numericSummary && fl.numericSummary.cols && fl.numericSummary.cols[0];
      const topVal = topCol ? (topCol.header + ': ' + ((topCol.sumCents == null || topCol.mixedCurrency || topCol.mixedNumberFormat || topCol.ambiguousNumberFormat) ? 'not summed (mixed/ambig.)' : (topCol.isMoney ? fmtCurrencyCentsClient(topCol.sumCents, topCol.currency || 'USD') : Math.round(topCol.sumCents / 100)))) : (fl.recordCount + ' rows');
      return '<div class="pin-card">' +
        '<div class="pin-head">' +
          '<button class="pin-open" data-open-file="' + h(fl.id) + '">' +
            '<div class="row" style="margin-bottom:.2rem"><span class="fmt fmt-' + h(fl.format) + '">' + h(fl.format) + '</span><span class="pill p-muted">' + fl.recordCount + ' rows</span></div>' +
            '<div class="pin-title">★ ' + h(fl.name) + '</div>' +
            '<div class="pin-sub mono">' + h(fl.rel) + '</div>' +
          '</button>' +
          '<button class="leg-x" data-unpin-home="' + h(pin.id) + '" title="Remove from Home">×</button>' +
        '</div>' +
        '<div class="tiny mono" style="color:var(--sage)">' + h(topVal) + '</div>' +
      '</div>';
    }
    const ev = evaluateBiPin(pin);
    if (!ev) {
      return '<div class="pin-card"><div class="pin-head"><div class="pin-open"><div class="pin-title">★ ' + h(pin.title) + '</div><div class="pin-sub">' + h(pin.fileName || pin.fileRel) + ' not in current drop</div></div><button class="leg-x" data-unpin-home="' + h(pin.id) + '" title="Remove from Home">×</button></div></div>';
    }
    return '<div class="pin-card">' +
      '<div class="pin-head">' +
        '<button class="pin-open" data-open-pin="' + h(pin.id) + '">' +
          '<div class="row" style="margin-bottom:.15rem"><span class="pill p-sage">★ Pinned BI</span>' + (ev.excludedCount ? '<span class="pill p-amber">What-If (−' + ev.excludedCount + ')</span>' : '') + '</div>' +
          '<div class="pin-title">' + h(pin.title) + '</div>' +
          '<div class="pin-sub">' + h(ev.fl.name) + ' · ' + ev.used + ' rows</div>' +
        '</button>' +
        '<button class="leg-x" data-unpin-home="' + h(pin.id) + '" title="Remove from Home">×</button>' +
      '</div>' +
      '<div class="pin-val mono">' + h(ev.totalText) + '</div>' +
      '<div class="pin-mini">' + ev.top.map(g =>
        '<div class="pin-mini-row"><span class="pin-mini-lbl">' + h(g.name) + '</span><span class="pin-mini-track"><span class="pin-mini-fill bk-' + h(g.colorKey) + '" style="display:block;width:' + g.pct + '%"></span></span><span class="mono">' + h(g.val) + '</span></div>'
      ).join('') + '</div>' +
    '</div>';
  }).join('');
  return `
    <div class="row" style="margin:0 0 .45rem">
      <span class="sec-lbl" style="margin:0">★ Pinned on Home (${homePins.length})</span>
      <span class="pill p-sage">user-selected</span>
      <span class="tiny muted">Recalculates live whenever you drop fresh files</span>
    </div>
    <div class="pin-grid">${cards}</div>
  `;
}

function renderTopFilesWidget() {
  const top = [...(D.files || [])].sort((a, b) => b.recordCount - a.recordCount).slice(0, 6);
  if (!top.length) return '';
  return `
    <section class="cc-panel" style="margin-top:.8rem">
      <div class="row" style="margin-bottom:.5rem">
        <h3>Top Files (${D.files.length} total)</h3>
        <div class="spacer"></div>
        <button class="btn" data-tab="files">All Files →</button>
      </div>
      <div class="pin-grid" style="margin-bottom:0">
        ${top.map(fl => `
          <button class="f-card" data-open-file="${h(fl.id)}">
            <div class="row">
              <span class="fmt fmt-${h(fl.format)}">${h(fl.format)}</span>
              <span class="pill p-muted">${fl.recordCount} rows</span>
              <div class="spacer"></div>
              <span class="cta">Open →</span>
            </div>
            <div class="f-card-title mono" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${h(fl.name)}</div>
            <div class="f-card-desc mono" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${h(fl.rel)}</div>
          </button>
        `).join('')}
      </div>
    </section>
  `;
}

function renderVisualsView() {
  const vFiles = visibleFiles();
  const vEdges = visibleEdges();
  return `
    <section class="hero">
      <div class="row">
        <h2 style="margin:0">Visuals<span class="tip-i" tabindex="0" title="Slice any dataset in plain code with the Plain-English BI Sentence, test What-If exclusions, or click Show on Home to pin any chart to your Home workbench.">?</span></h2>
        <div class="spacer"></div>
        <span class="bi-lbl">Display</span>
        <button class="chip ${biVisuals.treemap ? 'on' : ''}" data-bi-vis="treemap" title="Proportional nested blocks">Treemap</button>
        <button class="chip ${biVisuals.bars ? 'on' : ''}" data-bi-vis="bars" title="Ranked horizontal bars for exact comparison">Bars</button>
        <button class="chip ${biVisuals.totals ? 'on' : ''}" data-bi-vis="totals" title="Plain-code numeric totals &amp; duplicate checks">Totals</button>
        <button class="chip ${biVisuals.flow ? 'on' : ''}" data-bi-vis="flow" title="3-column X-Ray flow map &amp; schema threads">Flow (${vEdges.length})</button>
      </div>
    </section>
    ${buildTreemapHtml(vFiles)}
    ${biVisuals.totals ? renderUniversalRollupPanel() : ''}
    ${biVisuals.flow ? renderMapView() : ''}
  `;
}

function renderChangeDigestCard(alwaysShowQuiet) {
  if (!changeDigest || !changeDigest.hasBaseline) return '';
  const cd = changeDigest;
  if (!cd.hasChanges) {
    if (!alwaysShowQuiet) return '';
    const baseDate = String((cd.baseline && cd.baseline.capturedAt) || '').slice(0, 10) || 'baseline';
    const baseLbl = (cd.baseline && cd.baseline.label) ? (cd.baseline.label + ' · ' + baseDate) : baseDate;
    return `
      <div class="row" id="changeBaselineQuietRow" style="margin-bottom:.65rem;gap:.45rem">
        <span class="pill p-sage" title="Plain-code diff vs. ${h(baseLbl)} (fingerprint ${h((cd.baseline && cd.baseline.workspaceFingerprint) || '')})">✓ Unchanged since ${h(baseLbl)}</span>
        ${snapshotHistory.length > 1 && INITIAL.liveToken && !isNonAdminMember() && !INITIAL.activeRolePack ? '<select class="ai-sel" id="baselineSelect" aria-label="Compare against baseline snapshot" style="max-width:15rem">' + snapshotHistory.map(s => '<option value="' + h(s.id) + '"' + (s.isActive ? ' selected' : '') + '>' + h((s.label || 'Baseline') + ' · ' + String(s.capturedAt || '').replace('T', ' ').slice(0, 16) + 'Z') + '</option>').join('') + '</select>' : ''}
        <div class="spacer"></div>
        ${INITIAL.liveToken && !isNonAdminMember() && !INITIAL.activeRolePack ? '<button class="calm-link" id="btnSetBaseline" ' + (baselineSaveBusy ? 'disabled' : '') + ' title="Save current workspace fingerprint &amp; plain-code totals as a named baseline snapshot">Save Baseline</button>' : ''}
      </div>
    `;
  }
  if (dismissChangeBanner && !alwaysShowQuiet) return '';
  const baseDate = String((cd.baseline && cd.baseline.capturedAt) || '').slice(0, 10) || 'baseline';
  const baseLbl = (cd.baseline && cd.baseline.label) || 'Baseline';
  const sp = cd.spendDelta || { deltaMonthlyCents: 0, deltaMonthlyFormatted: '$0.00' };
  const spendCls = sp.deltaMonthlyCents > 0 ? 'p-amber' : (sp.deltaMonthlyCents < 0 ? 'p-sage' : 'p-muted');
  const fileByRel = new Map((D.files || []).map(f => [f.rel, f]));
  return `
    <section class="chg-card" id="changeDigestCard" aria-label="Changes since baseline">
      <div class="row" style="gap:.4rem;flex-wrap:wrap">
        <span class="pill p-amber">What Changed</span>
        <strong style="font-size:.86rem">Since ${h(baseLbl)} (${h(baseDate)})</strong>
        ${cd.files.addedCount ? '<span class="pill p-sage">+' + cd.files.addedCount + ' added</span>' : ''}
        ${cd.files.modifiedCount ? '<span class="pill p-sky">~' + cd.files.modifiedCount + ' modified</span>' : ''}
        ${cd.files.removedCount ? '<span class="pill p-amber">-' + cd.files.removedCount + ' removed</span>' : ''}
        ${cd.findings.addedCount ? '<span class="pill p-amber">+' + cd.findings.addedCount + ' newly flagged</span>' : ''}
        ${cd.findings.resolvedCount ? '<span class="pill p-sage">✓ ' + cd.findings.resolvedCount + ' cleared</span>' : ''}
        ${sp.deltaMonthlyCents !== 0 ? '<span class="pill ' + spendCls + '">Spend ' + h(sp.deltaMonthlyFormatted) + '/mo</span>' : ''}
        <div class="spacer"></div>
        ${snapshotHistory.length > 1 && INITIAL.liveToken && !isNonAdminMember() && !INITIAL.activeRolePack ? '<select class="ai-sel" id="baselineSelect" aria-label="Compare against baseline snapshot" style="max-width:15rem">' + snapshotHistory.map(s => '<option value="' + h(s.id) + '"' + (s.isActive ? ' selected' : '') + '>' + h((s.label || 'Baseline') + ' · ' + String(s.capturedAt || '').replace('T', ' ').slice(0, 16) + 'Z') + '</option>').join('') + '</select>' : ''}
        <button class="icon-btn" id="btnToggleChangeDetails" aria-expanded="${showChangeDetails ? 'true' : 'false'}">${showChangeDetails ? 'Hide ▴' : 'Details ▾'}</button>
        ${INITIAL.liveToken && !isNonAdminMember() && !INITIAL.activeRolePack ? '<button class="btn primary" id="btnSetBaseline" ' + (baselineSaveBusy ? 'disabled' : '') + ' title="Accept current workspace state as the new baseline for future comparisons">Set New Baseline</button>' : ''}
        ${!alwaysShowQuiet ? '<button class="icon-btn" id="btnDismissChangeBanner" title="Hide this banner until next reload">×</button>' : ''}
      </div>
      ${showChangeDetails ? `
        <div class="chg-grid">
          ${(cd.files.added.length || cd.files.modified.length || cd.files.removed.length) ? `
            <div class="chg-col">
              <div class="sec-lbl" style="margin:0 0 .35rem">Files Changed (${cd.files.addedCount + cd.files.modifiedCount + cd.files.removedCount})</div>
              ${cd.files.modified.slice(0, 6).map(mf => {
                const liveFl = fileByRel.get(mf.rel);
                const absD = Math.abs(mf.rowDelta);
                const dStr = (mf.rowDelta >= 0 ? '+' : '') + mf.rowDelta + (absD === 1 ? ' row' : ' rows');
                return '<div class="chg-row"><span class="pill p-sky">mod</span>' + (liveFl ? ('<button type="button" class="chg-link mono" data-open-file="' + h(liveFl.id) + '" title="Inspect ' + h(mf.rel) + '">' + h(mf.rel) + '</button>') : ('<span class="mono" style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + h(mf.rel) + '</span>')) + '<span class="tiny mono muted" style="flex-shrink:0">' + h(dStr) + '</span></div>';
              }).join('')}
              ${cd.files.added.slice(0, 5).map(af => {
                const liveFl = fileByRel.get(af.rel);
                return '<div class="chg-row"><span class="pill p-sage">new</span>' + (liveFl ? ('<button type="button" class="chg-link mono" data-open-file="' + h(liveFl.id) + '" title="Inspect ' + h(af.rel) + '">' + h(af.rel) + '</button>') : ('<span class="mono" style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + h(af.rel) + '</span>')) + '<span class="tiny mono muted">' + af.recordCount + 'r</span></div>';
              }).join('')}
              ${cd.files.removed.slice(0, 4).map(rf => '<div class="chg-row"><span class="pill p-amber">del</span><span class="mono muted" style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;text-decoration:line-through">' + h(rf.rel) + '</span><span class="tiny mono muted">-' + rf.recordCount + 'r</span></div>').join('')}
            </div>
          ` : ''}
          ${(cd.findings.added.length || cd.findings.resolved.length || cd.findings.staleDecisionsCount) ? `
            <div class="chg-col">
              <div class="sec-lbl" style="margin:0 0 .35rem">Review Items Delta</div>
              ${cd.findings.added.slice(0, 5).map(fn => {
                const liveFn = (D.findings || []).find(x => x.id === fn.id || (x.entityKey === fn.entityKey && x.kind === fn.kind));
                return '<div class="chg-row"><span class="pill p-amber">new</span>' + (liveFn ? ('<button type="button" class="chg-link" data-open-finding="' + h(liveFn.id) + '" title="' + h(fn.summary) + '">' + h(fn.label + ' · ' + fn.entityKey) + '</button>') : ('<span style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + h(fn.label + ' · ' + fn.entityKey) + '</span>')) + (fmtFindingCostClient(fn, { suffix: '/mo' }) ? '<span class="tiny mono" style="flex-shrink:0">' + h(fmtFindingCostClient(fn, { suffix: '/mo' })) + '</span>' : '') + '</div>';
              }).join('')}
              ${cd.findings.resolved.slice(0, 5).map(fn => '<div class="chg-row"><span class="pill p-sage">done</span><span class="muted" style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + h(fn.label + ' · ' + fn.entityKey) + '</span></div>').join('')}
              ${cd.findings.staleDecisionsCount ? '<div class="chg-row"><span class="pill p-amber">stale</span><span class="tiny">' + cd.findings.staleDecisionsCount + ' prior team decision(s) need re-check</span></div>' : ''}
            </div>
          ` : ''}
          ${(cd.numericDeltas && cd.numericDeltas.length) ? `
            <div class="chg-col">
              <div class="sec-lbl" style="margin:0 0 .35rem">Plain-Code Numeric Deltas</div>
              ${cd.numericDeltas.slice(0, 6).map(nd => {
                const liveFl = fileByRel.get(nd.rel);
                const dCls = nd.deltaCents > 0 ? 'p-amber' : 'p-sage';
                return '<div class="chg-row">' + (liveFl ? ('<button type="button" class="chg-link" data-open-file="' + h(liveFl.id) + '" title="' + h(nd.rel + ' · ' + nd.header + ': ' + nd.prevFormatted + ' -> ' + nd.currFormatted) + '"><span class="mono">' + h(nd.rel) + '</span> · ' + h(nd.header) + '</button>') : ('<span style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + h(nd.rel + ' · ' + nd.header) + '</span>')) + '<span class="pill ' + dCls + ' mono">' + h(nd.deltaFormatted) + '</span></div>';
              }).join('')}
            </div>
          ` : ''}
        </div>
      ` : ''}
    </section>
  `;
}

function runPlaybookClient(pb) {
  const files = Array.isArray(D.files) ? D.files : [];
  const findings = Array.isArray(D.findings) ? D.findings : [];
  const matchesLit = (hay, needle) => {
    const n = String(needle || '').trim().toLowerCase();
    return !n || String(hay || '').toLowerCase().includes(n);
  };
  const results = [];
  for (const chk of (pb && pb.checks) || []) {
    if (chk.kind === 'no_open_conflicts') {
      const kSet = Array.isArray(chk.findingKinds) && chk.findingKinds.length ? new Set(chk.findingKinds) : null;
      const scoped = findings.filter(f => f.severity !== 'exception' && (!kSet || kSet.has(f.kind)));
      const splitVotes = [];
      const open = [];
      for (const f of scoped) {
        const ed = effectiveDecision(f);
        if (ed && ed.status === 'resolved') {
          if (ed.hasConflict) splitVotes.push(f);
        } else {
          open.push(f);
        }
      }
      let totalInScope = scoped.length;
      if (D.summary && D.summary.findingsTruncated) {
        if (kSet && D.summary.findingsByKind && typeof D.summary.findingsByKind === 'object') {
          let sumK = 0;
          for (const k of kSet) sumK += Number(D.summary.findingsByKind[k]) || 0;
          totalInScope = Math.max(scoped.length, sumK);
        } else {
          totalInScope = Math.max(scoped.length, Number(D.summary.findingsCount) || scoped.length);
        }
      }
      const hiddenInScope = Math.max(0, totalInScope - scoped.length);
      const openByCur = {};
      for (const f of open) {
        if (f.costByCurrency && typeof f.costByCurrency === 'object') {
          for (const [ck, cv] of Object.entries(f.costByCurrency)) addCurrencyCentsClient(openByCur, ck, cv);
        } else if (f.costCents) {
          addCurrencyCentsClient(openByCur, f.costCurrency || 'USD', f.costCents);
        }
      }
      const hasOpenCost = Object.keys(openByCur).some(k => openByCur[k] !== 0);
      const status = open.length > 0 ? 'fail' : ((splitVotes.length > 0 || hiddenInScope > 0) ? 'warn' : 'pass');
      let detail;
      if (open.length > 0) {
        detail = open.length + ' open item(s) remaining' + (hasOpenCost ? (' (' + formatCurrencyMapClient(openByCur, { suffix: '/mo' }) + ' · ' + formatCurrencyMapClient(openByCur, { multiplier: 12, suffix: '/yr' }) + ')') : '') + ': ' + open.slice(0, 3).map(f => f.label + ' (' + f.entityKey + ')').join('; ') + (open.length > 3 ? (' +' + (open.length - 3) + ' more') : '') + (splitVotes.length ? (' · plus ' + splitVotes.length + ' split team vote(s)') : '') + (hiddenInScope ? (' · +' + hiddenInScope + ' truncated at 250-finding cap') : '') + '.';
      } else if (splitVotes.length > 0) {
        detail = splitVotes.length + ' item(s) have conflicting team votes awaiting consensus: ' + splitVotes.slice(0, 3).map(f => f.label + ' (' + f.entityKey + ')').join('; ') + (hiddenInScope ? (' · +' + hiddenInScope + ' truncated at 250-finding cap') : '') + '.';
      } else if (hiddenInScope > 0) {
        detail = 'All ' + scoped.length + ' loaded item(s) are decided, but ' + hiddenInScope + ' additional item(s) in scope were truncated at the 250-finding cap — narrow your folder drop to verify every item.';
      } else {
        detail = scoped.length ? ('All ' + scoped.length + ' matched item(s) have fresh decisions.') : '0 open conflicts detected in plain code.';
      }
      const linkTargets = open.length ? open : splitVotes;
      results.push({
        id: chk.id, kind: chk.kind, label: chk.label,
        status,
        detail,
        links: linkTargets.slice(0, 4).map(f => ({ kind: 'finding', id: f.id, label: f.entityKey }))
      });
    } else if (chk.kind === 'no_stale_decisions') {
      const stale = findings.filter(f => { const ed = effectiveDecision(f); return ed && ed.status === 'stale'; });
      results.push({
        id: chk.id, kind: chk.kind, label: chk.label,
        status: stale.length === 0 ? 'pass' : 'warn',
        detail: stale.length === 0 ? 'All recorded team decisions match current source file hashes.' : (stale.length + ' prior team decision(s) are stale because underlying source files changed.'),
        links: stale.slice(0, 4).map(f => ({ kind: 'finding', id: f.id, label: f.entityKey }))
      });
    } else if (chk.kind === 'baseline_changes') {
      if (!changeDigest || !changeDigest.hasBaseline) {
        results.push({ id: chk.id, kind: chk.kind, label: chk.label, status: 'info', detail: 'No baseline snapshot active for this view.', links: [] });
      } else if (!changeDigest.hasChanges) {
        results.push({ id: chk.id, kind: chk.kind, label: chk.label, status: 'pass', detail: changeDigest.headline, links: [] });
      } else {
        const chgRels = [...(changeDigest.files.modified || []).map(x => x.rel), ...(changeDigest.files.added || []).map(x => x.rel)];
        const chgLinks = [];
        const seenL = new Set();
        for (const rel of chgRels) {
          if (chgLinks.length >= 3) break;
          const fl = files.find(x => x.rel === rel);
          if (fl && !seenL.has(fl.id)) { seenL.add(fl.id); chgLinks.push({ kind: 'file', id: fl.id, label: fl.name }); }
        }
        results.push({ id: chk.id, kind: chk.kind, label: chk.label, status: 'warn', detail: changeDigest.headline, links: chgLinks });
      }
    } else if (chk.kind === 'file_present') {
      const matched = files.filter(f => matchesLit(f.rel, chk.pattern) || matchesLit(f.name, chk.pattern) || matchesLit(f.role, chk.pattern));
      const minRows = Number(chk.minRows) || 0;
      const okFiles = matched.filter(f => (Number(f.recordCount) || 0) >= minRows);
      results.push({
        id: chk.id, kind: chk.kind, label: chk.label,
        status: okFiles.length ? 'pass' : 'fail',
        detail: okFiles.length
          ? ('Found ' + okFiles.length + ' matching file(s): ' + okFiles.slice(0, 3).map(f => f.rel + ' (' + f.recordCount + ' rows)').join(', ') + '.')
          : (matched.length
            ? ('Found ' + matched.length + ' file(s) matching "' + (chk.pattern || '') + '", but none met >= ' + minRows + ' rows.')
            : ('No file matching "' + (chk.pattern || '') + '" found in current workspace drop.')),
        links: okFiles.slice(0, 3).map(f => ({ kind: 'file', id: f.id, label: f.name }))
      });
    } else if (chk.kind === 'column_fill_rate') {
      const minPct = Number(chk.minFillPct) || 80;
      const colWant = String(chk.column || '').trim().toLowerCase();
      const scoped = files.filter(f => (matchesLit(f.rel, chk.filePattern) || matchesLit(f.name, chk.filePattern)));
      const below = [];
      let checkedCols = 0;
      let unprofiledCols = 0;
      let profiledTables = 0;
      for (const fl of scoped) {
        const profs = computeClientColumnProfiles(fl);
        if (profs.length) profiledTables++;
        unprofiledCols += Number(fl.unprofiledColumnsCount) || 0;
        for (const cp of profs) {
          if (colWant && String(cp.header || '').trim().toLowerCase() !== colWant) continue;
          checkedCols++;
          if ((Number(cp.fillPct) || 0) < minPct) below.push({ fl, header: cp.header, fillPct: cp.fillPct });
        }
      }
      below.sort((a, b) => a.fillPct - b.fillPct);
      const dedupLinks = [];
      const seenFl = new Set();
      for (const b of below) {
        if (dedupLinks.length >= 3) break;
        if (!seenFl.has(b.fl.id)) { seenFl.add(b.fl.id); dedupLinks.push({ kind: 'file', id: b.fl.id, label: b.fl.name }); }
      }
      results.push({
        id: chk.id, kind: chk.kind, label: chk.label,
        status: !checkedCols ? (colWant ? 'fail' : 'info') : (below.length ? 'warn' : ((!colWant && unprofiledCols > 0) ? 'warn' : 'pass')),
        detail: !checkedCols
          ? (colWant ? ('No matching column "' + chk.column + '" found in profiled tables' + (unprofiledCols ? (' (' + unprofiledCols + ' column(s) beyond the profile cap were not profiled)') : '') + '.') : 'No profiled tabular columns in current drop.')
          : (!below.length
            ? ('All ' + checkedCols + ' checked column(s) across ' + profiledTables + ' table(s) meet >= ' + minPct + '% completeness' + ((!colWant && unprofiledCols > 0) ? (' (' + unprofiledCols + ' wide-table column(s) beyond the profile cap were not profiled)') : '') + '.')
            : (below.length + ' of ' + checkedCols + ' column(s) are below ' + minPct + '% filled: ' + below.slice(0, 4).map(b => b.fl.name + '.' + b.header + ' (' + b.fillPct + '%)').join(', ') + (below.length > 4 ? (' +' + (below.length - 4) + ' more') : '') + ((!colWant && unprofiledCols > 0) ? (' · ' + unprofiledCols + ' column(s) unprofiled') : '') + '.')),
        links: dedupLinks
      });
    } else if (chk.kind === 'no_duplicate_keys') {
      const scoped = files.filter(f => matchesLit(f.rel, chk.filePattern) || matchesLit(f.name, chk.filePattern));
      const dups = scoped.filter(f => f.numericSummary && (Number(f.numericSummary.dupCount) || 0) > 0);
      results.push({
        id: chk.id, kind: chk.kind, label: chk.label,
        status: dups.length === 0 ? 'pass' : 'warn',
        detail: dups.length === 0
          ? ('0 duplicate key rows across ' + scoped.length + ' scanned file(s).')
          : (dups.length + ' file(s) contain duplicate key values: ' + dups.slice(0, 4).map(f => f.name + ' (' + f.numericSummary.dupCount + ' dup in ' + f.numericSummary.dupCol + ')').join(', ') + '.'),
        links: dups.slice(0, 3).map(f => ({ kind: 'file', id: f.id, label: f.name }))
      });
    } else if (chk.kind === 'spend_under_cap') {
      const cap = Number(chk.maxCents) || 0;
      const ci = D.summary && D.summary.costImpact;
      if (ci && ci.mixedCurrency) {
        results.push({
          id: chk.id, kind: chk.kind, label: chk.label,
          status: 'warn',
          detail: 'Flagged recoverable spend spans multiple currencies (' + ci.monthlyFormatted + '/mo) — not summed or compared against a single-currency cap (' + fmtUsd(cap) + '/mo).',
          links: []
        });
      } else {
        const curCode = (ci && ci.currency) || 'USD';
        const curC = Number(ci && ci.monthlyCents) || 0;
        const ok = curCode === 'USD' ? (curC <= cap) : false;
        results.push({
          id: chk.id, kind: chk.kind, label: chk.label,
          status: curCode !== 'USD' ? 'warn' : (ok ? 'pass' : 'fail'),
          detail: curCode !== 'USD'
            ? ('Flagged recoverable spend is in ' + curCode + ' (' + fmtCurrencyCentsClient(curC, curCode) + '/mo) — cannot compare directly against a USD cap (' + fmtUsd(cap) + '/mo).')
            : (ok
              ? ('Flagged recoverable spend (' + fmtUsd(curC) + '/mo) is within cap (' + fmtUsd(cap) + '/mo).')
              : ('Flagged recoverable spend (' + fmtUsd(curC) + '/mo) exceeds cap (' + fmtUsd(cap) + '/mo) by ' + fmtUsd(curC - cap) + '/mo.')),
          links: []
        });
      }
    } else if (chk.kind === 'message_triage') {
      const tri = getActiveMessageTriage();
      if (!tri || (!tri.messageCount && !tri.skippedEmlCount)) {
        results.push({ id: chk.id, kind: chk.kind, label: chk.label, status: 'info', detail: 'No .eml messages are loaded in this workspace.', links: [] });
      } else {
        const openHigh = tri.items.filter(it => !it.handled && it.bucket === 'applies' && it.priority === 'high');
        const openApplies = tri.items.filter(it => !it.handled && it.bucket === 'applies' && it.priority !== 'high');
        const openReview = tri.items.filter(it => !it.handled && it.bucket === 'needs-review');
        const status = openHigh.length ? 'fail' : ((openApplies.length || openReview.length || tri.skippedEmlCount) ? 'warn' : 'pass');
        const parts = [];
        if (openHigh.length) parts.push(openHigh.length + ' applicable message(s) with an action, deadline, CVE or attachment still open: ' + openHigh.slice(0, 3).map(it => it.rel).join(', ') + (openHigh.length > 3 ? (' +' + (openHigh.length - 3) + ' more') : ''));
        if (openApplies.length) parts.push(openApplies.length + ' applicable message(s) not yet marked handled');
        if (openReview.length) parts.push(openReview.length + ' message(s) need review: ' + openReview.slice(0, 3).map(it => it.rel).join(', ') + (openReview.length > 3 ? (' +' + (openReview.length - 3) + ' more') : ''));
        if (tri.skippedEmlCount) parts.push(tri.skippedEmlCount + ' .eml file(s) were skipped and not read (for example over 5 MB)');
        const detail = parts.length
          ? parts.join('; ') + '.'
          : ('All ' + tri.messageCount + ' message(s) are handled or verified broadcasts with nothing to act on (' + tri.counts.likelySkip + ' low-overlap).');
        results.push({
          id: chk.id, kind: chk.kind, label: chk.label, status, detail,
          links: [...openHigh, ...openApplies, ...openReview].slice(0, 4).map(it => ({ kind: 'file', id: it.fileId, label: it.rel }))
        });
      }
    } else if (chk.kind === 'prompt_step') {
      results.push({ id: chk.id, kind: chk.kind, label: chk.label, status: 'info', detail: chk.prompt, prompt: chk.prompt, links: [] });
    }
  }
  const counts = {
    pass: results.filter(r => r.status === 'pass').length,
    warn: results.filter(r => r.status === 'warn').length,
    fail: results.filter(r => r.status === 'fail').length,
    info: results.filter(r => r.status === 'info').length
  };
  const overallStatus = counts.fail > 0 ? 'fail' : (counts.warn > 0 ? 'warn' : (counts.pass > 0 ? 'pass' : 'info'));
  const executedAt = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
  const markdown = [
    '### Playbook Run — ' + pb.title + ' (' + overallStatus.toUpperCase() + ')',
    '- **Executed (UTC):** ' + executedAt + ' · **Workspace:** ' + D.rootName + ' (' + files.length + ' files)',
    '- **Score:** ' + counts.pass + ' pass · ' + counts.warn + ' warn · ' + counts.fail + ' fail · ' + counts.info + ' review prompt(s)',
    '',
    ...results.map(r => '- [' + r.status.toUpperCase() + '] **' + r.label + '** — ' + r.detail)
  ].join('\n');
  return { playbookId: pb.id, title: pb.title, lens: pb.lens || '', executedAt, overallStatus, counts, results, markdown };
}

function renderPlaybooksPanel() {
  if (!showPlaybooksPanel) return '';
  const canEdit = Boolean(INITIAL.liveToken && !isNonAdminMember());
  const statusPillCls = st => st === 'pass' ? 'p-sage' : (st === 'fail' ? 'p-danger' : (st === 'warn' ? 'p-amber' : 'p-muted'));
  return `
    <section class="pb-panel" id="playbooksPanel" aria-label="Team Playbooks">
      <div class="row" style="gap:.45rem;flex-wrap:wrap">
        <span class="sec-lbl" style="margin:0">Team Playbooks (${playbooksList.length})</span>
        <span class="tiny muted">Repeatable plain-code checklists (0 AI math · 1-click verification on every drop)</span>
        <div class="spacer"></div>
        ${canEdit ? '<button class="icon-btn ' + (showPlaybookForm ? 'on' : '') + '" id="btnTogglePlaybookForm">' + (showPlaybookForm ? 'Cancel' : '+ New Playbook') + '</button>' : ''}
        <button class="icon-btn" id="btnClosePlaybooksPanel" title="Close Playbooks panel">×</button>
      </div>
      ${canEdit && showPlaybookForm ? `
        <form class="pb-form" id="playbookCreateForm">
          <div class="row" style="gap:.4rem;flex-wrap:wrap">
            <input class="ai-in" id="pbTitleIn" placeholder="Playbook title (e.g. Q4 Renewal Gate)" maxlength="80" style="flex:1;min-width:12rem" required aria-label="Playbook title">
            <input class="ai-in" id="pbDescIn" placeholder="Short description (optional)" maxlength="200" style="flex:1.4;min-width:14rem" aria-label="Playbook description">
          </div>
          <div class="row" style="gap:.65rem;flex-wrap:wrap;font-size:.79rem">
            <label class="row" style="gap:.25rem;cursor:pointer"><input type="checkbox" id="pbChkConflicts" checked> No open conflicts</label>
            <label class="row" style="gap:.25rem;cursor:pointer"><input type="checkbox" id="pbChkStale" checked> Fresh team decisions</label>
            <label class="row" style="gap:.25rem;cursor:pointer"><input type="checkbox" id="pbChkBaseline" checked> Baseline diff</label>
            <label class="row" style="gap:.25rem;cursor:pointer"><input type="checkbox" id="pbChkDups"> Zero duplicate keys</label>
            <label class="row" style="gap:.25rem;cursor:pointer"><input type="checkbox" id="pbChkFill"> Fill rate &ge; 80%</label>
          </div>
          <div class="row" style="gap:.4rem;flex-wrap:wrap">
            <input class="ai-in mono" id="pbFilePatIn" placeholder="Optional required filename substring (e.g. billing)" maxlength="80" style="flex:1;min-width:12rem" aria-label="Required filename substring">
            <input class="ai-in" id="pbPromptIn" placeholder="Optional 1-click Chat review prompt" maxlength="380" style="flex:1.4;min-width:14rem" aria-label="Optional Chat review prompt">
            <button type="submit" class="btn primary" id="btnSavePlaybook">Save Playbook</button>
          </div>
        </form>
      ` : ''}
      <div class="pb-grid">
        ${playbooksList.map(pb => {
          const isRunning = playbookRunBusyId === pb.id;
          const isLast = lastPlaybookRun && lastPlaybookRun.playbookId === pb.id;
          return `
            <div class="pb-card ${isLast ? 'active' : ''}">
              <div class="row" style="gap:.35rem">
                <strong style="font-size:.84rem;flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${h(pb.title)}">${h(pb.title)}</strong>
                <span class="pill ${pb.builtIn ? 'p-muted' : 'p-amber'}" title="${pb.builtIn ? 'Built-in Common Ground playbook (read-only)' : ('Shared custom playbook in CG_DATA_DIR/playbooks/ (unsigned · authored by ' + h(pb.createdBy || 'Team') + ')')}">${pb.builtIn ? 'Built-in' : 'Shared (unsigned)'}</span>
              </div>
              <div class="tiny muted" style="flex:1">${h(pb.description || (pb.checks.length + ' declarative check(s)'))}</div>
              <div class="row" style="margin-top:.2rem;gap:.35rem">
                <span class="tiny muted">${pb.checks.length} checks${!pb.builtIn && pb.createdBy ? (' · ' + h(pb.createdBy)) : ''}</span>
                <div class="spacer"></div>
                ${canEdit && !pb.builtIn ? '<button type="button" class="icon-btn" data-delete-playbook="' + h(pb.id) + '" title="Delete custom team playbook">Delete</button>' : ''}
                <button type="button" class="btn primary" data-run-playbook="${h(pb.id)}" ${isRunning ? 'disabled' : ''}>${isRunning ? 'Running…' : 'Run Check'}</button>
              </div>
            </div>
          `;
        }).join('')}
      </div>
      ${lastPlaybookRun ? `
        <div class="pb-run" id="playbookRunResult">
          <div class="row" style="gap:.45rem;flex-wrap:wrap;margin-bottom:.45rem">
            <span class="pill ${statusPillCls(lastPlaybookRun.overallStatus)}">${h(lastPlaybookRun.overallStatus.toUpperCase())}</span>
            <strong style="font-size:.86rem">${h(lastPlaybookRun.title)}</strong>
            <span class="tiny muted">${lastPlaybookRun.counts.pass} pass · ${lastPlaybookRun.counts.warn} warn · ${lastPlaybookRun.counts.fail} fail</span>
            <div class="spacer"></div>
            <button type="button" class="icon-btn" id="btnCopyPlaybookRun">Copy Report</button>
            ${INITIAL.liveToken ? '<button type="button" class="icon-btn" id="btnSavePlaybookRun">Save to outputs/</button>' : ''}
            <button type="button" class="icon-btn" id="btnClosePlaybookRun" title="Clear run output">×</button>
          </div>
          ${lastPlaybookRun.results.map(r => `
            <div class="pb-chk-row">
              <span class="pill ${statusPillCls(r.status)} pb-chk-pill">${h(r.status.toUpperCase())}</span>
              <div style="flex:1;min-width:0">
                <div style="font-weight:600">${h(r.label)}</div>
                <div class="tiny muted" style="margin-top:.12rem">${h(r.detail)}</div>
                ${(r.links && r.links.length) || r.prompt ? '<div class="row" style="margin-top:.32rem;gap:.3rem;flex-wrap:wrap">' +
                  (r.links || []).map(l => {
                    if (l.kind === 'finding') {
                      const liveFn = (D.findings || []).find(x => x.id === l.id || x.entityKey === l.label);
                      return liveFn
                        ? ('<button type="button" class="chip" data-open-finding="' + h(liveFn.id) + '">' + h(l.label) + ' →</button>')
                        : ('<span class="pill p-muted">' + h(l.label) + '</span>');
                    }
                    const liveFl = (D.files || []).find(x => x.id === l.id || x.name === l.label);
                    return liveFl
                      ? ('<button type="button" class="chip" data-open-file="' + h(liveFl.id) + '">' + h(l.label) + ' →</button>')
                      : ('<span class="pill p-muted">' + h(l.label) + '</span>');
                  }).join('') +
                  (r.prompt ? ('<button type="button" class="btn primary" data-ask-playbook-prompt="' + h(r.prompt) + '" title="Load this prompt into Chat so you can review and send it yourself">Draft in Chat →</button>') : '') +
                '</div>' : ''}
              </div>
            </div>
          `).join('')}
        </div>
      ` : ''}
    </section>
  `;
}

function triageHandledStorageKey() {
  return 'cg_triage_handled_v1::' + String((D && D.rootName) || 'workspace');
}
function loadLocalTriageHandled() {
  try {
    const raw = localStorage.getItem(triageHandledStorageKey());
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) ? parsed : {};
  } catch { return {}; }
}
function saveLocalTriageHandled(map) {
  try { localStorage.setItem(triageHandledStorageKey(), JSON.stringify(map || {})); } catch {}
}
function getActiveMessageTriage() {
  const skipped = (D && Array.isArray(D.skippedFiles) ? D.skippedFiles : null) || INITIAL.skippedFiles || [];
  if (INITIAL.liveToken && !INITIAL.activeRolePack && !isCustomImport && messageTriage && typeof messageTriage === 'object') {
    return messageTriage;
  }
  const base = (D && D.messageTriage) || messageTriage || null;
  if (!base && !skipped.some(s => String((s && s.ext) || '').toLowerCase() === '.eml')) return null;
  return applyTriageHandled(base, loadLocalTriageHandled(), skipped);
}
function hasAnyTriageMessages() {
  const tri = getActiveMessageTriage();
  return Boolean(tri && (tri.messageCount > 0 || tri.skippedEmlCount > 0));
}
function renderTriageToggleButton() {
  if (!hasAnyTriageMessages()) {
    return '<button class="icon-btn ' + (showTriagePanel && triagePanelTab === 'draft' ? 'on' : '') + '" id="btnToggleDraftCheck" aria-expanded="' + (showTriagePanel && triagePanelTab === 'draft' ? 'true' : 'false') + '" title="Check a draft bulletin or reply in plain code (pasted text not saved; AI reply saved in chat history)">✉ Check Draft</button>';
  }
  const tri = getActiveMessageTriage();
  const openN = (tri.items || []).filter(it => !it.handled && it.bucket !== 'likely-skip').length + (tri.skippedEmlCount || 0);
  return '<button class="icon-btn ' + (showTriagePanel ? 'on' : '') + '" id="btnToggleTriage" aria-expanded="' + (showTriagePanel ? 'true' : 'false') + '" title="Review loaded .eml messages or check a draft/reply">✉ Triage' + (openN ? (' (' + openN + ')') : '') + '</button>';
}
function renderTriageItemCard(it) {
  const matchChips = (it.workspaceMatches || []).slice(0, 4).map(m =>
    '<button type="button" class="md-cite-btn" data-cite-file="' + h(m.fileRel) + '" data-cite-line="' + Number(m.rowLine || 1) + '" title="Jump to ' + h(m.fileRel) + ' row ' + Number(m.rowLine || 1) + '">↗ ' + h(m.term) + ' · row ' + Number(m.rowLine || 1) + '</button>'
  ).join('');
  const signalChips = [];
  if (it.ctas && it.ctas.length) {
    signalChips.push('<button type="button" class="md-cite-btn" data-cite-file="' + h(it.rel) + '" data-cite-line="' + Number(it.ctas[0].para || 1) + '" data-cite-para="1" title="Jump to buried action at ¶' + Number(it.ctas[0].para || 1) + '">↗ Action ¶' + Number(it.ctas[0].para || 1) + '</button>');
  }
  if (it.deadlines && it.deadlines.length) {
    signalChips.push('<button type="button" class="md-cite-btn" data-cite-file="' + h(it.rel) + '" data-cite-line="' + Number(it.deadlines[0].para || 1) + '" data-cite-para="1" title="Jump to deadline at ¶' + Number(it.deadlines[0].para || 1) + '">↗ Deadline ¶' + Number(it.deadlines[0].para || 1) + '</button>');
  }
  if (it.questions && it.questions.length) {
    signalChips.push('<button type="button" class="md-cite-btn" data-cite-file="' + h(it.rel) + '" data-cite-line="' + Number(it.questions[0].para || 1) + '" data-cite-para="1" title="Jump to question at ¶' + Number(it.questions[0].para || 1) + '">↗ ' + it.questions.length + ' Question' + (it.questions.length === 1 ? '' : 's') + ' ¶' + Number(it.questions[0].para || 1) + '</button>');
  }
  if (it.cves && it.cves.length) {
    signalChips.push('<span class="pill p-danger">' + h(it.cves[0].id) + ' (¶' + Number(it.cves[0].para || 1) + ')</span>');
  }
  const attPills = (it.attachments || []).slice(0, 3).map(a =>
    '<span class="pill p-amber" title="Attachment metadata only — not parsed">📎 ' + h(a.filename || 'attachment') + ' (not read)</span>'
  ).join('');
  const isBusy = triageBusyRel === it.rel;
  return `
    <div class="tri-card ${it.priority === 'high' && !it.handled ? 'high' : ''} ${it.handled ? 'handled' : ''}" data-triage-item="${h(it.rel)}">
      <div class="row" style="gap:.38rem;flex-wrap:wrap;align-items:flex-start">
        <div style="flex:1;min-width:12rem">
          <div class="tri-subj">${h(it.subject || '(no subject)')}</div>
          <div class="tri-meta mono">${h(it.rel)}${it.from ? (' · ' + h(it.from)) : ''}${it.date ? (' · ' + h(it.date)) : ''}</div>
        </div>
        ${it.priority === 'high' && !it.handled ? '<span class="pill p-amber">High Priority</span>' : ''}
        ${it.isForwarded ? '<span class="pill p-sky">Forwarded</span>' : ''}
        ${it.bodyTruncated ? '<span class="pill p-danger" title="Message body exceeded 64 KB cap — remaining text was not read">Body Truncated</span>' : ''}
        ${it.handled ? '<span class="pill p-sage">✓ Handled</span>' : ''}
        <button type="button" class="btn" data-open-message-file="${h(it.fileId)}">Read Full →</button>
        <button type="button" class="btn ${it.handled ? '' : 'primary'}" data-toggle-triage-handled="1" data-triage-rel="${h(it.rel)}" data-triage-hash="${h(it.hash || '')}" data-triage-next="${it.handled ? '0' : '1'}" ${isBusy ? 'disabled' : ''}>${isBusy ? 'Saving…' : (it.handled ? 'Reopen' : '✓ Mark Handled')}</button>
      </div>
      ${Array.isArray(it.reasons) && it.reasons.length ? '<div class="tri-reasons">' + it.reasons.map(r => h(r)).join(' ') + '</div>' : ''}
      ${(matchChips || signalChips.length || attPills) ? '<div class="row" style="gap:.32rem;flex-wrap:wrap">' + signalChips.join('') + matchChips + attPills + '</div>' : ''}
    </div>
  `;
}
function renderDraftCheckCard(isLanding) {
  const res = draftCheckResult;
  const da = res && res.draftAudit ? res.draftAudit : null;
  const rc = res && res.replyCoverage ? res.replyCoverage : null;
  const hasDraft = Boolean(draftCheckText.trim() || draftCheckSubject.trim());
  const hasInc = Boolean(draftIncomingText.trim());
  let resultsHtml = '';
  if (da) {
    const rl = da.readingLoad || {};
    const st = da.structure || {};
    const wc = da.workspaceCheck || {};
    const statusPill = da.status === 'looks-scannable'
      ? '<span class="pill p-sage">Looks Scannable</span>'
      : (da.status === 'needs-tightening' ? '<span class="pill p-amber">Needs Tightening</span>' : '<span class="pill p-muted">Empty</span>');
    const matchChips = (wc.matchedItems || []).slice(0, 8).map(m =>
      '<button type="button" class="md-cite-btn" data-cite-file="' + h(m.fileRel) + '" data-cite-line="' + Number(m.rowLine || 1) + '" title="Jump to ' + h(m.fileRel) + ' row ' + Number(m.rowLine || 1) + '">↗ ' + h(m.term) + (m.rowCount ? (' (' + m.rowCount + (m.rowCountCapped ? '+' : '') + ' row' + (m.rowCount === 1 ? '' : 's') + ')') : '') + ' · ' + h(m.fileRel.split('/').pop()) + '</button>'
    ).join('');
    const partChips = (wc.partialMatches || []).slice(0, 4).map(m =>
      '<span class="pill p-muted" title="Partial word overlap with ' + h(m.fileRel) + ' row ' + Number(m.rowLine || 1) + '">~ ' + h(m.term) + '</span>'
    ).join('');
    const missChips = (wc.unmatchedIds || []).slice(0, 6).map(u =>
      '<span class="pill p-danger">' + h(u.id) + ' (not in loaded files)</span>'
    ).join('');
    resultsHtml += `
      <div class="dc-card" id="draftAuditCard">
        <div class="row" style="gap:.38rem;flex-wrap:wrap">
          <span class="sec-lbl" style="margin:0">Sender Draft Audit</span>
          ${statusPill}
          <span class="pill p-muted">${rl.wordCount || 0} words · ${h(rl.estimatedReadLabel || '0 sec')} read</span>
          <span class="pill p-muted">${rl.paragraphCount || 0} body ¶${rl.quotedOrFooterCount ? (' · ' + rl.quotedOrFooterCount + ' quoted/footer ignored') : ''}</span>
          <span class="pill ${st.buriedAction ? 'p-amber' : 'p-sage'}">${st.firstActionPara ? ('First action ¶' + st.firstActionPara + (st.buriedAction ? ' (buried)' : ' (upfront)')) : 'No action detected'}</span>
          <span class="pill ${st.missingAudienceGate ? 'p-amber' : (st.hasAudienceGate ? 'p-sage' : 'p-muted')}">${st.hasAudienceGate ? 'Audience gate in ¶1' : (st.missingAudienceGate ? 'Missing ¶1 audience gate' : 'No ¶1 audience gate')}</span>
        </div>
        ${Array.isArray(da.warnings) && da.warnings.length ? da.warnings.map(w => '<div class="dc-warn ' + (w.severity === 'info' ? 'info' : '') + '">' + h(w.message) + '</div>').join('') : ''}
        <div style="margin-top:.48rem">
          <div class="tiny muted" style="margin-bottom:.25rem">Workspace cross-check${wc.workspaceLoaded ? (' (' + wc.tabularFileCount + ' tabular file' + (wc.tabularFileCount === 1 ? '' : 's') + ' checked)') : ''}:</div>
          ${!wc.workspaceLoaded ? '<div class="tiny muted">' + h(wc.note || 'No workspace tables loaded.') + '</div>' : ((matchChips || partChips || missChips) ? '<div class="row" style="gap:.3rem;flex-wrap:wrap">' + matchChips + partChips + missChips + '</div>' : '<div class="tiny muted">No workspace terms or IDs matched in this draft.</div>')}
        </div>
      </div>
    `;
  }
  if (rc) {
    const hasPts = Boolean(rc.points && rc.points.length);
    const partialN = Number(rc.partialCount) || 0;
    const rcStatusPills = hasPts
      ? ('<span class="pill p-sage">' + (rc.matchedCount || 0) + ' matched terms</span>' +
        (partialN ? '<span class="pill p-amber">' + partialN + ' partial</span>' : '') +
        '<span class="pill ' + (rc.unaddressedCount ? 'p-amber' : 'p-sage') + '">' + (rc.unaddressedCount || 0) + ' unaddressed in draft</span>')
      : '<span class="pill p-amber">No asks detected — check by eye</span>';
    resultsHtml += `
      <div class="dc-card" id="replyCoverageCard">
        <div class="row" style="gap:.38rem;flex-wrap:wrap">
          <span class="sec-lbl" style="margin:0">Reply Coverage Check</span>
          <span class="pill p-muted">Keyword baseline only</span>
          ${rcStatusPills}
          ${rc.ignoredReplyQuotedZones ? '<span class="pill p-muted">' + rc.ignoredReplyQuotedZones + ' quoted reply zone(s) ignored</span>' : ''}
        </div>
        <div class="dc-warn info" style="margin-top:.4rem">${h(rc.disclaimer || 'Plain-code keyword and ID overlap only (not semantic proof).')}</div>
        ${rc.pointsTruncated ? '<div class="dc-warn">Showing first ' + rc.incomingPointCount + ' of ' + rc.totalDetectedPoints + ' detected incoming points.</div>' : ''}
        ${hasPts ? `
          <div class="dc-tbl-wrap">
            <table class="dc-tbl">
              <colgroup><col style="width:8%"><col style="width:14%"><col style="width:52%"><col style="width:26%"></colgroup>
              <thead><tr><th>¶</th><th>Type</th><th>Incoming Point</th><th>Lexical Check</th></tr></thead>
              <tbody>
                ${rc.points.map(pt => {
                  const pillHtml = pt.status === 'matched-terms'
                    ? '<span class="pill p-sage">matched</span>'
                    : (pt.status === 'partial-terms' ? '<span class="pill p-amber">partial</span>' : '<span class="pill p-amber">unaddressed</span>');
                  const matchedHtml = pt.matchedTerms && pt.matchedTerms.length ? ('<div class="tiny muted" style="margin-top:.2rem">' + h(pt.matchedTerms.join(', ')) + '</div>') : '';
                  const missingHtml = pt.missingIds && pt.missingIds.length ? ('<div class="tiny muted" style="margin-top:.2rem">missing: ' + h(pt.missingIds.join(', ')) + '</div>') : '';
                  return '<tr><td class="mono">¶' + Number(pt.para || 1) + '</td><td>' + h(pt.kind) + '</td><td>' + h(pt.text) + '</td><td>' + pillHtml + matchedHtml + missingHtml + '</td></tr>';
                }).join('')}
              </tbody>
            </table>
          </div>
        ` : '<div class="dc-warn" style="margin-top:.4rem">No asks were detected in the incoming message — check by eye to make sure nothing was missed.</div>'}
      </div>
    `;
  }
  const canStageDraft = Boolean(draftCheckText.trim());
  const canStageReply = Boolean(draftIncomingText.trim());
  return `
    <div class="tri-panel" id="${isLanding ? 'landingDraftCheckPanel' : 'draftCheckPanel'}" aria-label="Check Draft or Reply">
      <div class="row" style="gap:.42rem;flex-wrap:wrap">
        <span class="sec-lbl" style="margin:0">Check My Draft / Reply</span>
        <span class="pill p-sage" title="Pasted text is not saved to workspace files, outputs/, or chat history. If you send it to Chat with an AI model, the AI reply (including anything it quotes) is saved in chat history.">🔒 Pasted text not saved · AI reply saved in chat</span>
        <div class="spacer"></div>
        <button class="icon-btn" id="${isLanding ? 'btnCloseLandingDraftCheck' : 'btnCloseTriagePanel'}" title="Close Draft / Reply Check">×</button>
      </div>
      <div class="tiny muted" style="margin-top:.28rem">Audit reading load, buried actions, audience gates, workspace IDs, or reply coverage in plain code — no AI required. Pasted text is not saved; any AI reply sent to Chat is saved in chat history.</div>
      <div style="margin-top:.52rem">
        <label class="dc-lbl" for="draftSubjectIn">Subject (optional)</label>
        <input class="ai-in" id="draftSubjectIn" value="${h(draftCheckSubject)}" placeholder="e.g. Action required: BirchVPN upgrade by Friday">
      </div>
      <div class="dc-grid">
        <div>
          <label class="dc-lbl" for="draftTextIn">Your Draft / Reply</label>
          <textarea class="dc-ta" id="draftTextIn" placeholder="Paste your draft notice, bulletin, or reply here…">${h(draftCheckText)}</textarea>
        </div>
        <div>
          <label class="dc-lbl" for="draftIncomingIn">Incoming Message (optional — for Reply Coverage)</label>
          <textarea class="dc-ta" id="draftIncomingIn" placeholder="Paste the email or thread you are replying to…">${h(draftIncomingText)}</textarea>
        </div>
      </div>
      <div class="row" style="gap:.42rem;flex-wrap:wrap;margin-top:.55rem">
        <button type="button" class="btn primary" id="btnRunDraftCheck" ${draftCheckBusy ? 'disabled' : ''}>${draftCheckBusy ? 'Checking…' : 'Run Plain-Code Check'}</button>
        <button type="button" class="btn" id="btnClearDraftCheck">Clear</button>
        ${INITIAL.liveToken && res && (da || rc) ? '<button type="button" class="btn" id="btnShareDraftCheckToRoom" title="Share only sanitized plain-code check summary (never raw pasted draft)">Share Summary to Room</button>' : ''}
        <div class="spacer"></div>
        <button type="button" class="btn" id="btnStageDraftTopCard" ${canStageDraft ? '' : 'disabled'} title="Stage an ephemeral prompt in Chat without sending">Stage Skimmer-Safe Top Card in Chat →</button>
        <button type="button" class="btn" id="btnStageReplyVerify" ${canStageReply ? '' : 'disabled'} title="Stage an ephemeral prompt in Chat to verify meaning-level coverage without sending">Verify Reply Coverage in Chat →</button>
      </div>
      ${resultsHtml}
    </div>
  `;
}

function renderTriagePanel() {
  if (!showTriagePanel) return '';
  const hasEml = hasAnyTriageMessages();
  const activeTab = (!hasEml || triagePanelTab === 'draft') ? 'draft' : 'triage';
  if (!hasEml) return renderDraftCheckCard(false);
  const tri = getActiveMessageTriage();
  const c = tri.counts || {};
  const handledN = (tri.items || []).filter(it => it.handled).length;
  const appliesItems = (tri.items || []).filter(it => it.bucket === 'applies');
  const reviewItems = (tri.items || []).filter(it => it.bucket === 'needs-review');
  const skipItems = (tri.items || []).filter(it => it.bucket === 'likely-skip');
  const openN = (tri.items || []).filter(it => !it.handled && it.bucket !== 'likely-skip').length + (tri.skippedEmlCount || 0);
  if (activeTab === 'draft') {
    return `
      <section aria-label="Message Triage and Draft Check">
        <div class="row" style="margin-bottom:.42rem;gap:.45rem">
          <div class="dc-tabs" role="tablist" aria-label="Message tools">
            <button role="tab" aria-selected="false" data-triage-tab="triage">Triage Incoming${openN ? (' (' + openN + ')') : ''}</button>
            <button class="on" role="tab" aria-selected="true" data-triage-tab="draft">Check Draft / Reply</button>
          </div>
        </div>
        ${renderDraftCheckCard(false)}
      </section>
    `;
  }
  return `
    <section class="tri-panel" id="triagePanel" aria-label="Whole-Message Triage">
      <div class="row" style="gap:.45rem;flex-wrap:wrap">
        <div class="dc-tabs" role="tablist" aria-label="Message tools">
          <button class="on" role="tab" aria-selected="true" data-triage-tab="triage">Triage Incoming${openN ? (' (' + openN + ')') : ''}</button>
          <button role="tab" aria-selected="false" data-triage-tab="draft">Check Draft / Reply</button>
        </div>
        <span class="pill p-amber">${c.applies || 0} applies</span>
        <span class="pill p-sky">${c.needsReview || 0} needs review</span>
        <span class="pill p-muted">${c.likelySkip || 0} likely skip</span>
        ${handledN ? '<span class="pill p-sage">' + handledN + ' handled</span>' : ''}
        <div class="spacer"></div>
        <button class="icon-btn" id="btnCloseTriagePanel" title="Close Message Triage">×</button>
      </div>
      ${INITIAL.isTeamMode && !INITIAL.activeRolePack ? '<div class="tri-notice">Shared Team Mode: loaded <code>.eml</code> files are visible to team members who share this workspace. Your <strong>Handled</strong> checkmarks stay private to your account.</div>' : ''}
      ${tri.skippedEmlCount ? '<div class="tri-notice warn"><strong>' + tri.skippedEmlCount + ' .eml file(s) were skipped (e.g. over 5 MB) and NOT read.</strong> Open large messages directly in your mail client so nothing is missed.</div>' : ''}
      ${appliesItems.length ? '<div class="tri-sec"><div class="sec-lbl" style="margin:0">Applies to Workspace (' + appliesItems.length + ')</div>' + appliesItems.map(renderTriageItemCard).join('') + '</div>' : ''}
      ${reviewItems.length ? '<div class="tri-sec"><div class="sec-lbl" style="margin:0">Needs Review (' + reviewItems.length + ')</div>' + reviewItems.map(renderTriageItemCard).join('') + '</div>' : ''}
      ${skipItems.length ? `
        <div class="tri-sec">
          <div class="row" style="gap:.4rem">
            <span class="sec-lbl" style="margin:0">Likely Skip — Verified Broadcasts (${skipItems.length})</span>
            <span class="tiny muted">List headers · 0 workspace matches · 0 detected actions or deadlines</span>
            <div class="spacer"></div>
            <button class="calm-link" id="btnToggleTriageSkips" aria-expanded="${showTriageSkips ? 'true' : 'false'}">${showTriageSkips ? 'Hide ▴' : 'Show ▾'}</button>
          </div>
          ${showTriageSkips ? skipItems.map(renderTriageItemCard).join('') : ''}
        </div>
      ` : ''}
    </section>
  `;
}

function renderHomeView() {
  const s = D.summary;
  const vFiles = visibleFiles();
  const vEdges = visibleEdges();
  const hasFindings = (D.findings || []).length > 0;
  const keyFiles = [...(D.files || [])].sort((a, b) => b.recordCount - a.recordCount).slice(0, 3);
  const anyWidgetOn = Object.keys(DEFAULT_HOME_WIDGETS).some(k => Boolean(homeWidgets[k]));
  const isLiteralBlank = !anyWidgetOn && !homePins.length;

  return `
    <section class="hero">
      <div class="row">
        <h2 style="margin:0">Home</h2>
        <span class="pill p-muted" title="Read-only source folder: ${h(D.rootName)}">${h(D.rootName)}</span>
        ${currentUser && currentUser.authMode !== 'local-token' ? '<span class="pill p-sage" title="Your private Home layout, pins, and chat history are isolated per user">' + h(currentUser.displayName) + '</span>' : ''}
        <div class="spacer"></div>
        ${renderTriageToggleButton()}
        <button class="icon-btn ${showPlaybooksPanel ? 'on' : ''}" id="btnTogglePlaybooks" aria-expanded="${showPlaybooksPanel ? 'true' : 'false'}" title="Run repeatable plain-code Team Playbook checklists">Playbooks</button>
        <button class="icon-btn" id="btnOpenLivingBrief" title="Export a Living Reproducible Brief (Markdown or offline HTML) from live pins, team decisions &amp; plain-code totals">Living Brief</button>
        <button class="icon-btn ${showCustomizeHome ? 'on' : ''}" id="btnCustomizeHome" aria-expanded="${showCustomizeHome ? 'true' : 'false'}" title="Pick a starter template or toggle Home widgets">Customize ${showCustomizeHome ? '▴' : '▾'}</button>
        <button class="icon-btn" id="btnSwitchFocus" title="Return to the 1 / 2 / 3 Start Sheet">Start Sheet</button>
      </div>
      ${showCustomizeHome ? `
        <div class="home-custom-bar" aria-label="Customize Home widgets">
          <span class="bi-lbl">Templates</span>
          <button class="chip" data-apply-home-tpl="finops">Budget &amp; FinOps</button>
          <button class="chip" data-apply-home-tpl="itops">IT &amp; Operations</button>
          <button class="chip" data-apply-home-tpl="exec">Executive Summary</button>
          <div class="spacer"></div>
          <button class="calm-link" id="btnSaveHomeDefault" title="Use this widget layout as the starting default for new workspaces in this browser">Save as default</button>
          <button class="calm-link" id="btnResetHomeWidgets" title="Turn off all Home widgets for a literal blank slate (keeps your pinned cards)">Blank slate</button>
        </div>
        <div class="home-custom-bar" style="margin-top:.35rem" aria-label="Toggle individual Home widgets">
          <span class="bi-lbl">Widgets</span>
          <button class="chip ${homeWidgets.pulse ? 'on' : ''}" data-home-widget="pulse">Workspace Pulse</button>
          <button class="chip ${homeWidgets.keyFiles ? 'on' : ''}" data-home-widget="keyFiles">Key Files (top 3)</button>
          <button class="chip ${homeWidgets.bi ? 'on' : ''}" data-home-widget="bi">BI Visuals</button>
          <button class="chip ${homeWidgets.totals ? 'on' : ''}" data-home-widget="totals">Numeric Totals</button>
          <button class="chip ${homeWidgets.actions ? 'on' : ''}" data-home-widget="actions">Action Items (${D.findings.length})</button>
          <button class="chip ${homeWidgets.files ? 'on' : ''}" data-home-widget="files">Top Files</button>
          <button class="chip ${homeWidgets.flow ? 'on' : ''}" data-home-widget="flow">Flow Map (${vEdges.length})</button>
          <button class="chip ${homeWidgets.notes ? 'on' : ''}" data-home-widget="notes">Quick Notes</button>
        </div>
        <div class="tiny muted" style="margin-top:.35rem">Saved per workspace (<span class="mono">${h(D.rootName)}</span>) · overrides browser default</div>
      ` : ''}
    </section>

    ${renderTriagePanel()}
    ${renderPlaybooksPanel()}
    ${renderChangeDigestCard(false)}

    ${homeWidgets.pulse ? `
      <div class="row" style="margin:0 0 .35rem">
        <span class="sec-lbl" style="margin:0">Workspace Pulse</span>
        <span class="pill p-muted" title="Computed automatically from your parsed workspace files">auto-suggested</span>
      </div>
      <div class="pulse-grid" aria-label="Workspace pulse">
        <button class="pulse-card" data-tab="files">
          <div class="pulse-k">Items Loaded</div>
          <div class="pulse-v">${s.filesCount}</div>
          <div class="pulse-s">${s.formats.length} format${s.formats.length === 1 ? '' : 's'} · ${s.recordsCount} rows</div>
        </button>
        <button class="pulse-card" data-tab="entities">
          <div class="pulse-k">Cross-File Links</div>
          <div class="pulse-v">${s.linksCount}</div>
          <div class="pulse-s">${s.entitiesCount} shared match${s.entitiesCount === 1 ? '' : 'es'}</div>
        </button>
        <button class="pulse-card" data-tab="findings">
          <div class="pulse-k">Items to Review</div>
          <div class="pulse-v" style="color:${s.findingsCount ? 'var(--amber)' : 'var(--sage)'}">${s.findingsCount}</div>
          <div class="pulse-s">${s.costImpact ? (h(s.costImpact.monthlyFormatted) + '/mo flagged') : (s.findingsCount ? 'Inspect findings' : '0 conflicts')}</div>
        </button>
        <button class="pulse-card" ${INITIAL.liveToken && isLocalOwnerSession() ? 'id="btnOpenOutputsDir"' : 'data-jump-kind="export" data-jump-id="email"'}>
          <div class="pulse-k">Saved Outputs</div>
          <div class="pulse-v" style="color:var(--sage)">${savedOutputs.length}</div>
          <div class="pulse-s">${INITIAL.liveToken && isLocalOwnerSession() ? 'Open outputs/ folder' : 'Action Pack &amp; exports'}</div>
        </button>
      </div>
    ` : ''}

    ${homeWidgets.keyFiles && keyFiles.length ? `
      <div class="key-files-strip" aria-label="Key files quick access">
        <span class="bi-lbl">Key Files</span>
        <span class="pill p-muted" title="Auto-suggested by largest parsed row count (not user-pinned)">auto-suggested</span>
        ${keyFiles.map(fl => '<button class="key-file-pill" data-open-file="' + h(fl.id) + '" title="' + h(fl.rel) + ' (' + fl.recordCount + ' rows)"><span class="fmt fmt-' + h(fl.format) + '">' + h(fl.format) + '</span><span class="key-file-name">' + h(fl.name) + '</span><span class="tiny muted">' + fl.recordCount + 'r</span></button>').join('')}
        <button class="calm-link" data-tab="files">All ${D.files.length} →</button>
      </div>
    ` : ''}

    ${homePins.length ? renderHomePinsHtml() : ''}

    ${isLiteralBlank ? `
      <div class="tiny muted" id="homeBlankState" style="padding:1.4rem .2rem;border-bottom:1px solid var(--border)">
        Home is blank — only widgets you turn on and cards you pin appear here. Open <button class="calm-link" data-open-customize-home="1" style="padding:0">Customize ▾</button> to add widgets, or click <strong>☆ Show on Home</strong> on any file or <button class="calm-link" data-tab="visuals" style="padding:0">Visual</button>.
      </div>
    ` : ''}

    ${homeWidgets.notes ? `
      <section class="cc-panel" style="margin-bottom:.8rem">
        <div class="row" style="margin-bottom:.4rem">
          <h3 style="margin:0">Quick Notes</h3>
          <span class="tiny muted">Saved locally in your browser · source files untouched</span>
        </div>
        <textarea class="notes-pad" id="homeNotesPad" placeholder="Jot down questions, variances, or follow-ups for this review...">${h(homeNotesText)}</textarea>
      </section>
    ` : ''}

    ${homeWidgets.bi ? `
      <div class="row" style="margin:0 0 .45rem">
        <span class="sec-lbl" style="margin:0">BI Visuals</span>
        <div class="spacer"></div>
        <button class="chip ${biVisuals.treemap ? 'on' : ''}" data-bi-vis="treemap">Treemap</button>
        <button class="chip ${biVisuals.bars ? 'on' : ''}" data-bi-vis="bars">Bars</button>
      </div>
      ${buildTreemapHtml(vFiles)}
    ` : ''}
    ${homeWidgets.actions && hasFindings ? `
      <div class="row" style="margin:.8rem 0 .45rem">
        <span class="sec-lbl" style="margin:0">Open Action Items (${D.findings.length})</span>
        <div class="spacer"></div>
        <button class="btn primary" data-jump-kind="export" data-jump-id="email">Outputs →</button>
      </div>
      ${renderFindingCards(D.findings)}
    ` : ''}
    ${homeWidgets.totals ? renderUniversalRollupPanel() : ''}
    ${homeWidgets.files ? renderTopFilesWidget() : ''}
    ${homeWidgets.flow ? renderMapView() : ''}
  `;
}

function renderFocusView() {
  const fm = focusMeta(activeFocus);
  const list = findingsForFocus(activeFocus);
  const s = D.summary;

  if (focusViewMode === 'treemap') {
    const vFiles = visibleFiles();
    const vEdges = visibleEdges();
    return `
      <section class="hero">
        <div class="row">
          <h2 style="margin:0">${h(fm.label)}<span class="tip-i" tabindex="0" title="Slice any dataset by dollar metric, category, record count, or file size in plain code. Toggle which BI visual aids you want to display.">?</span></h2>
          <div class="spacer"></div>
          <span class="bi-lbl">Visuals</span>
          <button class="chip ${biVisuals.treemap ? 'on' : ''}" data-bi-vis="treemap" title="Proportional nested blocks">Treemap</button>
          <button class="chip ${biVisuals.bars ? 'on' : ''}" data-bi-vis="bars" title="Ranked horizontal bars for exact comparison">Bars</button>
          <button class="chip ${biVisuals.totals ? 'on' : ''}" data-bi-vis="totals" title="Plain-code numeric totals & duplicate checks">Totals</button>
          <button class="chip ${biVisuals.flow ? 'on' : ''}" data-bi-vis="flow" title="3-column X-Ray flow map & schema threads">Flow (${vEdges.length})</button>
        </div>
      </section>
      ${buildTreemapHtml(vFiles)}
      ${biVisuals.totals ? renderUniversalRollupPanel() : ''}
      ${biVisuals.flow ? renderMapView() : ''}
    `;
  }

  if (focusViewMode === 'table') {
    return `
      <section class="hero">
        <div class="row">
          <span class="pill p-sage">${h(fm.practice)}</span>
          <span class="pill p-muted">${list.length} item(s)</span>
          <div class="spacer"></div>
          <button class="btn primary" data-jump-kind="export" data-jump-id="${activeFocus === 'assets' ? 'tickets' : activeFocus === 'executive' ? 'brief' : 'email'}">Open Action Pack →</button>
        </div>
        <h2>${h(fm.label)}</h2>
      </section>
      ${activeFocus === 'spend' ? renderCostCenterTable() : ''}
      <div class="tbl-wrap">
        <table>
          <colgroup><col style="width:20%"><col style="width:22%"><col style="width:16%"><col style="width:30%"><col style="width:12%"></colgroup>
          <thead><tr><th>Category</th><th>Entity</th><th>Formats</th><th>Cross-Format Evidence</th><th>Status</th></tr></thead>
          <tbody>
            ${list.length ? list.map(fn => {
              const cls = fn.severity === 'exception' ? 'p-sage' : fn.severity === 'drift' ? 'p-danger' : 'p-amber';
              return `
                <tr class="click-row" data-open-finding="${h(fn.id)}">
                  <td><span class="pill ${cls}">${h(fn.label)}</span>${fmtFindingCostClient(fn, { suffix: '/mo' }) ? '<div class="tiny mono" style="margin-top:.2rem">' + h(fmtFindingCostClient(fn, { suffix: '/mo' })) + '</div>' : ''}</td>
                  <td class="mono">${h(fn.entityKey)}</td>
                  <td><div class="row">${fn.formats.map(ft => '<span class="fmt fmt-' + h(ft) + '">' + h(ft) + '</span>').join('')}</div></td>
                  <td>${h(fn.summary)}</td>
                  <td>${renderTeamDecisionPill(fn, '<span class="cta">Inspect →</span>')}</td>
                </tr>
              `;
            }).join('') : '<tr><td colspan="5" class="muted tiny">No cross-system contradictions flagged in this view — see numeric totals below or click Files in the toolbar to inspect parsed tables.</td></tr>'}
          </tbody>
        </table>
      </div>
      ${(activeFocus === 'spend' || !list.length) ? renderUniversalRollupPanel() : ''}
    `;
  }

  // Calm default: Cards view (with Executive rollup or Cost Center table when relevant)
  if (activeFocus === 'executive') {
    return renderKpis() + renderCostCenterTable() + renderUniversalRollupPanel() + `
      <div class="row" style="margin:.8rem 0 .55rem">
        <span class="sec-lbl" style="margin:0">Priority Cross-System Findings (${list.length})</span>
        <div class="spacer"></div>
        <button class="btn primary" data-jump-kind="export" data-jump-id="brief">Open Executive Brief &amp; Action Pack →</button>
      </div>
      ${renderFindingCards(list)}
    `;
  }

  return `
    <section class="hero">
      <div class="row">
        <span class="pill p-sage">${h(fm.practice)}</span>
        <span class="pill p-muted">${list.length} focused item${list.length === 1 ? '' : 's'}</span>
        ${activeFocus === 'spend' && s.costImpact ? '<span class="pill p-amber">' + h(s.costImpact.monthlyFormatted) + '/mo (' + h(s.costImpact.annualizedFormatted) + '/yr)</span>' : ''}
        <div class="spacer"></div>
        ${renderTriageToggleButton()}
        <button class="icon-btn ${showPlaybooksPanel ? 'on' : ''}" id="btnTogglePlaybooks" aria-expanded="${showPlaybooksPanel ? 'true' : 'false'}" title="Run repeatable plain-code Team Playbook checklists">Playbooks</button>
        ${D.findings.length ? '<button class="btn primary" data-jump-kind="export" data-jump-id="' + (activeFocus === 'assets' ? 'tickets' : 'email') + '">' + (activeFocus === 'assets' ? 'ITSM Tickets →' : 'Action Pack →') + '</button>' : ''}
      </div>
      <h2>${h(fm.label)}<span class="tip-i" tabindex="0" title="${h(fm.desc)}${list.length ? ' Click any item to inspect raw records and resolve with a / b / c.' : ''}">?</span></h2>
    </section>
    ${renderTriagePanel()}
    ${renderPlaybooksPanel()}
    ${activeFocus === 'spend' ? (renderCostCenterTable() + renderUniversalRollupPanel()) : ''}
    ${renderFindingCards(list)}
    ${(activeFocus !== 'spend' && !list.length) ? renderUniversalRollupPanel() : ''}
  `;
}

function renderMapView() {
  const vFiles = visibleFiles();
  const vFinds = visibleFindings();
  const vEdges = visibleEdges();
  const shownFolders = D.folders.filter(fo => (!folderFilter || fo.path === folderFilter) && vFiles.some(f => f.folder === fo.path));

  const filters = [
    ['all', 'All Threads'],
    ['person', 'Person / Email'],
    ['asset', 'Asset Tag'],
    ['cost_center', 'Cost Center'],
    ['value_overlap', 'Value Match'],
    ['conflicts', 'Conflicts Only']
  ];

  const flowHtml = `
    <section class="canvas-wrap" id="mapCanvas">
      <svg class="wires" id="wireSvg" aria-hidden="true"></svg>
      <div class="map-grid">
        <div>
          <h3 class="col-head"><span>1 · Subfolders</span><span>${shownFolders.length}</span></h3>
          <div class="col-stack">
            ${shownFolders.map(fo => `
              <button class="node ${folderFilter === fo.path ? 'sel' : ''}" data-folder-node="${h(fo.path)}" data-click-folder="${h(fo.path)}">
                <div class="node-title"><span>${h(fo.path === '.' ? '(root)' : fo.path + '/')}</span></div>
                <div class="node-meta">
                  ${fo.formats.map(ft => '<span class="fmt fmt-' + h(ft) + '">' + h(ft) + '</span>').join('')}
                  <span class="tiny muted">${fo.recordCount}r</span>
                </div>
              </button>
            `).join('')}
          </div>
        </div>
        <div>
          <h3 class="col-head"><span>2 · File Architectures</span><span>${vFiles.length}</span></h3>
          <div class="col-stack">
            ${vFiles.map(fl => {
              const linkCount = D.edges.filter(e => e.fromId === fl.id || e.toId === fl.id).length;
              const dims = Object.keys(fl.joinFields || {});
              return `
                <button class="node" data-file-node="${h(fl.id)}" data-open-file="${h(fl.id)}">
                  <div class="node-title"><span class="fmt fmt-${h(fl.format)}">${h(fl.format)}</span><span>${h(fl.name)}</span></div>
                  <div class="node-sub mono">${h(fl.folder === '.' ? '' : fl.folder + '/')} · ${h(fl.structurePath)}</div>
                  <div class="node-meta">
                    <span class="pill p-muted">${fl.recordCount}r</span>
                    ${dims.map(d => '<span class="pill p-sky">' + h(d.replace('_', ' ')) + '</span>').join('')}
                    ${linkCount ? '<span class="tiny muted">' + linkCount + ' links</span>' : '<span class="tiny muted">' + h(fl.role) + '</span>'}
                  </div>
                </button>
              `;
            }).join('')}
          </div>
        </div>
        <div>
          <h3 class="col-head"><span>3 · Findings &amp; Exceptions</span><span>${vFinds.length}</span></h3>
          <div class="col-stack">
            ${vFinds.length ? vFinds.map(fn => {
              const res = R[fn.id];
              const isDone = res && res.status === 'resolved';
              const badgeCls = fn.severity === 'exception' ? 'p-sage' : fn.severity === 'drift' ? 'p-danger' : 'p-amber';
              return `
                <button class="node" data-finding-node="${h(fn.id)}" data-open-finding="${h(fn.id)}">
                  <div class="node-title">
                    <span class="pill ${badgeCls}">${h(fn.label)}</span>
                    ${fmtFindingCostClient(fn, { suffix: '/mo' }) ? '<span class="pill p-amber">' + h(fmtFindingCostClient(fn, { suffix: '/mo' })) + '</span>' : ''}
                    ${renderTeamDecisionPill(fn, '')}
                  </div>
                  <div class="node-sub mono">${h(fn.entityKey)}</div>
                  <div class="node-meta">
                    ${fn.formats.map(ft => '<span class="fmt fmt-' + h(ft) + '">' + h(ft) + '</span>').join('')}
                    <span class="spacer"></span>
                    <span class="cta">Inspect →</span>
                  </div>
                </button>
              `;
            }).join('') : '<div class="panel tiny muted">No cross-format findings in this filter.</div>'}
          </div>
        </div>
      </div>
    </section>
  `;

  return `
    <div class="map-bar">
      ${filters.map(([id, lbl]) => '<button class="chip ' + (dimFilter === id ? 'on' : '') + '" data-dim="' + id + '">' + lbl + '</button>').join('')}
      ${folderFilter ? '<button class="chip on" id="clearFolderChip">Folder: ' + h(folderFilter) + '/ ×</button>' : ''}
      <div class="spacer"></div>
      <div class="xray-hint" id="xrayHint">Hover any block, folder, or finding to X-ray threads · <strong>Click to peel open</strong></div>
    </div>
  ` + flowHtml + `
    <section class="threads-strip">
      <div class="row">
        <span class="sec-lbl" style="margin:0">Inferred Schema Join Threads (${vEdges.length})</span>
        <span class="tiny muted">Click any thread to inspect matched records across formats</span>
      </div>
      <div class="threads-list">
        ${vEdges.slice(0, 16).map(e => `
          <button class="thread-pill" data-edge-pill="${h(e.id)}" data-open-edge="${h(e.id)}">
            <span class="fmt fmt-${h(e.fromFormat)}">${h(e.fromFormat)}</span>
            <span class="mono">${h(e.fromField)}</span>
            <span class="muted">↔</span>
            <span class="fmt fmt-${h(e.toFormat)}">${h(e.toFormat)}</span>
            <span class="mono">${h(e.toField)}</span>
            <span class="pill p-sage">${e.sharedCount}</span>
          </button>
        `).join('')}
      </div>
    </section>
  `;
}

function renderFindingsView() {
  return renderKpis() + `
    <div class="tbl-wrap">
      <table>
        <colgroup><col style="width:19%"><col style="width:21%"><col style="width:16%"><col style="width:31%"><col style="width:13%"></colgroup>
        <thead><tr><th>Category</th><th>Entity</th><th>Formats</th><th>Cross-Format Finding</th><th>Status</th></tr></thead>
        <tbody>
          ${D.findings.map(fn => {
            const cls = fn.severity === 'exception' ? 'p-sage' : fn.severity === 'drift' ? 'p-danger' : 'p-amber';
            return `
              <tr class="click-row" data-open-finding="${h(fn.id)}">
                <td><span class="pill ${cls}">${h(fn.label)}</span>${fmtFindingCostClient(fn, { suffix: '/mo' }) ? '<div class="tiny mono" style="margin-top:.2rem">' + h(fmtFindingCostClient(fn, { suffix: '/mo' })) + '</div>' : ''}</td>
                <td class="mono">${h(fn.entityKey)}</td>
                <td><div class="row">${fn.formats.map(ft => '<span class="fmt fmt-' + h(ft) + '">' + h(ft) + '</span>').join('')}</div></td>
                <td>${h(fn.summary)}</td>
                <td>${renderTeamDecisionPill(fn, '<span class="cta">Resolve →</span>')}</td>
              </tr>
            `;
          }).join('')}
        </tbody>
      </table>
    </div>
  `;
}

function extractWebSnapshotMeta(fl) {
  const isSnap = String(fl.rel || '').includes('public-snapshots') || fl.role === 'public_web';
  if (!isSnap) return null;
  const raw = String(fl.rawPreview || '');
  const mHost = raw.match(/source_host:\s*([^\s\r\n>]+)/i) || raw.match(/host:\s*([^\s\r\n>]+)/i);
  const mAt = raw.match(/fetched_at:\s*([^\s\r\n>]+)/i);
  const tipParts = ['Public webpage snapshot (read-only local capture)'];
  if (mHost) tipParts.push('Host: ' + mHost[1]);
  if (mAt) tipParts.push('Fetched: ' + mAt[1]);
  return { tip: tipParts.join(' · ') };
}

function renderFilesTreeHtml() {
  const byFolder = new Map();
  for (const fl of D.files || []) {
    const fKey = fl.folder || '(root)';
    if (!byFolder.has(fKey)) byFolder.set(fKey, { folder: fKey, totalRows: 0, fileCount: 0, byFmt: new Map() });
    const fObj = byFolder.get(fKey);
    fObj.fileCount++;
    fObj.totalRows += fl.recordCount || 0;
    if (!fObj.byFmt.has(fl.format)) fObj.byFmt.set(fl.format, []);
    fObj.byFmt.get(fl.format).push(fl);
  }
  const folders = [...byFolder.values()].sort((a, b) => b.fileCount - a.fileCount || a.folder.localeCompare(b.folder));
  if (!folders.length) return '<div class="panel tiny muted">No parsed files in this workspace yet.</div>';
  return '<div class="ftree" id="fileTreePane">' + folders.map(fObj => {
    const fOpen = expandedTreeFolders.has(fObj.folder);
    const fmts = [...fObj.byFmt.entries()].sort((a, b) => b[1].length - a[1].length);
    return '<div class="ftree-folder">' +
      '<button class="ftree-head" data-tree-folder="' + h(fObj.folder) + '" aria-expanded="' + (fOpen ? 'true' : 'false') + '">' +
        '<span class="mono muted">' + (fOpen ? '▾' : '▸') + '</span>' +
        '<strong class="mono">' + h(fObj.folder) + '/</strong>' +
        '<span class="pill p-muted">' + fObj.fileCount + ' file' + (fObj.fileCount === 1 ? '' : 's') + '</span>' +
        '<span class="tiny muted">' + fObj.totalRows.toLocaleString('en-US') + ' rows</span>' +
        '<div class="spacer"></div>' +
        '<div class="row" style="gap:.22rem">' + fmts.slice(0, 4).map(([ft, list]) => '<span class="fmt fmt-' + h(ft) + '">' + h(ft) + ' ×' + list.length + '</span>').join('') + (fmts.length > 4 ? ('<span class="tiny muted">+' + (fmts.length - 4) + '</span>') : '') + '</div>' +
      '</button>' +
      (fOpen ? ('<div class="ftree-body">' + fmts.map(([ft, list]) => {
        const gKey = fObj.folder + '::' + ft;
        const gOpen = expandedTreeGroups.has(gKey) || list.length <= 5;
        const gRows = list.reduce((acc, x) => acc + (x.recordCount || 0), 0);
        return '<div>' +
          '<button class="ftree-fmt-head" data-tree-group="' + h(gKey) + '" aria-expanded="' + (gOpen ? 'true' : 'false') + '">' +
            '<span class="mono muted">' + (gOpen ? '▾' : '▸') + '</span>' +
            '<span class="fmt fmt-' + h(ft) + '">' + h(ft) + '</span>' +
            '<span>' + list.length + ' item' + (list.length === 1 ? '' : 's') + '</span>' +
            '<span class="tiny muted">· ' + gRows.toLocaleString('en-US') + ' rows</span>' +
          '</button>' +
          (gOpen ? ('<div class="ftree-files">' + list.map(fl => {
            const webMeta = extractWebSnapshotMeta(fl);
            return '<button class="ftree-file" data-open-file="' + h(fl.id) + '">' +
              '<span class="mono" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + h(fl.name) + '</span>' +
              (webMeta ? '<span class="pill p-sky" title="' + h(webMeta.tip) + '">🌐 Web</span>' : '') +
              '<div class="spacer"></div>' +
              '<span class="tiny muted">' + fl.recordCount.toLocaleString('en-US') + ' rows</span>' +
              '<span class="cta">→</span>' +
            '</button>';
          }).join('') + '</div>') : '') +
        '</div>';
      }).join('') + '</div>') : '') +
    '</div>';
  }).join('') + '</div>';
}

function renderFilesView() {
  const isTree = filesViewMode === 'tree';
  const toolbar = `
    <div class="row" style="margin-bottom:.7rem;gap:.45rem">
      <button class="chip ${isTree ? 'on' : ''}" data-files-view="tree">🌳 Folder Tree (${D.folders.length})</button>
      <button class="chip ${!isTree ? 'on' : ''}" data-files-view="table">☰ Flat Table (${D.files.length})</button>
      ${renderTriageToggleButton()}
      ${INITIAL.liveToken && !isNonAdminMember() ? '<button class="icon-btn ' + (showFilesFolderAdd ? 'on' : '') + '" id="btnToggleFilesFolder" aria-expanded="' + (showFilesFolderAdd ? 'true' : 'false') + '" title="Connect a read-only local folder, mounted SMB share (/Volumes/...), or OneDrive/SharePoint synced folder">+ Folder / Share</button>' : ''}
      ${!isNonAdminMember() ? '<button class="icon-btn ' + (showFilesUrl ? 'on' : '') + '" id="btnToggleFilesUrl" aria-expanded="' + (showFilesUrl ? 'true' : 'false') + '" title="Snapshot a public HTTPS webpage as a read-only local source">+ Public URL</button>' : ''}
      <div class="spacer"></div>
      ${isTree ? '<button class="calm-link" id="btnExpandAllTree">Expand all</button><button class="calm-link" id="btnCollapseAllTree">Collapse all</button>' : ''}
    </div>
  `;
  const statusBanner = renderSourceStatusBanner();
  const triageBanner = renderTriagePanel();
  const changeBanner = renderChangeDigestCard(true);
  const folderRow = showFilesFolderAdd ? renderFilesFolderConnectorPanel() : '';
  const urlRow = showFilesUrl ? renderPublicUrlIntakeRow('filesUrlIn', true) : '';
  if (isTree) {
    return statusBanner + triageBanner + changeBanner + toolbar + folderRow + urlRow + renderFilesTreeHtml();
  }
  return statusBanner + triageBanner + changeBanner + toolbar + folderRow + urlRow + `
    <div class="tbl-wrap">
      <table>
        <colgroup><col style="width:5.4rem"><col style="width:28%"><col style="width:16%"><col style="width:5.2rem"><col style="width:26%"><col style="width:6.2rem"></colgroup>
        <thead><tr><th>Format</th><th>Relative Path</th><th>Structure</th><th>Records</th><th>Detected Join Keys</th><th>Action</th></tr></thead>
        <tbody>
          ${D.files.map(fl => {
            const webMeta = extractWebSnapshotMeta(fl);
            return `
            <tr class="click-row" data-open-file="${h(fl.id)}">
              <td><span class="fmt fmt-${h(fl.format)}">${h(fl.format)}</span></td>
              <td class="mono">${h(fl.rel)}${webMeta ? ' <span class="pill p-sky" title="' + h(webMeta.tip) + '">🌐 Web</span>' : ''}</td>
              <td class="mono tiny muted">${h(fl.structurePath)}</td>
              <td>${fl.recordCount}</td>
              <td><div class="row">${Object.entries(fl.joinFields || {}).map(([dim, field]) => '<span class="pill p-sky">' + h(dim) + ': ' + h(field) + '</span>').join('') || '<span class="tiny muted">' + h(fl.role) + '</span>'}</div></td>
              <td><span class="cta">Inspect →</span></td>
            </tr>
          `; }).join('')}
        </tbody>
      </table>
    </div>
  `;
}

function renderEntitiesView() {
  return renderKpis() + `
    <div class="tbl-wrap">
      <table>
        <colgroup><col style="width:28%"><col style="width:14%"><col style="width:14%"><col style="width:30%"><col style="width:14%"></colgroup>
        <thead><tr><th>Unified Entity</th><th>Dimension</th><th>Presence</th><th>Architectures</th><th>Action</th></tr></thead>
        <tbody>
          ${D.entities.map(en => `
            <tr class="click-row" data-open-entity="${h(en.id)}">
              <td class="mono">${h(en.key)}</td>
              <td><span class="pill p-sky">${h(en.dimension.replace('_', ' '))}</span></td>
              <td>${en.fileCount} ${en.fileCount === 1 ? 'file' : 'files'} (${en.sources.length}r)</td>
              <td><div class="row">${en.formats.map(ft => '<span class="fmt fmt-' + h(ft) + '">' + h(ft) + '</span>').join('')}</div></td>
              <td><span class="cta">Stitch →</span></td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
  `;
}

function renderEvidenceCards(sources) {
  return `
    <div class="ev-grid">
      ${sources.map(src => `
        <div class="ev-card">
          <div class="ev-card-head">
            <div class="row">
              <span class="fmt fmt-${h(src.format)}">${h(src.format)}</span>
              <button class="ev-link mono" data-open-file="${h(src.fileId)}" title="${h(src.rel)}">${h(src.rel)}</button>
            </div>
            <button type="button" class="md-cite-btn" data-cite-file="${h(src.rel)}" data-cite-line="${Number(src.line) || 1}" title="Jump straight to row ${Number(src.line) || 1} in ${h(src.rel)}">↗ line ${src.line}</button>
          </div>
          <div class="kv">
            ${Object.entries(src.fields || {}).map(([k, v]) => {
              const vs = String(v ?? '');
              const low = vs.toLowerCase();
              let cls = '';
              if (/suspended|offboard|inactive|terminated/.test(low)) cls = 'hl-danger';
              else if (/active|deployed/.test(low) && (src.role === 'billing' || src.role === 'inventory')) cls = 'hl-amber';
              else if (/returned|approved|contractor|exception/.test(low) || src.role === 'exception') cls = 'hl-sage';
              else if (/^\$/.test(vs)) cls = 'hl-amber';
              return '<div class="k">' + h(k) + '</div><div class="v ' + cls + '">' + h(vs) + '</div>';
            }).join('')}
          </div>
        </div>
      `).join('')}
    </div>
  `;
}

function renderFindingDetail(id) {
  const fn = D.findings.find(x => x.id === id);
  if (!fn) return '<div class="panel">Finding not found.</div>';
  const res = R[fn.id];
  const ov = teamOverlayForFinding(fn);
  const badgeCls = fn.severity === 'exception' ? 'p-sage' : fn.severity === 'drift' ? 'p-danger' : 'p-amber';
  const openNext = D.findings.find(x => x.id !== fn.id && x.severity !== 'exception' && R[x.id] && R[x.id].status !== 'resolved');

  return `
    <section class="hero">
      <div class="row">
        <span class="pill ${badgeCls}">${h(fn.label)}</span>
        ${fmtFindingCostClient(fn, { suffix: '/mo' }) ? '<span class="pill p-amber">' + h(fmtFindingCostClient(fn, { suffix: '/mo' })) + ' (' + h(fmtFindingCostClient(fn, { multiplier: 12, suffix: '/yr' })) + ')</span>' : ''}
        ${fn.formats.map(ft => '<span class="fmt fmt-' + h(ft) + '">' + h(ft) + '</span>').join('')}
        <div class="spacer"></div>
        ${renderTeamDecisionPill(fn, '<span class="pill p-muted">Open</span>')}
      </div>
      <h2 class="mono">${h(fn.entityKey)}</h2>
      <p class="muted" style="margin:.15rem 0 0">${h(fn.summary)}</p>
    </section>
    ${ov ? `
      <div class="panel" style="margin-bottom:.75rem;padding:.58rem .78rem;border-color:${ov.stale || ov.hasConflict ? 'rgba(216,162,74,.48)' : 'rgba(94,168,126,.42)'}">
        <div class="row" style="gap:.45rem">
          <span class="pill ${ov.stale || ov.hasConflict ? 'p-amber' : 'p-sage'}">${ov.stale ? '⚠ Source Changed Since Decision' : (ov.hasConflict ? '⚠ Differing Team Choices (' + h((ov.conflictChoices || []).join(' vs ')) + ')' : '✓ Shared Team Decision')}</span>
          <span class="tiny"><strong>${h(ov.decidedBy)}</strong> chose Option <strong>${h(ov.chosen)}</strong>${ov.chosenText ? (': ' + h(ov.chosenText)) : ''}</span>
          <div class="spacer"></div>
          <span class="tiny mono muted">${h(ov.decidedAt || '')}</span>
        </div>
        ${ov.stale && Array.isArray(ov.changedFiles) && ov.changedFiles.length ? '<div class="tiny muted" style="margin-top:.28rem">Changed source file(s): <span class="mono">' + h(ov.changedFiles.join(', ')) + '</span> — inspect updated evidence and re-confirm below.</div>' : ''}
      </div>
    ` : ''}

    <div class="sec-lbl">Deconstructed Cross-Format Evidence (${fn.sources.length} records across ${fn.formats.length} architectures)</div>
    ${renderEvidenceCards(fn.sources)}

    <section class="res-box">
      <div class="sec-lbl">Choose Your Decision (Select a, b, or c · Edit wording inline)</div>
      ${['a', 'b', 'c'].map(k => `
        <div class="opt ${res.chosen === k ? 'chosen' : ''}" data-pick-opt="${k}">
          <span class="opt-k">${k}</span>
          <input class="opt-in" data-edit-opt="${k}" value="${h(res.opts[k])}" aria-label="Option ${k}">
        </div>
      `).join('')}
      ${(!INITIAL.liveToken || isLocalOwnerSession())
        ? `<label class="tiny muted" for="ratBox" style="display:block;margin-top:.55rem">Private rationale (optional — stays local only)</label>
      <textarea class="rat" id="ratBox" placeholder="Optional note explaining why you chose this option...">${h(res.rationale)}</textarea>`
        : `<div class="tiny muted" style="margin-top:.55rem">Local-only private rationales are only saved in local host owner sessions.</div>`}
      <div class="tiny muted" id="decisionImpactNote" style="margin-top:.5rem">${res.chosen ? ('Action Pack effect: ' + h(describeDecisionImpact(fn, res.chosen))) : 'Select option a, b, or c above to preview its effect in the Action Pack.'}</div>
      <div class="row" style="margin-top:.65rem">
        <button class="btn primary" id="btnMarkResolved" ${res.chosen ? '' : 'disabled'}>${res.status === 'resolved' ? ('Update Decision (' + h(res.chosen) + ')') : (res.chosen ? ('Confirm Decision (' + h(res.chosen) + ')') : 'Select a, b, or c to Confirm')}</button>
        ${res.status === 'resolved' ? '<button class="btn" id="btnReopenFinding" title="Clear local confirmation for this item">Reopen</button>' : ''}
        ${INITIAL.liveToken ? '<button class="btn" id="btnShareFindingToRoom" data-share-finding="' + h(fn.id) + '" title="Share this finding summary &amp; citations to a Shared Room">Share to Room</button>' : ''}
        ${openNext ? '<button class="btn" data-open-finding="' + h(openNext.id) + '">Next Open →</button>' : ''}
        <div class="spacer"></div>
        <span class="tiny mono muted">${h(fn.citations.slice(0, 2).join(' '))}</span>
      </div>
    </section>
  `;
}

function computeClientColumnProfiles(fl) {
  if (!fl) return [];
  if (Array.isArray(fl.columnProfiles) && fl.columnProfiles.length) return fl.columnProfiles;
  if (Array.isArray(fl._colProfilesCache)) return fl._colProfilesCache;
  const isDocPseudo = fl.format === 'PDF' || fl.format === 'RTF' || fl.format === 'PPTX' || /^(pdf|rtf|pptx)\./i.test(String(fl.structurePath || ''));
  if (isDocPseudo || !Array.isArray(fl.headers) || !fl.headers.length) return [];
  const srcRows = (fl.biData && Array.isArray(fl.biData.rows) && fl.biData.cols && fl.biData.cols.length >= fl.headers.length)
    ? getBiSourceRows(fl).rows
    : (Array.isArray(fl.records) ? fl.records.filter(r => !isSummaryRowBi(r && r.fields, fl.headers)) : []);
  if (!srcRows.length) return [];
  const totalRows = srcRows.length;
  const out = [];
  for (const hd of fl.headers.slice(0, 24)) {
    const counts = new Map();
    let filledCount = 0, capped = false;
    for (const r of srcRows) {
      const raw = String((r.fields && r.fields[hd]) ?? '').replace(/\s+/g, ' ').trim();
      if (!raw) continue;
      filledCount++;
      const key = raw.length > 160 ? raw.slice(0, 160) : raw;
      if (counts.has(key)) counts.set(key, counts.get(key) + 1);
      else if (counts.size < 2500) counts.set(key, 1);
      else capped = true;
    }
    const topValues = [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 3).map(([rawVal, count]) => ({
      value: rawVal,
      label: rawVal.length > 48 ? (rawVal.slice(0, 47) + '…') : rawVal,
      truncated: rawVal.length >= 160,
      count
    }));
    out.push({
      header: hd,
      totalRows,
      filledCount,
      nonEmpty: filledCount,
      fillPct: totalRows ? Math.round((filledCount / totalRows) * 100) : 0,
      distinctCount: counts.size,
      distinctCapped: capped,
      topValues
    });
  }
  fl._colProfilesCache = out;
  return out;
}

function ensureFileGridFor(fl) {
  if (!fl) return;
  if (fileGridState.fileId !== fl.id) {
    clearTimeout(fileSearchTimer);
    if (fileGridAbortCtrl) { try { fileGridAbortCtrl.abort(); } catch {} fileGridAbortCtrl = null; }
    fileGridReqSeq++;
    fileGridState = { fileId: fl.id, query: '', filterCol: '', filterVal: '', filterPrefix: false, sortCol: '', sortDir: 'asc', offset: 0, limit: 200, loading: false, liveResult: null };
  }
}

function scrollHighlightedRowIntoView() {
  if (!highlightedRow || !highlightedRow.line) return;
  const targetLine = Number(highlightedRow.line);
  requestAnimationFrame(() => {
    const rowEl = document.querySelector('tr[data-row-line="' + targetLine + '"]');
    if (rowEl && typeof rowEl.scrollIntoView === 'function') {
      rowEl.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
  });
}

function parseSortableNumberClient(raw, decComma) {
  let s = String(raw ?? '').trim();
  if (!s || /\d\s+\d/.test(s)) return null;
  s = s.replace(/[\u2212\u2013]/g, '-');
  let neg = false;
  for (let pass = 0; pass < 4; pass++) {
    const prev = s;
    s = s.trim();
    if (s.startsWith('(') && s.endsWith(')')) { neg = !neg; s = s.slice(1, -1).trim(); }
    if (s.endsWith('-')) { neg = !neg; s = s.slice(0, -1).trim(); }
    if (s.endsWith('%')) { s = s.slice(0, -1).trim(); }
    if (/^[-+]/.test(s)) { if (s[0] === '-') neg = !neg; s = s.slice(1).trim(); }
    if (/^[$€£]/.test(s)) { s = s.slice(1).trim(); }
    if (/[$€£]$/.test(s)) { s = s.slice(0, -1).trim(); }
    if (s === prev) break;
  }
  if (!s || !/^\d[\d.,]*$/.test(s)) return null;
  let norm = s;
  if (decComma === true) {
    if (/^\d{1,3}(?:\.\d{3})+(?:,\d+)?$/.test(s)) norm = s.replace(/\./g, '').replace(',', '.');
    else if (/^\d+,\d+$/.test(s)) norm = s.replace(',', '.');
    else if (/^\d{1,3}(?:\.\d{3})+$/.test(s)) norm = s.replace(/\./g, '');
    else if (s.includes(',')) return null;
  } else if (decComma === false) {
    if (/^\d{1,3}(?:,\d{3})+(?:\.\d+)?$/.test(s)) norm = s.replace(/,/g, '');
    else if (s.includes(',')) return null;
  } else {
    if (/^\d{1,3}(?:\.\d{3})+,\d+$/.test(s)) norm = s.replace(/\./g, '').replace(',', '.');
    else if (/^\d{1,3}(?:,\d{3})+(?:\.\d+)?$/.test(s)) norm = s.replace(/,/g, '');
    else if (/^\d+,\d{1,2}$/.test(s)) norm = s.replace(',', '.');
    else if (s.includes(',')) return null;
  }
  const n = Number(norm);
  return Number.isFinite(n) ? (neg ? -n : n) : null;
}

function parseSortableDateMsClient(raw) {
  const s = String(raw ?? '').trim();
  if (!s || s.length < 6 || s.length > 48) return null;
  if (/^\d{4}-\d{2}-\d{2}(?:[T\s]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?$/.test(s)) {
    const t = Date.parse(s);
    return Number.isFinite(t) ? t : null;
  }
  const mdy = s.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})$/);
  if (mdy) {
    const mo = Number(mdy[1]), dy = Number(mdy[2]), yr = Number(mdy[3]);
    if (mo >= 1 && mo <= 12 && dy >= 1 && dy <= 31) return Date.UTC(yr, mo - 1, dy);
  }
  if (/^(?:(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),?\s+)?(?:\d{1,2}\s+)?(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*[\s,]+\d{1,4}/i.test(s)) {
    const t = Date.parse(s);
    return Number.isFinite(t) ? t : null;
  }
  return null;
}

function buildFileGridTableHtml(fl, grid) {
  const showStart = grid.matchedRows ? (grid.offset + 1) : 0;
  const showEnd = Math.min(grid.matchedRows, grid.offset + grid.rows.length);
  const sortArrow = col => fileGridState.sortCol === col ? (fileGridState.sortDir === 'desc' ? ' ▼' : ' ▲') : '';
  const ariaSort = col => fileGridState.sortCol === col ? (fileGridState.sortDir === 'desc' ? 'descending' : 'ascending') : 'none';
  const useWideGrid = fl.headers.length >= 5;
  const colTags = useWideGrid
    ? ('<col style="width:4.6rem">' + fl.headers.map(() => '<col style="width:10.5rem">').join(''))
    : ('<col style="width:4.6rem">' + fl.headers.map(() => '<col style="width:' + Math.max(16, Math.floor(90 / Math.max(1, fl.headers.length))) + '%">').join(''));
  const pagerHtml = (grid.matchedRows > grid.limit) ? `
    <div class="row" style="margin-top:.55rem;gap:.45rem">
      <span class="tiny muted">Showing rows ${showStart}–${showEnd} of ${grid.matchedRows.toLocaleString('en-US')}</span>
      <div class="spacer"></div>
      <button class="btn" id="btnGridPrev" ${grid.offset <= 0 || fileGridState.loading ? 'disabled' : ''}>← Prev ${grid.limit}</button>
      <button class="btn" id="btnGridNext" ${showEnd >= grid.matchedRows || fileGridState.loading ? 'disabled' : ''}>Next ${grid.limit} →</button>
    </div>
  ` : '';
  return '<div class="tbl-wrap"><table class="' + (useWideGrid ? 'wide-grid' : '') + '"><colgroup>' + colTags + '</colgroup><thead><tr>' +
    '<th class="sort-col" aria-sort="' + ariaSort('__line') + '"><button type="button" class="th-sort-btn ' + (fileGridState.sortCol === '__line' ? 'active' : '') + '" data-grid-sort="__line" title="Sort by source row number"><span class="th-sort-lbl">Line' + sortArrow('__line') + '</span></button></th>' +
    fl.headers.map(hd => '<th class="sort-col" aria-sort="' + ariaSort(hd) + '"><button type="button" class="th-sort-btn ' + (fileGridState.sortCol === hd ? 'active' : '') + '" data-grid-sort="' + h(hd) + '" title="Sort by ' + h(hd) + '"><span class="th-sort-lbl">' + h(hd) + sortArrow(hd) + '</span></button></th>').join('') +
    '</tr></thead><tbody>' + (grid.rows.length ? grid.rows.map(r => {
      const isHl = Boolean(highlightedRow && highlightedRow.fileId === fl.id && Number(r.line) === Number(highlightedRow.line));
      return '<tr data-row-line="' + Number(r.line) + '"' + (isHl ? ' class="row-cited-hl"' : '') + '><td class="mono muted">' + r.line + '</td>' + fl.headers.map(hd => '<td>' + h(r.fields ? r.fields[hd] : '') + '</td>').join('') + '</tr>';
    }).join('') : '<tr><td colspan="' + (fl.headers.length + 1) + '" class="muted tiny">No rows match the current filter.</td></tr>') + '</tbody></table></div>' + pagerHtml;
}

function patchFileGridInPlace(fl) {
  const resEl = document.getElementById('fileGridResults');
  if (!resEl || !fl || cur().screen !== 'file' || cur().id !== fl.id) return false;
  const grid = getDisplayedFileRows(fl);
  resEl.innerHTML = buildFileGridTableHtml(fl, grid);
  const pill = document.getElementById('fileGridCountPill');
  if (pill) pill.textContent = fileGridState.loading ? 'Querying…' : (grid.matchedRows.toLocaleString('en-US') + ' of ' + grid.totalRows.toLocaleString('en-US') + ' rows');
  const askBtn = document.getElementById('btnAskFilteredRows');
  if (askBtn) {
    askBtn.textContent = 'Ask Chat (' + grid.matchedRows + ')';
    askBtn.title = 'Scope the Chat pane to these ' + grid.matchedRows + ' row(s)';
  }
  const hasAct = Boolean(fileGridState.query || (fileGridState.filterCol && fileGridState.filterVal) || fileGridState.sortCol || (highlightedRow && highlightedRow.fileId === fl.id));
  const clrBtn = document.getElementById('btnClearFileGrid');
  if (clrBtn) clrBtn.hidden = !hasAct;
  if (fileGridState.filterCol && grid.distinctValues && Array.isArray(grid.distinctValues)) {
    const valSel = document.getElementById('fileFilterValSel');
    if (valSel) {
      const choices = [...grid.distinctValues];
      if (fileGridState.filterVal && !choices.includes(fileGridState.filterVal)) choices.unshift(fileGridState.filterVal);
      valSel.innerHTML = '<option value="">All values (' + choices.length + ')</option>' +
        choices.map(v => '<option value="' + h(v) + '"' + (fileGridState.filterVal === v ? ' selected' : '') + '>' + h(v) + '</option>').join('');
    }
  }
  if (highlightedRow && highlightedRow.fileId === fl.id) scrollHighlightedRowIntoView();
  return true;
}

async function fetchLiveFileRows(fl, extraOpts) {
  if (!INITIAL.liveToken || !fl) return;
  ensureFileGridFor(fl);
  const inPlace = Boolean(extraOpts && extraOpts.inPlace);
  const jumpToLine = extraOpts && extraOpts.jumpToLine ? Number(extraOpts.jumpToLine) : 0;
  const reqId = fl.id;
  const mySeq = ++fileGridReqSeq;
  if (fileGridAbortCtrl) { try { fileGridAbortCtrl.abort(); } catch {} }
  const ac = typeof AbortController === 'function' ? new AbortController() : null;
  fileGridAbortCtrl = ac;
  fileGridState.loading = true;
  if (inPlace) {
    const pill = document.getElementById('fileGridCountPill');
    if (pill) pill.textContent = 'Querying…';
  } else {
    render();
  }
  try {
    const payload = {
      fileId: fl.id,
      rolePack: INITIAL.activeRolePack || '',
      query: fileGridState.query,
      filterCol: fileGridState.filterCol,
      filterVal: fileGridState.filterVal,
      filterPrefix: Boolean(fileGridState.filterPrefix),
      sortCol: fileGridState.sortCol,
      sortDir: fileGridState.sortDir,
      offset: fileGridState.offset,
      limit: fileGridState.limit,
      ...(jumpToLine ? { jumpToLine } : {})
    };
    const r = await fetch('/api/file-rows', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
      body: JSON.stringify(payload),
      ...(ac ? { signal: ac.signal } : {})
    });
    const j = await r.json();
    if (mySeq !== fileGridReqSeq || fileGridState.fileId !== reqId) return;
    if (r.ok && j && j.ok) {
      fileGridState.liveResult = j;
      fileGridState.offset = Number(j.offset) || 0;
      if (jumpToLine && j.jumpFound === false) {
        highlightedRow = null;
        notify('Row ' + jumpToLine + ' was not found in ' + fl.rel + '.');
      }
    } else if (j && j.error) {
      notify(j.error);
    }
  } catch (err) {
    if (err && err.name === 'AbortError') return;
    if (mySeq === fileGridReqSeq) notify((err && err.message) || 'Could not query rows');
  } finally {
    if (mySeq === fileGridReqSeq && fileGridState.fileId === reqId) {
      fileGridState.loading = false;
      if (fileGridAbortCtrl === ac) fileGridAbortCtrl = null;
      if (!inPlace || !patchFileGridInPlace(fl)) {
        render();
        if (highlightedRow && highlightedRow.fileId === fl.id) scrollHighlightedRowIntoView();
      }
    }
  }
}

function scrollHighlightedParaIntoView() {
  if (!highlightedPara) return;
  const pn = highlightedPara.para;
  setTimeout(() => {
    const el = document.getElementById('msg-para-' + pn);
    if (el && el.scrollIntoView) el.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }, 40);
}

function jumpToCitedRow(fileRef, lineNum, isPara) {
  const fl = resolveFileByRef(fileRef);
  if (!fl) {
    notify('Could not locate "' + fileRef + '" in this workspace.');
    return;
  }
  const targetLine = Math.max(1, Number(lineNum) || 1);
  stage = 'ready';
  const hasFullMsg = Boolean(fl.messageMeta && Array.isArray(fl.messageMeta.paragraphs) && fl.messageMeta.paragraphs.length);
  if (isPara && hasFullMsg) {
    fileTabMode = 'message';
    highlightedRow = null;
    highlightedPara = { fileId: fl.id, para: targetLine };
    go({ screen: 'file', id: fl.id });
    scrollHighlightedParaIntoView();
    return;
  }
  fileTabMode = 'table';
  highlightedPara = null;
  clearTimeout(fileSearchTimer);
  if (fileGridAbortCtrl) { try { fileGridAbortCtrl.abort(); } catch {} fileGridAbortCtrl = null; }
  fileGridReqSeq++;
  highlightedRow = { fileId: fl.id, line: targetLine };
  fileGridState = { fileId: fl.id, query: '', filterCol: '', filterVal: '', filterPrefix: false, sortCol: '', sortDir: 'asc', offset: 0, limit: 200, loading: false, liveResult: null };
  go({ screen: 'file', id: fl.id });
  const inPreview = Array.isArray(fl.records) && fl.records.some(r => Number(r.line) === targetLine);
  if (INITIAL.liveToken && (fl.truncated || !inPreview)) {
    fetchLiveFileRows(fl, { jumpToLine: targetLine });
  } else {
    const g = getDisplayedFileRows(fl);
    const allSrc = g.allFiltered || g.rows || [];
    const idx = allSrc.findIndex(r => Number(r.line) === targetLine);
    if (idx >= 0) {
      const targetOff = Math.floor(idx / fileGridState.limit) * fileGridState.limit;
      if (targetOff !== fileGridState.offset) {
        fileGridState.offset = targetOff;
        render();
      }
      scrollHighlightedRowIntoView();
    } else {
      highlightedRow = null;
      render();
      notify(fl.truncated
        ? ('Row ' + targetLine + ' is beyond the offline preview window for ' + fl.rel + '.')
        : ('Row ' + targetLine + ' was not found in ' + fl.rel + '.'));
    }
  }
}

function getDisplayedFileRows(fl) {
  ensureFileGridFor(fl);
  if (fileGridState.liveResult && fileGridState.liveResult.fileId === fl.id) {
    return {
      rows: fileGridState.liveResult.rows || [],
      totalRows: fileGridState.liveResult.totalRows || fl.recordCount,
      matchedRows: fileGridState.liveResult.matchedRows || 0,
      offset: fileGridState.liveResult.offset || 0,
      limit: fileGridState.liveResult.limit || 200,
      distinctValues: fileGridState.liveResult.distinctValues,
      isFullServer: true
    };
  }
  const hasFullBi = fl.biData && Array.isArray(fl.biData.cols) && Array.isArray(fl.headers) && fl.headers.every(hd => fl.biData.cols.includes(hd));
  const baseRows = hasFullBi ? getBiSourceRows(fl).rows : (Array.isArray(fl.records) ? fl.records : []);
  let filtered = baseRows;
  const fCol = fileGridState.filterCol;
  const fVal = String(fileGridState.filterVal || '').replace(/\s+/g, ' ').trim().toLowerCase();
  const q = String(fileGridState.query || '').trim().toLowerCase();
  if (fCol && fVal) {
    filtered = filtered.filter(r => {
      const cell = String((r.fields && r.fields[fCol]) ?? '').replace(/\s+/g, ' ').trim().toLowerCase();
      return fileGridState.filterPrefix ? cell.startsWith(fVal) : (cell === fVal);
    });
  }
  if (q) {
    filtered = filtered.filter(r => {
      const flds = r.fields || {};
      for (const hd of fl.headers || []) {
        if (String(flds[hd] ?? '').toLowerCase().includes(q)) return true;
      }
      return String(r.line || '').includes(q);
    });
  }
  const sCol = fileGridState.sortCol;
  const sDir = fileGridState.sortDir === 'desc' ? -1 : 1;
  if (sCol && (sCol === '__line' || (fl.headers || []).includes(sCol))) {
    if (sCol === '__line') {
      filtered = [...filtered].sort((a, b) => ((Number(a.line) || 0) - (Number(b.line) || 0)) * sDir);
    } else {
      const sampleVals = [];
      for (let i = 0; i < filtered.length && sampleVals.length < 500; i++) {
        const v = String((filtered[i].fields && filtered[i].fields[sCol]) ?? '').trim();
        if (v) sampleVals.push(v);
      }
      const dc = detectColDecCommaClient(sampleVals);
      const keyed = filtered.map((r, idx) => {
        const raw = String((r.fields && r.fields[sCol]) ?? '').trim();
        if (!raw) return { r, idx, kind: 3, num: 0, str: '' };
        const num = parseSortableNumberClient(raw, dc);
        if (num !== null) return { r, idx, kind: 0, num, str: raw };
        const dt = parseSortableDateMsClient(raw);
        if (dt !== null) return { r, idx, kind: 1, num: dt, str: raw };
        return { r, idx, kind: 2, num: 0, str: raw };
      });
      keyed.sort((a, b) => {
        if (a.kind === 3 && b.kind === 3) return a.idx - b.idx;
        if (a.kind === 3) return 1;
        if (b.kind === 3) return -1;
        if (a.kind !== b.kind) return (a.kind - b.kind) * sDir;
        if (a.kind <= 1 && a.num !== b.num) return (a.num - b.num) * sDir;
        const cmp = a.str.localeCompare(b.str, undefined, { numeric: true, sensitivity: 'base' });
        return cmp !== 0 ? (cmp * sDir) : (a.idx - b.idx);
      });
      filtered = keyed.map(x => x.r);
    }
  }
  const off = Math.max(0, Math.min(fileGridState.offset || 0, Math.max(0, filtered.length - 1)));
  return {
    rows: filtered.slice(off, off + fileGridState.limit),
    allFiltered: filtered,
    totalRows: hasFullBi ? Math.max(baseRows.length, fl.recordCount) : fl.recordCount,
    matchedRows: filtered.length,
    offset: off,
    limit: fileGridState.limit,
    isFullServer: false
  };
}

function renderFullMessageReader(fl) {
  const mm = fl.messageMeta || {};
  const paras = Array.isArray(mm.paragraphs) ? mm.paragraphs : [];
  const tri = getActiveMessageTriage();
  const triItem = tri && Array.isArray(tri.items) ? tri.items.find(x => x.fileId === fl.id || x.rel === fl.rel) : null;
  const zoneLabel = z => z === 'quoted' ? 'Quoted Reply' : (z === 'footer' ? 'Footer / Boilerplate' : 'Body');
  return `
    <div class="tri-env" id="fullMessageReader">
      <div class="row" style="gap:.4rem;flex-wrap:wrap">
        <span class="sec-lbl" style="margin:0">Full Message Reader (${paras.length} paragraph${paras.length === 1 ? '' : 's'})</span>
        ${mm.isBroadcast ? '<span class="pill p-muted">Verified Broadcast</span>' : ''}
        ${mm.isForwarded ? '<span class="pill p-sky">Forwarded</span>' : ''}
        ${triItem && triItem.handled ? '<span class="pill p-sage">✓ Handled</span>' : ''}
        <div class="spacer"></div>
        ${triItem ? '<button type="button" class="btn ' + (triItem.handled ? '' : 'primary') + '" data-toggle-triage-handled="1" data-triage-rel="' + h(triItem.rel) + '" data-triage-hash="' + h(triItem.hash || '') + '" data-triage-next="' + (triItem.handled ? '0' : '1') + '">' + (triItem.handled ? 'Reopen' : '✓ Mark Handled') + '</button>' : ''}
      </div>
      <div style="font-weight:700;font-size:.94rem">${h(mm.subject || '(no subject)')}</div>
      <div class="tiny muted">
        ${mm.from ? ('<strong>From:</strong> ' + h(mm.from)) : ''}
        ${mm.to ? (' · <strong>To:</strong> ' + h(mm.to)) : ''}
        ${mm.date ? (' · <strong>Date:</strong> ' + h(mm.date)) : ''}
      </div>
      ${Array.isArray(mm.attachments) && mm.attachments.length ? '<div class="row" style="gap:.35rem;flex-wrap:wrap;margin-top:.2rem">' + mm.attachments.map(a => '<span class="pill p-amber">📎 ' + h(a.filename || 'attachment') + (a.contentType ? (' · ' + h(a.contentType)) : '') + ' (attachment not read)</span>').join('') + '</div>' : ''}
      ${mm.bodyTruncated ? '<div class="tri-notice warn"><strong>Body truncated at 64 KB.</strong> Remaining text in this message was not read — inspect the original .eml in your mail client.</div>' : ''}
      ${mm.paragraphsClipped ? '<div class="tri-notice"><strong>Large-drop compact preview:</strong> showing ' + paras.length + ' of ' + Number(mm.totalParaCount || paras.length) + ' paragraphs (all cited paragraphs are preserved in full; non-cited paragraphs are shortened to 400 chars).</div>' : ''}
      ${highlightedPara && highlightedPara.fileId === fl.id && !paras.some(p => p.para === highlightedPara.para) ? '<div class="tri-notice warn"><strong>Cited paragraph ¶' + Number(highlightedPara.para) + ' is not in this compact preview.</strong> Open the original .eml or query full paragraphs from the live server.</div>' : ''}
    </div>
    <div class="tri-paras">
      ${paras.map(p => {
        const isHit = Boolean(highlightedPara && highlightedPara.fileId === fl.id && highlightedPara.para === p.para);
        return `
          <div class="tri-para ${p.zone === 'quoted' ? 'quoted' : (p.zone === 'footer' ? 'footer' : '')} ${isHit ? 'hit' : ''}" id="msg-para-${Number(p.para)}" data-msg-para="${Number(p.para)}">
            <div class="tri-para-head">
              <span class="mono" style="font-weight:700;color:${isHit ? 'var(--amber)' : 'var(--text)'}">¶${Number(p.para)}</span>
              <span class="pill ${p.zone === 'body' ? 'p-sage' : 'p-muted'}">${zoneLabel(p.zone)}</span>
              ${isHit ? '<span class="pill p-amber">Cited paragraph</span>' : ''}
            </div>
            <div class="tri-para-body">${h(p.text)}</div>
          </div>
        `;
      }).join('')}
    </div>
  `;
}

function renderFileDetail(id) {
  const fl = D.files.find(x => x.id === id);
  if (!fl) return '<div class="panel">File not found.</div>';
  const hasFullMsg = Boolean(fl.messageMeta && Array.isArray(fl.messageMeta.paragraphs) && fl.messageMeta.paragraphs.length);
  if (fileTabMode === 'message' && !hasFullMsg) fileTabMode = 'table';
  ensureFileGridFor(fl);
  const relEdges = D.edges.filter(e => e.fromId === fl.id || e.toId === fl.id);
  const profiles = computeClientColumnProfiles(fl);
  const grid = getDisplayedFileRows(fl);
  const hasGridActive = Boolean(fileGridState.query || (fileGridState.filterCol && fileGridState.filterVal) || fileGridState.sortCol || (highlightedRow && highlightedRow.fileId === fl.id));
  const activeProf = fileGridState.filterCol ? profiles.find(p => p.header === fileGridState.filterCol) : null;
  const valChoices = [];
  if (fileGridState.filterCol) {
    const seenV = new Set();
    if (Array.isArray(grid.distinctValues) && grid.distinctValues.length) {
      for (const v of grid.distinctValues) { if (v && !seenV.has(v)) { seenV.add(v); valChoices.push(v); } }
    } else {
      if (activeProf && Array.isArray(activeProf.topValues)) {
        for (const tv of activeProf.topValues) { if (tv.value && !seenV.has(tv.value)) { seenV.add(tv.value); valChoices.push(tv.value); } }
      }
      const scanSrc = (fl.biData && Array.isArray(fl.biData.cols) && fl.biData.cols.includes(fileGridState.filterCol)) ? getBiSourceRows(fl).rows : (fl.records || []);
      for (const r of scanSrc) {
        const v = String((r.fields && r.fields[fileGridState.filterCol]) ?? '').replace(/\s+/g, ' ').trim();
        if (v && !seenV.has(v)) { seenV.add(v); valChoices.push(v); if (valChoices.length >= 60) break; }
      }
    }
    if (fileGridState.filterVal && !seenV.has(fileGridState.filterVal)) valChoices.unshift(fileGridState.filterVal);
  }

  const shownProfN = Math.min(12, profiles.length);
  const colProfilesHtml = (fileTabMode === 'table' && profiles.length) ? `
    <section class="col-prof-wrap" id="colProfilesPanel">
      <div class="row">
        <span class="sec-lbl" style="margin:0">Plain-Code Column Profiles (${profiles.length > 12 ? (shownProfN + ' of ' + profiles.length) : profiles.length} col${profiles.length === 1 ? '' : 's'} · ${fl.recordCount.toLocaleString('en-US')} rows · 0 AI)</span>
        <span class="tiny muted">${showColProfiles ? 'Click any top value to filter the grid' : 'Fill rates, distinct counts & top values'}</span>
        <div class="spacer"></div>
        <button class="calm-link" id="btnToggleColProfiles" aria-expanded="${showColProfiles ? 'true' : 'false'}">${showColProfiles ? 'Hide ▴' : 'Show ▾'}</button>
      </div>
      ${showColProfiles ? `
        <div class="col-prof-grid">
          ${profiles.slice(0, 12).map(p => {
            const filledN = p.filledCount ?? p.nonEmpty ?? 0;
            const barW = p.fillPct > 0 ? Math.max(2, p.fillPct) : 0;
            return `
            <div class="col-prof-card">
              <div class="col-prof-head"><span title="${h(p.header)}">${h(p.header)}</span><span class="tiny mono muted">${p.fillPct}%</span></div>
              <div class="col-prof-bar"><div class="col-prof-fill ${p.fillPct > 0 && p.fillPct < 70 ? 'sparse' : ''}" style="width:${barW}%"></div></div>
              <div class="tiny muted">${p.distinctCount}${p.distinctCapped ? '+' : ''} distinct · ${filledN}/${p.totalRows} filled</div>
              ${Array.isArray(p.topValues) && p.topValues.length ? `
                <div class="col-prof-chips">
                  ${p.topValues.slice(0, 2).map(tv => {
                    const rawV = String(tv.value ?? '');
                    const dispLbl = String(tv.label || rawV);
                    const isAct = fileGridState.filterCol === p.header && fileGridState.filterVal.toLowerCase() === rawV.toLowerCase();
                    return '<button type="button" class="col-prof-chip ' + (isAct ? 'on' : '') + '" data-grid-quick-col="' + h(p.header) + '" data-grid-quick-val="' + h(rawV) + '"' + (tv.truncated ? ' data-grid-quick-prefix="1"' : '') + ' title="Filter where ' + h(p.header) + ' = ' + h(rawV) + ' (' + tv.count + ' rows)">' + h(dispLbl) + ' (' + tv.count + ')</button>';
                  }).join('')}
                </div>
              ` : ''}
            </div>
          `; }).join('')}
        </div>
      ` : ''}
    </section>
  ` : '';

  const gridToolbarHtml = (fileTabMode === 'table' && fl.headers.length) ? `
    <div class="grid-bar" aria-label="Search, filter and sort table">
      <input class="ai-in" id="fileSearchIn" aria-label="Search rows in ${h(fl.name)}" value="${h(fileGridState.query)}" placeholder="Search all ${fl.recordCount.toLocaleString('en-US')} rows…" autocomplete="off">
      <select class="bi-sel" id="fileFilterColSel" aria-label="Filter column">
        <option value="">Filter column…</option>
        ${fl.headers.map(hd => '<option value="' + h(hd) + '"' + (fileGridState.filterCol === hd ? ' selected' : '') + '>' + h(hd) + '</option>').join('')}
      </select>
      ${fileGridState.filterCol ? `
        <select class="bi-sel" id="fileFilterValSel" aria-label="Filter value">
          <option value="">All values (${valChoices.length})</option>
          ${valChoices.map(v => '<option value="' + h(v) + '"' + (fileGridState.filterVal === v ? ' selected' : '') + '>' + h(v) + '</option>').join('')}
        </select>
      ` : ''}
      <span class="pill p-muted" id="fileGridCountPill">${fileGridState.loading ? 'Querying…' : (grid.matchedRows.toLocaleString('en-US') + ' of ' + grid.totalRows.toLocaleString('en-US') + ' rows')}</span>
      <button class="calm-link" id="btnClearFileGrid" ${hasGridActive ? '' : 'hidden'}>Clear</button>
      <div class="spacer"></div>
      <button class="btn" id="btnAskFilteredRows" title="Scope the Chat pane to these ${grid.matchedRows} row(s)">Ask Chat (${grid.matchedRows})</button>
      <button class="btn" id="btnSaveFilteredCsv" title="${INITIAL.liveToken ? 'Save all matching rows as CSV into outputs/ (source untouched)' : 'Download matching rows as CSV'}">${INITIAL.liveToken ? 'Save Filtered CSV' : 'Download Filtered CSV'}</button>
    </div>
  ` : '';

  return `
    <section class="hero">
      <div class="row">
        <span class="fmt fmt-${h(fl.format)}">${h(fl.format)}</span>
        <span class="pill p-muted">${h(fl.role)}</span>
        <span class="pill p-muted">${fl.recordCount} records</span>
        ${fl.truncated && !grid.isFullServer ? '<span class="pill p-amber">Previewing ' + grid.rows.length + ' of ' + fl.recordCount + ' rows' + (INITIAL.liveToken ? ' · search/filter queries all ' + fl.recordCount : ' · totals cover all ' + fl.recordCount) + '</span>' : ''}
        <span class="mono tiny muted">${h(fl.structurePath)}</span>
        <div class="spacer"></div>
        <button class="btn pin-btn ${homePins.some(p => p.id === 'file:' + fl.rel) ? 'pinned' : ''}" data-pin-file="${h(fl.rel)}" title="Show or hide this file as a live card on your Home screen">${homePins.some(p => p.id === 'file:' + fl.rel) ? '★ On Home' : '☆ Show on Home'}</button>
        ${fl.headers.length ? '<button class="btn" data-dl-file-csv="' + h(fl.id) + '">Download CSV</button>' + (INITIAL.liveToken ? '<button class="btn" data-save-file-out="' + h(fl.id) + '">Save to outputs/</button>' : '') : ''}
        <div class="seg">
          ${hasFullMsg ? '<button class="' + (fileTabMode === 'message' ? 'on' : '') + '" data-file-mode="message">Full Message</button>' : ''}
          <button class="${fileTabMode === 'table' ? 'on' : ''}" data-file-mode="table">Parsed Table</button>
          <button class="${fileTabMode === 'raw' ? 'on' : ''}" data-file-mode="raw">Raw Source</button>
        </div>
      </div>
      <h2 class="mono">${h(fl.rel)}</h2>
      <div class="row" style="margin-top:.4rem">
        ${fl.headers.map(hd => {
          const dm = (fl.fieldDims && fl.fieldDims[hd]) || 'attribute';
          const cls = dm === 'person' || dm === 'asset' || dm === 'cost_center' ? 'p-sky' : dm === 'money' ? 'p-amber' : dm === 'status' ? 'p-danger' : 'p-muted';
          return '<span class="pill ' + cls + '">' + h(hd) + ' <span style="opacity:.7">(' + h(dm) + ')</span></span>';
        }).join('')}
      </div>
    </section>
    ${relEdges.length ? `
      <section class="threads-strip" style="margin-top:0;margin-bottom:.75rem">
        <div class="sec-lbl" style="margin:0">Connected Cross-Format Threads (${relEdges.length})</div>
        <div class="threads-list">
          ${relEdges.map(e => {
            const isFrom = e.fromId === fl.id;
            return '<button class="thread-pill" data-open-edge="' + h(e.id) + '"><span class="mono">' + h(isFrom ? e.fromField : e.toField) + '</span><span class="muted">↔</span><span class="fmt fmt-' + h(isFrom ? e.toFormat : e.fromFormat) + '">' + h(isFrom ? e.toFormat : e.fromFormat) + '</span><span>' + h(isFrom ? e.toRel : e.fromRel) + '</span><span class="pill p-sage">' + e.sharedCount + '</span></button>';
          }).join('')}
        </div>
      </section>
    ` : ''}
    ${colProfilesHtml}
    ${gridToolbarHtml}
    ${fileTabMode === 'message' && hasFullMsg
      ? renderFullMessageReader(fl)
      : (fileTabMode === 'raw'
        ? '<div class="panel"><div class="sec-lbl">Raw File Preview</div><pre class="code mono">' + h(fl.rawPreview) + '</pre></div>'
        : '<div id="fileGridResults">' + buildFileGridTableHtml(fl, grid) + '</div>')
    }
  `;
}

function renderEntityDetail(id) {
  const en = D.entities.find(x => x.id === id);
  if (!en) return '<div class="panel">Entity not found.</div>';
  const relFindings = D.findings.filter(f => f.entityKey.toLowerCase().includes(en.normKey.toLowerCase()));
  return `
    <section class="hero">
      <div class="row">
        <span class="pill p-sky">${h(en.dimension.replace('_', ' '))}</span>
        ${en.formats.map(ft => '<span class="fmt fmt-' + h(ft) + '">' + h(ft) + '</span>').join('')}
        <div class="spacer"></div>
        ${relFindings.map(f => '<button class="btn primary" data-open-finding="' + h(f.id) + '">Resolve: ' + h(f.label) + ' →</button>').join('')}
      </div>
      <h2 class="mono">${h(en.key)}</h2>
      <p class="muted tiny" style="margin:.15rem 0 0">Stitched across ${en.fileCount} ${en.fileCount === 1 ? 'file' : 'files'} (${en.sources.length} ${en.sources.length === 1 ? 'record' : 'records'}) with zero ETL.</p>
    </section>
    ${renderEvidenceCards(en.sources)}
  `;
}

function renderEdgeDetail(id) {
  const e = D.edges.find(x => x.id === id);
  if (!e) return '<div class="panel">Thread not found.</div>';
  return `
    <section class="hero">
      <div class="row"><span class="pill p-sky">${h(e.dimension.replace('_', ' '))}</span><span class="pill p-sage">${e.sharedCount} shared keys</span></div>
      <h2>
        <span class="fmt fmt-${h(e.fromFormat)}">${h(e.fromFormat)}</span> <button class="ev-link mono" data-open-file="${h(e.fromId)}">${h(e.fromRel)}</button>
        <span class="muted">[${h(e.fromField)}] ↔</span>
        <span class="fmt fmt-${h(e.toFormat)}">${h(e.toFormat)}</span> <button class="ev-link mono" data-open-file="${h(e.toId)}">${h(e.toRel)}</button>
        <span class="muted">[${h(e.toField)}]</span>
      </h2>
    </section>
    <div class="panel">
      <div class="sec-lbl">Shared Entity Keys</div>
      <div class="threads-list">
        ${e.sharedKeys.map(k => {
          const ent = D.entities.find(x => x.dimension === e.dimension && x.normKey.toLowerCase() === k.toLowerCase());
          return ent
            ? '<button class="thread-pill mono" data-open-entity="' + h(ent.id) + '">' + h(ent.key) + ' <span class="pill p-muted">' + ent.formats.join(' · ') + '</span></button>'
            : '<span class="thread-pill mono">' + h(k) + '</span>';
        }).join('')}
      </div>
    </div>
  `;
}

/* ==================== Agency Studio: Reconstructed Action Pack ==================== */
function buildOwnerIndex() {
  const owners = new Map();
  for (const fl of D.files) {
    if (fl.role !== 'catalog' && !fl.joinFields.cost_center) continue;
    const ccField = fl.joinFields.cost_center;
    const ownerField = fl.headers.find(hd => /owner|contact|lead/i.test(hd)) || fl.joinFields.person;
    const svcField = fl.headers.find(hd => /service|department/i.test(hd));
    if (!ccField) continue;
    for (const r of fl.records) {
      const cc = String(r.fields[ccField] || '').trim().toUpperCase();
      if (!cc) continue;
      const prev = owners.get(cc) || { costCenter: cc, owner: '', service: '', sources: [] };
      if (ownerField && r.fields[ownerField] && !prev.owner) prev.owner = String(r.fields[ownerField]).trim();
      if (svcField && r.fields[svcField] && !prev.service) prev.service = String(r.fields[svcField]).trim();
      prev.sources.push(fl.format + ':' + fl.rel);
      owners.set(cc, prev);
    }
  }
  return owners;
}

function csvEscapeCell(v) {
  let s = String(v == null ? '' : v);
  const trimmed = s.trimStart();
  const isSafeNegNum = /^-\s*[$€£]?\s*\d[\d,]*(?:\.\d+)?$/.test(trimmed);
  if (/^[\t\r\n]/.test(s) || /^[=+@]/.test(trimmed) || (/^-/.test(trimmed) && !isSafeNegNum)) s = "'" + s;
  return /[",\r\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}

const oneLine = s => String(s == null ? '' : s).replace(/[\r\n]+/g, ' ').trim();

function triggerBlobDownload(filename, mime, text) {
  const url = URL.createObjectURL(new Blob([text], { type: mime }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function buildActionPack() {
  const owners = buildOwnerIndex();
  const resolvedEntries = [];
  let staleCount = 0;
  for (const f of D.findings) {
    const ed = effectiveDecision(f);
    if (ed && ed.status === 'resolved' && ed.chosen) {
      resolvedEntries.push({ finding: f, chosen: ed.chosen, chosenText: ed.chosenText || (R[f.id] && R[f.id].opts[ed.chosen]) || f.defaultOpts[ed.chosen], decidedBy: ed.decidedBy, decidedAt: ed.decidedAt, isPreview: false });
    } else if (ed && ed.status === 'stale') {
      staleCount++;
    }
  }
  const activeFinds = resolvedEntries.map(x => x.finding);
  const previewMode = resolvedEntries.length === 0;
  const working = previewMode
    ? D.findings.map(f => ({ finding: f, chosen: 'a', chosenText: f.defaultOpts.a, decidedBy: '', decidedAt: '', isPreview: true }))
    : resolvedEntries;

  const seatReclaims = working.filter(w =>
    (w.finding.kind === 'offboarded_billed' || w.finding.kind === 'ghost_seat' || w.finding.kind === 'duplicate_seat') && w.chosen === 'a'
  );
  const keptExceptions = D.findings.filter(f => {
    if (f.kind !== 'verified_exception') return false;
    const ed = effectiveDecision(f);
    return !ed || ed.status !== 'resolved' || ed.chosen !== 'b';
  });
  const hwActions = working.filter(w => w.finding.kind === 'hardware_drift' && w.chosen !== 'c');
  const pubActions = working.filter(w => (w.finding.kind === 'stale_public_contact' || w.finding.kind === 'unowned_public_service') && w.chosen !== 'c');

  const savedByCurrency = {};
  for (const w of seatReclaims) {
    const fn = w.finding;
    if (fn.costByCurrency && typeof fn.costByCurrency === 'object') {
      for (const [ck, cv] of Object.entries(fn.costByCurrency)) addCurrencyCentsClient(savedByCurrency, ck, cv);
    } else if (fn.costCents) {
      addCurrencyCentsClient(savedByCurrency, fn.costCurrency || 'USD', fn.costCents);
    }
  }
  const savedKeys = sortCurrencyCodesClient(Object.keys(savedByCurrency).filter(k => savedByCurrency[k] !== 0));
  const savedMonthlyFormatted = formatCurrencyMapClient(savedByCurrency);
  const savedAnnualFormatted = formatCurrencyMapClient(savedByCurrency, { multiplier: 12 });
  const monthlySavedCents = savedKeys.length === 1 ? savedByCurrency[savedKeys[0]] : (savedKeys.length === 0 ? 0 : null);
  const annualSavedCents = monthlySavedCents !== null ? monthlySavedCents * 12 : null;

  // Gather CC owners involved in reclaimed seats
  const ccSet = new Set();
  for (const w of seatReclaims) {
    for (const s of w.finding.sources) {
      const cc = s.fields['Cost Center'] || s.fields.cost_center;
      if (cc) {
        const info = owners.get(String(cc).toUpperCase());
        if (info && info.owner) ccSet.add(info.owner);
      }
    }
  }

  // 1. Vendor Reclaim & Credit Email
  const defaultTo = INITIAL.isDemo !== false && !isCustomImport ? 'vendor-billing@example.invalid' : '[vendor-billing@company.com]';
  const defaultCc = INITIAL.isDemo !== false && !isCustomImport ? 'finance-ops@example.invalid' : '[finance-ops@company.com]';
  const emailLines = [
    'To: ' + defaultTo,
    ccSet.size ? ('Cc: ' + [...ccSet].map(oneLine).join(', ')) : ('Cc: ' + defaultCc),
    'Subject: Renewal Seat Adjustment & Credit Request (' + seatReclaims.length + ' seats · ' + savedMonthlyFormatted + '/mo)',
    '',
    'Hello Billing Team,',
    '',
    'Ahead of our upcoming renewal, we reconciled our vendor seat roster against SSO, offboarding records, and approved exception notes.',
    seatReclaims.length
      ? ('Please remove the following ' + seatReclaims.length + ' seat line(s) totaling ' + savedMonthlyFormatted + '/mo (' + savedAnnualFormatted + '/yr annualized) and apply the corresponding credit:')
      : 'No seat removals are currently selected under your active a / b / c decisions.',
    ''
  ];
  for (const w of seatReclaims) {
    const f = w.finding;
    const cit = f.citations[0] || '';
    const fCost = fmtFindingCostClient(f, { suffix: '/mo' });
    emailLines.push('- ' + f.entityKey + ' — ' + f.label + (fCost ? ' (' + fCost + ')' : '') + ' · ' + cit);
  }
  if (keptExceptions.length) {
    emailLines.push('', 'Approved Exceptions to KEEP Active:');
    for (const ex of keptExceptions) {
      const mdSrc = ex.sources.find(s => s.format === 'MD');
      const until = mdSrc && mdSrc.fields['Approved Until'] ? (' through ' + mdSrc.fields['Approved Until']) : '';
      emailLines.push('- ' + ex.entityKey + ' — Keep active (documented exception' + until + ' · ' + (mdSrc ? mdSrc.citation : ex.citations[0]) + ')');
    }
  }
  emailLines.push('', 'Please confirm once updated so we can complete renewal sign-off.', '', 'Best regards,', 'Workspace Operations');
  const vendorEmail = emailLines.join('\n');

  // 2. ITSM / Endpoint Retrieval & Public Website Update Tickets (enriched across XML + HTML + JSONL + JSON + YAML/TSV!)
  const hwTickets = hwActions.map((w, idx) => {
    const f = w.finding;
    const xmlSrc = f.sources.find(s => s.format === 'XML');
    const jsonlSrc = f.sources.find(s => s.format === 'JSONL');
    const jsonSrc = f.sources.find(s => s.format === 'JSON');
    const cc = (xmlSrc && xmlSrc.fields.cost_center) || (jsonSrc && jsonSrc.fields.cost_center) || '';
    const ownerInfo = cc ? owners.get(String(cc).toUpperCase()) : null;
    const asset = (xmlSrc && (xmlSrc.fields.asset_tag || xmlSrc.fields.id)) || f.entityKey.split(' · ')[0];
    const person = (xmlSrc && xmlSrc.fields.assigned_to) || (jsonlSrc && jsonlSrc.fields.subject) || f.entityKey;
    return {
      ticketRef: 'CG-ACT-' + String(idx + 1).padStart(3, '0'),
      actionType: w.chosen === 'a' ? 'endpoint_retrieval_and_lock' : 'inventory_status_update',
      priority: w.chosen === 'a' ? 'P2 - Offboarded Hardware' : 'P3 - CMDB Hygiene',
      summary: (w.chosen === 'a' ? 'Retrieve & lock unreturned ' : 'Mark Returned: ') + asset + ' (' + person + ')',
      assetTag: asset,
      model: (xmlSrc && xmlSrc.fields.model) || 'Endpoint',
      lastKnownIp: (xmlSrc && xmlSrc.fields.ip) || 'unknown',
      assignedPerson: person,
      ssoState: (jsonSrc && (jsonSrc.fields['access.state'] || jsonSrc.fields.state)) || 'Suspended',
      offboardingRef: (jsonlSrc && jsonlSrc.fields.ticket_id) || 'N/A',
      offboardedAt: (jsonlSrc && jsonlSrc.fields.closed_at) || 'N/A',
      costCenter: cc || 'N/A',
      routedOwner: (ownerInfo && ownerInfo.owner) || 'it-ops@example.invalid',
      service: (ownerInfo && ownerInfo.service) || 'endpoint-ops',
      decisionText: w.chosenText,
      citations: f.citations
    };
  });
  const pubTickets = pubActions.map((w, idx) => {
    const f = w.finding;
    const htmlSrc = f.sources.find(s => s.format === 'HTML');
    const jsonlSrc = f.sources.find(s => s.format === 'JSONL');
    const jsonSrc = f.sources.find(s => s.format === 'JSON');
    const cc = (jsonSrc && jsonSrc.fields.cost_center) || '';
    const ownerInfo = cc ? owners.get(String(cc).toUpperCase()) : null;
    const pagePath = (htmlSrc && (htmlSrc.fields['Page Section'] || htmlSrc.fields.section)) || (htmlSrc ? htmlSrc.rel : 'public webpage');
    const isUnowned = f.kind === 'unowned_public_service';
    return {
      ticketRef: 'CG-WEB-' + String(idx + 1).padStart(3, '0'),
      actionType: 'public_website_update',
      priority: isUnowned ? 'P2 - Unowned Public Service' : 'P2 - Stale Public Listing',
      summary: isUnowned
        ? ((w.chosen === 'a' ? 'Assign internal owner for public service ' : 'Retire unowned public service ') + oneLine(f.entityKey) + ' on ' + oneLine(pagePath))
        : ((w.chosen === 'a' ? 'Remove offboarded contact ' : 'Update department owner for ') + oneLine(f.entityKey) + ' on ' + oneLine(pagePath)),
      assetTag: htmlSrc ? htmlSrc.rel : 'public.html',
      model: pagePath,
      lastKnownIp: 'Public HTML',
      assignedPerson: f.entityKey,
      ssoState: isUnowned ? 'No Internal Owner' : ((jsonSrc && (jsonSrc.fields['access.state'] || jsonSrc.fields.state)) || 'Suspended'),
      offboardingRef: (jsonlSrc && jsonlSrc.fields.ticket_id) || 'N/A',
      offboardedAt: (jsonlSrc && jsonlSrc.fields.closed_at) || 'N/A',
      costCenter: cc || 'N/A',
      routedOwner: (ownerInfo && ownerInfo.owner) || (INITIAL.isDemo !== false && !isCustomImport ? 'webmaster@example.invalid' : '[webmaster@company.com]'),
      service: (ownerInfo && ownerInfo.service) || 'public-web',
      decisionText: w.chosenText,
      citations: f.citations
    };
  });
  const tickets = [...hwTickets, ...pubTickets];

  // 3. Clean Reconciled CSV Patch (from primary billing CSV)
  const billingFile = D.files.find(f => f.role === 'billing') || D.files.find(f => f.format === 'CSV') || null;
  const diffLines = [];
  const cleanCsvRows = [];
  if (billingFile && billingFile.headers.length) {
    const pField = billingFile.joinFields.person;
    const removeOnce = new Map();
    const removeAll = new Set();
    for (const w of seatReclaims) {
      if (w.finding.kind === 'duplicate_seat') {
        removeOnce.set(w.finding.entityKey.toLowerCase(), (removeOnce.get(w.finding.entityKey.toLowerCase()) || 0) + 1);
      } else {
        removeAll.add(w.finding.entityKey.toLowerCase());
      }
    }
    const excSet = new Set(keptExceptions.map(e => e.entityKey.toLowerCase()));
    const headerLine = billingFile.headers.map(csvEscapeCell).join(',');
    cleanCsvRows.push(headerLine);
    diffLines.push({ kind: 'hdr', sig: ' ', text: headerLine, why: billingFile.rel });

    const seenInCsv = new Map();
    for (const r of billingFile.records) {
      const lineStr = billingFile.headers.map(hd => csvEscapeCell(r.fields[hd])).join(',');
      const pKey = pField ? String(r.fields[pField] || '').trim().toLowerCase() : '';
      const hitN = (seenInCsv.get(pKey) || 0) + 1;
      seenInCsv.set(pKey, hitN);

      if (pKey && removeAll.has(pKey)) {
        const mf = seatReclaims.find(w => w.finding.entityKey.toLowerCase() === pKey);
        diffLines.push({ kind: 'rem', sig: '-', text: lineStr, why: mf ? mf.finding.label : 'Removed' });
      } else if (pKey && hitN >= 2 && (removeOnce.get(pKey) || 0) > 0) {
        removeOnce.set(pKey, removeOnce.get(pKey) - 1);
        diffLines.push({ kind: 'rem', sig: '-', text: lineStr, why: 'Duplicate Billing Line' });
      } else if (pKey && excSet.has(pKey)) {
        cleanCsvRows.push(lineStr);
        diffLines.push({ kind: 'exc', sig: '✓', text: lineStr, why: 'Kept · MD Exception' });
      } else {
        cleanCsvRows.push(lineStr);
        diffLines.push({ kind: 'keep', sig: ' ', text: lineStr, why: '' });
      }
    }
  }
  const cleanCsvText = cleanCsvRows.join('\n') + (cleanCsvRows.length ? '\n' : '');

  // 4. Executive Brief (Markdown)
  const execBrief = [
    '# Common Ground — Executive Action Brief (' + D.rootName + ')',
    '',
    '- **Scope Deconstructed:** ' + D.summary.filesCount + ' files across ' + D.summary.foldersCount + ' folders (' + D.summary.formats.join(', ') + ') · ' + D.summary.linksCount + ' inferred cross-format links',
    '- **Mode:** ' + (previewMode ? 'Draft preview (Option a shown — awaiting SME review)' : ('Human-reviewed (' + activeFinds.length + ' decision(s) confirmed)')),
    '- **Recoverable Spend:** **' + savedMonthlyFormatted + '/mo** (**' + savedAnnualFormatted + '/yr** annualized · plain-code integer cents) across ' + seatReclaims.length + ' seat line(s)',
    '- **Endpoint & Public Web Risks Actioned:** ' + tickets.length + ' ITSM ticket(s) (' + hwTickets.length + ' hardware retrieval, ' + pubTickets.length + ' public website update) routed to cost-center owners',
    '- **Exceptions Honored:** ' + keptExceptions.length + ' documented exception(s) kept active with zero disruption',
    '',
    '## Decision Audit Trail',
    ...working.map(w => '- **' + oneLine(w.finding.label) + '** (`' + oneLine(w.finding.entityKey) + '`) → Option **' + w.chosen + '**: ' + oneLine(w.chosenText) + ' — ' + w.finding.citations.slice(0, 2).join(' '))
  ].join('\n');

  // 5. Canonical Decision Bundle & CLI Handoff
  const bundle = {
    schema: 'common-ground.deconstruction-decisions.v1',
    rootName: D.rootName,
    previewMode,
    formats: D.summary.formats,
    recoverableMonthlyCents: monthlySavedCents,
    recoverableAnnualizedCents: annualSavedCents,
    recoverableByCurrency: savedByCurrency,
    decisionsCount: working.length,
    decisions: working.map(w => ({
      findingId: w.finding.id,
      label: w.finding.label,
      entityKey: w.finding.entityKey,
      chosen: w.chosen,
      chosenText: w.chosenText,
      citations: w.finding.citations
    }))
  };
  const bundleJson = JSON.stringify(bundle, null, 2);
  const cliCmds = working.slice(0, 4).map((w, idx) =>
    '# ' + (idx + 1) + '. ' + oneLine(w.finding.entityKey) + ' (' + oneLine(w.finding.label) + ')\nnode app/mcp.mjs --approve <proposal-id> --choose ' + w.chosen
  ).join('\n');

  return {
    previewMode, activeCount: activeFinds.length, staleCount, totalCount: D.findings.length,
    monthlySavedCents, annualSavedCents, savedByCurrency, savedMonthlyFormatted, savedAnnualFormatted, seatReclaims, tickets, keptExceptions,
    vendorEmail, billingFile, diffLines, cleanCsvText, execBrief, bundleJson, cliCmds
  };
}

function collectScopedBriefDecisions() {
  const out = [];
  for (const fn of D.findings || []) {
    const ed = effectiveDecision(fn);
    if (!ed || ed.status === 'open') continue;
    out.push({
      label: fn.label || fn.id,
      entityKey: fn.entityKey || '',
      chosen: ed.chosen,
      chosenText: ed.chosenText || (R[fn.id] && R[fn.id].opts[ed.chosen]) || '',
      decidedBy: ed.decidedBy || ((currentUser && currentUser.displayName) || 'Local'),
      decidedAt: ed.decidedAt || '',
      stale: ed.status === 'stale',
      changedFiles: Array.isArray(ed.changedFiles) ? ed.changedFiles : [],
      hasConflict: Boolean(ed.hasConflict),
      conflictChoices: Array.isArray(ed.conflictChoices) ? ed.conflictChoices : [],
      source: ed.source
    });
  }
  return out;
}

function buildLivingBriefMd() {
  const s = D.summary;
  const rolls = buildUniversalNumericRollup();
  const fp = D.workspaceFingerprint || INITIAL.workspaceFingerprint || 'local-snapshot';
  const generatedAt = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
  const author = currentUser && currentUser.displayName ? currentUser.displayName : 'Local Workspace';
  const lines = [
    '# Common Ground — Living Reproducible Brief (' + D.rootName + ')',
    '',
    '- **Generated (UTC):** ' + generatedAt,
    '- **Prepared By:** ' + author,
    '- **Workspace Fingerprint:** `' + fp + '` (' + s.filesCount + ' items · ' + s.formats.length + ' formats · ' + s.recordsCount + ' rows · ' + s.linksCount + ' links)',
    '- **Computed By:** Plain-code deterministic math (0 AI math · source files strictly read-only)',
    ''
  ];
  if (changeDigest && changeDigest.hasBaseline) {
    lines.push('## Changes Since Baseline', '');
    lines.push('- **Baseline:** ' + (changeDigest.baseline.label || 'Baseline') + ' (' + changeDigest.baseline.capturedAt + ', by ' + (changeDigest.baseline.capturedBy || 'Local Owner') + ')');
    lines.push('- **Summary:** ' + changeDigest.headline);
    if (changeDigest.hasChanges) {
      lines.push('- **Files:** +' + changeDigest.files.addedCount + ' added · ~' + changeDigest.files.modifiedCount + ' modified · -' + changeDigest.files.removedCount + ' removed · ' + changeDigest.files.unchangedCount + ' unchanged');
      lines.push('- **Flagged Items:** +' + changeDigest.findings.addedCount + ' newly flagged · ' + changeDigest.findings.resolvedCount + ' cleared · ' + changeDigest.findings.persistingCount + ' persisting');
      if (changeDigest.spendDelta && changeDigest.spendDelta.deltaMonthlyCents !== 0) {
        lines.push('- **Recoverable Spend Delta:** ' + changeDigest.spendDelta.prevFormatted + '/mo -> ' + changeDigest.spendDelta.currFormatted + '/mo (' + changeDigest.spendDelta.deltaMonthlyFormatted + '/mo · ' + changeDigest.spendDelta.deltaAnnualizedFormatted + '/yr)');
      }
      for (const nd of (changeDigest.numericDeltas || []).slice(0, 8)) {
        lines.push('- **Numeric Delta** (`' + nd.rel + '` · ' + nd.header + '): ' + nd.prevFormatted + ' -> ' + nd.currFormatted + ' (' + nd.deltaFormatted + ')');
      }
    }
    lines.push('');
  }
  if (homePins.length) {
    lines.push('## Live Pinned Cards (' + homePins.length + ')', '');
    for (const pin of homePins) {
      if (pin.kind === 'file') {
        const fl = (D.files || []).find(f => f.rel === pin.fileRel) || (D.files || []).find(f => f.name === pin.fileName);
        if (fl) {
          const topCol = fl.numericSummary && fl.numericSummary.cols && fl.numericSummary.cols[0];
          const topStr = topCol ? (' · ' + topCol.header + ': ' + ((topCol.sumCents == null || topCol.mixedCurrency || topCol.mixedNumberFormat || topCol.ambiguousNumberFormat) ? 'not summed (mixed/ambig.)' : (topCol.isMoney ? fmtCurrencyCentsClient(topCol.sumCents, topCol.currency || 'USD') : Math.round(topCol.sumCents / 100)))) : '';
          lines.push('- **' + fl.name + '** (`' + fl.rel + '`, ' + fl.format + ', ' + fl.recordCount + ' rows' + topStr + ')');
        }
      } else {
        const ev = evaluateBiPin(pin);
        if (ev) {
          const topBits = ev.top.map(g => g.name + ': ' + g.val + ' (' + g.pct + '%)').join(' · ');
          lines.push('- **' + pin.title + '** (`' + ev.fl.rel + '`, ' + ev.used + ' rows) — **' + ev.totalText + '**' + (topBits ? (' · Top: ' + topBits) : ''));
        }
      }
    }
    lines.push('');
  }
  const scopedDecs = collectScopedBriefDecisions();
  if (scopedDecs.length) {
    lines.push('## Attributed Decisions & Freshness', '');
    for (const d of scopedDecs) {
      const tag = d.stale
        ? '[STALE — source changed: ' + (d.changedFiles.join(', ') || 'modified') + ']'
        : (d.hasConflict ? '[SPLIT VOTE: ' + d.conflictChoices.join(' vs ') + ']' : (d.source === 'team' ? '[VERIFIED]' : '[LOCAL]'));
      lines.push('- ' + tag + ' **' + oneLine(d.label) + '** (`' + oneLine(d.entityKey) + '`) → Option **' + d.chosen + '** by **' + oneLine(d.decidedBy) + '**' + (d.decidedAt ? (' (' + d.decidedAt + ')') : '') + ': ' + oneLine(d.chosenText));
    }
    lines.push('');
  }
  const numRolls = rolls.filter(r => Array.isArray(r.cols) && r.cols.length > 0);
  if (numRolls.length) {
    lines.push('## Plain-Code Full-Sheet Numeric Totals', '');
    for (const r of numRolls.slice(0, 18)) {
      const cStr = r.cols.map(c => {
        const uns = c.sumCents == null || c.mixedCurrency || c.mixedNumberFormat || c.ambiguousNumberFormat;
        return c.header + ': ' + (uns ? 'not summed (mixed/ambig.)' : (c.isMoney ? (fmtCurrencyCentsClient(c.sumCents, c.currency || 'USD') + (c.fromDocument ? ' [doc]' : '')) : (Math.round(c.sumCents / 100).toLocaleString('en-US') + ' [unit-less]')));
      }).join(' · ');
      if (cStr) lines.push('- **' + r.rel + '** (' + r.recordCount + ' rows): ' + cStr);
    }
    lines.push('');
  }
  if (lastPlaybookRun) {
    lines.push('## Playbook Verification Run', '');
    lines.push('- **Playbook:** ' + lastPlaybookRun.title + ' — **' + lastPlaybookRun.overallStatus.toUpperCase() + '** (' + lastPlaybookRun.counts.pass + ' pass · ' + lastPlaybookRun.counts.warn + ' warn · ' + lastPlaybookRun.counts.fail + ' fail)');
    for (const r of lastPlaybookRun.results || []) {
      lines.push('- [' + r.status.toUpperCase() + '] **' + oneLine(r.label) + '**: ' + oneLine(r.detail));
    }
    lines.push('');
  }
  if (homeNotesText && homeNotesText.trim()) {
    lines.push('## Review Notes', '', homeNotesText.trim(), '');
  }
  return lines.join('\n');
}

function buildLivingBriefHtml() {
  const s = D.summary;
  const fp = D.workspaceFingerprint || INITIAL.workspaceFingerprint || 'local-snapshot';
  const generatedAt = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
  const author = currentUser && currentUser.displayName ? currentUser.displayName : 'Local Workspace';
  const curTheme = (typeof document !== 'undefined' && document.documentElement && document.documentElement.dataset.theme === 'light') ? 'light' : 'dark';
  const rolls = buildUniversalNumericRollup().filter(r => Array.isArray(r.cols) && r.cols.length > 0);
  const scopedDecs = collectScopedBriefDecisions();
  const pinsRows = homePins.map(pin => {
    if (pin.kind === 'file') {
      const fl = (D.files || []).find(f => f.rel === pin.fileRel) || (D.files || []).find(f => f.name === pin.fileName);
      if (!fl) return '';
      return '<div class="card"><div class="k">Pinned File</div><div class="v">' + h(fl.name) + '</div><div class="m">' + h(fl.rel) + ' · ' + fl.recordCount + ' rows</div></div>';
    }
    const ev = evaluateBiPin(pin);
    if (!ev) return '';
    return '<div class="card"><div class="k">' + h(pin.title) + '</div><div class="v">' + h(ev.totalText) + '</div><div class="m">' + h(ev.fl.rel) + ' · ' + ev.used + ' rows</div></div>';
  }).filter(Boolean).join('');
  const decRows = scopedDecs.map(d => {
    const cls = d.stale || d.hasConflict ? 'amber' : 'sage';
    const statusTxt = d.stale ? 'STALE' : (d.hasConflict ? 'SPLIT' : (d.source === 'team' ? 'VERIFIED' : 'LOCAL'));
    const chgNote = d.stale && d.changedFiles.length ? '<div class="m">Changed: ' + h(d.changedFiles.join(', ')) + '</div>' : '';
    return '<tr><td><span class="pill ' + cls + '">' + statusTxt + '</span></td><td>' + h(d.label) + '</td><td class="mono">' + h(d.entityKey) + '</td><td><strong>' + h(d.chosen) + '</strong> · ' + h(d.chosenText) + chgNote + '</td><td>' + h(d.decidedBy) + (d.decidedAt ? '<div class="m">' + h(d.decidedAt) + '</div>' : '') + '</td></tr>';
  }).join('');
  const rollRows = rolls.slice(0, 18).map(r => {
    const cStr = r.cols.map(c => {
      const uns = c.sumCents == null || c.mixedCurrency || c.mixedNumberFormat || c.ambiguousNumberFormat;
      return c.header + ': ' + (uns ? 'not summed (mixed/ambig.)' : (c.isMoney ? (fmtCurrencyCentsClient(c.sumCents, c.currency || 'USD') + (c.fromDocument ? ' [doc]' : '')) : (Math.round(c.sumCents / 100).toLocaleString('en-US') + ' [unit-less]')));
    }).join(' · ');
    return '<tr><td class="mono">' + h(r.rel) + '</td><td>' + r.recordCount + '</td><td class="mono">' + h(cStr) + '</td></tr>';
  }).join('');
  const changeHtml = (changeDigest && changeDigest.hasBaseline) ? (() => {
    const cd = changeDigest;
    const baseInfo = (cd.baseline.label || 'Baseline') + ' (' + cd.baseline.capturedAt + ')';
    if (!cd.hasChanges) {
      return '<h2>Changes Since Baseline</h2><div class="card"><span class="pill sage">UNCHANGED</span> <span class="m">No changes detected since ' + h(baseInfo) + '.</span></div>';
    }
    const rows = [];
    if (cd.spendDelta && cd.spendDelta.deltaMonthlyCents !== 0) {
      rows.push('<tr><td><span class="pill ' + (cd.spendDelta.deltaMonthlyCents > 0 ? 'amber' : 'sage') + '">SPEND</span></td><td>Recoverable monthly spend</td><td class="mono">' + h(cd.spendDelta.prevFormatted + '/mo → ' + cd.spendDelta.currFormatted + '/mo (' + cd.spendDelta.deltaMonthlyFormatted + '/mo · ' + cd.spendDelta.deltaAnnualizedFormatted + '/yr)') + '</td></tr>');
    }
    for (const mf of (cd.files.modified || []).slice(0, 8)) rows.push('<tr><td><span class="pill amber">MODIFIED</span></td><td class="mono">' + h(mf.rel) + '</td><td>' + mf.prevRows + ' → ' + mf.currRows + ' rows (' + (mf.rowDelta >= 0 ? '+' : '') + mf.rowDelta + ')</td></tr>');
    for (const af of (cd.files.added || []).slice(0, 6)) rows.push('<tr><td><span class="pill sage">ADDED</span></td><td class="mono">' + h(af.rel) + '</td><td>' + af.recordCount + ' rows (' + h(af.format) + ')</td></tr>');
    for (const rf of (cd.files.removed || []).slice(0, 6)) rows.push('<tr><td><span class="pill danger">REMOVED</span></td><td class="mono">' + h(rf.rel) + '</td><td>was ' + rf.recordCount + ' rows</td></tr>');
    for (const nf of (cd.findings.added || []).slice(0, 8)) rows.push('<tr><td><span class="pill danger">NEW ITEM</span></td><td>' + h(nf.label + ' · ' + nf.entityKey) + '</td><td>' + h(nf.summary || (fmtFindingCostClient(nf, { suffix: '/mo' }) || 'Newly flagged')) + '</td></tr>');
    for (const rf of (cd.findings.resolved || []).slice(0, 8)) rows.push('<tr><td><span class="pill sage">CLEARED</span></td><td>' + h(rf.label + ' · ' + rf.entityKey) + '</td><td>' + h(rf.summary || (fmtFindingCostClient(rf, { suffix: '/mo cleared' }) || 'No longer flagged')) + '</td></tr>');
    for (const nd of (cd.numericDeltas || []).slice(0, 8)) rows.push('<tr><td><span class="pill ' + (nd.deltaCents > 0 ? 'amber' : 'sage') + '">TOTAL</span></td><td class="mono">' + h(nd.rel + ' · ' + nd.header) + '</td><td class="mono">' + h(nd.prevFormatted + ' → ' + nd.currFormatted + ' (' + nd.deltaFormatted + ')') + '</td></tr>');
    return '<h2>Changes Since Baseline</h2><div class="meta">' + h(cd.headline) + ' · Baseline: ' + h(baseInfo) + '</div>' +
      (rows.length ? ('<table><colgroup><col style="width:16%"><col style="width:44%"><col style="width:40%"></colgroup><thead><tr><th>Type</th><th>File / Item</th><th>Delta (Plain Code)</th></tr></thead><tbody>' + rows.join('') + '</tbody></table>') : '');
  })() : '';
  const briefPillCls = st => st === 'pass' ? 'sage' : (st === 'fail' ? 'danger' : (st === 'warn' ? 'amber' : 'muted'));
  const pbRunHtml = lastPlaybookRun ? (
    '<h2>Playbook Verification Run — ' + h(lastPlaybookRun.title) + '</h2>' +
    '<div class="meta"><span class="pill ' + briefPillCls(lastPlaybookRun.overallStatus) + '">' + h(lastPlaybookRun.overallStatus.toUpperCase()) + '</span> ' +
    lastPlaybookRun.counts.pass + ' pass · ' + lastPlaybookRun.counts.warn + ' warn · ' + lastPlaybookRun.counts.fail + ' fail' +
    (lastPlaybookRun.counts.info ? (' · ' + lastPlaybookRun.counts.info + ' prompt(s)') : '') +
    (lastPlaybookRun.executedAt ? (' · Executed ' + h(lastPlaybookRun.executedAt)) : '') + '</div>' +
    '<table><colgroup><col style="width:14%"><col style="width:30%"><col style="width:56%"></colgroup><thead><tr><th>Status</th><th>Check</th><th>Plain-Code Result</th></tr></thead><tbody>' +
    (lastPlaybookRun.results || []).map(r => '<tr><td><span class="pill ' + briefPillCls(r.status) + '">' + h(r.status.toUpperCase()) + '</span></td><td>' + h(r.label) + '</td><td>' + h(r.detail) + '</td></tr>').join('') +
    '</tbody></table>'
  ) : '';
  return [
    '<!DOCTYPE html>',
    '<html lang="en" data-theme="' + curTheme + '"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
    '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; font-src \'none\'; base-uri \'none\'; form-action \'none\'">',
    '<title>Common Ground — Living Brief (' + h(D.rootName) + ')</title>',
    '<style>',
    ':root{--bg:#0b0d0e;--surface:#141718;--head:#1a1d1f;--border:rgba(255,255,255,.11);--text:#eaeeec;--muted:#98a29d;--muted-bg:rgba(152,162,157,.16);--sage:#5ea87e;--sage-bg:rgba(94,168,126,.18);--amber:#d8a24a;--amber-bg:rgba(216,162,74,.2);--danger:#e06c65;--danger-bg:rgba(224,108,101,.2)}',
    'html[data-theme="light"]{--bg:#f6f5f0;--surface:#ffffff;--head:#eeede6;--border:rgba(0,0,0,.12);--text:#1b2320;--muted:#4f5a55;--muted-bg:rgba(79,90,85,.12);--sage:#215b3b;--sage-bg:rgba(33,91,59,.12);--amber:#7a4d0e;--amber-bg:rgba(122,77,14,.12);--danger:#9e2a2b;--danger-bg:rgba(158,42,43,.12)}',
    '@media (prefers-color-scheme:light){html:not([data-theme="dark"]){--bg:#f6f5f0;--surface:#ffffff;--head:#eeede6;--border:rgba(0,0,0,.12);--text:#1b2320;--muted:#4f5a55;--muted-bg:rgba(79,90,85,.12);--sage:#215b3b;--sage-bg:rgba(33,91,59,.12);--amber:#7a4d0e;--amber-bg:rgba(122,77,14,.12);--danger:#9e2a2b;--danger-bg:rgba(158,42,43,.12)}}',
    'html{scrollbar-gutter:stable;background:var(--bg);color:var(--text);font:400 .9375rem/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}',
    'body{margin:0;padding:2rem 1.2rem;max-width:60rem;margin-inline:auto}',
    'h1{margin:0 0 .3rem;font-size:1.45rem}h2{margin:1.4rem 0 .5rem;font-size:1.02rem;border-bottom:1px solid var(--border);padding-bottom:.25rem}',
    '.meta{color:var(--muted);font-size:.82rem;margin-bottom:1.1rem}.mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.82rem}',
    '.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(14rem,1fr));gap:.65rem}',
    '.card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:.75rem .85rem}',
    '.k{font-size:.72rem;text-transform:uppercase;color:var(--muted)}.v{font-size:1.08rem;font-weight:700;color:var(--text);margin:.18rem 0}.m{font-size:.75rem;color:var(--muted)}',
    'table{width:100%;border-collapse:collapse;table-layout:fixed;background:var(--surface);border:1px solid var(--border);border-radius:10px;overflow:hidden}',
    'th,td{padding:.48rem .6rem;border-bottom:1px solid var(--border);text-align:left;vertical-align:top;font-size:.82rem;word-wrap:break-word}',
    'th{background:var(--head);font-size:.7rem;text-transform:uppercase;color:var(--muted)}',
    '.pill{display:inline-block;padding:.08rem .4rem;border-radius:999px;font-size:.7rem;font-weight:700}',
    '.sage{background:var(--sage-bg);color:var(--sage)}.amber{background:var(--amber-bg);color:var(--amber)}.danger{background:var(--danger-bg);color:var(--danger)}.muted{background:var(--muted-bg);color:var(--muted)}',
    '@media print{html,body{background:#fff!important;color:#111!important}.card,table,th{background:#fff!important;border-color:#ccc!important;color:#111!important}.meta,.k,.m,th{color:#3f4844!important}.v{color:#111!important}.sage{background:#e7f3ec!important;color:#174c2f!important}.amber{background:#fdf2dc!important;color:#6b4108!important}.danger{background:#fde8e8!important;color:#8a1c1c!important}.muted{background:#eef0ef!important;color:#3f4844!important}}',
    '</style></head><body>',
    '<h1>Common Ground — Living Brief (' + h(D.rootName) + ')</h1>',
    '<div class="meta">Generated ' + h(generatedAt) + ' · Prepared by ' + h(author) + ' · Fingerprint <span class="mono">' + h(fp) + '</span> · ' + s.filesCount + ' items · ' + s.recordsCount + ' rows · Plain-code math (0 AI math)</div>',
    changeHtml,
    pinsRows ? ('<h2>Live Pinned Cards</h2><div class="grid">' + pinsRows + '</div>') : '',
    decRows ? ('<h2>Attributed Decisions &amp; Freshness</h2><table><colgroup><col style="width:12%"><col style="width:18%"><col style="width:18%"><col style="width:34%"><col style="width:18%"></colgroup><thead><tr><th>Status</th><th>Item</th><th>Entity</th><th>Decision</th><th>Author</th></tr></thead><tbody>' + decRows + '</tbody></table>') : '',
    rollRows ? ('<h2>Plain-Code Full-Sheet Numeric Totals</h2><table><colgroup><col style="width:34%"><col style="width:12%"><col style="width:54%"></colgroup><thead><tr><th>File</th><th>Rows</th><th>Column Totals</th></tr></thead><tbody>' + rollRows + '</tbody></table>') : '',
    pbRunHtml,
    homeNotesText && homeNotesText.trim() ? ('<h2>Review Notes</h2><div class="card">' + h(homeNotesText.trim()).replace(/\n/g, '<br>') + '</div>') : '',
    '</body></html>'
  ].filter(Boolean).join('\n');
}

function renderExportView() {
  const pk = buildActionPack();
  const tabs = [
    ['email', 'Vendor Email'],
    ['tickets', 'ITSM Tickets (' + pk.tickets.length + ')'],
    ['csv', 'Clean CSV Patch'],
    ['brief', 'Exec Brief'],
    ['receipts', 'Receipts & CLI']
  ];

  let bodyHtml = '';
  if (actionTab === 'email') {
    bodyHtml = `
      <div class="panel">
        <div class="row" style="margin-bottom:.55rem">
          <span class="sec-lbl" style="margin:0">Vendor Seat Reclaim &amp; Credit Email</span>
          <span class="pill p-amber">${h(pk.savedMonthlyFormatted)}/mo · ${h(pk.savedAnnualFormatted)}/yr</span>
          <div class="spacer"></div>
          <button class="btn primary" data-copy-text="vendorEmail">Copy Email</button>
          <button class="btn" data-dl-text="vendorEmail" data-dl-name="vendor-reclaim-email.txt">Download .txt</button>
          ${INITIAL.liveToken ? '<button class="btn" data-save-out-text="vendorEmail" data-save-out-name="vendor-reclaim-email.txt">Save to outputs/</button>' : ''}
        </div>
        <pre class="code mono" id="out-vendorEmail">${h(pk.vendorEmail)}</pre>
      </div>
    `;
  } else if (actionTab === 'tickets') {
    const tktJson = JSON.stringify(pk.tickets, null, 2);
    bodyHtml = `
      ${pk.tickets.length ? `
        <div class="tkt-grid">
          ${pk.tickets.map(tk => `
            <div class="tkt-card">
              <div class="row" style="margin-bottom:.4rem">
                <span class="pill p-danger">${h(tk.ticketRef)}</span>
                <span class="pill p-muted">${h(tk.priority)}</span>
              </div>
              <div style="font-weight:650;font-size:.86rem;margin-bottom:.45rem">${h(tk.summary)}</div>
              <div class="kv">
                <div class="k">${tk.actionType === 'public_website_update' ? 'Public Page' : 'Asset / Model'}</div><div class="v mono">${h(tk.assetTag)} · ${h(tk.model)}</div>
                <div class="k">${tk.actionType === 'public_website_update' ? 'Surface' : 'Last IP (XML)'}</div><div class="v mono">${h(tk.lastKnownIp)}</div>
                <div class="k">Offboard (JSONL)</div><div class="v mono hl-danger">${h(tk.offboardingRef)} (${h(tk.offboardedAt)})</div>
                <div class="k">Owner (YAML/TSV)</div><div class="v mono hl-sage">${h(tk.routedOwner)} (${h(tk.costCenter)} · ${h(tk.service)})</div>
              </div>
            </div>
          `).join('')}
        </div>
      ` : '<div class="panel tiny muted" style="margin-bottom:.7rem">No hardware retrieval tickets active under current choices.</div>'}
      <div class="panel">
        <div class="row" style="margin-bottom:.55rem">
          <span class="sec-lbl" style="margin:0">Structured ITSM Ticket Payloads (JSON)</span>
          <div class="spacer"></div>
          <button class="btn primary" data-copy-text="itsmJson">Copy JSON</button>
          <button class="btn" data-dl-text="itsmJson" data-dl-name="itsm-retrieval-tickets.json">Download .json</button>
          ${INITIAL.liveToken ? '<button class="btn" data-save-out-text="itsmJson" data-save-out-name="itsm-retrieval-tickets.json">Save to outputs/</button>' : ''}
        </div>
        <pre class="code mono" id="out-itsmJson">${h(tktJson)}</pre>
      </div>
    `;
  } else if (actionTab === 'csv') {
    const removedN = pk.diffLines.filter(l => l.kind === 'rem').length;
    bodyHtml = `
      <div class="panel" style="margin-bottom:.75rem">
        <div class="row" style="margin-bottom:.55rem">
          <span class="sec-lbl" style="margin:0">Reconciled CSV Patch Preview (${removedN} line(s) removed · ${pk.keptExceptions.length} exception(s) preserved)</span>
          <div class="spacer"></div>
          ${pk.cleanCsvText ? '<button class="btn primary" data-copy-text="cleanCsv">Copy Clean CSV</button><button class="btn" data-dl-text="cleanCsv" data-dl-name="vendor-seats-reconciled.csv">Download Clean CSV</button>' + (INITIAL.liveToken ? '<button class="btn" data-save-out-text="cleanCsv" data-save-out-name="vendor-seats-reconciled.csv">Save to outputs/</button>' : '') : ''}
        </div>
        ${pk.diffLines.length
          ? '<div class="diff-box mono">' + pk.diffLines.map(ln => '<div class="diff-ln ' + ln.kind + '"><span class="diff-sig">' + h(ln.sig) + '</span><span>' + h(ln.text) + '</span>' + (ln.why ? '<span class="diff-why">' + h(ln.why) + '</span>' : '') + '</div>').join('') + '</div>'
          : '<div class="tiny muted">No billing CSV seat-removal patch applies to this workspace. Use Download CSV inside Files or Numeric Totals to export parsed tables.</div>'}
        <pre id="out-cleanCsv" hidden>${h(pk.cleanCsvText)}</pre>
      </div>
    `;
  } else if (actionTab === 'brief') {
    const isLiving = briefViewMode !== 'action';
    const briefText = isLiving ? buildLivingBriefMd() : pk.execBrief;
    const outKey = isLiving ? 'livingBrief' : 'execBrief';
    const dlName = isLiving ? 'common-ground-living-brief.md' : 'common-ground-exec-brief.md';
    bodyHtml = `
      <div class="panel">
        <div class="row" style="margin-bottom:.55rem">
          <div class="seg" role="tablist" aria-label="Brief format">
            <button class="${isLiving ? 'on' : ''}" data-brief-mode="living">Living Brief</button>
            <button class="${!isLiving ? 'on' : ''}" data-brief-mode="action">Action Summary</button>
          </div>
          <div class="spacer"></div>
          <button class="btn primary" data-copy-text="${outKey}">Copy Brief</button>
          ${isLiving ? '<button class="btn" id="btnDlLivingBriefHtml">Download Offline .html</button>' : ''}
          <button class="btn" data-dl-text="${outKey}" data-dl-name="${dlName}">Download .md</button>
          ${INITIAL.liveToken ? '<button class="btn" data-save-out-text="' + outKey + '" data-save-out-name="' + dlName + '">Save to outputs/</button>' : ''}
        </div>
        <pre class="code mono" id="out-${outKey}">${h(briefText)}</pre>
      </div>
    `;
  } else {
    bodyHtml = `
      <div class="panel" style="margin-bottom:.75rem">
        <div class="row" style="margin-bottom:.5rem">
          <span class="sec-lbl" style="margin:0">Verifiable Decision Receipt Bundle (RFC-0001 / Local Handoff)</span>
          <div class="spacer"></div>
          <button class="btn primary" id="btnHashBundle">Compute SHA-256 Digest</button>
          <button class="btn" data-copy-text="bundleJson">Copy JSON</button>
          <button class="btn" data-dl-text="bundleJson" data-dl-name="common-ground-decisions.json">Download .json</button>
          ${INITIAL.liveToken ? '<button class="btn" data-save-out-text="bundleJson" data-save-out-name="common-ground-decisions.json">Save to outputs/</button>' : ''}
        </div>
        ${localReceiptDigest ? '<div class="pill p-sage mono" style="margin-bottom:.55rem">Content ID: gp1:sha256:' + h(localReceiptDigest) + '</div>' : '<p class="tiny muted" style="margin:.1rem 0 .55rem">Private rationales stay strictly local. Sign formally with your machine-local Ed25519 key via <span class="mono">node app/mcp.mjs --approve</span> or compute an offline SHA-256 content ID here.</p>'}
        <pre class="code mono" id="out-bundleJson">${h(pk.bundleJson)}</pre>
      </div>
      <div class="panel">
        <div class="sec-lbl">Local Ed25519 CLI Sign-Off Commands</div>
        <pre class="code mono">${h(pk.cliCmds || '# Resolve one or more findings to generate approval commands.')}</pre>
      </div>
    `;
  }

  const firstOpen = D.findings.find(f => { const ed = effectiveDecision(f); return !ed || ed.status !== 'resolved'; });
  const savedOutputsPanel = INITIAL.liveToken ? `
    <section class="panel" style="margin-bottom:.8rem">
      <div class="row" style="margin-bottom:.4rem">
        <span class="sec-lbl" style="margin:0">Saved Drafts in outputs/ (${savedOutputs.length})</span>
        <span class="tiny muted">Write-safe · source files untouched</span>
        <div class="spacer"></div>
        ${!isNonAdminMember() ? '<button class="btn" id="btnOpenOutputsDir">Open outputs/ folder</button>' : ''}
      </div>
      ${savedOutputs.length
        ? '<div class="threads-list">' + savedOutputs.slice(0, 12).map(o => '<span class="thread-pill mono">' + h(o.name || o.fileName || o) + '</span>').join('') + '</div>'
        : '<div class="tiny muted">No saved drafts yet — switch Chat to <strong>🛠 Draft</strong> mode or click <strong>Save to outputs/</strong> on any BI slice or export.</div>'}
    </section>
  ` : '';
  return `
    <section class="hero">
      <div class="row">
        <span class="pill p-sage">Outputs &amp; Agency</span>
        ${pk.previewMode
          ? '<span class="pill p-amber">Draft Preview (Option a) · Review items to lock</span>'
          : '<span class="pill p-sage">' + pk.activeCount + ' / ' + pk.totalCount + ' Decisions Confirmed</span>'}
        ${pk.staleCount ? '<span class="pill p-amber">⚠ ' + pk.staleCount + ' Stale — re-verify</span>' : ''}
        <div class="spacer"></div>
        ${firstOpen ? '<button class="btn primary" data-open-finding="' + h(firstOpen.id) + '">Review Open Items →</button>' : ''}
        ${firstOpen ? '<button class="btn" id="btnApplyAllOptA" title="Apply option (a) across all remaining open items in one step">Apply Option (a) to All Open</button>' : ''}
        ${pk.activeCount ? '<button class="btn" id="btnClearResolved">Reset Decisions</button>' : ''}
      </div>
      <h2>Reconstructed Action Pack<span class="tip-i" tabindex="0" title="Synthesized live in plain code from your workspace (${h(D.summary.formats.join(', ') || 'loaded files')}) and your a / b / c choices.">?</span></h2>
      <div class="seg" style="margin-top:.45rem" role="tablist" aria-label="Action pack outputs">
        ${tabs.map(([id, lbl]) => '<button class="' + (actionTab === id ? 'on' : '') + '" data-action-tab="' + id + '">' + lbl + '</button>').join('')}
      </div>
    </section>
    ${savedOutputsPanel}
    ${bodyHtml}
  `;
}

function slugWordBounded(raw, maxLen) {
  const limit = maxLen || 48;
  const cleaned = String(raw || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
  if (!cleaned) return 'chat-draft';
  if (cleaned.length <= limit) return cleaned;
  const cut = cleaned.slice(0, limit);
  const lastDash = cut.lastIndexOf('-');
  return (lastDash >= 12 ? cut.slice(0, lastDash) : cut).replace(/-+$/g, '') || 'chat-draft';
}

function extractCsvSaveSpec(replyText, prevUserText, csvIdx) {
  const txt = String(replyText || '');
  const fences = [];
  const re = /```csv\s*\r?\n([\s\S]*?)```/gi;
  let match;
  while ((match = re.exec(txt)) !== null) {
    if (match[1] && match[1].trim()) {
      const before = txt.slice(0, match.index);
      const headingMatches = [...before.matchAll(/^\s*#{1,3}\s+([^\n]+)/gm)];
      const nearestHeading = headingMatches.length ? headingMatches[headingMatches.length - 1][1].trim() : '';
      fences.push({ content: match[1].trim() + '\n', heading: nearestHeading });
    }
  }
  if (fences.length) {
    const pickIdx = Math.max(0, Math.min(fences.length - 1, Number(csvIdx) || 0));
    const chosen = fences[pickIdx];
    const slug = slugWordBounded(chosen.heading || prevUserText || 'chat-draft', 48);
    return { isCsv: true, content: chosen.content, filename: slug + '.csv', heading: chosen.heading, totalCsvBlocks: fences.length, pickIdx };
  }
  const firstHeading = (txt.match(/^\s*#{1,3}\s+([^\n]+)/m) || ['', ''])[1].trim();
  const slug = slugWordBounded(firstHeading || prevUserText || 'chat-draft', 48);
  return { isCsv: false, content: txt, filename: slug + '.md', heading: firstHeading, totalCsvBlocks: 0, pickIdx: 0 };
}

function renderChatPane() {
  const pane = document.getElementById('chatPane');
  const resizer = document.getElementById('paneResizer');
  if (stage !== 'ready' || !chatOpen) {
    pane.hidden = true;
    if (resizer) resizer.hidden = true;
    return;
  }
  const prevLog = document.getElementById('chatLog');
  const prevScrollTop = prevLog ? prevLog.scrollTop : 0;
  const wasAtBottom = !prevLog || (prevLog.scrollHeight - prevLog.clientHeight - prevLog.scrollTop) <= 44;
  if (prevLog) chatPinnedBottom = wasAtBottom;

  pane.hidden = false;
  if (resizer) resizer.hidden = false;
  applyChatSplit(chatSplitPct, false);

  const isLive = Boolean(INITIAL.liveToken);
  const laneToggleHtml = isLive ? `
    <div class="chat-lane-seg" role="group" aria-label="Chat lane">
      <button type="button" class="${chatLane === 'private' ? 'on' : ''}" data-chat-lane="private">Private</button>
      <button type="button" class="${chatLane === 'rooms' ? 'on' : ''}" data-chat-lane="rooms">Rooms${roomsTotalUnread > 0 ? '<span class="room-unread-dot">' + roomsTotalUnread + '</span>' : ''}</button>
    </div>
  ` : '';
  if (isLive && chatLane === 'rooms') {
    const prevRLog = document.getElementById('roomLog');
    const prevRTop = prevRLog ? prevRLog.scrollTop : 0;
    const wasRBottom = !prevRLog || (prevRLog.scrollHeight - prevRLog.clientHeight - prevRLog.scrollTop) <= 44;
    if (prevRLog) roomPinnedBottom = wasRBottom;
    const activeEl = document.activeElement;
    const hadRoomFocus = Boolean(activeEl && activeEl.id === 'roomInput');
    const rSelStart = hadRoomFocus ? activeEl.selectionStart : null;
    const rSelEnd = hadRoomFocus ? activeEl.selectionEnd : null;
    pane.innerHTML = renderRoomsPaneInner(isLive, laneToggleHtml);
    const newRLog = document.getElementById('roomLog');
    if (newRLog) {
      newRLog.scrollTop = (roomPinnedBottom || wasRBottom) ? newRLog.scrollHeight : prevRTop;
      newRLog.addEventListener('scroll', () => {
        roomPinnedBottom = (newRLog.scrollHeight - newRLog.clientHeight - newRLog.scrollTop) <= 44;
      }, { passive: true });
    }
    const ri = document.getElementById('roomInput');
    if (ri && roomDraftText) autoSizeChatInput(ri);
    if (ri && hadRoomFocus && !ri.disabled) {
      ri.focus();
      try { if (rSelStart != null && rSelEnd != null) ri.setSelectionRange(rSelStart, rSelEnd); } catch {}
    }
    return;
  }
  const isDraftMode = chatMode === 'draft';
  const defaultStarters = isDraftMode
    ? ['Build a 1-page summary for my manager', 'Draft a cleaned CSV of the main items', 'Draft a follow-up email or action checklist']
    : startersForLens(roleLens);
  const starters = dynamicFollowUps.length ? dynamicFollowUps : defaultStarters;
  const activeModelName = (liveState.selected && liveState.selected.model && liveState.selected.model !== 'offline')
    ? liveState.selected.model
    : 'your AI model';

  let modelControl = '';
  if (isLive) {
    modelControl = '<select class="ai-sel" id="liveModelSel" data-model-sel="1" aria-label="Select AI model" title="' + (isNonAdminMember() ? 'Session chat model (resets on reload)' : 'Default model (sticks across sessions)') + '">' + buildModelOptionsHtml('') + '</select>';
  }

  let aiDrawerHtml = '';
  if (showAiPanel) {
    if (isLive) {
      aiDrawerHtml = `
        <div class="ai-drawer">
          <div style="font-weight:650;margin-bottom:.35rem">Model &amp; Proxy Setup<span class="tip-i" tabindex="0" title="Your chosen default model and proxy keys stay machine-local and stick across sessions.">?</span></div>
          ${renderSearchableModelPicker('chat')}
          <label for="proxyUrlIn">Proxy URL</label>
          <input class="ai-in mono" id="proxyUrlIn" value="${h(liveState.proxyUrl)}" placeholder="proxy-host.internal/v1">
          <label for="proxyKeyIn">Proxy Key ${liveState.proxyKeyMasked ? '<span class="pill p-sage">Saved ' + h(liveState.proxyKeyMasked) + '</span>' : ''}</label>
          <input class="ai-in mono" id="proxyKeyIn" type="password" placeholder="Paste key (blank keeps saved)">
          <div class="row" style="margin-top:.5rem">
            <button class="btn primary" id="btnSaveProxy">Save &amp; Load Models</button>
            <button class="btn" id="btnRefreshModels">Refresh</button>
          </div>
        </div>
      `;
    } else {
      aiDrawerHtml = `
        <div class="ai-drawer">
          <div style="font-weight:650;margin-bottom:.25rem">Keep your existing AI &amp; Proxy Keys</div>
          <div class="tiny muted" style="margin-bottom:.45rem">This portable HTML stays 100% air-gapped (0 network). To put your live models (e.g. Qwen via proxy or Ollama) behind this chat:</div>
          <div class="tiny" style="font-weight:650">1. Slot into OpenCode / Open WebUI (MCP — zero key setup):</div>
          <pre class="code mono" style="margin:.25rem 0 .45rem;padding:.4rem .5rem">node app/mcp.mjs
node app/mcp.mjs --http</pre>
          <div class="tiny" style="font-weight:650">2. Or launch the local web app with your proxy key:</div>
          <pre class="code mono" style="margin:.25rem 0 0;padding:.4rem .5rem">node app/server.mjs
# Open 127.0.0.1:4174/deconstruct</pre>
        </div>
      `;
    }
  }

  const estTok = estimateChatTokens();
  const ctxPct = Math.min(100, Math.round((estTok / CHAT_CTX_LIMIT_TOKENS) * 100));
  const meterCls = ctxPct >= 85 ? 'high' : ctxPct >= 60 ? 'warn' : '';
  const tokLabel = estTok >= 1000 ? ('~' + (estTok / 1000).toFixed(1) + 'k') : ('~' + estTok);
  const showInlineCtxBar = messages.length > 4 || ctxPct >= 60;

  pane.innerHTML = `
    <div class="chat-head">
      ${laneToggleHtml}
      <div class="mode-seg" role="group" aria-label="Chat mode">
        <button class="${!isDraftMode ? 'on-explore' : ''}" data-chat-mode="explore" title="Strictly read-only exploration &amp; plain-English answers">🔒 Explore</button>
        <button class="${isDraftMode ? 'on-draft' : ''}" data-chat-mode="draft" title="Draft deliverables (CSVs, memos, emails) for 1-click saving to outputs/ — source files remain strictly read-only">🛠 Draft</button>
      </div>
      ${modelControl}
      <div class="spacer"></div>
      <button class="icon-btn ${showTriagePanel && triagePanelTab === 'draft' ? 'on' : ''}" id="btnChatDraftCheck" title="Check a draft or reply (pasted text not saved; AI reply saved in chat history)">✉</button>
      <div class="chat-menu-wrap">
        <button class="icon-btn ${showChatMenu || showAiPanel ? 'on' : ''}" id="btnChatMenu" aria-expanded="${showChatMenu ? 'true' : 'false'}" title="Model/Proxy, Context (${ctxPct}%), Compact, Export &amp; Clear">⋯</button>
        ${showChatMenu ? `
          <div class="chat-menu-pop" role="menu" aria-label="Chat options">
            <div class="tiny muted" style="padding:.22rem .5rem .3rem;display:flex;align-items:center;justify-content:space-between;gap:.4rem">
              <span>Context</span>
              <span class="mono">${tokLabel} / 32k (${ctxPct}%)</span>
            </div>
            <div class="menu-sep"></div>
            ${!isNonAdminMember() ? '<button class="menu-item" id="btnAiPanel" role="menuitem"><span>' + (isLive ? 'Model &amp; Proxy…' : 'Connect AI / MCP…') + '</span><span class="tiny muted">' + (showAiPanel ? 'open' : '›') + '</span></button>' : ''}
            <button class="menu-item" id="btnCompactChat" role="menuitem" ${compactBusy || messages.length <= 4 ? 'disabled' : ''}><span>${compactBusy ? 'Compacting…' : 'Compact older turns'}</span><span class="tiny muted">${messages.length} msgs</span></button>
            <button class="menu-item" id="btnExportSession" role="menuitem" ${messages.length <= 1 && !compactedSummary ? 'disabled' : ''}><span>Export Session (.md)</span></button>
            <div class="menu-sep"></div>
            <button class="menu-item" id="btnClearChat" role="menuitem"><span>Clear chat</span></button>
          </div>
        ` : ''}
      </div>
      <button class="nav-ic" id="btnCloseChat" title="Hide chat">×</button>
    </div>
    ${showInlineCtxBar ? `
      <div class="chat-ctx-bar" aria-label="Chat context meter">
        <div class="ctx-meter" title="Estimated active context usage (${estTok} / ${CHAT_CTX_LIMIT_TOKENS} tokens) across persistent chat history + grounded file evidence.">
          <span class="mono">${tokLabel} / 32k (${ctxPct}%)</span>
          <span class="ctx-meter-track"><span class="ctx-meter-fill ${meterCls}" style="display:block;width:${Math.max(3, ctxPct)}%"></span></span>
        </div>
        <div class="spacer"></div>
        <button class="icon-btn" data-chat-action="compact" ${compactBusy || messages.length <= 4 ? 'disabled' : ''} title="Summarize older turns into a tight memory block while keeping the last 4 messages intact">${compactBusy ? 'Compacting…' : 'Compact'}</button>
      </div>
    ` : ''}
    ${aiDrawerHtml}
    <div class="chat-log" id="chatLog">
      ${compactedSummary ? `
        <div class="compacted-box">
          <div class="row">
            <span class="pill p-sage">📦 Compacted memory</span>
            <span class="tiny muted">${Math.round(compactedSummary.length / 4)} tok</span>
            <div class="spacer"></div>
            <button class="calm-link" id="btnToggleCompacted">${showCompactedMem ? 'Hide ▴' : 'View ▾'}</button>
          </div>
          ${showCompactedMem ? '<div class="md-body" style="margin-top:.4rem">' + renderChatMarkdown(compactedSummary) + '</div>' : ''}
        </div>
      ` : ''}
      ${messages.map((m, idx) => `
        <div class="msg ${m.role}${m.pending ? ' thinking' : ''}">
          ${m.modelTag ? '<div class="tiny muted mono" style="margin-bottom:.28rem">' + h(m.modelTag) + (m.mode === 'draft' ? ' · 🛠 Draft' : '') + '</div>' : ''}
          ${m.statusNote ? '<div class="ai-note-pill"><span>' + h(m.statusNote) + '</span>' + (m.retryPrompt ? ((m.retryRequiresEphemeral && (!m._retryEphId || !retryEphemeralByMsgId.has(m._retryEphId))) ? '<button class="msg-jump" disabled title="Pasted text is never saved across reloads — stage your draft again to retry">↻ Stage draft again to retry</button>' : '<button class="msg-jump" data-retry-prompt="' + h(m.retryPrompt) + '"' + (m._retryEphId ? (' data-retry-eph-id="' + h(m._retryEphId) + '"') : '') + ' ' + (liveState.busy ? 'disabled' : '') + ' title="Retry this question with your AI model">↻ Retry AI</button>') : '') + '</div>' : ''}
          ${m.ephemeralTruncated ? '<div class="ai-note-pill" style="margin-bottom:.28rem"><span>⚠ Pasted text exceeded 16,000 characters and was shortened for the AI prompt budget (incoming messages keep start + end).</span></div>' : ''}
          ${m.role === 'ai' ? '<div class="md-body">' + renderChatMarkdown(m.text, (Array.isArray(m.retrievedFiles) && m.retrievedFiles.length === 1) ? m.retrievedFiles[0] : '') + '</div>' : '<div>' + (m.ephemeralUsed ? '<div class="tiny muted" style="margin-bottom:.2rem">📎 Pasted text attached (not saved; AI reply saved in chat history)</div>' : '') + h(m.text) + '</div>'}
          ${Array.isArray(m.retrievedFiles) && m.retrievedFiles.length ? '<div class="msg-sources"><span>' + (m.coverage ? ('Sampled ' + m.coverage.sampledFilesCount + ' of ' + m.coverage.totalFiles + ' files' + (m.coverage.directoryListedCount < m.coverage.totalFiles ? (' · index ' + m.coverage.directoryListedCount + '/' + m.coverage.totalFiles) : '')) : ('Searched ' + D.files.length + ' files')) + ' · grounded in:</span>' + m.retrievedFiles.slice(0, 4).map(rf => {
            const meta = Array.isArray(m.retrievedMeta) ? m.retrievedMeta.find(x => x && x.rel === rf) : null;
            const aud = Array.isArray(m.evidenceAudit) ? m.evidenceAudit.find(x => x && x.rel === rf) : null;
            const rTag = (aud && aud.reason) || (meta && meta.reason) || '';
            const isPin = rTag.includes('user-pinned');
            const omittedN = (aud && Array.isArray(aud.omittedColumns)) ? aud.omittedColumns.length : 0;
            const tipParts = [];
            if (rTag) tipParts.push('Retrieved via: ' + rTag);
            if (aud) {
              tipParts.push(aud.shownRows + '/' + aud.totalRows + ' rows shown');
              if (aud.visibleColumns && aud.visibleColumns.length) tipParts.push('Visible cols: ' + aud.visibleColumns.join(', '));
              if (omittedN) tipParts.push('Omitted/truncated cols (NOT shown): ' + aud.omittedColumns.join(', '));
            }
            return '<span class="pill ' + (isPin ? 'p-sage' : (omittedN ? 'p-amber' : 'p-muted')) + ' mono"' + (tipParts.length ? (' title="' + h(tipParts.join(' · ')) + '"') : '') + '>' + (isPin ? '★ ' : '') + h(rf.split('/').pop()) + (omittedN ? (' · ' + omittedN + ' cols cut') : '') + '</span>';
          }).join('') + (m.retrievedFiles.length > 4 ? ('<span>+' + (m.retrievedFiles.length - 4) + ' more</span>') : '') + '</div>' : ''}
          ${!m.pending && ((m.links && m.links.length) || (m.role === 'ai' && idx > 0)) ? '<div class="msg-links">' +
            (m.links || []).map(l => '<button class="msg-jump" data-jump-kind="' + h(l.kind) + '" data-jump-id="' + h(l.id) + '">' + (String(l.label || '').trim().endsWith('→') ? h(l.label) : (h(l.label) + ' →')) + '</button>').join('') +
            (m.role === 'ai' && idx > 0 ? '<button class="msg-jump" data-copy-msg-idx="' + idx + '" title="Copy this response to clipboard">Copy</button>' : '') +
            (isLive && m.role === 'ai' && idx > 0 ? '<button class="msg-jump" data-share-chat-idx="' + idx + '" title="Promote this reply to a Shared Room">Share to Room</button>' : '') +
            (isLive && m.role === 'ai' && idx > 0 ? (() => {
              const csvMatches = [...String(m.text || '').matchAll(/```csv\s*\r?\n([\s\S]*?)```/gi)].filter(x => x[1] && x[1].trim());
              if (csvMatches.length > 1) {
                return csvMatches.map((_, ci) => {
                  const sp = extractCsvSaveSpec(m.text, '', ci);
                  const lbl = sp.heading ? sp.heading.slice(0, 26) : ('CSV ' + (ci + 1));
                  return '<button class="msg-jump" data-save-msg-idx="' + idx + '" data-save-csv-idx="' + ci + '" title="Save ' + h(sp.filename) + ' to outputs/">Save ' + h(lbl) + ' (.csv)</button>';
                }).join('');
              }
              return '<button class="msg-jump" data-save-msg-idx="' + idx + '" title="Save this single reply into outputs/ without touching source files">' + (m.mode === 'draft' || isDraftMode ? 'Save Draft to outputs/' : 'Save to outputs/') + '</button>';
            })() : '') +
            '</div>' : ''}
        </div>
      `).join('')}
    </div>
    <div class="chat-starters">
      ${starters.map(q => '<button class="starter" data-ask="' + h(q) + '" ' + (liveState.busy ? 'disabled' : '') + '>' + h(q) + '</button>').join('')}
    </div>
    <div class="chat-foot ${isDraftMode ? 'draft-mode' : ''}">
      ${liveState.busy ? '<div class="chat-busy-line" role="status" aria-live="polite"><span>⟳ Thinking with ' + h(activeModelName) + '… — the chat box unlocks when the reply lands</span></div>' : ''}
      ${isDraftMode ? '<div class="tiny" style="color:var(--amber);margin-bottom:.34rem">🛠 Draft mode · outputs save only to <span class="mono">outputs/</span> (source files strictly read-only)</div>' : ''}
      ${activeCtx ? '<div class="ctx-pill"><span>Context: ' + h(activeCtx.label) + '</span><button class="ctx-x" id="btnClearCtx" title="Clear context">×</button></div>' : ''}
      ${stagedEphemeral ? '<div class="ctx-pill eph-pill"><span>📎 Ephemeral: ' + h(stagedEphemeral.label) + ' (1 turn · pasted text not saved; AI reply saved in chat)</span><button class="ctx-x" id="btnClearEphemeral" title="Remove ephemeral attachment">×</button></div>' : ''}
      <form class="chat-form" id="chatForm">
        <textarea class="chat-in" id="chatInput" rows="1" placeholder="${liveState.busy ? 'Waiting for the AI reply…' : (isDraftMode ? 'Describe the CSV, memo, or checklist to draft... (Shift+Enter for new line)' : 'Ask about this data... (Shift+Enter for new line)')}" autocomplete="off" ${liveState.busy ? 'disabled' : ''}>${h(chatDraftText)}</textarea>
        <button class="btn primary" type="submit" ${liveState.busy ? 'disabled' : ''}>${liveState.busy ? '…' : (isDraftMode ? 'Draft' : 'Ask')}</button>
      </form>
    </div>
  `;
  const newLog = document.getElementById('chatLog');
  if (newLog) {
    newLog.scrollTop = (chatPinnedBottom || wasAtBottom) ? newLog.scrollHeight : prevScrollTop;
    newLog.addEventListener('scroll', () => {
      chatPinnedBottom = (newLog.scrollHeight - newLog.clientHeight - newLog.scrollTop) <= 44;
    }, { passive: true });
  }
  const ci = document.getElementById('chatInput');
  if (ci && chatDraftText) autoSizeChatInput(ci);
}

function selectOptionInPlace(optKey) {
  const st = cur();
  if (st.screen !== 'finding' || !R[st.id]) return;
  R[st.id].chosen = optKey;
  document.querySelectorAll('[data-pick-opt]').forEach(el => {
    el.classList.toggle('chosen', el.dataset.pickOpt === optKey);
  });
  const btn = document.getElementById('btnMarkResolved');
  if (btn) {
    btn.disabled = false;
    btn.textContent = (R[st.id].status === 'resolved' ? 'Update Decision (' : 'Confirm Decision (') + optKey + ')';
  }
  const note = document.getElementById('decisionImpactNote');
  const fn = D.findings.find(x => x.id === st.id);
  if (note && fn) note.textContent = 'Action Pack effect: ' + describeDecisionImpact(fn, optKey);
}

function renderWorkspaceTrustBanner() {
  const v = verificationState;
  if (!v || !INITIAL.liveToken) return '';
  const alerts = Array.isArray(v.alerts) ? v.alerts : [];
  const gaps = Array.isArray(v.gaps) ? v.gaps : [];
  const pending = Array.isArray(v.pendingMembers) ? v.pendingMembers : [];
  const owner = isLocalOwnerSession();
  const ownMemberId = localMemberId || (currentUser && currentUser.authMode === 'local-token' && currentUser.id) || '';
  const recoverableCodes = new Set(['E_RECEIPT_MISSING', 'E_RECEIPT_JUNK', 'E_CHAIN']);
  const badReceiptCodes = new Set(['E_SCHEMA', 'E_ID', 'E_SIG', 'E_CHAIN', 'E_WORKSPACE']);
  const affectedIds = new Set();
  const memberNameById = new Map();
  for (const r of (Array.isArray(v.receipts) ? v.receipts : [])) {
    if (r && r.memberId && r.memberName) memberNameById.set(r.memberId, r.memberName);
    if (r && !r.ok && badReceiptCodes.has(r.code) && r.memberId) affectedIds.add(r.memberId);
  }
  for (const a of alerts) {
    if (a && recoverableCodes.has(a.code) && a.memberId) affectedIds.add(a.memberId);
  }
  const hasMissing = affectedIds.size > 0;
  const ownAffected = Boolean(owner && ownMemberId && affectedIds.has(ownMemberId));
  const otherAffectedIds = [...affectedIds].filter(id => !ownMemberId || id !== ownMemberId);
  if (!alerts.length && !gaps.length && !pending.length && !hasMissing) return '';
  const mismatch = alerts.find(a => a && (a.code === 'E_LEGACY_PIN_MISMATCH' || a.code === 'E_FOUNDER_MISMATCH'));
  const phrase = (mismatch && mismatch.confirmationPhrase) || 'RESET workspace';
  let out = '<section class="panel" id="trustAlertBanner" style="margin:0 0 .85rem;border-color:rgba(217,98,98,.5);background:rgba(217,98,98,.08)">';
  if (alerts.length) {
    out += '<div style="font-weight:650;margin-bottom:.35rem">Verification alert' + (alerts.length === 1 ? '' : 's') + ' (' + alerts.length + ')</div>';
    out += alerts.map(a => '<div class="tiny" style="margin-bottom:.25rem"><span class="mono" style="font-weight:650">' + h(a.code) + '</span>' + (a.memberId ? (' (' + h(a.memberId) + ')') : '') + ': ' + h(a.message || 'Verification failed') + '</div>').join('');
    if (mismatch) {
      out += '<div class="tiny muted" style="margin:.3rem 0">Old workspace: <span class="mono">' + h(mismatch.oldWorkspaceId || '(none)') + '</span> · Old founder: <strong>' + h(mismatch.oldFounderName || mismatch.oldFounderMemberId || 'unknown') + '</strong> (' + h(mismatch.oldFounderMemberId || 'none') + ')<br>New workspace: <span class="mono">' + h(mismatch.newWorkspaceId || '(none)') + '</span> · New founder: <strong>' + h(mismatch.newFounderName || mismatch.newFounderMemberId || 'unknown') + '</strong> (' + h(mismatch.newFounderMemberId || 'none') + ')</div>';
      if (owner) {
        out += '<div class="row" style="margin-top:.4rem"><button class="btn" id="btnToggleResetForm">' + (showResetForm ? 'Hide Reset Form' : 'Confirm Workspace Reset…') + '</button></div>';
        if (showResetForm) {
          out += '<div id="confirmResetForm" style="margin-top:.5rem;padding:.55rem;border:1px solid var(--border-strong);border-radius:8px;background:var(--card)">' +
            '<div class="tiny" style="margin-bottom:.35rem">Type <span class="mono"><strong>' + h(phrase) + '</strong></span> to replace the old trust pin with this workspace:</div>' +
            '<input class="ai-in mono" id="resetConfirmTextIn" placeholder="' + h(phrase) + '" value="' + h(resetConfirmDraft) + '" autocomplete="off">' +
            '<input class="ai-in" id="resetReasonIn" placeholder="Reason for workspace reset" value="' + h(resetReasonDraft) + '" style="margin-top:.35rem">' +
            '<div class="row" style="margin-top:.45rem"><button class="btn primary" id="btnSubmitWorkspaceReset" data-endpoint="/api/workspace/confirm-reset" ' + (trustActionBusy ? 'disabled' : '') + '>Confirm Workspace Reset</button></div>' +
            '</div>';
        }
      }
    }
  }
  if (ownAffected) {
    out += '<div class="row" style="margin-top:.4rem"><button class="btn" id="btnToggleRecoverForm">' + (showRecoverForm ? 'Hide Recovery Form' : 'Recover Receipt Gap…') + '</button></div>';
    if (showRecoverForm) {
      out += '<div id="recoverGapForm" style="margin-top:.5rem;padding:.55rem;border:1px solid var(--border-strong);border-radius:8px;background:var(--card)">' +
        '<input class="ai-in" id="recoverReasonIn" placeholder="Explain the missing, junk, or altered receipt (invalid files are quarantined; gap stays visible)">' +
        '<div class="row" style="margin-top:.45rem"><button class="btn primary" id="btnSubmitRecoverGap" data-endpoint="/api/receipts/recover-gap" ' + (trustActionBusy ? 'disabled' : '') + '>Record Gap Recovery</button></div>' +
        '</div>';
    }
  }
  if (otherAffectedIds.length) {
    const names = otherAffectedIds.map(id => {
      const nm = memberNameById.get(id);
      return nm && nm !== id ? (nm + ' (' + id + ')') : id;
    }).join(', ');
    out += '<div class="tiny muted" id="otherMemberRecoverNote" style="margin-top:.35rem">Affected receipts belong to another member (' + h(names) + '); that member must run recovery on their device.</div>';
  }
  if (pending.length) {
    out += '<div style="font-weight:650;margin:' + (alerts.length ? '.55rem' : '0') + ' 0 .25rem">Members waiting for re-approval (' + pending.length + ')</div>';
    out += '<div class="tiny muted" style="margin-bottom:.25rem">Check each member\'s key fingerprint with that person before approving.</div>';
    out += pending.map(m => {
      const srcs = Array.isArray(m.allowedSources) && m.allowedSources.length ? m.allowedSources.join(', ') : 'none';
      return '<div class="row tiny" style="margin-bottom:.25rem"><span><strong>' + h(m.name || m.id) + '</strong> (<span class="mono">' + h(m.id) + '</span>) · fp <span class="mono">' + h(m.keyFingerprint || 'none') + '</span> · role <span class="mono">' + h(m.role || 'member') + '</span> · sources <span class="mono">' + h(srcs) + '</span></span>' +
        (owner && m.pubKey ? ('<button class="btn" data-reapprove-member="' + h(m.id) + '" data-reapprove-key="' + h(m.pubKey) + '">Re-approve</button>') : '') + '</div>';
    }).join('');
  }
  if (gaps.length) {
    out += '<div style="font-weight:650;margin:' + ((alerts.length || pending.length) ? '.55rem' : '0') + ' 0 .25rem">Recovered receipt gap' + (gaps.length === 1 ? '' : 's') + ' (' + gaps.length + ')</div>';
    out += gaps.map(g => {
      const qf = Array.isArray(g.quarantinedFiles) && g.quarantinedFiles.length ? (' [quarantined ' + h(g.quarantinedFiles.map(q => q && q.file).filter(Boolean).join(', ')) + ']') : '';
      return '<div class="tiny muted">seq ' + h(String(g.seq)) + ' · ' + h(g.memberName || g.memberId) + (Array.isArray(g.missingSeqs) && g.missingSeqs.length ? (' [missing seq ' + h(g.missingSeqs.join(', ')) + ']') : '') + qf + ': ' + h(g.reason || 'gap acknowledged') + '</div>';
    }).join('');
  }
  out += '</section>';
  return out;
}

function render() {
  renderNavRail();
  renderNavBar();
  renderChatPane();
  const shareHost = ensureShareRoomHost();
  shareHost.innerHTML = renderShareToRoomModal();
  const app = document.getElementById('app');
  if (stage === 'auth' || INITIAL.authRequired) { app.innerHTML = renderAuthGate(''); return; }
  const trustHtml = renderWorkspaceTrustBanner();
  if (stage === 'import') { app.innerHTML = trustHtml + renderLanding(); return; }
  if (stage === 'scanning') { app.innerHTML = renderScanning(); return; }
  if (stage === 'focus') { app.innerHTML = trustHtml + renderFocusPicker(); return; }

  const st = cur();
  if (st.screen === 'root') {
    if (st.tab === 'home') app.innerHTML = trustHtml + renderHomeView();
    else if (st.tab === 'visuals') app.innerHTML = trustHtml + renderVisualsView();
    else if (st.tab === 'findings') app.innerHTML = trustHtml + renderFindingsView();
    else if (st.tab === 'files') app.innerHTML = trustHtml + renderFilesView();
    else if (st.tab === 'entities') app.innerHTML = trustHtml + renderEntitiesView();
    else app.innerHTML = trustHtml + renderFocusView();
  } else if (st.screen === 'finding') app.innerHTML = trustHtml + renderFindingDetail(st.id);
  else if (st.screen === 'file') app.innerHTML = trustHtml + renderFileDetail(st.id);
  else if (st.screen === 'entity') app.innerHTML = trustHtml + renderEntityDetail(st.id);
  else if (st.screen === 'edge') app.innerHTML = trustHtml + renderEdgeDetail(st.id);
  else if (st.screen === 'export') app.innerHTML = trustHtml + renderExportView();

  if (st.screen === 'root' && ((st.tab === 'visuals' && biVisuals.flow) || (st.tab === 'focus' && focusViewMode === 'treemap' && biVisuals.flow) || (st.tab === 'home' && homeWidgets.flow))) {
    requestAnimationFrame(() => drawWires());
  }
}

function downloadOfflineCopy() {
  const dataEl = document.getElementById('cg-deconstruct-data');
  const scripts = [...document.querySelectorAll('script')];
  const appScript = scripts.find(s => !s.id && s.textContent && s.textContent.includes('clientApp'));
  if (!dataEl || !appScript) { notify('Use File -> Save Page As to save an offline copy.'); return; }
  let safePayloadText = dataEl.textContent;
  try {
    const parsed = JSON.parse(dataEl.textContent);
    parsed.liveToken = null;
    parsed.currentUser = null;
    parsed.localMemberId = '';
    parsed.teamDecisions = { overlays: [], byFindingId: {}, allByFindingId: {} };
    parsed.isTeamMode = false;
    if (parsed.messageTriage && Array.isArray(parsed.messageTriage.items)) {
      parsed.messageTriage = {
        ...parsed.messageTriage,
        counts: { ...(parsed.messageTriage.counts || {}), handled: 0 },
        items: parsed.messageTriage.items.map(it => ({ ...it, handled: false, handledAt: null }))
      };
    }
    parsed.changeDigest = null;
    parsed.snapshotHistory = [];
    parsed.playbooks = [];
    parsed.verification = null;
    parsed.sourceStatuses = [];
    safePayloadText = JSON.stringify(parsed)
      .replace(/</g, '\\u003c')
      .replace(/>/g, '\\u003e')
      .replace(/&/g, '\\u0026')
      .replace(/\u2028/g, '\\u2028')
      .replace(/\u2029/g, '\\u2029');
  } catch {}
  const cleanHead = document.head.innerHTML
    .replace(/connect-src\s+'self'/gi, "connect-src 'none'")
    .replace(/manifest-src\s+'self'/gi, "manifest-src 'none'")
    .replace(/img-src\s+'self'\s+data:/gi, 'img-src data:')
    .replace(/<link[^>]+rel=["'](?:manifest|icon)["'][^>]*>/gi, '');
  const html = [
    '<!DOCTYPE html>',
    '<html lang="en" data-theme="dark">',
    '<head>',
    cleanHead,
    '</head>',
    '<body>',
    '<input type="file" id="filesPicker" multiple hidden>',
    '<div class="shell" id="shell">',
    '  <nav class="vrail" id="navRail" aria-label="Workspace navigation" hidden></nav>',
    '  <aside class="chat-pane" id="chatPane" hidden></aside>',
    '  <div class="pane-resizer" id="paneResizer" role="separator" aria-orientation="vertical" aria-label="Resize chat and data panes" tabindex="0" title="Drag to resize · Double-click to reset 50/50" hidden></div>',
    '  <div class="ctx-col">',
    '    <header class="chrome" id="chromeBar" hidden></header>',
    '    <main class="pane-main" id="paneMain"><div class="pane-inner" id="app"></div></main>',
    '  </div>',
    '</div>',
    '<div class="toast" id="toast" role="status" aria-live="polite" hidden></div>',
    '<script id="cg-deconstruct-data" type="application/json">' + safePayloadText + '<' + '/script>',
    '<script>' + appScript.textContent + '<' + '/script>',
    '</body>',
    '</html>'
  ].join('\n');
  triggerBlobDownload('common-ground-portable.html', 'text/html;charset=utf-8', html);
  notify('Downloaded offline common-ground-portable.html (local API token stripped; zero network).');
}

/* ==================== Event Delegation ==================== */
document.addEventListener('click', e => {
  const t = e.target;
  if (showDisplayPop && !t.closest('.r-pop') && !t.closest('#btnDisplay')) { showDisplayPop = false; lastCreatedInvite = null; renderNavRail(); }
  if (showChatMenu && !t.closest('.chat-menu-wrap')) { showChatMenu = false; renderChatPane(); }
  if (showRoomMenu && !t.closest('.chat-menu-wrap')) { showRoomMenu = false; renderChatPane(); }

  /* v0.6.0 Shared Rooms click handlers (live server only) */
  const laneBtn = t.closest('[data-chat-lane]');
  if (laneBtn && INITIAL.liveToken) {
    const nextLane = laneBtn.dataset.chatLane === 'rooms' ? 'rooms' : 'private';
    if (nextLane !== chatLane) {
      chatLane = nextLane;
      showChatMenu = false;
      showRoomMenu = false;
      if (chatLane === 'rooms') {
        if (!roomsLoaded) loadRoomsList();
        if (activeRoomId) startRoomSse(activeRoomId);
      } else {
        stopRoomSync();
      }
      renderChatPane();
    }
    return;
  }
  if (t.closest('#btnToggleNewRoom')) { showNewRoomForm = !showNewRoomForm; renderChatPane(); return; }
  if (t.closest('#btnRefreshRooms')) { loadRoomsList(); return; }
  const openRoomBtn = t.closest('[data-open-room]');
  if (openRoomBtn && INITIAL.liveToken) { openRoom(openRoomBtn.dataset.openRoom); return; }
  if (t.closest('#btnBackToRooms')) { stopRoomSync(); activeRoomId = ''; activeRoomMeta = null; roomEvents = []; roomError = ''; showRoomMenu = false; loadRoomsList(); renderChatPane(); return; }
  if (t.closest('#btnRoomMenu')) { showRoomMenu = !showRoomMenu; renderChatPane(); return; }
  if (t.closest('#btnRoomForceRefresh') && activeRoomId) { showRoomMenu = false; openRoom(activeRoomId); return; }
  if (t.closest('#btnRoomRenameToggle') && activeRoomMeta) { showRoomMenu = false; showRoomRenameForm = true; showRoomPinForm = false; roomRenameDraft = activeRoomMeta.title || ''; renderChatPane(); return; }
  if (t.closest('#btnCancelRoomRename')) { showRoomRenameForm = false; renderChatPane(); return; }
  if (t.closest('#btnRoomPinToggle') && activeRoomMeta) { showRoomMenu = false; showRoomPinForm = true; showRoomRenameForm = false; roomPinEditDraft = [...(activeRoomMeta.pinnedFiles || [])]; renderChatPane(); return; }
  if (t.closest('#btnCancelRoomPin')) { showRoomPinForm = false; renderChatPane(); return; }
  if (t.closest('#btnRoomArchiveToggle') && activeRoomId && activeRoomMeta) {
    showRoomMenu = false;
    const act = activeRoomMeta.archived ? 'reopen' : 'archive';
    fetch('/api/rooms/' + encodeURIComponent(activeRoomId) + '/events', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
      body: JSON.stringify({ kind: 'status', action: act })
    }).then(r => r.json().then(j => ({ ok: r.ok, j }))).then(({ ok, j }) => {
      if (!ok || !j.ok) throw new Error((j && j.error) || 'Could not update room');
      activeRoomMeta.archived = act === 'archive';
      mergeRoomEventsIntoState([j.event], false);
      notify(activeRoomMeta.archived ? 'Room archived.' : 'Room reopened.');
      renderChatPane();
    }).catch(err => notify(err.message));
    return;
  }
  if (t.closest('#btnRoomRedactMeta') && activeRoomId && activeRoomMeta) {
    showRoomMenu = false;
    const roomIdForMeta = activeRoomId;
    const isLegacyRoomId = !/^room-[a-f0-9]{4,16}-[a-f0-9]{8}$/.test(roomIdForMeta);
    const confirmMsg = 'Redact the original room title and topic from room summaries and AI context? (Append-only disk history stays until the room folder is deleted.)'
      + (isLegacyRoomId ? '\n\nNote: This room was created before v0.6.1 and keeps its title-based room ID, so redacting the title does not remove it from the ID.' : '');
    const okConfirm = typeof confirm === 'function' ? confirm(confirmMsg) : true;
    if (!okConfirm) return;
    fetch('/api/rooms/' + encodeURIComponent(roomIdForMeta) + '/events', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
      body: JSON.stringify({ kind: 'status', action: 'redact_meta', value: ['title', 'topic'] })
    }).then(r => r.json().then(j => ({ ok: r.ok, j }))).then(({ ok, j }) => {
      if (!ok || !j.ok) throw new Error((j && j.error) || 'Could not redact room metadata');
      mergeRoomEventsIntoState([j.event], false);
      reconcileRoom(roomIdForMeta).catch(() => {});
      notify('Original room title and topic redacted.');
      renderChatPane();
    }).catch(err => notify(err.message));
    return;
  }
  if (t.closest('#btnRoomAskAi') || t.closest('#btnRetryRoomAsk')) { submitRoomMessage({ forceAsk: true }); return; }
  if (t.closest('#btnLoadOlderRoomEvents') && activeRoomId && roomEvents.length) {
    const roomId = activeRoomId;
    const batch = [...roomUnloadedOlderIds].slice(-150);
    if (!batch.length) { roomHasMore = false; renderChatPane(); return; }
    fetch('/api/rooms/' + encodeURIComponent(roomId) + '/events?' + new URLSearchParams({ ids: batch.join(',') }).toString(), {
      headers: { 'x-cg-token': INITIAL.liveToken }
    }).then(r => r.json()).then(j => {
      if (j && j.ok && activeRoomId === roomId) {
        for (const id of batch) roomUnloadedOlderIds.delete(id);
        roomHasMore = roomUnloadedOlderIds.size > 0;
        mergeRoomEventsIntoState(j.events || [], false);
        renderChatPane();
      }
    }).catch(() => {});
    return;
  }
  const redactBtn = t.closest('[data-redact-event]');
  if (redactBtn && activeRoomId && INITIAL.liveToken) {
    const targetEventId = redactBtn.dataset.redactEvent;
    const targetBefore = roomEvents.find(x => x && x.eventId === targetEventId);
    const roomIdForRefresh = activeRoomId;
    fetch('/api/rooms/' + encodeURIComponent(activeRoomId) + '/events', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
      body: JSON.stringify({ kind: 'status', action: 'redact', targetEventId })
    }).then(r => r.json().then(j => ({ ok: r.ok, j }))).then(({ ok, j }) => {
      if (!ok || !j.ok) throw new Error((j && j.error) || 'Could not redact event');
      mergeRoomEventsIntoState([j.event], false);
      if (targetBefore && targetBefore.kind === 'status' && (targetBefore.action === 'rename' || targetBefore.action === 'pin_files')) {
        fetch('/api/rooms/' + encodeURIComponent(roomIdForRefresh) + '/events?limit=1', {
          headers: { 'x-cg-token': INITIAL.liveToken }
        }).then(rr => rr.ok ? rr.json() : null).then(rj => {
          if (rj && rj.room && activeRoomId === roomIdForRefresh) {
            activeRoomMeta = rj.room;
            renderChatPane();
          }
        }).catch(() => {});
      }
      renderChatPane();
    }).catch(err => notify(err.message));
    return;
  }
  const recheckBtn = t.closest('[data-recheck-room-ev]');
  if (recheckBtn && activeRoomId) {
    const ev = roomEvents.find(x => x.eventId === recheckBtn.dataset.recheckRoomEv);
    const chg = ev && ev.staleness && Array.isArray(ev.staleness.changedFiles) ? ev.staleness.changedFiles.map(f => f.split('/').pop()).join(', ') : 'changed files';
    roomDraftText = '@cg Re-check the earlier answer using the updated ' + chg + '.';
    renderChatPane();
    const ri = document.getElementById('roomInput');
    if (ri) ri.focus();
    return;
  }
  const shareChatBtn = t.closest('[data-share-chat-idx]');
  if (shareChatBtn && INITIAL.liveToken) {
    const m = messages[Number(shareChatBtn.dataset.shareChatIdx)];
    if (m && m.role === 'ai') {
      const files = Array.isArray(m.retrievedFiles) ? m.retrievedFiles : [];
      openShareToRoomModal({
        sourceKind: 'chat',
        title: (String(m.text || '').match(/^\s*#{1,3}\s+([^\n]+)/m) || ['', 'Shared AI Analysis'])[1].trim().slice(0, 140),
        summary: String(m.text || '').slice(0, 8000),
        citations: files.slice(0, 12),
        sourceHashes: buildSourceHashesForFiles(files)
      });
    }
    return;
  }
  const shareFindBtn = t.closest('[data-share-finding]');
  if (shareFindBtn && INITIAL.liveToken) {
    const fn = (D.findings || []).find(x => x.id === shareFindBtn.dataset.shareFinding);
    if (fn) {
      const rels = (fn.fileIds || []).map(fid => {
        const fl = (D.files || []).find(f => f.id === fid);
        return fl ? fl.rel : '';
      }).filter(Boolean);
      const costTxt = fmtFindingCostClient(fn, { suffix: '/mo' });
      openShareToRoomModal({
        sourceKind: 'finding',
        title: (fn.label + ': ' + fn.entityKey).slice(0, 140),
        summary: [fn.summary || '', costTxt ? ('Estimated impact: ' + costTxt) : ''].filter(Boolean).join('\n'),
        citations: (fn.citations || []).slice(0, 12),
        sourceHashes: buildSourceHashesForFiles(rels)
      });
    }
    return;
  }
  if (t.closest('#btnShareDraftCheckToRoom') && INITIAL.liveToken && draftCheckResult) {
    const da = draftCheckResult.draftAudit;
    const rc = draftCheckResult.replyCoverage;
    const lines = [];
    const cites = [];
    const rels = [];
    if (da) {
      const rl = da.readingLoad || {};
      const st = da.structure || {};
      lines.push('Draft Audit: ' + da.status + ' · ' + (rl.wordCount || 0) + ' words · ' + (st.firstActionPara ? ('first action ¶' + st.firstActionPara) : 'no action detected'));
      for (const w of (da.warnings || []).slice(0, 6)) lines.push('- ' + w.message);
      for (const m of ((da.workspaceCheck && da.workspaceCheck.matchedItems) || []).slice(0, 8)) {
        cites.push(m.term + ' · ' + m.fileRel);
        rels.push(m.fileRel);
      }
    }
    if (rc) {
      lines.push('Reply Coverage (keyword baseline): ' + (rc.matchedCount || 0) + ' matched · ' + (rc.partialCount || 0) + ' partial · ' + (rc.unaddressedCount || 0) + ' unaddressed');
    }
    openShareToRoomModal({
      sourceKind: 'draft_check',
      title: 'Draft Check Summary',
      summary: lines.join('\n').slice(0, 8000),
      citations: cites,
      sourceHashes: buildSourceHashesForFiles(rels)
    });
    return;
  }
  if (t.closest('#btnCloseShareRoomModal') || t.closest('#btnCancelShareRoom') || t.id === 'shareRoomBackdrop') {
    shareToRoomDraft = null;
    const sh = document.getElementById('shareRoomModalHost');
    if (sh) sh.innerHTML = '';
    return;
  }
  if (t.closest('#btnConfirmShareRoom') && INITIAL.liveToken && shareToRoomDraft) {
    const titleEl = document.getElementById('shareRoomTitleIn');
    const selEl = document.getElementById('shareRoomTargetSel');
    const newEl = document.getElementById('shareNewRoomTitleIn');
    const cardTitle = titleEl ? titleEl.value.trim() : shareToRoomDraft.title;
    let targetId = selEl ? selEl.value : '__new__';
    const newRoomTitle = newEl ? newEl.value.trim() : shareNewRoomTitle;
    if ((targetId === '__new__' || !targetId) && !newRoomTitle) {
      notify('Enter a title for the new room.');
      return;
    }
    shareRoomBusy = true;
    ensureShareRoomHost().innerHTML = renderShareToRoomModal();
    (async () => {
      try {
        if (targetId === '__new__' || !targetId) {
          const cr = await fetch('/api/rooms', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
            body: JSON.stringify({ title: newRoomTitle, pinnedFiles: Object.keys(shareToRoomDraft.sourceHashes || {}) })
          });
          const cj = await cr.json();
          if (!cr.ok || !cj.ok) throw new Error((cj && cj.error) || 'Could not create room');
          targetId = cj.room.roomId;
        }
        const pr = await fetch('/api/rooms/' + encodeURIComponent(targetId) + '/events', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
          body: JSON.stringify({
            kind: 'share_card',
            sourceKind: shareToRoomDraft.sourceKind,
            title: cardTitle || shareToRoomDraft.title,
            summary: shareToRoomDraft.summary,
            citations: shareToRoomDraft.citations || [],
            sourceHashes: shareToRoomDraft.sourceHashes || {}
          })
        });
        const pj = await pr.json();
        if (!pr.ok || !pj.ok) throw new Error((pj && pj.error) || 'Could not share to room');
        shareToRoomDraft = null;
        await loadRoomsList({ silent: true });
        notify('Shared summary to room.');
        openRoom(targetId);
      } catch (err) {
        notify((err && err.message) || 'Could not share to room');
      } finally {
        shareRoomBusy = false;
        const sh2 = document.getElementById('shareRoomModalHost');
        if (sh2) sh2.innerHTML = renderShareToRoomModal();
      }
    })();
    return;
  }
  if (showBiExportMenu && !t.closest('.bi-export-wrap')) { showBiExportMenu = false; render(); }

  if (t.closest('#btnDlPortable')) { showDisplayPop = false; downloadOfflineCopy(); return; }
  if (t.closest('#btnSettingsLlm')) {
    showDisplayPop = false;
    if (stage === 'focus') {
      showLaunchLlmForm = true;
      render();
      setTimeout(() => { const el = document.getElementById('startModelFilter') || document.getElementById('launchProxyUrlIn'); if (el) el.focus(); }, 60);
    } else {
      stage = 'ready';
      if (!messages.length) seedChatWelcome(activeFocus);
      chatOpen = true;
      showAiPanel = true;
      render();
      setTimeout(() => { const el = document.getElementById('chatModelFilter') || document.getElementById('proxyUrlIn'); if (el) el.focus(); }, 60);
    }
    return;
  }
  if (t.closest('#btnCopyOfflineBrief')) {
    showDisplayPop = false;
    const brief = buildSanitizedContextBrief();
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(brief)
        .then(() => { renderNavRail(); notify('Copied sanitized Context Brief (0 raw rows; emails masked).'); })
        .catch(() => { triggerBlobDownload('common-ground-context-brief.md', 'text/markdown;charset=utf-8', brief); renderNavRail(); notify('Downloaded common-ground-context-brief.md.'); });
    } else {
      triggerBlobDownload('common-ground-context-brief.md', 'text/markdown;charset=utf-8', brief);
      renderNavRail();
      notify('Downloaded common-ground-context-brief.md.');
    }
    return;
  }
  if (t.closest('#btnDlCcCsv') || t.closest('#btnSaveCcOut')) {
    const rows = buildCostCenterRollup();
    const hdr = ['Cost Center', 'Department', 'Owner', 'Service', 'Billed Seats', 'Approved Seats', 'Actual / Billed', 'Budget / Cap', 'Post-Reclaim / Remaining', 'Reclaimable Monthly', 'Sign-Off Required'];
    const lines = [hdr.join(','), ...rows.map(r => [
      r.costCenter, r.department, r.owner, r.service, r.billedSeats, r.approvedSeats ?? '',
      r.spendFormatted, r.budgetByCur !== null ? r.budgetFormatted : '', r.postFormatted, r.reclaimFormatted, r.needsSign ? 'Yes' : 'No'
    ].map(csvEscapeCell).join(','))];
    const csvText = lines.join('\n') + '\n';
    if (t.closest('#btnSaveCcOut')) saveOutputToDisk('cost-center-variance.csv', csvText);
    else { triggerBlobDownload('cost-center-variance.csv', 'text/csv;charset=utf-8', csvText); notify('Downloaded cost-center-variance.csv.'); }
    return;
  }
  if (t.closest('#btnDlNumericCsv') || t.closest('#btnSaveNumOut')) {
    const rolls = buildUniversalNumericRollup();
    const hdr = ['Format', 'File / Sheet', 'Rows', 'Column', 'Total', 'Duplicates', 'Summary Rows Excluded'];
    const lines = [hdr.join(',')];
    for (const r of rolls) {
      if (r.cols.length) {
        for (const c of r.cols) {
          const cVal = (c.sumCents == null || c.mixedCurrency || c.mixedNumberFormat || c.ambiguousNumberFormat)
            ? 'not summed'
            : (c.isMoney ? fmtCurrencyCentsClient(c.sumCents, c.currency || 'USD') : String(Math.round(c.sumCents / 100)));
          lines.push([r.format, r.rel, r.recordCount, c.header, cVal, r.dupCount ? (r.dupCount + ' (' + r.dupCol + ')') : '0', r.excludedSummaryRows || 0].map(csvEscapeCell).join(','));
        }
      } else {
        lines.push([r.format, r.rel, r.recordCount, '', '', r.dupCount ? (r.dupCount + ' (' + r.dupCol + ')') : '0', r.excludedSummaryRows || 0].map(csvEscapeCell).join(','));
      }
    }
    const csvText = lines.join('\n') + '\n';
    if (t.closest('#btnSaveNumOut')) saveOutputToDisk('numeric-totals-rollup.csv', csvText);
    else { triggerBlobDownload('numeric-totals-rollup.csv', 'text/csv;charset=utf-8', csvText); notify('Downloaded numeric-totals-rollup.csv.'); }
    return;
  }
  const dlFileBtn = t.closest('[data-dl-file-csv]') || t.closest('[data-save-file-out]');
  if (dlFileBtn) {
    const isSaveOut = Boolean(dlFileBtn.dataset.saveFileOut);
    const fid = dlFileBtn.dataset.saveFileOut || dlFileBtn.dataset.dlFileCsv;
    const fl = D.files.find(x => x.id === fid);
    if (fl && fl.headers.length) {
      const base = String(fl.name || 'table').replace(/[^a-z0-9._-]+/gi, '-');
      const fn = base.toLowerCase().endsWith('.csv') ? base : (base + '.csv');
      if (INITIAL.liveToken) {
        fetch('/api/file-rows', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
          body: JSON.stringify({ fileId: fl.id, rolePack: INITIAL.activeRolePack || '', format: 'csv' })
        }).then(r => r.json().then(j => ({ ok: r.ok, j }))).then(({ ok, j }) => {
          if (!ok || !j || typeof j.csv !== 'string') throw new Error((j && j.error) || 'Could not export CSV');
          if (isSaveOut) {
            saveOutputToDisk(fn, j.csv);
            if (j.truncatedExport) notify('Saved first 25,000 of ' + j.matchedRows.toLocaleString('en-US') + ' rows to outputs/.');
          } else {
            triggerBlobDownload(fn, 'text/csv;charset=utf-8', j.csv);
            notify(j.truncatedExport
              ? ('Downloaded ' + fn + ' (first 25,000 of ' + j.matchedRows.toLocaleString('en-US') + ' rows).')
              : ('Downloaded ' + fn + ' (' + j.matchedRows.toLocaleString('en-US') + ' rows).'));
          }
        }).catch(err => notify((err && err.message) || 'Could not export CSV'));
      } else {
        const biHasAll = Boolean(fl.biData && Array.isArray(fl.biData.cols) && fl.headers.every(hd => fl.biData.cols.includes(hd)));
        const biRows = biHasAll ? getBiSourceRows(fl).rows : null;
        const srcRows = (biRows && biRows.length >= (fl.records || []).length) ? biRows : (fl.records || []);
        const isPartial = (fl.recordCount || srcRows.length) > srcRows.length;
        const lines = [fl.headers.map(csvEscapeCell).join(','), ...srcRows.map(r => fl.headers.map(hd => csvEscapeCell(r.fields ? r.fields[hd] : '')).join(','))];
        const csvText = lines.join('\n') + '\n';
        if (isSaveOut) saveOutputToDisk(fn, csvText);
        else {
          triggerBlobDownload(fn, 'text/csv;charset=utf-8', csvText);
          notify(isPartial
            ? ('Downloaded ' + fn + ' (' + srcRows.length + ' of ' + fl.recordCount + ' rows — open via live server for full export).')
            : ('Downloaded ' + fn + ' (' + srcRows.length + ' rows).'));
        }
      }
    }
    return;
  }
  if (t.closest('#btnToggleResetForm')) { showResetForm = !showResetForm; render(); return; }
  if (t.closest('#btnToggleRecoverForm')) { showRecoverForm = !showRecoverForm; render(); return; }
  if (t.closest('#btnSubmitWorkspaceReset')) {
    if (!INITIAL.liveToken || trustActionBusy) return;
    const cEl = document.getElementById('resetConfirmTextIn');
    const rEl = document.getElementById('resetReasonIn');
    const confirmText = cEl ? cEl.value.trim() : '';
    const reason = rEl ? rEl.value.trim() : '';
    resetConfirmDraft = cEl ? cEl.value : '';
    resetReasonDraft = rEl ? rEl.value : '';
    trustActionBusy = true; render();
    fetch('/api/workspace/confirm-reset', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
      body: JSON.stringify({ confirmText, reason })
    }).then(r => r.json().then(j => ({ ok: r.ok, j }))).then(({ ok, j }) => {
      if (!ok) throw new Error((j && j.error) || 'Workspace reset failed');
      verificationState = j.verification || null;
      showResetForm = false;
      resetConfirmDraft = '';
      resetReasonDraft = '';
      notify('Workspace trust pin reset confirmed.');
    }).catch(err => notify(err.message)).finally(() => { trustActionBusy = false; render(); });
    return;
  }
  if (t.closest('#btnSubmitRecoverGap')) {
    if (!INITIAL.liveToken || trustActionBusy) return;
    const rEl = document.getElementById('recoverReasonIn');
    const reason = rEl ? rEl.value.trim() : '';
    trustActionBusy = true; render();
    fetch('/api/receipts/recover-gap', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
      body: JSON.stringify({ reason })
    }).then(r => r.json().then(j => ({ ok: r.ok, j }))).then(({ ok, j }) => {
      if (!ok) throw new Error((j && j.error) || 'Gap recovery failed');
      verificationState = j.verification || null;
      showRecoverForm = false;
      notify('Receipt gap recovery recorded.');
    }).catch(err => notify(err.message)).finally(() => { trustActionBusy = false; render(); });
    return;
  }
  const reapBtn = t.closest('[data-reapprove-member]');
  if (reapBtn) {
    if (!INITIAL.liveToken) return;
    fetch('/api/members', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
      body: JSON.stringify({ id: reapBtn.dataset.reapproveMember, pubKey: reapBtn.dataset.reapproveKey, reapprovePending: true })
    }).then(r => r.json().then(j => ({ ok: r.ok, j }))).then(({ ok, j }) => {
      if (!ok) throw new Error((j && j.error) || 'Re-approval failed');
      return fetch('/api/receipts/verify', { headers: { 'x-cg-token': INITIAL.liveToken } }).then(vr => vr.json());
    }).then(v => {
      verificationState = v;
      notify('Member re-approved.');
      render();
    }).catch(err => notify(err.message));
    return;
  }
  if (t.closest('#btnOpenDropDir')) { showDisplayPop = false; openLocalFolder('drop'); return; }
  if (t.closest('#btnOpenOutputsDir')) { showDisplayPop = false; openLocalFolder('outputs'); return; }
  if (t.closest('#btnRescanDrop')) {
    if (INITIAL.liveToken) {
      notify('Re-scanning drop-files-here/ & granted sources…');
      window.location.reload();
    }
    return;
  }
  if (t.closest('#btnPickerUrlToggle')) {
    stage = 'ready';
    showFilesUrl = true;
    hist = [{ screen: 'root', tab: 'files' }];
    hIdx = 0;
    if (!messages.length) seedChatWelcome(activeFocus);
    chatOpen = true;
    render();
    setTimeout(() => { const el = document.getElementById('filesUrlIn'); if (el) el.focus(); }, 60);
    return;
  }
  if (t.closest('#btnToggleLaunchLlm') || t.closest('[data-toggle-launch-llm]')) {
    showLaunchLlmForm = !showLaunchLlmForm;
    render();
    if (showLaunchLlmForm) setTimeout(() => { const el = document.getElementById('launchProxyUrlIn'); if (el) el.focus(); }, 50);
    return;
  }
  if (t.closest('#btnDismissLaunchLlm')) {
    dismissLaunchLlm = true;
    showLaunchLlmForm = false;
    render();
    return;
  }
  if (t.closest('#btnSaveLaunchProxy')) {
    if (!INITIAL.liveToken) return;
    const uEl = document.getElementById('launchProxyUrlIn');
    const kEl = document.getElementById('launchProxyKeyIn');
    let pUrl = uEl ? uEl.value.trim() : '';
    if (pUrl && !/^[a-z][a-z0-9+.-]*:/i.test(pUrl)) pUrl = 'https:' + String.fromCharCode(47, 47) + pUrl;
    const body = { proxyUrl: pUrl };
    if (kEl && kEl.value.trim()) body.keys = { proxy: kEl.value.trim() };
    fetch('/api/config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
      body: JSON.stringify(body)
    }).then(r => r.json().then(j => ({ ok: r.ok, j }))).then(({ ok, j }) => {
      if (!ok) throw new Error((j && j.error) || 'Could not save proxy config');
      return fetchLiveModels();
    }).then(() => {
      const nModels = countDiscoveredModels();
      showLaunchLlmForm = nModels > 0;
      notify(nModels ? ('Loaded ' + nModels + ' model(s) — pick your default below.') : 'Proxy saved (0 models discovered — verify endpoint/key or network).');
      render();
      if (nModels > 0) setTimeout(() => { const el = document.getElementById('startModelFilter') || document.getElementById('landModelFilter') || document.getElementById('startModelSel'); if (el) el.focus(); }, 50);
    }).catch(err => notify(err.message));
    return;
  }
  if (t.closest('#btnResuggestViews')) { maybeRunAiSuggest(true); return; }
  const jumpBi = t.closest('[data-jump-bi-g]');
  if (jumpBi) {
    activeFocus = 'architecture';
    roleLens = 'architecture';
    focusViewMode = 'treemap';
    treemapGroup = jumpBi.dataset.jumpBiG;
    treemapMetric = jumpBi.dataset.jumpBiM;
    biGroupFilter = null;
    biFilterCol = '';
    biFilterVal = '';
    biExcluded = new Set();
    stage = 'ready';
    hist = [{ screen: 'root', tab: 'visuals' }];
    hIdx = 0;
    if (!messages.length) seedChatWelcome('architecture');
    chatOpen = true;
    render();
    return;
  }
  const askJump = t.closest('[data-ask-jump]');
  if (askJump) {
    const q = askJump.dataset.askJump;
    stage = 'ready';
    const openTree = /overview/i.test(q) && (D.files || []).length > 15;
    if (openTree) filesViewMode = 'tree';
    hist = [{ screen: 'root', tab: openTree ? 'files' : 'home' }];
    hIdx = 0;
    if (!messages.length) seedChatWelcome(activeFocus);
    chatOpen = true;
    render();
    submitChat(q);
    return;
  }
  if (t.closest('#btnChatAllFiles')) {
    e.preventDefault();
    const sInp = document.getElementById('startAskInput');
    const typed = sInp ? sInp.value.trim() : '';
    stage = 'ready';
    hist = [{ screen: 'root', tab: 'home' }];
    hIdx = 0;
    if (!messages.length) seedChatWelcome(activeFocus);
    chatOpen = true;
    render();
    if (typed) submitChat(typed);
    else setTimeout(() => { const el = document.getElementById('chatInput'); if (el) el.focus(); }, 60);
    return;
  }
  if (t.closest('#btnRunDemoImport')) { runImportSequence(DEMO_MODEL, false); return; }
  if (t.closest('#btnLandingFiles') || t.closest('#btnImportFiles')) { showDisplayPop = false; document.getElementById('filesPicker').click(); return; }
  const biPreset = t.closest('[data-bi-preset-g]');
  if (biPreset) {
    treemapGroup = biPreset.dataset.biPresetG;
    treemapMetric = biPreset.dataset.biPresetM;
    biGroupFilter = null;
    biFilterCol = '';
    biFilterVal = '';
    biExcluded = new Set();
    render();
    return;
  }
  const biExBtn = t.closest('[data-bi-exclude]');
  if (biExBtn) {
    const g = biExBtn.dataset.biExclude;
    if (biExcluded.has(g)) biExcluded.delete(g);
    else {
      biExcluded.add(g);
      if (biGroupFilter === g) biGroupFilter = null;
    }
    activeCtx = biExcluded.size
      ? { label: 'What-If sandbox (excluding ' + [...biExcluded].slice(0, 3).join(', ') + (biExcluded.size > 3 ? (' +' + (biExcluded.size - 3) + ' more') : '') + ')', kind: 'whatif', id: '' }
      : null;
    render();
    return;
  }
  if (t.closest('#btnResetWhatIf')) {
    biExcluded = new Set();
    if (activeCtx && activeCtx.kind === 'whatif') activeCtx = null;
    render();
    return;
  }
  if (t.closest('#clearBiWhereChip')) {
    biFilterCol = '';
    biFilterVal = '';
    biExcluded = new Set();
    biGroupFilter = null;
    render();
    return;
  }
  const biGrpBtn = t.closest('[data-bi-group]');
  if (biGrpBtn) {
    const g = biGrpBtn.dataset.biGroup;
    biGroupFilter = biGroupFilter === g ? null : g;
    if (biGrpBtn.dataset.biCtx) activeCtx = { label: biGrpBtn.dataset.biCtx, kind: 'bi', id: '' };
    render();
    return;
  }
  if (t.closest('#clearBiGrpChip')) { biGroupFilter = null; render(); return; }
  const modeBtn = t.closest('[data-chat-mode]');
  if (modeBtn) {
    const nextMode = modeBtn.dataset.chatMode === 'draft' ? 'draft' : 'explore';
    if (chatMode !== nextMode) {
      chatMode = nextMode;
      dynamicFollowUps = [];
      persistChatSession();
      notify(chatMode === 'draft' ? 'Switched to 🛠 Draft mode (saves only to outputs/, originals read-only).' : 'Switched to 🔒 Explore mode (read-only).');
      renderChatPane();
    }
    return;
  }
  if (t.closest('#btnToggleCompacted')) {
    showCompactedMem = !showCompactedMem;
    renderChatPane();
    return;
  }
  if (t.closest('#btnChatMenu')) { showChatMenu = !showChatMenu; renderChatPane(); return; }
  if (t.closest('#btnBiExportMenu')) { showBiExportMenu = !showBiExportMenu; render(); return; }
  if (t.closest('#btnToggleLandingUrl')) { showLandingUrl = !showLandingUrl; render(); if (showLandingUrl) setTimeout(() => { const el = document.getElementById('landingUrlIn'); if (el) el.focus(); }, 50); return; }
  if (t.closest('#btnToggleFilesUrl')) { showFilesUrl = !showFilesUrl; render(); if (showFilesUrl) setTimeout(() => { const el = document.getElementById('filesUrlIn'); if (el) el.focus(); }, 50); return; }
  if (t.closest('#btnToggleFilesFolder')) { showFilesFolderAdd = !showFilesFolderAdd; render(); if (showFilesFolderAdd) setTimeout(() => { const el = document.getElementById('grantFolderPathIn'); if (el) el.focus(); }, 50); return; }
  if (t.closest('#btnGrantFolderSubmit')) {
    if (!INITIAL.liveToken) return;
    const kEl = document.getElementById('grantConnectorKindSel');
    const pEl = document.getElementById('grantFolderPathIn');
    const lEl = document.getElementById('grantFolderLabelIn');
    const kind = kEl ? kEl.value : 'local-folder';
    const rawPath = pEl ? pEl.value.trim() : '';
    const rawLabel = lEl ? lEl.value.trim() : '';
    if (!rawPath) { notify(kind === 'snapshot-bundle' ? 'Enter a path to a .cg-snapshot.json bundle file.' : 'Enter a local folder, mounted /Volumes/... share, or synced OneDrive folder path.'); return; }
    fetch('/api/sources/add', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
      body: JSON.stringify({ kind, path: rawPath, label: rawLabel })
    }).then(r => r.json().then(j => ({ ok: r.ok, j }))).then(({ ok, j }) => {
      if (!ok) throw new Error((j && j.error) || 'Could not connect source');
      notify('Connected read-only source "' + ((j.connector && j.connector.label) || rawPath) + '" — refreshing…');
      setTimeout(() => window.location.reload(), 400);
    }).catch(err => notify(err.message));
    return;
  }
  const revokeSrcBtn = t.closest('[data-revoke-source]');
  if (revokeSrcBtn) {
    if (!INITIAL.liveToken) return;
    const sid = revokeSrcBtn.dataset.revokeSource;
    fetch('/api/sources/revoke', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
      body: JSON.stringify({ sourceId: sid })
    }).then(r => r.json().then(j => ({ ok: r.ok, j }))).then(({ ok, j }) => {
      if (!ok) throw new Error((j && j.error) || 'Could not remove source');
      notify('Removed source pointer from this device — refreshing…');
      setTimeout(() => window.location.reload(), 350);
    }).catch(err => notify(err.message));
    return;
  }
  if (t.closest('#btnExportSession')) {
    showChatMenu = false;
    const md = buildFullSessionExportMd();
    saveOutputToDisk('session-report.md', md);
    renderChatPane();
    return;
  }
  if (t.closest('#btnClearChat')) {
    showChatMenu = false;
    compactedSummary = '';
    showCompactedMem = false;
    dynamicFollowUps = [];
    chatDraftText = '';
    stagedEphemeral = null;
    stagedPromptActive = false;
    retryEphemeralByMsgId.clear();
    chatPinnedBottom = true;
    seedChatWelcome(activeFocus);
    persistChatSession();
    notify('Cleared chat context window (0% history).');
    renderChatPane();
    return;
  }
  if (t.closest('#btnCompactChat') || t.closest('[data-chat-action="compact"]')) {
    showChatMenu = false;
    if (compactBusy || messages.length <= 4) return;
    if (INITIAL.liveToken) {
      compactBusy = true;
      renderChatPane();
      fetch('/api/deconstruct-compact', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
        body: JSON.stringify({
          rootName: D.rootName || '',
          chatMode,
          compactedSummary,
          messages,
          selectedModel: liveState.selected
        })
      }).then(r => r.json().then(j => ({ ok: r.ok, j }))).then(({ ok, j }) => {
        if (!ok || !j.ok) throw new Error((j && j.error) || 'Could not compact session');
        compactedSummary = j.compactedSummary || compactedSummary;
        if (Array.isArray(j.messages)) messages = j.messages;
        notify('Compacted earlier chat (' + (j.beforeTokens || 0) + ' -> ' + (j.afterTokens || 0) + ' tok) · last 4 turns kept.');
      }).catch(err => notify(err.message)).finally(() => {
        compactBusy = false;
        renderChatPane();
      });
    } else {
      const older = messages.slice(0, Math.max(0, messages.length - 4));
      const recent = messages.slice(-4);
      const bullets = [];
      if (compactedSummary.trim()) bullets.push(compactedSummary.trim());
      for (const m of older) {
        const first = String(m.text || '').split(/\r?\n/).map(s => s.trim()).filter(Boolean).slice(0, 2).join(' ').slice(0, 200);
        if (first) bullets.push('- **' + (m.role === 'user' ? 'User' : 'Assistant') + ':** ' + first);
      }
      compactedSummary = bullets.join('\n').slice(0, 6000);
      messages = recent;
      persistChatSession();
      notify('Compacted older turns into memory · last 4 turns kept.');
      renderChatPane();
    }
    return;
  }
  const tplBtn = t.closest('[data-apply-home-tpl]');
  if (tplBtn) {
    const tk = tplBtn.dataset.applyHomeTpl;
    if (tk === 'finops') {
      homeWidgets = { ...DEFAULT_HOME_WIDGETS, pulse: true, totals: true, bi: true, actions: true };
      const bi = discoverBiOptions();
      if (bi.presets && bi.presets[0]) { treemapGroup = bi.presets[0].group; treemapMetric = bi.presets[0].metric; }
    } else if (tk === 'itops') {
      homeWidgets = { ...DEFAULT_HOME_WIDGETS, pulse: true, keyFiles: true, bi: true, files: true, flow: true };
    } else if (tk === 'exec') {
      homeWidgets = { ...DEFAULT_HOME_WIDGETS, pulse: true, actions: true, totals: true, files: true };
    }
    saveHomeWidgets();
    setHomeTemplateDismissed(true);
    showCustomizeHome = false;
    notify('Applied Home template — adjust anytime via Customize ▾.');
    render();
    return;
  }
  if (t.closest('#btnSaveHomeDefault')) {
    saveHomeWidgetsAsBrowserDefault();
    notify('Saved current Home widget layout as the browser default for new workspaces.');
    return;
  }
  if (t.closest('#btnDismissHomeTpl')) {
    setHomeTemplateDismissed(true);
    render();
    return;
  }
  if (t.closest('#btnCustomizeHome') || t.closest('[data-open-customize-home]')) {
    showCustomizeHome = !showCustomizeHome;
    render();
    return;
  }
  const hwBtn = t.closest('[data-home-widget]');
  if (hwBtn) {
    const wk = hwBtn.dataset.homeWidget;
    if (wk in homeWidgets) {
      homeWidgets[wk] = !homeWidgets[wk];
      saveHomeWidgets();
      render();
    }
    return;
  }
  if (t.closest('#btnResetHomeWidgets')) {
    homeWidgets = { ...DEFAULT_HOME_WIDGETS };
    saveHomeWidgets();
    setHomeTemplateDismissed(false);
    showCustomizeHome = false;
    notify('Reset Home to a blank slate (all widgets off; pinned cards kept).');
    render();
    return;
  }
  if (t.closest('#btnPinBiHome') && currentBiPinSpec) {
    const idx = homePins.findIndex(p => p.id === currentBiPinSpec.id);
    if (idx >= 0) {
      homePins.splice(idx, 1);
      saveHomePins();
      notify('Removed "' + currentBiPinSpec.title + '" from Home.');
    } else {
      homePins.unshift({ ...currentBiPinSpec });
      saveHomePins();
      notify('Pinned "' + currentBiPinSpec.title + '" to Home.');
    }
    render();
    return;
  }
  const pinFileBtn = t.closest('[data-pin-file]');
  if (pinFileBtn) {
    const rel = pinFileBtn.dataset.pinFile;
    const fl = D.files.find(f => f.rel === rel);
    const pid = 'file:' + rel;
    const idx = homePins.findIndex(p => p.id === pid);
    if (idx >= 0) {
      homePins.splice(idx, 1);
      saveHomePins();
      notify('Removed ' + (fl ? fl.name : rel) + ' from Home.');
    } else if (fl) {
      homePins.unshift({ id: pid, kind: 'file', title: fl.name, fileRel: fl.rel, fileName: fl.name });
      saveHomePins();
      notify('Pinned ' + fl.name + ' to Home.');
    }
    render();
    return;
  }
  const unpinBtn = t.closest('[data-unpin-home]');
  if (unpinBtn) {
    const pid = unpinBtn.dataset.unpinHome;
    homePins = homePins.filter(p => p.id !== pid);
    saveHomePins();
    notify('Removed card from Home.');
    render();
    return;
  }
  const openPinBtn = t.closest('[data-open-pin]');
  if (openPinBtn) {
    const pin = homePins.find(p => p.id === openPinBtn.dataset.openPin);
    if (pin && pin.kind === 'bi') {
      const fl = (D.files || []).find(f => f.rel === pin.fileRel) || (D.files || []).find(f => f.name === pin.fileName);
      if (fl) {
        activeFocus = 'architecture';
        roleLens = 'architecture';
        focusViewMode = 'treemap';
        treemapGroup = 'col:' + fl.id + '::' + pin.gCol;
        treemapMetric = pin.mCol ? ('num:' + fl.id + '::' + pin.mCol) : 'records';
        biFilterCol = pin.filterCol || '';
        biFilterVal = pin.filterVal || '';
        biExcluded = new Set(Array.isArray(pin.excluded) ? pin.excluded : []);
        biGroupFilter = null;
        activeCtx = { label: pin.title + ' · ' + fl.name, kind: 'bi', id: '' };
        go({ screen: 'root', tab: 'visuals' });
      }
    }
    return;
  }
  if (t.closest('#btnToggleSafetyReceipt') || t.closest('[data-toggle-safety-receipt]')) {
    showSafetyReceipt = !showSafetyReceipt;
    render();
    return;
  }
  if ((t.closest('#btnCopyBiBrief') || t.closest('[data-bi-action="copy-brief"]')) && lastBiBrief) {
    showBiExportMenu = false;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(lastBiBrief).then(() => { render(); notify('Copied plain-code BI brief to clipboard.'); }).catch(() => notify('Could not access clipboard.'));
    } else {
      notify('Clipboard unavailable — use Download CSV or Save to outputs/.');
    }
    return;
  }
  if ((t.closest('#btnDlBiCsv') || t.closest('#btnSaveBiOut') || t.closest('[data-bi-action="dl-csv"]') || t.closest('[data-bi-action="save-out"]')) && lastBiExport) {
    showBiExportMenu = false;
    const isSaveOut = Boolean(t.closest('#btnSaveBiOut') || t.closest('[data-bi-action="save-out"]'));
    const lines = [
      lastBiExport.headers.map(csvEscapeCell).join(','),
      ...lastBiExport.rows.map(r => r.map(csvEscapeCell).join(','))
    ];
    const csvText = lines.join('\n') + '\n';
    if (isSaveOut) { render(); saveOutputToDisk(lastBiExport.filename, csvText); }
    else { triggerBlobDownload(lastBiExport.filename, 'text/csv;charset=utf-8', csvText); render(); notify('Downloaded ' + lastBiExport.filename + '.'); }
    return;
  }
  const urlFetchBtn = t.closest('[data-url-fetch]') || t.closest('#btnFetchPublicUrl');
  if (urlFetchBtn) {
    if (!INITIAL.liveToken) return;
    const targetId = urlFetchBtn.dataset.urlFetch || 'publicUrlIn';
    const inp = document.getElementById(targetId);
    let raw = inp ? inp.value.trim() : '';
    if (!raw) { notify('Enter a public HTTPS webpage address first.'); return; }
    if (!/^[a-z][a-z0-9+.-]*:/i.test(raw)) raw = 'https:' + String.fromCharCode(47, 47) + raw;
    if (!/^https:/i.test(raw)) { notify('Only public HTTPS URLs are allowed.'); return; }
    notify('Fetching public webpage snapshot…');
    fetch('/api/sources/fetch-url', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
      body: JSON.stringify({ url: raw })
    }).then(r => r.json().then(j => ({ ok: r.ok, j }))).then(({ ok, j }) => {
      if (!ok) throw new Error((j && j.error) || 'Could not snapshot URL');
      showDisplayPop = false;
      notify('Saved ' + (j.snapshot && j.snapshot.fileName ? j.snapshot.fileName : 'webpage snapshot') + ' — reloading map…');
      setTimeout(() => window.location.reload(), 450);
    }).catch(err => notify(err.message));
    return;
  }
  if (t.closest('#btnExitRolePack')) { window.location.href = '/deconstruct'; return; }
  if (t.closest('#btnReplayLanding')) { showDisplayPop = false; stage = 'import'; chatOpen = false; render(); return; }
  if (t.closest('#btnResetLocalUi')) {
    showDisplayPop = false;
    try {
      const toRemove = [];
      for (let i = 0; i < localStorage.length; i++) {
        const k = localStorage.key(i);
        if (k && k.startsWith('cg_')) toRemove.push(k);
      }
      for (const k of toRemove) localStorage.removeItem(k);
    } catch {}
    homeWidgets = { ...DEFAULT_HOME_WIDGETS };
    homePins = [];
    homeNotesText = '';
    homeTemplateDismissed = false;
    chatMode = 'explore';
    chatSplitPct = 50;
    applyChatSplit(50, false);
    compactedSummary = '';
    showCompactedMem = false;
    dynamicFollowUps = [];
    messages = [];
    activeCtx = null;
    activeFocus = detectRoleLens(D);
    roleLens = activeFocus;
    showTriagePanel = false;
    triagePanelTab = 'triage';
    showLandingDraftCheck = false;
    draftCheckSubject = '';
    draftCheckText = '';
    draftIncomingText = '';
    draftCheckResult = null;
    draftCheckRunSeq++;
    draftCheckBusy = false;
    stagedEphemeral = null;
    stagedPromptActive = false;
    retryEphemeralByMsgId.clear();
    isCustomImport = false;
    workspaceOpened = Boolean(!INITIAL.isDemo || INITIAL.activeRolePack);
    explicitDemoOpened = false;
    D = workspaceOpened ? DEMO_MODEL : makeEmptyWorkspaceModel();
    messageTriage = workspaceOpened ? DEMO_TRIAGE : null;
    initResolutions(D);
    chatOpen = false;
    stage = 'import';
    if (INITIAL.liveToken) {
      fetch('/api/deconstruct-session', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
        body: JSON.stringify({ rootName: '', chatMode: 'explore', compactedSummary: '', messages: [] })
      }).catch(() => {});
      syncUserPrefsToServer({ homeWidgets: { ...DEFAULT_HOME_WIDGETS }, homePins: [], homeNotes: '', roleLens: '' });
    }
    notify('Reset UI preferences & chat history for a fresh first-run view (files, outputs/, and model/proxy keys untouched).');
    render();
    return;
  }
  if (t.closest('#btnResetDemo')) { runImportSequence(DEMO_MODEL, false); return; }

  const pickFocus = t.closest('[data-pick-focus]');
  if (pickFocus) { enterFocus(pickFocus.dataset.pickFocus); return; }
  if (t.closest('#btnSwitchFocus')) { stage = 'focus'; chatOpen = false; showDisplayPop = false; render(); maybeRunAiSuggest(false); return; }
  const fMode = t.closest('[data-focus-mode]');
  if (fMode) { focusViewMode = fMode.dataset.focusMode; render(); return; }
  const biVis = t.closest('[data-bi-vis]');
  if (biVis) {
    const k = biVis.dataset.biVis;
    if (k in biVisuals) {
      biVisuals[k] = !biVisuals[k];
      showFlowMap = biVisuals.flow;
      render();
      if (biVisuals.flow) requestAnimationFrame(() => drawWires());
    }
    return;
  }
  if (t.closest('#btnToggleFlow')) { biVisuals.flow = !biVisuals.flow; showFlowMap = biVisuals.flow; render(); return; }

  if (t.closest('#btnBack')) { goBack(); return; }
  if (t.closest('#btnUp')) { goUp(); return; }
  if (t.closest('#btnHome')) { goHome(); return; }
  if (t.closest('#btnExport')) {
    if (stage !== 'ready') { stage = 'ready'; if (!messages.length) seedChatWelcome(activeFocus); }
    go({ screen: 'export' });
    return;
  }
  if (t.closest('#btnToggleChat')) {
    if (stage !== 'ready') {
      stage = 'ready';
      if (!messages.length) seedChatWelcome(activeFocus);
      chatOpen = true;
      render();
      setTimeout(() => { const el = document.getElementById('chatInput'); if (el) el.focus(); }, 60);
      return;
    }
    chatOpen = !chatOpen; render(); requestAnimationFrame(() => drawWires()); return;
  }
  if (t.closest('#btnRailLlm')) {
    if (stage !== 'ready') {
      stage = 'ready';
      if (!messages.length) seedChatWelcome(activeFocus);
      chatOpen = true;
      showAiPanel = true;
    } else if (!chatOpen) {
      chatOpen = true;
      showAiPanel = true;
    } else {
      showAiPanel = !showAiPanel;
    }
    render();
    if (showAiPanel) setTimeout(() => { const el = document.getElementById('proxyUrlIn'); if (el) el.focus(); }, 60);
    return;
  }
  if (t.closest('#btnCloseChat')) { stopRoomSync(); showChatMenu = false; showRoomMenu = false; chatOpen = false; render(); requestAnimationFrame(() => drawWires()); return; }
  if (t.closest('#btnAiPanel')) { showChatMenu = false; showAiPanel = !showAiPanel; renderNavRail(); renderChatPane(); return; }
  const roleBtn = t.closest('[data-role-lens]');
  if (roleBtn) { enterFocus(roleBtn.dataset.roleLens); return; }
  if (t.closest('#btnRefreshModels')) { fetchLiveModels().then(() => notify('Refreshed available models.')); return; }
  if (t.closest('#btnSaveProxy')) {
    if (!INITIAL.liveToken) return;
    const uEl = document.getElementById('proxyUrlIn');
    const kEl = document.getElementById('proxyKeyIn');
    let pUrl = uEl ? uEl.value.trim() : '';
    if (pUrl && !/^[a-z][a-z0-9+.-]*:/i.test(pUrl)) pUrl = 'https:' + String.fromCharCode(47, 47) + pUrl;
    const body = { proxyUrl: pUrl };
    if (kEl && kEl.value.trim()) body.keys = { proxy: kEl.value.trim() };
    fetch('/api/config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
      body: JSON.stringify(body)
    }).then(r => r.json().then(j => ({ ok: r.ok, j }))).then(({ ok, j }) => {
      if (!ok) throw new Error((j && j.error) || 'Could not save proxy config');
      return fetchLiveModels();
    }).then(() => {
      const nModels = countDiscoveredModels();
      showAiPanel = nModels > 0;
      notify(nModels ? ('Loaded ' + nModels + ' model(s) — pick your default below.') : 'Proxy saved (0 models discovered — verify endpoint/key or network).');
      render();
      if (nModels > 0) setTimeout(() => { const el = document.getElementById('chatModelFilter') || document.getElementById('chatModelSel'); if (el) el.focus(); }, 50);
    }).catch(err => notify(err.message));
    return;
  }
  if (t.closest('#btnClearCtx')) { activeCtx = null; renderChatPane(); return; }
  if (t.closest('#btnDisplay')) {
    showDisplayPop = !showDisplayPop;
    if (!showDisplayPop) lastCreatedInvite = null;
    else if (showTeamAccess) loadTeamUsersList();
    renderNavRail();
    return;
  }
  if (t.closest('#btnToggleTeamAccess')) {
    showTeamAccess = !showTeamAccess;
    if (showTeamAccess) loadTeamUsersList();
    else { lastCreatedInvite = null; renderNavRail(); }
    return;
  }
  if (t.closest('#btnCopyTeamInvite') && lastCreatedInvite) {
    const link = lastCreatedInvite.link;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(link).then(() => notify('Copied 1-time invite link to clipboard.')).catch(() => {
        const inp = document.getElementById('teamInviteLinkOut');
        if (inp) { inp.focus(); inp.select(); }
        notify('Select and copy the invite link above.');
      });
    } else {
      const inp = document.getElementById('teamInviteLinkOut');
      if (inp) { inp.focus(); inp.select(); }
      notify('Select and copy the invite link above.');
    }
    return;
  }
  if (t.closest('#btnDismissTeamInvite')) {
    lastCreatedInvite = null;
    renderNavRail();
    return;
  }
  const revUserBtn = t.closest('[data-revoke-team-user]');
  if (revUserBtn) {
    if (!INITIAL.liveToken || isNonAdminMember()) return;
    const uid = revUserBtn.dataset.revokeTeamUser;
    fetch('/api/team-users/revoke', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
      body: JSON.stringify({ userId: uid })
    }).then(r => r.json().then(j => ({ ok: r.ok, j }))).then(({ ok, j }) => {
      if (!ok || !j || !j.ok) throw new Error((j && j.error) || 'Could not revoke teammate');
      if (Array.isArray(j.users)) teamUsersList = j.users;
      if (lastCreatedInvite && lastCreatedInvite.user && lastCreatedInvite.user.id === uid) lastCreatedInvite = null;
      notify('Revoked access immediately.');
      renderNavRail();
    }).catch(err => notify((err && err.message) || 'Could not revoke teammate'));
    return;
  }
  if (t.closest('#themeBtn')) {
    document.documentElement.dataset.theme = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
    renderNavRail(); requestAnimationFrame(() => drawWires()); return;
  }
  if (t.closest('#scaleDown') || t.closest('#scaleUp')) {
    scale = Math.max(85, Math.min(135, scale + (t.closest('#scaleUp') ? 5 : -5)));
    document.documentElement.style.fontSize = scale + '%';
    renderNavRail(); requestAnimationFrame(() => drawWires()); return;
  }

  const crumb = t.closest('[data-crumb]');
  if (crumb) {
    const act = crumb.dataset.crumb;
    if (act === 'picker') { stage = 'focus'; chatOpen = false; render(); }
    else if (act === 'home-dash' || act === 'home') goHome();
    else if (act === 'focus-root') go({ screen: 'root', tab: 'focus' });
    else if (act.startsWith('tab:')) go({ screen: 'root', tab: act.slice(4) });
    return;
  }
  const tabBtn = t.closest('[data-tab]');
  if (tabBtn) {
    showDisplayPop = false;
    if (stage !== 'ready') { stage = 'ready'; if (!messages.length) seedChatWelcome(activeFocus); }
    go({ screen: 'root', tab: tabBtn.dataset.tab });
    return;
  }
  const layoutBtn = t.closest('[data-map-layout]');
  if (layoutBtn) { mapLayout = layoutBtn.dataset.mapLayout; render(); return; }
  const dimBtn = t.closest('[data-dim]');
  if (dimBtn) { dimFilter = dimBtn.dataset.dim; hoverTarget = null; render(); return; }
  const fmtBtn = t.closest('[data-fmt-filter]');
  if (fmtBtn) {
    const ft = fmtBtn.dataset.fmtFilter;
    formatFilter = formatFilter === ft ? null : ft;
    hoverTarget = null; render(); return;
  }
  if (t.closest('#clearFmtChip')) { formatFilter = null; render(); return; }
  if (t.closest('#clearFolderChip')) { folderFilter = null; render(); return; }
  const fBtn = t.closest('[data-click-folder]');
  if (fBtn) {
    const fp = fBtn.dataset.clickFolder;
    folderFilter = folderFilter === fp ? null : fp;
    hoverTarget = null; render(); return;
  }

  const citeBtn = t.closest('[data-cite-file]');
  if (citeBtn) {
    jumpToCitedRow(citeBtn.dataset.citeFile, Number(citeBtn.dataset.citeLine || 1), citeBtn.dataset.citePara === '1');
    return;
  }
  if (t.closest('#btnLandingDraftCheck')) { showLandingDraftCheck = !showLandingDraftCheck; render(); return; }
  if (t.closest('#btnCloseLandingDraftCheck')) { showLandingDraftCheck = false; render(); return; }
  if (t.closest('#btnToggleTriage')) {
    if (showTriagePanel && triagePanelTab === 'triage') showTriagePanel = false;
    else { showTriagePanel = true; triagePanelTab = 'triage'; }
    render();
    return;
  }
  if (t.closest('#btnToggleDraftCheck')) {
    if (showTriagePanel && triagePanelTab === 'draft') showTriagePanel = false;
    else { showTriagePanel = true; triagePanelTab = 'draft'; }
    render();
    return;
  }
  if (t.closest('#btnChatDraftCheck')) {
    if (showTriagePanel && triagePanelTab === 'draft' && cur().screen === 'root' && cur().tab === 'home') {
      showTriagePanel = false;
      render();
      return;
    }
    showTriagePanel = true;
    triagePanelTab = 'draft';
    if (cur().screen !== 'root' || cur().tab !== 'home') goHome();
    else render();
    return;
  }
  const triTabBtn = t.closest('[data-triage-tab]');
  if (triTabBtn) {
    triagePanelTab = triTabBtn.dataset.triageTab === 'draft' ? 'draft' : 'triage';
    render();
    return;
  }
  if (t.closest('#btnClearEphemeral')) { stagedEphemeral = null; stagedPromptActive = false; renderChatPane(); return; }
  if (t.closest('#btnClearDraftCheck')) {
    draftCheckRunSeq++;
    draftCheckBusy = false;
    draftCheckSubject = '';
    draftCheckText = '';
    draftIncomingText = '';
    draftCheckResult = null;
    stagedEphemeral = null;
    stagedPromptActive = false;
    retryEphemeralByMsgId.clear();
    render();
    return;
  }
  if (t.closest('#btnRunDraftCheck')) {
    const sEl = document.getElementById('draftSubjectIn');
    const dEl = document.getElementById('draftTextIn');
    const iEl = document.getElementById('draftIncomingIn');
    if (sEl) draftCheckSubject = sEl.value;
    if (dEl) draftCheckText = dEl.value;
    if (iEl) draftIncomingText = iEl.value;
    const enc = typeof TextEncoder === 'function' ? new TextEncoder() : null;
    const byteLen = str => enc ? enc.encode(str).length : str.length;
    if (byteLen(draftCheckSubject) + byteLen(draftCheckText) + byteLen(draftIncomingText) > DRAFT_CHECK_MAX_CHARS) {
      notify('Pasted text exceeds the 128 KB limit — trim it before checking.');
      return;
    }
    const hasDraft = Boolean(draftCheckText.trim() || draftCheckSubject.trim());
    const hasInc = Boolean(draftIncomingText.trim());
    if (!hasDraft && !hasInc) {
      notify('Paste a draft, reply, or incoming message first.');
      return;
    }
    const mode = hasDraft && hasInc ? 'both' : (hasInc ? 'reply' : 'draft');
    if (INITIAL.liveToken && !isCustomImport) {
      const runSeq = ++draftCheckRunSeq;
      draftCheckBusy = true;
      render();
      fetch('/api/check-draft', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
        body: JSON.stringify({ mode, subject: draftCheckSubject, draftText: draftCheckText, incomingText: draftIncomingText, rolePack: INITIAL.activeRolePack || '', useDemo: isExplicitDemoActive() })
      }).then(r => r.json().then(j => ({ ok: r.ok, j }))).then(({ ok, j }) => {
        if (runSeq !== draftCheckRunSeq) return;
        if (!ok || !j || !j.ok) throw new Error((j && j.error) || 'Could not run draft check');
        draftCheckResult = { draftAudit: j.draftAudit || null, replyCoverage: j.replyCoverage || null, workspaceLoaded: Boolean(j.workspaceLoaded) };
      }).catch(err => {
        if (runSeq !== draftCheckRunSeq) return;
        notify((err && err.message) || 'Could not run draft check');
      }).finally(() => {
        if (runSeq !== draftCheckRunSeq) return;
        draftCheckBusy = false;
        render();
      });
    } else {
      draftCheckRunSeq++;
      const draftModel = hasActiveWorkspace() ? D : null;
      const draftAudit = (mode === 'draft' || mode === 'both') ? analyzeDraftMessage(draftCheckText, draftModel, { subject: draftCheckSubject }) : null;
      const replyCoverage = (mode === 'reply' || mode === 'both') ? checkReplyCoverage(draftIncomingText, draftCheckText) : null;
      draftCheckResult = { draftAudit, replyCoverage, workspaceLoaded: Boolean(draftAudit && draftAudit.workspaceCheck && draftAudit.workspaceCheck.workspaceLoaded) };
      render();
    }
    return;
  }
  if (t.closest('#btnStageDraftTopCard') || t.closest('#btnStageReplyVerify')) {
    const isReplyMode = Boolean(t.closest('#btnStageReplyVerify'));
    const sEl = document.getElementById('draftSubjectIn');
    const dEl = document.getElementById('draftTextIn');
    const iEl = document.getElementById('draftIncomingIn');
    if (sEl) draftCheckSubject = sEl.value;
    if (dEl) draftCheckText = dEl.value;
    if (iEl) draftIncomingText = iEl.value;
    if (isReplyMode ? !draftIncomingText.trim() : !draftCheckText.trim()) return;
    const enc = typeof TextEncoder === 'function' ? new TextEncoder() : null;
    const byteLen = str => enc ? enc.encode(str).length : str.length;
    if (byteLen(draftCheckSubject) + byteLen(draftCheckText) + byteLen(draftIncomingText) > DRAFT_CHECK_MAX_CHARS) {
      notify('Pasted text exceeds the 128 KB limit — trim it before staging.');
      return;
    }
    stagedEphemeral = isReplyMode
      ? { kind: 'reply-coverage', label: 'Reply coverage check', subject: draftCheckSubject, draftText: draftCheckText, incomingText: draftIncomingText }
      : { kind: 'draft-check', label: 'Draft top-card check', subject: draftCheckSubject, draftText: draftCheckText, incomingText: '' };
    stagedPromptActive = true;
    chatMode = 'draft';
    if (stage === 'import') {
      stage = 'ready';
      showLandingDraftCheck = false;
      hist = [{ screen: 'root', tab: 'home' }];
      hIdx = 0;
      if (!messages.length) seedChatWelcome(activeFocus);
    } else if (!messages.length) {
      seedChatWelcome(activeFocus);
    }
    chatOpen = true;
    chatDraftText = isReplyMode
      ? 'Compare my drafted reply against every question, bullet, and deadline in the incoming message. Mark each point Covered, Partial, or Missing, and suggest concise copy-ready additions for any gaps.'
      : 'Write a skimmer-safe top card for the attached draft (**Applies To**, **Action Required**, **Deadline**, **Key Details**) using plain English, and flag any workspace facts or IDs that look mismatched.';
    render();
    setTimeout(() => {
      const inp = document.getElementById('chatInput');
      if (inp) { inp.value = chatDraftText; autoSizeChatInput(inp); inp.focus(); }
    }, 40);
    notify('Staged prompt with ephemeral attachment — review and press Enter/Draft when ready.');
    return;
  }
  if (t.closest('#btnCloseTriagePanel')) { showTriagePanel = false; render(); return; }
  if (t.closest('#btnToggleTriageSkips')) { showTriageSkips = !showTriageSkips; render(); return; }
  const openMsgFileBtn = t.closest('[data-open-message-file]');
  if (openMsgFileBtn) {
    const fid = openMsgFileBtn.dataset.openMessageFile;
    stage = 'ready';
    fileTabMode = 'message';
    highlightedPara = null;
    go({ screen: 'file', id: fid });
    return;
  }
  const togTriBtn = t.closest('[data-toggle-triage-handled]');
  if (togTriBtn) {
    const rel = togTriBtn.dataset.triageRel || '';
    const hash = togTriBtn.dataset.triageHash || '';
    const nextHandled = togTriBtn.dataset.triageNext === '1';
    if (!rel || !hash || triageBusyRel) return;
    if (INITIAL.liveToken && !INITIAL.activeRolePack && !isCustomImport) {
      triageBusyRel = rel;
      render();
      fetch('/api/message-triage/handled', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
        body: JSON.stringify({ rel, hash, handled: nextHandled })
      }).then(r => r.json().then(j => ({ ok: r.ok, j }))).then(({ ok, j }) => {
        if (!ok || !j || !j.ok) throw new Error((j && j.error) || 'Could not update handled state');
        if (j.triage) messageTriage = j.triage;
        lastPlaybookRun = null;
        notify(nextHandled ? ('Marked ' + rel + ' as handled (private to your account).') : ('Reopened ' + rel + ' for review.'));
      }).catch(err => notify((err && err.message) || 'Could not update handled state')).finally(() => {
        triageBusyRel = '';
        render();
      });
    } else {
      const map = loadLocalTriageHandled();
      const key = triageHandledKey(rel, hash);
      if (nextHandled) map[key] = { handledAt: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z') };
      else {
        delete map[key];
        delete map[rel + '::' + hash];
      }
      saveLocalTriageHandled(map);
      lastPlaybookRun = null;
      notify(nextHandled ? ('Marked ' + rel + ' as handled' + (INITIAL.activeRolePack ? ' (local preview).' : '.')) : ('Reopened ' + rel + '.'));
      render();
    }
    return;
  }
  if (t.closest('#btnTogglePlaybooks')) { showPlaybooksPanel = !showPlaybooksPanel; render(); return; }
  if (t.closest('#btnClosePlaybooksPanel')) { showPlaybooksPanel = false; showPlaybookForm = false; render(); return; }
  if (t.closest('#btnTogglePlaybookForm')) { showPlaybookForm = !showPlaybookForm; render(); return; }
  if (t.closest('#btnClosePlaybookRun')) { lastPlaybookRun = null; render(); return; }
  if (t.closest('#btnCopyPlaybookRun') && lastPlaybookRun) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(lastPlaybookRun.markdown).then(() => notify('Copied Playbook report to clipboard.')).catch(() => notify('Could not access clipboard.'));
    }
    return;
  }
  if (t.closest('#btnSavePlaybookRun') && lastPlaybookRun) {
    const slug = slugWordBounded('playbook-' + lastPlaybookRun.title, 44) + '.md';
    saveOutputToDisk(slug, lastPlaybookRun.markdown + '\n');
    return;
  }
  const askPbBtn = t.closest('[data-ask-playbook-prompt]');
  if (askPbBtn) {
    const q = askPbBtn.dataset.askPlaybookPrompt;
    if (q && !liveState.busy) {
      stage = 'ready';
      if (!messages.length) seedChatWelcome(activeFocus);
      chatOpen = true;
      stagedEphemeral = null;
      stagedPromptActive = false;
      chatDraftText = q;
      render();
      setTimeout(() => {
        const inp = document.getElementById('chatInput');
        if (inp) {
          autoSizeChatInput(inp);
          inp.focus();
          try { inp.setSelectionRange(inp.value.length, inp.value.length); } catch {}
        }
      }, 40);
      notify('Loaded playbook review prompt into Chat — review and press Enter to ask.');
    }
    return;
  }
  const runPbBtn = t.closest('[data-run-playbook]');
  if (runPbBtn) {
    const pbId = runPbBtn.dataset.runPlaybook;
    const pb = playbooksList.find(p => p.id === pbId);
    if (!pb || playbookRunBusyId) return;
    if (INITIAL.liveToken && !INITIAL.activeRolePack) {
      playbookRunBusyId = pbId;
      render();
      fetch('/api/playbooks/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
        body: JSON.stringify({ playbookId: pbId, rolePack: '' })
      }).then(r => r.json().then(j => ({ ok: r.ok, j }))).then(({ ok, j }) => {
        if (!ok || !j || !j.run) throw new Error((j && j.error) || 'Could not run playbook');
        if (j.workspaceFingerprint && INITIAL.workspaceFingerprint && j.workspaceFingerprint !== INITIAL.workspaceFingerprint) {
          notify('Workspace files updated on disk — refreshing…');
          setTimeout(() => window.location.reload(), 350);
          return;
        }
        lastPlaybookRun = j.run;
        notify('Playbook "' + j.run.title + '" finished (' + j.run.overallStatus.toUpperCase() + ').');
      }).catch(err => notify((err && err.message) || 'Could not run playbook')).finally(() => {
        playbookRunBusyId = '';
        render();
      });
    } else {
      lastPlaybookRun = runPlaybookClient(pb);
      notify('Playbook "' + pb.title + '" finished (' + lastPlaybookRun.overallStatus.toUpperCase() + ').');
      render();
    }
    return;
  }
  const delPbBtn = t.closest('[data-delete-playbook]');
  if (delPbBtn) {
    if (!INITIAL.liveToken || isNonAdminMember()) return;
    const pbId = delPbBtn.dataset.deletePlaybook;
    fetch('/api/playbooks/delete', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
      body: JSON.stringify({ playbookId: pbId })
    }).then(r => r.json().then(j => ({ ok: r.ok, j }))).then(({ ok, j }) => {
      if (!ok || !j || !j.ok) throw new Error((j && j.error) || 'Could not delete playbook');
      if (Array.isArray(j.playbooks)) playbooksList = j.playbooks;
      if (lastPlaybookRun && lastPlaybookRun.playbookId === pbId) lastPlaybookRun = null;
      notify('Deleted custom playbook.');
      render();
    }).catch(err => notify((err && err.message) || 'Could not delete playbook'));
    return;
  }
  if (t.closest('#btnToggleChangeDetails')) { showChangeDetails = !showChangeDetails; render(); return; }
  if (t.closest('#btnDismissChangeBanner')) { dismissChangeBanner = true; render(); return; }
  if (t.closest('#btnSetBaseline')) {
    if (!INITIAL.liveToken || isNonAdminMember() || INITIAL.activeRolePack || baselineSaveBusy) return;
    baselineSaveBusy = true;
    render();
    const defLbl = 'Review ' + new Date().toISOString().slice(0, 10);
    fetch('/api/snapshots/baseline', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
      body: JSON.stringify({ label: defLbl })
    }).then(r => r.json().then(j => ({ ok: r.ok, j }))).then(({ ok, j }) => {
      if (!ok || !j || !j.ok) throw new Error((j && j.error) || 'Could not save baseline snapshot');
      if (j.workspaceFingerprint && INITIAL.workspaceFingerprint && j.workspaceFingerprint !== INITIAL.workspaceFingerprint) {
        notify('Saved new baseline snapshot (' + defLbl + ') — refreshing updated workspace…');
        setTimeout(() => window.location.reload(), 350);
        return;
      }
      changeDigest = j.changeDigest || changeDigest;
      snapshotHistory = Array.isArray(j.snapshotHistory) ? j.snapshotHistory : snapshotHistory;
      lastPlaybookRun = null;
      dismissChangeBanner = false;
      notify('Saved new baseline snapshot (' + defLbl + '). Future re-scans will diff against this checkpoint.');
    }).catch(err => notify((err && err.message) || 'Could not save baseline snapshot')).finally(() => {
      baselineSaveBusy = false;
      render();
    });
    return;
  }
  if (t.closest('#btnToggleColProfiles')) { showColProfiles = !showColProfiles; render(); return; }
  const quickColBtn = t.closest('[data-grid-quick-col]');
  if (quickColBtn) {
    const fl = cur().screen === 'file' ? D.files.find(x => x.id === cur().id) : null;
    if (fl) {
      ensureFileGridFor(fl);
      clearTimeout(fileSearchTimer);
      const c = quickColBtn.dataset.gridQuickCol;
      const v = quickColBtn.dataset.gridQuickVal;
      const isPrefix = quickColBtn.dataset.gridQuickPrefix === '1';
      if (fileGridState.filterCol === c && fileGridState.filterVal.toLowerCase() === v.toLowerCase()) {
        fileGridState.filterCol = '';
        fileGridState.filterVal = '';
        fileGridState.filterPrefix = false;
      } else {
        fileGridState.filterCol = c;
        fileGridState.filterVal = v;
        fileGridState.filterPrefix = isPrefix;
      }
      fileGridState.offset = 0;
      if (INITIAL.liveToken) fetchLiveFileRows(fl, { inPlace: false });
      else render();
    }
    return;
  }
  const sortTh = t.closest('[data-grid-sort]');
  if (sortTh) {
    const fl = cur().screen === 'file' ? D.files.find(x => x.id === cur().id) : null;
    if (fl) {
      ensureFileGridFor(fl);
      clearTimeout(fileSearchTimer);
      const col = sortTh.dataset.gridSort;
      if (fileGridState.sortCol === col) {
        if (fileGridState.sortDir === 'asc') fileGridState.sortDir = 'desc';
        else { fileGridState.sortCol = ''; fileGridState.sortDir = 'asc'; }
      } else {
        fileGridState.sortCol = col;
        fileGridState.sortDir = 'asc';
      }
      fileGridState.offset = 0;
      if (INITIAL.liveToken) fetchLiveFileRows(fl, { inPlace: true });
      else if (!patchFileGridInPlace(fl)) render();
    }
    return;
  }
  if (t.closest('#btnClearFileGrid')) {
    const fl = cur().screen === 'file' ? D.files.find(x => x.id === cur().id) : null;
    if (fl) {
      clearTimeout(fileSearchTimer);
      if (fileGridAbortCtrl) { try { fileGridAbortCtrl.abort(); } catch {} fileGridAbortCtrl = null; }
      fileGridReqSeq++;
      fileGridState = { fileId: fl.id, query: '', filterCol: '', filterVal: '', filterPrefix: false, sortCol: '', sortDir: 'asc', offset: 0, limit: 200, loading: false, liveResult: null };
      highlightedRow = null;
      render();
    }
    return;
  }
  if (t.closest('#btnGridPrev') || t.closest('#btnGridNext')) {
    const fl = cur().screen === 'file' ? D.files.find(x => x.id === cur().id) : null;
    if (fl) {
      ensureFileGridFor(fl);
      clearTimeout(fileSearchTimer);
      const dir = t.closest('#btnGridNext') ? 1 : -1;
      fileGridState.offset = Math.max(0, fileGridState.offset + dir * fileGridState.limit);
      if (INITIAL.liveToken) fetchLiveFileRows(fl, { inPlace: true });
      else if (!patchFileGridInPlace(fl)) render();
    }
    return;
  }
  if (t.closest('#btnSaveFilteredCsv')) {
    const fl = cur().screen === 'file' ? D.files.find(x => x.id === cur().id) : null;
    if (fl) {
      ensureFileGridFor(fl);
      const slug = slugWordBounded((fl.name || 'filtered') + (fileGridState.filterVal ? ('-' + fileGridState.filterVal) : '') + (fileGridState.query ? ('-' + fileGridState.query) : ''), 44) + '-filtered.csv';
      if (INITIAL.liveToken) {
        fetch('/api/file-rows', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
          body: JSON.stringify({
            fileId: fl.id,
            rolePack: INITIAL.activeRolePack || '',
            query: fileGridState.query,
            filterCol: fileGridState.filterCol,
            filterVal: fileGridState.filterVal,
            filterPrefix: Boolean(fileGridState.filterPrefix),
            sortCol: fileGridState.sortCol,
            sortDir: fileGridState.sortDir,
            format: 'csv'
          })
        }).then(r => r.json().then(j => ({ ok: r.ok, j }))).then(({ ok, j }) => {
          if (!ok || !j || typeof j.csv !== 'string') throw new Error((j && j.error) || 'Could not export filtered CSV');
          saveOutputToDisk(slug, j.csv);
          if (j.truncatedExport) notify('Saved first 25,000 of ' + j.matchedRows.toLocaleString('en-US') + ' matching rows to outputs/.');
        }).catch(err => notify((err && err.message) || 'Could not export filtered CSV'));
      } else {
        const g = getDisplayedFileRows(fl);
        const rowsSrc = g.allFiltered || g.rows || [];
        const lines = [fl.headers.map(csvEscapeCell).join(','), ...rowsSrc.map(r => fl.headers.map(hd => csvEscapeCell(r.fields ? r.fields[hd] : '')).join(','))];
        triggerBlobDownload(slug, 'text/csv;charset=utf-8', lines.join('\n') + '\n');
        notify(g.truncated
          ? ('Downloaded ' + slug + ' (' + rowsSrc.length + ' rows from offline preview).')
          : ('Downloaded ' + slug + ' (' + rowsSrc.length + ' rows).'));
      }
    }
    return;
  }
  if (t.closest('#btnAskFilteredRows')) {
    const fl = cur().screen === 'file' ? D.files.find(x => x.id === cur().id) : null;
    if (fl) {
      const g = getDisplayedFileRows(fl);
      const parts = [fl.rel];
      if (fileGridState.filterCol && fileGridState.filterVal) parts.push(fileGridState.filterCol + '=' + fileGridState.filterVal);
      if (fileGridState.query) parts.push('search:"' + fileGridState.query + '"');
      parts.push(g.matchedRows + ' matched rows');
      activeCtx = {
        label: parts.join(' · '),
        kind: 'file-filter',
        id: fl.id,
        filter: {
          fileId: fl.id,
          rel: fl.rel,
          filterCol: fileGridState.filterCol,
          filterVal: fileGridState.filterVal,
          filterPrefix: Boolean(fileGridState.filterPrefix),
          query: fileGridState.query
        }
      };
      stage = 'ready';
      if (!messages.length) seedChatWelcome(activeFocus);
      chatOpen = true;
      render();
      setTimeout(() => { const el = document.getElementById('chatInput'); if (el) el.focus(); }, 60);
    }
    return;
  }
  if (t.closest('#btnOpenLivingBrief')) {
    stage = 'ready';
    actionTab = 'brief';
    briefViewMode = 'living';
    if (!messages.length) seedChatWelcome(activeFocus);
    go({ screen: 'export' });
    return;
  }
  const briefModeBtn = t.closest('[data-brief-mode]');
  if (briefModeBtn) {
    briefViewMode = briefModeBtn.dataset.briefMode === 'action' ? 'action' : 'living';
    render();
    return;
  }
  if (t.closest('#btnDlLivingBriefHtml')) {
    const htmlDoc = buildLivingBriefHtml();
    triggerBlobDownload('common-ground-living-brief.html', 'text/html;charset=utf-8', htmlDoc);
    notify('Downloaded standalone offline Living Brief (.html).');
    return;
  }

  const openFile = t.closest('[data-open-file]');
  if (openFile) { go({ screen: 'file', id: openFile.dataset.openFile }); return; }
  const openFind = t.closest('[data-open-finding]');
  if (openFind) { go({ screen: 'finding', id: openFind.dataset.openFinding }); return; }
  const openEnt = t.closest('[data-open-entity]');
  if (openEnt) { go({ screen: 'entity', id: openEnt.dataset.openEntity }); return; }
  const openEdge = t.closest('[data-open-edge]');
  if (openEdge) { go({ screen: 'edge', id: openEdge.dataset.openEdge }); return; }
  const fmBtn = t.closest('[data-file-mode]');
  if (fmBtn) { fileTabMode = fmBtn.dataset.fileMode; render(); return; }

  const askBtn = t.closest('[data-ask]');
  if (askBtn) { if (!liveState.busy) submitChat(askBtn.dataset.ask); return; }
  const retryBtn = t.closest('[data-retry-prompt]');
  if (retryBtn) {
    if (!liveState.busy) {
      const retryEphId = retryBtn.dataset.retryEphId || '';
      submitChat(retryBtn.dataset.retryPrompt, retryEphId ? { retryEphId } : {});
    }
    return;
  }
  if (t.closest('#btnToggleAllRailTools')) { showAllRailTools = !showAllRailTools; renderNavRail(); return; }
  const fvBtn = t.closest('[data-files-view]');
  if (fvBtn) { filesViewMode = fvBtn.dataset.filesView === 'tree' ? 'tree' : 'table'; render(); return; }
  const tfBtn = t.closest('[data-tree-folder]');
  if (tfBtn) {
    const fKey = tfBtn.dataset.treeFolder;
    if (expandedTreeFolders.has(fKey)) expandedTreeFolders.delete(fKey);
    else expandedTreeFolders.add(fKey);
    render(); return;
  }
  const tgBtn = t.closest('[data-tree-group]');
  if (tgBtn) {
    const gKey = tgBtn.dataset.treeGroup;
    if (expandedTreeGroups.has(gKey)) expandedTreeGroups.delete(gKey);
    else expandedTreeGroups.add(gKey);
    render(); return;
  }
  if (t.closest('#btnExpandAllTree')) {
    for (const fl of D.files || []) expandedTreeFolders.add(fl.folder || '(root)');
    render(); return;
  }
  if (t.closest('#btnCollapseAllTree')) {
    expandedTreeFolders.clear();
    expandedTreeGroups.clear();
    render(); return;
  }
  const jumpBtn = t.closest('[data-jump-kind]');
  if (jumpBtn) {
    if (jumpBtn.dataset.jumpKind === 'export') {
      actionTab = jumpBtn.dataset.jumpId || 'email';
      go({ screen: 'export' });
    } else if (jumpBtn.dataset.jumpKind === 'tab') {
      go({ screen: 'root', tab: jumpBtn.dataset.jumpId || 'home' });
    } else {
      go({ screen: jumpBtn.dataset.jumpKind, id: jumpBtn.dataset.jumpId });
    }
    return;
  }

  const actTab = t.closest('[data-action-tab]');
  if (actTab) { actionTab = actTab.dataset.actionTab; render(); return; }
  if (t.closest('#btnApplyAllOptA')) {
    const targets = [];
    for (const f of D.findings) {
      const ed = effectiveDecision(f);
      if (R[f.id] && (!ed || ed.status !== 'resolved')) targets.push(f);
    }
    if (!targets.length) {
      notify('All items already have a confirmed decision.');
      return;
    }
    if (INITIAL.liveToken && !INITIAL.activeRolePack) {
      const canSign = Boolean(!currentUser || currentUser.authMode === 'local-token');
      notify('Saving option (a) for ' + targets.length + ' item' + (targets.length === 1 ? '' : 's') + '…');
      Promise.allSettled(targets.map(f => fetch('/api/team-decisions', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
        body: JSON.stringify({
          findingId: f.id,
          chosen: 'a',
          chosenText: R[f.id].opts.a,
          rationale: R[f.id].rationale || '',
          signEd25519: canSign
        })
      }).then(r => r.json().then(j => ({ ok: r.ok, j, f }))))).then(results => {
        let saved = 0;
        let failed = 0;
        for (const resItem of results) {
          if (resItem.status === 'fulfilled' && resItem.value && resItem.value.ok && resItem.value.j && resItem.value.j.ok) {
            const f = resItem.value.f;
            R[f.id].chosen = 'a';
            R[f.id].status = 'resolved';
            R[f.id].reopenedLocal = false;
            if (resItem.value.j.teamDecisions) teamDecisions = resItem.value.j.teamDecisions;
            saved++;
          } else {
            failed++;
          }
        }
        localReceiptDigest = null;
        lastPlaybookRun = null;
        notify(failed
          ? ('Saved option (a) on ' + saved + ' item(s); ' + failed + ' failed to persist.')
          : ('Saved option (a) to ' + saved + ' open item' + (saved === 1 ? '' : 's') + '.'));
        render();
      });
      return;
    }
    for (const f of targets) {
      R[f.id].chosen = 'a';
      R[f.id].status = 'resolved';
      R[f.id].reopenedLocal = false;
    }
    localReceiptDigest = null;
    lastPlaybookRun = null;
    notify('Applied option (a) to ' + targets.length + ' open item' + (targets.length === 1 ? '' : 's') + (INITIAL.activeRolePack ? ' (Role Pack local preview).' : '.'));
    render(); return;
  }
  if (t.closest('#btnClearResolved')) {
    initResolutions(D, true);
    localReceiptDigest = null;
    lastPlaybookRun = null;
    notify('Reset local decisions back to open.');
    render(); return;
  }
  if (t.closest('#btnHashBundle')) {
    const pre = document.getElementById('out-bundleJson');
    if (pre && window.crypto && window.crypto.subtle) {
      window.crypto.subtle.digest('SHA-256', new TextEncoder().encode(pre.textContent)).then(buf => {
        localReceiptDigest = [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
        notify('Computed offline SHA-256 content ID.');
        render();
      }).catch(() => notify('WebCrypto unavailable on this origin; use node app/mcp.mjs --approve.'));
    } else {
      notify('Use node app/mcp.mjs --approve for Ed25519 signing.');
    }
    return;
  }
  const copyBtn = t.closest('[data-copy-text]');
  if (copyBtn) {
    const el = document.getElementById('out-' + copyBtn.dataset.copyText);
    if (el && navigator.clipboard) navigator.clipboard.writeText(el.textContent).then(() => notify('Copied to clipboard.'));
    return;
  }
  const dlBtn = t.closest('[data-dl-text]');
  if (dlBtn) {
    const el = document.getElementById('out-' + dlBtn.dataset.dlText);
    if (el) {
      triggerBlobDownload(dlBtn.dataset.dlName || 'common-ground-output.txt', 'text/plain;charset=utf-8', el.textContent);
    }
    return;
  }
  const saveOutBtn = t.closest('[data-save-out-text]');
  if (saveOutBtn) {
    const el = document.getElementById('out-' + saveOutBtn.dataset.saveOutText);
    if (el) saveOutputToDisk(saveOutBtn.dataset.saveOutName || 'common-ground-output.txt', el.textContent);
    return;
  }
  const copyMsgBtn = t.closest('[data-copy-msg-idx]');
  if (copyMsgBtn) {
    const m = messages[Number(copyMsgBtn.dataset.copyMsgIdx)];
    if (m && m.text && navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(m.text).then(() => notify('Copied response to clipboard.')).catch(() => notify('Could not access clipboard.'));
    }
    return;
  }
  const saveMsgBtn = t.closest('[data-save-msg-idx]');
  if (saveMsgBtn) {
    const idx = Number(saveMsgBtn.dataset.saveMsgIdx);
    const csvIdx = Number(saveMsgBtn.dataset.saveCsvIdx || 0);
    const m = messages[idx];
    if (m && m.text) {
      const prevUser = messages[idx - 1] && messages[idx - 1].role === 'user' ? messages[idx - 1].text : '';
      const spec = extractCsvSaveSpec(m.text, prevUser, csvIdx);
      if (spec.isCsv) {
        saveOutputToDisk(spec.filename, spec.content);
      } else {
        const md = '# Common Ground Draft' + (m.modelTag ? (' (' + m.modelTag + ')') : '') + '\n\n' + m.text + '\n';
        saveOutputToDisk(spec.filename, md);
      }
    }
    return;
  }

  const pickOpt = t.closest('[data-pick-opt]');
  if (pickOpt) { selectOptionInPlace(pickOpt.dataset.pickOpt); return; }
  if (t.closest('#btnReopenFinding')) {
    const st = cur();
    if (st.screen === 'finding' && R[st.id]) {
      R[st.id].status = 'open';
      R[st.id].chosen = '';
      R[st.id].reopenedLocal = true;
      localReceiptDigest = null;
      lastPlaybookRun = null;
      notify('Reopened locally — select a new choice to confirm.');
      render();
    }
    return;
  }
  if (t.closest('#btnMarkResolved')) {
    const st = cur();
    if (st.screen === 'finding' && R[st.id] && R[st.id].chosen) {
      const fn = D.findings.find(x => x.id === st.id);
      const chosenKey = R[st.id].chosen;
      const chosenTxt = R[st.id].opts[chosenKey];
      const ratTxt = R[st.id].rationale || '';
      if (INITIAL.liveToken && !INITIAL.activeRolePack && fn) {
        const btnEl = document.getElementById('btnMarkResolved');
        if (btnEl) btnEl.disabled = true;
        const canSign = Boolean(!currentUser || currentUser.authMode === 'local-token');
        fetch('/api/team-decisions', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
          body: JSON.stringify({
            findingId: fn.id,
            chosen: chosenKey,
            chosenText: chosenTxt,
            ...(canSign ? { rationale: ratTxt } : {}),
            signEd25519: canSign
          })
        }).then(r => r.json().then(j => ({ ok: r.ok, j }))).then(({ ok, j }) => {
          if (!ok || !j || !j.ok) throw new Error((j && j.error) || 'Could not save team decision');
          if (R[st.id]) {
            R[st.id].chosen = chosenKey;
            R[st.id].status = 'resolved';
            R[st.id].reopenedLocal = false;
          }
          if (j.teamDecisions) teamDecisions = j.teamDecisions;
          localReceiptDigest = null;
          lastPlaybookRun = null;
          const doneN = D.findings.filter(f => { const ed = effectiveDecision(f); return ed && ed.status === 'resolved'; }).length;
          const impact = describeDecisionImpact(fn, chosenKey);
          notify('Decision (' + chosenKey + ') saved · ' + impact + ' (' + doneN + '/' + D.findings.length + ' decided).');
          render();
        }).catch(err => {
          if (btnEl) btnEl.disabled = false;
          notify('Decision NOT saved: ' + ((err && err.message) || 'request failed'));
        });
        return;
      }
      R[st.id].status = 'resolved';
      R[st.id].reopenedLocal = false;
      localReceiptDigest = null;
      lastPlaybookRun = null;
      const doneN = D.findings.filter(f => { const ed = effectiveDecision(f); return ed && ed.status === 'resolved'; }).length;
      const impact = describeDecisionImpact(fn, chosenKey);
      notify('Decision (' + chosenKey + ') recorded' + (INITIAL.activeRolePack ? ' (local preview)' : '') + ' · ' + impact + ' (' + doneN + '/' + D.findings.length + ' decided).');
      render();
    }
    return;
  }
});

document.addEventListener('submit', e => {
  if (e.target && e.target.id === 'startAskForm') {
    e.preventDefault();
    const inp = document.getElementById('startAskInput');
    const q = inp ? inp.value.trim() : '';
    stage = 'ready';
    hist = [{ screen: 'root', tab: 'home' }];
    hIdx = 0;
    if (!messages.length) seedChatWelcome(activeFocus);
    chatOpen = true;
    render();
    if (q) submitChat(q);
    else setTimeout(() => { const el = document.getElementById('chatInput'); if (el) el.focus(); }, 60);
    return;
  }
  if (e.target && e.target.id === 'playbookCreateForm') {
    e.preventDefault();
    if (!INITIAL.liveToken || isNonAdminMember()) return;
    const titleEl = document.getElementById('pbTitleIn');
    const descEl = document.getElementById('pbDescIn');
    const filePatEl = document.getElementById('pbFilePatIn');
    const promptEl = document.getElementById('pbPromptIn');
    const title = titleEl ? titleEl.value.trim() : '';
    if (!title) { notify('Enter a playbook title.'); return; }
    const checks = [];
    if (document.getElementById('pbChkConflicts')?.checked) checks.push({ kind: 'no_open_conflicts', label: 'No undecided cross-file conflicts' });
    if (document.getElementById('pbChkStale')?.checked) checks.push({ kind: 'no_stale_decisions', label: 'Prior team decisions still fresh' });
    if (document.getElementById('pbChkBaseline')?.checked) checks.push({ kind: 'baseline_changes', label: 'Check delta since saved baseline' });
    if (document.getElementById('pbChkDups')?.checked) checks.push({ kind: 'no_duplicate_keys', label: 'Zero duplicate key rows', filePattern: '' });
    if (document.getElementById('pbChkFill')?.checked) checks.push({ kind: 'column_fill_rate', label: 'Full-sheet column completeness >= 80%', filePattern: '', column: '', minFillPct: 80 });
    const reqPat = filePatEl ? filePatEl.value.trim() : '';
    if (reqPat) checks.push({ kind: 'file_present', label: 'Required source matching "' + reqPat + '" present', pattern: reqPat, minRows: 1 });
    const customPrompt = promptEl ? promptEl.value.trim() : '';
    if (customPrompt) checks.push({ kind: 'prompt_step', label: 'Team review prompt', prompt: customPrompt });
    if (!checks.length) { notify('Select at least one check or add a required file / review prompt.'); return; }
    const btnEl = document.getElementById('btnSavePlaybook');
    if (btnEl) btnEl.disabled = true;
    fetch('/api/playbooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
      body: JSON.stringify({ title, description: descEl ? descEl.value.trim() : '', checks })
    }).then(r => r.json().then(j => ({ ok: r.ok, j }))).then(({ ok, j }) => {
      if (!ok || !j || !j.ok) throw new Error((j && j.error) || 'Could not save playbook');
      if (Array.isArray(j.playbooks)) playbooksList = j.playbooks;
      showPlaybookForm = false;
      notify('Saved team playbook "' + j.playbook.title + '".');
      render();
    }).catch(err => {
      if (btnEl) btnEl.disabled = false;
      notify((err && err.message) || 'Could not save playbook');
    });
    return;
  }
  if (e.target && e.target.id === 'teamAddUserForm') {
    e.preventDefault();
    if (!INITIAL.liveToken || isNonAdminMember()) return;
    const nameEl = document.getElementById('teamAddNameIn');
    const roleEl = document.getElementById('teamAddRoleSel');
    const displayName = nameEl ? nameEl.value.trim() : '';
    const role = (roleEl && roleEl.value === 'admin') ? 'admin' : 'member';
    if (!displayName) { notify('Enter a display name first (e.g. Budget Lead).'); return; }
    const btnEl = document.getElementById('btnTeamAddUser');
    if (btnEl) btnEl.disabled = true;
    fetch('/api/team-users', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
      body: JSON.stringify({ displayName, role })
    }).then(r => r.json().then(j => ({ ok: r.ok, j }))).then(({ ok, j }) => {
      if (!ok || !j || !j.ok || !j.token) throw new Error((j && j.error) || 'Could not create invite');
      if (Array.isArray(j.users)) teamUsersList = j.users;
      lastCreatedInvite = {
        user: j.user,
        token: j.token,
        link: window.location.origin + '/deconstruct#cg_token=' + j.token
      };
      notify('Created 1-time invite link for ' + j.user.displayName + '.');
      renderNavRail();
    }).catch(err => {
      if (btnEl) btnEl.disabled = false;
      notify((err && err.message) || 'Could not create invite');
    });
    return;
  }
  if (e.target && e.target.id === 'cgUnlockForm') {
    e.preventDefault();
    const inp = document.getElementById('cgTokenInput');
    if (inp) submitAuthToken(inp.value);
    return;
  }
  if (e.target && e.target.id === 'newRoomForm') {
    e.preventDefault();
    const titleEl = document.getElementById('newRoomTitleIn');
    const topicEl = document.getElementById('newRoomTopicIn');
    const title = titleEl ? titleEl.value.trim() : '';
    const topic = topicEl ? topicEl.value.trim() : '';
    if (!title) return;
    fetch('/api/rooms', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
      body: JSON.stringify({ title, topic, pinnedFiles: newRoomPinDraft })
    }).then(r => r.json().then(j => ({ ok: r.ok, j }))).then(({ ok, j }) => {
      if (!ok || !j.ok) throw new Error((j && j.error) || 'Could not create room');
      showNewRoomForm = false;
      newRoomTitleDraft = '';
      newRoomTopicDraft = '';
      newRoomPinDraft = [];
      roomsList.unshift(j.room);
      openRoom(j.room.roomId);
    }).catch(err => notify(err.message));
    return;
  }
  if (e.target && e.target.id === 'roomRenameForm' && activeRoomId) {
    e.preventDefault();
    const inp = document.getElementById('roomRenameIn');
    const val = inp ? inp.value.trim() : '';
    if (!val) return;
    fetch('/api/rooms/' + encodeURIComponent(activeRoomId) + '/events', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
      body: JSON.stringify({ kind: 'status', action: 'rename', value: val })
    }).then(r => r.json().then(j => ({ ok: r.ok, j }))).then(({ ok, j }) => {
      if (!ok || !j.ok) throw new Error((j && j.error) || 'Could not rename room');
      showRoomRenameForm = false;
      if (activeRoomMeta) activeRoomMeta.title = val;
      mergeRoomEventsIntoState([j.event], false);
      renderChatPane();
    }).catch(err => notify(err.message));
    return;
  }
  if (e.target && e.target.id === 'roomPinForm' && activeRoomId) {
    e.preventDefault();
    fetch('/api/rooms/' + encodeURIComponent(activeRoomId) + '/events', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
      body: JSON.stringify({ kind: 'status', action: 'pin_files', value: roomPinEditDraft })
    }).then(r => r.json().then(j => ({ ok: r.ok, j }))).then(({ ok, j }) => {
      if (!ok || !j.ok) throw new Error((j && j.error) || 'Could not update pins');
      showRoomPinForm = false;
      if (activeRoomMeta) activeRoomMeta.pinnedFiles = [...roomPinEditDraft];
      mergeRoomEventsIntoState([j.event], false);
      renderChatPane();
    }).catch(err => notify(err.message));
    return;
  }
  if (e.target && e.target.id === 'roomForm') {
    e.preventDefault();
    submitRoomMessage({ forceAsk: false });
    return;
  }
  if (e.target && e.target.id === 'chatForm') {
    e.preventDefault();
    if (liveState.busy) return;
    const inp = document.getElementById('chatInput');
    if (inp && inp.value.trim()) {
      const q = inp.value;
      const sendEph = Boolean(stagedEphemeral && stagedPromptActive);
      stagedPromptActive = false;
      chatDraftText = '';
      inp.value = '';
      autoSizeChatInput(inp);
      submitChat(q, sendEph ? { useStagedEphemeral: true } : {});
    }
  }
});

document.addEventListener('mouseover', e => {
  const st = cur();
  const onFlowHost = stage === 'ready' && st.screen === 'root' && ((st.tab === 'visuals' && biVisuals.flow) || (st.tab === 'focus' && focusViewMode === 'treemap' && biVisuals.flow) || (st.tab === 'home' && homeWidgets.flow));
  if (!onFlowHost) return;
  const flNode = e.target.closest('[data-file-node]');
  const fNode = e.target.closest('[data-folder-node]');
  const fnNode = e.target.closest('[data-finding-node]');
  let next = null;
  if (flNode) next = { type: 'file', id: flNode.dataset.fileNode };
  else if (fnNode) next = { type: 'finding', id: fnNode.dataset.findingNode };
  else if (fNode) next = { type: 'folder', id: fNode.dataset.folderNode };
  const prevKey = hoverTarget ? hoverTarget.type + ':' + hoverTarget.id : '';
  const nextKey = next ? next.type + ':' + next.id : '';
  if (prevKey !== nextKey) { hoverTarget = next; applyHoverStyles(); }
});

document.addEventListener('mouseleave', () => {
  if (hoverTarget) { hoverTarget = null; applyHoverStyles(); }
});

document.addEventListener('input', e => {
  if (e.target && e.target.id === 'roomInput') {
    const prevCg = /^@cg\b/i.test(roomDraftText.trim());
    roomDraftText = e.target.value;
    roomAskFailed = false;
    if (roomAskRequestText && roomDraftText.trim() !== roomAskRequestText) {
      roomAskRequestId = '';
      roomAskRequestText = '';
      roomAskRequestRoom = '';
    }
    autoSizeChatInput(e.target);
    const nextCg = /^@cg\b/i.test(roomDraftText.trim());
    if (prevCg !== nextCg) {
      const pos = e.target.selectionStart;
      renderChatPane();
      const ri = document.getElementById('roomInput');
      if (ri) { ri.focus(); try { ri.setSelectionRange(pos, pos); } catch {} }
    }
    return;
  }
  if (e.target && e.target.id === 'newRoomTitleIn') { newRoomTitleDraft = e.target.value; return; }
  if (e.target && e.target.id === 'newRoomTopicIn') { newRoomTopicDraft = e.target.value; return; }
  if (e.target && e.target.id === 'roomRenameIn') { roomRenameDraft = e.target.value; return; }
  if (e.target && e.target.id === 'shareRoomTitleIn' && shareToRoomDraft) { shareToRoomDraft.title = e.target.value; return; }
  if (e.target && e.target.id === 'shareNewRoomTitleIn') { shareNewRoomTitle = e.target.value; return; }
  if (e.target && e.target.id === 'chatInput') {
    chatDraftText = e.target.value;
    autoSizeChatInput(e.target);
    return;
  }
  if (e.target && (e.target.id === 'draftSubjectIn' || e.target.id === 'draftTextIn' || e.target.id === 'draftIncomingIn')) {
    if (e.target.id === 'draftSubjectIn') draftCheckSubject = e.target.value;
    else if (e.target.id === 'draftTextIn') draftCheckText = e.target.value;
    else draftIncomingText = e.target.value;
    draftCheckRunSeq++;
    if (draftCheckBusy) {
      draftCheckBusy = false;
      const runBtn = document.getElementById('btnRunDraftCheck');
      if (runBtn) { runBtn.disabled = false; runBtn.textContent = 'Run Plain-Code Check'; }
    }
    if (draftCheckResult) {
      draftCheckResult = null;
      const daEl = document.getElementById('draftAuditCard');
      if (daEl) daEl.remove();
      const rcEl = document.getElementById('replyCoverageCard');
      if (rcEl) rcEl.remove();
    }
    const sdBtn = document.getElementById('btnStageDraftTopCard');
    if (sdBtn) sdBtn.disabled = !draftCheckText.trim();
    const srBtn = document.getElementById('btnStageReplyVerify');
    if (srBtn) srBtn.disabled = !draftIncomingText.trim();
    return;
  }
  if (e.target && e.target.id === 'fileSearchIn') {
    const fl = cur().screen === 'file' ? D.files.find(x => x.id === cur().id) : null;
    if (fl) {
      ensureFileGridFor(fl);
      fileGridState.query = e.target.value;
      fileGridState.offset = 0;
      clearTimeout(fileSearchTimer);
      const targetId = fl.id;
      fileSearchTimer = setTimeout(() => {
        if (cur().screen !== 'file' || cur().id !== targetId) return;
        const curFl = D.files.find(x => x.id === targetId);
        if (!curFl) return;
        if (INITIAL.liveToken) fetchLiveFileRows(curFl, { inPlace: true });
        else patchFileGridInPlace(curFl);
      }, INITIAL.liveToken ? 220 : 90);
    }
    return;
  }
  if (e.target && e.target.id === 'homeNotesPad') {
    saveHomeNotes(e.target.value);
    return;
  }
  if (e.target && e.target.dataset && e.target.dataset.modelFilter) {
    modelFilterQuery = e.target.value;
    const sel = document.getElementById(e.target.dataset.modelFilter);
    if (sel) sel.innerHTML = buildModelOptionsHtml(modelFilterQuery);
    return;
  }
  const st = cur();
  if (stage !== 'ready' || st.screen !== 'finding' || !R[st.id]) return;
  if (e.target.id === 'ratBox') R[st.id].rationale = e.target.value;
  else if (e.target.dataset && e.target.dataset.editOpt) R[st.id].opts[e.target.dataset.editOpt] = e.target.value;
});

document.addEventListener('keydown', e => {
  if (e.target && e.target.dataset && e.target.dataset.urlInput && e.key === 'Enter' && !e.isComposing) {
    e.preventDefault();
    const btn = document.querySelector('[data-url-fetch="' + CSS.escape(e.target.id) + '"]');
    if (btn) btn.click();
    return;
  }
  if (stage !== 'ready') return;
  if (e.target && e.target.id === 'roomInput' && e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
    e.preventDefault();
    if (e.target.value.trim()) submitRoomMessage({ forceAsk: false });
    return;
  }
  if (e.target && e.target.id === 'chatInput' && e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
    e.preventDefault();
    const form = document.getElementById('chatForm');
    if (form && e.target.value.trim()) form.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }));
    return;
  }
  if (e.altKey && e.key === 'ArrowLeft') { e.preventDefault(); goBack(); return; }
  if (e.altKey && e.key === 'ArrowUp') { e.preventDefault(); goUp(); return; }
  if (e.key === 'Escape') {
    if (shareToRoomDraft) { shareToRoomDraft = null; const sh = document.getElementById('shareRoomModalHost'); if (sh) sh.innerHTML = ''; return; }
    if (showRoomMenu) { showRoomMenu = false; renderChatPane(); return; }
    if (showChatMenu) { showChatMenu = false; renderChatPane(); return; }
    if (showBiExportMenu) { showBiExportMenu = false; render(); return; }
    if (showDisplayPop) { showDisplayPop = false; lastCreatedInvite = null; renderNavRail(); return; }
    if (cur().screen !== 'root') { goBack(); return; }
  }
});

document.addEventListener('change', e => {
  if (e.target && e.target.id === 'grantConnectorKindSel') {
    const pEl = document.getElementById('grantFolderPathIn');
    if (pEl) {
      pEl.placeholder = e.target.value === 'snapshot-bundle'
        ? '/path/to/export.cg-snapshot.json'
        : '/Volumes/TeamShare/pilot  or  ~/Library/CloudStorage/OneDrive-Org/Pilot';
    }
    return;
  }
  if (e.target && e.target.id === 'chkShowArchivedRooms') {
    showArchivedRooms = Boolean(e.target.checked);
    loadRoomsList();
    return;
  }
  if (e.target && e.target.dataset && e.target.dataset.newRoomPin) {
    const rel = e.target.dataset.newRoomPin;
    if (e.target.checked) { if (!newRoomPinDraft.includes(rel)) newRoomPinDraft.push(rel); }
    else newRoomPinDraft = newRoomPinDraft.filter(x => x !== rel);
    return;
  }
  if (e.target && e.target.dataset && e.target.dataset.editRoomPin) {
    const rel = e.target.dataset.editRoomPin;
    if (e.target.checked) { if (!roomPinEditDraft.includes(rel)) roomPinEditDraft.push(rel); }
    else roomPinEditDraft = roomPinEditDraft.filter(x => x !== rel);
    return;
  }
  if (e.target && e.target.id === 'shareRoomTargetSel') {
    const titleEl = document.getElementById('shareRoomTitleIn');
    if (titleEl && shareToRoomDraft) shareToRoomDraft.title = titleEl.value;
    const newEl = document.getElementById('shareNewRoomTitleIn');
    if (newEl) shareNewRoomTitle = newEl.value;
    shareRoomTargetId = e.target.value;
    ensureShareRoomHost().innerHTML = renderShareToRoomModal();
    return;
  }
  if (e.target && e.target.id === 'baselineSelect') {
    const sid = String(e.target.value || '').trim();
    if (!sid || !INITIAL.liveToken || INITIAL.activeRolePack) return;
    if (isNonAdminMember()) {
      notify('Only an admin can change the shared baseline checkpoint.');
      render();
      return;
    }
    fetch('/api/snapshots/baseline', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-cg-token': INITIAL.liveToken },
      body: JSON.stringify({ snapshotId: sid })
    }).then(r => r.json().then(j => ({ ok: r.ok, j }))).then(({ ok, j }) => {
      if (!ok || !j || !j.ok) throw new Error((j && j.error) || 'Could not switch baseline');
      changeDigest = j.changeDigest || changeDigest;
      snapshotHistory = Array.isArray(j.snapshotHistory) ? j.snapshotHistory : snapshotHistory;
      lastPlaybookRun = null;
      dismissChangeBanner = false;
      notify('Comparing against selected baseline snapshot.');
      render();
    }).catch(err => { notify((err && err.message) || 'Could not switch baseline'); render(); });
    return;
  }
  if (e.target && e.target.id === 'fileFilterColSel') {
    const fl = cur().screen === 'file' ? D.files.find(x => x.id === cur().id) : null;
    if (fl) {
      ensureFileGridFor(fl);
      clearTimeout(fileSearchTimer);
      fileGridState.filterCol = e.target.value;
      fileGridState.filterVal = '';
      fileGridState.filterPrefix = false;
      fileGridState.offset = 0;
      if (INITIAL.liveToken) fetchLiveFileRows(fl, { inPlace: false });
      else render();
    }
    return;
  }
  if (e.target && e.target.id === 'fileFilterValSel') {
    const fl = cur().screen === 'file' ? D.files.find(x => x.id === cur().id) : null;
    if (fl) {
      ensureFileGridFor(fl);
      clearTimeout(fileSearchTimer);
      fileGridState.filterVal = e.target.value;
      fileGridState.filterPrefix = false;
      fileGridState.offset = 0;
      if (INITIAL.liveToken) fetchLiveFileRows(fl, { inPlace: true });
      else if (!patchFileGridInPlace(fl)) render();
    }
    return;
  }
  if (e.target && e.target.id === 'biFilterColSel') {
    biFilterCol = e.target.value;
    biFilterVal = '';
    biExcluded = new Set();
    biGroupFilter = null;
    render();
    return;
  }
  if (e.target && e.target.id === 'biFilterValSel') {
    biFilterVal = e.target.value;
    biExcluded = new Set();
    biGroupFilter = null;
    render();
    return;
  }
  if (e.target && e.target.id === 'biGroupSel') {
    const prevG = treemapGroup;
    const nextG = e.target.value;
    treemapGroup = nextG;
    biGroupFilter = null;
    biExcluded = new Set();
    const bi = discoverBiOptions();
    if (nextG.startsWith('col:')) {
      const gObj = bi.groups.find(g => g.key === nextG);
      const prevObj = bi.groups.find(g => g.key === prevG);
      if (!prevObj || !gObj || prevObj.fileId !== gObj.fileId) { biFilterCol = ''; biFilterVal = ''; }
      const curM = bi.metrics.find(m => m.key === treemapMetric);
      if (gObj && (!curM || curM.fileId !== gObj.fileId)) {
        const sameFileM = bi.metrics.find(m => m.fileId === gObj.fileId && m.isMoney) || bi.metrics.find(m => m.fileId === gObj.fileId);
        treemapMetric = sameFileM ? sameFileM.key : 'records';
      }
    } else {
      biFilterCol = ''; biFilterVal = '';
      if (treemapMetric.startsWith('num:')) treemapMetric = 'records';
    }
    render();
    return;
  }
  if (e.target && e.target.id === 'biMetricSel') {
    const prevM = treemapMetric;
    const nextM = e.target.value;
    treemapMetric = nextM;
    biGroupFilter = null;
    biExcluded = new Set();
    const bi = discoverBiOptions();
    if (nextM.startsWith('num:')) {
      const mObj = bi.metrics.find(m => m.key === nextM);
      const prevObj = bi.metrics.find(m => m.key === prevM);
      if (!prevObj || !mObj || prevObj.fileId !== mObj.fileId) { biFilterCol = ''; biFilterVal = ''; }
      const curG = bi.groups.find(g => g.key === treemapGroup);
      if (mObj && (!curG || curG.fileId !== mObj.fileId)) {
        const sameFileG = bi.groups.find(g => g.fileId === mObj.fileId);
        if (sameFileG) treemapGroup = sameFileG.key;
      }
    } else if (nextM === 'bytes' && treemapGroup.startsWith('col:')) {
      treemapGroup = 'folder_file';
      biFilterCol = ''; biFilterVal = '';
    }
    render();
    return;
  }
  if (e.target && e.target.dataset && e.target.dataset.rolePackSel) {
    const pid = String(e.target.value || '').trim();
    window.location.href = pid ? ('/deconstruct?pack=' + encodeURIComponent(pid)) : '/deconstruct';
    return;
  }
  if (e.target && (e.target.id === 'liveModelSel' || (e.target.dataset && e.target.dataset.modelSel)) && INITIAL.liveToken) {
    persistSelectedModel(e.target.value);
  }
});

document.getElementById('filesPicker').addEventListener('change', e => {
  if (e.target.files && e.target.files.length) handleImportedFiles(e.target.files);
  e.target.value = '';
});

let dragDepth = 0;
window.addEventListener('dragenter', e => {
  e.preventDefault();
  if (INITIAL.liveToken) return;
  dragDepth++; document.body.classList.add('drag-over');
});
window.addEventListener('dragover', e => { e.preventDefault(); });
window.addEventListener('dragleave', () => {
  if (INITIAL.liveToken) return;
  dragDepth = Math.max(0, dragDepth - 1); if (!dragDepth) document.body.classList.remove('drag-over');
});
window.addEventListener('drop', async e => {
  e.preventDefault(); dragDepth = 0; document.body.classList.remove('drag-over');
  if (INITIAL.liveToken) {
    notify(isLocalOwnerSession()
      ? 'Copy files or folders into drop-files-here/ (click "Open drop-files-here/"), then click Re-scan.'
      : 'Ask your workspace admin to add files to the shared folder, then click Re-scan.');
    return;
  }
  const collected = await collectDroppedFiles(e.dataTransfer);
  if (collected && collected.length) handleImportedFiles(collected);
});

window.addEventListener('focus', () => {
  if (!INITIAL.liveToken) return;
  const forceCheck = watchDropOnFocus;
  watchDropOnFocus = false;
  if (!forceCheck && !INITIAL.workspaceFingerprint) return;
  const metaUrl = '/api/deconstruct?metaOnly=1' + (INITIAL.activeRolePack ? ('&pack=' + encodeURIComponent(INITIAL.activeRolePack)) : '');
  fetch(metaUrl, { headers: { 'x-cg-token': INITIAL.liveToken } })
    .then(r => r.ok ? r.json() : null)
    .then(j => {
      if (!j || typeof j.filesCount !== 'number') return;
      const fpChanged = Boolean(j.workspaceFingerprint && INITIAL.workspaceFingerprint && j.workspaceFingerprint !== INITIAL.workspaceFingerprint);
      const countChanged = (INITIAL.isDemo !== false && j.filesCount > 0) || (INITIAL.isDemo === false && j.filesCount !== D.files.length);
      if (fpChanged || countChanged) {
        notify('Workspace files changed (' + j.filesCount + ' file(s)) — refreshing…');
        setTimeout(() => window.location.reload(), 350);
        return;
      }
      if (j.teamDecisions) {
        const prevSig = JSON.stringify((teamDecisions && teamDecisions.overlays) || []);
        const nextSig = JSON.stringify(j.teamDecisions.overlays || []);
        if (prevSig !== nextSig) {
          teamDecisions = j.teamDecisions;
          lastPlaybookRun = null;
          syncTeamDecisionsIntoResolutions(D);
          render();
        }
      }
      const curBaseId = (changeDigest && changeDigest.baseline && changeDigest.baseline.id) || null;
      if (j.baselineId && j.baselineId !== curBaseId) {
        fetch('/api/snapshots', { headers: { 'x-cg-token': INITIAL.liveToken } })
          .then(r2 => r2.ok ? r2.json() : null)
          .then(s2 => {
            if (s2 && s2.ok) {
              changeDigest = s2.changeDigest || changeDigest;
              snapshotHistory = Array.isArray(s2.snapshotHistory) ? s2.snapshotHistory : snapshotHistory;
              lastPlaybookRun = null;
              render();
            }
          }).catch(() => {});
      }
    }).catch(() => {});
});

window.addEventListener('resize', () => {
  if (stage === 'ready' && cur().screen === 'root' && cur().tab === 'focus' && focusViewMode === 'treemap' && biVisuals.flow) drawWires();
});

// Cursor-draggable 50/50 split pane resizer (#paneResizer)
(function initPaneResizer() {
  const handle = document.getElementById('paneResizer');
  const rail = document.getElementById('navRail');
  if (!handle) return;
  let dragging = false;
  handle.addEventListener('pointerdown', e => {
    if (e.button !== 0 || window.innerWidth <= 1080) return;
    dragging = true;
    handle.classList.add('dragging');
    document.body.classList.add('resizing');
    try { handle.setPointerCapture(e.pointerId); } catch {}
    e.preventDefault();
  });
  handle.addEventListener('pointermove', e => {
    if (!dragging) return;
    const railW = (rail && !rail.hidden) ? rail.getBoundingClientRect().width : 0;
    const avail = Math.max(320, window.innerWidth - railW);
    const pct = ((e.clientX - railW) / avail) * 100;
    applyChatSplit(pct, false);
  });
  const endDrag = () => {
    if (!dragging) return;
    dragging = false;
    handle.classList.remove('dragging');
    document.body.classList.remove('resizing');
    applyChatSplit(chatSplitPct, true);
    if (stage === 'ready' && cur().screen === 'root' && cur().tab === 'focus' && focusViewMode === 'treemap' && biVisuals.flow) {
      requestAnimationFrame(() => drawWires());
    }
  };
  handle.addEventListener('pointerup', endDrag);
  handle.addEventListener('pointercancel', endDrag);
  handle.addEventListener('dblclick', () => {
    applyChatSplit(50, true);
    notify('Reset split view to 50/50.');
    if (stage === 'ready' && cur().screen === 'root' && cur().tab === 'focus' && focusViewMode === 'treemap' && biVisuals.flow) {
      requestAnimationFrame(() => drawWires());
    }
  });
  handle.addEventListener('keydown', e => {
    if (e.key === 'ArrowLeft') { e.preventDefault(); applyChatSplit(chatSplitPct - 3, true); }
    else if (e.key === 'ArrowRight') { e.preventDefault(); applyChatSplit(chatSplitPct + 3, true); }
    else if (e.key === 'Home' || e.key === '0') { e.preventDefault(); applyChatSplit(50, true); }
  });
})();

document.addEventListener('visibilitychange', () => {
  if (!INITIAL.liveToken || !chatOpen || chatLane !== 'rooms' || !activeRoomId) return;
  if (document.visibilityState === 'visible' && roomSyncState === 'poll') {
    scheduleRoomPoll(activeRoomId);
  }
});
window.addEventListener('beforeunload', () => stopRoomSync());

render();
function consumeHashToken() {
  const hm = String(window.location.hash || '').match(/cg_token=([a-f0-9]{16,128})/i);
  if (hm) {
    try { history.replaceState(null, '', window.location.pathname + window.location.search); } catch {}
    if (INITIAL.authRequired || hm[1] !== INITIAL.liveToken) {
      submitAuthToken(hm[1]);
    }
  }
}
consumeHashToken();
window.addEventListener('hashchange', consumeHashToken);
}
