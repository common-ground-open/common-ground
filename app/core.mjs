// SPDX-License-Identifier: Apache-2.0
/**
 * Common Ground — Shared Zero-Dependency Core Engine (Node 18+)
 *
 * Used identically by:
 * - app/mcp.mjs    (MCP Server over stdio for OpenCode / Claude Desktop / Cherry Studio,
 *                   and Streamable HTTP for Open WebUI / team hosts)
 * - app/server.mjs (Minimal built-in local web workspace fallback)
 *
 * Security & storage invariants:
 * - Shared CG_DATA_DIR stores immutable per-member JSON files (SMB/NAS & VM safe).
 * - Private Ed25519 keys, API keys, and withheld _sd disclosures stay strictly machine-local
 *   in CG_LOCAL_DIR (~/.common-ground/local/) and NEVER enter CG_DATA_DIR.
 * - Granted source folders are strictly read-only, realpath-jailed, and capped at 5 MB per read.
 * - CSV reconciliation, integer-cents cost math, and RFC-0001 receipt verification run 100%
 *   in deterministic plain code (0 AI calls).
 */

import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import dns from 'node:dns/promises';
import net from 'node:net';
import https from 'node:https';

export const VALID_ADDONS = new Set(['files', 'decisions', 'redact']);
export const VALID_ROLES = new Set(['founder', 'member', 'auditor']);
export const TEXT_EXTS = new Set(['.md', '.txt', '.csv', '.tsv', '.json', '.jsonc', '.jsonl', '.ndjson', '.yaml', '.yml', '.xml', '.ini', '.toml', '.sql', '.log', '.eml', '.js', '.ts', '.py', '.html', '.htm', '.css', '.rtf', '.rdp']);
export const OFFICE_EXTS = new Set(['.docx', '.xlsx', '.pptx', '.pdf']);
export const SENSITIVE_KEY_EXTS = new Set(['.p12', '.pfx', '.pem', '.key', '.jks', '.keystore', '.kdbx', '.ppk']);
export const IMG_EXTS = new Set(['.png', '.jpg', '.jpeg', '.webp']);
export const SKIP_DIRS = new Set(['.git', 'node_modules', '__pycache__', '.venv', 'venv', 'dist', 'build']);
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export const b64u = buf => Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
export const sha256 = buf => crypto.createHash('sha256').update(buf).digest();
export const nowISO = () => new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
export const safeSlug = s => String(s || '').toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48) || 'member';

export function resolveDefaultDirs(options = {}) {
  return {
    dataDir: options.dataDir || process.env.CG_DATA_DIR || process.env.GROVE_DATA_DIR || path.join(os.homedir(), '.common-ground', 'data'),
    localDir: options.localDir || process.env.CG_LOCAL_DIR || process.env.GROVE_LOCAL_DIR || path.join(os.homedir(), '.common-ground', 'local')
  };
}

/* ===================== RFC 8785 JCS Canonical JSON ===================== */
export function jcs(v) {
  if (v === null) return 'null';
  const t = typeof v;
  if (t === 'boolean') return v ? 'true' : 'false';
  if (t === 'number') {
    if (!Number.isFinite(v)) throw new Error('non-finite number');
    return Object.is(v, -0) ? '0' : String(v);
  }
  if (t === 'string') return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map(jcs).join(',') + ']';
  if (t === 'object') {
    const keys = Object.keys(v).filter(k => v[k] !== undefined).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return '{' + keys.map(k => JSON.stringify(k) + ':' + jcs(v[k])).join(',') + '}';
  }
  throw new Error('unsupported JSON value');
}

/* ===================== Linear-Time Email Matching ===================== */
// Linear-time equivalents of the inline email regex. Running that regex directly over untrusted text is
// quadratic on long runs with no "@", so anchor on each "@" and expand outward instead.
function findEmails(text, maxHits = Infinity, wordBounded = false) {
  const src = String(text ?? '');
  const out = [];
  const domainRe = wordBounded ? /@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/y : /@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/y;
  let minStart = 0;
  for (let at = src.indexOf('@'); at >= 0 && out.length < maxHits; at = src.indexOf('@', Math.max(at + 1, minStart))) {
    let start = at;
    while (start > minStart && /[A-Za-z0-9._%+-]/.test(src[start - 1])) start--;
    if (wordBounded) while (start < at && /\w/.test(src[start]) === (start > 0 && /\w/.test(src[start - 1]))) start++;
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

/* ===================== Linear-Time Markup, Email-Mask & PDF Scanners ===================== */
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
    const closeTag = `</${tag}>`;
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

export { buildMessageTriage, applyTriageHandled, triageHandledKey, emlParseMessage, emlFindCta, MSG_CTA_RE, MSG_DEADLINE_RE, EML_SLIM_FILE_THRESHOLD, analyzeDraftMessage, checkReplyCoverage, DRAFT_CHECK_MAX_CHARS };

/* ===================== Deterministic Secret-Lint Text Guard ===================== */
export function secretLint(text) {
  const src = String(text || '');
  const hits = [];
  const rules = [
    { kind: 'private_key', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g },
    { kind: 'api_token', re: /\b(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._-]{20,})\b/g },
    { kind: 'email', find: t => findEmails(t, Infinity, true) },
    { kind: 'ipv4', re: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g }
  ];
  for (const r of rules) {
    const m = r.find ? r.find(src) : src.match(r.re);
    if (m && m.length) {
      hits.push({ kind: r.kind, count: m.length, sample: m[0].slice(0, 8) + '…' });
    }
  }
  return { clean: hits.length === 0, hits };
}

/* ===================== Minimal Zero-Dep ZIP / DOCX / XLSX Extractors (stdlib zlib) ===================== */
const MAX_ZIP_ENTRIES = 256;
const MAX_ZIP_ENTRY_BYTES = 10 * 1024 * 1024;
const MAX_ZIP_TOTAL_BYTES = 25 * 1024 * 1024;
const MAX_XLSX_COLS = 1024;

function isNeededOfficeZipEntry(name) {
  return name === 'word/document.xml'
    || name === 'xl/workbook.xml'
    || name === 'xl/sharedStrings.xml'
    || name === 'xl/styles.xml'
    || name === 'xl/_rels/workbook.xml.rels'
    || /^xl\/worksheets\/[^/]+\.xml$/i.test(name)
    || /^ppt\/slides\/slide\d+\.xml$/i.test(name);
}

export function extractZipEntries(buf) {
  const entries = new Map();
  if (!Buffer.isBuffer(buf) || buf.length < 22) return entries;
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65558); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) return entries;
  const cdOffset = buf.readUInt32LE(eocd + 16);
  const cdCount = Math.min(buf.readUInt16LE(eocd + 10), MAX_ZIP_ENTRIES);
  let pos = cdOffset;
  const candidates = [];
  for (let n = 0; n < cdCount && pos + 46 <= buf.length; n++) {
    if (buf.readUInt32LE(pos) !== 0x02014b50) break;
    const method = buf.readUInt16LE(pos + 10);
    const compSize = buf.readUInt32LE(pos + 20);
    const uncompSize = buf.readUInt32LE(pos + 24);
    const nameLen = buf.readUInt16LE(pos + 28);
    const extraLen = buf.readUInt16LE(pos + 30);
    const commentLen = buf.readUInt16LE(pos + 32);
    const localOff = buf.readUInt32LE(pos + 42);
    const name = buf.subarray(pos + 46, pos + 46 + nameLen).toString('utf8');
    pos += 46 + nameLen + extraLen + commentLen;
    if (name.endsWith('/') || !isNeededOfficeZipEntry(name) || localOff + 30 > buf.length) continue;
    if (uncompSize > MAX_ZIP_ENTRY_BYTES) continue;
    const isMeta = name === 'xl/workbook.xml' || name === 'xl/_rels/workbook.xml.rels' || name === 'xl/sharedStrings.xml' || name === 'xl/styles.xml' || name === 'word/document.xml';
    candidates.push({ name, method, compSize, uncompSize, localOff, priority: isMeta ? 0 : 1 });
  }
  // Extract core workbook/sharedStrings metadata first, and skip individual over-budget entries instead of aborting the whole ZIP
  candidates.sort((a, b) => a.priority - b.priority || a.uncompSize - b.uncompSize);
  let totalOut = 0;
  for (const cand of candidates) {
    const lNameLen = buf.readUInt16LE(cand.localOff + 26);
    const lExtraLen = buf.readUInt16LE(cand.localOff + 28);
    const dataStart = cand.localOff + 30 + lNameLen + lExtraLen;
    if (dataStart + cand.compSize > buf.length) continue;
    const slice = buf.subarray(dataStart, dataStart + cand.compSize);
    try {
      const data = cand.method === 8
        ? zlib.inflateRawSync(slice, { maxOutputLength: MAX_ZIP_ENTRY_BYTES })
        : cand.method === 0 ? (slice.length <= MAX_ZIP_ENTRY_BYTES ? slice : null) : null;
      if (data) {
        if (totalOut + data.length > MAX_ZIP_TOTAL_BYTES) continue;
        totalOut += data.length;
        entries.set(cand.name, data);
      }
    } catch { /* skip corrupt or over-limit entry */ }
  }
  return entries;
}

export function extractDocxText(buf) {
  const entries = extractZipEntries(buf);
  const docBuf = entries.get('word/document.xml');
  if (!docBuf) return '';
  return stripAngleTags(docBuf.toString('utf8').replace(/<\/w:p>/g, '\n'), '')
    .replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'")
    .replace(/\n{3,}/g, '\n\n').trim();
}

export function parseDocxTables(buf) {
  const entries = extractZipEntries(buf);
  const docBuf = entries.get('word/document.xml');
  if (!docBuf) return { headers: [], records: [], structurePath: 'word.document' };
  const xml = docBuf.toString('utf8');
  const unesc = s => String(s || '').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'");
  const tables = findNamedTagBlocks(xml, 'w:tbl');
  const records = [];
  const headerSet = new Set();
  let rowIdx = 1;
  for (const tbl of tables) {
    const trs = findNamedTagBlocks(tbl.body, 'w:tr');
    const matrix = trs.map(tr => {
      const tcs = findNamedTagBlocks(tr.body, 'w:tc');
      return tcs.map(tc => findNamedTagBlocks(tc.body, 'w:t').map(t => unesc(t.body)).join('').trim());
    }).filter(r => r.some(Boolean));
    if (matrix.length < 2) continue;
    const headers = matrix[0].map((h, i) => h || `col_${i + 1}`);
    headers.forEach(h => headerSet.add(h));
    for (const r of matrix.slice(1)) {
      const obj = {};
      headers.forEach((h, i) => { obj[h] = r[i] ?? ''; });
      records.push(Object.assign(obj, { __row: ++rowIdx }));
    }
  }
  return { headers: [...headerSet], records, structurePath: tables.length ? 'word.table[]' : 'word.text' };
}

export function parsePptxSlides(buf) {
  const entries = extractZipEntries(buf);
  const slideKeys = [...entries.keys()]
    .filter(k => /^ppt\/slides\/slide\d+\.xml$/i.test(k))
    .sort((a, b) => Number(a.match(/(\d+)/)[1]) - Number(b.match(/(\d+)/)[1]));
  if (!slideKeys.length) return { headers: [], records: [], text: '', structurePath: 'pptx.slides' };

  const records = [];
  const textParts = [];
  for (let idx = 0; idx < slideKeys.length; idx++) {
    const xml = entries.get(slideKeys[idx]).toString('utf8');
    const paras = [];
    for (const pBlk of findNamedTagBlocks(xml, 'a:p')) {
      const runs = findNamedTagBlocks(pBlk.body, 'a:t').map(t => unescapeOfficeXml(t.body));
      const line = runs.join('').replace(/\s+/g, ' ').trim();
      if (line) paras.push(line);
    }
    const title = paras[0] || `Slide ${idx + 1}`;
    const body = paras.slice(1).join(' · ');
    const full = paras.join(' ');
    const emailHit = firstEmail(full);
    const amtHit = (full.match(/-?\$[\d,]+(?:\.\d{2})?/) || [''])[0];
    records.push({
      Slide: `Slide ${idx + 1}`,
      Title: title.slice(0, 140),
      Content: body.slice(0, 320),
      Email: emailHit,
      Amount: amtHit,
      __row: idx + 1
    });
    textParts.push(`### Slide ${idx + 1}: ${title}\n${paras.slice(1).join('\n')}`);
  }
  return {
    headers: ['Slide', 'Title', 'Content', 'Email', 'Amount'],
    records,
    text: textParts.join('\n\n').slice(0, 24000),
    structurePath: 'pptx.slides[]'
  };
}

export function extractPptxText(buf) {
  return parsePptxSlides(buf).text;
}

function unescapePdfLiteral(s) {
  let out = '';
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch !== '\\') { out += ch; continue; }
    i++;
    if (i >= s.length) break;
    const nxt = s[i];
    if (nxt === 'n') out += '\n';
    else if (nxt === 'r') out += '\r';
    else if (nxt === 't') out += '\t';
    else if (nxt === 'b') out += '\b';
    else if (nxt === 'f') out += '\f';
    else if (nxt === '(' || nxt === ')' || nxt === '\\') out += nxt;
    else if (nxt === '\r' || nxt === '\n') { if (nxt === '\r' && s[i + 1] === '\n') i++; }
    else if (/[0-7]/.test(nxt)) {
      let oct = nxt;
      if (i + 1 < s.length && /[0-7]/.test(s[i + 1])) { oct += s[++i]; }
      if (i + 1 < s.length && /[0-7]/.test(s[i + 1])) { oct += s[++i]; }
      const code = parseInt(oct, 8);
      if (code >= 32 && code <= 126) out += String.fromCharCode(code);
      else if (code === 10 || code === 13 || code === 9) out += ' ';
    } else out += nxt;
  }
  return out;
}

function decodePdfHex(hex) {
  const clean = String(hex || '').replace(/\s+/g, '');
  if (!clean) return '';
  const padded = clean.length % 2 ? clean + '0' : clean;
  if (/^feff/i.test(padded)) {
    let out = '';
    for (let i = 4; i + 3 < padded.length; i += 4) {
      const code = parseInt(padded.slice(i, i + 4), 16);
      if (code >= 32 && code !== 127) out += String.fromCharCode(code);
    }
    return out;
  }
  let out = '';
  for (let i = 0; i + 1 < padded.length; i += 2) {
    const code = parseInt(padded.slice(i, i + 2), 16);
    if (code >= 32 && code <= 126) out += String.fromCharCode(code);
    else if (code === 10 || code === 13 || code === 9) out += ' ';
  }
  return out;
}

function extractTextFromPdfStream(streamStr) {
  const lines = [];
  for (const blk of findPdfTextBlocks(streamStr)) {
    let cur = '';
    const flush = () => {
      const t = cur.replace(/\s+/g, ' ').trim();
      if (t) lines.push(t);
      cur = '';
    };
    let i = 0;
    while (i < blk.length) {
      const ch = blk[i];
      if (ch === '(') {
        let depth = 1;
        let lit = '';
        i++;
        while (i < blk.length && depth > 0) {
          if (blk[i] === '\\' && i + 1 < blk.length) { lit += blk[i] + blk[i + 1]; i += 2; continue; }
          if (blk[i] === '(') depth++;
          else if (blk[i] === ')') { depth--; if (depth === 0) { i++; break; } }
          lit += blk[i++];
        }
        cur += unescapePdfLiteral(lit);
        continue;
      }
      if (ch === '<' && blk[i + 1] !== '<') {
        const end = blk.indexOf('>', i + 1);
        if (end > i) {
          cur += decodePdfHex(blk.slice(i + 1, end));
          i = end + 1;
          continue;
        }
      }
      if (ch === '[') {
        i++;
        while (i < blk.length && blk[i] !== ']') {
          if (blk[i] === '(') {
            let depth = 1, lit = '';
            i++;
            while (i < blk.length && depth > 0) {
              if (blk[i] === '\\' && i + 1 < blk.length) { lit += blk[i] + blk[i + 1]; i += 2; continue; }
              if (blk[i] === '(') depth++;
              else if (blk[i] === ')') { depth--; if (depth === 0) { i++; break; } }
              lit += blk[i++];
            }
            cur += unescapePdfLiteral(lit);
          } else if (blk[i] === '<' && blk[i + 1] !== '<') {
            const end = blk.indexOf('>', i + 1);
            if (end > i) { cur += decodePdfHex(blk.slice(i + 1, end)); i = end + 1; }
            else i++;
          } else if (blk[i] === '-' || /\d/.test(blk[i])) {
            let num = '';
            while (i < blk.length && /[-\d.]/.test(blk[i])) num += blk[i++];
            if (Number(num) <= -120 && cur && !cur.endsWith(' ')) cur += ' ';
          } else {
            i++;
          }
        }
        if (blk[i] === ']') i++;
        continue;
      }
      if ((blk[i] === 'T' && (blk[i + 1] === '*' || blk[i + 1] === 'd' || blk[i + 1] === 'D' || blk[i + 1] === 'm')) && (i === 0 || /\s/.test(blk[i - 1]))) {
        flush();
        i += 2;
        continue;
      }
      i++;
    }
    flush();
  }
  return lines;
}

export function extractPdfText(buf) {
  if (!Buffer.isBuffer(buf) || !buf.length) return '';
  const latin = buf.toString('latin1');
  if (!latin.includes('%PDF-')) return '';
  const outLines = [];
  let pos = 0;
  let streamCount = 0;
  while (pos < latin.length && streamCount < 400 && outLines.length < 3000) {
    const sIdx = latin.indexOf('stream', pos);
    if (sIdx < 0) break;
    const prevCh = sIdx > 0 ? latin[sIdx - 1] : '\n';
    const afterStart = sIdx + 6;
    if (!/[\s>\]\)]/.test(prevCh) || (latin[afterStart] !== '\n' && !(latin[afterStart] === '\r' && latin[afterStart + 1] === '\n'))) {
      pos = afterStart;
      continue;
    }
    const dataStart = latin[afterStart] === '\r' ? afterStart + 2 : afterStart + 1;
    const eIdx = latin.indexOf('endstream', dataStart);
    if (eIdx < 0) break;
    streamCount++;
    const dictWindow = latin.slice(Math.max(0, sIdx - 420), sIdx);
    const isImage = /\/Subtype\s*\/Image\b/i.test(dictWindow);
    const isFlate = /\/FlateDecode\b/i.test(dictWindow);
    if (!isImage) {
      let dataEnd = eIdx;
      while (dataEnd > dataStart && (buf[dataEnd - 1] === 10 || buf[dataEnd - 1] === 13)) dataEnd--;
      const rawSlice = buf.subarray(dataStart, dataEnd);
      if (rawSlice.length > 0 && rawSlice.length <= 4 * 1024 * 1024) {
        let decoded = '';
        if (isFlate) {
          try {
            decoded = zlib.inflateSync(rawSlice, { maxOutputLength: 4 * 1024 * 1024 }).toString('latin1');
          } catch {
            try { decoded = zlib.inflateRawSync(rawSlice, { maxOutputLength: 4 * 1024 * 1024 }).toString('latin1'); } catch {}
          }
        } else {
          decoded = rawSlice.toString('latin1');
        }
        if (decoded && decoded.includes('BT')) {
          const found = extractTextFromPdfStream(decoded);
          for (const ln of found) {
            if (outLines.length >= 3000) break;
            outLines.push(ln);
          }
        }
      }
    }
    pos = eIdx + 9;
  }
  return outLines.join('\n').trim();
}

export function parsePdfRecords(buf) {
  const text = extractPdfText(buf);
  const lines = text.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
  const printableLen = text.replace(/[^a-z0-9]/gi, '').length;
  if (printableLen < 12) {
    return {
      headers: ['Section', 'Text'],
      records: [{ Section: 'Notice', Text: 'Scanned or image-only PDF (no embedded text layer detected)', __row: 1 }],
      text: 'Scanned or image-only PDF (no embedded text layer detected)',
      structurePath: 'pdf.scanned'
    };
  }
  const records = [];
  let rowNo = 0;
  for (const ln of lines.slice(0, 400)) {
    const kv = ln.match(/^([A-Za-z][A-Za-z0-9 #/._-]{1,36}):\s+(.+)$/);
    const emailHit = firstEmail(ln);
    const amtHit = (ln.match(/-?\$[\d,]+(?:\.\d{2})?/) || [''])[0];
    records.push({
      Section: kv ? kv[1].trim() : `Line ${rowNo + 1}`,
      Text: (kv ? kv[2].trim() : ln).slice(0, 320),
      Email: emailHit,
      Amount: amtHit,
      __row: ++rowNo
    });
  }
  return {
    headers: ['Section', 'Text', 'Email', 'Amount'],
    records,
    text: text.slice(0, 24000),
    structurePath: 'pdf.text[]'
  };
}

export function stripJsonComments(text) {
  const src = String(text || '').replace(/^\uFEFF/, '');
  let out = '', inStr = false, esc = false;
  for (let i = 0; i < src.length; i++) {
    const ch = src[i], nxt = src[i + 1];
    if (inStr) {
      out += ch;
      if (esc) esc = false;
      else if (ch === '\\') esc = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') { inStr = true; out += ch; continue; }
    if (ch === '/' && nxt === '/') { while (i < src.length && src[i] !== '\n') i++; out += '\n'; continue; }
    if (ch === '/' && nxt === '*') { i += 2; while (i + 1 < src.length && !(src[i] === '*' && src[i + 1] === '/')) i++; i++; continue; }
    out += ch;
  }
  return out.replace(/,\s*([}\]])/g, '$1');
}

export function parseRtfRecords(text) {
  const src = String(text || '');
  const skipDest = new Set(['fonttbl', 'colortbl', 'stylesheet', 'info', 'pict', 'header', 'footer', 'headerl', 'headerr', 'footerl', 'footerr', 'listtable', 'listoverridetable', 'revtbl', 'rsidtbl', 'themedata', 'colorschememapping', 'datastore', 'xmlnstbl']);
  let out = '';
  const stack = [];
  let skipDepth = 0;
  let i = 0;
  while (i < src.length) {
    const ch = src[i];
    if (ch === '{') {
      stack.push(skipDepth > 0);
      if (skipDepth > 0) skipDepth++;
      i++;
      if (src[i] === '\\' && src[i + 1] === '*') {
        if (skipDepth === 0) skipDepth = 1;
        i += 2;
      }
      continue;
    }
    if (ch === '}') {
      if (skipDepth > 0) skipDepth--;
      stack.pop();
      i++;
      continue;
    }
    if (ch === '\r' || ch === '\n') { i++; continue; }
    if (ch === '\\') {
      i++;
      if (i >= src.length) break;
      const c = src[i];
      if (c === '\\' || c === '{' || c === '}') { if (!skipDepth) out += c; i++; continue; }
      if (c === "'") {
        const hex = src.slice(i + 1, i + 3);
        if (/^[0-9a-f]{2}$/i.test(hex)) {
          const code = parseInt(hex, 16);
          if (!skipDepth && code >= 32) out += String.fromCharCode(code);
          i += 3;
        } else i++;
        continue;
      }
      if (c === '~') { if (!skipDepth) out += ' '; i++; continue; }
      if (c === '-' || c === '_') { if (!skipDepth) out += '-'; i++; continue; }
      let word = '';
      while (i < src.length && /[a-z]/i.test(src[i])) word += src[i++];
      let param = '';
      if (src[i] === '-' || /\d/.test(src[i])) {
        if (src[i] === '-') param += src[i++];
        while (i < src.length && /\d/.test(src[i])) param += src[i++];
      }
      if (src[i] === ' ') i++;
      if (skipDest.has(word.toLowerCase()) && skipDepth === 0) { skipDepth = 1; continue; }
      if (!skipDepth) {
        if (word === 'par' || word === 'line') out += '\n';
        else if (word === 'tab') out += '\t';
        else if (word === 'u' && param) {
          let cp = Number(param);
          if (cp < 0) cp += 65536;
          if (cp >= 32 && cp <= 0xffff) out += String.fromCharCode(cp);
          if (src[i] === '?') i++;
        }
      }
      continue;
    }
    if (!skipDepth) out += ch;
    i++;
  }
  const lines = out.split(/\r?\n/).map(l => l.replace(/\s+/g, ' ').trim()).filter(Boolean);
  const records = lines.slice(0, 300).map((ln, idx) => ({
    Line: String(idx + 1),
    Text: ln.slice(0, 320),
    Email: firstEmail(ln),
    Amount: (ln.match(/-?\$[\d,]+(?:\.\d{2})?/) || [''])[0],
    __row: idx + 1
  }));
  return { headers: ['Line', 'Text', 'Email', 'Amount'], records, plainText: lines.join('\n'), structurePath: 'rtf.paragraphs[]' };
}

export function parseRdpRecords(text) {
  const lines = String(text || '').replace(/^\uFEFF/, '').split(/\r?\n/);
  const kv = {};
  for (const raw of lines) {
    const ln = raw.trim();
    if (!ln || ln.startsWith('#') || ln.startsWith(';')) continue;
    const m = ln.match(/^([^:]+):[a-z]:(.*)$/i);
    if (m) kv[m[1].trim().toLowerCase()] = m[2].trim();
  }
  const host = kv['full address'] || kv['alternate full address'] || '';
  const gateway = kv['gatewayhostname'] || '';
  const username = kv['username'] || '';
  const domain = kv['domain'] || '';
  const shell = kv['alternate shell'] || '';
  const rec = {
    Host: host,
    Gateway: gateway,
    Username: domain && username && !username.includes('\\') ? `${domain}\\${username}` : username,
    'Alternate Shell': shell,
    'Keys Count': String(Object.keys(kv).length),
    __row: 1
  };
  return {
    headers: ['Host', 'Gateway', 'Username', 'Alternate Shell', 'Keys Count'],
    records: Object.keys(kv).length ? [rec] : [],
    structurePath: 'rdp.connection'
  };
}

function xlsxColIndex(cellRef) {
  const letters = String(cellRef || '').replace(/[^A-Z]/gi, '').toUpperCase();
  if (!letters || letters.length > 3) return -1;
  let idx = 0;
  for (let i = 0; i < letters.length; i++) idx = idx * 26 + (letters.charCodeAt(i) - 64);
  const zero = idx - 1;
  return (zero >= 0 && zero < MAX_XLSX_COLS) ? zero : -1;
}

function unescapeOfficeXml(s) {
  return String(s || '')
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => { const n = parseInt(h, 16); return Number.isFinite(n) && n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : ''; })
    .replace(/&#(\d+);/g, (_, d) => { const n = parseInt(d, 10); return Number.isFinite(n) && n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : ''; })
    .replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'");
}

function parseExcelDateStyleIndices(stylesXml) {
  const dateStyleIds = new Set();
  if (!stylesXml) return dateStyleIds;
  const customDateFmtIds = new Set();
  for (const nf of findOpenTags(stylesXml, 'numFmt')) {
    const id = Number((nf.attrs.match(/\bnumFmtId="(\d+)"/) || [])[1]);
    const code = ((nf.attrs.match(/\bformatCode="([^"]*)"/) || [])[1] || '').toLowerCase();
    const cleaned = code.replace(/"[^"]*"/g, '').replace(/\[[^\]]*\]/g, '');
    if (Number.isInteger(id) && (/[yd]/.test(cleaned) || /m[\/\-]/.test(cleaned))) {
      customDateFmtIds.add(id);
    }
  }
  const xfsM = findNamedTagBlocks(stylesXml, 'cellXfs', { maxHits: 1 })[0];
  if (xfsM) {
    let idx = 0;
    for (const xf of findNamedTagBlocks(xfsM.body, 'xf', { allowSelfClose: true })) {
      const fid = Number((xf.attrs.match(/\bnumFmtId="(\d+)"/) || [])[1]);
      if ((fid >= 14 && fid <= 22) || customDateFmtIds.has(fid)) dateStyleIds.add(idx);
      idx++;
    }
  }
  return dateStyleIds;
}

function excelSerialToIsoDate(serial) {
  const n = Number(serial);
  if (!Number.isFinite(n) || n < 1 || n > 100000) return String(serial);
  const utcMs = Math.round((n - 25569) * 86400 * 1000);
  const d = new Date(utcMs);
  if (Number.isNaN(d.getTime())) return String(serial);
  return d.toISOString().slice(0, 10);
}

function deduplicateHeaders(rawHeaders) {
  const seen = new Map();
  return rawHeaders.map((raw, i) => {
    const base = String(raw || '').trim() || `Col_${i + 1}`;
    const cnt = (seen.get(base) || 0) + 1;
    seen.set(base, cnt);
    return cnt === 1 ? base : `${base} (${cnt})`;
  });
}

function pickHeaderRowIndex(rows) {
  const scanLimit = Math.min(rows.length, 10);
  let maxNonEmpty = 0;
  for (let i = 0; i < scanLimit; i++) {
    const cnt = rows[i].cells.filter(c => c !== undefined && c !== '').length;
    if (cnt > maxNonEmpty) maxNonEmpty = cnt;
  }
  if (maxNonEmpty <= 1) return 0;
  const minWidth = Math.max(2, Math.ceil(maxNonEmpty * 0.6));
  for (let i = 0; i < scanLimit; i++) {
    const vals = rows[i].cells.filter(c => c !== undefined && c !== '');
    if (vals.length < minWidth) continue;
    const textLabels = vals.filter(v => parseMoneyCents(v) === null && !/^\d{4}-\d{2}-\d{2}$/.test(v)).length;
    if (textLabels >= Math.ceil(vals.length * 0.6)) return i;
  }
  for (let i = 0; i < scanLimit; i++) {
    if (rows[i].cells.filter(c => c !== undefined && c !== '').length >= minWidth) return i;
  }
  return 0;
}

export function parseXlsxSheets(buf) {
  const entries = extractZipEntries(buf);
  const unesc = unescapeOfficeXml;
  const dateStyleIds = parseExcelDateStyleIndices(entries.get('xl/styles.xml')?.toString('utf8') || '');

  // 1. Shared strings table (strip phonetic <rPh> blocks)
  const sharedStrings = [];
  const ssBuf = entries.get('xl/sharedStrings.xml');
  if (ssBuf) {
    const ssXml = ssBuf.toString('utf8');
    for (const si of findNamedTagBlocks(ssXml, 'si')) {
      const cleanSi = stripNamedTagBlocks(si.body, 'rPh');
      const parts = findNamedTagBlocks(cleanSi, 't').map(t => unesc(t.body));
      sharedStrings.push(parts.join(''));
    }
  }

  // 2. Map workbook sheet names -> xml targets
  const relMap = new Map();
  const relsBuf = entries.get('xl/_rels/workbook.xml.rels');
  if (relsBuf) {
    const rXml = relsBuf.toString('utf8');
    for (const rel of findOpenTags(rXml, 'Relationship')) {
      const id = (rel.raw.match(/\bId="([^"]+)"/) || [])[1];
      const target = (rel.raw.match(/\bTarget="([^"]+)"/) || [])[1];
      if (id && target) {
        const clean = target.replace(/^\/+/, '');
        relMap.set(id, clean.startsWith('xl/') ? clean : `xl/${clean}`);
      }
    }
  }

  const sheetSpecs = [];
  const wbBuf = entries.get('xl/workbook.xml');
  if (wbBuf) {
    const wbXml = wbBuf.toString('utf8');
    let fallbackIdx = 1;
    for (const sh of findOpenTags(wbXml, 'sheet')) {
      const name = unesc((sh.raw.match(/\bname="([^"]+)"/) || [])[1] || `Sheet${fallbackIdx}`);
      const rid = (sh.raw.match(/\br:id="([^"]+)"/) || [])[1];
      const target = (rid && relMap.get(rid)) || `xl/worksheets/sheet${fallbackIdx}.xml`;
      if (entries.has(target)) sheetSpecs.push({ name, target });
      fallbackIdx++;
    }
  }
  if (!sheetSpecs.length) {
    for (const k of [...entries.keys()].filter(x => /^xl\/worksheets\/sheet\d+\.xml$/i.test(x)).sort()) {
      sheetSpecs.push({ name: path.basename(k, '.xml'), target: k });
    }
  }

  const sheets = [];
  for (const spec of sheetSpecs) {
    const xml = entries.get(spec.target).toString('utf8');
    const rows = [];
    for (const rowBlk of findNamedTagBlocks(xml, 'row', { allowSelfClose: true })) {
      if (rowBlk.body === undefined) continue;
      const rNum = Number((rowBlk.attrs.match(/\br="(\d+)"/) || [])[1] || (rows.length + 1));
      const cells = [];
      for (const cBlk of findNamedTagBlocks(rowBlk.body, 'c', { allowSelfClose: true })) {
        if (cBlk.body === undefined) continue;
        const attrs = cBlk.attrs;
        const body = cBlk.body;
        const ref = (attrs.match(/\br="([A-Z]+\d+)"/i) || [])[1];
        const type = (attrs.match(/\bt="([^"]+)"/) || [])[1] || '';
        const styleIdx = Number((attrs.match(/\bs="(\d+)"/) || [])[1]);
        const colIdx = ref ? xlsxColIndex(ref) : cells.length;
        if (colIdx < 0 || colIdx >= MAX_XLSX_COLS) continue;
        let val = '';
        if (type === 'inlineStr') {
          val = findNamedTagBlocks(body, 't').map(t => unesc(t.body)).join('');
        } else {
          const vm = findNamedTagBlocks(body, 'v', { maxHits: 1 })[0];
          const rawV = vm ? unesc(vm.body) : '';
          if (type === 's') val = sharedStrings[Number(rawV)] ?? '';
          else if (type === 'b') val = rawV === '1' ? 'true' : 'false';
          else if (type === '' && Number.isInteger(styleIdx) && dateStyleIds.has(styleIdx) && /^\d+(?:\.\d+)?$/.test(rawV)) {
            val = excelSerialToIsoDate(rawV);
          } else val = rawV;
        }
        cells[colIdx] = String(val).trim();
      }
      if (cells.some(c => c !== undefined && c !== '')) rows.push({ rNum, cells });
    }
    if (!rows.length) continue;
    const hdrIdx = pickHeaderRowIndex(rows);
    let maxCol = 0;
    for (let ri = hdrIdx; ri < rows.length; ri++) {
      if (rows[ri].cells.length > maxCol) maxCol = rows[ri].cells.length;
    }
    maxCol = Math.min(maxCol, MAX_XLSX_COLS);
    const rawHeaders = [];
    for (let ci = 0; ci < maxCol; ci++) {
      rawHeaders.push((rows[hdrIdx].cells[ci] && rows[hdrIdx].cells[ci].trim()) || `Col_${ci + 1}`);
    }
    const headers = deduplicateHeaders(rawHeaders);
    const records = rows.slice(hdrIdx + 1).map(r => {
      const obj = {};
      for (let ci = 0; ci < headers.length; ci++) obj[headers[ci]] = r.cells[ci] ?? '';
      return Object.assign(obj, { __row: r.rNum });
    });
    const preview = [headers.join('\t'), ...records.slice(0, 14).map(r => headers.map(h => r[h]).join('\t'))].join('\n');
    sheets.push({ name: spec.name, headers, records, structurePath: `sheet:${spec.name}`, rawPreview: preview });
  }
  return sheets;
}

/* ===================== Deterministic CSV Parser & Reconciliation (Zero AI) ===================== */
function detectCsvDelimiter(src) {
  const lines = src.split(/\r?\n/).filter(l => l.trim() !== '').slice(0, 5);
  const counts = { ',': 0, ';': 0, '|': 0 };
  for (const line of lines) {
    let inQ = false;
    let atFieldStart = true;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (inQ) {
        if (ch === '"' && line[i + 1] === '"') { i++; }
        else if (ch === '"') { inQ = false; atFieldStart = false; }
      } else if (ch === '"' && atFieldStart) {
        inQ = true;
        atFieldStart = false;
      } else if (counts[ch] !== undefined) {
        counts[ch]++;
        atFieldStart = true;
      } else if (!/\s/.test(ch)) {
        atFieldStart = false;
      }
    }
  }
  if (counts[','] >= counts[';'] && counts[','] >= counts['|'] && counts[','] > 0) return ',';
  if (counts[';'] >= counts['|'] && counts[';'] > 0) return ';';
  if (counts['|'] > 0) return '|';
  return ',';
}

export function parseCsv(text) {
  const rows = [];
  let row = [], cur = '', inQ = false;
  const src = String(text || '').replace(/^\uFEFF/, '');
  const delim = detectCsvDelimiter(src);
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (inQ) {
      if (ch === '"' && src[i + 1] === '"') { cur += '"'; i++; }
      else if (ch === '"') inQ = false;
      else cur += ch;
    } else if (ch === '"' && cur === '') {
      inQ = true;
    } else if (ch === delim) {
      row.push(cur.trim()); cur = '';
    } else if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && src[i + 1] === '\n') i++;
      row.push(cur.trim()); cur = '';
      if (row.some(c => c !== '')) rows.push(row);
      row = [];
    } else {
      cur += ch;
    }
  }
  row.push(cur.trim());
  if (row.some(c => c !== '')) rows.push(row);
  if (!rows.length) return { headers: [], records: [] };
  const rowObjs = rows.map((cells, idx) => ({ rNum: idx + 1, cells }));
  const hdrIdx = pickHeaderRowIndex(rowObjs);
  let width = rows[hdrIdx].length;
  for (let ri = hdrIdx + 1; ri < rows.length; ri++) {
    if (rows[ri].length > width) width = rows[ri].length;
  }
  const rawHeaders = [];
  for (let ci = 0; ci < width; ci++) rawHeaders.push(rows[hdrIdx][ci] || `Col_${ci + 1}`);
  const headers = deduplicateHeaders(rawHeaders);
  const records = rows.slice(hdrIdx + 1).map((r, idx) => {
    const obj = {};
    for (let cIdx = 0; cIdx < headers.length; cIdx++) obj[headers[cIdx]] = r[cIdx] ?? '';
    return Object.assign(obj, { __row: hdrIdx + idx + 2 });
  });
  return { headers, records };
}

export function summarizeCsvFiles(fileContents) {
  const tables = [];
  const findings = [];
  for (const fc of fileContents) {
    const parsed = parseCsv(fc.text);
    const dataRows = parsed.records.filter(r => !isSummaryRow(r, parsed.headers));
    const curCols = detectCurrencyColumns(parsed.headers, dataRows);
    const curColsSet = new Set(curCols);
    const curPairing = buildCurrencyColumnPairing(parsed.headers, curCols, dataRows);
    const rowCursByCol = new Map();
    for (const cc of curCols) rowCursByCol.set(cc, dataRows.map(r => r[cc]));
    const numCols = {};
    const colCurrencies = {};
    for (const h of parsed.headers) {
      if (curColsSet.has(h)) continue;
      const rawValsForFmt = dataRows.map(r => String(r[h] ?? '').trim());
      const colVals = rawValsForFmt.filter(v => v && !EMPTY_CELL_PLACEHOLDER_RE.test(v));
      if (!colVals.length) continue;
      const pInfo = curPairing.get(h) || { curCol: null, ambiguous: false };
      const rowCurrencies = pInfo.curCol ? rowCursByCol.get(pInfo.curCol) : null;
      const fmt = analyzeColumnNumberFormat(rawValsForFmt, {
        header: h,
        rowCurrencies,
        ...(pInfo.ambiguous ? { ambiguousCurrencyColumn: true, ambiguousCurrencies: pInfo.ambiguousCurrencies } : {})
      });
      if (fmt.mixedCurrency || fmt.mixedNumberFormat || fmt.ambiguousNumberFormat) continue;
      let sumCents = 0, count = 0;
      for (const raw of colVals) {
        const c = parseMoneyCents(raw, { decimalComma: fmt.decimalComma });
        if (c !== null) { sumCents += c; count++; }
      }
      if (count > 0 && count === colVals.length) {
        numCols[h] = sumCents / 100;
        if (fmt.hasExplicitCurrency || fmt.headerCurrency) {
          colCurrencies[h] = fmt.currency || fmt.headerCurrency || null;
        }
      }
    }
    tables.push({
      name: fc.name,
      rel: fc.rel || fc.name,
      hash: fc.hash || ('sha256:' + sha256(Buffer.from(String(fc.text || ''), 'utf8')).toString('hex')),
      headers: parsed.headers,
      rowCount: parsed.records.length,
      totals: numCols,
      currencies: colCurrencies
    });
  }
  if (tables.length >= 2) {
    const seatLike = tables.map(t => {
      const col = Object.keys(t.totals).find(k => /seat|license|user|qty|count|amount|cost|total/i.test(k));
      return col ? { table: t.name, col, total: t.totals[col], currency: (t.currencies && t.currencies[col]) || null } : null;
    }).filter(Boolean);
    if (seatLike.length >= 2) {
      for (let i = 1; i < seatLike.length; i++) {
        const lc = seatLike[0].currency;
        const rc = seatLike[i].currency;
        if (lc && rc && lc !== rc) {
          findings.push({
            kind: 'currency_mismatch',
            summary: `${seatLike[i].table} (${seatLike[i].col}=${seatLike[i].total} ${rc}) and ${seatLike[0].table} (${seatLike[0].col}=${seatLike[0].total} ${lc}) use different currencies — not subtracted`,
            left: seatLike[0],
            right: seatLike[i],
            variance: null
          });
          continue;
        }
        const diff = Math.round((seatLike[i].total - seatLike[0].total) * 100) / 100;
        if (diff !== 0) {
          findings.push({
            kind: 'numeric_variance',
            summary: `${seatLike[i].table} (${seatLike[i].col}=${seatLike[i].total}${rc ? ' ' + rc : ''}) differs from ${seatLike[0].table} (${seatLike[0].col}=${seatLike[0].total}${lc ? ' ' + lc : ''}) by ${diff > 0 ? '+' : ''}${diff}`,
            left: seatLike[0],
            right: seatLike[i],
            variance: diff
          });
        }
      }
    }
  }
  return { tables, findings, computedBy: 'plain-code (0 AI calls)' };
}

function normHeader(h) {
  return String(h || '').trim().toLowerCase().replace(/[^a-z0-9]+/g, '_');
}

function pickKeyColumn(leftHeaders, rightHeaders, requestedKey) {
  const rightByNorm = new Map(rightHeaders.map(h => [normHeader(h), h]));
  if (requestedKey) {
    const rk = normHeader(requestedKey);
    const lMatch = leftHeaders.find(h => normHeader(h) === rk);
    const rMatch = rightByNorm.get(rk);
    if (!lMatch || !rMatch) {
      throw Object.assign(new Error(`Key column "${requestedKey}" must exist in both CSVs (left: [${leftHeaders.join(', ')}], right: [${rightHeaders.join(', ')}])`), { status: 400 });
    }
    return { leftKey: lMatch, rightKey: rMatch };
  }
  const shared = leftHeaders.filter(h => rightByNorm.has(normHeader(h))).map(h => ({ leftKey: h, rightKey: rightByNorm.get(normHeader(h)) }));
  if (!shared.length) return null;
  const preferred = shared.find(p => /^(id|asset_id|serial|serial_number|hostname|tool|sku|email|account|user|ticket_id|key)$/i.test(normHeader(p.leftKey)));
  return preferred || shared[0];
}

const ISO_4217_CODE_STR = 'AED AFN ALL AMD ANG AOA ARS AUD AWG AZN BAM BBD BDT BGN BHD BIF BMD BND BOB BOV BRL BSD BTN BWP BYN BZD CAD CDF CHE CHF CHW CLF CLP CNY COP COU CRC CUC CUP CVE CZK DJF DKK DOP DZD EGP ERN ETB EUR FJD FKP GBP GEL GHS GIP GMD GNF GTQ GYD HKD HNL HRK HTG HUF IDR ILS INR IQD IRR ISK JMD JOD JPY KES KGS KHR KMF KPW KRW KWD KYD KZT LAK LBP LKR LRD LSL LYD MAD MDL MGA MKD MMK MNT MOP MRU MUR MVR MWK MXN MXV MYR MZN NAD NGN NIO NOK NPR NZD OMR PAB PEN PGK PHP PKR PLN PYG QAR RMB RON RSD RUB RWF SAR SBD SCR SDG SEK SGD SHP SLE SLL SOS SRD SSP STN SVC SYP SZL THB TJS TMT TND TOP TRY TTD TWD TZS UAH UGX USD USN UYI UYU UYW UZS VED VES VND VUV WST XAF XCD XCG XDR XOF XPF XSU XUA YER ZAR ZMW ZWG ZWL';
const ISO_4217_CODES = new Set(ISO_4217_CODE_STR.split(' '));
const ISO_4217_AMBIGUOUS_STR = 'ALL AMD ANG BAM CHE CHW CLF COU CUP ERN GEL GIP MOP SCR SOS SSP STN SVC TOP USN XDR XSU XUA';
const ISO_4217_AMBIGUOUS_CODES = new Set(ISO_4217_AMBIGUOUS_STR.split(' '));
const ISO_4217_INFER_CODES = new Set([...ISO_4217_CODES].filter(c => !ISO_4217_AMBIGUOUS_CODES.has(c)));
const ISO_HDR_SAFE_SET = new Set(['USD', 'EUR', 'GBP', 'JPY', 'CHF']);
const ISO_LEAD_3_RE = /^([A-Za-z]{3})(?:\s+|(?=[(\-+\u2212\u2013.\d]))/;
const ISO_TRAIL_3_RE = /(?:^|[\s\d.)])([A-Za-z]{3})$/;
const ISO_HDR_PAREN_3_RE = /\(\s*([A-Za-z]{3})\s*\)/g;
const DECIMAL_COMMA_CURRENCIES = new Set(['EUR', 'CHF', 'SEK', 'NOK', 'DKK', 'PLN', 'BRL', 'TRY', 'IDR', 'VND', 'ARS', 'CLP', 'COP']);
const EMPTY_CELL_PLACEHOLDER_RE = /^(?:n\/a|-|\u2014|\u2013)$/i;
const CURRENCY_SYM_MAP = {
  '$': 'USD', '€': 'EUR', '£': 'GBP', '¥': 'JPY', '₹': 'INR', '₩': 'KRW',
  '₺': 'TRY', '฿': 'THB', '₽': 'RUB', '₱': 'PHP', '₫': 'VND', '₪': 'ILS',
  '₴': 'UAH', '₦': 'NGN', '₵': 'GHS', '₸': 'KZT', '₼': 'AZN', '₾': 'GEL'
};
const CURRENCY_SYM_CHARS = '[$€£¥₹₩₺฿₽₱₫₪₴₦₵₸₼₾]';
const CURRENCY_SYM_LEAD_RE = /^[$€£¥₹₩₺฿₽₱₫₪₴₦₵₸₼₾]/;
const CURRENCY_SYM_TRAIL_RE = /[$€£¥₹₩₺฿₽₱₫₪₴₦₵₸₼₾]$/;
const FAST_MONEY_RE = /^([+-]?)([$€£¥₹₩₺฿₽₱₫₪₴₦₵₸₼₾])?(\d{1,12})(?:\.(\d{1,2}))?$/;
const FAST_FMT_RE = /^([+-]?)([$€£¥₹₩₺฿₽₱₫₪₴₦₵₸₼₾])?(\d+)(?:\.(\d{1,2}))?$/;
const CURRENCY_NAME_MAP = {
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
const MULTI_DOLLAR_PREFIXES = [
  ['NZ$', 'NZD'], ['HK$', 'HKD'], ['MX$', 'MXN'], ['CA$', 'CAD'], ['AU$', 'AUD'],
  ['US$', 'USD'], ['R$', 'BRL'], ['S$', 'SGD'], ['C$', 'CAD'], ['A$', 'AUD']
];

function canonicalIso(code) {
  const up = String(code || '').toUpperCase();
  return up === 'RMB' ? 'CNY' : up;
}

function isAsciiLetter(code) {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function stripIsoLead(s) {
  const str = String(s || '');
  if (str.length < 3 || !isAsciiLetter(str.charCodeAt(0))) return str;
  const m = ISO_LEAD_3_RE.exec(str);
  if (!m || !ISO_4217_INFER_CODES.has(m[1].toUpperCase())) return str;
  return str.slice(m[0].length).trim();
}

function stripIsoTrail(s) {
  const str = String(s || '');
  if (str.length < 3 || !isAsciiLetter(str.charCodeAt(str.length - 1))) return str;
  const m = ISO_TRAIL_3_RE.exec(str);
  if (!m || !ISO_4217_INFER_CODES.has(m[1].toUpperCase())) return str;
  return str.slice(0, -m[1].length).trim();
}

const CURRENCY_COL_NON_MONEY_REJECT_RE = /(?:^|_)(?:rate|exchange|fx|factor|multiplier|conversion|pair)(?:$|_)/;
const CURRENCY_COL_MONEY_WORD_RE = /(?:^|_)(?:amount|amounts|amt|cost|costs|price|prices|total|totals|subtotal|value|values|val|spend|spending|fee|fees|budget|budgets|balance|salary|revenue|expense|expenses|charge|charges|payment|payments|net|gross|tax|discount|margin|profit|loss|cap|actual|actuals|forecast|variance)(?:$|_)/;
const CURRENCY_COL_MONEY_IN_CUR_RE = /(?:^|_)(?:amount|amounts|amt|cost|costs|price|prices|total|totals|subtotal|value|values|val|spend|spending|fee|fees|budget|budgets|balance|salary|revenue|expense|expenses|charge|charges|payment|payments|net|gross|tax|discount|margin|profit|loss|actual|actuals|forecast|variance)_in_(?:[a-z0-9]+_)*(?:currency|ccy|cur)(?:_code|_iso)?(?:_\d+)?$/;
const CURRENCY_COL_END_RE = /(?:^|_)(?:currency|ccy)(?:_code|_iso)?(?:_\d+)?$/;
const NUMERIC_CELL_LIKE_RE = /^[(\s+\-\u2212\u2013]*(?:[A-Za-z]{3}\s+)?[$€£¥₹₩₺฿₽₱₫₪₴₦₵₸₼₾]?\s*(?:\d[\d,.'\s\u00a0\u202f]*|\.\d+)(?:%|\s+[A-Za-z]{3})?[)\-]*$/;
const DOLLAR_SYM_CURRENCIES = new Set(['USD', 'CAD', 'AUD', 'NZD', 'SGD', 'HKD', 'MXN']);
const YEN_SYM_CURRENCIES = new Set(['JPY', 'CNY']);
const CUR_STRIP_WORDS = new Set(['currency', 'currencies', 'ccy', 'cur', 'curr', 'iso', 'code', 'in', 'of', 'the', 'by', 'for']);
const AMT_GENERIC_WORDS = new Set(['amount', 'amounts', 'amt', 'value', 'values', 'val']);
const MONEY_GENERIC_WORDS = new Set([
  'amount', 'amounts', 'amt', 'value', 'values', 'val', 'cost', 'costs', 'price', 'prices',
  'total', 'totals', 'subtotal', 'spend', 'spending', 'fee', 'fees', 'budget', 'budgets',
  'balance', 'salary', 'revenue', 'expense', 'expenses', 'charge', 'charges', 'payment',
  'payments', 'net', 'gross', 'tax', 'discount', 'actual', 'actuals', 'forecast', 'monthly',
  'annual', 'unit'
]);
const PAIRING_EXTRA_MONEY_HDR_RE = /(?:^|_)(?:total|totals|subtotal|payment|payments|charge|charges|salary|net|gross|tax|discount|value|values|amt)(?:$|_)/;
const CUR_QUALIFIER_GROUPS = {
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
const BARE_DOLLAR_QUAL_RE = /(?:US|CA|AU|NZ|HK|MX|R|S|C|A)\$|\bUSD\b/i;
const BARE_YEN_QUAL_RE = /\bJPY\b/i;

function isBareDollarCell(raw) {
  const s = String(raw ?? '');
  return s.indexOf('$') >= 0 && !BARE_DOLLAR_QUAL_RE.test(s);
}

function isBareYenCell(raw) {
  const s = String(raw ?? '');
  return s.indexOf('¥') >= 0 && !BARE_YEN_QUAL_RE.test(s);
}

function resolveEffectiveCellCurrency(raw, cellCur, rowCur, headerCur) {
  if (cellCur === 'USD' && isBareDollarCell(raw)) {
    if (rowCur && DOLLAR_SYM_CURRENCIES.has(rowCur)) return rowCur;
    if (!rowCur && headerCur && DOLLAR_SYM_CURRENCIES.has(headerCur)) return headerCur;
  }
  if (cellCur === 'JPY' && isBareYenCell(raw)) {
    if (rowCur && YEN_SYM_CURRENCIES.has(rowCur)) return rowCur;
    if (!rowCur && headerCur && YEN_SYM_CURRENCIES.has(headerCur)) return headerCur;
  }
  return cellCur;
}

function getHeaderQualifierGroups(header) {
  const w = splitHeaderWords(header);
  const out = new Set();
  if (!w) return out;
  const parts = w.split('_');
  for (let i = 0; i < parts.length; i++) {
    const grp = CUR_QUALIFIER_GROUPS[parts[i]];
    if (grp) out.add(grp);
  }
  return out;
}

export function normalizeCurrencyCode(raw, opts = {}) {
  const trimmed = String(raw ?? '').trim().replace(/\s+/g, ' ');
  if (!trimmed) return null;
  if (EMPTY_CELL_PLACEHOLDER_RE.test(trimmed)) return null;
  if (CURRENCY_SYM_MAP[trimmed]) return CURRENCY_SYM_MAP[trimmed];
  const low = trimmed.toLowerCase();
  if (CURRENCY_NAME_MAP[low]) return CURRENCY_NAME_MAP[low];
  const up = trimmed.toUpperCase();
  if (up.indexOf('$') >= 0) {
    for (const [tok, iso] of MULTI_DOLLAR_PREFIXES) {
      if (up === tok.toUpperCase()) return iso;
    }
  }
  if (up.length === 3 && ISO_4217_CODES.has(up)) return canonicalIso(up);
  if (opts && opts.allowUnknown) {
    if (/\d/.test(trimmed) || !/[A-Za-z\p{Sc}]/u.test(trimmed)) return null;
    return up.slice(0, 24);
  }
  return null;
}

function isCurrencyColumnMostlyNumeric(col, rows) {
  if (!Array.isArray(rows) || !rows.length) return false;
  let nonEmpty = 0, numericCount = 0;
  for (let i = 0; i < rows.length && nonEmpty < 50; i++) {
    const r = rows[i];
    const obj = r && r.fields && typeof r.fields === 'object' ? r.fields : r;
    const raw = String((obj && obj[col]) ?? '').trim();
    if (!raw || EMPTY_CELL_PLACEHOLDER_RE.test(raw)) continue;
    nonEmpty++;
    if (NUMERIC_CELL_LIKE_RE.test(raw)) numericCount++;
  }
  return nonEmpty > 0 && numericCount * 2 >= nonEmpty;
}

export function detectCurrencyColumns(headers, rows = null) {
  const out = [];
  for (const h of headers || []) {
    const w = splitHeaderWords(h);
    const isExact = w === 'cur' || w === 'curr' || w === 'ccy' || w === 'currency';
    const isEnding = CURRENCY_COL_END_RE.test(w) && !CURRENCY_COL_NON_MONEY_REJECT_RE.test(w) && !CURRENCY_COL_MONEY_IN_CUR_RE.test(w);
    const isOther = /(?:^|_)(?:currency|ccy)(?:$|_)/.test(w) && !CURRENCY_COL_NON_MONEY_REJECT_RE.test(w) && !CURRENCY_COL_MONEY_WORD_RE.test(w);
    if (!(isExact || isEnding || isOther)) continue;
    if (isCurrencyColumnMostlyNumeric(h, rows)) continue;
    out.push(h);
  }
  return out;
}

export function detectCurrencyColumn(headers, rows = null) {
  const cols = detectCurrencyColumns(headers, rows);
  return cols.length ? cols[0] : null;
}

function collectDistinctCurrenciesForCols(curCols, rows) {
  const set = new Set();
  if (!Array.isArray(rows) || !rows.length) return [];
  for (const col of curCols || []) {
    for (let i = 0; i < rows.length; i++) {
      const r = rows[i];
      const obj = r && r.fields && typeof r.fields === 'object' ? r.fields : r;
      const code = normalizeCurrencyCode(obj && obj[col], { allowUnknown: true });
      if (code) set.add(code);
    }
  }
  return sortCurrencyCodes([...set]);
}

function isCandidateAmountColForPairing(h, rows) {
  const w = splitHeaderWords(h);
  if (FREE_TEXT_OR_ID_COL_RE.test(w) || NON_MONEY_HINT_RE.test(w)) return false;
  if (MONEY_HEADER_RE.test(w) || PAIRING_EXTRA_MONEY_HDR_RE.test(w) || detectHeaderCurrency(h)) return true;
  if (!Array.isArray(rows) || !rows.length) return false;
  let nonEmpty = 0, numCount = 0;
  for (let i = 0; i < rows.length && nonEmpty < 25; i++) {
    const r = rows[i];
    const obj = r && r.fields && typeof r.fields === 'object' ? r.fields : r;
    const raw = String((obj && obj[h]) ?? '').trim();
    if (!raw || EMPTY_CELL_PLACEHOLDER_RE.test(raw)) continue;
    nonEmpty++;
    if (NUMERIC_CELL_LIKE_RE.test(raw)) numCount++;
  }
  return nonEmpty > 0 && numCount * 2 >= nonEmpty;
}

function getPairingHeaderTokenSets(header) {
  const w = splitHeaderWords(header);
  const all = new Set();
  const spec = new Set();
  const nonMoney = new Set();
  if (!w) return { all, spec, nonMoney };
  const parts = w.split('_');
  for (let i = 0; i < parts.length; i++) {
    const raw = parts[i];
    if (!raw || CUR_STRIP_WORDS.has(raw)) continue;
    const norm = CUR_QUALIFIER_GROUPS[raw] || raw;
    all.add(norm);
    if (!AMT_GENERIC_WORDS.has(raw)) spec.add(norm);
    if (!MONEY_GENERIC_WORDS.has(raw)) nonMoney.add(norm);
  }
  return { all, spec, nonMoney };
}

export function buildCurrencyColumnPairing(headers, curCols, rows = null) {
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
  const curTokMap = new Map(cCols.map(c => [c, getPairingHeaderTokenSets(c)]));
  const amtCols = [];
  for (let i = 0; i < hdrs.length; i++) {
    const h = hdrs[i];
    if (cSet.has(h)) continue;
    if (isCandidateAmountColForPairing(h, rows)) {
      amtCols.push({ h, idx: i, toks: getPairingHeaderTokenSets(h) });
    }
  }
  const claimedCur = new Set();
  const pass1Paired = new Map();
  // Pass 1: shared leftover words (e.g. Buy Currency <-> Buy Amount, Currency.1 <-> Amount.1, Document <-> doc/amount)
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
  // Pass 2: consistent-direction adjacency ONLY — never guess when mixed, sandwiched, or non-adjacent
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
  const ambigCurs = unpairedAmt.length > pass2Paired.size ? collectDistinctCurrenciesForCols(cCols, rows) : [];
  for (const h of hdrs) {
    if (cSet.has(h)) continue;
    if (pass1Paired.has(h)) {
      map.set(h, { curCol: pass1Paired.get(h), ambiguous: false });
    } else if (pass2Paired.has(h)) {
      map.set(h, { curCol: pass2Paired.get(h), ambiguous: false });
    } else if (amtCols.some(ac => ac.h === h)) {
      map.set(h, { curCol: null, ambiguous: true, ambiguousCurrencies: ambigCurs });
    } else {
      map.set(h, { curCol: null, ambiguous: false });
    }
  }
  return map;
}

export function detectHeaderCurrency(header) {
  const raw = String(header || '');
  if (!raw) return null;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch !== '$' && CURRENCY_SYM_MAP[ch]) return CURRENCY_SYM_MAP[ch];
  }
  if (/\(\s*\$\s*\)/.test(raw)) return 'USD';
  ISO_HDR_PAREN_3_RE.lastIndex = 0;
  let pm;
  while ((pm = ISO_HDR_PAREN_3_RE.exec(raw)) !== null) {
    const up = pm[1].toUpperCase();
    if (ISO_4217_INFER_CODES.has(up)) return canonicalIso(up);
  }
  const w = splitHeaderWords(raw);
  if (!w) return null;
  const tokens = w.split('_');
  for (let i = tokens.length - 1; i >= 0; i--) {
    const tok = tokens[i];
    if (tok.length !== 3) continue;
    if (i > 0 && tokens[i - 1] === 'per') continue;
    const up = tok.toUpperCase();
    if (ISO_HDR_SAFE_SET.has(up)) return up;
  }
  if (MONEY_HEADER_RE.test(w) && !NON_MONEY_HINT_RE.test(w)) {
    for (let i = tokens.length - 1; i >= 0; i--) {
      const tok = tokens[i];
      if (tok.length !== 3) continue;
      if (i > 0 && tokens[i - 1] === 'per') continue;
      const up = tok.toUpperCase();
      if (ISO_4217_INFER_CODES.has(up)) return canonicalIso(up);
    }
  }
  return null;
}

export function detectCellCurrency(raw) {
  const rawStr = String(raw ?? '').trim();
  if (!rawStr) return null;
  const c0 = rawStr.charCodeAt(0);
  if (c0 === 36 || CURRENCY_SYM_MAP[rawStr[0]]) {
    if (rawStr.length >= 2) {
      const c1 = rawStr.charCodeAt(1);
      if (c1 >= 48 && c1 <= 57) return CURRENCY_SYM_MAP[rawStr[0]];
    }
  }
  const s = rawStr.replace(/^[(\s+\-\u2212\u2013]+|[)\s+\-\u2212\u2013]+$/g, '').trim();
  if (!s) return null;
  if (s.indexOf('$') >= 0) {
    const up = s.toUpperCase();
    for (const [tok, iso] of MULTI_DOLLAR_PREFIXES) {
      const t = tok.toUpperCase();
      if (up.startsWith(t) || up.endsWith(t)) return iso;
    }
  }
  const firstSym = CURRENCY_SYM_MAP[s[0]];
  if (firstSym) return firstSym;
  const lastSym = CURRENCY_SYM_MAP[s[s.length - 1]];
  if (lastSym) return lastSym;
  const firstCode = s.charCodeAt(0);
  if (isAsciiLetter(firstCode)) {
    const isoLead = ISO_LEAD_3_RE.exec(s);
    if (isoLead && ISO_4217_INFER_CODES.has(isoLead[1].toUpperCase())) return canonicalIso(isoLead[1]);
  }
  const lastCode = s.charCodeAt(s.length - 1);
  if (isAsciiLetter(lastCode)) {
    const isoTrail = ISO_TRAIL_3_RE.exec(s);
    if (isoTrail && ISO_4217_INFER_CODES.has(isoTrail[1].toUpperCase())) return canonicalIso(isoTrail[1]);
  }
  if (firstCode > 127 && /^\p{Sc}/u.test(s)) return s[0];
  if (lastCode > 127 && /\p{Sc}$/u.test(s)) return s[s.length - 1];
  return null;
}

export function analyzeColumnNumberFormat(values, opts = {}) {
  let euHits = 0, usHits = 0, ambigDot3 = 0, ambigComma3 = 0;
  let bareCount = 0, taggedCount = 0;
  let placeholderCount = 0, blankCount = 0;
  const currencies = new Set();
  const rowCurrencies = Array.isArray(opts && opts.rowCurrencies) ? opts.rowCurrencies : null;
  const headerCur = opts && opts.header ? detectHeaderCurrency(opts.header) : null;
  const ambigCurCol = Boolean(opts && opts.ambiguousCurrencyColumn && !headerCur);
  const ambigCurs = ambigCurCol && Array.isArray(opts.ambiguousCurrencies) ? opts.ambiguousCurrencies : [];
  const resolveCtx = Boolean(rowCurrencies || headerCur);
  const valsArr = Array.isArray(values) ? values : [];
  for (let i = 0; i < valsArr.length; i++) {
    const rawVal = valsArr[i];
    if (rawVal == null || rawVal === '') { blankCount++; continue; }
    const rawStr = typeof rawVal === 'string' ? rawVal.trim() : String(rawVal).trim();
    if (!rawStr) { blankCount++; continue; }
    if (EMPTY_CELL_PLACEHOLDER_RE.test(rawStr)) { placeholderCount++; continue; }
    const fm = FAST_FMT_RE.exec(rawStr);
    if (fm) {
      let cellCur = fm[2] ? CURRENCY_SYM_MAP[fm[2]] : null;
      const rowCur = rowCurrencies ? normalizeCurrencyCode(rowCurrencies[i], { allowUnknown: true }) : null;
      if (resolveCtx && cellCur && (fm[2] === '$' || fm[2] === '¥')) {
        cellCur = resolveEffectiveCellCurrency(rawStr, cellCur, rowCur, headerCur);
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
    let cellCur = detectCellCurrency(rawStr);
    const rowCur = rowCurrencies ? normalizeCurrencyCode(rowCurrencies[i], { allowUnknown: true }) : null;
    if (resolveCtx && cellCur) {
      cellCur = resolveEffectiveCellCurrency(rawStr, cellCur, rowCur, headerCur);
    }
    let cur = cellCur || rowCur || null;
    if (cellCur && rowCur && cellCur !== rowCur) {
      currencies.add(cellCur);
      currencies.add(rowCur);
      taggedCount++;
    } else if (cur) {
      currencies.add(cur);
      taggedCount++;
    } else {
      bareCount++;
    }
    if (rawStr.indexOf('@') >= 0 || !/\d/.test(rawStr)) continue;
    let s = rawStr.indexOf('\u2212') >= 0 || rawStr.indexOf('\u2013') >= 0
      ? rawStr.replace(/[\u2212\u2013]/g, '-')
      : rawStr;
    for (let pass = 0; pass < 4; pass++) {
      const prev = s;
      s = s.trim();
      if (s.startsWith('(') && s.endsWith(')')) s = s.slice(1, -1).trim();
      if (s.endsWith('-')) s = s.slice(0, -1).trim();
      if (s.length && (s[0] === '-' || s[0] === '+')) s = s.slice(1).trim();
      if (s.length && isAsciiLetter(s.charCodeAt(0))) s = stripIsoLead(s);
      if (s.length && isAsciiLetter(s.charCodeAt(s.length - 1))) s = stripIsoTrail(s);
      if (s.indexOf('$') >= 0) {
        for (const [tok] of MULTI_DOLLAR_PREFIXES) {
          const up = s.toUpperCase();
          const t = tok.toUpperCase();
          if (up.startsWith(t)) s = s.slice(tok.length).trim();
          else if (up.endsWith(t)) s = s.slice(0, -tok.length).trim();
        }
      }
      if (s.length && (CURRENCY_SYM_LEAD_RE.test(s) || (s.charCodeAt(0) > 127 && /^\p{Sc}/u.test(s)))) s = s.slice(1).trim();
      if (s.length && (CURRENCY_SYM_TRAIL_RE.test(s) || (s.charCodeAt(s.length - 1) > 127 && /\p{Sc}$/u.test(s)))) s = s.slice(0, -1).trim();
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
    for (const ac of ambigCurs) currencies.add(ac);
  }
  const decimalComma = (euHits > 0 && usHits === 0) ? true : ((usHits > 0 && euHits === 0) ? false : undefined);
  const curList = sortCurrencyCodes([...currencies]);
  const hasNonUsd = curList.some(c => c !== 'USD');
  const bareMixed = (hasNonUsd && taggedCount > 0 && bareCount > 0 && !headerCur)
    || (Boolean(rowCurrencies) && taggedCount > 0 && bareCount > 0 && !headerCur);
  const mixedCurrency = curList.length > 1 || bareMixed || hasHeaderConflict || ambigCurCol;
  const singleCur = curList.length === 1 && !mixedCurrency ? curList[0] : (curList.length === 0 ? (headerCur || 'USD') : null);
  const ambigCommaCur = singleCur && DECIMAL_COMMA_CURRENCIES.has(singleCur);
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

export function sortCurrencyCodes(codes) {
  return [...new Set((codes || []).filter(Boolean))].sort((a, b) => (a === 'USD' ? -1 : b === 'USD' ? 1 : String(a).localeCompare(String(b))));
}

export function addCurrencyCents(map, currency, cents) {
  if (cents == null || !Number.isFinite(Number(cents))) return map;
  const cur = normalizeCurrencyCode(currency, { allowUnknown: true }) || 'USD';
  map[cur] = (map[cur] || 0) + Number(cents);
  return map;
}

export function formatCurrencyMap(byCurrency, opts = {}) {
  const mult = opts.multiplier != null ? opts.multiplier : 1;
  const suffix = opts.suffix || '';
  const keys = sortCurrencyCodes(Object.keys(byCurrency || {}).filter(k => (byCurrency[k] || 0) !== 0));
  if (!keys.length) return fmtCurrencyCents(0, opts.defaultCurrency || 'USD') + suffix;
  return keys.map(k => fmtCurrencyCents(Math.round(byCurrency[k] * mult), k) + suffix).join(' + ');
}

export function detectColumnDecimalComma(values) {
  return analyzeColumnNumberFormat(values).decimalComma;
}

function fmtCentsNum(abs) {
  const rounded = Math.round(abs);
  const whole = Math.floor(rounded / 100);
  const frac = rounded % 100;
  const fStr = frac < 10 ? '0' + frac : String(frac);
  if (whole < 1000) return whole + '.' + fStr;
  const ws = String(whole);
  let out = '';
  const rem = ws.length % 3;
  if (rem > 0) out = ws.slice(0, rem);
  for (let i = rem; i < ws.length; i += 3) {
    out += (out ? ',' : '') + ws.slice(i, i + 3);
  }
  return out + '.' + fStr;
}

export function fmtCurrencyCents(cents, currency = 'USD') {
  const neg = cents < 0 ? '-' : '';
  const num = fmtCentsNum(Math.abs(cents));
  if (currency === 'EUR') return `${neg}€${num}`;
  if (currency === 'GBP') return `${neg}£${num}`;
  if (currency === 'JPY') return `${neg}¥${num}`;
  if (currency === 'INR') return `${neg}₹${num}`;
  if (currency === 'KRW') return `${neg}₩${num}`;
  if (currency === 'TRY') return `${neg}₺${num}`;
  if (currency === 'THB') return `${neg}฿${num}`;
  if (currency && currency !== 'USD') return `${neg}${currency} ${num}`;
  return `${neg}$${num}`;
}

export function parseMoneyCents(val, opts = {}) {
  if (val == null || val === '') return null;
  const s0 = typeof val === 'string' ? val.trim() : String(val).trim();
  if (!s0) return null;
  const fm = FAST_MONEY_RE.exec(s0);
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
  let s = s0.indexOf('\u2212') >= 0 || s0.indexOf('\u2013') >= 0
    ? s0.replace(/[\u2212\u2013]/g, '-')
    : s0;
  let neg = false;
  // Peel accounting parens, signs, ISO codes, multi-char $ prefixes, and currency symbols in any valid order
  for (let pass = 0; pass < 6; pass++) {
    const prev = s;
    s = s.trim();
    if (s.startsWith('(') && s.endsWith(')')) { neg = !neg; s = s.slice(1, -1).trim(); }
    if (s.endsWith('-')) { neg = !neg; s = s.slice(0, -1).trim(); }
    if (s.length && (s[0] === '-' || s[0] === '+')) { if (s[0] === '-') neg = !neg; s = s.slice(1).trim(); }
    if (s.length && isAsciiLetter(s.charCodeAt(0))) s = stripIsoLead(s);
    if (s.length && isAsciiLetter(s.charCodeAt(s.length - 1))) s = stripIsoTrail(s);
    if (s.indexOf('$') >= 0) {
      for (const [tok] of MULTI_DOLLAR_PREFIXES) {
        const up = s.toUpperCase();
        const t = tok.toUpperCase();
        if (up.startsWith(t)) s = s.slice(tok.length).trim();
        else if (up.endsWith(t)) s = s.slice(0, -tok.length).trim();
      }
    }
    if (s.length && (CURRENCY_SYM_LEAD_RE.test(s) || (s.charCodeAt(0) > 127 && /^\p{Sc}/u.test(s)))) { s = s.slice(1).trim(); }
    if (s.length && (CURRENCY_SYM_TRAIL_RE.test(s) || (s.charCodeAt(s.length - 1) > 127 && /\p{Sc}$/u.test(s)))) { s = s.slice(0, -1).trim(); }
    if (s === prev) break;
  }
  if (!s) return null;
  // Support Swiss apostrophe thousands (1'234.50) and strict space thousands (1 234,50); reject free-text numbers (10 20)
  if (/^\d{1,3}(?:'\d{3})+(?:[.,]\d{1,4})?$/.test(s)) {
    s = s.replace(/'/g, '');
  } else if (/^\d{1,3}(?:[ \u00a0\u202f]\d{3})+(?:[.,]\d{1,4})?$/.test(s)) {
    s = s.replace(/[ \u00a0\u202f]/g, '');
  } else if (/\d\s+\d/.test(s)) {
    return null;
  }

  const hasDot = s.includes('.');
  const hasComma = s.includes(',');
  if (hasDot && hasComma) {
    if (s.lastIndexOf(',') > s.lastIndexOf('.')) {
      if (!/^\d{1,3}(?:\.\d{3})*,\d{1,4}$/.test(s)) return null;
      s = s.replace(/\./g, '').replace(',', '.');
    } else {
      if (!/^\d{1,3}(?:,\d{3})*\.\d{1,4}$/.test(s)) return null;
      s = s.replace(/,/g, '');
    }
  } else if (hasComma) {
    if (opts.decimalComma === true) {
      if (/^\d+,\d{1,4}$/.test(s)) s = s.replace(',', '.');
      else return null;
    } else if (opts.decimalComma === false) {
      if (/^\d{1,3}(?:,\d{3})+$/.test(s)) s = s.replace(/,/g, '');
      else return null;
    } else if (/^\d+,\d{1,2}$/.test(s)) {
      // Unambiguous European decimal comma (1-2 decimal digits; US thousands always have 3)
      s = s.replace(',', '.');
    } else if (/^\d{1,3}(?:,\d{3})+$/.test(s)) {
      s = s.replace(/,/g, '');
    } else {
      return null;
    }
  } else if (hasDot) {
    if (opts.decimalComma === true && /^\d{1,3}(?:\.\d{3})+$/.test(s)) {
      s = s.replace(/\./g, '');
    } else if (!/^(?:\d+\.?\d*|\.\d+)$/.test(s)) {
      return null;
    }
  }

  if (!/^(?:\d+\.?\d*|\.\d+)$/.test(s)) return null;
  const parts = s.split('.');
  const intRaw = (parts[0] || '0').replace(/^0+(?=\d)/, '') || '0';
  const fracRaw = parts[1] || '';
  if (intRaw.length > 12) return null; // Reject IDs, timestamps, serials, and >$999B overflows
  const intVal = Number(intRaw);
  if (!Number.isSafeInteger(intVal)) return null;
  const d1 = Number(fracRaw[0] || '0');
  const d2 = Number(fracRaw[1] || '0');
  const d3 = Number(fracRaw[2] || '0');
  let cents = intVal * 100 + d1 * 10 + d2;
  if (d3 >= 5) cents += 1; // Exact half-up rounding on decimal string (zero IEEE-754 drift)
  if (!Number.isSafeInteger(cents)) return null;
  return neg ? -cents : cents;
}

function fmtUsd(cents) {
  return fmtCurrencyCents(cents, 'USD');
}

function detectCostColumn(headers) {
  for (const h of headers) {
    const n = normHeader(h);
    if (/^(monthly_cost|cost_per_month|monthly_[a-z]{3}|price_monthly|unit_monthly_cost)$/.test(n)) {
      return { header: h, period: 'monthly' };
    }
    if (/^(annual_cost|cost_per_year|annual_[a-z]{3}|price_annual)$/.test(n)) {
      return { header: h, period: 'annual' };
    }
    if (/^(unit_cost|cost_[a-z]{3}|amount_[a-z]{3}|price_[a-z]{3}|price|cost|amount)$/.test(n)) {
      return { header: h, period: 'unit' };
    }
  }
  return null;
}

export function reconcileCsvPair(leftFile, rightFile, options = {}) {
  const summary = summarizeCsvFiles([leftFile, rightFile]);
  const left = parseCsv(leftFile.text);
  const right = parseCsv(rightFile.text);
  const keyPair = pickKeyColumn(left.headers, right.headers, options.keyColumn);

  const result = {
    left: { name: leftFile.name, rel: leftFile.rel || leftFile.name, rows: left.records.length, headers: left.headers, hash: summary.tables[0].hash },
    right: { name: rightFile.name, rel: rightFile.rel || rightFile.name, rows: right.records.length, headers: right.headers, hash: summary.tables[1].hash },
    keyColumn: keyPair ? { left: keyPair.leftKey, right: keyPair.rightKey } : null,
    numericSummary: summary,
    exactMatches: 0,
    onlyInLeft: [],
    onlyInRight: [],
    fieldMismatches: [],
    duplicateKeys: { left: [], right: [] },
    costImpact: null,
    computedBy: 'plain-code (0 AI calls)'
  };

  if (!keyPair) {
    result.markdown = formatReconcileMarkdown(result);
    return result;
  }

  const indexRows = (records, keyCol, dupList) => {
    const map = new Map();
    for (const r of records) {
      const k = String(r[keyCol] ?? '').trim();
      if (!k) continue;
      if (map.has(k)) {
        dupList.push({ key: k, rows: [map.get(k).__row, r.__row], duplicateRow: r });
      } else {
        map.set(k, r);
      }
    }
    return map;
  };

  const leftMap = indexRows(left.records, keyPair.leftKey, result.duplicateKeys.left);
  const rightMap = indexRows(right.records, keyPair.rightKey, result.duplicateKeys.right);

  const rightNormMap = new Map(right.headers.map(h => [normHeader(h), h]));
  const sharedCompareCols = left.headers
    .filter(h => normHeader(h) !== normHeader(keyPair.leftKey) && rightNormMap.has(normHeader(h)))
    .map(h => ({ leftCol: h, rightCol: rightNormMap.get(normHeader(h)) }));

  const compareNumericAware = (a, b) => {
    const sa = String(a ?? '').trim();
    const sb = String(b ?? '').trim();
    if (sa === sb) return true;
    const ca = detectCellCurrency(sa);
    const cb = detectCellCurrency(sb);
    if (ca !== cb) return false;
    const na = sa.replace(/[$,\s]/g, '');
    const nb = sb.replace(/[$,\s]/g, '');
    if (/^-?\d+(\.\d+)?$/.test(na) && /^-?\d+(\.\d+)?$/.test(nb)) return Number(na) === Number(nb);
    return false;
  };

  const rightCost = detectCostColumn(right.headers);
  const leftCost = detectCostColumn(left.headers);
  const costSpec = rightCost ? { side: 'right', ...rightCost } : (leftCost ? { side: 'left', ...leftCost } : null);
  const costSideObj = costSpec ? (costSpec.side === 'right' ? right : left) : null;
  const costCurCols = costSideObj ? detectCurrencyColumns(costSideObj.headers, costSideObj.records) : [];
  const costCurPair = costSpec && costSideObj ? buildCurrencyColumnPairing(costSideObj.headers, costCurCols, costSideObj.records).get(costSpec.header) : null;
  const costCurCol = costCurPair && costCurPair.curCol ? costCurPair.curCol : null;
  const costRowCurs = costCurCol && costSideObj ? costSideObj.records.map(r => r[costCurCol]) : null;
  const costFmt = costSpec && costSideObj
    ? analyzeColumnNumberFormat(costSideObj.records.map(r => r[costSpec.header]), {
        header: costSpec.header,
        rowCurrencies: costRowCurs,
        ...(costCurPair && costCurPair.ambiguous ? { ambiguousCurrencyColumn: true, ambiguousCurrencies: costCurPair.ambiguousCurrencies } : {})
      })
    : null;
  const costUnsummable = Boolean(costFmt && (costFmt.mixedCurrency || costFmt.mixedNumberFormat || costFmt.ambiguousNumberFormat));
  const costParseOpts = costFmt ? { decimalComma: costFmt.decimalComma } : {};
  const costCurrency = (costFmt && costFmt.currency) || 'USD';
  let onlyInCostCents = 0;
  let mismatchCostCents = 0;
  let dupCostCents = 0;
  let flaggedCostItems = 0;

  const cleanRow = r => {
    const out = {};
    for (const [k, v] of Object.entries(r || {})) {
      if (k !== '__row') out[k] = v;
    }
    return out;
  };

  for (const [key, lRow] of leftMap.entries()) {
    if (!rightMap.has(key)) {
      const entry = { key, row: lRow.__row, citation: `[row ${lRow.__row} · ${leftFile.name}]`, leftRecord: cleanRow(lRow) };
      if (costSpec && costSpec.side === 'left' && !costUnsummable) {
        const c = parseMoneyCents(lRow[costSpec.header], costParseOpts);
        if (c !== null) { onlyInCostCents += c; flaggedCostItems++; entry.costCents = c; entry.costCurrency = costCurrency; }
      }
      result.onlyInLeft.push(entry);
      continue;
    }
    const rRow = rightMap.get(key);
    const diffs = [];
    for (const c of sharedCompareCols) {
      if (!compareNumericAware(lRow[c.leftCol], rRow[c.rightCol])) {
        diffs.push({ column: c.leftCol, leftValue: lRow[c.leftCol], rightValue: rRow[c.rightCol] });
      }
    }
    if (diffs.length) {
      const mEntry = {
        key,
        leftRow: lRow.__row,
        rightRow: rRow.__row,
        citations: [`[row ${lRow.__row} · ${leftFile.name}]`, `[row ${rRow.__row} · ${rightFile.name}]`],
        leftRecord: cleanRow(lRow),
        rightRecord: cleanRow(rRow),
        diffs
      };
      if (costSpec && !costUnsummable) {
        const rowSrc = costSpec.side === 'right' ? rRow : lRow;
        const c = parseMoneyCents(rowSrc[costSpec.header], costParseOpts);
        if (c !== null) { mismatchCostCents += c; flaggedCostItems++; mEntry.costCents = c; mEntry.costCurrency = costCurrency; }
      }
      result.fieldMismatches.push(mEntry);
    } else {
      result.exactMatches++;
    }
  }

  for (const [key, rRow] of rightMap.entries()) {
    if (!leftMap.has(key)) {
      const entry = { key, row: rRow.__row, citation: `[row ${rRow.__row} · ${rightFile.name}]`, rightRecord: cleanRow(rRow) };
      if (costSpec && costSpec.side === 'right' && !costUnsummable) {
        const c = parseMoneyCents(rRow[costSpec.header], costParseOpts);
        if (c !== null) { onlyInCostCents += c; flaggedCostItems++; entry.costCents = c; entry.costCurrency = costCurrency; }
      }
      result.onlyInRight.push(entry);
    }
  }

  if (costSpec && !costUnsummable) {
    const dupSource = costSpec.side === 'right' ? result.duplicateKeys.right : result.duplicateKeys.left;
    for (const d of dupSource) {
      const c = parseMoneyCents(d.duplicateRow[costSpec.header], costParseOpts);
      if (c !== null) { dupCostCents += c; flaggedCostItems++; d.costCents = c; d.costCurrency = costCurrency; }
    }
  }
  result.duplicateKeys.left = result.duplicateKeys.left.map(({ key, rows, duplicateRow, costCents, costCurrency: cc }) => ({
    key, rows, leftRecord: cleanRow(duplicateRow), ...(typeof costCents === 'number' ? { costCents, costCurrency: cc || costCurrency } : {})
  }));
  result.duplicateKeys.right = result.duplicateKeys.right.map(({ key, rows, duplicateRow, costCents, costCurrency: cc }) => ({
    key, rows, rightRecord: cleanRow(duplicateRow), ...(typeof costCents === 'number' ? { costCents, costCurrency: cc || costCurrency } : {})
  }));

  if (costSpec && costUnsummable) {
    const reasons = [];
    if (costFmt.ambiguousCurrencyColumn) reasons.push(`ambiguous currency column pairing (${costFmt.currencies.join('/') || 'multiple'})`);
    else if (costFmt.mixedCurrency) reasons.push(`mixed currencies (${costFmt.currencies.join('/')})`);
    if (costFmt.mixedNumberFormat) reasons.push('mixed EU/US number formats');
    if (costFmt.ambiguousNumberFormat) reasons.push('ambiguous 3-digit separator format');
    result.costImpact = {
      column: costSpec.header,
      side: costSpec.side,
      period: costSpec.period,
      flaggedItems: 0,
      onlyInSideCents: 0,
      mismatchCents: 0,
      duplicateCents: 0,
      totalPeriodCents: null,
      totalPeriodFormatted: null,
      annualizedCents: null,
      annualizedFormatted: null,
      warning: `Cost column "${costSpec.header}" was not summed due to ${reasons.join(' and ')}.`,
      currencies: costFmt.currencies,
      mixedCurrency: costFmt.mixedCurrency,
      mixedNumberFormat: costFmt.mixedNumberFormat,
      ambiguousNumberFormat: costFmt.ambiguousNumberFormat,
      basis: 'plain-code safety check (0 AI calls)'
    };
  } else if (costSpec && flaggedCostItems > 0) {
    const totalPeriodCents = onlyInCostCents + mismatchCostCents + dupCostCents;
    const annualCents = costSpec.period === 'monthly' ? totalPeriodCents * 12
      : costSpec.period === 'annual' ? totalPeriodCents : null;
    const curCode = (costFmt && costFmt.currency) || 'USD';
    result.costImpact = {
      column: costSpec.header,
      side: costSpec.side,
      period: costSpec.period,
      currency: curCode,
      flaggedItems: flaggedCostItems,
      onlyInSideCents: onlyInCostCents,
      mismatchCents: mismatchCostCents,
      duplicateCents: dupCostCents,
      totalPeriodCents,
      totalPeriodFormatted: fmtCurrencyCents(totalPeriodCents, curCode),
      annualizedCents: annualCents,
      annualizedFormatted: annualCents !== null ? fmtCurrencyCents(annualCents, curCode) : null,
      basis: 'plain-code integer cents (0 AI calls)'
    };
  }

  result.markdown = formatReconcileMarkdown(result);
  return result;
}

function mdCell(v) {
  return String(v ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

function formatReconcileMarkdown(r) {
  const lines = [
    `### Plain-Code Reconciliation (${r.computedBy})`,
    `- **Left:** \`${r.left.name}\` (${r.left.rows} rows, \`${r.left.hash.slice(0, 19)}…\`)`,
    `- **Right:** \`${r.right.name}\` (${r.right.rows} rows, \`${r.right.hash.slice(0, 19)}…\`)`
  ];
  if (r.keyColumn) {
    lines.push(`- **Join key:** \`${r.keyColumn.left}\` · **Exact matches:** ${r.exactMatches} · **Field mismatches:** ${r.fieldMismatches.length} · **Only in left:** ${r.onlyInLeft.length} · **Only in right:** ${r.onlyInRight.length}`);
  }
  if (r.costImpact) {
    const ci = r.costImpact;
    if (ci.warning) {
      lines.push('', '#### Flagged Cost Impact (Not Summed)');
      lines.push(`- **Warning:** ${ci.warning}`);
    } else {
      const perLabel = ci.period === 'monthly' ? '/mo' : ci.period === 'annual' ? '/yr' : '';
      const annText = ci.annualizedFormatted ? ` (**${ci.annualizedFormatted}/yr annualized**)` : '';
      const curCode = ci.currency || 'USD';
      lines.push('', '#### Flagged Cost Impact (Plain Code — Integer Cents)');
      lines.push(`- **${ci.flaggedItems} flagged item(s)** using \`${ci.column}\`: **${ci.totalPeriodFormatted}${perLabel}**${annText}`);
      if (ci.onlyInSideCents) lines.push(`  - Unmatched rows: ${fmtCurrencyCents(ci.onlyInSideCents, curCode)}${perLabel}`);
      if (ci.mismatchCents) lines.push(`  - Field/status mismatches: ${fmtCurrencyCents(ci.mismatchCents, curCode)}${perLabel}`);
      if (ci.duplicateCents) lines.push(`  - Duplicate key rows: ${fmtCurrencyCents(ci.duplicateCents, curCode)}${perLabel}`);
    }
  }
  if (r.numericSummary.findings.length) {
    lines.push('', '#### Numeric Totals Variance');
    for (const f of r.numericSummary.findings) lines.push(`- ${f.summary}`);
  }
  if (r.duplicateKeys.left.length || r.duplicateKeys.right.length) {
    lines.push('', '#### Duplicate Key Warnings');
    for (const d of r.duplicateKeys.left) lines.push(`- \`${r.left.name}\` duplicate key \`${d.key}\` at rows ${d.rows.join(', ')}`);
    for (const d of r.duplicateKeys.right) lines.push(`- \`${r.right.name}\` duplicate key \`${d.key}\` at rows ${d.rows.join(', ')}`);
  }
  if (r.fieldMismatches.length || r.onlyInLeft.length || r.onlyInRight.length) {
    lines.push('', '| Key | Status | Details | Citation |', '|---|---|---|---|');
    for (const m of r.fieldMismatches.slice(0, 40)) {
      const detail = m.diffs.map(d => `${d.column}: "${d.leftValue}" vs "${d.rightValue}"`).join('; ');
      lines.push(`| ${mdCell(m.key)} | Mismatch | ${mdCell(detail)} | ${mdCell(m.citations.join(' '))} |`);
    }
    for (const x of r.onlyInLeft.slice(0, 25)) {
      lines.push(`| ${mdCell(x.key)} | Missing in ${mdCell(r.right.name)} | Present only in ${mdCell(r.left.name)} | ${mdCell(x.citation)} |`);
    }
    for (const x of r.onlyInRight.slice(0, 25)) {
      lines.push(`| ${mdCell(x.key)} | Missing in ${mdCell(r.left.name)} | Present only in ${mdCell(r.right.name)} | ${mdCell(x.citation)} |`);
    }
  } else if (!r.numericSummary.findings.length) {
    lines.push('', 'No discrepancies detected.');
  }
  return lines.join('\n');
}

/* ===================== Split Storage: Shared CG_DATA_DIR + Machine-Local Secrets ===================== */
export function createWorkspaceStore(dataDir, localDir) {
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(path.join(dataDir, 'members'), { recursive: true, mode: 0o700 });
  fs.mkdirSync(path.join(dataDir, 'threads'), { recursive: true, mode: 0o700 });
  fs.mkdirSync(path.join(dataDir, 'sources'), { recursive: true, mode: 0o700 });
  fs.mkdirSync(path.join(dataDir, 'proposals'), { recursive: true, mode: 0o700 });
  fs.mkdirSync(localDir, { recursive: true, mode: 0o700 });

  function readJson(filePath, fallback) {
    try { return JSON.parse(fs.readFileSync(filePath, 'utf8')); }
    catch { return structuredClone(fallback); }
  }
  function writeJsonAtomic(filePath, val, mode = 0o600) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
    const tmp = `${filePath}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(val, null, 2) + '\n', { mode });
    fs.renameSync(tmp, filePath);
  }

  // Machine-local private Ed25519 key (NEVER stored in shared CG_DATA_DIR)
  function ensureDeviceKey() {
    const p = path.join(localDir, 'device-key.json');
    const existing = readJson(p, null);
    if (existing && existing.pubB64u && existing.privPem && existing.memberId) return existing;
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const spki = publicKey.export({ type: 'spki', format: 'der' });
    const rawPub = spki.subarray(spki.length - 32);
    const pubB64u = b64u(rawPub);
    const keyObj = {
      memberId: 'founder-' + sha256(rawPub).toString('hex').slice(0, 8),
      pubB64u,
      pubPem: publicKey.export({ type: 'spki', format: 'pem' }),
      privPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
      created: nowISO()
    };
    writeJsonAtomic(p, keyObj, 0o600);
    return keyObj;
  }

  // Machine-local compute config & API keys (NEVER stored in shared CG_DATA_DIR)
  function getLocalConfig() {
    const p = path.join(localDir, 'compute.json');
    const cfg = readJson(p, {
      enabledAddons: [],
      selectedModel: { provider: 'offline', model: 'offline' },
      ollamaUrl: 'http://127.0.0.1:11434',
      lmStudioUrl: 'http://127.0.0.1:1234',
      proxyUrl: '',
      keys: { anthropic: '', openai: '', gemini: '', openrouter: '', proxy: '' }
    });
    if (!cfg.keys) cfg.keys = { anthropic: '', openai: '', gemini: '', openrouter: '', proxy: '' };
    if (cfg.proxyUrl === undefined) cfg.proxyUrl = '';
    if (!Array.isArray(cfg.enabledAddons)) cfg.enabledAddons = [];
    return cfg;
  }
  const saveLocalConfig = cfg => writeJsonAtomic(path.join(localDir, 'compute.json'), cfg, 0o600);

  function effectiveProxyUrl(cfg) {
    return String((cfg && cfg.proxyUrl) || process.env.CG_PROXY_URL || process.env.OPENAI_BASE_URL || '').trim().replace(/\/+$/, '');
  }

  function effectiveKey(cfg, name) {
    const envMap = {
      anthropic: process.env.ANTHROPIC_API_KEY,
      openai: process.env.OPENAI_API_KEY,
      gemini: process.env.GEMINI_API_KEY,
      openrouter: process.env.OPENROUTER_API_KEY,
      proxy: process.env.CG_PROXY_KEY
    };
    return (cfg.keys && cfg.keys[name]) || envMap[name] || '';
  }
  function maskKey(k) {
    if (!k) return '';
    return k.length <= 8 ? '••••' : k.slice(0, 4) + '…' + k.slice(-4);
  }

  // Machine-local trust pins (schema v2: per-workspace keyed by canonical dataDir + workspaceId index; NEVER in CG_DATA_DIR)
  const TRUST_PINS_SCHEMA_VERSION = 2;
  const TRUST_PINS_MIGRATION_VERSION = 2;
  const TRUST_PINS_FILE = path.join(localDir, 'trust-pins.json');

  function safeCanonicalDir(p) {
    try { return canonicalPath(p); } catch { return path.resolve(stripWinExtendedPrefix(String(p || ''))); }
  }
  const dataDirKey = normFsPath(safeCanonicalDir(dataDir));

  function emptyWsPins(wsId = null) {
    return {
      workspaceId: wsId || null,
      dataDir: safeCanonicalDir(dataDir),
      founderMemberId: null,
      founderPubKey: null,
      migrationVersion: 0,
      rosterVersion: 0,
      members: {},
      approvedMembers: {},
      pendingMembers: {},
      receiptTips: {},
      gapRecords: []
    };
  }

  function normalizeWsPins(raw) {
    const out = { ...emptyWsPins(raw && raw.workspaceId), ...(raw && typeof raw === 'object' ? raw : {}) };
    if (!out.members || typeof out.members !== 'object') out.members = {};
    if (!out.approvedMembers || typeof out.approvedMembers !== 'object') out.approvedMembers = {};
    if (!out.pendingMembers || typeof out.pendingMembers !== 'object') out.pendingMembers = {};
    if (!out.receiptTips || typeof out.receiptTips !== 'object') out.receiptTips = {};
    if (!Array.isArray(out.gapRecords)) out.gapRecords = [];
    if (!Number.isInteger(out.migrationVersion)) out.migrationVersion = 0;
    if (!Number.isInteger(out.rosterVersion) || out.rosterVersion < 0) out.rosterVersion = 0;
    return out;
  }

  function buildLegacyPinNotice(legacy, ws) {
    if (!legacy || !ws) return null;
    const oldFounderId = legacy.founderMemberId || null;
    const oldFounderName = sanitizeDecisionText((legacy.approvedMembers && oldFounderId && legacy.approvedMembers[oldFounderId] && legacy.approvedMembers[oldFounderId].name)
      || oldFounderId
      || 'previous founder', 80);
    const newFounderId = ws.founderMemberId || null;
    const newFounderProf = newFounderId ? readJson(path.join(dataDir, 'members', newFounderId, 'profile.json'), null) : null;
    const newFounderName = (newFounderProf && typeof newFounderProf.name === 'string' && newFounderProf.name.trim())
      ? sanitizeDecisionText(newFounderProf.name, 80)
      : (sanitizeDecisionText(newFounderId, 80) || 'unknown founder');
    return {
      oldWorkspaceId: legacy.workspaceId || null,
      oldFounderMemberId: oldFounderId,
      oldFounderPubKey: legacy.founderPubKey || null,
      oldFounderName,
      newWorkspaceId: ws.id || null,
      newFounderMemberId: newFounderId,
      newFounderPubKey: ws.founderPubKey || null,
      newFounderName,
      confirmationPhrase: 'RESET ' + (ws.id || 'workspace')
    };
  }

  function loadTrustPinsRoot() {
    const raw = readJson(TRUST_PINS_FILE, null);
    if (!raw || typeof raw !== 'object') {
      return { schemaVersion: TRUST_PINS_SCHEMA_VERSION, byDataDir: {}, byWorkspaceId: {} };
    }
    if (raw.schemaVersion === TRUST_PINS_SCHEMA_VERSION && raw.byDataDir && typeof raw.byDataDir === 'object') {
      if (!raw.byWorkspaceId || typeof raw.byWorkspaceId !== 'object') raw.byWorkspaceId = {};
      return raw;
    }
    // Migrate legacy flat trust-pins.json (v0.5.4 or 0d078e8) without locking unrelated workspaces.
    const root = { schemaVersion: TRUST_PINS_SCHEMA_VERSION, byDataDir: {}, byWorkspaceId: {} };
    const ws = readJson(path.join(dataDir, 'workspace.json'), null);
    const legacy = normalizeWsPins({
      ...raw,
      migrationVersion: 1 // Force v1 -> v2 upgrade cleanup on founder reopening the upgraded folder.
    });
    if (legacy.workspaceId) {
      root.byWorkspaceId[legacy.workspaceId] = {
        founderMemberId: legacy.founderMemberId,
        founderPubKey: legacy.founderPubKey,
        dataDirKey: null
      };
    }
    const matchesCurrentWs = Boolean(
      ws && (
        (legacy.workspaceId && ws.id === legacy.workspaceId)
        || (!legacy.workspaceId && legacy.founderMemberId && ws.founderMemberId === legacy.founderMemberId)
      )
    );
    if (matchesCurrentWs) {
      root.byDataDir[dataDirKey] = legacy;
      if (legacy.workspaceId && root.byWorkspaceId[legacy.workspaceId]) {
        root.byWorkspaceId[legacy.workspaceId].dataDirKey = dataDirKey;
      }
    } else if (legacy.founderMemberId || legacy.founderPubKey || legacy.workspaceId) {
      // Preserve legacy flat pin for later matching and require explicit notice/confirmation before trusting a different workspace.
      root.legacyUnbound = legacy;
    }
    return root;
  }

  function getTrustPins() {
    const root = loadTrustPinsRoot();
    if (root.byDataDir[dataDirKey]) {
      return normalizeWsPins(root.byDataDir[dataDirKey]);
    }
    const ws = readJson(path.join(dataDir, 'workspace.json'), null);
    if (ws && ws.id && root.legacyUnbound && root.legacyUnbound.workspaceId === ws.id) {
      return normalizeWsPins(root.legacyUnbound);
    }
    if (ws && !root.legacyUnbound?.workspaceId && root.legacyUnbound && root.legacyUnbound.founderMemberId === ws.founderMemberId) {
      return normalizeWsPins({ ...root.legacyUnbound, workspaceId: ws.id });
    }
    // Item 8: legacy flat trust-pins.json does not match current workspace -> preserve old pin & emit one-time notice instead of auto-trusting.
    if (ws && root.legacyUnbound && (root.legacyUnbound.founderMemberId || root.legacyUnbound.founderPubKey || root.legacyUnbound.workspaceId)) {
      const legacy = normalizeWsPins(root.legacyUnbound);
      legacy.legacyPinNotice = buildLegacyPinNotice(legacy, ws);
      return legacy;
    }
    // Spoofed existing workspaceId in a different folder: fail closed if founder differs.
    if (ws && ws.id && root.byWorkspaceId[ws.id]) {
      const idx = root.byWorkspaceId[ws.id];
      if (idx.founderPubKey && ws.founderPubKey && idx.founderPubKey !== ws.founderPubKey) {
        return normalizeWsPins({
          workspaceId: ws.id,
          founderMemberId: idx.founderMemberId,
          founderPubKey: idx.founderPubKey,
          migrationVersion: TRUST_PINS_MIGRATION_VERSION
        });
      }
    }
    return emptyWsPins(ws && ws.id);
  }

  function getWorkspaceResetInfo() {
    const ws = readJson(path.join(dataDir, 'workspace.json'), null);
    const pins = getTrustPins();
    const newFounderId = (ws && ws.founderMemberId) || null;
    const newFounderProf = newFounderId ? readJson(path.join(dataDir, 'members', newFounderId, 'profile.json'), null) : null;
    const newFounderName = (newFounderProf && typeof newFounderProf.name === 'string' && newFounderProf.name.trim())
      ? sanitizeDecisionText(newFounderProf.name, 80)
      : (sanitizeDecisionText(newFounderId, 80) || 'unknown founder');
    const oldFounderId = pins.founderMemberId || null;
    const oldFounderName = sanitizeDecisionText((pins.approvedMembers && oldFounderId && pins.approvedMembers[oldFounderId] && pins.approvedMembers[oldFounderId].name)
      || oldFounderId
      || 'previous founder', 80);
    const legacyNotice = pins.legacyPinNotice || null;
    const founderMismatch = Boolean(
      !legacyNotice && (
        (pins.founderMemberId && (!ws || ws.founderMemberId !== pins.founderMemberId))
        || (pins.founderPubKey && ws && ws.founderPubKey && ws.founderPubKey !== pins.founderPubKey)
        || (pins.workspaceId && (!ws || ws.id !== pins.workspaceId))
      )
    );
    return {
      needsReset: Boolean(legacyNotice || founderMismatch),
      code: legacyNotice ? 'E_LEGACY_PIN_MISMATCH' : (founderMismatch ? 'E_FOUNDER_MISMATCH' : null),
      oldWorkspaceId: legacyNotice ? legacyNotice.oldWorkspaceId : (pins.workspaceId || null),
      oldFounderMemberId: legacyNotice ? legacyNotice.oldFounderMemberId : oldFounderId,
      oldFounderPubKey: legacyNotice ? legacyNotice.oldFounderPubKey : (pins.founderPubKey || null),
      oldFounderName: legacyNotice ? legacyNotice.oldFounderName : oldFounderName,
      newWorkspaceId: (ws && ws.id) || null,
      newFounderMemberId: newFounderId,
      newFounderPubKey: (ws && ws.founderPubKey) || null,
      newFounderName,
      confirmationPhrase: 'RESET ' + ((ws && ws.id) || 'workspace')
    };
  }

  function saveTrustPins(pins) {
    const root = loadTrustPinsRoot();
    const clean = normalizeWsPins(pins);
    delete clean.legacyPinNotice;
    clean.dataDir = safeCanonicalDir(dataDir);
    root.byDataDir[dataDirKey] = clean;
    if (clean.workspaceId) {
      root.byWorkspaceId[clean.workspaceId] = {
        founderMemberId: clean.founderMemberId,
        founderPubKey: clean.founderPubKey,
        dataDirKey
      };
      if (root.legacyUnbound && (!root.legacyUnbound.workspaceId || root.legacyUnbound.workspaceId === clean.workspaceId)) {
        delete root.legacyUnbound;
      }
    }
    writeJsonAtomic(TRUST_PINS_FILE, root, 0o600);
  }

  function confirmWorkspaceReset(localKey, { reason, confirmText } = {}) {
    const ws = readJson(path.join(dataDir, 'workspace.json'), null);
    if (!ws || !localKey || !localKey.memberId) {
      throw Object.assign(new Error('Workspace and local device key are required to confirm reset'), { status: 400 });
    }
    const expectedPhrase = 'RESET ' + ws.id;
    if (confirmText !== undefined && String(confirmText || '').trim() !== expectedPhrase) {
      throw Object.assign(new Error(`Typed confirmation mismatch. Enter exact phrase: ${expectedPhrase}`), { status: 400 });
    }
    const cleanReason = sanitizeDecisionText(reason, 400) || 'Owner confirmed workspace reset';
    const root = loadTrustPinsRoot();
    const prevPins = root.byDataDir[dataDirKey]
      ? normalizeWsPins(root.byDataDir[dataDirKey])
      : (root.legacyUnbound ? normalizeWsPins(root.legacyUnbound) : emptyWsPins(ws.id));
    const isFounder = ws.founderMemberId === localKey.memberId;
    const fPub = isFounder ? ('ed25519:' + localKey.pubB64u) : (ws.founderPubKey || null);
    const fresh = normalizeWsPins({
      workspaceId: ws.id,
      founderMemberId: ws.founderMemberId,
      founderPubKey: fPub,
      migrationVersion: TRUST_PINS_MIGRATION_VERSION,
      rosterVersion: 0,
      members: { [localKey.memberId]: 'ed25519:' + localKey.pubB64u },
      approvedMembers: isFounder ? {
        [localKey.memberId]: {
          id: localKey.memberId,
          name: 'Founder (This Device)',
          role: 'founder',
          pubKey: 'ed25519:' + localKey.pubB64u,
          allowedSources: ['*']
        }
      } : {},
      gapRecords: [{
        type: 'workspace_reset',
        reason: cleanReason,
        at: nowISO(),
        confirmedBy: localKey.memberId,
        oldWorkspaceId: prevPins.workspaceId || null,
        oldFounderMemberId: prevPins.founderMemberId || null,
        newWorkspaceId: ws.id,
        newFounderMemberId: ws.founderMemberId
      }]
    });
    if (fPub && ws.founderMemberId) fresh.members[ws.founderMemberId] = fPub;
    root.byDataDir[dataDirKey] = fresh;
    delete root.legacyUnbound;
    if (ws.id) {
      root.byWorkspaceId[ws.id] = { founderMemberId: ws.founderMemberId, founderPubKey: fPub, dataDirKey };
    }
    writeJsonAtomic(TRUST_PINS_FILE, root, 0o600);
    if (isFounder) signMemberRoster(localKey, ws);
    return {
      ...fresh,
      resetSummary: {
        oldWorkspaceId: prevPins.workspaceId || null,
        oldFounderMemberId: prevPins.founderMemberId || null,
        newWorkspaceId: ws.id,
        newFounderMemberId: ws.founderMemberId
      }
    };
  }

  const INVISIBLE_CONFUSABLE_RE = /[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\uffa0\ufe00-\ufe0f]/g;
  const CONFUSABLE_MAP = {
    // Cyrillic
    '\u0430': 'a', '\u0410': 'a', '\u0432': 'b', '\u0412': 'b', '\u0441': 'c', '\u0421': 'c',
    '\u0501': 'd', '\u0500': 'd', '\u0435': 'e', '\u0415': 'e', '\u0454': 'e', '\u0404': 'e',
    '\u0493': 'f', '\u0492': 'f', '\u04bb': 'h', '\u04ba': 'h', '\u043d': 'h', '\u041d': 'h',
    '\u0456': 'i', '\u0406': 'i', '\u04cf': 'i', '\u04c0': 'i', '\u0458': 'j', '\u0408': 'j',
    '\u043a': 'k', '\u041a': 'k', '\u043c': 'm', '\u041c': 'm', '\u043e': 'o', '\u041e': 'o',
    '\u04e9': 'o', '\u04e8': 'o', '\u0440': 'p', '\u0420': 'p', '\u0433': 'r', '\u0413': 'r',
    '\u0455': 's', '\u0405': 's', '\u0442': 't', '\u0422': 't', '\u0443': 'y', '\u0423': 'y',
    '\u0445': 'x', '\u0425': 'x', '\u0475': 'v', '\u0474': 'v', '\u051d': 'w', '\u051c': 'w',
    // Greek
    '\u03b1': 'a', '\u0391': 'a', '\u03b2': 'b', '\u0392': 'b', '\u03f2': 'c', '\u03f9': 'c',
    '\u03b5': 'e', '\u0395': 'e', '\u03b7': 'n', '\u0397': 'h', '\u03b9': 'i', '\u0399': 'i',
    '\u03ba': 'k', '\u039a': 'k', '\u03bc': 'm', '\u039c': 'm', '\u03bd': 'v', '\u039d': 'n',
    '\u03bf': 'o', '\u039f': 'o', '\u03c1': 'p', '\u03a1': 'p', '\u03c4': 't', '\u03a4': 't',
    '\u03c5': 'u', '\u03a5': 'y', '\u03c7': 'x', '\u03a7': 'x', '\u03c9': 'w', '\u0396': 'z',
    // Armenian & Latin/IPA look-alikes
    '\u0585': 'o', '\u0578': 'n', '\u057c': 'n', '\u057d': 'u', '\u0580': 'r', '\u0570': 'h',
    '\u0131': 'i', '\u0237': 'j', '\u0142': 'l', '\u2113': 'l', '\u0261': 'g', '\u017f': 's',
    '\u00f8': 'o', '\u00d8': 'o', '\u1d0f': 'o', '\u1d07': 'e', '\u1d05': 'd', '\ua730': 'f',
    '\u0274': 'n', '\u0280': 'r', '\u1d1c': 'u', '\u04ae': 'y', '\u04af': 'y'
  };

  function normalizeNameForCompare(s) {
    const cleaned = sanitizeDecisionText(s, 120)
      .replace(INVISIBLE_CONFUSABLE_RE, '')
      .normalize('NFKC');
    let folded = '';
    for (let i = 0; i < cleaned.length; i++) {
      const ch = cleaned[i];
      folded += CONFUSABLE_MAP[ch] || ch;
    }
    return folded
      .normalize('NFKD')
      .replace(/[\u0300-\u036f]/g, '')
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, ' ')
      .trim();
  }

  function isReservedFounderName(candidateName, founderName = 'Founder (This Device)') {
    const nc = normalizeNameForCompare(candidateName);
    const nf = normalizeNameForCompare(founderName);
    if (!nc) return false;
    if (nc === nf) return true;
    if (/\bfounder\b/.test(nc)) return true;
    const cc = nc.replace(/\s+/g, '');
    const cf = nf.replace(/\s+/g, '');
    return cc === cf || cc === 'founder' || (cf.length >= 6 && cc.includes(cf));
  }

  function signMemberRoster(localKey, ws) {
    if (!localKey || !localKey.privPem || !ws || localKey.memberId !== ws.founderMemberId) return null;
    const pins = getTrustPins();
    const founderPub = 'ed25519:' + localKey.pubB64u;
    if (pins.founderMemberId && pins.founderMemberId !== localKey.memberId) return null;
    const approved = { ...pins.approvedMembers };
    if (!approved[localKey.memberId]) {
      approved[localKey.memberId] = {
        id: localKey.memberId,
        name: 'Founder (This Device)',
        role: 'founder',
        pubKey: founderPub,
        allowedSources: ['*']
      };
    }
    const founderName = (approved[localKey.memberId] && approved[localKey.memberId].name) || 'Founder (This Device)';
    const members = Object.values(approved)
      .filter(m => m && typeof m.id === 'string' && m.pubKey)
      .sort((a, b) => String(a.id).localeCompare(String(b.id)))
      .map(m => {
        const isSelf = m.id === localKey.memberId;
        let name = String(m.name || m.id).slice(0, 80);
        if (!isSelf && isReservedFounderName(name, founderName)) name = m.id;
        return {
          id: m.id,
          name,
          role: isSelf ? 'founder' : (m.role === 'founder' ? 'member' : (VALID_ROLES.has(m.role) ? m.role : 'member')),
          pubKey: isSelf ? founderPub : m.pubKey,
          allowedSources: Array.isArray(m.allowedSources) ? m.allowedSources.map(String) : []
        };
      });
    const existingValid = verifySignedRoster(getSignedRoster(), founderPub, ws.id);
    if (
      existingValid
      && existingValid.version >= 1
      && existingValid.version >= (pins.rosterVersion || 0)
      && jcs(existingValid.membersArray) === jcs(members)
    ) {
      if ((pins.rosterVersion || 0) < existingValid.version) {
        pins.rosterVersion = existingValid.version;
        saveTrustPins(pins);
      }
      return getSignedRoster();
    }
    const nextVersion = Math.max(Number(pins.rosterVersion) || 0, Number(existingValid && existingValid.version) || 0) + 1;
    const unsigned = {
      gp: 'grove-roster.v1',
      workspaceId: ws.id,
      version: nextVersion,
      issued_at: nowISO(),
      issuer: { memberId: localKey.memberId, key: founderPub },
      members
    };
    const digest = sha256(Buffer.from(jcs(unsigned), 'utf8'));
    const sigInput = Buffer.concat([Buffer.from('grove-roster.v1/sig\n', 'utf8'), digest]);
    const sigBytes = crypto.sign(null, sigInput, crypto.createPrivateKey(localKey.privPem));
    const roster = { ...unsigned, id: 'gr1:sha256:' + digest.toString('hex'), sig: { alg: 'Ed25519', value: b64u(sigBytes) } };
    writeJsonAtomic(path.join(dataDir, 'members', 'roster.json'), roster, 0o644);
    pins.rosterVersion = nextVersion;
    saveTrustPins(pins);
    return roster;
  }

  function getSignedRoster() {
    return readJson(path.join(dataDir, 'members', 'roster.json'), null);
  }

  // Shared workspace metadata & enrolled members
  function ensureWorkspace(localKey) {
    const wPath = path.join(dataDir, 'workspace.json');
    let ws = readJson(wPath, null);
    let isFirstDevice = false;
    if (!ws) {
      isFirstDevice = true;
      ws = {
        id: 'cg-' + crypto.randomBytes(4).toString('hex'),
        name: 'Common Ground',
        ring: 1,
        epoch: 'e0',
        founderMemberId: localKey.memberId,
        founderPubKey: 'ed25519:' + localKey.pubB64u,
        createdAt: nowISO()
      };
      writeJsonAtomic(wPath, ws, 0o644);
    }
    const isFounder = isFirstDevice || ws.founderMemberId === localKey.memberId;
    const myProf = path.join(dataDir, 'members', localKey.memberId, 'profile.json');
    if (!fs.existsSync(myProf)) {
      writeJsonAtomic(myProf, {
        id: localKey.memberId,
        name: isFounder ? 'Founder (This Device)' : 'Member (This Device)',
        role: isFounder ? 'founder' : 'member',
        pubKey: 'ed25519:' + localKey.pubB64u,
        allowedSources: isFounder ? ['*'] : [],
        enrolledAt: nowISO()
      }, 0o644);
      fs.mkdirSync(path.join(dataDir, 'members', localKey.memberId, 'receipts'), { recursive: true });
    }
    // Pin workspaceId + founder + own key in machine-local trust-pins.json (per-dataDir; immune to share-side tampering)
    const pins = getTrustPins();
    // Item 8: If a legacy flat trust-pins.json does not match this workspace, preserve it and wait for explicit owner confirmation.
    if (pins.legacyPinNotice) {
      const root = loadTrustPinsRoot();
      if (root.legacyUnbound && fs.existsSync(TRUST_PINS_FILE)) {
        const rawDisk = readJson(TRUST_PINS_FILE, null);
        if (rawDisk && rawDisk.schemaVersion !== TRUST_PINS_SCHEMA_VERSION) {
          writeJsonAtomic(TRUST_PINS_FILE, root, 0o600);
        }
      }
      return ws;
    }
    let pinsChanged = false;
    if (!pins.workspaceId && ws.id) { pins.workspaceId = ws.id; pinsChanged = true; }
    if (!pins.founderMemberId && ws.founderMemberId) { pins.founderMemberId = ws.founderMemberId; pinsChanged = true; }
    if (!pins.founderPubKey) {
      const fPub = isFounder ? ('ed25519:' + localKey.pubB64u) : (ws.founderPubKey || (readJson(path.join(dataDir, 'members', ws.founderMemberId || '', 'profile.json'), null) || {}).pubKey || null);
      if (fPub) { pins.founderPubKey = fPub; pinsChanged = true; }
    }
    if (pins.founderMemberId && pins.founderPubKey && !pins.members[pins.founderMemberId]) {
      pins.members[pins.founderMemberId] = pins.founderPubKey;
      pinsChanged = true;
    }
    if (!pins.members[localKey.memberId]) {
      pins.members[localKey.memberId] = 'ed25519:' + localKey.pubB64u;
      pinsChanged = true;
    }
    if (isFounder && pins.founderMemberId === localKey.memberId) {
      const founderPub = 'ed25519:' + localKey.pubB64u;
      const needsMigration = (pins.migrationVersion || 0) < TRUST_PINS_MIGRATION_VERSION;
      if (isFirstDevice) {
        pins.migrationVersion = TRUST_PINS_MIGRATION_VERSION;
        pinsChanged = true;
      } else if (needsMigration) {
        // B1: Upgrading from v0.5.4 OR 0d078e8 must carry over ONLY the founder.
        // Everyone else moves to pendingMembers until the founder explicitly re-approves them.
        // Preserve each member's previous non-founder role and allowedSources.
        const existingRoster = verifySignedRoster(getSignedRoster(), founderPub, ws.id);
        const candidatesById = new Map();
        for (const entry of Object.values(pins.approvedMembers || {})) {
          if (entry && entry.id && entry.id !== localKey.memberId) candidatesById.set(entry.id, entry);
        }
        if (existingRoster) {
          for (const entry of existingRoster.members.values()) {
            if (!entry || !entry.id || entry.id === localKey.memberId) continue;
            const prev = candidatesById.get(entry.id);
            if (!prev) {
              candidatesById.set(entry.id, entry);
            } else {
              const prevHasNonDefault = (prev.role && prev.role !== 'founder' && prev.role !== 'member') || (Array.isArray(prev.allowedSources) && prev.allowedSources.length > 0 && !(prev.allowedSources.length === 1 && prev.allowedSources[0] === '*'));
              const curHasNonDefault = (entry.role && entry.role !== 'founder' && entry.role !== 'member') || (Array.isArray(entry.allowedSources) && entry.allowedSources.length > 0 && !(entry.allowedSources.length === 1 && entry.allowedSources[0] === '*'));
              if (!prevHasNonDefault && curHasNonDefault) candidatesById.set(entry.id, entry);
            }
          }
        }
        for (const entry of candidatesById.values()) {
          const prevRole = (entry.role && entry.role !== 'founder' && VALID_ROLES.has(entry.role)) ? entry.role : 'member';
          const prevSources = Array.isArray(entry.allowedSources) ? entry.allowedSources.map(String) : [];
          if (!pins.pendingMembers[entry.id]) {
            pins.pendingMembers[entry.id] = {
              id: entry.id,
              name: String(entry.name || entry.id).slice(0, 80),
              role: prevRole,
              allowedSources: prevSources,
              pubKey: entry.pubKey || null,
              discoveredAt: nowISO(),
              reason: 'upgrade_reapproval_required'
            };
          } else {
            if (!pins.pendingMembers[entry.id].role || pins.pendingMembers[entry.id].role === 'founder') {
              pins.pendingMembers[entry.id].role = prevRole;
            }
            if (!Array.isArray(pins.pendingMembers[entry.id].allowedSources)) {
              pins.pendingMembers[entry.id].allowedSources = prevSources;
            }
          }
          delete pins.members[entry.id];
        }
        pins.approvedMembers = {
          [localKey.memberId]: {
            id: localKey.memberId,
            name: 'Founder (This Device)',
            role: 'founder',
            pubKey: founderPub,
            allowedSources: ['*']
          }
        };
        pins.members[localKey.memberId] = founderPub;
        pins.migrationVersion = TRUST_PINS_MIGRATION_VERSION;
        pinsChanged = true;
      }
      if (!pins.approvedMembers[localKey.memberId]) {
        pins.approvedMembers[localKey.memberId] = {
          id: localKey.memberId,
          name: 'Founder (This Device)',
          role: 'founder',
          pubKey: founderPub,
          allowedSources: ['*']
        };
        pinsChanged = true;
      }
    } else if (!isFounder && (pins.migrationVersion || 0) < TRUST_PINS_MIGRATION_VERSION) {
      pins.migrationVersion = TRUST_PINS_MIGRATION_VERSION;
      pinsChanged = true;
    }
    if (pinsChanged) saveTrustPins(pins);
    if (isFounder && pins.founderMemberId === localKey.memberId) signMemberRoster(localKey, ws);
    return ws;
  }

  function listPendingMembers() {
    return Object.values(getTrustPins().pendingMembers || {}).map(m => ({
      id: m.id,
      name: String(m.name || m.id).slice(0, 80),
      role: (m.role && m.role !== 'founder' && VALID_ROLES.has(m.role)) ? m.role : 'member',
      allowedSources: Array.isArray(m.allowedSources) ? m.allowedSources.map(String) : [],
      pubKey: m.pubKey || null,
      keyFingerprint: pubKeyFingerprint(m.pubKey),
      discoveredAt: m.discoveredAt || null,
      reason: m.reason || 'upgrade_reapproval_required'
    }));
  }

  const getWorkspace = () => readJson(path.join(dataDir, 'workspace.json'), { id: 'local-cg', name: 'Common Ground', ring: 1, epoch: 'e0' });
  const saveWorkspace = w => writeJsonAtomic(path.join(dataDir, 'workspace.json'), w, 0o644);

  function listMembers() {
    const dir = path.join(dataDir, 'members');
    let entries = [];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return []; }
    const out = [];
    for (const e of entries) {
      if (!e.isDirectory()) continue;
      if (!/^[a-zA-Z0-9_-]{1,80}$/.test(e.name)) continue;
      const prof = readJson(path.join(dir, e.name, 'profile.json'), null);
      if (prof && typeof prof.id === 'string' && /^[a-zA-Z0-9_-]{1,80}$/.test(prof.id) && prof.id === e.name) {
        out.push(prof);
      }
    }
    return out.sort((a, b) => (String(a.enrolledAt || '')).localeCompare(String(b.enrolledAt || '')));
  }

  function enrollMember({ id, name, role, pubKey, allowedSources, reapprovePending }) {
    const devKey = readJson(path.join(localDir, 'device-key.json'), null);
    const ws = getWorkspace();
    const pins = getTrustPins();
    if (reapprovePending && !id) {
      throw Object.assign(new Error('Member id is required when re-approving a pending member'), { status: 400 });
    }
    const cleanId = safeSlug(id || name);
    const pendingRec = (pins.pendingMembers && pins.pendingMembers[cleanId]) || null;
    if (reapprovePending && !pendingRec) {
      throw Object.assign(new Error(`No pending member found for id "${cleanId}"`), { status: 404 });
    }
    const rawPubInput = String(pubKey || '').trim();
    if (rawPubInput && !/^ed25519:[A-Za-z0-9_-]{43}$/.test(rawPubInput)) {
      throw Object.assign(new Error('pubKey must match ed25519:<43-char base64url>'), { status: 400 });
    }
    if (reapprovePending && rawPubInput && pendingRec.pubKey && rawPubInput !== pendingRec.pubKey) {
      throw Object.assign(new Error('Public key does not match the pending member record'), { status: 400 });
    }
    const cleanPub = rawPubInput || (pendingRec && pendingRec.pubKey ? String(pendingRec.pubKey).trim() : '');
    if (cleanPub && !/^ed25519:[A-Za-z0-9_-]{43}$/.test(cleanPub)) {
      throw Object.assign(new Error('pubKey must match ed25519:<43-char base64url>'), { status: 400 });
    }
    const rawName = (name !== undefined && name !== null && String(name).trim() !== '')
      ? String(name)
      : (pendingRec && pendingRec.name ? String(pendingRec.name) : cleanId);
    const cleanName = rawName.replace(INVISIBLE_CONFUSABLE_RE, '').trim().slice(0, 80);
    const roleInput = (role !== undefined && role !== null && String(role).trim() !== '')
      ? String(role).trim()
      : (pendingRec && pendingRec.role ? pendingRec.role : 'member');
    const cleanRole = VALID_ROLES.has(roleInput) ? roleInput : 'member';
    let finalSources;
    if (Array.isArray(allowedSources)) {
      finalSources = allowedSources.map(String);
    } else if (pendingRec) {
      finalSources = Array.isArray(pendingRec.allowedSources) ? pendingRec.allowedSources.map(String) : [];
    } else {
      finalSources = ['*'];
    }
    const founderId = pins.founderMemberId || ws.founderMemberId || null;
    const founderPub = pins.founderPubKey || ws.founderPubKey || (devKey && devKey.memberId === founderId ? 'ed25519:' + devKey.pubB64u : null);
    if (founderId && cleanId === founderId && cleanPub && founderPub && cleanPub !== founderPub) {
      throw Object.assign(new Error('Refusing to enroll another public key under the founder member ID'), { status: 403 });
    }
    if (!founderId || cleanId !== founderId) {
      const founderEntry = founderId && pins.approvedMembers ? pins.approvedMembers[founderId] : null;
      const founderDisplayName = (founderEntry && founderEntry.name) || 'Founder (This Device)';
      if (isReservedFounderName(cleanName, founderDisplayName)) {
        throw Object.assign(new Error('Refusing to approve a member under the founder display name'), { status: 400 });
      }
    }
    const assignedRole = (founderId && cleanId === founderId) ? 'founder' : (cleanRole === 'founder' ? 'member' : cleanRole);
    const profile = {
      id: cleanId,
      name: cleanName,
      role: assignedRole,
      pubKey: cleanPub || null,
      allowedSources: finalSources,
      enrolledAt: nowISO()
    };
    const mDir = path.join(dataDir, 'members', cleanId);
    fs.mkdirSync(path.join(mDir, 'receipts'), { recursive: true });
    writeJsonAtomic(path.join(mDir, 'profile.json'), profile, 0o644);
    // Pin enrolled member locally (key + signed metadata) and re-sign roster if this device is founder
    if (profile.pubKey) {
      pins.members[profile.id] = profile.pubKey;
      if (devKey && devKey.memberId === ws.founderMemberId) {
        if (pins.pendingMembers && pins.pendingMembers[profile.id]) {
          delete pins.pendingMembers[profile.id];
        }
        pins.approvedMembers[profile.id] = {
          id: profile.id,
          name: profile.name,
          role: assignedRole,
          pubKey: profile.pubKey,
          allowedSources: profile.allowedSources
        };
      }
      saveTrustPins(pins);
    }
    if (devKey && devKey.memberId === ws.founderMemberId) signMemberRoster(devKey, ws);
    return profile;
  }

  // Immutable per-member receipt log (RFC-0001 grove-packet.v1 envelopes)
  function listMemberReceipts(memberId) {
    if (typeof memberId !== 'string' || !/^[a-zA-Z0-9_-]{1,80}$/.test(memberId)) return [];
    let safePaths;
    try { safePaths = assertSafeMemberReceiptPaths(dataDir, memberId, { checkQuarantine: false }); }
    catch { return []; }
    const rDir = safePaths.receiptsDir;
    let files = [];
    try { files = fs.readdirSync(rDir).filter(f => /^seq-\d+\.json$/.test(f)).sort(); } catch { return []; }
    return files.map(f => {
      const fp = path.join(rDir, f);
      let st;
      try { st = fs.lstatSync(fp); } catch { return { file: f, record: null, entryType: 'missing' }; }
      if (st.isSymbolicLink()) return { file: f, record: null, entryType: 'symlink' };
      if (st.isDirectory()) return { file: f, record: null, entryType: 'directory' };
      if (!st.isFile()) return { file: f, record: null, entryType: 'other' };
      return { file: f, record: readJson(fp, null) };
    });
  }

  function writeMemberReceipt(memberId, seq, record) {
    if (typeof memberId !== 'string' || !/^[a-zA-Z0-9_-]{1,80}$/.test(memberId)) {
      throw new Error('Invalid member ID');
    }
    const safePaths = assertSafeMemberReceiptPaths(dataDir, memberId, { checkQuarantine: false });
    const fname = `seq-${String(seq).padStart(6, '0')}.json`;
    const rPath = path.join(safePaths.receiptsDir, fname);
    if (fs.existsSync(rPath)) throw new Error(`Immutable receipt already exists: ${fname}`);
    writeJsonAtomic(rPath, record, 0o644);
    return fname;
  }

  // Staged decision proposals (LLM may stage, ONLY human may approve & sign)
  function listProposals() {
    const pDir = path.join(dataDir, 'proposals');
    let files = [];
    try { files = fs.readdirSync(pDir).filter(f => f.endsWith('.json')); } catch { return []; }
    return files.map(f => readJson(path.join(pDir, f), null))
      .filter(p => p && p.id)
      .sort((a, b) => (b.createdAt || '').localeCompare(a.createdAt || ''))
      .slice(0, 100);
  }
  function getProposal(id) {
    if (!/^[a-zA-Z0-9_-]{3,64}$/.test(String(id || ''))) return null;
    return readJson(path.join(dataDir, 'proposals', `${id}.json`), null);
  }
  function saveProposal(prop) {
    writeJsonAtomic(path.join(dataDir, 'proposals', `${prop.id}.json`), prop, 0o644);
    return prop;
  }

  // Per-thread JSON files (SMB-safe: separate file per thread)
  function listThreads() {
    const tDir = path.join(dataDir, 'threads');
    let files = [];
    try { files = fs.readdirSync(tDir).filter(f => f.endsWith('.json')); } catch { return []; }
    return files.map(f => readJson(path.join(tDir, f), null))
      .filter(t => t && t.id)
      .sort((a, b) => (b.updatedAt || b.created || '').localeCompare(a.updatedAt || a.created || ''))
      .slice(0, 200);
  }
  function getThread(threadId) {
    if (!/^[a-zA-Z0-9_-]{3,64}$/.test(threadId)) return null;
    return readJson(path.join(dataDir, 'threads', `${threadId}.json`), null);
  }
  function saveThread(thread) {
    thread.updatedAt = nowISO();
    writeJsonAtomic(path.join(dataDir, 'threads', `${thread.id}.json`), thread, 0o644);
  }

  // Machine-local read-only source connectors (NEVER trusted from writable shared CG_DATA_DIR)
  function getConnectors() {
    const list = readJson(path.join(localDir, 'connectors.json'), []);
    return Array.isArray(list) ? list.map(c => normalizeConnectorRecord({ ...c, _localDir: localDir, _dataDir: dataDir })) : [];
  }
  const saveConnectors = list => {
    const clean = (Array.isArray(list) ? list : []).map(({ _localDir, _dataDir, ...rest }) => rest);
    writeJsonAtomic(path.join(localDir, 'connectors.json'), clean, 0o600);
  };

  return {
    dataDir, localDir, ensureDeviceKey, getLocalConfig, saveLocalConfig, effectiveProxyUrl, effectiveKey, maskKey,
    getTrustPins, saveTrustPins, getWorkspaceResetInfo, confirmWorkspaceReset, getSignedRoster, signMemberRoster,
    ensureWorkspace, getWorkspace, saveWorkspace, listMembers, listPendingMembers, enrollMember, listMemberReceipts, writeMemberReceipt,
    listProposals, getProposal, saveProposal,
    listThreads, getThread, saveThread, getConnectors, saveConnectors
  };
}

const ANSI_ESC_RE = /(?:\x1b\[[0-9;?]*[ -/]*[@-~]|\x9b[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[PX^_][^\x1b]*(?:\x1b\\)?|\x1b[@-Z\\-_]|\x1b)/g;
const CTRL_OR_BIDI_RE = /[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/g;

function assertSafeMemberReceiptPaths(dataDir, memberId, { checkQuarantine = true } = {}) {
  if (typeof memberId !== 'string' || !/^[a-zA-Z0-9_-]{1,80}$/.test(memberId)) {
    throw Object.assign(new Error('Refusing receipt operation: invalid member ID.'), { status: 400, code: 'E_UNSAFE_RECEIPT_PATH' });
  }
  let realDataDir;
  try {
    realDataDir = canonicalPath(dataDir);
    const dst = fs.statSync(realDataDir);
    if (!dst.isDirectory()) {
      throw new Error('dataDir is not a directory');
    }
  } catch (err) {
    throw Object.assign(new Error(`Refusing receipt operation: dataDir is unsafe or unreadable (${err.message}).`), { status: 403, code: 'E_UNSAFE_RECEIPT_PATH', memberId });
  }
  const checks = [
    ['members/', path.join(realDataDir, 'members')],
    [`members/${memberId}/`, path.join(realDataDir, 'members', memberId)],
    [`members/${memberId}/receipts/`, path.join(realDataDir, 'members', memberId, 'receipts')]
  ];
  if (checkQuarantine) {
    checks.push([`members/${memberId}/quarantine/`, path.join(realDataDir, 'members', memberId, 'quarantine')]);
  }
  for (const [label, expectedReal] of checks) {
    let st;
    try { st = fs.lstatSync(expectedReal); }
    catch (err) {
      if (err && err.code === 'ENOENT') continue;
      throw Object.assign(new Error(`Refusing receipt operation: cannot inspect ${label} (${err.message}).`), { status: 403, code: 'E_UNSAFE_RECEIPT_PATH', memberId });
    }
    if (st.isSymbolicLink()) {
      throw Object.assign(new Error(`Refusing receipt operation: ${label} is a symlink or junction.`), { status: 403, code: 'E_UNSAFE_RECEIPT_PATH', memberId });
    }
    if (!st.isDirectory()) {
      throw Object.assign(new Error(`Refusing receipt operation: ${label} exists as a non-directory file; remove or rename it before proceeding.`), { status: 409, code: 'E_UNSAFE_RECEIPT_PATH', memberId });
    }
    let realP;
    try { realP = canonicalPath(expectedReal); }
    catch (err) {
      throw Object.assign(new Error(`Refusing receipt operation: cannot resolve ${label} (${err.message}).`), { status: 403, code: 'E_UNSAFE_RECEIPT_PATH', memberId });
    }
    if (normFsPath(realP) !== normFsPath(expectedReal) || !isPathInsideDir(realP, realDataDir)) {
      throw Object.assign(new Error(`Refusing receipt operation: ${label} resolves outside the expected path inside dataDir.`), { status: 403, code: 'E_UNSAFE_RECEIPT_PATH', memberId });
    }
  }
  return {
    realDataDir,
    receiptsDir: path.join(realDataDir, 'members', memberId, 'receipts'),
    quarantineDir: path.join(realDataDir, 'members', memberId, 'quarantine')
  };
}

export function sanitizeTerminalText(raw, maxLen = 400) {
  return String(raw ?? '')
    .replace(ANSI_ESC_RE, '')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(CTRL_OR_BIDI_RE, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

export function sanitizeDecisionText(raw, maxLen = 400) {
  return sanitizeTerminalText(raw, maxLen);
}

export function pubKeyFingerprint(pubKey) {
  const s = String(pubKey || '').trim();
  if (!/^ed25519:[A-Za-z0-9_-]{43}$/.test(s)) return '';
  const hex = sha256(Buffer.from(s.slice('ed25519:'.length), 'utf8')).toString('hex').slice(0, 16);
  return `${hex.slice(0, 4)}-${hex.slice(4, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}`;
}

/* ===================== RFC-0001 Signing & Cross-Member Verification ===================== */
export function stageDecisionProposal(store, { question, options, recommended, citations }) {
  const cleanQ = sanitizeDecisionText(question, 400);
  if (!cleanQ) throw Object.assign(new Error('question is required'), { status: 400 });
  const opts = {
    a: sanitizeDecisionText(options && options.a, 400),
    b: sanitizeDecisionText(options && options.b, 400),
    c: sanitizeDecisionText(options && options.c, 400)
  };
  if (!opts.a && !opts.b && !opts.c) {
    throw Object.assign(new Error('At least one option (a, b, or c) is required'), { status: 400 });
  }
  const lint = secretLint([cleanQ, opts.a, opts.b, opts.c].join('\n'));
  const prop = {
    id: 'prop-' + Date.now().toString(36) + '-' + crypto.randomBytes(3).toString('hex'),
    status: 'pending_human_approval',
    question: cleanQ,
    options: opts,
    optionHashes: {
      a: opts.a ? sha256(Buffer.from(opts.a, 'utf8')).toString('hex').slice(0, 12) : '',
      b: opts.b ? sha256(Buffer.from(opts.b, 'utf8')).toString('hex').slice(0, 12) : '',
      c: opts.c ? sha256(Buffer.from(opts.c, 'utf8')).toString('hex').slice(0, 12) : ''
    },
    recommended: ['a', 'b', 'c'].includes(recommended) ? recommended : null,
    citations: Array.isArray(citations) ? citations.map(c => sanitizeDecisionText(c, 120)).filter(Boolean).slice(0, 20) : [],
    secretLint: lint,
    signedReceiptId: null,
    createdAt: nowISO()
  };
  store.saveProposal(prop);
  return prop;
}

export function approveAndSignProposal(store, localKey, { proposalId, chosen, rationale, withholdRationale = true }) {
  const prop = store.getProposal(proposalId);
  if (!prop) throw Object.assign(new Error(`Proposal not found: ${proposalId}`), { status: 404 });
  if (prop.status === 'signed') throw Object.assign(new Error(`Proposal already signed as ${prop.signedReceiptId}`), { status: 409 });
  if (!['a', 'b', 'c'].includes(chosen)) throw Object.assign(new Error('chosen must be a, b, or c'), { status: 400 });

  const record = signDecisionReceipt(store, localKey, {
    question: prop.question,
    options: prop.options,
    chosen,
    rationale,
    withholdRationale,
    aiAssist: { mode: 'proposed', role: 'proposer' }
  });
  prop.status = 'signed';
  prop.chosen = chosen;
  prop.signedReceiptId = record.packet.id;
  prop.signedByMemberId = localKey.memberId;
  prop.signedAt = record.packet.issued_at;
  store.saveProposal(prop);
  return { proposal: prop, record };
}

export function signDecisionReceipt(store, localKey, { question, options, chosen, rationale, withholdRationale, aiAssist }) {
  const safePaths = assertSafeMemberReceiptPaths(store.dataDir, localKey.memberId, { checkQuarantine: true });
  const ws = store.getWorkspace();
  const existing = store.listMemberReceipts(localKey.memberId);
  const pins = typeof store.getTrustPins === 'function' ? store.getTrustPins() : null;
  const prevTip = pins && pins.receiptTips ? pins.receiptTips[localKey.memberId] : null;
  const localPub = 'ed25519:' + localKey.pubB64u;
  let hasUnexpectedEntry = false;
  try {
    for (const fname of fs.readdirSync(safePaths.receiptsDir)) {
      if (!/^seq-\d+\.json$/.test(fname)) continue;
      let st;
      try { st = fs.lstatSync(path.join(safePaths.receiptsDir, fname)); } catch { hasUnexpectedEntry = true; break; }
      if (st.isSymbolicLink() || st.isDirectory() || !st.isFile()) {
        hasUnexpectedEntry = true;
        break;
      }
    }
  } catch (err) {
    if (!(err && err.code === 'ENOENT')) hasUnexpectedEntry = true;
  }
  if (hasUnexpectedEntry) {
    throw Object.assign(
      new Error('Refusing to sign: invalid, junk, directory, symlink, or foreign seq-*.json entry found in receipts folder. Run explicit owner recovery to clear it before signing.'),
      { status: 409, code: 'E_RECEIPT_GAP', memberId: localKey.memberId }
    );
  }
  // Detect missing/altered tip, unparseable/junk/foreign files, or broken middle/pre-recovery sequences not covered by a recovery packet.
  if (existing.length > 0 || (prevTip && prevTip.count > 0)) {
    const validBySeq = new Map();
    const ackBroken = new Map();
    let hasMalformed = false;
    for (const x of existing) {
      const p = x && x.record && x.record.packet;
      if (!p || typeof p !== 'object' || Array.isArray(p) || !p.chain || !Number.isInteger(p.chain.seq)) {
        hasMalformed = true;
        continue;
      }
      const expectedFile = `seq-${String(p.chain.seq).padStart(6, '0')}.json`;
      if (x.file && x.file !== expectedFile) {
        hasMalformed = true;
        continue;
      }
      const vp = verifySinglePacket(p, localPub);
      if (!vp.ok || !p.audience || p.audience.grove !== ws.id) {
        hasMalformed = true;
        continue;
      }
      validBySeq.set(p.chain.seq, p);
      if (p.kind === 'receipt_gap_recovery' && p.body && Array.isArray(p.body.acknowledgedBrokenSeqs)) {
        for (const ab of p.body.acknowledgedBrokenSeqs) {
          if (ab && Number.isInteger(ab.seq) && typeof ab.id === 'string') {
            const prevAb = ackBroken.get(ab.seq);
            if (!prevAb || p.chain.seq > prevAb.recoverySeq) {
              ackBroken.set(ab.seq, { id: ab.id, recoverySeq: p.chain.seq });
            }
          }
        }
      }
    }
    if (hasMalformed) {
      throw Object.assign(
        new Error('Refusing to sign: invalid, altered, or foreign file found in receipts folder. Run explicit owner recovery to quarantine it before signing.'),
        { status: 409, code: 'E_RECEIPT_GAP', memberId: localKey.memberId }
      );
    }
    if (prevTip && prevTip.count > 0) {
      const tipPacket = validBySeq.get(prevTip.seq) || null;
      if (!tipPacket || tipPacket.id !== prevTip.id || existing.length < prevTip.count) {
        throw Object.assign(
          new Error('Refusing to sign: shared receipt log does not match local tip (missing or altered prior receipt). Run explicit owner recovery to record the gap before signing.'),
          { status: 409, code: 'E_RECEIPT_GAP', memberId: localKey.memberId }
        );
      }
    }
    const sortedSeqs = [...validBySeq.keys()].sort((a, b) => a - b);
    let expSeq = 0;
    let expPrev = null;
    for (const sq of sortedSeqs) {
      const p = validBySeq.get(sq);
      const isRec = p.kind === 'receipt_gap_recovery';
      const ab = ackBroken.get(sq);
      const okMid = !isRec && sq > expSeq && ab && ab.id === p.id && sq < ab.recoverySeq;
      const okRec = isRec && sq >= expSeq && (p.chain.prev === expPrev || Boolean(ab && ab.id === p.id && sq < ab.recoverySeq));
      const okNorm = !isRec && sq === expSeq && p.chain.prev === expPrev;
      if (!okNorm && !okRec && !okMid) {
        throw Object.assign(
          new Error('Refusing to sign: shared receipt log has an unrecovered gap or broken chain before the tip. Run explicit owner recovery first.'),
          { status: 409, code: 'E_RECEIPT_GAP', memberId: localKey.memberId }
        );
      }
      expSeq = sq + 1;
      expPrev = p.id;
    }
  }
  const validPackets = existing
    .map(x => x && x.record && x.record.packet)
    .filter(p => p && typeof p === 'object' && p.chain && typeof p.chain.seq === 'number');
  const last = validPackets.length ? validPackets[validPackets.length - 1] : null;
  const seq = last ? (last.chain.seq + 1) : 0;
  if (prevTip && prevTip.count > 0 && seq <= prevTip.seq) {
    throw Object.assign(
      new Error('Refusing to sign: next sequence number would reuse or undercut local receipt tip. Run explicit owner recovery first.'),
      { status: 409, code: 'E_RECEIPT_GAP', memberId: localKey.memberId }
    );
  }
  const prev = last ? last.id : null;
  const ts = nowISO();

  const body = { question: sanitizeDecisionText(question, 400), chosen: String(chosen), decided_at: ts };
  if (options && typeof options === 'object') {
    body.options = {
      a: sanitizeDecisionText(options.a, 400),
      b: sanitizeDecisionText(options.b, 400),
      c: sanitizeDecisionText(options.c, 400)
    };
  }

  const disclosures = {};
  const cleanRationale = sanitizeDecisionText(rationale, 1000);
  if (cleanRationale) {
    if (withholdRationale !== false) {
      const salt = b64u(crypto.randomBytes(16));
      const enc = b64u(Buffer.from(jcs([salt, 'rationale', cleanRationale]), 'utf8'));
      const digest = b64u(sha256(Buffer.from(enc, 'utf8')));
      const decoys = [0, 1, 2].map(() => b64u(sha256(crypto.randomBytes(32))));
      body._sd = [digest, ...decoys].sort();
      disclosures.rationale = enc;
    } else {
      body.rationale = cleanRationale;
    }
  }

  const aiProv = (aiAssist && typeof aiAssist === 'object' && aiAssist.mode)
    ? { mode: String(aiAssist.mode).slice(0, 32), role: String(aiAssist.role || 'proposer').slice(0, 32) }
    : { mode: 'none', role: 'none' };

  // RFC-0001 Draft 0.2 wire envelope (byte-for-byte compatible with grove-packet.v1 verifiers)
  const unsigned = {
    gp: 'grove-packet.v1',
    kind: 'decision',
    issuer: { key: 'ed25519:' + localKey.pubB64u },
    audience: { grove: ws.id, ring: ws.ring ?? 1, epoch: ws.epoch || 'e0' },
    issued_at: ts,
    chain: { seq, prev },
    body,
    provenance: {
      authored_by: 'human',
      gate: { outcome: 'approve', consent: 'per_item' },
      ai_assist: aiProv
    },
    ...(body._sd ? { sd: { alg: 'sha-256' } } : {})
  };

  const idDigest = sha256(Buffer.from(jcs(unsigned), 'utf8'));
  const id = 'gp1:sha256:' + idDigest.toString('hex');
  const sigInput = Buffer.concat([Buffer.from('grove-packet.v1/sig\n', 'utf8'), idDigest]);
  const privKey = crypto.createPrivateKey(localKey.privPem);
  const pubKey = crypto.createPublicKey(localKey.pubPem);
  const sigBytes = crypto.sign(null, sigInput, privKey);
  if (!crypto.verify(null, sigInput, pubKey, sigBytes)) throw new Error('Ed25519 self-verification failed');

  const packet = { ...unsigned, id, sig: { alg: 'Ed25519', value: b64u(sigBytes) } };
  const sharedRecord = { packet, memberId: localKey.memberId };
  store.writeMemberReceipt(localKey.memberId, seq, sharedRecord);
  if (pins && typeof store.saveTrustPins === 'function') {
    if (!prevTip || seq > prevTip.seq) {
      pins.receiptTips[localKey.memberId] = { seq, id, count: existing.length + 1 };
      store.saveTrustPins(pins);
    }
  }
  if (Object.keys(disclosures).length) {
    const locDiscPath = path.join(store.localDir, 'disclosures.json');
    let all = {};
    try { all = JSON.parse(fs.readFileSync(locDiscPath, 'utf8')); } catch { all = {}; }
    all[id] = disclosures;
    const tmp = `${locDiscPath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(all, null, 2) + '\n', { mode: 0o600 });
    fs.renameSync(tmp, locDiscPath);
  }
  return sharedRecord;
}

export function recoverReceiptLogGap(store, localKey, { reason } = {}) {
  const cleanReason = sanitizeDecisionText(reason, 400);
  if (!cleanReason) {
    throw Object.assign(new Error('A written reason is required to record a receipt log gap recovery.'), { status: 400 });
  }
  const safePaths = assertSafeMemberReceiptPaths(store.dataDir, localKey.memberId, { checkQuarantine: true });
  const ws = store.getWorkspace();
  const pins = typeof store.getTrustPins === 'function' ? store.getTrustPins() : null;
  const prevTip = pins && pins.receiptTips ? pins.receiptTips[localKey.memberId] : null;
  const localPub = 'ed25519:' + localKey.pubB64u;
  const rDir = safePaths.receiptsDir;
  const qDir = safePaths.quarantineDir;
  const ts = nowISO();
  const safeTs = ts.replace(/[:.]/g, '-');
  const presentValid = [];
  const quarantinedFiles = [];
  const ensureQuarantineDir = () => {
    try {
      const qst = fs.lstatSync(qDir);
      if (qst.isSymbolicLink()) {
        throw Object.assign(new Error(`Refusing receipt operation: members/${localKey.memberId}/quarantine/ is a symlink or junction.`), { status: 403, code: 'E_UNSAFE_RECEIPT_PATH', memberId: localKey.memberId });
      }
      if (!qst.isDirectory()) {
        throw Object.assign(new Error(`Refusing receipt operation: members/${localKey.memberId}/quarantine/ exists as a non-directory file; remove or rename it before proceeding.`), { status: 409, code: 'E_UNSAFE_RECEIPT_PATH', memberId: localKey.memberId });
      }
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        fs.mkdirSync(qDir, { recursive: false });
      } else {
        throw err;
      }
    }
    assertSafeMemberReceiptPaths(store.dataDir, localKey.memberId, { checkQuarantine: true });
  };
  let rawFiles = [];
  try { rawFiles = fs.readdirSync(rDir).sort(); }
  catch (err) {
    if (err && err.code === 'ENOENT') rawFiles = [];
    else throw err;
  }
  for (const fname of rawFiles) {
    if (!/^seq-\d+\.json$/.test(fname)) continue;
    const fPath = path.join(rDir, fname);
    let st;
    try { st = fs.lstatSync(fPath); } catch { continue; }
    if (st.isSymbolicLink()) {
      try { fs.unlinkSync(fPath); }
      catch (err) {
        if (err && (err.code === 'EPERM' || err.code === 'EISDIR')) fs.rmdirSync(fPath);
        else throw err;
      }
      quarantinedFiles.push({ file: fname, quarantinedAs: null, action: 'unlinked', sha256: '', reason: 'symlink_or_junction' });
      continue;
    }
    if (st.isDirectory()) {
      ensureQuarantineDir();
      const safeName = fname.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 80);
      const qName = `${safeTs}-${crypto.randomBytes(3).toString('hex')}-${safeName}`;
      const qPath = path.join(qDir, qName);
      try { fs.renameSync(fPath, qPath); }
      catch (err) {
        throw Object.assign(new Error(`Failed to move unexpected directory entry to quarantine (copy+unlink across devices is forbidden): ${err.message}`), { status: 409, code: 'E_UNSAFE_RECEIPT_PATH', memberId: localKey.memberId });
      }
      quarantinedFiles.push({ file: fname, quarantinedAs: qName, action: 'moved_directory', sha256: '', reason: 'unexpected_directory' });
      continue;
    }
    if (!st.isFile()) {
      fs.unlinkSync(fPath);
      quarantinedFiles.push({ file: fname, quarantinedAs: null, action: 'unlinked', sha256: '', reason: 'unexpected_entry_type' });
      continue;
    }
    let invalidReason = null;
    let parsed = null;
    try { parsed = JSON.parse(fs.readFileSync(fPath, 'utf8')); }
    catch { invalidReason = 'invalid_json'; }
    if (!invalidReason) {
      const p = parsed && parsed.packet;
      if (!p || typeof p !== 'object' || Array.isArray(p) || !p.chain || !Number.isInteger(p.chain.seq)) {
        invalidReason = 'invalid_schema';
      } else {
        const expectedFname = `seq-${String(p.chain.seq).padStart(6, '0')}.json`;
        if (fname !== expectedFname) {
          invalidReason = 'seq_filename_mismatch';
        } else {
          const vp = verifySinglePacket(p, localPub);
          if (!vp.ok) invalidReason = vp.code || 'invalid_signature';
          else if (!p.audience || p.audience.grove !== ws.id) invalidReason = 'wrong_workspace';
          else presentValid.push(p);
        }
      }
    }
    if (invalidReason) {
      let fileHash = '';
      try { fileHash = 'sha256:' + sha256(fs.readFileSync(fPath)).toString('hex'); } catch {}
      ensureQuarantineDir();
      const safeName = fname.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 80);
      const qName = `${safeTs}-${crypto.randomBytes(3).toString('hex')}-${safeName}`;
      const qPath = path.join(qDir, qName);
      try { fs.renameSync(fPath, qPath); }
      catch (err) {
        throw Object.assign(new Error(`Failed to move invalid receipt entry to quarantine (copy+unlink across devices is forbidden): ${err.message}`), { status: 409, code: 'E_UNSAFE_RECEIPT_PATH', memberId: localKey.memberId });
      }
      quarantinedFiles.push({ file: fname, quarantinedAs: qName, sha256: fileHash, reason: invalidReason });
    }
  }
  presentValid.sort((a, b) => a.chain.seq - b.chain.seq);
  const lastValid = presentValid.length ? presentValid[presentValid.length - 1] : null;
  const maxSeq = Math.max(lastValid ? lastValid.chain.seq : -1, prevTip ? prevTip.seq : -1);
  const presentSeqSet = new Set(presentValid.map(p => p.chain.seq));
  const missingSeqs = [];
  for (let i = 0; i <= maxSeq; i++) {
    if (!presentSeqSet.has(i)) missingSeqs.push(i);
  }
  const acknowledgedBrokenSeqs = [];
  let prevExpSeq = 0;
  let prevExpId = null;
  for (const p of presentValid) {
    const broken = p.kind === 'receipt_gap_recovery'
      ? (p.chain.prev !== prevExpId || p.chain.seq < prevExpSeq)
      : (p.chain.seq !== prevExpSeq || p.chain.prev !== prevExpId);
    if (broken) {
      acknowledgedBrokenSeqs.push({ seq: p.chain.seq, id: p.id });
    }
    prevExpSeq = p.chain.seq + 1;
    prevExpId = p.id;
  }
  const nextSeq = maxSeq + 1;
  const prev = lastValid ? lastValid.id : null;

  const unsigned = {
    gp: 'grove-packet.v1',
    kind: 'receipt_gap_recovery',
    issuer: { key: localPub },
    audience: { grove: ws.id, ring: ws.ring ?? 1, epoch: ws.epoch || 'e0' },
    issued_at: ts,
    chain: { seq: nextSeq, prev },
    body: {
      event: 'receipt_gap_recovery',
      question: `[RECEIPT GAP RECOVERY] ${cleanReason}`.slice(0, 400),
      chosen: 'recover',
      reason: cleanReason,
      expectedTipSeq: prevTip ? prevTip.seq : null,
      expectedTipId: prevTip ? prevTip.id : null,
      expectedCount: prevTip ? prevTip.count : 0,
      foundCount: presentValid.length,
      missingSeqs,
      quarantinedFiles,
      acknowledgedHeadSeq: lastValid ? lastValid.chain.seq : null,
      acknowledgedHeadId: lastValid ? lastValid.id : null,
      acknowledgedBrokenSeqs,
      recovered_at: ts
    },
    provenance: {
      authored_by: 'human',
      gate: { outcome: 'approve', consent: 'per_item' },
      ai_assist: { mode: 'none', role: 'none' }
    }
  };
  const idDigest = sha256(Buffer.from(jcs(unsigned), 'utf8'));
  const id = 'gp1:sha256:' + idDigest.toString('hex');
  const sigInput = Buffer.concat([Buffer.from('grove-packet.v1/sig\n', 'utf8'), idDigest]);
  const privKey = crypto.createPrivateKey(localKey.privPem);
  const pubKey = crypto.createPublicKey(localKey.pubPem);
  const sigBytes = crypto.sign(null, sigInput, privKey);
  if (!crypto.verify(null, sigInput, pubKey, sigBytes)) throw new Error('Ed25519 self-verification failed');

  const packet = { ...unsigned, id, sig: { alg: 'Ed25519', value: b64u(sigBytes) } };
  const sharedRecord = { packet, memberId: localKey.memberId };
  assertSafeMemberReceiptPaths(store.dataDir, localKey.memberId, { checkQuarantine: true });
  store.writeMemberReceipt(localKey.memberId, nextSeq, sharedRecord);
  if (pins && typeof store.saveTrustPins === 'function') {
    pins.receiptTips[localKey.memberId] = { seq: nextSeq, id, count: presentValid.length + 1 };
    if (!Array.isArray(pins.gapRecords)) pins.gapRecords = [];
    pins.gapRecords.push({
      type: 'receipt_gap_recovery',
      memberId: localKey.memberId,
      seq: nextSeq,
      id,
      expectedTipSeq: prevTip ? prevTip.seq : null,
      expectedTipId: prevTip ? prevTip.id : null,
      missingSeqs,
      quarantinedFiles,
      foundCount: presentValid.length,
      reason: cleanReason,
      at: ts
    });
    store.saveTrustPins(pins);
  }
  return sharedRecord;
}

export function verifySinglePacket(packet, enrolledPubKey) {
  if (!packet || typeof packet !== 'object' || Array.isArray(packet) || packet.gp !== 'grove-packet.v1') {
    return { ok: false, code: 'E_SCHEMA' };
  }
  if (!enrolledPubKey || !packet.issuer || packet.issuer.key !== enrolledPubKey) {
    return { ok: false, code: 'E_KEY_UNENROLLED' };
  }
  if (typeof packet.id !== 'string') return { ok: false, code: 'E_ID' };
  const unsigned = { ...packet };
  delete unsigned.id;
  delete unsigned.sig;
  let idDigest;
  try { idDigest = sha256(Buffer.from(jcs(unsigned), 'utf8')); }
  catch { return { ok: false, code: 'E_SCHEMA' }; }
  const expectedId = 'gp1:sha256:' + idDigest.toString('hex');
  if (packet.id !== expectedId) return { ok: false, code: 'E_ID' };
  if (!packet.sig || packet.sig.alg !== 'Ed25519' || typeof packet.sig.value !== 'string') {
    return { ok: false, code: 'E_SIG_ALG' };
  }
  try {
    const rawPub = Buffer.from(enrolledPubKey.slice('ed25519:'.length), 'base64url');
    const pubKey = crypto.createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, rawPub]), format: 'der', type: 'spki' });
    const sigInput = Buffer.concat([Buffer.from('grove-packet.v1/sig\n', 'utf8'), idDigest]);
    const sigBytes = Buffer.from(packet.sig.value, 'base64url');
    if (sigBytes.length !== 64) return { ok: false, code: 'E_SIG' };
    return crypto.verify(null, sigInput, pubKey, sigBytes) ? { ok: true, code: 'OK' } : { ok: false, code: 'E_SIG' };
  } catch {
    return { ok: false, code: 'E_SIG' };
  }
}

function verifySignedRoster(roster, founderPubKey, expectedWorkspaceId = null) {
  if (!roster || typeof roster !== 'object' || roster.gp !== 'grove-roster.v1' || !founderPubKey) return null;
  if (!roster.issuer || roster.issuer.key !== founderPubKey) return null;
  if (expectedWorkspaceId && roster.workspaceId !== expectedWorkspaceId) return null;
  if (!roster.sig || roster.sig.alg !== 'Ed25519' || typeof roster.sig.value !== 'string') return null;
  try {
    const unsigned = { ...roster };
    delete unsigned.id;
    delete unsigned.sig;
    const digest = sha256(Buffer.from(jcs(unsigned), 'utf8'));
    if (roster.id !== 'gr1:sha256:' + digest.toString('hex')) return null;
    const rawPub = Buffer.from(founderPubKey.slice('ed25519:'.length), 'base64url');
    const pubKey = crypto.createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, rawPub]), format: 'der', type: 'spki' });
    const sigInput = Buffer.concat([Buffer.from('grove-roster.v1/sig\n', 'utf8'), digest]);
    const sigBytes = Buffer.from(roster.sig.value, 'base64url');
    if (sigBytes.length !== 64 || !crypto.verify(null, sigInput, pubKey, sigBytes)) return null;
    const map = new Map();
    const membersArray = [];
    for (const m of roster.members || []) {
      if (m && typeof m.id === 'string' && /^[a-zA-Z0-9_-]{1,80}$/.test(m.id) && typeof m.pubKey === 'string' && m.pubKey) {
        const entry = {
          id: m.id,
          name: String(m.name || m.id).slice(0, 80),
          role: m.id === roster.issuer.memberId ? 'founder' : (m.role === 'founder' ? 'member' : (VALID_ROLES.has(m.role) ? m.role : 'member')),
          pubKey: m.pubKey,
          allowedSources: Array.isArray(m.allowedSources) ? m.allowedSources.map(String) : []
        };
        map.set(m.id, entry);
        membersArray.push(entry);
      }
    }
    membersArray.sort((a, b) => String(a.id).localeCompare(String(b.id)));
    const version = (Number.isInteger(roster.version) && roster.version >= 1) ? roster.version : 0;
    return { version, members: map, membersArray };
  } catch {
    return null;
  }
}

const IGNORED_SYSTEM_MEMBER_DIR_RE = /^(@eadir|#recycle|\.snapshot|\$recycle\.bin|system volume information|lost\+found|\.trashes?|\.spotlight-v100|\.fseventsd|\.temporaryitems)$/i;

export function verifyAllMemberReceipts(store) {
  const ws = typeof store.getWorkspace === 'function' ? store.getWorkspace() : null;
  const members = store.listMembers();
  const pins = typeof store.getTrustPins === 'function'
    ? store.getTrustPins()
    : { workspaceId: null, founderMemberId: null, founderPubKey: null, rosterVersion: 0, members: {}, approvedMembers: {}, pendingMembers: {}, receiptTips: {}, gapRecords: [] };
  const expectedWsId = pins.workspaceId || (ws && ws.id) || null;
  const alerts = [];
  const gaps = [];

  const legacyNotice = pins.legacyPinNotice || null;
  const legacyMismatch = Boolean(legacyNotice);
  const founderMismatch = !legacyMismatch && Boolean(
    (pins.founderMemberId && (!ws || ws.founderMemberId !== pins.founderMemberId))
    || (pins.founderPubKey && ws && ws.founderPubKey && ws.founderPubKey !== pins.founderPubKey)
    || (pins.workspaceId && (!ws || ws.id !== pins.workspaceId))
  );
  if (legacyMismatch) {
    alerts.push({
      code: 'E_LEGACY_PIN_MISMATCH',
      ...legacyNotice,
      message: `Old trust-pins.json was pinned to founder "${legacyNotice.oldFounderName}" (${legacyNotice.oldFounderMemberId || 'unknown'}, workspace ${legacyNotice.oldWorkspaceId || 'unknown'}), which does not match current founder "${legacyNotice.newFounderName}" (${legacyNotice.newFounderMemberId || 'unknown'}, workspace ${legacyNotice.newWorkspaceId || 'unknown'}). Confirm reset before trusting this workspace.`
    });
  } else if (founderMismatch) {
    const resetInfo = typeof store.getWorkspaceResetInfo === 'function' ? store.getWorkspaceResetInfo() : null;
    alerts.push({
      code: 'E_FOUNDER_MISMATCH',
      ...(resetInfo ? {
        oldWorkspaceId: resetInfo.oldWorkspaceId,
        oldFounderMemberId: resetInfo.oldFounderMemberId,
        oldFounderPubKey: resetInfo.oldFounderPubKey,
        oldFounderName: resetInfo.oldFounderName,
        newWorkspaceId: resetInfo.newWorkspaceId,
        newFounderMemberId: resetInfo.newFounderMemberId,
        newFounderPubKey: resetInfo.newFounderPubKey,
        newFounderName: resetInfo.newFounderName,
        confirmationPhrase: resetInfo.confirmationPhrase
      } : {}),
      message: 'Workspace founder or workspace ID does not match local trust pin (possible shared-folder wipe or takeover).'
    });
  }

  const rosterRaw = typeof store.getSignedRoster === 'function' ? store.getSignedRoster() : null;
  const rosterRes = (!legacyMismatch && !founderMismatch && pins.founderPubKey)
    ? verifySignedRoster(rosterRaw, pins.founderPubKey, expectedWsId)
    : null;
  let rosterUnversioned = false;
  let rosterReplayed = false;
  let roster = null;
  if (!legacyMismatch && !founderMismatch && pins.founderPubKey) {
    if (!rosterRes) {
      alerts.push({
        code: 'E_ROSTER_INVALID',
        message: 'Founder-signed members/roster.json is missing, corrupted, or not signed by the pinned founder key.'
      });
    } else if (rosterRes.version < 1) {
      rosterUnversioned = true;
      alerts.push({
        code: 'E_ROSTER_UNVERSIONED',
        message: 'Founder-signed members/roster.json has no version number (legacy v0.5.4 format) — founder must upgrade first to publish a versioned roster.'
      });
    } else if ((pins.rosterVersion || 0) > 0 && rosterRes.version < pins.rosterVersion) {
      rosterReplayed = true;
      alerts.push({
        code: 'E_ROSTER_REPLAY',
        message: `Signed roster version ${rosterRes.version} is older than last verified version ${pins.rosterVersion} (possible roster replay attack).`
      });
    } else {
      roster = rosterRes.members;
    }
  }

  const memberById = new Map(members.map(m => [m.id, m]));
  const allMemberIds = new Set(memberById.keys());
  try {
    const membersDir = path.join(store.dataDir, 'members');
    for (const ent of fs.readdirSync(membersDir, { withFileTypes: true })) {
      if (!ent.isDirectory()) continue;
      if (IGNORED_SYSTEM_MEMBER_DIR_RE.test(ent.name)) {
        const sysDir = path.join(membersDir, ent.name);
        const hasProf = fs.existsSync(path.join(sysDir, 'profile.json'));
        let hasReceipts = false;
        try {
          hasReceipts = fs.readdirSync(path.join(sysDir, 'receipts')).some(f => f.endsWith('.json'));
        } catch {}
        if (!hasProf && !hasReceipts) continue;
        alerts.push({ code: 'E_PROFILE_INVALID', memberId: String(ent.name).slice(0, 80), message: `Unexpected profile or receipt files inside system folder members/${ent.name}` });
        continue;
      }
      if (!/^[a-zA-Z0-9_-]{1,80}$/.test(ent.name)) {
        alerts.push({ code: 'E_PROFILE_INVALID', memberId: String(ent.name).slice(0, 80), message: `Invalid member directory name: ${ent.name}` });
        continue;
      }
      const pFile = path.join(membersDir, ent.name, 'profile.json');
      if (fs.existsSync(pFile)) {
        let rawProf = null;
        try { rawProf = JSON.parse(fs.readFileSync(pFile, 'utf8')); } catch { rawProf = null; }
        if (!rawProf || typeof rawProf !== 'object' || typeof rawProf.id !== 'string' || !/^[a-zA-Z0-9_-]{1,80}$/.test(rawProf.id) || rawProf.id !== ent.name) {
          alerts.push({ code: 'E_PROFILE_INVALID', memberId: ent.name, message: `Malformed or mismatched profile.json in members/${ent.name}` });
          continue;
        }
      }
      allMemberIds.add(ent.name);
    }
  } catch {}
  if (pins.receiptTips) {
    for (const mid of Object.keys(pins.receiptTips)) {
      if (/^[a-zA-Z0-9_-]{1,80}$/.test(mid)) allMemberIds.add(mid);
    }
  }

  const results = [];
  let validCount = 0, badCount = 0;
  let pinsDirty = false;
  if (!pins.receiptTips || typeof pins.receiptTips !== 'object') pins.receiptTips = {};
  if (!pins.members || typeof pins.members !== 'object') pins.members = {};

  // Accept newer founder-signed roster keys on rotation (prevents false E_KEY_MISMATCH on pinned members).
  if (!legacyMismatch && !founderMismatch && !rosterUnversioned && rosterRes && roster && rosterRes.version > (pins.rosterVersion || 0)) {
    pins.rosterVersion = rosterRes.version;
    for (const mid of Object.keys(pins.members)) {
      if (!roster.has(mid)) delete pins.members[mid];
    }
    for (const [mid, entry] of roster.entries()) {
      pins.members[mid] = entry.pubKey;
    }
    pinsDirty = true;
  }

  for (const memberId of [...allMemberIds].sort()) {
    const m = memberById.get(memberId) || null;
    let safePaths;
    try {
      safePaths = assertSafeMemberReceiptPaths(store.dataDir, memberId, { checkQuarantine: false });
    } catch (err) {
      alerts.push({ code: 'E_UNSAFE_RECEIPT_PATH', memberId, message: err.message });
      continue;
    }
    const junkFiles = [];
    const rDirCheck = safePaths.receiptsDir;
    try {
      for (const fname of fs.readdirSync(rDirCheck).sort()) {
        if (!/^seq-\d+\.json$/.test(fname)) continue;
        let st;
        try { st = fs.lstatSync(path.join(rDirCheck, fname)); } catch { junkFiles.push(fname); continue; }
        if (st.isSymbolicLink() || st.isDirectory() || !st.isFile()) {
          junkFiles.push(fname);
        }
      }
    } catch {}
    const pkts = store.listMemberReceipts(memberId);
    const pinnedKey = (pins.members && pins.members[memberId]) || null;
    const rosterEntry = roster ? (roster.get(memberId) || null) : null;

    const verifiedName = rosterEntry ? rosterEntry.name : memberId;
    const verifiedRole = rosterEntry ? rosterEntry.role : 'unapproved';
    const trustedKey = rosterEntry ? rosterEntry.pubKey : null;
    const keyTampered = Boolean(
      rosterEntry && (
        (pinnedKey && rosterEntry.pubKey !== pinnedKey)
        || (m && m.pubKey && m.pubKey !== rosterEntry.pubKey)
      )
    );
    // Pre-scan verified receipt_gap_recovery packets so middle-receipt deletions stay acknowledged and permanently visible.
    const ackBroken = new Map();
    if (!legacyMismatch && !founderMismatch && !rosterUnversioned && !rosterReplayed && rosterEntry && !keyTampered) {
      for (const item of pkts) {
        const p = item && item.record && item.record.packet;
        if (!p || typeof p !== 'object' || Array.isArray(p) || p.kind !== 'receipt_gap_recovery') continue;
        if (!verifySinglePacket(p, trustedKey).ok || !p.audience || p.audience.grove !== expectedWsId) continue;
        if (!p.chain || !Number.isInteger(p.chain.seq)) continue;
        if (p.body && Array.isArray(p.body.acknowledgedBrokenSeqs)) {
          for (const ab of p.body.acknowledgedBrokenSeqs) {
            if (ab && Number.isInteger(ab.seq) && typeof ab.id === 'string') {
              const prevAb = ackBroken.get(ab.seq);
              if (!prevAb || p.chain.seq > prevAb.recoverySeq) {
                ackBroken.set(ab.seq, { id: ab.id, recoverySeq: p.chain.seq });
              }
            }
          }
        }
      }
    }
    let expectedSeq = 0;
    let expectedPrev = null;
    const validIdsBySeq = new Map();
    const memberGaps = [];
    let memberValidCount = 0;
    let lastValidSeq = -1;
    let lastValidId = null;

    for (const item of pkts) {
      const p = (item && item.record && item.record.packet && typeof item.record.packet === 'object' && !Array.isArray(item.record.packet))
        ? item.record.packet
        : null;
      let ok = false;
      let code = 'E_KEY_UNENROLLED';
      const isGapRecovery = Boolean(p && p.kind === 'receipt_gap_recovery');
      if (!p) {
        code = 'E_SCHEMA';
      } else if (legacyMismatch) {
        code = 'E_LEGACY_PIN_MISMATCH';
      } else if (founderMismatch) {
        code = 'E_FOUNDER_MISMATCH';
      } else if (rosterUnversioned) {
        code = 'E_ROSTER_UNVERSIONED';
      } else if (rosterReplayed) {
        code = 'E_ROSTER_REPLAY';
      } else if (!roster) {
        code = 'E_ROSTER_INVALID';
      } else if (!rosterEntry) {
        code = 'E_KEY_UNENROLLED';
      } else if (keyTampered) {
        code = 'E_KEY_MISMATCH';
      } else {
        const v = verifySinglePacket(p, trustedKey);
        ok = v.ok; code = v.code;
        if (ok && item.file !== `seq-${String(p.chain.seq).padStart(6, '0')}.json`) { ok = false; code = 'E_SCHEMA'; }
        if (ok && expectedWsId && (!p.audience || p.audience.grove !== expectedWsId)) { ok = false; code = 'E_WORKSPACE'; }
        if (ok) {
          const hasValidChain = p.chain && typeof p.chain.seq === 'number' && Number.isInteger(p.chain.seq);
          if (!hasValidChain) {
            ok = false; code = 'E_CHAIN';
          } else if (isGapRecovery) {
            const ab = ackBroken.get(p.chain.seq);
            const okAckRec = p.chain.seq >= expectedSeq && ab && ab.id === p.id && p.chain.seq < ab.recoverySeq;
            if (!okAckRec && (p.chain.seq < expectedSeq || p.chain.prev !== expectedPrev)) { ok = false; code = 'E_CHAIN'; }
          } else {
            const ab = ackBroken.get(p.chain.seq);
            const okMidGap = p.chain.seq > expectedSeq && ab && ab.id === p.id && p.chain.seq < ab.recoverySeq;
            if (!okMidGap && (p.chain.seq !== expectedSeq || p.chain.prev !== expectedPrev)) { ok = false; code = 'E_CHAIN'; }
          }
        }
      }
      if (ok) {
        validCount++; memberValidCount++;
        const actualSeq = p.chain.seq;
        validIdsBySeq.set(actualSeq, p.id);
        lastValidSeq = actualSeq; lastValidId = p.id;
        expectedSeq = actualSeq + 1; expectedPrev = p.id;
        if (isGapRecovery) {
          const gapInfo = {
            memberId,
            memberName: verifiedName,
            seq: actualSeq,
            id: p.id,
            expectedTipSeq: p.body && typeof p.body.expectedTipSeq === 'number' ? p.body.expectedTipSeq : null,
            expectedTipId: p.body && typeof p.body.expectedTipId === 'string' ? p.body.expectedTipId : null,
            acknowledgedHeadSeq: p.body && typeof p.body.acknowledgedHeadSeq === 'number' ? p.body.acknowledgedHeadSeq : null,
            acknowledgedHeadId: p.body && typeof p.body.acknowledgedHeadId === 'string' ? p.body.acknowledgedHeadId : null,
            missingSeqs: p.body && Array.isArray(p.body.missingSeqs) ? p.body.missingSeqs.filter(n => Number.isInteger(n)) : [],
            quarantinedFiles: p.body && Array.isArray(p.body.quarantinedFiles) ? p.body.quarantinedFiles : [],
            foundCount: p.body && typeof p.body.foundCount === 'number' ? p.body.foundCount : null,
            reason: (p.body && p.body.reason) ? String(p.body.reason) : '',
            at: p.issued_at || ''
          };
          memberGaps.push(gapInfo);
          gaps.push(gapInfo);
        }
      } else {
        badCount++;
        if (!legacyMismatch && !founderMismatch && !rosterUnversioned && !rosterReplayed && roster) {
          if (['E_SCHEMA', 'E_ID', 'E_SIG', 'E_SIG_ALG', 'E_WORKSPACE', 'E_CHAIN'].includes(code) || (code === 'E_KEY_UNENROLLED' && Boolean(rosterEntry))) {
            junkFiles.push(item.file);
          }
        }
      }
      results.push({
        memberId,
        memberName: verifiedName,
        role: verifiedRole,
        kind: p && typeof p.kind === 'string' ? p.kind : 'unknown',
        file: item.file,
        id: p && typeof p.id === 'string' ? p.id : '',
        seq: p && p.chain && typeof p.chain.seq === 'number' ? p.chain.seq : null,
        question: p && p.body && typeof p.body.question === 'string' ? p.body.question : '',
        chosen: p && p.body && typeof p.body.chosen === 'string' ? p.body.chosen : '',
        issued_at: p && typeof p.issued_at === 'string' ? p.issued_at : '',
        ok,
        code
      });
    }

    const tip = pins.receiptTips[memberId];
    if (junkFiles.length > 0) {
      const uniqJunk = [...new Set(junkFiles)];
      alerts.push({
        code: 'E_RECEIPT_JUNK',
        memberId,
        files: uniqJunk,
        message: `Invalid, junk, or unexpected entry found in receipts/ for ${verifiedName}: ${uniqJunk.join(', ')}. Run owner recovery to quarantine it.`
      });
    }
    let gapAcknowledgesTip = false;
    if (tip && tip.count > 0) {
      const tipIdMatches = validIdsBySeq.get(tip.seq) === tip.id;
      if (!tipIdMatches || memberValidCount < tip.count) {
        gapAcknowledgesTip = memberGaps.some(g =>
          (g.expectedTipSeq !== null && (
            g.expectedTipSeq > tip.seq
            || (g.expectedTipSeq === tip.seq && g.expectedTipId === tip.id)
          ))
          || (g.acknowledgedHeadSeq !== null && g.acknowledgedHeadSeq >= tip.seq && (
            g.acknowledgedHeadSeq > tip.seq || g.acknowledgedHeadId === tip.id
          ))
          || (g.seq > tip.seq && Array.isArray(g.missingSeqs) && g.missingSeqs.length > 0 && validIdsBySeq.get(tip.seq) === tip.id)
        );
        if (!gapAcknowledgesTip) {
          alerts.push({
            code: 'E_RECEIPT_MISSING',
            memberId,
            expectedCount: tip.count,
            foundValidCount: memberValidCount,
            expectedTipSeq: tip.seq,
            expectedTipId: tip.id,
            message: `Missing or altered receipt(s) for ${verifiedName} (expected tip seq ${tip.seq}, found ${memberValidCount} valid).`
          });
        }
      }
    }
    if (!legacyMismatch && !founderMismatch && !rosterUnversioned && !rosterReplayed && rosterEntry && memberValidCount > 0 && (!tip || lastValidSeq > tip.seq)) {
      if (tip && !validIdsBySeq.has(tip.seq) && !gapAcknowledgesTip) {
        // Do not overwrite unacknowledged missing tip!
      } else {
        pins.receiptTips[memberId] = { seq: lastValidSeq, id: lastValidId, count: memberValidCount };
        pinsDirty = true;
      }
    }
  }
  if (pinsDirty && typeof store.saveTrustPins === 'function') {
    store.saveTrustPins(pins);
  }
  const ok = badCount === 0 && alerts.length === 0;
  const pendingMembers = typeof store.listPendingMembers === 'function' ? store.listPendingMembers() : [];
  return { ok, total: results.length, valid: validCount, invalid: badCount, alerts, gaps, pendingMembers, receipts: results };
}

function hasExtendedOrDevicePrefix(p) {
  return /^[\\/]{2}[?.][\\/]/.test(String(p || ''));
}

function stripWinExtendedPrefix(p) {
  const s = String(p || '');
  if (process.platform !== 'win32') return s;
  if (/^\\\\\?\\UNC\\/i.test(s)) return '\\\\' + s.slice(8);
  if (/^\\\\\?\\/.test(s)) return s.slice(4);
  return s;
}

function canonicalPath(p) {
  const rp = typeof fs.realpathSync.native === 'function' ? fs.realpathSync.native : fs.realpathSync;
  return stripWinExtendedPrefix(rp(p));
}

function isLoopbackAdminShareUnc(p) {
  return /^[\\/]{2}(?:localhost|127\.0\.0\.1|\[::1\])[\\/][a-z]\$(?:[\\/]|$)/i.test(String(p || ''));
}

function sameFileIdentity(pathA, pathB) {
  try {
    const a = fs.statSync(pathA, { bigint: true });
    const b = fs.statSync(pathB, { bigint: true });
    if (a.ino > 0n && b.ino > 0n) return a.dev === b.dev && a.ino === b.ino;
  } catch {
    return false;
  }
  return normFsPath(pathA) === normFsPath(pathB);
}

function listAncestorPaths(startPath) {
  const out = [];
  let cur = path.resolve(stripWinExtendedPrefix(String(startPath || '')));
  for (let i = 0; i < 64; i++) {
    out.push(cur);
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return out;
}

function hasUnsafeRelPathChars(relPath) {
  const s = String(relPath || '');
  if (!s) return false;
  if (hasExtendedOrDevicePrefix(s)) return true;
  if (/[\x00-\x1f]/.test(s)) return true;
  if (/^[\\/]/.test(s)) return true;
  if (path.isAbsolute(s)) return true;
  if (process.platform === 'win32') {
    if (s.includes(':')) return true;
    const parts = s.replace(/\\/g, '/').split('/').filter(Boolean);
    if (parts.some(seg => seg !== '.' && seg !== '..' && /[.\s]$/.test(seg))) return true;
  }
  return false;
}

function normFsPath(p) {
  const r = path.resolve(stripWinExtendedPrefix(p));
  return (process.platform === 'win32' || process.platform === 'darwin') ? r.toLowerCase() : r;
}

function isPathInsideDir(targetPath, dirPath) {
  const t = normFsPath(targetPath);
  const d = normFsPath(dirPath);
  const prefix = d.endsWith(path.sep) ? d : d + path.sep;
  return t === d || t.startsWith(prefix);
}

function hasHiddenOrTempSegment(relPath) {
  const parts = String(relPath || '').replace(/\\/g, '/').split('/').filter(Boolean);
  return parts.some(seg => (seg.startsWith('.') && seg !== '.' && seg !== '..') || seg.startsWith('~$'));
}

function validateConnectorRoot(rawPath, opts = {}) {
  const rawClean = String(rawPath || '').trim();
  if (hasExtendedOrDevicePrefix(rawClean) || isLoopbackAdminShareUnc(rawClean)) {
    throw Object.assign(new Error('Refusing to grant a Windows extended-length, device, or loopback admin-share path'), { status: 403 });
  }
  const clean = (rawClean.startsWith('~/') || rawClean.startsWith('~\\'))
    ? path.join(os.homedir(), rawClean.slice(2))
    : rawClean;
  if (!clean) throw Object.assign(new Error('Folder path is required'), { status: 400 });
  if (hasExtendedOrDevicePrefix(clean) || isLoopbackAdminShareUnc(clean)) {
    throw Object.assign(new Error('Refusing to grant a Windows extended-length, device, or loopback admin-share path'), { status: 403 });
  }
  let real;
  try { real = canonicalPath(clean); } catch { throw Object.assign(new Error(`Folder does not exist: ${clean}`), { status: 400 }); }
  if (!fs.statSync(real).isDirectory()) throw Object.assign(new Error(`Path is not a directory: ${clean}`), { status: 400 });
  if (path.dirname(real) === real) {
    throw Object.assign(new Error('Refusing to grant a filesystem root directory'), { status: 403 });
  }
  // Refuse home directory AND any parent of home (by path AND device+inode identity to block bind mounts/aliases)
  try {
    const homeReal = canonicalPath(os.homedir());
    if (isPathInsideDir(homeReal, real)) {
      throw Object.assign(new Error('Refusing to grant your home directory or a parent of it; grant a specific project subfolder instead'), { status: 403 });
    }
    for (const anc of listAncestorPaths(homeReal)) {
      if (sameFileIdentity(real, anc)) {
        throw Object.assign(new Error('Refusing to grant your home directory or a parent of it (alias matched by file identity)'), { status: 403 });
      }
    }
  } catch (e) { if (e && e.status === 403) throw e; }
  // Refuse machine-local secrets folder (and any ancestor/descendant/bind-mount alias by device+inode identity)
  const localDirs = new Set();
  if (opts.localDir) localDirs.add(opts.localDir);
  try { localDirs.add(resolveDefaultDirs().localDir); } catch {}
  for (const ld of localDirs) {
    let locReal = path.resolve(stripWinExtendedPrefix(ld));
    try { locReal = canonicalPath(ld); } catch { continue; }
    if (isPathInsideDir(locReal, real) || isPathInsideDir(real, locReal)) {
      throw Object.assign(new Error('Refusing to grant a folder containing or inside machine-local secrets'), { status: 403 });
    }
    for (const rAnc of listAncestorPaths(real)) {
      if (sameFileIdentity(rAnc, locReal)) {
        throw Object.assign(new Error('Refusing to grant a folder inside machine-local secrets (alias matched)'), { status: 403 });
      }
    }
    for (const lAnc of listAncestorPaths(locReal)) {
      if (sameFileIdentity(real, lAnc)) {
        throw Object.assign(new Error('Refusing to grant a folder containing machine-local secrets (alias matched)'), { status: 403 });
      }
    }
  }
  let dataDirReal = null;
  if (opts.dataDir) {
    dataDirReal = path.resolve(stripWinExtendedPrefix(opts.dataDir));
    try { dataDirReal = canonicalPath(opts.dataDir); } catch {}
  }
  const pubSnapsDir = dataDirReal ? path.join(dataDirReal, 'public-snapshots') : null;
  const inPubSnaps = Boolean(pubSnapsDir && isPathInsideDir(real, pubSnapsDir) && !hasHiddenOrTempSegment(path.relative(pubSnapsDir, real)));
  const relParts = real.replace(/\\/g, '/').split('/').filter(Boolean);
  if (!inPubSnaps && relParts.some(seg => seg.startsWith('.'))) {
    throw Object.assign(new Error('Refusing to grant a hidden or sensitive dot-directory'), { status: 403 });
  }
  return real;
}

/* ===================== Read-Only Shared Sources (Realpath Jail + Per-Member Access) ===================== */
export function isCloudPlaceholderStat(st, filePath = '', platform = process.platform) {
  if (!st || platform !== 'darwin') return false;
  if (filePath && classifyConnectorPath(filePath) !== 'cloud-sync') return false;
  return Number(st.size) > 0 && typeof st.blocks === 'number' && st.blocks === 0;
}

export function classifyConnectorPath(rawPath) {
  const s = String(rawPath || '').trim();
  const norm = s.replace(/\\/g, '/');
  if (/^\/Volumes\//i.test(norm) || /^\/\/[^/]+\/[^/]+/.test(norm) || /^\/(?:mnt|media)\//i.test(norm)) {
    return 'smb-volume';
  }
  if (/\/(?:CloudStorage|OneDrive[^/]*|SharePoint[^/]*|GoogleDrive[^/]*|Dropbox|Mobile Documents)\b/i.test(norm)) {
    return 'cloud-sync';
  }
  return 'local';
}

export function inspectConnectorStatus(connectors, opts = {}) {
  const registry = (opts && opts.registry) || DEFAULT_CONNECTOR_REGISTRY;
  return registry.inspectStatus(connectors, opts);
}

export function revokeSourceFolder(store, sourceId) {
  const id = String(sourceId || '').trim();
  if (!id) throw Object.assign(new Error('Source ID is required'), { status: 400 });
  const list = store.getConnectors();
  const next = list.filter(c => c.id !== id);
  if (next.length === list.length) {
    throw Object.assign(new Error(`Source not found: ${id}`), { status: 404 });
  }
  store.saveConnectors(next);
  return { removedId: id, connectors: next };
}

export function grantSourceFolder(store, rawPath, label = '') {
  return grantConnector(store, { kind: 'local-folder', path: rawPath, label }, DEFAULT_CONNECTOR_REGISTRY);
}

export function grantSnapshotBundle(store, rawPath, label = '') {
  return grantConnector(store, { kind: 'snapshot-bundle', path: rawPath, label }, DEFAULT_CONNECTOR_REGISTRY);
}

export function allowedConnectorsForMember(store, memberId) {
  const all = store.getConnectors();
  let allowedSources = null;
  if (typeof store.getSignedRoster === 'function' && typeof store.getTrustPins === 'function') {
    const pins = store.getTrustPins();
    const ws = typeof store.getWorkspace === 'function' ? store.getWorkspace() : null;
    if (pins.founderPubKey) {
      if (pins.legacyPinNotice) return [];
      const rr = verifySignedRoster(store.getSignedRoster(), pins.founderPubKey, pins.workspaceId || (ws && ws.id) || null);
      if (!rr || rr.version < 1 || rr.version < (pins.rosterVersion || 0) || !rr.members.has(memberId)) {
        return [];
      }
      allowedSources = rr.members.get(memberId).allowedSources;
    }
  }
  if (!allowedSources) {
    const me = store.listMembers().find(m => m.id === memberId);
    if (!me || !Array.isArray(me.allowedSources)) return [];
    allowedSources = me.allowedSources;
  }
  if (allowedSources.includes('*')) return all;
  return all.filter(c => allowedSources.includes(c.id));
}

export function listAllowedFiles(connectors, query = '', opts = {}) {
  const registry = (opts && opts.registry) || DEFAULT_CONNECTOR_REGISTRY;
  return registry.listItems(connectors, query, opts);
}

export function readAllowedFile(connectors, sourceId, relPath, opts = {}) {
  const registry = (opts && opts.registry) || DEFAULT_CONNECTOR_REGISTRY;
  return registry.readItem(connectors, sourceId, relPath, opts);
}

export function readGrantedFilesSafe(connectors, opts = {}) {
  const maxFiles = Math.max(1, Number(opts.maxFiles) || 2000);
  const maxTotalBytes = Math.max(1024, Number(opts.maxTotalBytes) || (120 * 1024 * 1024));
  const maxDepth = Math.max(1, Number(opts.maxDepth) || 10);
  const registry = (opts && opts.registry) || DEFAULT_CONNECTOR_REGISTRY;
  const list = Array.isArray(connectors) ? connectors : [];
  const loaded = [];
  const skipped = [];
  if (!list.length) return { files: loaded, skipped };
  const multiSource = list.length > 1;
  const listed = [];
  for (const conn of list) {
    if (!conn || !conn.id) continue;
    try {
      const items = listAllowedFiles([conn], '', { maxFilesPerSource: maxFiles, maxDepth, registry, localDir: opts.localDir, dataDir: opts.dataDir })
        .filter(f => !['.png', '.jpg', '.jpeg', '.webp'].includes(f.ext));
      for (const it of items) listed.push(it);
    } catch (err) {
      if (err && err.code === 'E_CONNECTOR_HASH_MISMATCH') {
        skipped.push({
          name: sanitizeTerminalText(conn.label || conn.id, 80),
          ext: '.json',
          reason: 'connector-hash-mismatch',
          hint: sanitizeTerminalText(err.message, 200)
        });
      }
    }
  }
  let totalBytes = 0;
  let capNoted = false;
  for (const f of listed) {
    if (loaded.length >= maxFiles || totalBytes >= maxTotalBytes) {
      if (!capNoted) {
        capNoted = true;
        skipped.push({ name: f.sourceLabel || 'granted-sources', ext: '', reason: 'folder-budget-cap' });
      }
      break;
    }
    try {
      const r = readAllowedFile(list, f.sourceId, f.rel, { registry, localDir: opts.localDir, dataDir: opts.dataDir });
      if (typeof r.text === 'string' || Array.isArray(r.sheets)) {
        const cleanRel = String(r.rel || f.rel || r.name).replace(/\\/g, '/');
        const scopedRel = multiSource ? `${f.sourceId}/${cleanRel}` : cleanRel;
        totalBytes += Number(r.size || 0);
        loaded.push({ ...r, rel: scopedRel });
      }
    } catch (err) {
      const reason = err && err.code === 'E_CONNECTOR_HASH_MISMATCH'
        ? 'connector-hash-mismatch'
        : (err && err.code === 'E_CLOUD_PLACEHOLDER'
          ? 'cloud-placeholder'
          : (err && err.status === 413 ? 'over-5mb' : (err && err.status === 403 ? 'sensitive-key' : 'unreadable')));
      skipped.push({
        name: f.rel || f.name,
        ext: f.ext,
        reason,
        ...(reason === 'connector-hash-mismatch' ? { hint: sanitizeTerminalText(err.message, 200) } : {})
      });
    }
  }
  return { files: loaded, skipped };
}

/* ===================== Multi-Format Deconstruction Engine (Zero AI, Zero Deps) ===================== */

function flattenObject(obj, prefix = '', out = {}, depth = 0) {
  if (!obj || typeof obj !== 'object' || depth > 32) return out;
  for (const [k, v] of Object.entries(obj)) {
    const key = prefix ? `${prefix}.${k}` : k;
    if (v === null || v === undefined) {
      out[key] = '';
    } else if (Array.isArray(v)) {
      out[key] = v.every(x => x === null || typeof x !== 'object')
        ? v.join(', ')
        : JSON.stringify(v);
    } else if (typeof v === 'object') {
      if (depth >= 32) out[key] = JSON.stringify(v).slice(0, 200);
      else flattenObject(v, key, out, depth + 1);
    } else {
      out[key] = String(v);
    }
  }
  return out;
}

export function parseTsv(text) {
  const lines = String(text || '').replace(/^\uFEFF/, '').split(/\r?\n/).filter(l => l.trim() !== '');
  if (!lines.length) return { headers: [], records: [] };
  const headers = lines[0].split('\t').map(h => h.trim());
  const records = lines.slice(1).map((line, idx) => {
    const cols = line.split('\t').map(c => c.trim());
    const obj = {};
    headers.forEach((h, cIdx) => { obj[h] = cols[cIdx] ?? ''; });
    return Object.assign(obj, { __row: idx + 2 });
  });
  return { headers, records };
}

export function parseJsonRecords(text) {
  let parsed;
  try { parsed = JSON.parse(String(text || '').replace(/^\uFEFF/, '')); }
  catch { return { headers: [], records: [], structurePath: 'invalid-json' }; }

  let bestArr = null;
  let bestPath = '$';
  function visit(node, p, depth = 0) {
    if (depth > 32) return;
    if (Array.isArray(node)) {
      const objs = node.filter(x => x && typeof x === 'object' && !Array.isArray(x));
      if (objs.length && (!bestArr || objs.length > bestArr.length)) {
        bestArr = objs;
        bestPath = `${p}[]`;
      }
      return;
    }
    if (node && typeof node === 'object') {
      for (const [k, v] of Object.entries(node)) visit(v, p === '$' ? k : `${p}.${k}`, depth + 1);
    }
  }
  visit(parsed, '$', 0);

  const sourceList = bestArr || (parsed && typeof parsed === 'object' ? [parsed] : []);
  const headerSet = new Set();
  const records = sourceList.map((item, idx) => {
    const flat = flattenObject(item);
    for (const k of Object.keys(flat)) headerSet.add(k);
    return Object.assign(flat, { __row: idx + 1 });
  });
  return { headers: [...headerSet], records, structurePath: bestArr ? bestPath : 'root' };
}

export function parseJsonlRecords(text) {
  const lines = String(text || '').replace(/^\uFEFF/, '').split(/\r?\n/);
  const headerSet = new Set();
  const records = [];
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed) continue;
    try {
      const obj = JSON.parse(trimmed);
      if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
        const flat = flattenObject(obj);
        for (const k of Object.keys(flat)) headerSet.add(k);
        records.push(Object.assign(flat, { __row: i + 1 }));
      }
    } catch { /* skip malformed line */ }
  }
  return { headers: [...headerSet], records, structurePath: 'lines[]' };
}

function decodeXmlEntities(s) {
  return String(s || '')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&#39;|&#x27;|&apos;/gi, "'")
    .replace(/&quot;/gi, '"')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&amp;/gi, '&');
}

function stripHtmlTags(s) {
  return decodeXmlEntities(stripAngleTags(s, ' ')).replace(/\s+/g, ' ').trim();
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

export function parseHtmlRecords(text) {
  const src = String(text || '').replace(/^\uFEFF/, '');
  const lineAt = buildLineIndex(src);
  const titleBlk = findNamedTagBlocks(src, 'title', { caseInsensitive: true, maxHits: 1 })[0];
  const pageTitle = titleBlk ? stripHtmlTags(titleBlk.body).slice(0, 80) : '';

  // 0. Extract embedded JSON-LD structured data before stripping <script>
  const ldHeaderSet = new Set();
  const ldRecords = [];
  for (const sBlk of findNamedTagBlocks(src, 'script', { caseInsensitive: true })) {
    if (!/\btype\s*=\s*["']application\/ld\+json["']/i.test(sBlk.attrs)) continue;
    const lineNo = lineAt(sBlk.start);
    try {
      const parsed = JSON.parse(sBlk.body.trim());
      const items = [];
      const collect = (node, depth = 0) => {
        if (!node || typeof node !== 'object' || depth > 24) return;
        if (Array.isArray(node)) { node.forEach(x => collect(x, depth + 1)); return; }
        let nestedList = false;
        for (const k of ['@graph', 'department', 'member', 'employee', 'subOrganization', 'itemListElement', 'contactPoint']) {
          if (Array.isArray(node[k]) && node[k].some(x => x && typeof x === 'object')) {
            nestedList = true;
            node[k].forEach(x => { if (x && typeof x === 'object') items.push(x); });
          }
        }
        if (!nestedList) items.push(node);
      };
      collect(parsed, 0);
      items.forEach(it => {
        const flat = flattenObject(it);
        for (const k of Object.keys(flat)) ldHeaderSet.add(k);
        if (Object.keys(flat).length) ldRecords.push(Object.assign(flat, { __row: lineNo }));
      });
    } catch { /* skip malformed JSON-LD */ }
  }

  // Strip scripts, styles, and comments with equal-length spaces so line offsets stay exact
  const cleaned = stripDelimitedBlocks(
    stripNamedTagBlocks(
      stripNamedTagBlocks(src, 'script', { caseInsensitive: true, keepLines: true }),
      'style',
      { caseInsensitive: true, keepLines: true }
    ),
    '<!--',
    '-->',
    true
  );

  // 1. Extract innermost HTML <table> blocks independently (prevents layout tables from hiding real data tables)
  const parsedTables = [];
  for (const tbl of findNamedTagBlocks(cleaned, 'table', { caseInsensitive: true, innermost: true, maxHits: 24 })) {
    const rawRows = [];
    for (const tr of findNamedTagBlocks(tbl.body, 'tr', { caseInsensitive: true, maxHits: 2000 })) {
      const cells = [];
      let hasTh = false;
      for (const cell of findAnyTagBlocks(tr.body, ['th', 'td'], { caseInsensitive: true })) {
        if (cell.tag === 'th') hasTh = true;
        let val = stripHtmlTags(cell.body);
        const mailM = cell.body.match(/href\s*=\s*["']mailto:([^"'?\s]+)/i);
        if (mailM && !val.includes('@')) val = mailM[1].toLowerCase();
        cells.push(val);
      }
      if (cells.length) rawRows.push({ cells, hasTh, lineNo: lineAt(tbl.bodyStart + tr.start) });
    }
    if (rawRows.length < 2) continue;
    const hdrIdx = rawRows.findIndex(r => r.hasTh);
    const useIdx = hdrIdx >= 0 ? hdrIdx : 0;
    const hdrCells = rawRows[useIdx].cells;
    if (hdrCells.length < 2) continue;
    const headers = deduplicateHeaders(hdrCells);
    const records = [];
    for (let ri = useIdx + 1; ri < rawRows.length; ri++) {
      const r = rawRows[ri];
      if (r.hasTh && ri === useIdx) continue;
      const obj = {};
      headers.forEach((h, i) => { obj[h] = r.cells[i] ?? ''; });
      if (Object.values(obj).some(Boolean)) records.push(Object.assign(obj, { __row: r.lineNo }));
    }
    if (records.length) parsedTables.push({ headers, records });
  }

  if (parsedTables.length) {
    parsedTables.sort((a, b) => (b.records.length * b.headers.length) - (a.records.length * a.headers.length));
    const best = parsedTables[0];
    return {
      headers: best.headers,
      records: best.records,
      structurePath: pageTitle ? `html:table (${pageTitle.slice(0, 44)})` : 'html:table[]'
    };
  }

  if (ldRecords.length) {
    return {
      headers: [...ldHeaderSet],
      records: ldRecords,
      structurePath: pageTitle ? `html:json-ld (${pageTitle.slice(0, 44)})` : 'html:json-ld[]'
    };
  }

  // 3. Fallback: extract mailto/email contacts and section headings from page body
  const records = [];
  const seenEmail = new Set();
  const lines = cleaned.split(/\r?\n/);
  let currentHeading = pageTitle || 'Page Body';
  for (let i = 0; i < lines.length; i++) {
    const ln = lines[i];
    const hBlk = findAnyTagBlocks(ln, ['h1', 'h2', 'h3'], { caseInsensitive: true, maxHits: 1 })[0];
    if (hBlk) {
      const hTxt = stripHtmlTags(hBlk.body);
      if (hTxt) currentHeading = hTxt.slice(0, 80);
    }
    const emails = findEmails(ln);
    for (const rawEm of emails) {
      const em = rawEm.toLowerCase();
      if (seenEmail.has(em)) continue;
      seenEmail.add(em);
      records.push({
        page_title: pageTitle || 'Webpage',
        section: currentHeading,
        email: em,
        excerpt: stripHtmlTags(ln).slice(0, 140),
        __row: i + 1
      });
    }
  }
  if (records.length) {
    return {
      headers: ['page_title', 'section', 'email', 'excerpt'],
      records,
      structurePath: 'html:contacts[]'
    };
  }

  // 4. Pure structural headings fallback (pages with no tables, JSON-LD, or emails)
  const headingRecs = [];
  for (const hBlk of findAnyTagBlocks(cleaned, ['h1', 'h2', 'h3'], { caseInsensitive: true, maxHits: 60 })) {
    const txt = stripHtmlTags(hBlk.body);
    if (!txt) continue;
    headingRecs.push({
      page_title: pageTitle || 'Webpage',
      level: hBlk.tag.toUpperCase(),
      heading: txt.slice(0, 120),
      __row: lineAt(hBlk.start)
    });
  }
  return {
    headers: headingRecs.length ? ['page_title', 'level', 'heading'] : [],
    records: headingRecs,
    structurePath: pageTitle ? `html:outline (${pageTitle.slice(0, 44)})` : 'html:outline'
  };
}

export function parseXmlRecords(text) {
  const src = String(text || '').replace(/^\uFEFF/, '');
  const clean = stripDelimitedBlocks(stripDelimitedBlocks(src, '<?', '?>'), '<!--', '-->');
  const rootCloseMap = buildCloseTagIndex(clean);
  const openTagRe = /<([A-Za-z_][\w:.-]*)/y;
  let rootTag = '';
  let innerStart = -1;
  let innerEnd = -1;
  let rp = 0;
  let rootCachedGt = -1;
  while (rp < clean.length) {
    const lt = clean.indexOf('<', rp);
    if (lt < 0) break;
    openTagRe.lastIndex = lt;
    const tm = openTagRe.exec(clean);
    if (!tm) { rp = lt + 1; continue; }
    const tag = tm[1];
    const afterName = lt + tm[0].length;
    const ch = clean[afterName];
    if (ch !== '>' && !/\s/.test(ch || '')) { rp = lt + 1; continue; }
    const gt = afterName <= rootCachedGt ? rootCachedGt : (rootCachedGt = clean.indexOf('>', afterName));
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
  if (!rootTag) return { headers: [], records: [], structurePath: 'xml' };
  const inner = clean.slice(innerStart, innerEnd);
  const lineAt = buildLineIndex(clean);
  const innerCloseMap = buildCloseTagIndex(inner);

  const tagCounts = new Map();
  const blocks = [];
  let pos = 0;
  let cachedGt = -1;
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
    tagCounts.set(tag, (tagCounts.get(tag) || 0) + 1);
    blocks.push({ tag, attrs: inner.slice(afterName, gt), body: inner.slice(gt + 1, closePos), lineNo: lineAt(innerStart + lt) });
    pos = closePos + tag.length + 3;
  }
  if (!blocks.length) return { headers: [], records: [], structurePath: rootTag };

  let bestTag = blocks[0].tag;
  let bestCount = 0;
  for (const [t, c] of tagCounts.entries()) {
    if (c > bestCount) { bestTag = t; bestCount = c; }
  }

  const headerSet = new Set();
  const records = [];
  for (const b of blocks.filter(x => x.tag === bestTag)) {
    const obj = {};
    for (const [ak, av] of findXmlAttrs(b.attrs)) {
      obj[ak] = decodeXmlEntities(av.trim());
      headerSet.add(ak);
    }
    for (const [lk, lv] of findXmlLeaves(b.body)) {
      obj[lk] = decodeXmlEntities(lv.trim());
      headerSet.add(lk);
    }
    if (Object.keys(obj).length) {
      records.push(Object.assign(obj, { __row: b.lineNo }));
    }
  }
  return { headers: [...headerSet], records, structurePath: `${rootTag}.${bestTag}[]` };
}

function unquoteScalar(v) {
  const s = String(v || '').trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  return s;
}

export function parseYamlRecords(text) {
  const lines = String(text || '').replace(/^\uFEFF/, '').split(/\r?\n/);
  const records = [];
  const headerSet = new Set();
  let section = 'root';
  let cur = null;

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const indent = raw.match(/^\s*/)[0].length;

    if (indent === 0 && /^[A-Za-z0-9_.-]+\s*:\s*$/.test(trimmed)) {
      if (cur) { records.push(cur); cur = null; }
      section = trimmed.replace(/:\s*$/, '');
      continue;
    }

    const listItem = raw.match(/^\s*-\s+([A-Za-z0-9_.-]+)\s*:\s*(.*)$/);
    if (listItem) {
      if (cur) records.push(cur);
      const k = listItem[1].trim();
      const v = unquoteScalar(listItem[2]);
      cur = { [k]: v, __row: i + 1 };
      headerSet.add(k);
      continue;
    }

    const kv = raw.match(/^\s+([A-Za-z0-9_.-]+)\s*:\s*(.*)$/);
    if (kv && cur) {
      const k = kv[1].trim();
      const v = unquoteScalar(kv[2]);
      cur[k] = v;
      headerSet.add(k);
      continue;
    }

    const rootKv = raw.match(/^([A-Za-z0-9_.-]+)\s*:\s*(.+)$/);
    if (rootKv) {
      if (cur) { records.push(cur); cur = null; }
      headerSet.add('key');
      headerSet.add('value');
      records.push({ key: rootKv[1].trim(), value: unquoteScalar(rootKv[2]), __row: i + 1 });
    }
  }
  if (cur) records.push(cur);
  return { headers: [...headerSet], records, structurePath: section !== 'root' ? `${section}[]` : 'yaml' };
}

export function parseIniRecords(text) {
  const lines = String(text || '').replace(/^\uFEFF/, '').split(/\r?\n/);
  const records = [];
  let section = 'default';
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith(';') || trimmed.startsWith('#')) continue;
    const sec = trimmed.match(/^\[([^\]]+)\]$/);
    if (sec) { section = sec[1].trim(); continue; }
    const eq = trimmed.indexOf('=');
    if (eq > 0) {
      const key = trimmed.slice(0, eq).trim();
      const value = unquoteScalar(trimmed.slice(eq + 1));
      records.push({ section, key, value, __row: i + 1 });
    }
  }
  return { headers: records.length ? ['section', 'key', 'value'] : [], records, structurePath: '[sections]' };
}

export function parseMarkdownTables(text) {
  const lines = String(text || '').replace(/^\uFEFF/, '').split(/\r?\n/);
  const records = [];
  const headerSet = new Set();
  let heading = '';

  const splitRow = l => l.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map(c => c.trim());

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (/^#{1,6}\s+/.test(trimmed)) {
      heading = trimmed.replace(/^#{1,6}\s+/, '').trim();
      continue;
    }
    if (trimmed.startsWith('|') && i + 1 < lines.length && /^\|?[\s:-]+\|[\s|:-]*$/.test(lines[i + 1].trim())) {
      const headers = splitRow(trimmed);
      headers.forEach(h => headerSet.add(h));
      i += 2;
      while (i < lines.length && lines[i].trim().startsWith('|')) {
        const cols = splitRow(lines[i]);
        const obj = {};
        headers.forEach((h, idx) => { obj[h] = cols[idx] ?? ''; });
        records.push(Object.assign(obj, { __row: i + 1 }));
        i++;
      }
      i--;
    }
  }
  return { headers: [...headerSet], records, structurePath: heading ? `md-table (${heading})` : 'md-table' };
}

function splitSqlTuples(valuesBody) {
  const tuples = [];
  let inQ = false, depth = 0, cur = '';
  for (let i = 0; i < valuesBody.length; i++) {
    const ch = valuesBody[i];
    if (inQ) {
      cur += ch;
      if (ch === "'" && valuesBody[i + 1] === "'") { cur += "'"; i++; }
      else if (ch === "'") inQ = false;
    } else if (ch === "'") {
      inQ = true; cur += ch;
    } else if (ch === '(') {
      if (depth === 0) cur = '';
      else cur += ch;
      depth++;
    } else if (ch === ')') {
      depth--;
      if (depth === 0) tuples.push(cur);
      else cur += ch;
    } else if (depth > 0) {
      cur += ch;
    }
  }
  return tuples;
}

function parseSqlTupleCells(tupleStr) {
  const cells = [];
  let inQ = false, cur = '';
  for (let i = 0; i < tupleStr.length; i++) {
    const ch = tupleStr[i];
    if (inQ) {
      if (ch === "'" && tupleStr[i + 1] === "'") { cur += "'"; i++; }
      else if (ch === "'") inQ = false;
      else cur += ch;
    } else if (ch === "'") {
      inQ = true;
    } else if (ch === ',') {
      const v = cur.trim();
      cells.push(/^null$/i.test(v) ? '' : v);
      cur = '';
    } else {
      cur += ch;
    }
  }
  const last = cur.trim();
  cells.push(/^null$/i.test(last) ? '' : last);
  return cells;
}

export function parseSqlRecords(text) {
  const src = String(text || '').replace(/^\uFEFF/, '');
  const schemas = new Map();
  const createRe = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`"[]?([A-Za-z_][\w.-]*)[`"\]]?\s*\(([\s\S]*?)\)\s*;/gi;
  let cm;
  while ((cm = createRe.exec(src)) !== null) {
    const tbl = cm[1];
    const cols = [];
    for (const ln of cm[2].split(/\r?\n/)) {
      const tr = ln.trim().replace(/,$/, '');
      if (!tr || /^(PRIMARY|FOREIGN|UNIQUE|KEY|INDEX|CONSTRAINT|CHECK|--)/i.test(tr)) continue;
      const m = tr.match(/^[`"[]?([A-Za-z_][\w]*)[`"\]]?\s+/);
      if (m) cols.push(m[1]);
    }
    if (cols.length) schemas.set(tbl.toLowerCase(), cols);
  }

  const headerSet = new Set();
  const records = [];
  let primaryTable = '';
  const insRe = /INSERT\s+INTO\s+[`"[]?([A-Za-z_][\w.-]*)[`"\]]?\s*(?:\(([^)]*)\))?\s*VALUES\s*([\s\S]*?);/gi;
  let im;
  while ((im = insRe.exec(src)) !== null) {
    const tbl = im[1];
    if (!primaryTable) primaryTable = tbl;
    const cols = im[2]
      ? im[2].split(',').map(c => c.trim().replace(/^[`"[]|[`"\]]$/g, ''))
      : (schemas.get(tbl.toLowerCase()) || []);
    const baseLine = src.slice(0, im.index).split(/\r?\n/).length;
    const tuples = splitSqlTuples(im[3]);
    tuples.forEach((tup, tIdx) => {
      const vals = parseSqlTupleCells(tup);
      const rowHeaders = cols.length ? cols : vals.map((_, i) => `col_${i + 1}`);
      const obj = {};
      rowHeaders.forEach((hd, i) => { headerSet.add(hd); obj[hd] = vals[i] ?? ''; });
      records.push(Object.assign(obj, { __row: baseLine + tIdx }));
    });
  }
  return { headers: [...headerSet], records, structurePath: primaryTable ? `sql:${primaryTable}[]` : 'sql' };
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

export function parseLogRecords(text) {
  const lines = String(text || '').replace(/^\uFEFF/, '').split(/\r?\n/);
  const headerSet = new Set();
  const records = [];
  for (let i = 0; i < lines.length; i++) {
    const tr = lines[i].trim();
    if (!tr || tr.startsWith('#')) continue;
    const obj = {};
    const tsMatch = tr.match(/^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+/);
    if (tsMatch) { obj.timestamp = tsMatch[1]; headerSet.add('timestamp'); }
    let foundKv = false;
    for (const [k, v] of findKeyValues(tr)) {
      foundKv = true;
      obj[k] = v;
      headerSet.add(k);
    }
    if (!foundKv) {
      const em = firstEmail(tr);
      const ip = tr.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
      const as = tr.match(/\b[A-Z]{2,5}-\d{3,6}\b/);
      if (em) { obj.email = em; headerSet.add('email'); }
      if (ip) { obj.ip = ip[0]; headerSet.add('ip'); }
      if (as) { obj.asset = as[0]; headerSet.add('asset'); }
      obj.message = tr.slice(0, 160);
      headerSet.add('message');
    }
    if (Object.keys(obj).length) records.push(Object.assign(obj, { __row: i + 1 }));
  }
  return { headers: [...headerSet], records, structurePath: 'log-events[]' };
}

export function parseEmlRecord(text, rawBuf = null) {
  const byteSrc = (rawBuf && rawBuf.length) ? (Buffer.isBuffer(rawBuf) ? rawBuf : Buffer.from(rawBuf)).toString('latin1') : emlTextToByteString(String(text || '').replace(/^\uFEFF/, ''));
  const msg = emlParseMessage(byteSrc);
  const hdrs = msg.hdrs;
  const scanText = msg.headText + '\n\n' + msg.scanText;
  const emailMatches = [...new Set(findEmails(scanText).map(x => x.toLowerCase()))];
  const ccMatches = [...new Set((scanText.match(/\bCC-\d+\b/gi) || []).map(x => x.toUpperCase()))];
  const assetMatches = [...new Set((scanText.match(/\b(?!CC-|OFF-)[A-Z]{2,5}-\d{3,6}\b/g) || []))];
  const fromAddr = (firstEmail(hdrs.from) || hdrs.from || '').toLowerCase();
  const base = {
    from: fromAddr,
    to: hdrs.to || '',
    date: hdrs.date || '',
    subject: emlDecodeEncodedWords(hdrs.subject || '') || '(no subject)',
    cost_center: ccMatches[0] || '',
    asset_tag: assetMatches[0] || '',
    mentioned_emails: emailMatches.join(', '),
    excerpt: msg.fullText.trim().replace(/\s+/g, ' ').slice(0, 220)
  };
  const records = [Object.assign({ ...base, person: fromAddr || emailMatches[0] || '' }, { __row: 1 })];
  for (const em of emailMatches.filter(e => e !== fromAddr).slice(0, 8)) {
    records.push(Object.assign({ ...base, person: em }, { __row: 1 }));
  }
  return {
    headers: ['person', 'from', 'to', 'date', 'subject', 'cost_center', 'asset_tag', 'excerpt'],
    records,
    structurePath: 'rfc822:email',
    messageMeta: msg.messageMeta
  };
}

const COST_CENTER_RE = /^CC-\d+/i;
const ASSET_TAG_RE = /^[A-Z]{2,5}-\d{3,6}$/;
const SUMMARY_ROW_RE = /\b(?:grand\s+|sub-?\s*)?totals?\b:?/i;
const CURRENCY_SYM_RE = /[$€£¥₹₩₺฿₽₱₫₪₴₦₵₸₼₾]|\p{Sc}/u;
function isMoneyEvidence(v) { return CURRENCY_SYM_RE.test(v) || ISO_HDR_SAFE_SET.has(detectCellCurrency(v)); }
const FREE_TEXT_OR_ID_COL_RE = /(^|_)(text|body|snippet|content|notes?|desc|description|comment|comments|summary|subject|message|title|name|line|section|slide|path|url|host|hostname|ip|port|capability|capabilities|flags?|bitmask|version|build|hash|sha|uuid|guid|phone|zip|postal|year|date|time|timestamp|ticket|uid|pid|key|id|ids|num|number|no|ref|code)($|_)/i;
const MONEY_HEADER_RE = /(^|_)(usd|cost|costs|price|prices|budget|budgets|actual|actuals|variance|amount|amounts|spend|spending|forecast|balance|fee|fees|rate_usd|monthly_cap|budget_cap|spend_cap|cost_cap|target_usd|threshold_usd|revenue|expense|expenses|subtotal|total_usd|unit_cost|annual_cost|monthly_cost)($|_)/i;
const NON_MONEY_HINT_RE = /(^|_)(date|year|id|ids|code|num|number|no|ref|pct|percent|ratio|month_num|day|phone|zip|port|capability|capabilities|seats?|qty|quantity|count|hours?|units?|headcount)($|_)/i;
const TRAILING_COUNT_COL_RE = /(?:^|_)(?:seats?|qty|quantity|count|hours?|units?|headcount|cap|capacity)$/;

function splitHeaderWords(h) {
  return String(h || '')
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_|_$/g, '');
}

function isDocPseudoTableFormat(format, structurePath = '') {
  return format === 'PDF' || format === 'RTF' || format === 'PPTX' || /^(pdf|rtf|pptx)\./i.test(String(structurePath || ''));
}

function extractEmailKey(raw) {
  const s = String(raw ?? '').trim();
  if (!s) return '';
  if (isWholeEmail(s)) return s.toLowerCase();
  return (firstEmail(s) || s).toLowerCase();
}

function isSummaryRow(fields, headers) {
  let checkedLabelCells = 0;
  for (const h of headers || []) {
    const raw = fields && fields[h];
    if (raw == null || raw === '') continue;
    const v = typeof raw === 'string' ? raw.trim() : String(raw).trim();
    if (!v) continue;
    if (FAST_MONEY_RE.test(v)) continue;
    if (v.length <= 48 && SUMMARY_ROW_RE.test(v)) return true;
    if (parseMoneyCents(v) !== null) continue;
    checkedLabelCells++;
    if (checkedLabelCells >= 3) break;
  }
  return false;
}

function computeFileNumericSummary(headers, fieldDims, joinFields, format, allRecords, structurePath = '', precomputed = null) {
  const cols = [];
  const dataRows = precomputed && Array.isArray(precomputed.dataRows) ? precomputed.dataRows : null;
  let excludedSummaryRows = precomputed && typeof precomputed.excludedSummaryRows === 'number' ? precomputed.excludedSummaryRows : 0;
  let rows = dataRows;
  if (!rows) {
    rows = [];
    for (const r of allRecords) {
      if (isSummaryRow(r.fields, headers)) { excludedSummaryRows++; continue; }
      rows.push(r);
    }
  }
  const isDocPseudo = isDocPseudoTableFormat(format, structurePath);
  const currencyCols = (precomputed && Array.isArray(precomputed.currencyCols))
    ? precomputed.currencyCols
    : (isDocPseudo ? [] : detectCurrencyColumns(headers, rows));
  const currencyColsSet = new Set(currencyCols);
  const curPairing = (precomputed && precomputed.curPairing)
    ? precomputed.curPairing
    : buildCurrencyColumnPairing(headers, currencyCols, rows);
  const rowCursByCol = (precomputed && precomputed.rowCursByCol) ? precomputed.rowCursByCol : new Map();
  if (!precomputed || !precomputed.rowCursByCol) {
    for (const cc of currencyCols) rowCursByCol.set(cc, rows.map(r => r.fields[cc]));
  }
  const colCache = precomputed && precomputed.colCache ? precomputed.colCache : null;
  const isTabular = !isDocPseudo && format !== 'EML' && format !== 'TEXT' && format !== 'LOG' && format !== 'INI' && format !== 'TOML';
  for (const hd of headers || []) {
    if (currencyColsSet.has(hd)) continue;
    const dm = fieldDims && fieldDims[hd];
    if (dm === 'person' || dm === 'asset' || dm === 'cost_center' || dm === 'status') continue;
    const w = splitHeaderWords(hd);
    if (FREE_TEXT_OR_ID_COL_RE.test(w)) continue;
    if (isDocPseudo && w !== 'amount') continue;
    const cached = colCache ? colCache.get(hd) : null;
    const rawAligned = cached ? cached.dataRawAligned : rows.map(r => String(r.fields[hd] ?? '').trim());
    let nonEmpty = 0, placeholderCount = 0, blankCount = 0;
    const colVals = [];
    for (let i = 0; i < rawAligned.length; i++) {
      const rv = rawAligned[i];
      if (!rv) { blankCount++; continue; }
      if (EMPTY_CELL_PLACEHOLDER_RE.test(rv)) { placeholderCount++; continue; }
      colVals.push(rv);
      nonEmpty++;
    }
    if (!nonEmpty) continue;
    const pInfo = curPairing.get(hd) || { curCol: null, ambiguous: false };
    const rowCurrencies = pInfo.curCol ? (rowCursByCol.get(pInfo.curCol) || null) : null;
    const numFmt = (cached && cached.dataFmt) || analyzeColumnNumberFormat(rawAligned, {
      header: hd,
      rowCurrencies,
      ...(pInfo.ambiguous ? { ambiguousCurrencyColumn: true, ambiguousCurrencies: pInfo.ambiguousCurrencies } : {})
    });
    let sumCents = 0, cnt = 0, dollarCount = 0;
    for (let i = 0; i < colVals.length; i++) {
      const raw = colVals[i];
      if (isMoneyEvidence(raw)) dollarCount++;
      const c = parseMoneyCents(raw, { decimalComma: numFmt.decimalComma });
      if (c !== null) {
        sumCents += c;
        cnt++;
      }
    }
    const skippedCount = placeholderCount + blankCount;
    const hasMoneyHeader = MONEY_HEADER_RE.test(w) && !NON_MONEY_HINT_RE.test(w);
    const mixedCurMoney = numFmt.mixedCurrency && (hasMoneyHeader || dollarCount >= 2 || dm === 'money');
    const unreadableMoney = isTabular && (hasMoneyHeader || dollarCount >= 2) && (cnt === 0 || cnt < nonEmpty);
    if (!cnt && !mixedCurMoney && !unreadableMoney) continue;
    const parseRatio = cnt / nonEmpty;
    const dollarRatio = cnt ? (dollarCount / cnt) : (dollarCount / nonEmpty);
    const isMoney = mixedCurMoney || (isTabular && hasMoneyHeader && cnt === 0) || (parseRatio >= 0.6 && (dollarRatio >= 0.5 || (dm === 'money' && hasMoneyHeader) || (numFmt.headerCurrency && hasMoneyHeader)));
    const isCountHint = !isMoney && TRAILING_COUNT_COL_RE.test(w);
    if (isMoney) {
      const unparsedCount = nonEmpty - cnt;
      const unsummable = numFmt.mixedCurrency || numFmt.mixedNumberFormat || numFmt.ambiguousNumberFormat || (isTabular && unparsedCount > 0) || (isTabular && cnt === 0);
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
        cols.push({
          header: hd, sumCents, isMoney: true, currency: numFmt.currency,
          unitVerified: !isDocPseudo, fromDocument: isDocPseudo,
          count: cnt, unparsedCount,
          ...(skippedCount > 0 ? { skippedCount, skippedPlaceholderCount: placeholderCount } : {}),
          ...(unparsedCount > 0 ? { unreadableMoney: true } : {})
        });
      }
    } else if (unreadableMoney && dollarCount >= 2) {
      cols.push({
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
    } else if (isCountHint && cnt >= 2 && parseRatio >= 0.6 && cnt >= Math.ceil(rows.length * 0.5)) {
      const unsummable = numFmt.mixedNumberFormat || numFmt.ambiguousNumberFormat;
      cols.push({
        header: hd, sumCents: unsummable ? null : sumCents, isMoney: false,
        unitVerified: !unsummable, fromDocument: false,
        count: cnt, unparsedCount: nonEmpty - cnt,
        ...(skippedCount > 0 ? { skippedCount, skippedPlaceholderCount: placeholderCount } : {}),
        ...(unsummable ? { mixedNumberFormat: numFmt.mixedNumberFormat, ambiguousNumberFormat: numFmt.ambiguousNumberFormat } : {})
      });
    }
  }
  let dupCount = 0, dupCol = '';
  const nonDupFormats = format === 'EML' || format === 'INI' || format === 'TOML' || format === 'LOG' || format === 'TEXT' || isDocPseudo || String(structurePath || '') === 'html:outline';
  let keyCol = (joinFields && (joinFields.person || joinFields.asset)) || '';
  if (!keyCol && headers && headers[0]) {
    const h0Dim = fieldDims && fieldDims[headers[0]];
    if (h0Dim !== 'cost_center' && h0Dim !== 'status' && h0Dim !== 'money') keyCol = headers[0];
  }
  if (keyCol && !nonDupFormats) {
    const seen = new Set();
    for (const r of rows) {
      const v = String(r.fields[keyCol] ?? '').trim().toLowerCase();
      if (!v) continue;
      if (seen.has(v)) dupCount++;
      else seen.add(v);
    }
    if (dupCount > 0) dupCol = keyCol;
  }
  return { cols, dupCount, dupCol, excludedSummaryRows, totalRowsScanned: allRecords.length };
}

const MAX_BI_ROWS = 25000;
function buildCompactBiData(headers, fieldDims, numericSummary, allRecs) {
  if (!Array.isArray(allRecs) || allRecs.length <= 200) return null;
  const numSet = new Set((numericSummary && Array.isArray(numericSummary.cols) ? numericSummary.cols : []).map(c => c.header));
  const keepCols = [];
  for (const hd of headers || []) {
    const dm = fieldDims && fieldDims[hd];
    if (numSet.has(hd) || dm === 'money' || dm === 'cost_center' || dm === 'status' || dm === 'person' || dm === 'asset' || keepCols.length < 18) {
      keepCols.push(hd);
    }
    if (keepCols.length >= 24) break;
  }
  const rows = [];
  let excludedSummaryRows = 0;
  let totalDataRows = 0;
  for (const r of allRecs) {
    if (isSummaryRow(r.fields, headers)) { excludedSummaryRows++; continue; }
    totalDataRows++;
    if (rows.length < MAX_BI_ROWS) {
      rows.push([r.line, ...keepCols.map(hd => (r.fields[hd] == null ? '' : String(r.fields[hd])))]);
    }
  }
  return {
    cols: keepCols,
    rows,
    excludedSummaryRows,
    totalDataRows,
    truncatedBi: totalDataRows > MAX_BI_ROWS
  };
}

function detectFieldDimension(header, values, opts = {}) {
  const nh = normHeader(header);
  const w = splitHeaderWords(header);
  const isDocPseudo = Boolean(opts.isDocPseudoTable);
  const nonEmpty = values.filter(v => v !== '' && !EMPTY_CELL_PLACEHOLDER_RE.test(v));
  const emailHits = nonEmpty.filter(v => firstEmail(v)).length;
  if (emailHits > 0 && (isDocPseudo ? w === 'email' : emailHits >= Math.ceil(nonEmpty.length * 0.5))) return 'person';
  if (!isDocPseudo && /^(email|person|assigned_to|owner_email|billing_contact|user_email|profile_email|upn|samaccountname|approver_email|finance_lead|published_contact)$/.test(nh)) return 'person';

  if (!isDocPseudo) {
    const ccHits = nonEmpty.filter(v => COST_CENTER_RE.test(v)).length;
    if (ccHits > 0 && ccHits >= Math.ceil(nonEmpty.length * 0.5)) return 'cost_center';
    if (/(cost_center|gl_code|gl_account|account_code|fund_code|^fund$|^dept$|^department$|dept_code|org_unit|budget_code|division|program)/.test(nh)) return 'cost_center';

    const assetHits = nonEmpty.filter(v => ASSET_TAG_RE.test(v) && !COST_CENTER_RE.test(v) && !/^OFF-/i.test(v)).length;
    if (assetHits > 0 && assetHits >= Math.ceil(nonEmpty.length * 0.5)) return 'asset';
    if (/^(asset_tag|asset_id|device_id|serial|serial_number)$/.test(nh)) return 'asset';
  }

  if (!FREE_TEXT_OR_ID_COL_RE.test(w) && !NON_MONEY_HINT_RE.test(w) && nonEmpty.length > 0) {
    const hdrCur = detectHeaderCurrency(header);
    const colFmt = opts.preFmt || analyzeColumnNumberFormat(values, {
      header,
      rowCurrencies: opts.rowCurrencies || null,
      ...(opts.ambiguousCurrencyColumn ? { ambiguousCurrencyColumn: true, ambiguousCurrencies: opts.ambiguousCurrencies } : {})
    });
    if (opts.onColFmt) opts.onColFmt(colFmt);
    const decComma = colFmt.decimalComma;
    const moneyHits = nonEmpty.filter(v => parseMoneyCents(v, { decimalComma: decComma }) !== null).length;
    const dollarHits = nonEmpty.filter(v => isMoneyEvidence(v) && parseMoneyCents(v, { decimalComma: decComma }) !== null).length;
    const ratioOk = moneyHits >= Math.ceil(nonEmpty.length * 0.6);
    if (isDocPseudo) {
      if (w === 'amount' && dollarHits > 0 && ratioOk) return 'money';
    } else if (ratioOk && (MONEY_HEADER_RE.test(w) || hdrCur || dollarHits >= Math.ceil(nonEmpty.length * 0.6))) {
      if (opts.onMoneyHits) opts.onMoneyHits(moneyHits);
      return 'money';
    }
  }
  if (!isDocPseudo && /(^|_)(status|state|action)$/.test(nh)) return 'status';
  return 'attribute';
}

function classifyFileRole(rel, format, fieldDims, structurePath = '', moneyRowCount = 0) {
  const low = rel.toLowerCase();
  const dims = new Set(Object.values(fieldDims));
  if (format === 'HTML' || /\.html?$/i.test(low)) return 'public_web';
  if (format === 'EML' || /\.eml$/.test(low)) return 'email';
  if (format === 'LOG' || /security|auth|audit|vpn|\.log$/.test(low)) return 'security_log';
  if (format === 'SQL') return 'database';
  if (/exception|waiver|contractor/.test(low)) return 'exception';
  if (format === 'RDP') return 'inventory';
  if (isDocPseudoTableFormat(format, structurePath)) return 'document';
  if (format === 'INI' || /policy|threshold|config|rule/.test(low)) return 'policy';
  if (/offboard|ticket|incident|itsm/.test(low)) return 'offboarding';
  if (/billing|seat|invoice|vendor/.test(low) && dims.has('person') && dims.has('money')) return 'billing';
  if (/budget|approver|ledger|catalog|service|department|actuals|forecast/.test(low)) return 'catalog';
  if (/sso|identity|directory|hr/.test(low) && dims.has('person')) return 'identity';
  if (/inventory|endpoint|device|hardware|asset/.test(low) && dims.has('asset')) return 'inventory';
  if (dims.has('person') && dims.has('money') && moneyRowCount >= 2) return 'billing';
  if (dims.has('asset')) return 'inventory';
  if (dims.has('cost_center')) return 'catalog';
  return 'reference';
}

export function loadFolderFiles(rootDir, maxFiles = 2000, maxDepth = 10, maxTotalBytes = 120 * 1024 * 1024) {
  const realRoot = canonicalPath(rootDir);
  if (!fs.statSync(realRoot).isDirectory()) {
    throw Object.assign(new Error(`Not a directory: ${rootDir}`), { status: 400 });
  }
  const files = [];
  const skipped = [];
  let totalReadBytes = 0;
  let capNoted = false;
  function walk(dir, depth) {
    if (depth > maxDepth || files.length >= maxFiles || totalReadBytes >= maxTotalBytes) {
      if ((files.length >= maxFiles || totalReadBytes >= maxTotalBytes) && !capNoted) {
        capNoted = true;
        skipped.push({ name: path.basename(dir), ext: '', reason: 'folder-budget-cap' });
      }
      return;
    }
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true })
        .sort((a, b) => a.name.localeCompare(b.name));
    } catch { return; }
    for (const ent of entries) {
      if (files.length >= maxFiles || totalReadBytes >= maxTotalBytes) {
        if (!capNoted) {
          capNoted = true;
          skipped.push({ name: ent.name, ext: '', reason: 'folder-budget-cap' });
        }
        break;
      }
      if (ent.name.startsWith('.') || ent.name.startsWith('~$') || SKIP_DIRS.has(ent.name)) continue;
      if (typeof ent.isSymbolicLink === 'function' && ent.isSymbolicLink()) continue;
      const full = path.join(dir, ent.name);
      let realFull;
      try { realFull = canonicalPath(full); } catch { continue; }
      if (!isPathInsideDir(realFull, realRoot)) continue;
      if (hasHiddenOrTempSegment(path.relative(realRoot, realFull))) continue;
      let st;
      try { st = fs.statSync(realFull); } catch { skipped.push({ name: ent.name, reason: 'unreadable' }); continue; }
      if (st.isDirectory()) { walk(realFull, depth + 1); continue; }
      if (!st.isFile()) continue;
      const ext = path.extname(realFull).toLowerCase();
      if (SENSITIVE_KEY_EXTS.has(ext)) {
        skipped.push({ name: ent.name, ext, reason: 'sensitive-key' });
        continue;
      }
      if (!TEXT_EXTS.has(ext) && !OFFICE_EXTS.has(ext)) {
        skipped.push({ name: ent.name, ext, reason: 'unsupported' });
        continue;
      }
      if (st.size > 5 * 1024 * 1024) {
        skipped.push({ name: ent.name, ext, reason: 'over-5mb' });
        continue;
      }
      if (isCloudPlaceholderStat(st, realFull)) {
        skipped.push({ name: ent.name, ext, reason: 'cloud-placeholder' });
        continue;
      }
      if (totalReadBytes + st.size > maxTotalBytes) {
        if (!capNoted) {
          capNoted = true;
          skipped.push({ name: ent.name, ext, reason: 'folder-budget-cap' });
        }
        break;
      }
      let raw;
      try { raw = fs.readFileSync(realFull); } catch { skipped.push({ name: ent.name, ext, reason: 'locked' }); continue; }
      totalReadBytes += raw.length;
      const rel = path.relative(realRoot, realFull).replace(/\\/g, '/');
      const hash = 'sha256:' + sha256(raw).toString('hex');
      try {
        if (ext === '.xlsx') {
          const sheets = parseXlsxSheets(raw);
          files.push({ name: ent.name, rel, ext, size: st.size, hash, sheets, rawBuf: raw });
        } else if (ext === '.docx') {
          files.push({ name: ent.name, rel, ext, size: st.size, hash, text: extractDocxText(raw), tables: parseDocxTables(raw), rawBuf: raw });
        } else if (ext === '.pptx') {
          const slides = parsePptxSlides(raw);
          files.push({ name: ent.name, rel, ext, size: st.size, hash, text: slides.text, slides, rawBuf: raw });
        } else if (ext === '.pdf') {
          const pdf = parsePdfRecords(raw);
          files.push({ name: ent.name, rel, ext, size: st.size, hash, text: pdf.text, pdf, rawBuf: raw });
        } else {
          files.push({ name: ent.name, rel, ext, size: st.size, hash, text: raw.toString('utf8'), ...(ext === '.eml' ? { rawBuf: raw } : {}) });
        }
      } catch {
        skipped.push({ name: ent.name, ext, reason: 'parse-error' });
      }
    }
  }
  walk(realRoot, 0);
  return { rootName: path.basename(realRoot), files, skipped };
}

function parseFileToEntries(f) {
  const rel = String(f.rel || f.name || 'file.txt').replace(/\\/g, '/');
  const ext = (f.ext || path.extname(rel)).toLowerCase();

  if (ext === '.xlsx') {
    const sheets = Array.isArray(f.sheets) ? f.sheets : (Buffer.isBuffer(f.rawBuf) ? parseXlsxSheets(f.rawBuf) : []);
    if (sheets.length) {
      return sheets.map(sh => ({
        rel: `${rel}#${sh.name}`,
        folder: rel.includes('/') ? rel.slice(0, rel.lastIndexOf('/')) : '.',
        name: `${path.basename(rel)} · ${sh.name}`,
        ext,
        format: 'XLSX',
        parsed: { headers: sh.headers, records: sh.records, structurePath: sh.structurePath },
        rawPreview: sh.rawPreview,
        hash: f.hash,
        size: f.size
      }));
    }
  }

  if (ext === '.docx') {
    const parsed = f.tables || (Buffer.isBuffer(f.rawBuf) ? parseDocxTables(f.rawBuf) : { headers: [], records: [], structurePath: 'word.text' });
    return [{
      rel,
      folder: rel.includes('/') ? rel.slice(0, rel.lastIndexOf('/')) : '.',
      name: path.basename(rel),
      ext,
      format: 'DOCX',
      parsed,
      rawPreview: String(f.text || '').split(/\r?\n/).slice(0, 18).join('\n'),
      hash: f.hash,
      size: f.size
    }];
  }

  if (ext === '.pptx') {
    const slides = f.slides || (Buffer.isBuffer(f.rawBuf) ? parsePptxSlides(f.rawBuf) : { headers: [], records: [], text: '', structurePath: 'pptx.slides' });
    return [{
      rel,
      folder: rel.includes('/') ? rel.slice(0, rel.lastIndexOf('/')) : '.',
      name: path.basename(rel),
      ext,
      format: 'PPTX',
      parsed: { headers: slides.headers, records: slides.records, structurePath: slides.structurePath },
      rawPreview: String(slides.text || f.text || '').split(/\r?\n/).slice(0, 18).join('\n'),
      hash: f.hash,
      size: f.size
    }];
  }

  if (ext === '.pdf') {
    const pdf = f.pdf || (Buffer.isBuffer(f.rawBuf) ? parsePdfRecords(f.rawBuf) : { headers: [], records: [], text: '', structurePath: 'pdf.text' });
    return [{
      rel,
      folder: rel.includes('/') ? rel.slice(0, rel.lastIndexOf('/')) : '.',
      name: path.basename(rel),
      ext,
      format: 'PDF',
      parsed: { headers: pdf.headers, records: pdf.records, structurePath: pdf.structurePath },
      rawPreview: String(pdf.text || f.text || '').split(/\r?\n/).slice(0, 18).join('\n'),
      hash: f.hash,
      size: f.size
    }];
  }

  const text = String(f.text || '');
  let format = 'TEXT';
  let parsed = { headers: [], records: [], structurePath: 'text' };

  if (ext === '.csv') {
    format = 'CSV';
    parsed = { ...parseCsv(text), structurePath: 'rows[]' };
  } else if (ext === '.tsv') {
    format = 'TSV';
    parsed = { ...parseTsv(text), structurePath: 'tab-rows[]' };
  } else if (ext === '.json' || ext === '.jsonc') {
    format = ext === '.jsonc' ? 'JSONC' : 'JSON';
    parsed = parseJsonRecords(ext === '.jsonc' ? stripJsonComments(text) : text);
  } else if (ext === '.jsonl' || ext === '.ndjson') {
    format = 'JSONL';
    parsed = parseJsonlRecords(text);
  } else if (ext === '.xml') {
    format = 'XML';
    parsed = parseXmlRecords(text);
  } else if (ext === '.yaml' || ext === '.yml') {
    format = 'YAML';
    parsed = parseYamlRecords(text);
  } else if (ext === '.ini' || ext === '.toml') {
    format = ext === '.toml' ? 'TOML' : 'INI';
    parsed = parseIniRecords(text);
  } else if (ext === '.rdp') {
    format = 'RDP';
    parsed = parseRdpRecords(text);
  } else if (ext === '.rtf') {
    format = 'RTF';
    parsed = parseRtfRecords(text);
  } else if (ext === '.md') {
    format = 'MD';
    parsed = parseMarkdownTables(text);
  } else if (ext === '.sql') {
    format = 'SQL';
    parsed = parseSqlRecords(text);
  } else if (ext === '.eml') {
    format = 'EML';
    parsed = parseEmlRecord(text, Buffer.isBuffer(f.rawBuf) ? f.rawBuf : null);
  } else if (ext === '.html' || ext === '.htm') {
    format = 'HTML';
    parsed = parseHtmlRecords(text);
  } else if (ext === '.log' || ext === '.txt') {
    format = ext === '.log' ? 'LOG' : 'TEXT';
    parsed = parseLogRecords(text);
  }

  return [{
    rel,
    folder: rel.includes('/') ? rel.slice(0, rel.lastIndexOf('/')) : '.',
    name: rel.includes('/') ? rel.slice(rel.lastIndexOf('/') + 1) : rel,
    ext,
    format,
    parsed,
    rawPreview: text.split(/\r?\n/).slice(0, 18).join('\n'),
    hash: f.hash,
    size: f.size || Buffer.byteLength(text, 'utf8')
  }];
}

function stripRowMeta(rec) {
  const out = {};
  for (const [k, v] of Object.entries(rec || {})) {
    if (k !== '__row') out[k] = v;
  }
  return out;
}

export function extractAllFileRecords(fileList, targetRel) {
  const want = String(targetRel || '').replace(/\\/g, '/');
  if (!want) return null;
  for (const f of fileList || []) {
    const baseRel = String(f.rel || f.name || '').replace(/\\/g, '/');
    if (baseRel !== want && !want.startsWith(baseRel + '#')) continue;
    for (const item of parseFileToEntries(f)) {
      if (item.rel === want) {
        return (item.parsed && Array.isArray(item.parsed.records) ? item.parsed.records : [])
          .map(r => ({ line: r.__row, fields: stripRowMeta(r) }));
      }
    }
  }
  return null;
}

export function deconstructFolder(fileList, options = {}) {
  const rootName = String(options.rootName || 'workspace-drop');
  const parsedFiles = [];
  const folderMap = new Map();

  let fileSeq = 1;
  for (let i = 0; i < (fileList || []).length; i++) {
    const f = fileList[i];
    for (const item of parseFileToEntries(f)) {
      const { rel, folder, name, ext, format, parsed, rawPreview } = item;
      const hash = item.hash || ('sha256:' + sha256(Buffer.from(String(f.text || rawPreview || ''), 'utf8')).toString('hex'));

      const isDocPseudo = isDocPseudoTableFormat(format, parsed.structurePath);
      const allRecs = parsed.records.map(r => ({ line: r.__row, fields: stripRowMeta(r) }));
      const dataRows = [];
      let excludedSummaryRows = 0;
      for (const r of allRecs) {
        if (isSummaryRow(r.fields, parsed.headers)) { excludedSummaryRows++; continue; }
        dataRows.push(r);
      }
      const curCols = isDocPseudo ? [] : detectCurrencyColumns(parsed.headers, dataRows);
      const curColsSet = new Set(curCols);
      const curPairing = buildCurrencyColumnPairing(parsed.headers, curCols, dataRows);
      const rowCursByCol = new Map();
      const dataRowCursByCol = new Map();
      for (const cc of curCols) {
        rowCursByCol.set(cc, parsed.records.map(r => r[cc]));
        dataRowCursByCol.set(cc, excludedSummaryRows === 0 ? rowCursByCol.get(cc) : dataRows.map(r => r.fields[cc]));
      }
      const fieldDims = {};
      const joinFields = {};
      let moneyRowCount = 0;
      const colCache = new Map();
      for (const h of parsed.headers) {
        if (curColsSet.has(h)) { fieldDims[h] = 'attribute'; continue; }
        const vals = parsed.records.map(r => String(r[h] ?? '').trim());
        const pInfo = curPairing.get(h) || { curCol: null, ambiguous: false };
        const hRowCurs = pInfo.curCol ? rowCursByCol.get(pInfo.curCol) : null;
        let savedFmt = null;
        const dim = detectFieldDimension(h, vals, {
          isDocPseudoTable: isDocPseudo,
          rowCurrencies: hRowCurs,
          ambiguousCurrencyColumn: pInfo.ambiguous,
          ambiguousCurrencies: pInfo.ambiguousCurrencies,
          onColFmt: f => { savedFmt = f; },
          onMoneyHits: hits => { if (hits > moneyRowCount) moneyRowCount = hits; }
        });
        fieldDims[h] = dim;
        if (excludedSummaryRows === 0) {
          colCache.set(h, { dataRawAligned: vals, dataFmt: savedFmt });
        }
        if ((dim === 'person' || dim === 'asset' || dim === 'cost_center') && !joinFields[dim]) {
          joinFields[dim] = h;
        }
      }
      const role = classifyFileRole(rel, format, fieldDims, parsed.structurePath, moneyRowCount);
      const id = `file-${fileSeq++}`;
      const moneyField = parsed.headers.find(h => fieldDims[h] === 'money') || null;
      const statusField = parsed.headers.find(h => fieldDims[h] === 'status') || null;

      const numericSummary = computeFileNumericSummary(parsed.headers, fieldDims, joinFields, format, allRecs, parsed.structurePath, {
        dataRows, excludedSummaryRows, currencyCols: curCols, curPairing, rowCursByCol: dataRowCursByCol, colCache
      });
      const columnProfiles = computeColumnProfiles(parsed.headers, allRecs, format, parsed.structurePath);
      const biData = buildCompactBiData(parsed.headers, fieldDims, numericSummary, allRecs);

      const entry = {
        id,
        rel,
        folder,
        name,
        ext,
        format,
        role,
        structurePath: parsed.structurePath,
        hash,
        size: item.size || Buffer.byteLength(String(rawPreview || ''), 'utf8'),
        recordCount: allRecs.length,
        truncated: allRecs.length > 200,
        headers: parsed.headers,
        fieldDims,
        joinFields,
        moneyField,
        statusField,
        numericSummary,
        columnProfiles,
        unprofiledColumnsCount: !isDocPseudo && Array.isArray(parsed.headers) && Array.isArray(columnProfiles)
          ? Math.max(0, parsed.headers.length - columnProfiles.length)
          : 0,
        ...(parsed.messageMeta ? { messageMeta: parsed.messageMeta } : {}),
        biData,
        _allRecords: allRecs,
        records: allRecs.slice(0, 200),
        rawPreview: rawPreview || ''
      };
      parsedFiles.push(entry);

      if (!folderMap.has(folder)) {
        folderMap.set(folder, { path: folder, fileIds: [], formats: new Set(), recordCount: 0 });
      }
      const fm = folderMap.get(folder);
      fm.fileIds.push(id);
      fm.formats.add(format);
      fm.recordCount += entry.recordCount;
    }
  }

  const folders = [...folderMap.values()]
    .sort((a, b) => a.path.localeCompare(b.path))
    .map(f => ({ path: f.path, fileIds: f.fileIds, fileCount: f.fileIds.length, formats: [...f.formats], recordCount: f.recordCount }));

  // Build value sets per file & dimension + unified entity index
  const fileDimValues = new Map();
  const entityMap = new Map();
  const isVeryLargeDrop = parsedFiles.length > 40;

  for (const pf of parsedFiles) {
    const dimSets = {};
    for (const [dim, field] of Object.entries(pf.joinFields)) {
      const vals = new Set();
      const perFileEntCount = isVeryLargeDrop ? new Map() : null;
      for (const rec of pf._allRecords) {
        const rawVal = String(rec.fields[field] ?? '').trim();
        if (!rawVal) continue;
        const normVal = dim === 'person' ? extractEmailKey(rawVal) : rawVal.toUpperCase();
        if (!normVal) continue;
        vals.add(normVal);
        const eKey = `${dim}:${normVal}`;
        let ent = entityMap.get(eKey);
        if (!ent) {
          ent = {
            id: `ent-${entityMap.size + 1}`,
            key: dim === 'person' ? normVal : rawVal,
            normKey: normVal,
            dimension: dim,
            sources: [],
            _fileIdSet: new Set(),
            _fmtSet: new Set()
          };
          entityMap.set(eKey, ent);
        }
        ent._fileIdSet.add(pf.id);
        ent._fmtSet.add(pf.format);
        if (isVeryLargeDrop) {
          const fc = perFileEntCount.get(eKey) || 0;
          if (fc >= 2 || ent.sources.length >= 48) continue;
          perFileEntCount.set(eKey, fc + 1);
        }
        ent.sources.push({
          fileId: pf.id,
          rel: pf.rel,
          folder: pf.folder,
          name: pf.name,
          format: pf.format,
          role: pf.role,
          line: rec.line,
          citation: `[line ${rec.line} · ${pf.rel}]`,
          matchedField: field,
          fields: rec.fields
        });
      }
      dimSets[dim] = vals;
    }
    fileDimValues.set(pf.id, dimSets);
  }

  // Infer cross-format join edges using inverted value indexes (avoids O(N^2) blowups at 100-2000 files)
  const rawEdges = [];
  const dimsOrder = ['person', 'asset', 'cost_center'];
  const genericWords = new Set(['active', 'inactive', 'suspended', 'deployed', 'returned', 'true', 'false', 'yes', 'no', 'pro', 'info', 'warn', 'error', 'engineering', 'operations', 'field systems', 'internal', 'production', 'edge', 'former', 'maintainer', 'lead', 'engineer', 'specialist', 'offboard_complete']);
  const isLargeDrop = parsedFiles.length > 25;
  const maxPostingsPerVal = isLargeDrop ? Math.max(12, Math.floor(parsedFiles.length * 0.35)) : parsedFiles.length;

  // 1. Semantic dimension edges via inverted index
  for (const dim of dimsOrder) {
    const inv = new Map();
    for (let i = 0; i < parsedFiles.length; i++) {
      const s = (fileDimValues.get(parsedFiles[i].id) || {})[dim];
      if (!s || !s.size) continue;
      for (const v of s) {
        let arr = inv.get(v);
        if (!arr) { arr = []; inv.set(v, arr); }
        arr.push(i);
      }
    }
    const pairShared = new Map();
    for (const [val, idxs] of inv.entries()) {
      if (idxs.length < 2 || idxs.length > maxPostingsPerVal) continue;
      for (let a = 0; a < idxs.length; a++) {
        for (let b = a + 1; b < idxs.length; b++) {
          const pk = `${idxs[a]}:${idxs[b]}`;
          let entry = pairShared.get(pk);
          if (!entry) { entry = { i: idxs[a], j: idxs[b], count: 0, sample: [] }; pairShared.set(pk, entry); }
          entry.count++;
          if (entry.sample.length < 25) entry.sample.push(val);
        }
      }
    }
    for (const entry of pairShared.values()) {
      const fa = parsedFiles[entry.i], fb = parsedFiles[entry.j];
      rawEdges.push({
        fromId: fa.id, toId: fb.id, fromRel: fa.rel, toRel: fb.rel,
        fromFormat: fa.format, toFormat: fb.format, dimension: dim,
        fromField: fa.joinFields[dim], toField: fb.joinFields[dim],
        sharedCount: entry.count, sharedKeys: entry.sample.sort()
      });
    }
  }

  // 2. Value-overlap fingerprinting via inverted index across unmatched columns (emp_ref <-> uid, ip <-> ip)
  const colEntries = [];
  const valInv = new Map();
  for (let i = 0; i < parsedFiles.length; i++) {
    const pf = parsedFiles[i];
    for (const hd of pf.headers) {
      const dm = pf.fieldDims[hd];
      if (dm === 'money' || dm === 'status' || dm === 'person' || dm === 'asset' || dm === 'cost_center') continue;
      const vals = new Set();
      for (const r of pf.records) {
        const raw = String(r.fields[hd] ?? '').trim();
        if (!raw || raw.length < 3 || /^\$?\d+(\.\d+)?$/.test(raw)) continue;
        const low = raw.toLowerCase();
        if (genericWords.has(low)) continue;
        vals.add(low);
      }
      if (vals.size < 2) continue;
      const colIdx = colEntries.length;
      colEntries.push({ fileIdx: i, field: hd, size: vals.size });
      for (const v of vals) {
        let arr = valInv.get(v);
        if (!arr) { arr = []; valInv.set(v, arr); }
        arr.push(colIdx);
      }
    }
  }
  const colPairShared = new Map();
  for (const [val, cIdxs] of valInv.entries()) {
    if (cIdxs.length < 2 || cIdxs.length > maxPostingsPerVal) continue;
    for (let a = 0; a < cIdxs.length; a++) {
      for (let b = a + 1; b < cIdxs.length; b++) {
        const ca = colEntries[cIdxs[a]], cb = colEntries[cIdxs[b]];
        if (ca.fileIdx === cb.fileIdx) continue;
        const lo = ca.fileIdx < cb.fileIdx ? cIdxs[a] : cIdxs[b];
        const hi = ca.fileIdx < cb.fileIdx ? cIdxs[b] : cIdxs[a];
        const pk = `${lo}:${hi}`;
        let entry = colPairShared.get(pk);
        if (!entry) { entry = { lo, hi, count: 0, sample: [] }; colPairShared.set(pk, entry); }
        entry.count++;
        if (entry.sample.length < 25) entry.sample.push(val);
      }
    }
  }
  for (const entry of colPairShared.values()) {
    const ca = colEntries[entry.lo], cb = colEntries[entry.hi];
    const minSize = Math.min(ca.size, cb.size);
    if (entry.count >= 2 && entry.count / Math.max(1, minSize) >= 0.35) {
      const fa = parsedFiles[ca.fileIdx], fb = parsedFiles[cb.fileIdx];
      rawEdges.push({
        fromId: fa.id, toId: fb.id, fromRel: fa.rel, toRel: fb.rel,
        fromFormat: fa.format, toFormat: fb.format, dimension: 'value_overlap',
        fromField: ca.field, toField: cb.field,
        sharedCount: entry.count, sharedKeys: entry.sample.sort()
      });
      if (!fa.joinFields.value_overlap) fa.joinFields.value_overlap = ca.field;
      if (!fb.joinFields.value_overlap) fb.joinFields.value_overlap = cb.field;
    }
  }

  // Cap edges cleanly on large drops (>25 files) so 400-700 files never bloat memory or HTML
  const totalEdgesInferred = rawEdges.length;
  let edges;
  if (!isLargeDrop) {
    edges = rawEdges.map((e, idx) => ({ id: `edge-${idx + 1}`, ...e }));
  } else {
    rawEdges.sort((a, b) => (b.sharedCount - a.sharedCount) || (a.dimension === 'value_overlap' ? 1 : -1));
    const perFile = new Map();
    const kept = [];
    const MAX_PER_FILE = 8;
    const MAX_TOTAL_EDGES = 1200;
    for (const e of rawEdges) {
      if (kept.length >= MAX_TOTAL_EDGES) break;
      const ca = perFile.get(e.fromId) || 0;
      const cb = perFile.get(e.toId) || 0;
      if (ca >= MAX_PER_FILE && cb >= MAX_PER_FILE) continue;
      perFile.set(e.fromId, ca + 1);
      perFile.set(e.toId, cb + 1);
      kept.push({ id: `edge-${kept.length + 1}`, ...e });
    }
    edges = kept;
  }

  // Unified entities sorted by richness (most cross-format links first); slim source copies on large drops
  const entities = [...entityMap.values()].map(e => {
    const fileSet = e._fileIdSet || new Set(e.sources.map(s => s.fileId));
    const fmtSet = e._fmtSet || new Set(e.sources.map(s => s.format));
    const { _fileIdSet, _fmtSet, ...cleanEnt } = e;
    return {
      ...cleanEnt,
      fileCount: fileSet.size,
      formats: [...fmtSet],
      fileIds: [...fileSet]
    };
  }).sort((a, b) => (b.fileCount - a.fileCount) || a.key.localeCompare(b.key));
  if (parsedFiles.length > 40) {
    let cumBiRows = 0;
    for (const pf of parsedFiles) {
      if (pf.rawPreview && pf.rawPreview.length > 600) pf.rawPreview = pf.rawPreview.slice(0, 600);
      if (pf.biData && pf.biData.rows) {
        if (pf.biData.rows.length > 3000) {
          pf.biData = { ...pf.biData, rows: pf.biData.rows.slice(0, 3000), truncatedBi: true };
        }
        if (cumBiRows + pf.biData.rows.length > 30000) pf.biData = null;
        else cumBiRows += pf.biData.rows.length;
      }
      if (pf.records && pf.records.length > 80) {
        pf.records = pf.records.slice(0, 80);
        pf.truncated = true;
      }
      if (Array.isArray(pf.columnProfiles) && pf.columnProfiles.length) {
        pf.columnProfiles = pf.columnProfiles.slice(0, 12).map(cp => ({
          ...cp,
          topValues: Array.isArray(cp.topValues) ? cp.topValues.slice(0, 2) : []
        }));
        if (Array.isArray(pf.headers)) {
          pf.unprofiledColumnsCount = Math.max(0, pf.headers.length - pf.columnProfiles.length);
        }
      }
    }
    const maxEntities = 600;
    if (entities.length > maxEntities) entities.length = maxEntities;
    for (let ei = 0; ei < entities.length; ei++) {
      const en = entities[ei];
      if (en.sources.length > 16) en.sources = en.sources.slice(0, 16);
      if (ei >= 100) {
        en.sources = en.sources.map(({ fields, ...rest }) => ({ ...rest, fields: {} }));
      }
    }
  }

  // Deterministic cross-format contradiction & exception analysis (0 AI calls)
  const findings = [];
  const recoverableByCurrency = {};

  const billingFiles = parsedFiles.filter(f => f.role === 'billing' && f.joinFields.person);
  const identityFiles = parsedFiles.filter(f => f.role === 'identity' && f.joinFields.person);
  const offboardFiles = parsedFiles.filter(f => f.role === 'offboarding' && f.joinFields.person);
  const inventoryFiles = parsedFiles.filter(f => f.role === 'inventory' && f.joinFields.asset);
  const exceptionFiles = parsedFiles.filter(f => f.role === 'exception' && f.joinFields.person);

  const inactiveRe = /^(suspended|inactive|disabled|terminated|offboarded|revoked)$/i;
  const activeRe = /^(active|enabled|deployed|assigned)$/i;

  const identityByPerson = new Map();
  for (const f of identityFiles) {
    for (const r of f._allRecords) {
      const k = extractEmailKey(r.fields[f.joinFields.person]);
      if (k) identityByPerson.set(k, { file: f, rec: r, status: f.statusField ? String(r.fields[f.statusField] || '') : '' });
    }
  }

  const offboardByPerson = new Map();
  for (const f of offboardFiles) {
    for (const r of f._allRecords) {
      const k = extractEmailKey(r.fields[f.joinFields.person]);
      if (k) offboardByPerson.set(k, { file: f, rec: r });
    }
  }

  const exceptionByPerson = new Map();
  for (const f of exceptionFiles) {
    for (const r of f._allRecords) {
      const k = extractEmailKey(r.fields[f.joinFields.person]);
      if (k) exceptionByPerson.set(k, { file: f, rec: r });
    }
  }

  function compactFindingSources(srcs, priorityFileIds = []) {
    if (!Array.isArray(srcs) || !srcs.length) return [];
    if (!isVeryLargeDrop && srcs.length <= 16) return srcs;
    const prio = new Set((priorityFileIds || []).filter(Boolean));
    const ordered = prio.size
      ? [...srcs.filter(s => prio.has(s.fileId)), ...srcs.filter(s => !prio.has(s.fileId))]
      : srcs;
    const out = [];
    const perFile = new Map();
    for (const s of ordered) {
      if (out.length >= 12) break;
      const cnt = perFile.get(s.fileId) || 0;
      if (cnt >= 2) continue;
      perFile.set(s.fileId, cnt + 1);
      if (isVeryLargeDrop && s.fields && typeof s.fields === 'object') {
        const slimFields = {};
        let kCount = 0;
        for (const [k, v] of Object.entries(s.fields)) {
          if (kCount >= 10) break;
          const sv = String(v ?? '').trim();
          if (!sv) continue;
          slimFields[k] = sv.length > 160 ? sv.slice(0, 160) : sv;
          kCount++;
        }
        out.push({ ...s, fields: slimFields });
      } else {
        out.push(s);
      }
    }
    return out;
  }

  function personSources(email, priorityFileIds = []) {
    const ent = entityMap.get(`person:${email}`);
    return compactFindingSources(ent ? ent.sources : [], priorityFileIds);
  }

  // 1. Billing vs Identity + Offboarding + Markdown Exceptions + Duplicate lines
  for (const bf of billingFiles) {
    const bfDataRows = bf._allRecords.filter(r => !isSummaryRow(r.fields, bf.headers));
    const bfCurCols = detectCurrencyColumns(bf.headers, bfDataRows);
    const bfCurPair = bf.moneyField ? buildCurrencyColumnPairing(bf.headers, bfCurCols, bfDataRows).get(bf.moneyField) : null;
    const bfCurCol = bfCurPair && bfCurPair.curCol ? bfCurPair.curCol : null;
    const bfRowCurs = bfCurCol ? bfDataRows.map(r => r.fields[bfCurCol]) : null;
    const bfMoneyHdrCur = bf.moneyField ? detectHeaderCurrency(bf.moneyField) : null;
    const bfMoneyFmt = bf.moneyField
      ? analyzeColumnNumberFormat(bfDataRows.map(r => r.fields[bf.moneyField]), {
          header: bf.moneyField,
          rowCurrencies: bfRowCurs,
          ...(bfCurPair && bfCurPair.ambiguous ? { ambiguousCurrencyColumn: true, ambiguousCurrencies: bfCurPair.ambiguousCurrencies } : {})
        })
      : null;
    const bfMoneyDc = bfMoneyFmt ? bfMoneyFmt.decimalComma : undefined;
    const bfMoneyUnreadableFmt = Boolean(bfMoneyFmt && (bfMoneyFmt.mixedNumberFormat || bfMoneyFmt.ambiguousNumberFormat || bfMoneyFmt.ambiguousCurrencyColumn));
    const rowCurrencyOf = rec => {
      if (!bf.moneyField) return 'USD';
      const rawVal = rec.fields[bf.moneyField];
      const cellC = detectCellCurrency(rawVal);
      const sibC = bfCurCol ? normalizeCurrencyCode(rec.fields[bfCurCol], { allowUnknown: true }) : null;
      if (cellC) return resolveEffectiveCellCurrency(rawVal, cellC, sibC, bfMoneyHdrCur);
      if (sibC) return sibC;
      if (bfMoneyHdrCur) return bfMoneyHdrCur;
      if (bfMoneyFmt && !bfMoneyFmt.mixedCurrency && bfMoneyFmt.currency) return bfMoneyFmt.currency;
      if (bfCurCol || (bfCurPair && bfCurPair.ambiguous)) return 'UNKNOWN';
      return 'USD';
    };
    const seenCounts = new Map();
    const dupFindingByPerson = new Map();
    for (const rec of bf._allRecords) {
      if (isSummaryRow(rec.fields, bf.headers)) continue;
      const person = extractEmailKey(rec.fields[bf.joinFields.person]);
      if (!person) continue;
      const rawMoneyVal = bf.moneyField ? rec.fields[bf.moneyField] : null;
      const cellCurRaw = bf.moneyField ? detectCellCurrency(rawMoneyVal) : null;
      const rowCurRaw = bfCurCol ? normalizeCurrencyCode(rec.fields[bfCurCol], { allowUnknown: true }) : null;
      const effCellCur = cellCurRaw ? resolveEffectiveCellCurrency(rawMoneyVal, cellCurRaw, rowCurRaw, bfMoneyHdrCur) : null;
      const hasRowHdrCurConflict = Boolean(bfMoneyHdrCur && effCellCur && effCellCur !== bfMoneyHdrCur);
      const cents = (bf.moneyField && !bfMoneyUnreadableFmt && !hasRowHdrCurConflict) ? parseMoneyCents(rawMoneyVal, { decimalComma: bfMoneyDc }) : null;
      const cur = rowCurrencyOf(rec);
      const seatStatus = bf.statusField ? String(rec.fields[bf.statusField] || '') : 'Active';
      const count = (seenCounts.get(person) || 0) + 1;
      seenCounts.set(person, count);

      if (count >= 2) {
        if (cents !== null) addCurrencyCents(recoverableByCurrency, cur, cents);
        const existingDup = dupFindingByPerson.get(person);
        if (existingDup) {
          if (cents !== null) {
            existingDup.costByCurrency = existingDup.costByCurrency || {};
            addCurrencyCents(existingDup.costByCurrency, cur, cents);
            const dCurs = Object.keys(existingDup.costByCurrency);
            existingDup.costCurrency = dCurs.length === 1 ? dCurs[0] : null;
            existingDup.costCents = dCurs.length === 1 ? existingDup.costByCurrency[dCurs[0]] : null;
          }
          const dupCostTxt = existingDup.costByCurrency && Object.keys(existingDup.costByCurrency).length
            ? formatCurrencyMap(existingDup.costByCurrency, { suffix: '/mo' })
            : '';
          existingDup.summary = `${person} is billed ${count} times in ${bf.rel}${dupCostTxt ? ` (+${dupCostTxt} extra)` : ''}`;
          existingDup.defaultOpts.a = `Remove duplicate seat lines for ${person} and request ${dupCostTxt ? dupCostTxt + ' ' : ''}credit`;
          if (existingDup.citations.length < 12) existingDup.citations.push(`[line ${rec.line} · ${bf.rel}]`);
          continue;
        }
        const srcs = personSources(person, [bf.id]);
        const costTxt = cents !== null ? fmtCurrencyCents(cents, cur) + '/mo' : '';
        const dupFinding = {
          id: `find-${findings.length + 1}`,
          kind: 'duplicate_seat',
          severity: 'conflict',
          label: 'Duplicate Billing Line',
          entityKey: person,
          primaryRel: bf.rel,
          dimension: 'person',
          costCents: cents,
          costCurrency: cents !== null ? cur : null,
          ...(cents !== null ? { costByCurrency: { [cur]: cents } } : {}),
          summary: `${person} is billed ${count === 2 ? 'twice' : count + ' times'} in ${bf.rel}${costTxt ? ` (+${costTxt} extra)` : ''}`,
          fileIds: [...new Set([bf.id, ...srcs.map(s => s.fileId)])],
          formats: [...new Set([bf.format, ...srcs.map(s => s.format)])],
          citations: srcs.filter(s => s.fileId === bf.id).map(s => s.citation).slice(0, 12),
          sources: srcs,
          defaultOpts: {
            a: `Remove duplicate seat line for ${person} and request ${costTxt ? costTxt + ' ' : ''}credit`,
            b: `Keep both lines (intentional dual allocation for ${person})`,
            c: `Defer — confirm with department cost-center owner`
          }
        };
        dupFindingByPerson.set(person, dupFinding);
        findings.push(dupFinding);
        continue;
      }

      const idEntry = identityByPerson.get(person);
      const offEntry = offboardByPerson.get(person);
      const excEntry = exceptionByPerson.get(person);
      const isBilledActive = !seatStatus || activeRe.test(seatStatus);
      const seatCostTxt = cents !== null ? fmtCurrencyCents(cents, cur) + '/mo' : '';

      if (isBilledActive && ((idEntry && inactiveRe.test(idEntry.status)) || offEntry)) {
        const srcs = personSources(person, [bf.id, idEntry && idEntry.file.id, offEntry && offEntry.file.id]);
        if (cents !== null) addCurrencyCents(recoverableByCurrency, cur, cents);
        const whyParts = [];
        if (idEntry && inactiveRe.test(idEntry.status)) whyParts.push(`${idEntry.file.format} ${idEntry.status}`);
        if (offEntry) whyParts.push(`${offEntry.file.format} offboarding closed`);
        findings.push({
          id: `find-${findings.length + 1}`,
          kind: 'offboarded_billed',
          severity: 'conflict',
          label: 'Offboarded Account Billed Active',
          entityKey: person,
          primaryRel: bf.rel,
          dimension: 'person',
          costCents: cents,
          costCurrency: cents !== null ? cur : null,
          ...(cents !== null ? { costByCurrency: { [cur]: cents } } : {}),
          summary: `${person} is billed ${seatStatus || 'Active'} in ${bf.format} (${seatCostTxt || 'seat'}) while ${whyParts.join(' & ')}`,
          fileIds: [...new Set(srcs.map(s => s.fileId))],
          formats: [...new Set(srcs.map(s => s.format))],
          citations: srcs.map(s => s.citation),
          sources: srcs,
          defaultOpts: {
            a: `Cancel ${person}'s seat in vendor billing (${seatCostTxt || 'reclaim'}) and log receipt`,
            b: `Keep seat active temporarily and document retention exception`,
            c: `Defer — confirm final revocation date with IT & Finance`
          }
        });
      } else if (identityFiles.length > 0 && !idEntry) {
        const srcs = personSources(person, [bf.id, excEntry && excEntry.file.id]);
        if (excEntry) {
          findings.push({
            id: `find-${findings.length + 1}`,
            kind: 'verified_exception',
            severity: 'exception',
            label: 'Documented Exception',
            entityKey: person,
            primaryRel: bf.rel,
            dimension: 'person',
            costCents: null,
            costCurrency: null,
            summary: `${person} is absent from ${identityFiles[0].format} directory, but excused in ${excEntry.file.rel} (${excEntry.rec.fields['Exception Type'] || 'approved exception'})`,
            fileIds: [...new Set(srcs.map(s => s.fileId))],
            formats: [...new Set(srcs.map(s => s.format))],
            citations: srcs.map(s => s.citation),
            sources: srcs,
            defaultOpts: {
              a: `Keep exception active through approved expiry date`,
              b: `Revoke exception early and remove seat (${seatCostTxt || 'seat'})`,
              c: `Defer — verify renewal window with sponsor`
            }
          });
        } else {
          if (cents !== null) addCurrencyCents(recoverableByCurrency, cur, cents);
          findings.push({
            id: `find-${findings.length + 1}`,
            kind: 'ghost_seat',
            severity: 'conflict',
            label: 'Ghost Billed Seat',
            entityKey: person,
            primaryRel: bf.rel,
            dimension: 'person',
            costCents: cents,
            costCurrency: cents !== null ? cur : null,
            ...(cents !== null ? { costByCurrency: { [cur]: cents } } : {}),
            summary: `${person} is billed in ${bf.format} (${seatCostTxt || 'seat'}) with no record in ${identityFiles[0].format} SSO or exception notes`,
            fileIds: [...new Set(srcs.map(s => s.fileId))],
            formats: [...new Set(srcs.map(s => s.format))],
            citations: srcs.map(s => s.citation),
            sources: srcs,
            defaultOpts: {
              a: `Remove ghost seat for ${person} and reclaim ${seatCostTxt || 'cost'}`,
              b: `Add ${person} to renewal-exceptions.md as an authorized external seat`,
              c: `Defer — verify account owner with department lead`
            }
          });
        }
      }
    }
  }

  // 2. Unreturned Hardware Drift (XML/TSV inventory vs JSON SSO / JSONL offboarding)
  for (const inv of inventoryFiles) {
    for (const rec of inv._allRecords) {
      const asset = String(rec.fields[inv.joinFields.asset] || '').trim();
      const status = inv.statusField ? String(rec.fields[inv.statusField] || '') : '';
      const person = inv.joinFields.person ? extractEmailKey(rec.fields[inv.joinFields.person]) : '';
      if (!asset || !activeRe.test(status)) continue;
      const idEntry = person ? identityByPerson.get(person) : null;
      const offEntry = person ? offboardByPerson.get(person) : null;
      if ((idEntry && inactiveRe.test(idEntry.status)) || offEntry) {
        const assetEnt = entityMap.get(`asset:${asset.toUpperCase()}`);
        const combined = [...(assetEnt ? assetEnt.sources : []), ...(person ? personSources(person) : [])];
        const seenCit = new Set();
        const dedup = compactFindingSources(combined.filter(s => {
          const k = `${s.fileId}:${s.line}`;
          if (seenCit.has(k)) return false;
          seenCit.add(k);
          return true;
        }), [inv.id, idEntry && idEntry.file.id, offEntry && offEntry.file.id]);
        findings.push({
          id: `find-${findings.length + 1}`,
          kind: 'hardware_drift',
          severity: 'drift',
          label: 'Unreturned Hardware',
          entityKey: `${asset}${person ? ' · ' + person : ''}`,
          primaryRel: inv.rel,
          dimension: 'asset',
          costCents: null,
          summary: `${asset} (${rec.fields.model || 'device'}) is still marked ${status} in ${inv.format} even though ${person} is offboarded/suspended`,
          fileIds: [...new Set(dedup.map(s => s.fileId))],
          formats: [...new Set(dedup.map(s => s.format))],
          citations: dedup.map(s => s.citation),
          sources: dedup,
          defaultOpts: {
            a: `Open hardware retrieval & remote lock for ${asset} (${person})`,
            b: `Update ${inv.name} status to Returned (physical intake confirmed)`,
            c: `Defer — confirm device handoff with manager`
          }
        });
      }
    }
  }

  // 3. Stale Public Website Listings (HTML public pages vs JSON SSO / JSONL offboarding)
  const publicFiles = parsedFiles.filter(f => f.role === 'public_web');
  const seenPublicStale = new Set();
  for (const pf of publicFiles) {
    if (!pf.joinFields.person) continue;
    for (const rec of pf._allRecords) {
      const person = extractEmailKey(rec.fields[pf.joinFields.person]);
      if (!person || !isWholeEmail(person)) continue;
      const dedupKey = `${pf.id}:${person}`;
      if (seenPublicStale.has(dedupKey)) continue;
      const idEntry = identityByPerson.get(person);
      const offEntry = offboardByPerson.get(person);
      if ((idEntry && inactiveRe.test(idEntry.status)) || offEntry) {
        seenPublicStale.add(dedupKey);
        const srcs = personSources(person);
        const whyParts = [];
        if (idEntry && inactiveRe.test(idEntry.status)) whyParts.push(`${idEntry.file.format} ${idEntry.status}`);
        if (offEntry) whyParts.push(`${offEntry.file.format} offboarding closed`);
        const sectionVal = rec.fields['Page Section'] || rec.fields.section || rec.fields.Department || rec.fields.department || pf.name;
        findings.push({
          id: `find-${findings.length + 1}`,
          kind: 'stale_public_contact',
          severity: 'drift',
          label: 'Stale Public Web Listing',
          entityKey: person,
          primaryRel: pf.rel,
          dimension: 'person',
          costCents: null,
          summary: `${person} is still listed publicly in ${pf.rel} (${sectionVal}) even though ${whyParts.join(' & ')}`,
          fileIds: [...new Set(srcs.map(s => s.fileId))],
          formats: [...new Set(srcs.map(s => s.format))],
          citations: srcs.map(s => s.citation),
          sources: srcs,
          defaultOpts: {
            a: `Open webmaster ticket to remove ${person} from ${pf.name} (${sectionVal})`,
            b: `Replace ${person} with active department owner on ${pf.name}`,
            c: `Defer — confirm public listing handoff with communications/team lead`
          }
        });
      }
    }
  }

  // 4. Public Services with No Internal Owner (gated strictly on having internal catalog/owner files + >=1 matched service)
  const catalogFiles = parsedFiles.filter(f => f.role === 'catalog');
  if (publicFiles.length > 0 && catalogFiles.length > 0) {
    const knownServices = new Set();
    for (const cf of catalogFiles) {
      const svcCol = cf.headers.find(hd => /^(service|name|service_name|app|application|system|product|platform)$/i.test(normHeader(hd)));
      if (!svcCol) continue;
      for (const r of cf._allRecords) {
        const sv = String(r.fields[svcCol] ?? '').trim().toLowerCase();
        if (sv && sv.length >= 2) knownServices.add(sv);
      }
    }
    const blankContactRe = /^(|tbd|unassigned|none|n\/a|unknown|-|—)$/i;
    const seenUnownedSvc = new Set();
    for (const pf of publicFiles) {
      const svcCol = pf.headers.find(hd => /(public_service|service|program|system|product|platform)/i.test(normHeader(hd)));
      if (!svcCol || !knownServices.size) continue;
      const matchedInFile = pf._allRecords.some(r => knownServices.has(String(r.fields[svcCol] ?? '').trim().toLowerCase()));
      if (!matchedInFile) continue; // Guard against false positives on non-service tables
      const contactCol = pf.joinFields.person || pf.headers.find(hd => /(contact|owner|email|lead)/i.test(normHeader(hd)));
      for (const rec of pf._allRecords) {
        const svcRaw = String(rec.fields[svcCol] ?? '').trim();
        const svcLow = svcRaw.toLowerCase();
        if (!svcLow || seenUnownedSvc.has(`${pf.id}:${svcLow}`)) continue;
        const contactRaw = contactCol ? String(rec.fields[contactCol] ?? '').trim() : '';
        const contactEmail = contactRaw ? extractEmailKey(contactRaw) : '';
        const hasCatalogMatch = knownServices.has(svcLow);
        const hasActiveIdentity = contactEmail && isWholeEmail(contactEmail) && identityByPerson.has(contactEmail) && !inactiveRe.test(identityByPerson.get(contactEmail).status);
        const isBlankContact = blankContactRe.test(contactRaw);
        if (!hasCatalogMatch && (isBlankContact || !hasActiveIdentity)) {
          seenUnownedSvc.add(`${pf.id}:${svcLow}`);
          const srcEntry = {
            fileId: pf.id,
            rel: pf.rel,
            folder: pf.folder,
            name: pf.name,
            format: pf.format,
            role: pf.role,
            line: rec.line,
            citation: `[line ${rec.line} · ${pf.rel}]`,
            matchedField: svcCol,
            fields: rec.fields
          };
          const srcs = [srcEntry];
          const sectionVal = rec.fields['Page Section'] || rec.fields.section || pf.name;
          findings.push({
            id: `find-${findings.length + 1}`,
            kind: 'unowned_public_service',
            severity: 'drift',
            label: 'Unowned Public Service',
            entityKey: svcRaw,
            primaryRel: pf.rel,
            dimension: 'service',
            costCents: null,
            summary: `${svcRaw} is advertised publicly in ${pf.rel} (${sectionVal}) with ${isBlankContact ? 'no listed contact' : `unmatched contact ${contactRaw}`} and no owner in internal service catalog (${catalogFiles.map(c => c.name).slice(0, 2).join(', ')})`,
            fileIds: [pf.id, ...catalogFiles.slice(0, 1).map(c => c.id)],
            formats: [...new Set([pf.format, ...catalogFiles.slice(0, 1).map(c => c.format)])],
            citations: [srcEntry.citation],
            sources: srcs,
            defaultOpts: {
              a: `Assign an internal cost-center owner for ${svcRaw} and add it to the service catalog`,
              b: `Open webmaster ticket to retire or remove ${svcRaw} from ${pf.name}`,
              c: `Defer — verify external/partner ownership with communications lead`
            }
          });
        }
      }
    }
  }

  // Compute full-sheet cost-center/department rollup across ALL rows before truncating preview records
  const ccMap = new Map();
  let globalSignCents = null;
  for (const pf of parsedFiles) {
    if (pf.format === 'INI') {
      for (const r of pf._allRecords || []) {
        if (/signed_decision_over_usd/i.test(String((r.fields && r.fields.key) || ''))) {
          const c = parseMoneyCents(r.fields.value);
          if (c !== null) globalSignCents = c;
        }
      }
    }
  }
  const ensureCc = cc => {
    const k = String(cc || '').trim().toUpperCase();
    if (!k || SUMMARY_ROW_RE.test(k)) return null;
    if (!ccMap.has(k)) {
      ccMap.set(k, {
        costCenter: k, department: '', service: '', owner: '',
        approvedSeats: null, targetCents: null, capCents: null, signThresholdCents: null,
        billedSeats: 0, billedCents: 0, actualCents: 0, hasActual: false,
        targetByCurrency: {}, capByCurrency: {}, billedByCurrency: {}, actualByCurrency: {},
        matchedCcPattern: COST_CENTER_RE.test(k),
        sources: new Set()
      });
    }
    return ccMap.get(k);
  };
  for (const pf of parsedFiles) {
    const ccField = pf.joinFields && pf.joinFields.cost_center;
    if (!ccField) continue;
    const normMap = new Map((pf.headers || []).map(hd => [splitHeaderWords(hd), hd]));
    const findH = re => { for (const [nh, orig] of normMap.entries()) if (re.test(nh)) return orig; return null; };
    const deptH = findH(/^(department|dept|division|org_unit)$/);
    const svcH = findH(/^(service|program|system|category)$/);
    const ownH = findH(/(owner_email|finance_lead|approver_email|billing_contact|^owner$)/);
    const apprH = findH(/approved_seats/);
    const targetH = findH(/(q\d_target|target_usd|forecast)/);
    const capH = findH(/(monthly_cap|monthly_budget|^budget$|budget_usd|annual_budget|allocated)/);
    const actualH = findH(/(^actual$|^actuals$|actual_usd|actual_spend|^spend$|^amount$|ytd_actual|total_spend)/);
    const signH = findH(/sign_threshold/);
    const dataRowsCc = (pf._allRecords || []).filter(r => !isSummaryRow(r.fields, pf.headers));
    const pfCurCols = detectCurrencyColumns(pf.headers, dataRowsCc);
    const pfCurPairing = buildCurrencyColumnPairing(pf.headers, pfCurCols, dataRowsCc);
    const pfRowCursByCol = new Map();
    for (const cc of pfCurCols) pfRowCursByCol.set(cc, dataRowsCc.map(r => r.fields[cc]));
    const fmtForCol = colH => {
      if (!colH) return null;
      const pi = pfCurPairing.get(colH) || { curCol: null, ambiguous: false };
      return analyzeColumnNumberFormat(dataRowsCc.map(r => r.fields[colH]), {
        header: colH,
        rowCurrencies: pi.curCol ? pfRowCursByCol.get(pi.curCol) : null,
        ...(pi.ambiguous ? { ambiguousCurrencyColumn: true, ambiguousCurrencies: pi.ambiguousCurrencies } : {})
      });
    };
    const targetFmt = fmtForCol(targetH);
    const capFmt = fmtForCol(capH);
    const actualFmt = fmtForCol(actualH);
    const moneyFmt = fmtForCol(pf.moneyField);
    const signFmt = fmtForCol(signH);
    const cellCur = (rec, colH, colFmt) => {
      const pi = pfCurPairing.get(colH) || { curCol: null, ambiguous: false };
      const hdrC = detectHeaderCurrency(colH);
      const rawV = rec.fields[colH];
      const cellC = detectCellCurrency(rawV);
      const sibC = pi.curCol ? normalizeCurrencyCode(rec.fields[pi.curCol], { allowUnknown: true }) : null;
      if (cellC) return resolveEffectiveCellCurrency(rawV, cellC, sibC, hdrC);
      if (sibC) return sibC;
      if (hdrC) return hdrC;
      if (colFmt && !colFmt.mixedCurrency && colFmt.currency) return colFmt.currency;
      return (pi.curCol || pi.ambiguous) ? 'UNKNOWN' : 'USD';
    };
    const badColFmt = fmt => Boolean(fmt && (fmt.mixedNumberFormat || fmt.ambiguousNumberFormat || fmt.ambiguousCurrencyColumn));
    for (const r of pf._allRecords || []) {
      if (isSummaryRow(r.fields, pf.headers)) continue;
      const row = ensureCc(r.fields[ccField]);
      if (!row) continue;
      row.sources.add(pf.format);
      if (deptH && r.fields[deptH] && !row.department) row.department = r.fields[deptH];
      if (svcH && r.fields[svcH] && !row.service) row.service = r.fields[svcH];
      if (ownH && r.fields[ownH] && !row.owner) row.owner = r.fields[ownH];
      if (apprH && r.fields[apprH] != null && r.fields[apprH] !== '') {
        const n = Number(r.fields[apprH]);
        if (Number.isFinite(n)) row.approvedSeats = n;
      }
      if (targetH && r.fields[targetH] && !badColFmt(targetFmt)) {
        const c = parseMoneyCents(r.fields[targetH], { decimalComma: targetFmt && targetFmt.decimalComma });
        if (c !== null) addCurrencyCents(row.targetByCurrency, cellCur(r, targetH, targetFmt), c);
      }
      if (capH && r.fields[capH] && !badColFmt(capFmt)) {
        const c = parseMoneyCents(r.fields[capH], { decimalComma: capFmt && capFmt.decimalComma });
        if (c !== null) addCurrencyCents(row.capByCurrency, cellCur(r, capH, capFmt), c);
      }
      if (signH && r.fields[signH]) {
        const c = parseMoneyCents(r.fields[signH], { decimalComma: signFmt && signFmt.decimalComma });
        if (c !== null) row.signThresholdCents = c;
      }
      if (pf.role === 'billing') {
        row.billedSeats++;
        const mc = (pf.moneyField && !badColFmt(moneyFmt))
          ? parseMoneyCents(r.fields[pf.moneyField], { decimalComma: moneyFmt && moneyFmt.decimalComma })
          : null;
        if (mc !== null) addCurrencyCents(row.billedByCurrency, cellCur(r, pf.moneyField, moneyFmt), mc);
      } else if (actualH && r.fields[actualH] && !badColFmt(actualFmt)) {
        const ac = parseMoneyCents(r.fields[actualH], { decimalComma: actualFmt && actualFmt.decimalComma });
        if (ac !== null) { addCurrencyCents(row.actualByCurrency, cellCur(r, actualH, actualFmt), ac); row.hasActual = true; }
      }
    }
  }
  const singleCurOrNull = byCur => {
    const ks = Object.keys(byCur || {});
    return ks.length === 1 ? byCur[ks[0]] : (ks.length === 0 ? 0 : null);
  };
  const costCenterRollup = [...ccMap.values()]
    .sort((a, b) => a.costCenter.localeCompare(b.costCenter))
    .map(r => {
      const targetKeys = Object.keys(r.targetByCurrency);
      const capKeys = Object.keys(r.capByCurrency);
      return {
        costCenter: r.costCenter,
        department: r.department,
        service: r.service,
        owner: r.owner,
        approvedSeats: r.approvedSeats,
        targetCents: targetKeys.length ? singleCurOrNull(r.targetByCurrency) : null,
        targetByCurrency: r.targetByCurrency,
        capCents: capKeys.length ? singleCurOrNull(r.capByCurrency) : null,
        capByCurrency: r.capByCurrency,
        signThresholdCents: r.signThresholdCents ?? globalSignCents,
        billedSeats: r.billedSeats,
        billedCents: singleCurOrNull(r.billedByCurrency),
        billedByCurrency: r.billedByCurrency,
        actualCents: singleCurOrNull(r.actualByCurrency),
        actualByCurrency: r.actualByCurrency,
        hasActual: r.hasActual,
        matchedCcPattern: r.matchedCcPattern,
        formats: [...r.sources]
      };
    });

  // Conservative whole-message triage (full paragraphs + all rows still in memory), then slim paragraph text on very large drops while preserving all cited paragraphs
  const messageTriage = buildMessageTriage(parsedFiles.map(pf => ({
    id: pf.id, rel: pf.rel, format: pf.format, hash: pf.hash, headers: pf.headers, fieldDims: pf.fieldDims, rows: pf._allRecords, messageMeta: pf.messageMeta || null
  })));
  const triageByFileId = new Map((messageTriage.items || []).map(it => [it.fileId, it]));
  const isSlimEmlDrop = parsedFiles.length > EML_SLIM_FILE_THRESHOLD;
  for (const pf of parsedFiles) if (pf.messageMeta) pf.messageMeta = emlSlimMessageMeta(pf.messageMeta, isSlimEmlDrop, triageByFileId.get(pf.id));

  // Strip internal _allRecords before returning model
  for (const pf of parsedFiles) delete pf._allRecords;

  const formats = [...new Set(parsedFiles.map(f => f.format))];
  const conflictFindingsAll = findings.filter(f => f.severity !== 'exception');
  const exceptionFindingsAll = findings.filter(f => f.severity === 'exception');
  const findingsByKind = {};
  for (const fn of conflictFindingsAll) {
    const k = String(fn.kind || 'finding');
    findingsByKind[k] = (findingsByKind[k] || 0) + 1;
  }
  const totalFindingsCount = findings.length;
  let finalFindings = findings;
  let findingsTruncated = false;
  if (isVeryLargeDrop && findings.length > 250) {
    finalFindings = [...findings]
      .sort((a, b) =>
        (a.severity === 'exception' ? 1 : 0) - (b.severity === 'exception' ? 1 : 0)
        || (Number(b.costCents) || 0) - (Number(a.costCents) || 0)
        || String(a.kind || '').localeCompare(String(b.kind || ''))
        || String(a.entityKey || '').localeCompare(String(b.entityKey || ''))
        || String(a.primaryRel || '').localeCompare(String(b.primaryRel || ''))
      )
      .slice(0, 250);
    findingsTruncated = true;
  }
  const recCurs = sortCurrencyCodes(Object.keys(recoverableByCurrency).filter(k => recoverableByCurrency[k] > 0));
  const hasRecoverable = recCurs.length > 0;
  const recoverableAnnualByCurrency = {};
  for (const k of recCurs) recoverableAnnualByCurrency[k] = recoverableByCurrency[k] * 12;
  const singleRecCur = recCurs.length === 1 ? recCurs[0] : null;
  const recoverableMonthlyCents = singleRecCur ? recoverableByCurrency[singleRecCur] : null;
  const annualizedCents = singleRecCur ? recoverableMonthlyCents * 12 : null;

  const summary = {
    rootName,
    foldersCount: folders.length,
    filesCount: parsedFiles.length,
    formats,
    recordsCount: parsedFiles.reduce((acc, f) => acc + f.recordCount, 0),
    linksCount: edges.length,
    totalEdgesInferred,
    entitiesCount: entities.length,
    findingsCount: conflictFindingsAll.length,
    findingsByKind,
    totalFindingsCount,
    findingsTruncated,
    exceptionsCount: exceptionFindingsAll.length,
    costImpact: hasRecoverable ? {
      currency: singleRecCur,
      currencies: recCurs,
      mixedCurrency: recCurs.length > 1,
      byCurrency: recoverableByCurrency,
      annualizedByCurrency: recoverableAnnualByCurrency,
      monthlyCents: recoverableMonthlyCents,
      annualizedCents,
      monthlyFormatted: formatCurrencyMap(recoverableByCurrency),
      annualizedFormatted: formatCurrencyMap(recoverableAnnualByCurrency)
    } : null
  };

  const md = [
    `### Multi-Format Folder Deconstruction — \`${rootName}\` (Plain Code · 0 AI Calls)`,
    `- **Scanned:** ${summary.filesCount} files across ${summary.foldersCount} folders · **${summary.formats.length} architectures** (${summary.formats.join(', ')}) · **${summary.recordsCount} records**`,
    `- **Inferred Cross-Format Links:** ${summary.linksCount} schema edges connecting ${summary.entitiesCount} unified entities`,
    summary.costImpact
      ? `- **Recoverable Spend:** **${summary.costImpact.monthlyFormatted}/mo** (**${summary.costImpact.annualizedFormatted}/yr** annualized · integer cents) across ${summary.findingsCount} flagged items (${summary.exceptionsCount} documented exception excused)`
      : `- **Cross-Format Findings:** ${summary.findingsCount} flagged items (${summary.exceptionsCount} documented exception)`,
    '',
    '#### Flagged Findings & Exceptions',
    ...finalFindings.slice(0, 80).map(f => `- **${f.label}** (\`${f.entityKey}\`): ${f.summary} — ${f.citations.slice(0, 3).join(' ')}`),
    ...(finalFindings.length > 80 ? [`- *…and ${finalFindings.length - 80} more flagged item(s) in the interactive view.*`] : [])
  ].join('\n');

  return {
    rootName,
    computedBy: 'plain-code (0 AI calls)',
    summary,
    folders,
    files: parsedFiles,
    edges,
    entities,
    findings: finalFindings,
    costCenterRollup,
    messageTriage,
    markdown: md
  };
}

/* ===================== SSRF-Guarded Public Website Snapshot (HTTPS-only, Anonymous) ===================== */

function isPrivateIpv4Octets(a, b, c) {
  if (a === 0) return true;                          // 0.0.0.0/8 (this network)
  if (a === 10) return true;                         // 10.0.0.0/8 (RFC 1918)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true;                        // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true;           // 169.254.0.0/16 (link-local & cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return true;  // 172.16.0.0/12 (RFC 1918)
  if (a === 192 && b === 0 && c === 0) return true;  // 192.0.0.0/24 (IETF protocol)
  if (a === 192 && b === 0 && c === 2) return true;  // 192.0.2.0/24 (TEST-NET-1)
  if (a === 192 && b === 88 && c === 99) return true; // 192.88.99.0/24 (6to4 relay anycast)
  if (a === 192 && b === 168) return true;           // 192.168.0.0/16 (RFC 1918)
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (benchmark)
  if (a === 198 && b === 51 && c === 100) return true;  // 198.51.100.0/24 (TEST-NET-2)
  if (a === 203 && b === 0 && c === 113) return true;   // 203.0.113.0/24 (TEST-NET-3)
  if (a >= 224) return true;                         // 224.0.0.0/4+ (multicast/reserved/broadcast)
  return false;
}

function expandIpv6Words(ip) {
  let clean = String(ip || '').toLowerCase().split('%')[0];
  if (clean.includes('.')) {
    const lastColon = clean.lastIndexOf(':');
    const v4 = clean.slice(lastColon + 1).split('.').map(Number);
    if (v4.length !== 4 || v4.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    clean = `${clean.slice(0, lastColon)}:${hi}:${lo}`;
  }
  const halves = clean.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if ((halves.length === 1 && missing !== 0) || (halves.length === 2 && missing < 0)) return null;
  const parts = halves.length === 2 ? [...left, ...Array(missing).fill('0'), ...right] : left;
  if (parts.length !== 8) return null;
  const words = parts.map(p => parseInt(p, 16));
  if (words.some(w => !Number.isInteger(w) || w < 0 || w > 0xffff)) return null;
  return words;
}

export function isPrivateIp(rawIp) {
  const ip = String(rawIp || '').trim().replace(/^\[|\]$/g, '').split('%')[0];
  const ver = net.isIP(ip);
  if (ver === 4) {
    const octets = ip.split('.').map(Number);
    return isPrivateIpv4Octets(octets[0], octets[1], octets[2]);
  }
  if (ver === 6) {
    const w = expandIpv6Words(ip);
    if (!w) return true;
    const isAllZero = w.every(x => x === 0);
    const isLoopback = w.slice(0, 7).every(x => x === 0) && w[7] === 1;
    if (isAllZero || isLoopback) return true;
    if ((w[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 (unique local)
    if ((w[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 (link-local)
    if ((w[0] & 0xffc0) === 0xfec0) return true; // fec0::/10 (deprecated site-local)
    if ((w[0] & 0xff00) === 0xff00) return true; // ff00::/8 (multicast)
    if (w[0] === 0x2002) return true;            // 2002::/16 (6to4)
    if (w[0] === 0x2001 && w[1] === 0x0000) return true; // 2001::/32 (Teredo)
    if (w[0] === 0x2001 && w[1] === 0x0002 && w[2] === 0x0000) return true; // 2001:2::/48 (benchmark)
    if (w[0] === 0x2001 && (w[1] & 0xfff0) === 0x0010) return true; // 2001:10::/28 (ORCHID)
    if (w[0] === 0x2001 && (w[1] & 0xfff0) === 0x0020) return true; // 2001:20::/28 (ORCHIDv2)
    if (w[0] === 0x2001 && w[1] === 0x0db8) return true; // 2001:db8::/32 (documentation)
    if (w[0] === 0x3fff && (w[1] & 0xf000) === 0x0000) return true; // 3fff::/20 (documentation RFC 9637)
    if (w[0] === 0x5f00) return true;            // 5f00::/16 (SRv6 SIDs)
    if (w[0] === 0x0100 && w[1] === 0 && w[2] === 0 && w[3] === 0) return true; // 100::/64 (discard)
    if (w[0] === 0x0064 && w[1] === 0xff9b && w[2] === 0x0001) return true; // 64:ff9b:1::/48 (local NAT64)
    // ISATAP (interface ID ::0:5efe:a.b.c.d or ::200:5efe:a.b.c.d)
    if ((w[4] === 0 || w[4] === 0x0200) && w[5] === 0x5efe) {
      const a = (w[6] >> 8) & 0xff, b = w[6] & 0xff, c = (w[7] >> 8) & 0xff;
      return isPrivateIpv4Octets(a, b, c);
    }
    // IPv4-mapped (::ffff:a.b.c.d), IPv4-translated (::ffff:0:a.b.c.d), or IPv4-compatible (::a.b.c.d)
    const isV4Mapped = w.slice(0, 5).every(x => x === 0) && (w[5] === 0xffff || w[5] === 0);
    const isV4Translated = w.slice(0, 4).every(x => x === 0) && w[4] === 0xffff && w[5] === 0;
    if (isV4Mapped || isV4Translated) {
      const a = (w[6] >> 8) & 0xff, b = w[6] & 0xff, c = (w[7] >> 8) & 0xff;
      return isPrivateIpv4Octets(a, b, c);
    }
    // NAT64 well-known prefix 64:ff9b::/96
    if (w[0] === 0x0064 && w[1] === 0xff9b && w.slice(2, 6).every(x => x === 0)) {
      const a = (w[6] >> 8) & 0xff, b = w[6] & 0xff, c = (w[7] >> 8) & 0xff;
      return isPrivateIpv4Octets(a, b, c);
    }
    return false;
  }
  return true;
}

export async function assertPublicHttpsUrl(rawUrl, options = {}) {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed) throw Object.assign(new Error('Public HTTPS URL is required'), { status: 400 });
  let u;
  try { u = new URL(trimmed); }
  catch { throw Object.assign(new Error('Invalid URL format'), { status: 400 }); }

  if (u.protocol !== 'https:') {
    throw Object.assign(new Error('Only public https:// URLs are allowed (http://, file://, and other schemes are blocked)'), { status: 400 });
  }
  if (u.username || u.password) {
    throw Object.assign(new Error('URLs with embedded credentials are not allowed'), { status: 400 });
  }
  if (u.port && u.port !== '443') {
    throw Object.assign(new Error(`Non-standard HTTPS port blocked: :${u.port} (only default port 443 is allowed)`), { status: 403 });
  }
  const host = u.hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '').toLowerCase();
  if (!host) throw Object.assign(new Error('URL hostname is required'), { status: 400 });

  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.home.arpa') ||
    host.endsWith('.lan') ||
    host === 'metadata' ||
    host === 'metadata.google.internal' ||
    (!net.isIP(host) && !host.includes('.'))
  ) {
    throw Object.assign(new Error(`Private or local hostname blocked: ${host}`), { status: 403 });
  }

  if (net.isIP(host)) {
    if (isPrivateIp(host)) {
      throw Object.assign(new Error(`Private, loopback, or metadata IP blocked: ${host}`), { status: 403 });
    }
    return { url: u.toString(), host, addresses: [host] };
  }

  if (options.skipDns) return { url: u.toString(), host, addresses: [] };

  let records;
  try {
    const lookupFn = options.lookup || dns.lookup;
    records = await lookupFn(host, { all: true });
  } catch (err) {
    throw Object.assign(new Error(`Could not resolve hostname ${host}: ${err.message}`), { status: 400 });
  }
  if (!Array.isArray(records) || !records.length) {
    throw Object.assign(new Error(`Hostname did not resolve to any IP address: ${host}`), { status: 400 });
  }
  for (const r of records) {
    if (isPrivateIp(r.address)) {
      throw Object.assign(new Error(`Hostname ${host} resolved to a blocked private/internal IP (${r.address})`), { status: 403 });
    }
  }
  return { url: u.toString(), host, addresses: records.map(r => r.address) };
}

function pinnedHttpsGet(targetUrl, pinnedIp, timeoutMs, maxBytes) {
  return new Promise((resolve, reject) => {
    const u = new URL(targetUrl);
    const family = net.isIP(pinnedIp) || 4;
    let settled = false;
    const done = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(deadline);
      if (err) reject(err);
      else resolve(val);
    };
    const cleanHost = u.hostname.replace(/^\[|\]$/g, '');
    const reqOpts = {
      protocol: 'https:',
      hostname: u.hostname,
      port: 443,
      path: `${u.pathname}${u.search}`,
      method: 'GET',
      ...(net.isIP(cleanHost) ? {} : { servername: cleanHost }),
      lookup: (_host, opts, cb) => {
        const callback = typeof opts === 'function' ? opts : cb;
        if (typeof opts === 'object' && opts && opts.all) {
          callback(null, [{ address: pinnedIp, family }]);
        } else {
          callback(null, pinnedIp, family);
        }
      },
      headers: {
        'user-agent': 'CommonGround-PublicSnapshot/1.0',
        'accept': 'text/html,application/xhtml+xml,text/plain;q=0.9',
        'host': u.hostname
      }
    };
    const req = https.request(reqOpts, res => {
      const status = res.statusCode || 0;
      const headers = new Map(Object.entries(res.headers || {}).map(([k, v]) => [k.toLowerCase(), Array.isArray(v) ? v.join(', ') : String(v || '')]));
      if ([301, 302, 303, 307, 308].includes(status)) {
        res.resume();
        done(null, { status, ok: false, headers, bodyBuf: Buffer.alloc(0) });
        return;
      }
      const chunks = [];
      let total = 0;
      res.on('data', chunk => {
        total += chunk.length;
        if (total > maxBytes) {
          res.destroy();
          done(Object.assign(new Error(`Public webpage exceeded ${Math.round(maxBytes / (1024 * 1024))} MB size cap`), { status: 413 }));
          return;
        }
        chunks.push(chunk);
      });
      res.on('end', () => done(null, { status, ok: status >= 200 && status < 300, headers, bodyBuf: Buffer.concat(chunks) }));
      res.on('error', err => done(Object.assign(new Error(`Public URL stream failed: ${err.message}`), { status: 502 })));
    });
    const deadline = setTimeout(() => {
      req.destroy();
      done(Object.assign(new Error('Public URL fetch timed out'), { status: 502 }));
    }, timeoutMs);
    req.on('error', err => done(Object.assign(new Error(`Public URL fetch failed: ${err.message}`), { status: 502 })));
    req.end();
  });
}

export async function snapshotPublicUrl(store, rawUrl, options = {}) {
  const maxRedirects = Number.isInteger(options.maxRedirects) ? options.maxRedirects : 2;
  const timeoutMs = Number.isInteger(options.timeoutMs) ? options.timeoutMs : 5000;
  const maxBytes = Number.isInteger(options.maxBytes) ? options.maxBytes : 2 * 1024 * 1024;
  const customFetch = typeof options.fetch === 'function' ? options.fetch : null;

  let currentUrl = String(rawUrl || '').trim();
  let validated = null;
  let status = 0;
  let ok = false;
  let ctype = '';
  let rawBuf = null;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    validated = await assertPublicHttpsUrl(currentUrl, options);
    if (customFetch) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      let res;
      try {
        res = await customFetch(validated.url, {
          method: 'GET',
          redirect: 'manual',
          credentials: 'omit',
          signal: controller.signal,
          headers: {
            'user-agent': 'CommonGround-PublicSnapshot/1.0',
            'accept': 'text/html,application/xhtml+xml,text/plain;q=0.9'
          }
        });
        status = res.status;
        ok = res.ok;
        ctype = String(res.headers.get('content-type') || '').toLowerCase();
        if ([301, 302, 303, 307, 308].includes(status)) {
          const loc = res.headers.get('location');
          if (!loc) throw Object.assign(new Error(`Redirect (${status}) missing Location header`), { status: 502 });
          if (hop === maxRedirects) throw Object.assign(new Error(`Too many redirects (max ${maxRedirects})`), { status: 502 });
          try { currentUrl = new URL(loc, validated.url).toString(); }
          catch { throw Object.assign(new Error('Invalid redirect Location URL'), { status: 502 }); }
          continue;
        }
        if (ok) {
          const chunks = [];
          let total = 0;
          if (res.body && typeof res.body.getReader === 'function') {
            const reader = res.body.getReader();
            while (true) {
              const { done, value } = await reader.read();
              if (done) break;
              total += value.byteLength;
              if (total > maxBytes) {
                try { await reader.cancel(); } catch { /* ignore */ }
                throw Object.assign(new Error(`Public webpage exceeded ${Math.round(maxBytes / (1024 * 1024))} MB size cap`), { status: 413 });
              }
              chunks.push(Buffer.from(value));
            }
          } else {
            const ab = await res.arrayBuffer();
            if (ab.byteLength > maxBytes) {
              throw Object.assign(new Error(`Public webpage exceeded ${Math.round(maxBytes / (1024 * 1024))} MB size cap`), { status: 413 });
            }
            chunks.push(Buffer.from(ab));
          }
          rawBuf = Buffer.concat(chunks);
        }
        break;
      } catch (err) {
        if (err && err.status) throw err;
        throw Object.assign(new Error(`Public URL fetch failed: ${err.name === 'AbortError' ? 'request timed out after 5s' : err.message}`), { status: 502 });
      } finally {
        clearTimeout(timer);
      }
    } else {
      const pinnedIp = validated.addresses[0];
      if (!pinnedIp) throw Object.assign(new Error('Could not resolve target IP for pinned fetch'), { status: 400 });
      const resp = await pinnedHttpsGet(validated.url, pinnedIp, timeoutMs, maxBytes);
      status = resp.status;
      ok = resp.ok;
      ctype = String(resp.headers.get('content-type') || '').toLowerCase();
      if ([301, 302, 303, 307, 308].includes(status)) {
        const loc = resp.headers.get('location');
        if (!loc) throw Object.assign(new Error(`Redirect (${status}) missing Location header`), { status: 502 });
        if (hop === maxRedirects) throw Object.assign(new Error(`Too many redirects (max ${maxRedirects})`), { status: 502 });
        try { currentUrl = new URL(loc, validated.url).toString(); }
        catch { throw Object.assign(new Error('Invalid redirect Location URL'), { status: 502 }); }
        continue;
      }
      rawBuf = resp.bodyBuf;
      break;
    }
  }

  if (!ok || !rawBuf) {
    throw Object.assign(new Error(`Public URL returned HTTP ${status || 'error'}`), { status: 502 });
  }

  if (ctype && !/(text\/html|application\/xhtml\+xml|text\/plain|application\/ld\+json|application\/json|application\/xml|text\/xml)/i.test(ctype)) {
    throw Object.assign(new Error(`Unsupported content-type for webpage snapshot: ${ctype.split(';')[0]}`), { status: 415 });
  }

  const hash = 'sha256:' + sha256(rawBuf).toString('hex');
  const fetchedAt = nowISO();
  const parsedFinal = new URL(validated.url);
  const pathPart = parsedFinal.pathname.replace(/^\/+|\/+$/g, '').replace(/\//g, '-');
  const urlTag = sha256(Buffer.from(validated.url, 'utf8')).toString('hex').slice(0, 8);
  const slug = safeSlug(`${validated.host}${pathPart ? '-' + pathPart : ''}`).slice(0, 39);
  const fileName = `${slug}-${urlTag}.html`;
  const snapDir = path.join(store.dataDir, 'public-snapshots');
  fs.mkdirSync(snapDir, { recursive: true });
  if (fs.lstatSync(snapDir).isSymbolicLink()) {
    throw Object.assign(new Error('Refusing to write into symlinked public-snapshots directory'), { status: 403 });
  }
  const filePath = path.join(snapDir, fileName);
  const safeHostPath = `${validated.host}${parsedFinal.pathname}`.replace(/--/g, '- -').replace(/[\r\n]/g, '');
  const headerComment = `<!-- Common Ground Public Snapshot | host: ${safeHostPath} | fetched_at: ${fetchedAt} | ${hash} -->\n`;
  const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmpPath, headerComment + rawBuf.toString('utf8'), 'utf8');
  fs.renameSync(tmpPath, filePath);

  const granted = grantSourceFolder(store, snapDir, 'Public Web Snapshots');
  return {
    snapshot: {
      host: validated.host,
      path: parsedFinal.pathname || '/',
      fileName,
      rel: fileName,
      hash,
      size: rawBuf.byteLength,
      fetchedAt
    },
    connector: granted.connector,
    connectors: granted.connectors,
    files: granted.files
  };
}

/* ===================== v0.5.0 Full-Sheet Column Profiles, Team Decision Overlays & Invite Tokens ===================== */

export function computeColumnProfiles(headers, allRecs, format = '', structurePath = '') {
  if (!Array.isArray(headers) || !headers.length || !Array.isArray(allRecs) || !allRecs.length) return [];
  if (isDocPseudoTableFormat(format, structurePath)) return [];
  const dataRows = [];
  for (const r of allRecs) {
    if (isSummaryRow(r && r.fields, headers)) continue;
    dataRows.push(r);
  }
  const totalRows = dataRows.length;
  if (!totalRows) return [];
  const profiles = [];
  for (const hd of headers.slice(0, 24)) {
    let filledCount = 0;
    let distinctCapped = false;
    const freq = new Map();
    for (let i = 0; i < totalRows; i++) {
      const flds = dataRows[i] && dataRows[i].fields;
      const raw = flds ? flds[hd] : '';
      const val = String(raw ?? '').replace(/\s+/g, ' ').trim();
      if (!val) continue;
      filledCount++;
      const key = val.length > 160 ? val.slice(0, 160) : val;
      if (freq.has(key)) {
        freq.set(key, freq.get(key) + 1);
      } else if (freq.size < 2500) {
        freq.set(key, 1);
      } else {
        distinctCapped = true;
      }
    }
    const fillPct = Math.round((filledCount / totalRows) * 100);
    const topValues = [...freq.entries()]
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .slice(0, 3)
      .map(([rawVal, count]) => ({
        value: rawVal,
        label: rawVal.length > 48 ? (rawVal.slice(0, 47) + '…') : rawVal,
        truncated: rawVal.length >= 160,
        count,
        pct: filledCount ? Math.round((count / filledCount) * 100) : 0
      }));
    profiles.push({
      header: hd,
      totalRows,
      filledCount,
      nonEmpty: filledCount,
      fillPct,
      distinctCount: freq.size,
      distinctCapped,
      topValues
    });
  }
  return profiles;
}

export function computeFindingFingerprint(finding, filesList = []) {
  const kind = String((finding && finding.kind) || 'finding').trim().toLowerCase();
  const key = String((finding && finding.entityKey) || '').trim().toLowerCase();
  const prim = finding && finding.primaryRel ? String(finding.primaryRel).trim().toLowerCase() : '';
  const byId = new Map((filesList || []).map(f => [f.id, f]));
  const rels = [...new Set(((finding && finding.fileIds) || []).map(fid => {
    const fl = byId.get(fid);
    return fl ? fl.rel : '';
  }).filter(Boolean))].sort();
  const rawKey = prim ? `${kind}|${key}|${rels.join(',')}|${prim}` : `${kind}|${key}|${rels.join(',')}`;
  return sha256(Buffer.from(rawKey, 'utf8')).toString('hex').slice(0, 24);
}

export function saveTeamDecisionOverlay(store, actor, input = {}) {
  if (!store || !store.dataDir) throw Object.assign(new Error('Workspace dataDir unavailable'), { status: 500 });
  const chosen = String(input.chosen || '').trim().toLowerCase();
  if (!['a', 'b', 'c'].includes(chosen)) {
    throw Object.assign(new Error('chosen must be a, b, or c'), { status: 400 });
  }
  const fp = String(input.findingFingerprint || '').trim().toLowerCase();
  if (!/^[a-f0-9]{12,64}$/.test(fp)) {
    throw Object.assign(new Error('Valid findingFingerprint is required'), { status: 400 });
  }
  const actorId = safeSlug(String((actor && actor.id) || 'member')).slice(0, 48) || 'member';
  const actorName = sanitizeDecisionText((actor && actor.displayName) || actorId, 80) || actorId;
  const findingId = sanitizeDecisionText(input.findingId || '', 48);
  const chosenText = sanitizeDecisionText(input.chosenText || '', 400);
  const entityKey = sanitizeDecisionText(input.entityKey || '', 140);
  const kind = sanitizeDecisionText(input.kind || 'finding', 64);
  const label = sanitizeDecisionText(input.label || '', 120);
  const sourceHashes = {};
  if (input.sourceHashes && typeof input.sourceHashes === 'object') {
    for (const [k, v] of Object.entries(input.sourceHashes).slice(0, 24)) {
      const ck = String(k || '').replace(/\\/g, '/').trim().slice(0, 180);
      const cv = String(v || '').trim().slice(0, 96);
      if (ck && cv) sourceHashes[ck] = cv;
    }
  }
  if (!Object.keys(sourceHashes).length) {
    throw Object.assign(new Error('At least one verified source file hash is required for team decisions'), { status: 400 });
  }
  const overlaysRoot = path.join(store.dataDir, 'overlays');
  const ovDir = path.join(overlaysRoot, actorId);
  fs.mkdirSync(ovDir, { recursive: true });
  if (fs.lstatSync(overlaysRoot).isSymbolicLink() || fs.lstatSync(ovDir).isSymbolicLink()) {
    throw Object.assign(new Error('Refusing to write into symlinked overlays directory'), { status: 403 });
  }
  const dataReal = fs.realpathSync(store.dataDir);
  const ovReal = fs.realpathSync(ovDir);
  if (!isPathInsideDir(ovReal, dataReal)) {
    throw Object.assign(new Error('Overlays directory escaped workspace dataDir'), { status: 403 });
  }
  const record = {
    schema: 'cg-team-overlay.v1',
    findingFingerprint: fp,
    findingId,
    kind,
    label,
    entityKey,
    chosen,
    chosenText,
    decidedBy: actorName,
    decidedById: actorId,
    decidedAt: nowISO(),
    decidedAtMs: Date.now(),
    sourceHashes,
    signedReceiptId: input.signedReceiptId ? String(input.signedReceiptId).slice(0, 96) : null
  };
  const dest = path.join(ovReal, `${fp}.json`);
  if (fs.existsSync(dest) && fs.lstatSync(dest).isSymbolicLink()) {
    throw Object.assign(new Error('Refusing to overwrite symlinked overlay file'), { status: 403 });
  }
  const tmp = `${dest}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(record, null, 2) + '\n', 'utf8');
  fs.renameSync(tmp, dest);
  return record;
}

export function loadTeamDecisionOverlays(store, model) {
  const empty = { overlays: [], byFindingId: {}, allByFindingId: {} };
  const overlaysRoot = store && store.dataDir ? path.join(store.dataDir, 'overlays') : '';
  if (!overlaysRoot || !fs.existsSync(overlaysRoot) || !model || !Array.isArray(model.findings)) return empty;
  try {
    if (fs.lstatSync(overlaysRoot).isSymbolicLink()) return empty;
  } catch { return empty; }

  const dataReal = fs.realpathSync(store.dataDir);
  const rootReal = fs.realpathSync(overlaysRoot);
  if (!isPathInsideDir(rootReal, dataReal)) return empty;

  const currentHashes = new Map();
  for (const fl of model.files || []) {
    if (fl && fl.rel && fl.hash) currentHashes.set(fl.rel, fl.hash);
  }
  const currentFindingsByFp = new Map();
  for (const fn of model.findings || []) {
    const fp = computeFindingFingerprint(fn, model.files || []);
    if (!currentFindingsByFp.has(fp)) currentFindingsByFp.set(fp, []);
    currentFindingsByFp.get(fp).push(fn);
  }

  const overlays = [];
  let actorDirs = [];
  try { actorDirs = fs.readdirSync(rootReal, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name)); } catch { actorDirs = []; }
  for (const ent of actorDirs) {
    if (!ent.isDirectory() || ent.isSymbolicLink() || ent.name.startsWith('.')) continue;
    const ovDir = path.join(rootReal, ent.name);
    let ovReal;
    try {
      if (fs.lstatSync(ovDir).isSymbolicLink()) continue;
      ovReal = fs.realpathSync(ovDir);
      if (!isPathInsideDir(ovReal, rootReal)) continue;
    } catch { continue; }
    let files = [];
    try { files = fs.readdirSync(ovReal).sort(); } catch { continue; }
    for (const fn of files) {
      if (!fn.endsWith('.json') || fn.startsWith('.')) continue;
      const expectedFp = path.basename(fn, '.json').toLowerCase();
      if (!currentFindingsByFp.has(expectedFp)) continue; // Strictly scope overlays to current workspace findings
      const fullPath = path.join(ovReal, fn);
      try {
        if (fs.lstatSync(fullPath).isSymbolicLink()) continue;
        const parsed = JSON.parse(fs.readFileSync(fullPath, 'utf8'));
        if (!parsed || parsed.schema !== 'cg-team-overlay.v1' || !['a', 'b', 'c'].includes(parsed.chosen)) continue;
        if (String(parsed.decidedById || '') !== ent.name) continue;
        if (String(parsed.findingFingerprint || '').toLowerCase() !== expectedFp) continue;
        const changedFiles = [];
        const hashEntries = (parsed.sourceHashes && typeof parsed.sourceHashes === 'object') ? Object.entries(parsed.sourceHashes) : [];
        let stale = hashEntries.length === 0;
        for (const [rel, expectedHash] of hashEntries) {
          const curH = currentHashes.get(rel);
          if (!curH || curH !== expectedHash) { changedFiles.push(rel); stale = true; }
        }
        overlays.push({
          ...parsed,
          stale,
          changedFiles
        });
      } catch { /* ignore malformed overlay */ }
    }
  }
  overlays.sort((a, b) =>
    ((Number(b.decidedAtMs) || 0) - (Number(a.decidedAtMs) || 0))
    || String(b.decidedAt || '').localeCompare(String(a.decidedAt || ''))
    || String(a.decidedById || '').localeCompare(String(b.decidedById || ''))
  );

  const groupedByFp = new Map();
  for (const ov of overlays) {
    if (!groupedByFp.has(ov.findingFingerprint)) groupedByFp.set(ov.findingFingerprint, []);
    groupedByFp.get(ov.findingFingerprint).push(ov);
  }
  const byFindingId = {};
  const allByFindingId = {};
  for (const fn of model.findings || []) {
    const fp = computeFindingFingerprint(fn, model.files || []);
    const list = groupedByFp.get(fp);
    if (!list || !list.length) continue;
    allByFindingId[fn.id] = list;
    const freshVotes = list.filter(x => !x.stale);
    const validStaleVotes = list.filter(x => x.stale && x.sourceHashes && Object.keys(x.sourceHashes).length > 0);
    const distinctFreshChoices = new Set(freshVotes.map(x => x.chosen));
    const latest = freshVotes[0] || validStaleVotes[0] || list[0];
    byFindingId[fn.id] = {
      ...latest,
      votesCount: list.length,
      hasConflict: distinctFreshChoices.size > 1,
      conflictChoices: distinctFreshChoices.size > 1 ? [...distinctFreshChoices].sort() : []
    };
  }
  return { overlays, byFindingId, allByFindingId };
}

export function createTeamUserStore(localDir) {
  const filePath = path.join(localDir, 'team-users.json');
  function readAll(strict = false) {
    if (!fs.existsSync(filePath)) return [];
    try {
      const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
      if (!Array.isArray(parsed)) {
        if (strict) throw Object.assign(new Error('team-users.json is corrupted (expected JSON array)'), { status: 500 });
        return [];
      }
      return parsed;
    } catch (err) {
      if (err && err.code === 'ENOENT') return [];
      if (strict) throw err;
      return [];
    }
  }
  function saveAll(users) {
    fs.mkdirSync(localDir, { recursive: true, mode: 0o700 });
    const tmp = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(users, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmp, filePath);
  }
  function addUser({ displayName, role = 'member' } = {}) {
    const cleanName = sanitizeDecisionText(displayName || '', 64);
    if (!cleanName || cleanName.startsWith('--')) throw Object.assign(new Error('Valid display name is required'), { status: 400 });
    const cleanRole = role === 'admin' ? 'admin' : 'member';
    const users = readAll(true);
    const baseSlug = safeSlug(cleanName).slice(0, 28) || 'user';
    const baseId = `inv-${baseSlug}`;
    let id = baseId;
    let n = 2;
    while (users.some(u => u.id === id)) id = `${baseId}-${n++}`;
    const rawToken = crypto.randomBytes(32).toString('hex');
    const tokenHash = sha256(Buffer.from(rawToken, 'utf8')).toString('hex');
    const record = { id, displayName: cleanName, role: cleanRole, tokenHash, createdAt: nowISO(), active: true };
    users.push(record);
    saveAll(users);
    return { user: { id: record.id, displayName: record.displayName, role: record.role, createdAt: record.createdAt, active: true }, token: rawToken };
  }
  function listUsers() {
    return readAll(false).map(u => ({ id: u.id, displayName: u.displayName, role: u.role, createdAt: u.createdAt, active: u.active !== false }));
  }
  function revokeUser(userId) {
    const id = String(userId || '').trim();
    const users = readAll(true);
    const target = users.find(u => u.id === id);
    if (!target) throw Object.assign(new Error(`User not found: ${id}`), { status: 404 });
    target.active = false;
    target.revokedAt = nowISO();
    saveAll(users);
    return { revokedId: id };
  }
  function verifyToken(candidate) {
    const raw = String(candidate || '').trim();
    if (!raw || raw.length < 16 || raw.length > 256) return null;
    const candHash = Buffer.from(sha256(Buffer.from(raw, 'utf8')).toString('hex'), 'utf8');
    for (const u of readAll(false)) {
      if (u.active === false || !u.tokenHash) continue;
      const exp = Buffer.from(String(u.tokenHash), 'utf8');
      if (exp.length === candHash.length && crypto.timingSafeEqual(candHash, exp)) {
        return { id: u.id, displayName: u.displayName, role: u.role === 'admin' ? 'admin' : 'member', authMode: 'invite-token' };
      }
    }
    return null;
  }
  return { filePath, addUser, listUsers, revokeUser, verifyToken };
}

/* ===================== v0.5.1 Workspace Baseline Snapshots & Change Digest (0 AI Math) ===================== */

function fmtSignedCurrencyCents(deltaCents, currency = 'USD') {
  const n = Number(deltaCents) || 0;
  if (n === 0) return fmtCurrencyCents(0, currency);
  return (n > 0 ? '+' : '-') + fmtCurrencyCents(Math.abs(n), currency);
}

function fmtSignedUsd(deltaCents) {
  return fmtSignedCurrencyCents(deltaCents, 'USD');
}

function fmtPlainNumFromCents(cents) {
  const v = (Number(cents) || 0) / 100;
  return Number.isInteger(v)
    ? v.toLocaleString('en-US')
    : v.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}

function fmtSignedPlainNumFromCents(deltaCents) {
  const n = Number(deltaCents) || 0;
  if (n === 0) return '0';
  return (n > 0 ? '+' : '-') + fmtPlainNumFromCents(Math.abs(n));
}

function maskEmailInText(raw) {
  return replaceEmails(raw, (_, local, dom) => (local.length <= 2 ? '*' : (local.slice(0, 2) + '***')) + '@' + dom);
}

function redactSnapshotForDisk(snap) {
  if (!snap || snap.schema !== 'cg-workspace-snapshot.v1') return snap;
  return {
    ...snap,
    findings: (snap.findings || []).map(f => ({
      fingerprint: f.fingerprint,
      id: f.id,
      kind: f.kind,
      severity: f.severity,
      label: f.label,
      entityKey: maskEmailInText(f.entityKey || ''),
      costCents: f.costCents == null ? null : (Number(f.costCents) || 0),
      summary: ''
    }))
  };
}

export function canonicalSnapshotKey(store, sourceId = '') {
  const ws = store && typeof store.getWorkspace === 'function' ? store.getWorkspace() : null;
  const wsId = (ws && ws.id)
    ? String(ws.id).trim().slice(0, 64)
    : sha256(Buffer.from(String((store && store.dataDir) || 'workspace'), 'utf8')).toString('hex').slice(0, 12);
  const sid = String(sourceId || '').trim().slice(0, 80);
  return sid ? `${wsId}::source:${sid}` : `${wsId}::workspace:all`;
}

export function buildWorkspaceSnapshot(model, opts = {}) {
  const m = model || {};
  const filesArr = Array.isArray(m.files) ? m.files : [];
  const findingsArr = Array.isArray(m.findings) ? m.findings : [];
  const rootName = sanitizeDecisionText(opts.rootName || m.rootName || 'workspace', 120) || 'workspace';
  const capturedAt = sanitizeDecisionText(opts.capturedAt || nowISO(), 32) || nowISO();
  const capturedBy = sanitizeDecisionText(opts.capturedBy || 'Local Owner', 80) || 'Local Owner';
  const capturedById = sanitizeDecisionText(opts.capturedById || 'local', 64) || 'local';
  const label = sanitizeDecisionText(opts.label || '', 80);

  const compactFiles = [...filesArr]
    .sort((a, b) => String(a.rel || '').localeCompare(String(b.rel || '')))
    .slice(0, 2000)
    .map(fl => {
      const cols = (fl.numericSummary && Array.isArray(fl.numericSummary.cols))
        ? fl.numericSummary.cols.slice(0, 24).map(c => ({
            header: sanitizeDecisionText(c.header || '', 80),
            sumCents: c.sumCents == null ? null : (Number(c.sumCents) || 0),
            isMoney: Boolean(c.isMoney),
            count: Number(c.count) || 0,
            ...(c.currency ? { currency: String(c.currency) } : {}),
            ...(c.mixedCurrency ? { mixedCurrency: true } : {}),
            ...(c.mixedNumberFormat ? { mixedNumberFormat: true } : {}),
            ...(c.ambiguousNumberFormat ? { ambiguousNumberFormat: true } : {})
          })).filter(c => c.header)
        : [];
      return {
        rel: sanitizeDecisionText(fl.rel || '', 240),
        name: sanitizeDecisionText(fl.name || '', 120),
        format: sanitizeDecisionText(fl.format || '', 24),
        role: sanitizeDecisionText(fl.role || '', 32),
        hash: sanitizeDecisionText(fl.hash || '', 64),
        recordCount: Number(fl.recordCount) || 0,
        numericCols: cols
      };
    });

  const compactFindings = findingsArr
    .slice(0, 500)
    .map(fn => ({
      fingerprint: computeFindingFingerprint(fn, filesArr),
      id: sanitizeDecisionText(fn.id || '', 48),
      kind: sanitizeDecisionText(fn.kind || '', 48),
      severity: sanitizeDecisionText(fn.severity || 'conflict', 24) || 'conflict',
      label: sanitizeDecisionText(fn.label || '', 96),
      entityKey: sanitizeDecisionText(fn.entityKey || '', 120),
      costCents: fn.costCents == null ? null : (Number(fn.costCents) || 0),
      ...(fn.costCurrency ? { costCurrency: String(fn.costCurrency) } : {}),
      summary: sanitizeDecisionText(fn.summary || '', 240)
    }))
    .sort((a, b) => a.fingerprint.localeCompare(b.fingerprint));

  let workspaceFingerprint = sanitizeDecisionText(opts.workspaceFingerprint || '', 64);
  if (!workspaceFingerprint) {
    const fpSrc = compactFiles.map(f => `${f.rel}:${f.hash}:${f.recordCount}`).join('\n');
    workspaceFingerprint = sha256(Buffer.from(fpSrc, 'utf8')).toString('hex').slice(0, 16);
  }

  const ci = m.summary && m.summary.costImpact;
  const recoverableByCurrency = (ci && ci.byCurrency && typeof ci.byCurrency === 'object') ? { ...ci.byCurrency } : {};
  const recSingle = ci && !ci.mixedCurrency && ci.monthlyCents != null;
  const recoverableMonthlyCents = recSingle ? (Number(ci.monthlyCents) || 0) : 0;
  const nonce = crypto.randomBytes(4).toString('hex');
  const id = `snap-${sha256(Buffer.from(`${capturedAt}|${workspaceFingerprint}|${label}|${nonce}`, 'utf8')).toString('hex').slice(0, 12)}`;

  const findingsByKind = {};
  if (m.summary && m.summary.findingsByKind && typeof m.summary.findingsByKind === 'object') {
    for (const [k, v] of Object.entries(m.summary.findingsByKind)) {
      const ck = sanitizeDecisionText(k, 48);
      if (ck) findingsByKind[ck] = Number(v) || 0;
    }
  }

  return {
    schema: 'cg-workspace-snapshot.v1',
    id,
    rootName,
    workspaceFingerprint,
    capturedAt,
    capturedBy,
    capturedById,
    label,
    summary: {
      filesCount: Number(m.summary && m.summary.filesCount) || filesArr.length,
      foldersCount: Number(m.summary && m.summary.foldersCount) || (Array.isArray(m.folders) ? m.folders.length : 0),
      recordsCount: Number(m.summary && m.summary.recordsCount) || compactFiles.reduce((a, f) => a + f.recordCount, 0),
      findingsCount: Number(m.summary && m.summary.findingsCount) || compactFindings.filter(f => f.severity !== 'exception').length,
      exceptionsCount: Number(m.summary && m.summary.exceptionsCount) || compactFindings.filter(f => f.severity === 'exception').length,
      findingsTruncated: Boolean(m.summary && m.summary.findingsTruncated),
      findingsByKind,
      recoverableMonthlyCents,
      recoverableByCurrency,
      annualizedCents: recoverableMonthlyCents * 12
    },
    files: compactFiles,
    findings: compactFindings
  };
}

export function computeWorkspaceChangeDigest(baselineSnap, currentSnap, teamDecisions = null) {
  const cur = currentSnap || buildWorkspaceSnapshot({});
  const curRecByCur = (cur.summary && cur.summary.recoverableByCurrency && typeof cur.summary.recoverableByCurrency === 'object') ? cur.summary.recoverableByCurrency : {};
  const curRecKeys = sortCurrencyCodes(Object.keys(curRecByCur).filter(k => curRecByCur[k] !== 0));
  const curSingleRec = curRecKeys.length === 1 ? curRecKeys[0] : 'USD';
  const curRecFmt = curRecKeys.length ? formatCurrencyMap(curRecByCur) : fmtUsd(cur.summary.recoverableMonthlyCents || 0);
  if (!baselineSnap || baselineSnap.schema !== 'cg-workspace-snapshot.v1') {
    return {
      hasBaseline: false,
      hasChanges: false,
      baseline: null,
      current: {
        capturedAt: cur.capturedAt,
        workspaceFingerprint: cur.workspaceFingerprint,
        ...cur.summary
      },
      files: { added: [], removed: [], modified: [], addedCount: 0, removedCount: 0, modifiedCount: 0, unchangedCount: cur.files.length },
      findings: { added: [], resolved: [], addedCount: 0, resolvedCount: 0, persistingCount: cur.findings.length, staleDecisionsCount: 0, truncated: Boolean(cur.summary && cur.summary.findingsTruncated) },
      spendDelta: {
        currency: curRecKeys.length > 1 ? null : curSingleRec,
        mixedCurrency: curRecKeys.length > 1,
        prevMonthlyCents: curRecKeys.length > 1 ? null : cur.summary.recoverableMonthlyCents,
        currMonthlyCents: curRecKeys.length > 1 ? null : cur.summary.recoverableMonthlyCents,
        deltaMonthlyCents: 0,
        deltaAnnualizedCents: 0,
        prevFormatted: curRecFmt,
        currFormatted: curRecFmt,
        deltaMonthlyFormatted: fmtCurrencyCents(0, curSingleRec),
        deltaAnnualizedFormatted: fmtCurrencyCents(0, curSingleRec)
      },
      numericDeltas: [],
      totalNumericDeltas: 0,
      headline: 'No baseline snapshot saved yet.',
      markdown: 'No baseline snapshot saved yet.'
    };
  }

  const baseFiles = new Map((baselineSnap.files || []).map(f => [f.rel, f]));
  const currFiles = new Map((cur.files || []).map(f => [f.rel, f]));
  const addedFiles = [];
  const removedFiles = [];
  const modifiedFiles = [];
  let unchangedCount = 0;
  const numericDeltasAll = [];

  for (const [rel, cf] of currFiles.entries()) {
    const cfRows = Number(cf.recordCount) || 0;
    const bf = baseFiles.get(rel);
    if (!bf) {
      addedFiles.push({ rel: cf.rel, name: cf.name, format: cf.format, recordCount: cfRows });
      continue;
    }
    const bfRows = Number(bf.recordCount) || 0;
      const prevColMap = new Map((bf.numericCols || []).map(c => [c.header, c]));
    const currColMap = new Map((cf.numericCols || []).map(c => [c.header, c]));
    let colChanged = false;
    for (const cc of cf.numericCols || []) {
      const bc = prevColMap.get(cc.header);
      const currSum = Number(cc.sumCents) || 0;
      const ccCur = cc.currency || 'USD';
      if (cc.sumCents == null || (bc && bc.sumCents == null)) continue;
      if (bc) {
        const bcCur = bc.currency || 'USD';
        const prevSum = Number(bc.sumCents) || 0;
        if (Boolean(bc.isMoney) !== Boolean(cc.isMoney)) {
          colChanged = true;
          numericDeltasAll.push({
            rel: cf.rel,
            header: cc.header,
            isMoney: Boolean(cc.isMoney),
            unitChanged: true,
            prevCents: prevSum,
            currCents: currSum,
            deltaCents: currSum - prevSum,
            prevFormatted: bc.isMoney ? fmtCurrencyCents(prevSum, bcCur) : fmtPlainNumFromCents(prevSum),
            currFormatted: cc.isMoney ? fmtCurrencyCents(currSum, ccCur) : fmtPlainNumFromCents(currSum),
            deltaFormatted: cc.isMoney ? `unit: count->${ccCur}` : `unit: ${bcCur}->count`
          });
        } else if (bc.isMoney && cc.isMoney && bcCur !== ccCur) {
          colChanged = true;
          numericDeltasAll.push({
            rel: cf.rel,
            header: cc.header,
            isMoney: true,
            unitChanged: true,
            prevCents: prevSum,
            currCents: currSum,
            deltaCents: 0,
            prevFormatted: fmtCurrencyCents(prevSum, bcCur),
            currFormatted: fmtCurrencyCents(currSum, ccCur),
            deltaFormatted: `currency changed: ${bcCur}->${ccCur}`
          });
        } else if (prevSum !== currSum) {
          colChanged = true;
          const deltaCents = currSum - prevSum;
          numericDeltasAll.push({
            rel: cf.rel,
            header: cc.header,
            isMoney: Boolean(cc.isMoney),
            currency: cc.isMoney ? ccCur : null,
            prevCents: prevSum,
            currCents: currSum,
            deltaCents,
            prevFormatted: cc.isMoney ? fmtCurrencyCents(prevSum, ccCur) : fmtPlainNumFromCents(prevSum),
            currFormatted: cc.isMoney ? fmtCurrencyCents(currSum, ccCur) : fmtPlainNumFromCents(currSum),
            deltaFormatted: cc.isMoney ? fmtSignedCurrencyCents(deltaCents, ccCur) : fmtSignedPlainNumFromCents(deltaCents)
          });
        }
      } else if (currSum !== 0) {
        colChanged = true;
        numericDeltasAll.push({
          rel: cf.rel,
          header: cc.header,
          isMoney: Boolean(cc.isMoney),
          currency: cc.isMoney ? ccCur : null,
          prevCents: 0,
          currCents: currSum,
          deltaCents: currSum,
          prevFormatted: cc.isMoney ? fmtCurrencyCents(0, ccCur) : '0',
          currFormatted: cc.isMoney ? fmtCurrencyCents(currSum, ccCur) : fmtPlainNumFromCents(currSum),
          deltaFormatted: cc.isMoney ? fmtSignedCurrencyCents(currSum, ccCur) : fmtSignedPlainNumFromCents(currSum)
        });
      }
    }
    for (const bc of bf.numericCols || []) {
      if (!currColMap.has(bc.header)) {
        if (bc.sumCents == null) continue;
        const bcCur = bc.currency || 'USD';
        const prevSum = Number(bc.sumCents) || 0;
        if (prevSum !== 0) {
          colChanged = true;
          numericDeltasAll.push({
            rel: cf.rel,
            header: bc.header,
            isMoney: Boolean(bc.isMoney),
            currency: bc.isMoney ? bcCur : null,
            prevCents: prevSum,
            currCents: 0,
            deltaCents: -prevSum,
            prevFormatted: bc.isMoney ? fmtCurrencyCents(prevSum, bcCur) : fmtPlainNumFromCents(prevSum),
            currFormatted: bc.isMoney ? fmtCurrencyCents(0, bcCur) : '0',
            deltaFormatted: bc.isMoney ? fmtSignedCurrencyCents(-prevSum, bcCur) : fmtSignedPlainNumFromCents(-prevSum)
          });
        }
      }
    }
    if (bf.hash !== cf.hash || bfRows !== cfRows || colChanged) {
      modifiedFiles.push({
        rel: cf.rel,
        name: cf.name,
        format: cf.format,
        prevRows: bfRows,
        currRows: cfRows,
        rowDelta: cfRows - bfRows
      });
    } else {
      unchangedCount++;
    }
  }
  for (const [rel, bf] of baseFiles.entries()) {
    if (!currFiles.has(rel)) {
      removedFiles.push({ rel: bf.rel, name: bf.name, format: bf.format, recordCount: Number(bf.recordCount) || 0 });
    }
  }
  modifiedFiles.sort((a, b) => Math.abs(b.rowDelta) - Math.abs(a.rowDelta) || a.rel.localeCompare(b.rel));
  numericDeltasAll.sort((a, b) => (b.isMoney ? 1 : 0) - (a.isMoney ? 1 : 0) || Math.abs(b.deltaCents) - Math.abs(a.deltaCents) || a.rel.localeCompare(b.rel));

  const baseFindings = new Map((baselineSnap.findings || []).map(f => [f.fingerprint, f]));
  const currFindings = new Map((cur.findings || []).map(f => [f.fingerprint, f]));
  const addedFindings = [];
  const resolvedFindings = [];
  let persistingCount = 0;

  for (const [fp, cf] of currFindings.entries()) {
    if (!baseFindings.has(fp)) addedFindings.push(cf);
    else persistingCount++;
  }
  for (const [fp, bf] of baseFindings.entries()) {
    if (!currFindings.has(fp)) resolvedFindings.push(bf);
  }
  addedFindings.sort((a, b) => (Number(b.costCents) || 0) - (Number(a.costCents) || 0) || String(a.entityKey || '').localeCompare(String(b.entityKey || '')));
  resolvedFindings.sort((a, b) => (Number(b.costCents) || 0) - (Number(a.costCents) || 0) || String(a.entityKey || '').localeCompare(String(b.entityKey || '')));

  const staleDecisionsCount = Object.values((teamDecisions && teamDecisions.byFindingId) || {}).filter(o => o && o.stale).length;
  const findingsTruncated = Boolean((baselineSnap.summary && baselineSnap.summary.findingsTruncated) || (cur.summary && cur.summary.findingsTruncated));

  const prevByCur = (baselineSnap.summary && baselineSnap.summary.recoverableByCurrency && typeof baselineSnap.summary.recoverableByCurrency === 'object')
    ? baselineSnap.summary.recoverableByCurrency
    : (baselineSnap.summary && baselineSnap.summary.recoverableMonthlyCents ? { USD: Number(baselineSnap.summary.recoverableMonthlyCents) || 0 } : {});
  const currByCur = (cur.summary && cur.summary.recoverableByCurrency && typeof cur.summary.recoverableByCurrency === 'object')
    ? cur.summary.recoverableByCurrency
    : (cur.summary && cur.summary.recoverableMonthlyCents ? { USD: Number(cur.summary.recoverableMonthlyCents) || 0 } : {});
  const allRecCurs = sortCurrencyCodes([...Object.keys(prevByCur), ...Object.keys(currByCur)].filter(k => (prevByCur[k] || 0) !== 0 || (currByCur[k] || 0) !== 0));
  const mixedRecCur = allRecCurs.length > 1;
  const singleRecCur = allRecCurs.length === 1 ? allRecCurs[0] : 'USD';
  const prevMonthlyCents = mixedRecCur ? null : (allRecCurs.length === 1 ? (Number(prevByCur[singleRecCur]) || 0) : 0);
  const currMonthlyCents = mixedRecCur ? null : (allRecCurs.length === 1 ? (Number(currByCur[singleRecCur]) || 0) : 0);
  const deltaMonthlyCents = mixedRecCur ? 0 : (currMonthlyCents - prevMonthlyCents);
  const deltaAnnualizedCents = deltaMonthlyCents * 12;
  const deltaByCur = {};
  for (const k of allRecCurs) deltaByCur[k] = (Number(currByCur[k]) || 0) - (Number(prevByCur[k]) || 0);
  const changedRecCurs = allRecCurs.filter(k => deltaByCur[k] !== 0);
  const anySpendDelta = changedRecCurs.length > 0;

  const spendDelta = {
    currency: mixedRecCur ? null : singleRecCur,
    mixedCurrency: mixedRecCur,
    prevMonthlyCents,
    currMonthlyCents,
    deltaMonthlyCents,
    deltaAnnualizedCents,
    prevFormatted: mixedRecCur ? formatCurrencyMap(prevByCur) : fmtCurrencyCents(prevMonthlyCents, singleRecCur),
    currFormatted: mixedRecCur ? formatCurrencyMap(currByCur) : fmtCurrencyCents(currMonthlyCents, singleRecCur),
    deltaMonthlyFormatted: mixedRecCur
      ? (changedRecCurs.length ? changedRecCurs.map(k => fmtSignedCurrencyCents(deltaByCur[k], k)).join(', ') : fmtCurrencyCents(0, singleRecCur))
      : fmtSignedCurrencyCents(deltaMonthlyCents, singleRecCur),
    deltaAnnualizedFormatted: mixedRecCur
      ? (changedRecCurs.length ? changedRecCurs.map(k => fmtSignedCurrencyCents(deltaByCur[k] * 12, k)).join(', ') : fmtCurrencyCents(0, singleRecCur))
      : fmtSignedCurrencyCents(deltaAnnualizedCents, singleRecCur)
  };

  const hasChanges = Boolean(
    addedFiles.length || removedFiles.length || modifiedFiles.length
    || addedFindings.length || resolvedFindings.length
    || anySpendDelta || numericDeltasAll.length
  );

  const baseDateShort = String(baselineSnap.capturedAt || '').slice(0, 10) || 'baseline';
  const headlineParts = [];
  if (addedFiles.length) headlineParts.push(`+${addedFiles.length} added`);
  if (modifiedFiles.length) headlineParts.push(`~${modifiedFiles.length} modified`);
  if (removedFiles.length) headlineParts.push(`-${removedFiles.length} removed`);
  if (addedFindings.length) headlineParts.push(`+${addedFindings.length} newly flagged`);
  if (resolvedFindings.length) headlineParts.push(`${resolvedFindings.length} cleared`);
  if (anySpendDelta) headlineParts.push(`Spend ${spendDelta.deltaMonthlyFormatted}/mo`);
  if (!headlineParts.length && numericDeltasAll.length) headlineParts.push(`${numericDeltasAll.length} numeric total(s) changed`);
  const headline = hasChanges
    ? `${headlineParts.join(' · ')} since ${baselineSnap.label ? `${baselineSnap.label} (${baseDateShort})` : baseDateShort}`
    : `No changes since ${baselineSnap.label ? `${baselineSnap.label} (${baseDateShort})` : baseDateShort}`;

  const mdLines = [
    `### Changes Since Baseline — ${baselineSnap.label || 'Baseline'} (${baselineSnap.capturedAt})`,
    `- **Summary:** ${headline}`,
    `- **Files:** ${addedFiles.length} added · ${modifiedFiles.length} modified · ${removedFiles.length} removed · ${unchangedCount} unchanged`,
    `- **Flagged Items:** +${addedFindings.length} newly flagged · ${resolvedFindings.length} cleared · ${persistingCount} persisting${staleDecisionsCount ? ` · ${staleDecisionsCount} stale team decision(s)` : ''}${findingsTruncated ? ' · *(truncated at 250-finding cap)*' : ''}`,
    `- **Recoverable Spend:** ${spendDelta.prevFormatted}/mo -> ${spendDelta.currFormatted}/mo (${spendDelta.deltaMonthlyFormatted}/mo · ${spendDelta.deltaAnnualizedFormatted}/yr)`
  ];
  if (addedFiles.length) {
    mdLines.push('', '**Added Files:**', ...addedFiles.slice(0, 12).map(f => `- \`${f.rel}\` (${f.format} · ${f.recordCount.toLocaleString('en-US')} rows)`));
  }
  if (modifiedFiles.length) {
    mdLines.push('', '**Modified Files:**', ...modifiedFiles.slice(0, 12).map(f => `- \`${f.rel}\` (${f.prevRows.toLocaleString('en-US')} -> ${f.currRows.toLocaleString('en-US')} rows, ${f.rowDelta >= 0 ? '+' : ''}${f.rowDelta.toLocaleString('en-US')})`));
  }
  if (removedFiles.length) {
    mdLines.push('', '**Removed Files:**', ...removedFiles.slice(0, 12).map(f => `- \`${f.rel}\` (was ${f.recordCount.toLocaleString('en-US')} rows)`));
  }
  if (addedFindings.length) {
    mdLines.push('', '**Newly Flagged Items:**', ...addedFindings.slice(0, 10).map(f => `- **${f.label}** (\`${f.entityKey}\`)${f.summary ? `: ${f.summary}` : (f.costCents ? ` (${fmtCurrencyCents(f.costCents, f.costCurrency || 'USD')}/mo)` : '')}`));
  }
  if (resolvedFindings.length) {
    mdLines.push('', '**Cleared Since Baseline:**', ...resolvedFindings.slice(0, 10).map(f => `- **${f.label}** (\`${f.entityKey}\`)${f.summary ? `: ${f.summary}` : (f.costCents ? ` (${fmtCurrencyCents(f.costCents, f.costCurrency || 'USD')}/mo)` : '')}`));
  }
  if (numericDeltasAll.length) {
    mdLines.push('', '**Full-Sheet Numeric Total Deltas (Plain Code):**', ...numericDeltasAll.slice(0, 10).map(d => `- \`${d.rel}\` · **${d.header}**: ${d.prevFormatted} -> ${d.currFormatted} (${d.deltaFormatted})`));
  }

  return {
    hasBaseline: true,
    hasChanges,
    baseline: {
      id: baselineSnap.id,
      capturedAt: baselineSnap.capturedAt,
      capturedBy: baselineSnap.capturedBy,
      label: baselineSnap.label || 'Baseline',
      workspaceFingerprint: baselineSnap.workspaceFingerprint,
      ...baselineSnap.summary
    },
    current: {
      capturedAt: cur.capturedAt,
      workspaceFingerprint: cur.workspaceFingerprint,
      ...cur.summary
    },
    files: {
      added: addedFiles.slice(0, 50),
      removed: removedFiles.slice(0, 50),
      modified: modifiedFiles.slice(0, 50),
      addedCount: addedFiles.length,
      removedCount: removedFiles.length,
      modifiedCount: modifiedFiles.length,
      unchangedCount
    },
    findings: {
      added: addedFindings.slice(0, 50),
      resolved: resolvedFindings.slice(0, 50),
      addedCount: addedFindings.length,
      resolvedCount: resolvedFindings.length,
      persistingCount,
      staleDecisionsCount,
      truncated: findingsTruncated
    },
    spendDelta,
    numericDeltas: numericDeltasAll.slice(0, 15),
    totalNumericDeltas: numericDeltasAll.length,
    headline,
    markdown: mdLines.join('\n')
  };
}

export function createSnapshotStore(localDir) {
  const snapsDir = path.join(localDir, 'snapshots');

  function isSymlinkSafe(p) {
    try { return fs.lstatSync(p).isSymbolicLink(); } catch { return false; }
  }

  function ensureSafeDir() {
    if (isSymlinkSafe(snapsDir)) {
      throw Object.assign(new Error('Refusing symlinked snapshots directory'), { status: 403 });
    }
    fs.mkdirSync(snapsDir, { recursive: true, mode: 0o700 });
    const localReal = fs.realpathSync(localDir);
    const snapsReal = fs.realpathSync(snapsDir);
    if (!isPathInsideDir(snapsReal, localReal)) {
      throw Object.assign(new Error('Snapshots directory escaped localDir'), { status: 403 });
    }
    return snapsReal;
  }

  function fileForRoot(rootKey) {
    const norm = String(rootKey || 'workspace').trim().toLowerCase().slice(0, 160) || 'workspace';
    const slug = safeSlug(norm).replace(/_/g, '-').slice(0, 40) || 'workspace';
    const h10 = sha256(Buffer.from(norm, 'utf8')).toString('hex').slice(0, 10);
    return `${slug}-${h10}.json`;
  }

  function readState(rootKey) {
    const empty = { activeBaselineId: null, activeBaseline: null, history: [] };
    try {
      if (!fs.existsSync(snapsDir) || isSymlinkSafe(snapsDir)) return empty;
      const snapsReal = fs.realpathSync(snapsDir);
      const localReal = fs.realpathSync(localDir);
      if (!isPathInsideDir(snapsReal, localReal)) return empty;
      const p = path.join(snapsReal, fileForRoot(rootKey));
      if (isSymlinkSafe(p) || !fs.existsSync(p)) return empty;
      const lst = fs.lstatSync(p);
      if (!lst.isFile() || lst.size > 4 * 1024 * 1024) return empty;
      const parsed = JSON.parse(fs.readFileSync(p, 'utf8'));
      const history = Array.isArray(parsed && parsed.history)
        ? parsed.history.filter(s => s && s.schema === 'cg-workspace-snapshot.v1' && typeof s.id === 'string').slice(0, 10)
        : [];
      const activeId = parsed && typeof parsed.activeBaselineId === 'string' ? parsed.activeBaselineId : (history[0] ? history[0].id : null);
      const activeBaseline = history.find(s => s.id === activeId) || history[0] || null;
      return { activeBaselineId: activeBaseline ? activeBaseline.id : null, activeBaseline, history };
    } catch {
      return empty;
    }
  }

  function writeState(rootKey, activeBaselineId, history) {
    const snapsReal = ensureSafeDir();
    const p = path.join(snapsReal, fileForRoot(rootKey));
    if (isSymlinkSafe(p)) {
      throw Object.assign(new Error('Refusing symlinked snapshot file'), { status: 403 });
    }
    const list = (history || []).slice(0, 10).map(redactSnapshotForDisk);
    let payload = JSON.stringify({ schema: 'cg-snapshot-store.v1', activeBaselineId, history: list }) + '\n';
    while (Buffer.byteLength(payload, 'utf8') > 2 * 1024 * 1024 && list.length > 1) {
      let dropIdx = -1;
      for (let i = list.length - 1; i >= 0; i--) {
        if (list[i].id !== activeBaselineId) { dropIdx = i; break; }
      }
      if (dropIdx < 0) break;
      list.splice(dropIdx, 1);
      payload = JSON.stringify({ schema: 'cg-snapshot-store.v1', activeBaselineId, history: list }) + '\n';
    }
    const tmp = `${p}.${process.pid}.${crypto.randomBytes(8).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, payload, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    fs.renameSync(tmp, p);
    const activeBaseline = list.find(s => s.id === activeBaselineId) || list[0] || null;
    return { activeBaselineId: activeBaseline ? activeBaseline.id : null, activeBaseline, history: list };
  }

  function listHistory(rootKey) {
    const st = readState(rootKey);
    return st.history.map(s => ({
      id: s.id,
      capturedAt: s.capturedAt,
      capturedBy: s.capturedBy,
      label: s.label || 'Baseline',
      workspaceFingerprint: s.workspaceFingerprint,
      filesCount: s.summary ? (Number(s.summary.filesCount) || 0) : 0,
      recordsCount: s.summary ? (Number(s.summary.recordsCount) || 0) : 0,
      findingsCount: s.summary ? (Number(s.summary.findingsCount) || 0) : 0,
      recoverableMonthlyCents: s.summary ? (Number(s.summary.recoverableMonthlyCents) || 0) : 0,
      isActive: s.id === st.activeBaselineId
    }));
  }

  function ensureAutoBaseline(rootKey, snap) {
    const st = readState(rootKey);
    if (st.activeBaseline || !snap || !snap.summary || (Number(snap.summary.filesCount) || 0) <= 0) return st;
    const initialSnap = { ...snap, label: snap.label || 'Initial baseline' };
    return writeState(rootKey, initialSnap.id, [initialSnap]);
  }

  function setBaseline(rootKey, snap, opts = {}) {
    if (!snap || snap.schema !== 'cg-workspace-snapshot.v1') {
      throw Object.assign(new Error('Valid workspace snapshot is required'), { status: 400 });
    }
    const st = readState(rootKey);
    const cleanLabel = sanitizeDecisionText(opts.label || snap.label || 'Manual baseline', 80) || 'Manual baseline';
    const nextId = `snap-${sha256(Buffer.from(`${snap.capturedAt || nowISO()}|${snap.workspaceFingerprint || ''}|${cleanLabel}|${crypto.randomBytes(4).toString('hex')}`, 'utf8')).toString('hex').slice(0, 12)}`;
    const nextSnap = { ...snap, id: nextId, label: cleanLabel };
    const filtered = st.history.filter(s => s.id !== nextSnap.id);
    const nextHistory = [nextSnap, ...filtered].slice(0, 10);
    return writeState(rootKey, nextSnap.id, nextHistory);
  }

  function selectBaseline(rootKey, snapshotId) {
    const want = String(snapshotId || '').trim();
    const st = readState(rootKey);
    const found = st.history.find(s => s.id === want);
    if (!found) throw Object.assign(new Error(`Baseline snapshot not found: ${want}`), { status: 404 });
    return writeState(rootKey, found.id, st.history);
  }

  function clearScope(rootKey) {
    try {
      if (!fs.existsSync(snapsDir) || isSymlinkSafe(snapsDir)) return false;
      const snapsReal = fs.realpathSync(snapsDir);
      const localReal = fs.realpathSync(localDir);
      if (!isPathInsideDir(snapsReal, localReal)) return false;
      const p = path.join(snapsReal, fileForRoot(rootKey));
      if (isSymlinkSafe(p) || !fs.existsSync(p)) return false;
      fs.unlinkSync(p);
      return true;
    } catch {
      return false;
    }
  }

  return { snapsDir, readState, listHistory, ensureAutoBaseline, setBaseline, selectBaseline, clearScope };
}

/* ===================== v0.5.2 Team Playbooks (Declarative Plain-Code Checklists) ===================== */

export const VALID_PLAYBOOK_CHECK_KINDS = new Set([
  'no_open_conflicts',
  'no_stale_decisions',
  'baseline_changes',
  'file_present',
  'column_fill_rate',
  'no_duplicate_keys',
  'spend_under_cap',
  'message_triage',
  'prompt_step'
]);

const VALID_PLAYBOOK_LENSES = new Set(['', 'spend', 'access', 'assets', 'architecture', 'executive']);

export const BUILTIN_PLAYBOOKS = Object.freeze([
  {
    schema: 'cg-playbook.v1',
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
    schema: 'cg-playbook.v1',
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
    schema: 'cg-playbook.v1',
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
    schema: 'cg-playbook.v1',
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
    schema: 'cg-playbook.v1',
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
]);

const BUILTIN_PLAYBOOK_IDS = new Set(BUILTIN_PLAYBOOKS.map(p => p.id));

function sanitizePlaybookCheck(raw, idx) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const kind = String(raw.kind || '').trim();
  if (!VALID_PLAYBOOK_CHECK_KINDS.has(kind)) return null;
  const label = sanitizeDecisionText(raw.label || kind.replace(/_/g, ' '), 120) || kind.replace(/_/g, ' ');
  const out = { id: `chk-${idx + 1}`, kind, label };
  if (kind === 'no_open_conflicts' && Array.isArray(raw.findingKinds)) {
    const allowed = raw.findingKinds.map(x => String(x || '').trim()).filter(x => /^[a-z0-9_]{2,40}$/.test(x)).slice(0, 10);
    if (allowed.length) out.findingKinds = allowed;
  }
  if (kind === 'file_present') {
    out.pattern = sanitizeDecisionText(raw.pattern || '', 80);
    out.minRows = Math.max(0, Math.min(1000000, Math.floor(Number(raw.minRows) || 0)));
  }
  if (kind === 'column_fill_rate') {
    out.filePattern = sanitizeDecisionText(raw.filePattern || '', 80);
    out.column = sanitizeDecisionText(raw.column || '', 80);
    out.minFillPct = Math.max(1, Math.min(100, Math.round(Number(raw.minFillPct) || 80)));
  }
  if (kind === 'no_duplicate_keys') {
    out.filePattern = sanitizeDecisionText(raw.filePattern || '', 80);
  }
  if (kind === 'spend_under_cap') {
    out.maxCents = Math.max(0, Math.min(100000000000, Math.round(Number(raw.maxCents) || 0)));
  }
  if (kind === 'prompt_step') {
    out.prompt = sanitizeDecisionText(raw.prompt || '', 400);
    if (!out.prompt) return null;
  }
  return out;
}

const PLAYBOOK_ID_RE = /^pb-[a-z0-9-]{1,48}$/;
const PLAYBOOK_FILE_RE = /^pb-[a-z0-9-]{1,48}\.json$/;

export function createPlaybookStore(dataDir) {
  const pbDir = path.join(dataDir, 'playbooks');

  function isSymlinkSafe(p) {
    try { return fs.lstatSync(p).isSymbolicLink(); } catch { return false; }
  }

  function ensureSafeDir() {
    if (isSymlinkSafe(pbDir)) {
      throw Object.assign(new Error('Refusing symlinked playbooks directory'), { status: 403 });
    }
    fs.mkdirSync(pbDir, { recursive: true, mode: 0o700 });
    const dataReal = fs.realpathSync(dataDir);
    const pbReal = fs.realpathSync(pbDir);
    if (!isPathInsideDir(pbReal, dataReal)) {
      throw Object.assign(new Error('Playbooks directory escaped dataDir'), { status: 403 });
    }
    return pbReal;
  }

  function listCustomPlaybooks() {
    const out = [];
    try {
      if (!fs.existsSync(pbDir) || isSymlinkSafe(pbDir)) return out;
      const dataReal = fs.realpathSync(dataDir);
      const pbReal = fs.realpathSync(pbDir);
      if (!isPathInsideDir(pbReal, dataReal)) return out;
      const files = fs.readdirSync(pbReal)
        .filter(fn => PLAYBOOK_FILE_RE.test(fn))
        .sort()
        .slice(0, 40);
      for (const fn of files) {
        const full = path.join(pbReal, fn);
        try {
          const lst = fs.lstatSync(full);
          if (lst.isSymbolicLink() || !lst.isFile() || lst.size > 65536) continue;
          const realFull = fs.realpathSync(full);
          if (!isPathInsideDir(realFull, pbReal)) continue;
          const parsed = JSON.parse(fs.readFileSync(realFull, 'utf8'));
          if (!parsed || parsed.schema !== 'cg-playbook.v1' || typeof parsed.id !== 'string' || !PLAYBOOK_ID_RE.test(parsed.id) || BUILTIN_PLAYBOOK_IDS.has(parsed.id)) continue;
          if (path.basename(fn, '.json') !== parsed.id) continue;
          const checks = Array.isArray(parsed.checks)
            ? parsed.checks.slice(0, 32).map((c, idx) => sanitizePlaybookCheck(c, idx)).filter(Boolean).slice(0, 12)
            : [];
          if (!checks.length) continue;
          out.push({
            schema: 'cg-playbook.v1',
            id: parsed.id,
            title: sanitizeDecisionText(parsed.title || parsed.id, 80),
            description: sanitizeDecisionText(parsed.description || '', 220),
            lens: VALID_PLAYBOOK_LENSES.has(String(parsed.lens || '')) ? String(parsed.lens || '') : '',
            builtIn: false,
            createdBy: sanitizeDecisionText(parsed.createdBy || 'Team', 80) || 'Team',
            createdById: sanitizeDecisionText(parsed.createdById || '', 64),
            updatedAt: sanitizeDecisionText(parsed.updatedAt || '', 32),
            checks
          });
        } catch { /* ignore malformed playbook */ }
      }
    } catch {}
    return out;
  }

  function listPlaybooks() {
    return [...BUILTIN_PLAYBOOKS.map(p => ({ ...p, checks: p.checks.map(c => ({ ...c })) })), ...listCustomPlaybooks()];
  }

  function getPlaybook(id) {
    const want = String(id || '').trim();
    if (!want) return null;
    return listPlaybooks().find(p => p.id === want) || null;
  }

  function savePlaybook(raw, actor = {}) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      throw Object.assign(new Error('Valid playbook payload is required'), { status: 400 });
    }
    const title = sanitizeDecisionText(raw.title || '', 80);
    if (!title) throw Object.assign(new Error('Playbook title is required'), { status: 400 });
    const description = sanitizeDecisionText(raw.description || '', 220);
    const lens = VALID_PLAYBOOK_LENSES.has(String(raw.lens || '').trim()) ? String(raw.lens || '').trim() : '';
    const checks = Array.isArray(raw.checks)
      ? raw.checks.slice(0, 32).map((c, idx) => sanitizePlaybookCheck(c, idx)).filter(Boolean).slice(0, 12)
      : [];
    if (!checks.length) throw Object.assign(new Error('At least one valid playbook check is required'), { status: 400 });

    const reqId = String(raw.id || '').trim();
    if (reqId && BUILTIN_PLAYBOOK_IDS.has(reqId)) {
      throw Object.assign(new Error('Built-in playbooks are read-only and cannot be overwritten'), { status: 400 });
    }
    const cleanPbSlug = s => safeSlug(s).replace(/_/g, '-').replace(/-+/g, '-').replace(/^-+|-+$/g, '').slice(0, 32) || 'custom';
    const existing = listCustomPlaybooks();
    let id = reqId ? `pb-${cleanPbSlug(reqId.replace(/^pb-/, ''))}` : `pb-${cleanPbSlug(title)}`;
    if (!reqId) {
      let n = 2;
      const base = id;
      while (existing.some(p => p.id === id)) id = `${base}-${n++}`;
    }
    if (!PLAYBOOK_ID_RE.test(id)) {
      throw Object.assign(new Error('Invalid playbook ID'), { status: 400 });
    }
    if (!existing.some(p => p.id === id) && existing.length >= 40) {
      throw Object.assign(new Error('Custom playbook limit reached (40 max)'), { status: 400 });
    }

    const pbReal = ensureSafeDir();
    const record = {
      schema: 'cg-playbook.v1',
      id,
      title,
      description,
      lens,
      builtIn: false,
      createdBy: sanitizeDecisionText((actor && actor.displayName) || 'Local Owner', 80) || 'Local Owner',
      createdById: sanitizeDecisionText((actor && actor.id) || 'local', 64) || 'local',
      updatedAt: nowISO(),
      checks
    };
    const serialized = JSON.stringify(record, null, 2) + '\n';
    if (Buffer.byteLength(serialized, 'utf8') > 65536) {
      throw Object.assign(new Error('Playbook exceeds 64 KB size limit'), { status: 413 });
    }
    const target = path.join(pbReal, `${id}.json`);
    if (isSymlinkSafe(target)) {
      throw Object.assign(new Error('Refusing symlinked playbook file'), { status: 403 });
    }
    const tmp = `${target}.${process.pid}.${crypto.randomBytes(8).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, serialized, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    fs.renameSync(tmp, target);
    return record;
  }

  function deletePlaybook(playbookId) {
    const id = String(playbookId || '').trim();
    if (!id || BUILTIN_PLAYBOOK_IDS.has(id)) {
      throw Object.assign(new Error('Built-in playbooks cannot be deleted'), { status: 400 });
    }
    if (!PLAYBOOK_ID_RE.test(id)) {
      throw Object.assign(new Error('Invalid playbook ID'), { status: 400 });
    }
    const pbReal = ensureSafeDir();
    const target = path.join(pbReal, `${id}.json`);
    if (isSymlinkSafe(target)) throw Object.assign(new Error('Refusing symlinked playbook file'), { status: 403 });
    if (!fs.existsSync(target)) throw Object.assign(new Error(`Playbook not found: ${id}`), { status: 404 });
    fs.unlinkSync(target);
    return { deletedId: id };
  }

  return { pbDir, listPlaybooks, getPlaybook, savePlaybook, deletePlaybook };
}

export function createTriageHandledStore(localDir) {
  const dir = path.join(localDir, 'triage-handled');
  const MAX_ENTRIES = 2000;
  const fileFor = userId => path.join(dir, sha256(Buffer.from(String(userId || 'local'), 'utf8')).toString('hex').slice(0, 24) + '.json');
  const isSymlink = p => { try { return fs.lstatSync(p).isSymbolicLink(); } catch { return false; } };
  function getMap(userId) {
    try {
      const fp = fileFor(userId);
      if (isSymlink(dir) || isSymlink(fp) || !fs.existsSync(fp)) return {};
      const parsed = JSON.parse(fs.readFileSync(fp, 'utf8'));
      const out = {};
      if (parsed && parsed.schema === 'cg-triage-handled.v1' && parsed.handled && typeof parsed.handled === 'object') {
        for (const [k, v] of Object.entries(parsed.handled).slice(0, MAX_ENTRIES)) {
          if (typeof k === 'string' && k.length <= 1400 && v && typeof v === 'object') out[k] = { handledAt: String(v.handledAt || '').slice(0, 32) };
        }
      }
      return out;
    } catch { return {}; }
  }
  function setHandled(userId, rel, hash, handled) {
    const cleanRel = String(rel || '').replace(/\\/g, '/').slice(0, EML_HANDLED_REL_MAX);
    const cleanHash = String(hash || '').slice(0, 120);
    if (!cleanRel || !cleanHash) throw Object.assign(new Error('rel and hash are required'), { status: 400 });
    if (isSymlink(dir)) throw Object.assign(new Error('Refusing symlinked triage-handled directory'), { status: 403 });
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const map = getMap(userId);
    const key = triageHandledKey(cleanRel, cleanHash);
    if (handled) map[key] = { handledAt: nowISO() };
    else {
      delete map[key];
      delete map[`${cleanRel}::${cleanHash}`];
    }
    let entries = Object.entries(map);
    if (entries.length > MAX_ENTRIES) {
      entries.sort((a, b) => String(b[1].handledAt).localeCompare(String(a[1].handledAt)));
      entries = entries.slice(0, MAX_ENTRIES);
    }
    const fp = fileFor(userId);
    if (isSymlink(fp)) throw Object.assign(new Error('Refusing symlinked triage-handled file'), { status: 403 });
    const serialized = JSON.stringify({ schema: 'cg-triage-handled.v1', handled: Object.fromEntries(entries) }) + '\n';
    const tmp = `${fp}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, serialized, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    fs.renameSync(tmp, fp);
    return Object.fromEntries(entries);
  }
  return { dir, getMap, setHandled };
}

export function runPlaybook(playbook, model, opts = {}) {
  if (!playbook || !Array.isArray(playbook.checks)) {
    throw Object.assign(new Error('Valid playbook is required'), { status: 400 });
  }
  const m = model || {};
  const files = Array.isArray(m.files) ? m.files : [];
  const findings = Array.isArray(m.findings) ? m.findings : [];
  const td = (opts.teamDecisions && opts.teamDecisions.byFindingId) ? opts.teamDecisions.byFindingId : {};
  const cd = opts.changeDigest || null;
  const executedAt = nowISO();

  const matchesLiteral = (haystack, needle) => {
    const n = String(needle || '').trim().toLowerCase();
    if (!n) return true;
    return String(haystack || '').toLowerCase().includes(n);
  };

  const results = [];
  for (const chk of playbook.checks) {
    if (chk.kind === 'no_open_conflicts') {
      const kindSet = Array.isArray(chk.findingKinds) && chk.findingKinds.length ? new Set(chk.findingKinds) : null;
      const scoped = findings.filter(f => f.severity !== 'exception' && (!kindSet || kindSet.has(f.kind)));
      const splitVotes = [];
      const open = [];
      for (const f of scoped) {
        const ov = td[f.id];
        if (ov && !ov.stale && ['a', 'b', 'c'].includes(ov.chosen)) {
          if (ov.hasConflict) splitVotes.push(f);
        } else {
          open.push(f);
        }
      }
      let totalInScope = scoped.length;
      if (m.summary && m.summary.findingsTruncated) {
        if (kindSet && m.summary.findingsByKind && typeof m.summary.findingsByKind === 'object') {
          let sumK = 0;
          for (const k of kindSet) sumK += Number(m.summary.findingsByKind[k]) || 0;
          totalInScope = Math.max(scoped.length, sumK);
        } else {
          totalInScope = Math.max(scoped.length, Number(m.summary.findingsCount) || scoped.length);
        }
      }
      const hiddenInScope = Math.max(0, totalInScope - scoped.length);
      const openByCur = {};
      for (const f of open) {
        if (f.costByCurrency && typeof f.costByCurrency === 'object') {
          for (const [ck, cv] of Object.entries(f.costByCurrency)) addCurrencyCents(openByCur, ck, cv);
        } else if (f.costCents) {
          addCurrencyCents(openByCur, f.costCurrency || 'USD', f.costCents);
        }
      }
      const hasOpenCost = Object.keys(openByCur).some(k => openByCur[k] !== 0);
      const status = open.length > 0 ? 'fail' : ((splitVotes.length > 0 || hiddenInScope > 0) ? 'warn' : 'pass');
      let detail;
      if (open.length > 0) {
        detail = `${open.length} open item(s) remaining${hasOpenCost ? ` (${formatCurrencyMap(openByCur, { suffix: '/mo' })} · ${formatCurrencyMap(openByCur, { multiplier: 12, suffix: '/yr' })})` : ''}: ${open.slice(0, 3).map(f => `${f.label} (${f.entityKey})`).join('; ')}${open.length > 3 ? ` +${open.length - 3} more` : ''}${splitVotes.length ? ` · plus ${splitVotes.length} split team vote(s)` : ''}${hiddenInScope ? ` · +${hiddenInScope} truncated at 250-finding cap` : ''}.`;
      } else if (splitVotes.length > 0) {
        detail = `${splitVotes.length} item(s) have conflicting team votes awaiting consensus: ${splitVotes.slice(0, 3).map(f => `${f.label} (${f.entityKey})`).join('; ')}${hiddenInScope ? ` · +${hiddenInScope} truncated at 250-finding cap` : ''}.`;
      } else if (hiddenInScope > 0) {
        detail = `All ${scoped.length} loaded item(s) are decided, but ${hiddenInScope} additional item(s) in scope were truncated at the 250-finding cap — narrow your folder drop to verify every item.`;
      } else {
        detail = scoped.length ? `All ${scoped.length} matched item(s) have fresh team decisions.` : '0 open conflicts detected in plain code.';
      }
      const linkTargets = open.length ? open : splitVotes;
      results.push({
        id: chk.id,
        kind: chk.kind,
        label: chk.label,
        status,
        detail,
        links: linkTargets.slice(0, 4).map(f => ({ kind: 'finding', id: f.id, label: f.entityKey }))
      });
    } else if (chk.kind === 'no_stale_decisions') {
      const stale = Object.entries(td).filter(([, ov]) => ov && ov.stale);
      const status = stale.length === 0 ? 'pass' : 'warn';
      const detail = stale.length === 0
        ? 'All recorded team decisions match current source file hashes.'
        : `${stale.length} prior team decision(s) are stale because underlying source files changed.`;
      results.push({
        id: chk.id,
        kind: chk.kind,
        label: chk.label,
        status,
        detail,
        links: stale.slice(0, 4).map(([fid, ov]) => ({ kind: 'finding', id: fid, label: ov.entityKey || fid }))
      });
    } else if (chk.kind === 'baseline_changes') {
      if (!cd || !cd.hasBaseline) {
        results.push({
          id: chk.id,
          kind: chk.kind,
          label: chk.label,
          status: 'info',
          detail: 'No baseline snapshot active for this view.',
          links: []
        });
      } else if (!cd.hasChanges) {
        results.push({
          id: chk.id,
          kind: chk.kind,
          label: chk.label,
          status: 'pass',
          detail: cd.headline,
          links: []
        });
      } else {
        const changedRels = [
          ...(cd.files.modified || []).map(x => x.rel),
          ...(cd.files.added || []).map(x => x.rel)
        ];
        const chgLinks = [];
        const seenLink = new Set();
        for (const rel of changedRels) {
          if (chgLinks.length >= 3) break;
          const fl = files.find(x => x.rel === rel);
          if (fl && !seenLink.has(fl.id)) {
            seenLink.add(fl.id);
            chgLinks.push({ kind: 'file', id: fl.id, label: fl.name });
          }
        }
        results.push({
          id: chk.id,
          kind: chk.kind,
          label: chk.label,
          status: 'warn',
          detail: cd.headline,
          links: chgLinks
        });
      }
    } else if (chk.kind === 'file_present') {
      const matched = files.filter(f => matchesLiteral(f.rel, chk.pattern) || matchesLiteral(f.name, chk.pattern) || matchesLiteral(f.role, chk.pattern));
      const minRows = Number(chk.minRows) || 0;
      const enoughRows = matched.filter(f => (Number(f.recordCount) || 0) >= minRows);
      const ok = enoughRows.length > 0;
      results.push({
        id: chk.id,
        kind: chk.kind,
        label: chk.label,
        status: ok ? 'pass' : 'fail',
        detail: ok
          ? `Found ${enoughRows.length} matching file(s): ${enoughRows.slice(0, 3).map(f => `${f.rel} (${f.recordCount} rows)`).join(', ')}.`
          : (matched.length
            ? `Found ${matched.length} file(s) matching "${chk.pattern}", but none met >= ${minRows} rows.`
            : `No file matching "${chk.pattern}" found in current workspace drop.`),
        links: enoughRows.slice(0, 3).map(f => ({ kind: 'file', id: f.id, label: f.name }))
      });
    } else if (chk.kind === 'column_fill_rate') {
      const minPct = Number(chk.minFillPct) || 80;
      const colWant = String(chk.column || '').trim().toLowerCase();
      const scopedFiles = files.filter(f => Array.isArray(f.columnProfiles) && f.columnProfiles.length && (matchesLiteral(f.rel, chk.filePattern) || matchesLiteral(f.name, chk.filePattern)));
      const below = [];
      let checkedCols = 0;
      let unprofiledCols = 0;
      for (const fl of scopedFiles) {
        unprofiledCols += Number(fl.unprofiledColumnsCount) || 0;
        for (const cp of fl.columnProfiles) {
          if (colWant && String(cp.header || '').trim().toLowerCase() !== colWant) continue;
          checkedCols++;
          if ((Number(cp.fillPct) || 0) < minPct) {
            below.push({ fl, header: cp.header, fillPct: cp.fillPct });
          }
        }
      }
      if (!checkedCols) {
        results.push({
          id: chk.id,
          kind: chk.kind,
          label: chk.label,
          status: colWant ? 'fail' : 'info',
          detail: colWant
            ? `No matching column "${chk.column}" found in profiled tables${unprofiledCols ? ` (${unprofiledCols} column(s) beyond the profile cap were not profiled)` : ''}.`
            : 'No profiled tabular columns in current drop.',
          links: []
        });
      } else if (!below.length) {
        results.push({
          id: chk.id,
          kind: chk.kind,
          label: chk.label,
          status: (!colWant && unprofiledCols > 0) ? 'warn' : 'pass',
          detail: `All ${checkedCols} checked column(s) across ${scopedFiles.length} table(s) meet >= ${minPct}% completeness${(!colWant && unprofiledCols > 0) ? ` (${unprofiledCols} wide-table column(s) beyond the profile cap were not profiled)` : ''}.`,
          links: []
        });
      } else {
        below.sort((a, b) => a.fillPct - b.fillPct);
        const dedupLinks = [];
        const seenFl = new Set();
        for (const b of below) {
          if (dedupLinks.length >= 3) break;
          if (!seenFl.has(b.fl.id)) {
            seenFl.add(b.fl.id);
            dedupLinks.push({ kind: 'file', id: b.fl.id, label: b.fl.name });
          }
        }
        results.push({
          id: chk.id,
          kind: chk.kind,
          label: chk.label,
          status: 'warn',
          detail: `${below.length} of ${checkedCols} column(s) are below ${minPct}% filled: ${below.slice(0, 4).map(b => `${b.fl.name}.${b.header} (${b.fillPct}%)`).join(', ')}${below.length > 4 ? ` +${below.length - 4} more` : ''}${(!colWant && unprofiledCols > 0) ? ` · ${unprofiledCols} column(s) unprofiled` : ''}.`,
          links: dedupLinks
        });
      }
    } else if (chk.kind === 'no_duplicate_keys') {
      const scopedFiles = files.filter(f => matchesLiteral(f.rel, chk.filePattern) || matchesLiteral(f.name, chk.filePattern));
      const dups = scopedFiles.filter(f => f.numericSummary && (Number(f.numericSummary.dupCount) || 0) > 0);
      results.push({
        id: chk.id,
        kind: chk.kind,
        label: chk.label,
        status: dups.length === 0 ? 'pass' : 'warn',
        detail: dups.length === 0
          ? `0 duplicate key rows across ${scopedFiles.length} scanned file(s).`
          : `${dups.length} file(s) contain duplicate key values: ${dups.slice(0, 4).map(f => `${f.name} (${f.numericSummary.dupCount} dup in ${f.numericSummary.dupCol})`).join(', ')}.`,
        links: dups.slice(0, 3).map(f => ({ kind: 'file', id: f.id, label: f.name }))
      });
    } else if (chk.kind === 'spend_under_cap') {
      const capCents = Number(chk.maxCents) || 0;
      const ci = m.summary && m.summary.costImpact;
      if (ci && ci.mixedCurrency) {
        results.push({
          id: chk.id,
          kind: chk.kind,
          label: chk.label,
          status: 'warn',
          detail: `Flagged recoverable spend spans multiple currencies (${ci.monthlyFormatted}/mo) — not summed or compared against a single-currency cap (${fmtUsd(capCents)}/mo).`,
          links: []
        });
      } else {
        const curCode = (ci && ci.currency) || 'USD';
        const curCents = Number(ci && ci.monthlyCents) || 0;
        const ok = curCode === 'USD' ? (curCents <= capCents) : false;
        results.push({
          id: chk.id,
          kind: chk.kind,
          label: chk.label,
          status: curCode !== 'USD' ? 'warn' : (ok ? 'pass' : 'fail'),
          detail: curCode !== 'USD'
            ? `Flagged recoverable spend is in ${curCode} (${fmtCurrencyCents(curCents, curCode)}/mo) — cannot compare directly against a USD cap (${fmtUsd(capCents)}/mo).`
            : (ok
              ? `Flagged recoverable spend (${fmtUsd(curCents)}/mo) is within cap (${fmtUsd(capCents)}/mo).`
              : `Flagged recoverable spend (${fmtUsd(curCents)}/mo) exceeds cap (${fmtUsd(capCents)}/mo) by ${fmtUsd(curCents - capCents)}/mo.`),
          links: []
        });
      }
    } else if (chk.kind === 'message_triage') {
      const tri = applyTriageHandled(m.messageTriage, opts.triageHandledMap, opts.skippedFiles);
      if (!tri.messageCount && !tri.skippedEmlCount) {
        results.push({ id: chk.id, kind: chk.kind, label: chk.label, status: 'info', detail: 'No .eml messages are loaded in this workspace.', links: [] });
      } else {
        const openHigh = tri.items.filter(it => !it.handled && it.bucket === 'applies' && it.priority === 'high');
        const openApplies = tri.items.filter(it => !it.handled && it.bucket === 'applies' && it.priority !== 'high');
        const openReview = tri.items.filter(it => !it.handled && it.bucket === 'needs-review');
        const status = openHigh.length ? 'fail' : ((openApplies.length || openReview.length || tri.skippedEmlCount) ? 'warn' : 'pass');
        const parts = [];
        if (openHigh.length) parts.push(`${openHigh.length} applicable message(s) with an action, deadline, CVE or attachment still open: ${openHigh.slice(0, 3).map(it => it.rel).join(', ')}${openHigh.length > 3 ? ` +${openHigh.length - 3} more` : ''}`);
        if (openApplies.length) parts.push(`${openApplies.length} applicable message(s) not yet marked handled`);
        if (openReview.length) parts.push(`${openReview.length} message(s) need review: ${openReview.slice(0, 3).map(it => it.rel).join(', ')}${openReview.length > 3 ? ` +${openReview.length - 3} more` : ''}`);
        if (tri.skippedEmlCount) parts.push(`${tri.skippedEmlCount} .eml file(s) were skipped and not read (for example over 5 MB)`);
        const detail = parts.length
          ? parts.join('; ') + '.'
          : `All ${tri.messageCount} message(s) are handled or verified broadcasts with nothing to act on (${tri.counts.likelySkip} low-overlap).`;
        results.push({
          id: chk.id, kind: chk.kind, label: chk.label, status, detail,
          links: [...openHigh, ...openApplies, ...openReview].slice(0, 4).map(it => ({ kind: 'file', id: it.fileId, label: it.rel }))
        });
      }
    } else if (chk.kind === 'prompt_step') {
      if (opts.stripPrompts) {
        results.push({
          id: chk.id,
          kind: chk.kind,
          label: chk.label,
          status: 'info',
          detail: 'Custom review prompt omitted (view in local UI).',
          hasPrompt: Boolean(chk.prompt),
          links: []
        });
      } else {
        results.push({
          id: chk.id,
          kind: chk.kind,
          label: chk.label,
          status: 'info',
          detail: chk.prompt,
          prompt: chk.prompt,
          links: []
        });
      }
    }
  }

  const counts = {
    pass: results.filter(r => r.status === 'pass').length,
    warn: results.filter(r => r.status === 'warn').length,
    fail: results.filter(r => r.status === 'fail').length,
    info: results.filter(r => r.status === 'info').length
  };
  const overallStatus = counts.fail > 0 ? 'fail' : (counts.warn > 0 ? 'warn' : (counts.pass > 0 ? 'pass' : 'info'));
  const mdLines = [
    `### Playbook Run — ${playbook.title} (${overallStatus.toUpperCase()})`,
    `- **Executed (UTC):** ${executedAt} · **Workspace:** ${m.rootName || 'workspace'} (${files.length} files)`,
    `- **Score:** ${counts.pass} pass · ${counts.warn} warn · ${counts.fail} fail · ${counts.info} review prompt(s)`,
    '',
    ...results.map(r => `- [${r.status.toUpperCase()}] **${r.label}** — ${r.detail}`)
  ];

  return {
    playbookId: playbook.id,
    title: playbook.title,
    lens: playbook.lens || '',
    executedAt,
    overallStatus,
    counts,
    results,
    markdown: mdLines.join('\n')
  };
}

/* ===================== v0.6.1 Zero-Cloud Shared Rooms (Append-Only, Signed Local/SMB) ===================== */

export const ROOM_ID_RE = /^[a-z0-9][a-z0-9_-]{1,63}$/;
export const ROOM_EVENT_ID_RE = /^\d{10,16}-[a-z0-9][a-z0-9_-]{0,47}-[a-f0-9]{8}$/;
export const ROOM_REQUEST_ID_RE = /^[a-zA-Z0-9_-]{8,64}$/;
const ROOM_EVENT_FILE_RE = /^(\d{10,16}-[a-z0-9][a-z0-9_-]{0,47}-[a-f0-9]{8})\.json$/;
const ROOM_MAX_ROOMS = 200;
const ROOM_MAX_VALID_MS = 8640000000000000;
const ROOM_MSG_MAX_BYTES = 8192;
const ROOM_SHARE_MAX_BYTES = 12288;
const ROOM_AI_MAX_BYTES = 32768;
const ROOM_STATUS_MAX_BYTES = 2048;
const ROOM_MAX_PINNED_FILES = 24;
const ROOM_MAX_CITATIONS = 24;
const ROOM_NAS_JUNK = new Set(['@eadir', '#recycle', '.snapshot', '$recycle.bin', 'system volume information']);
const ROOM_SHARE_KINDS = new Set(['chat', 'triage', 'finding', 'draft_check']);
const ROOM_PROVIDER_KINDS = new Set(['ollama', 'openai-compatible', 'offline']);
const ROOM_STATUS_ACTIONS = new Set(['rename', 'archive', 'reopen', 'pin_files', 'redact', 'redact_meta']);
const ROOM_META_FIELDS = new Set(['title', 'topic']);
const ROOM_MULTILINE_STRIP_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/g;
const ROOM_PUBKEY_RE = /^ed25519:[A-Za-z0-9_-]{42,44}$/;
const ROOM_REQ_HASH_RE = /^sha256:[a-f0-9]{64}$/;

export function sanitizeRoomMultilineText(raw) {
  return String(raw ?? '')
    .replace(ANSI_ESC_RE, '')
    .replace(/\r\n?/g, '\n')
    .replace(ROOM_MULTILINE_STRIP_RE, '')
    .trim();
}

function sanitizeRoomRelPath(raw) {
  if (typeof raw !== 'string') return '';
  const s = raw
    .replace(ANSI_ESC_RE, '')
    .replace(CTRL_OR_BIDI_RE, '')
    .replace(/[\r\n\t\0]/g, '')
    .replace(/\\/g, '/')
    .replace(/^\/+/, '')
    .trim()
    .slice(0, 180);
  if (!s || s.includes('\0')) return '';
  const segs = s.split('/');
  if (segs.some(seg => !seg || !seg.trim() || seg === '.' || seg === '..')) return '';
  return segs.join('/');
}

function sanitizeRoomPinnedFiles(raw) {
  if (!Array.isArray(raw)) return [];
  const out = [];
  const seen = new Set();
  for (const item of raw) {
    const clean = sanitizeRoomRelPath(item);
    if (!clean) continue;
    const key = clean.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(clean);
    if (out.length >= ROOM_MAX_PINNED_FILES) break;
  }
  return out;
}

function sanitizeRoomCitations(raw) {
  if (!Array.isArray(raw)) return [];
  const out = [];
  const seen = new Set();
  for (const item of raw) {
    const clean = sanitizeDecisionText(item, 220);
    if (!clean) continue;
    if (seen.has(clean)) continue;
    seen.add(clean);
    out.push(clean);
    if (out.length >= ROOM_MAX_CITATIONS) break;
  }
  return out;
}

function sanitizeRoomSourceHashes(raw) {
  const out = {};
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return out;
  let count = 0;
  for (const [k, v] of Object.entries(raw)) {
    if (count >= ROOM_MAX_PINNED_FILES) break;
    const ck = sanitizeRoomRelPath(k);
    const cv = typeof v === 'string' ? v.trim().slice(0, 96) : '';
    if (!ck || !cv || !/^[A-Za-z0-9:_-]+$/.test(cv)) continue;
    out[ck] = cv;
    count++;
  }
  return out;
}

function sanitizeRoomModelLabel(raw) {
  const cleaned = sanitizeDecisionText(raw || '', 80)
    .replace(/https?:\/\/\S+/gi, '')
    .replace(/\b(?:sk|pk|bearer|token)[-_A-Za-z0-9]{10,}\b/gi, '')
    .replace(/\s+/g, ' ')
    .trim();
  return cleaned.slice(0, 80) || 'local-model';
}

function assertSafeRoomPaths(dataDir, roomId = '') {
  if (!dataDir) {
    throw Object.assign(new Error('Workspace dataDir unavailable'), { status: 500, code: 'E_UNSAFE_ROOM_PATH' });
  }
  if (roomId && (typeof roomId !== 'string' || !ROOM_ID_RE.test(roomId))) {
    throw Object.assign(new Error('Invalid room ID (use 2-64 lowercase letters, digits, hyphens, or underscores)'), { status: 400, code: 'E_INVALID_ROOM_ID' });
  }
  let realDataDir;
  try {
    realDataDir = canonicalPath(dataDir);
    const dst = fs.statSync(realDataDir);
    if (!dst.isDirectory()) throw new Error('dataDir is not a directory');
  } catch (err) {
    throw Object.assign(new Error(`Refusing room operation: dataDir is unsafe or unreadable (${err.message}).`), { status: 403, code: 'E_UNSAFE_ROOM_PATH' });
  }
  const checks = [['rooms/', path.join(realDataDir, 'rooms')]];
  if (roomId) {
    checks.push([`rooms/${roomId}/`, path.join(realDataDir, 'rooms', roomId)]);
    checks.push([`rooms/${roomId}/events/`, path.join(realDataDir, 'rooms', roomId, 'events')]);
  }
  for (const [label, expectedReal] of checks) {
    let st;
    try { st = fs.lstatSync(expectedReal); }
    catch (err) {
      if (err && err.code === 'ENOENT') continue;
      throw Object.assign(new Error(`Refusing room operation: cannot inspect ${label} (${err.message}).`), { status: 403, code: 'E_UNSAFE_ROOM_PATH' });
    }
    if (st.isSymbolicLink()) {
      throw Object.assign(new Error(`Refusing room operation: ${label} is a symlink or junction.`), { status: 403, code: 'E_UNSAFE_ROOM_PATH' });
    }
    if (!st.isDirectory()) {
      throw Object.assign(new Error(`Refusing room operation: ${label} exists as a non-directory file.`), { status: 409, code: 'E_UNSAFE_ROOM_PATH' });
    }
    let realP;
    try { realP = canonicalPath(expectedReal); }
    catch (err) {
      throw Object.assign(new Error(`Refusing room operation: cannot resolve ${label} (${err.message}).`), { status: 403, code: 'E_UNSAFE_ROOM_PATH' });
    }
    if (normFsPath(realP) !== normFsPath(expectedReal) || !isPathInsideDir(realP, realDataDir)) {
      throw Object.assign(new Error(`Refusing room operation: ${label} resolves outside dataDir.`), { status: 403, code: 'E_UNSAFE_ROOM_PATH' });
    }
  }
  const roomsRoot = path.join(realDataDir, 'rooms');
  const roomDir = roomId ? path.join(roomsRoot, roomId) : '';
  const eventsDir = roomId ? path.join(roomDir, 'events') : '';
  return { realDataDir, roomsRoot, roomDir, eventsDir };
}

function readSafeRoomJsonFileWithSize(filePath, parentReal) {
  let st;
  try {
    st = fs.lstatSync(filePath);
  } catch {
    return null;
  }
  if (st.isSymbolicLink() || !st.isFile()) return null;
  if (isCloudPlaceholderStat(st, filePath)) return null;
  if (st.size > 256 * 1024) return null;
  try {
    const realFile = canonicalPath(filePath);
    if (!isPathInsideDir(realFile, parentReal)) return null;
    const data = JSON.parse(fs.readFileSync(realFile, 'utf8'));
    return { data, bytes: Math.max(256, (Number(st.size) || 0) + 256) };
  } catch {
    return null;
  }
}

function readSafeRoomJsonFile(filePath, parentReal) {
  const res = readSafeRoomJsonFileWithSize(filePath, parentReal);
  return res ? res.data : null;
}

function writeAtomicRoomJson(destPath, obj, verifyOpts = null) {
  if (fs.existsSync(destPath)) {
    const st = fs.lstatSync(destPath);
    if (st.isSymbolicLink()) {
      throw Object.assign(new Error('Refusing to overwrite symlinked room file'), { status: 403, code: 'E_UNSAFE_ROOM_PATH' });
    }
  }
  const tmp = `${destPath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  try {
    fs.writeFileSync(tmp, JSON.stringify(obj, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmp, destPath);
  } catch (err) {
    try { if (fs.existsSync(tmp)) fs.unlinkSync(tmp); } catch {}
    throw err;
  }
  if (verifyOpts) {
    let st = null;
    try { st = fs.lstatSync(destPath); } catch { st = null; }
    let realWritten = '';
    try { realWritten = canonicalPath(destPath); } catch { realWritten = ''; }
    let safeOk = false;
    try {
      assertSafeRoomPaths(verifyOpts.dataDir, verifyOpts.roomId);
      safeOk = true;
    } catch {
      safeOk = false;
    }
    const ok = Boolean(
      safeOk
      && st
      && !st.isSymbolicLink()
      && st.isFile()
      && realWritten
      && isPathInsideDir(realWritten, verifyOpts.roomDirReal)
      && isPathInsideDir(realWritten, verifyOpts.expectedDirReal)
      && normFsPath(path.dirname(realWritten)) === normFsPath(verifyOpts.expectedDirReal)
    );
    if (!ok) {
      let unlinked = false;
      if (realWritten && path.basename(realWritten) === path.basename(destPath)) {
        try {
          const wst = fs.lstatSync(realWritten);
          if (wst.isFile()) {
            fs.unlinkSync(realWritten);
            unlinked = true;
          }
        } catch {}
      }
      if (!unlinked && st && st.isFile() && !st.isSymbolicLink()) {
        try { fs.unlinkSync(destPath); } catch {}
      }
      throw Object.assign(new Error('Refusing room write: written file resolved outside room directory.'), { status: 403, code: 'E_UNSAFE_ROOM_PATH' });
    }
  }
}

function actorRoomSlug(rawId) {
  const s = safeSlug(String(rawId || 'member')).toLowerCase().replace(/[^a-z0-9_-]/g, '-').slice(0, 40);
  if (!s) return 'member';
  return /^[a-z0-9]/.test(s) ? s : `u-${s}`.slice(0, 40);
}

function deriveRoomId(roomsRoot) {
  // Never built from the title: IDs are permanent and public, so a redacted title would live on in them.
  for (let i = 0; i < 16; i++) {
    const candidate = `room-${crypto.randomBytes(2).toString('hex')}-${crypto.randomBytes(4).toString('hex')}`;
    if (!fs.existsSync(path.join(roomsRoot, candidate))) return candidate;
  }
  return `room-${crypto.randomBytes(8).toString('hex')}-${crypto.randomBytes(4).toString('hex')}`;
}

export function isRedactableRoomEvent(ev) {
  if (!ev || typeof ev !== 'object') return false;
  if (ev.kind === 'message' || ev.kind === 'share_card' || ev.kind === 'ai_reply') return true;
  if (ev.kind === 'status' && (ev.action === 'rename' || ev.action === 'pin_files')) return true;
  if (ev.kind === 'status' && (ev.action === 'archive' || ev.action === 'reopen' || ev.action === 'redact' || ev.action === 'redact_meta')) {
    return Boolean(ev.note);
  }
  return false;
}

function sanitizeRoomMetaFields(raw) {
  if (!Array.isArray(raw)) return [];
  const out = [];
  const seen = new Set();
  for (const item of raw) {
    if (typeof item !== 'string') continue;
    const v = item.trim().toLowerCase();
    if (!ROOM_META_FIELDS.has(v) || seen.has(v)) continue;
    seen.add(v);
    out.push(v);
  }
  return out;
}

// The one field that names who did it, per kind. Must match what normalizeRoomEvent keeps and the page shows.
function roomEventActorId(ev) {
  const v = ev.kind === 'ai_reply' ? ev.triggeredById : (ev.kind === 'status' ? ev.actorId : ev.authorId);
  return typeof v === 'string' ? v : '';
}

function signRoomEventRecord(record, localKey) {
  if (!localKey || !localKey.privPem || !localKey.pubB64u || !localKey.memberId) {
    throw Object.assign(new Error('Device signing key unavailable'), { status: 500, code: 'E_SIGN_KEY' });
  }
  const claimedActorId = roomEventActorId(record);
  if (claimedActorId !== localKey.memberId) {
    throw Object.assign(new Error('Cannot sign another member\'s room event'), { status: 403, code: 'E_SIGN_ACTOR_MISMATCH' });
  }
  const unsigned = {
    ...record,
    signer: { memberId: localKey.memberId, key: 'ed25519:' + localKey.pubB64u }
  };
  const digest = sha256(Buffer.from(jcs(unsigned), 'utf8'));
  const sigInput = Buffer.concat([Buffer.from('cg-room-event.v1/sig\n', 'utf8'), digest]);
  const sigBytes = crypto.sign(null, sigInput, crypto.createPrivateKey(localKey.privPem));
  return {
    ...unsigned,
    sig: {
      alg: 'Ed25519',
      digest: 'sha256:' + digest.toString('hex'),
      value: b64u(sigBytes)
    }
  };
}

function preVerifyRoomEventSig(rawParsed, expectedId, roomId) {
  if (!rawParsed || typeof rawParsed !== 'object') return { present: false };
  if (rawParsed.sig === undefined && rawParsed.signer === undefined) return { present: false };
  const signer = rawParsed.signer;
  const sig = rawParsed.sig;
  if (!signer || typeof signer !== 'object' || typeof signer.memberId !== 'string' || !signer.memberId.trim() || typeof signer.key !== 'string' || !ROOM_PUBKEY_RE.test(signer.key)) {
    return { present: true, mathValid: false, reason: 'invalid_signer' };
  }
  if (!sig || typeof sig !== 'object' || sig.alg !== 'Ed25519' || typeof sig.digest !== 'string' || typeof sig.value !== 'string') {
    return { present: true, mathValid: false, reason: 'invalid_sig_envelope' };
  }
  const claimedActorId = roomEventActorId(rawParsed);
  if (claimedActorId !== signer.memberId) {
    return { present: true, mathValid: false, reason: 'actor_mismatch', signerMemberId: signer.memberId, signerKey: signer.key };
  }
  const expectedMs = Number(String(expectedId || '').split('-')[0]);
  if (rawParsed.eventId !== expectedId || rawParsed.roomId !== roomId || Number(rawParsed.createdAtMs) !== expectedMs) {
    return { present: true, mathValid: false, reason: 'envelope_mismatch', signerMemberId: signer.memberId, signerKey: signer.key };
  }
  try {
    const unsigned = { ...rawParsed };
    delete unsigned.sig;
    const digest = sha256(Buffer.from(jcs(unsigned), 'utf8'));
    const expectedDigest = 'sha256:' + digest.toString('hex');
    if (sig.digest !== expectedDigest) {
      return { present: true, mathValid: false, reason: 'digest_mismatch', signerMemberId: signer.memberId, signerKey: signer.key };
    }
    const rawPub = Buffer.from(signer.key.slice('ed25519:'.length), 'base64url');
    const pubKey = crypto.createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, rawPub]), format: 'der', type: 'spki' });
    const sigInput = Buffer.concat([Buffer.from('cg-room-event.v1/sig\n', 'utf8'), digest]);
    const sigBytes = Buffer.from(sig.value, 'base64url');
    if (sigBytes.length !== 64 || !crypto.verify(null, sigInput, pubKey, sigBytes)) {
      return { present: true, mathValid: false, reason: 'sig_mismatch', signerMemberId: signer.memberId, signerKey: signer.key };
    }
    return { present: true, mathValid: true, reason: '', signerMemberId: signer.memberId, signerKey: signer.key };
  } catch {
    return { present: true, mathValid: false, reason: 'sig_error', signerMemberId: signer.memberId, signerKey: signer.key };
  }
}

function normalizeRoomMeta(meta, roomId) {
  if (!meta || typeof meta !== 'object' || Array.isArray(meta)) return null;
  if (meta.schema !== 'cg-room.v1' || meta.roomId !== roomId) return null;
  const str = (v, n) => (typeof v === 'string' ? sanitizeDecisionText(v, n) : '');
  const createdById = str(meta.createdById, 80);
  const createdBy = str(meta.createdBy, 80) || createdById || 'member';
  const title = str(meta.title, 120) || roomId;
  const topic = str(meta.topic, 400);
  const pinnedFiles = sanitizeRoomPinnedFiles(meta.pinnedFiles);
  let createdAtMs = 0;
  if (typeof meta.createdAtMs === 'number' && Number.isFinite(meta.createdAtMs) && meta.createdAtMs >= 0 && meta.createdAtMs <= 8.64e15) {
    createdAtMs = Math.floor(meta.createdAtMs);
  } else if (typeof meta.createdAt === 'string') {
    const parsedMs = Date.parse(meta.createdAt);
    if (Number.isFinite(parsedMs)) createdAtMs = Math.max(0, Math.min(8.64e15, parsedMs));
  }
  const createdAt = createdAtMs > 0 ? new Date(createdAtMs).toISOString() : '';
  return {
    schema: 'cg-room.v1',
    roomId,
    title,
    topic,
    pinnedFiles,
    createdBy,
    createdById,
    createdAt,
    createdAtMs
  };
}

function normalizeRoomEvent(ev, eventId, roomId) {
  if (!ev || typeof ev !== 'object' || Array.isArray(ev)) return null;
  const ms = Number(eventId.split('-')[0]);
  const safeMs = Number.isFinite(ms) && ms >= 0 && ms <= 8.64e15 ? Math.floor(ms) : 0;
  const createdAt = new Date(safeMs).toISOString();
  const str = (v, n) => (typeof v === 'string' ? sanitizeDecisionText(v, n) : '');
  const multi = (v, maxBytes) => {
    if (typeof v !== 'string') return '';
    const cleaned = sanitizeRoomMultilineText(v);
    if (!maxBytes || Buffer.byteLength(cleaned, 'utf8') <= maxBytes) return cleaned;
    return cleaned.slice(0, maxBytes);
  };
  const base = { schema: 'cg-room-event.v1', eventId, roomId, kind: ev.kind, createdAt, createdAtMs: safeMs };

  if (ev.kind === 'message') {
    const replyTo = (typeof ev.replyToEventId === 'string' && ROOM_EVENT_ID_RE.test(ev.replyToEventId))
      ? ev.replyToEventId
      : null;
    const clientRequestId = (typeof ev.clientRequestId === 'string' && ROOM_REQUEST_ID_RE.test(ev.clientRequestId))
      ? ev.clientRequestId
      : null;
    return {
      ...base,
      authorId: str(ev.authorId, 80),
      authorName: str(ev.authorName, 80) || str(ev.authorId, 80) || 'member',
      text: multi(ev.text, ROOM_MSG_MAX_BYTES * 2),
      ...(replyTo ? { replyToEventId: replyTo } : {}),
      ...(clientRequestId ? { clientRequestId } : {}),
      refs: sanitizeRoomCitations(ev.refs)
    };
  }
  if (ev.kind === 'share_card') {
    return {
      ...base,
      authorId: str(ev.authorId, 80),
      authorName: str(ev.authorName, 80) || str(ev.authorId, 80) || 'member',
      sourceKind: (typeof ev.sourceKind === 'string' && ROOM_SHARE_KINDS.has(ev.sourceKind)) ? ev.sourceKind : 'chat',
      title: str(ev.title, 140) || 'Shared item',
      summary: multi(ev.summary, ROOM_SHARE_MAX_BYTES * 2),
      citations: sanitizeRoomCitations(ev.citations),
      sourceHashes: sanitizeRoomSourceHashes(ev.sourceHashes)
    };
  }
  if (ev.kind === 'ai_reply') {
    const inReplyTo = (typeof ev.inReplyToEventId === 'string' && ROOM_EVENT_ID_RE.test(ev.inReplyToEventId))
      ? ev.inReplyToEventId
      : null;
    const clientRequestId = (typeof ev.clientRequestId === 'string' && ROOM_REQUEST_ID_RE.test(ev.clientRequestId))
      ? ev.clientRequestId
      : null;
    const rawDig = (ev.evidenceDigest && typeof ev.evidenceDigest === 'object' && !Array.isArray(ev.evidenceDigest))
      ? ev.evidenceDigest
      : null;
    const evidenceDigest = rawDig ? {
      files: sanitizeRoomPinnedFiles(rawDig.files),
      totalChars: Math.max(0, Math.floor(Number(rawDig.totalChars) || 0)),
      truncated: Boolean(rawDig.truncated),
      truncatedFields: Array.isArray(rawDig.truncatedFields) ? rawDig.truncatedFields.map(x => str(x, 60)).filter(Boolean).slice(0, 12) : [],
      roomHistoryTruncated: Boolean(rawDig.roomHistoryTruncated),
      roomEventsIncluded: Math.max(0, Math.floor(Number(rawDig.roomEventsIncluded) || 0))
    } : null;
    return {
      ...base,
      triggeredById: str(ev.triggeredById, 80),
      triggeredByName: str(ev.triggeredByName, 80) || str(ev.triggeredById, 80) || 'member',
      inReplyToEventId: inReplyTo,
      ...(clientRequestId ? { clientRequestId } : {}),
      ...(typeof ev.requestQuestionHash === 'string' && ROOM_REQ_HASH_RE.test(ev.requestQuestionHash) ? { requestQuestionHash: ev.requestQuestionHash } : {}),
      modelLabel: typeof ev.modelLabel === 'string' ? sanitizeRoomModelLabel(ev.modelLabel) : 'local-model',
      providerKind: (typeof ev.providerKind === 'string' && ROOM_PROVIDER_KINDS.has(ev.providerKind)) ? ev.providerKind : 'openai-compatible',
      text: multi(ev.text, ROOM_AI_MAX_BYTES * 2),
      evidenceDigest,
      sourceHashes: sanitizeRoomSourceHashes(ev.sourceHashes)
    };
  }
  if (ev.kind === 'status') {
    if (typeof ev.action !== 'string' || !ROOM_STATUS_ACTIONS.has(ev.action)) return null;
    const out = {
      ...base,
      actorId: str(ev.actorId, 80),
      actorName: str(ev.actorName, 80) || str(ev.actorId, 80) || 'member',
      action: ev.action
    };
    if (ev.action === 'redact') {
      if (typeof ev.targetEventId !== 'string' || !ROOM_EVENT_ID_RE.test(ev.targetEventId)) return null;
      out.targetEventId = ev.targetEventId;
    } else if (ev.action === 'rename') {
      out.value = str(ev.value, 120);
    } else if (ev.action === 'pin_files') {
      out.value = sanitizeRoomPinnedFiles(ev.value);
    } else if (ev.action === 'redact_meta') {
      const fields = sanitizeRoomMetaFields(ev.value);
      if (!fields.length) return null;
      out.value = fields;
    }
    const note = str(ev.note, 300);
    if (note) out.note = note;
    return out;
  }
  return null;
}

export function createRoomStore(dataDir, opts = {}) {
  const trustStore = (opts && opts.store && typeof opts.store === 'object') ? opts.store : null;
  const maxCacheBytes = Math.max(1024, Math.floor(Number(opts.maxEventCacheBytes) || (128 * 1024 * 1024)));
  const maxCacheEntries = opts.maxEventCacheEntries != null
    ? Math.max(10, Math.floor(Number(opts.maxEventCacheEntries) || 0))
    : Infinity;
  const eventCache = new Map();
  let eventCacheBytes = 0;
  const roomCacheKeys = new Map();

  function getPinnedFounder() {
    if (!trustStore) return null;
    const pins = typeof trustStore.getTrustPins === 'function' ? trustStore.getTrustPins() : null;
    if (!pins || pins.legacyPinNotice) return null;
    if (!pins.founderMemberId || !pins.founderPubKey) return null;
    return { founderMemberId: pins.founderMemberId, founderPubKey: pins.founderPubKey };
  }

  function resolveTrustedRoomRoster() {
    if (!trustStore) return { ok: false, reason: 'no_trust_store', members: new Map(), founderMemberId: null, founderPubKey: null };
    const ws = typeof trustStore.getWorkspace === 'function' ? trustStore.getWorkspace() : null;
    const pins = typeof trustStore.getTrustPins === 'function' ? trustStore.getTrustPins() : null;
    if (!pins) return { ok: false, reason: 'no_trust_pins', members: new Map(), founderMemberId: null, founderPubKey: null };
    if (pins.legacyPinNotice) return { ok: false, reason: 'legacy_pin_mismatch', members: new Map(), founderMemberId: null, founderPubKey: null };
    const founderMemberId = pins.founderMemberId || null;
    const founderPubKey = pins.founderPubKey || null;
    const founderMismatch = Boolean(
      (founderMemberId && (!ws || ws.founderMemberId !== founderMemberId))
      || (founderPubKey && ws && ws.founderPubKey && ws.founderPubKey !== founderPubKey)
      || (pins.workspaceId && (!ws || ws.id !== pins.workspaceId))
    );
    if (founderMismatch) return { ok: false, reason: 'founder_mismatch', members: new Map(), founderMemberId, founderPubKey };
    if (!founderPubKey) return { ok: false, reason: 'roster_invalid', members: new Map(), founderMemberId, founderPubKey };
    const expectedWsId = pins.workspaceId || (ws && ws.id) || null;
    const rosterRaw = typeof trustStore.getSignedRoster === 'function' ? trustStore.getSignedRoster() : null;
    const rosterRes = verifySignedRoster(rosterRaw, founderPubKey, expectedWsId);
    if (!rosterRes) return { ok: false, reason: 'roster_invalid', members: new Map(), founderMemberId, founderPubKey };
    if (rosterRes.version < 1) return { ok: false, reason: 'roster_unversioned', members: new Map(), founderMemberId, founderPubKey };
    if ((pins.rosterVersion || 0) > 0 && rosterRes.version < pins.rosterVersion) {
      return { ok: false, reason: 'roster_replay', members: new Map(), founderMemberId, founderPubKey };
    }
    return { ok: true, reason: '', members: rosterRes.members, founderMemberId, founderPubKey };
  }

  function annotateEventSignature(ev, sigMeta, rosterInfo) {
    if (!sigMeta || !sigMeta.present) return { ...ev, signatureStatus: 'unsigned' };
    if (!sigMeta.mathValid) {
      return { ...ev, signatureStatus: 'invalid', signatureReason: sigMeta.reason || 'sig_mismatch' };
    }
    // RT-4: claiming the pinned founder's member ID with a different key is always invalid, never merely unverified.
    if (rosterInfo && rosterInfo.founderMemberId && rosterInfo.founderPubKey
      && sigMeta.signerMemberId === rosterInfo.founderMemberId
      && sigMeta.signerKey !== rosterInfo.founderPubKey) {
      return { ...ev, signatureStatus: 'invalid', signatureReason: 'founder_key_mismatch' };
    }
    if (!rosterInfo || !rosterInfo.ok) {
      return { ...ev, signatureStatus: 'unverified', signatureReason: (rosterInfo && rosterInfo.reason) || 'roster_invalid' };
    }
    const member = rosterInfo.members.get(sigMeta.signerMemberId);
    if (!member || member.pubKey !== sigMeta.signerKey) {
      return { ...ev, signatureStatus: 'unverified', signatureReason: 'untrusted_signer' };
    }
    // A verified event shows the founder-approved name, never the name typed into the file.
    const nameKey = ev.kind === 'ai_reply' ? 'triggeredByName' : (ev.kind === 'status' ? 'actorName' : 'authorName');
    return {
      ...ev,
      [nameKey]: member.name,
      signatureStatus: 'verified',
      signerMemberId: member.id,
      signerName: member.name,
      signerRole: member.role
    };
  }

  function cacheDelete(key) {
    const entry = eventCache.get(key);
    if (!entry) return;
    eventCache.delete(key);
    eventCacheBytes = Math.max(0, eventCacheBytes - entry.bytes);
    const sep = key.indexOf('\0');
    if (sep > 0) {
      const oldRoomId = key.slice(0, sep);
      const oldSet = roomCacheKeys.get(oldRoomId);
      if (oldSet) {
        oldSet.delete(key);
        if (oldSet.size === 0) roomCacheKeys.delete(oldRoomId);
      }
    }
  }

  function cacheTouch(key, entry) {
    eventCache.delete(key);
    eventCache.set(key, entry);
  }

  function cacheInsertIfRoom(roomId, key, val, sigMeta, bytes, scanProtectedKeys) {
    if (bytes > maxCacheBytes) return false;
    if (eventCache.has(key)) cacheDelete(key);
    while ((eventCacheBytes + bytes > maxCacheBytes || eventCache.size + 1 > maxCacheEntries) && eventCache.size > 0) {
      const oldestKey = eventCache.keys().next().value;
      if (scanProtectedKeys.has(oldestKey)) return false;
      cacheDelete(oldestKey);
    }
    if (eventCacheBytes + bytes > maxCacheBytes || eventCache.size + 1 > maxCacheEntries) return false;
    eventCache.set(key, { value: val, sigMeta, bytes });
    eventCacheBytes += bytes;
    let rset = roomCacheKeys.get(roomId);
    if (!rset) {
      rset = new Set();
      roomCacheKeys.set(roomId, rset);
    }
    rset.add(key);
    scanProtectedKeys.add(key);
    return true;
  }

  function readRoomMetaAndEvents(roomId) {
    const safe = assertSafeRoomPaths(dataDir, roomId);
    if (!fs.existsSync(safe.roomDir)) return null;
    const rawMeta = readSafeRoomJsonFile(path.join(safe.roomDir, 'room.json'), safe.roomDir);
    const meta = normalizeRoomMeta(rawMeta, roomId);
    if (!meta) return null;

    const rawEvents = [];
    const sigMetaById = new Map();
    let unreadableCount = 0;
    const presentKeys = new Set();
    const scanProtectedKeys = new Set();
    let scanCacheFull = false;
    if (fs.existsSync(safe.eventsDir)) {
      let names = [];
      try { names = fs.readdirSync(safe.eventsDir); } catch { names = []; }
      for (const name of names) {
        if (!name || name.startsWith('.') || name.endsWith('.tmp')) continue;
        if (ROOM_NAS_JUNK.has(name.toLowerCase())) continue;
        const m = name.match(ROOM_EVENT_FILE_RE);
        if (!m) continue;
        const expectedId = m[1];
        const cacheKey = `${roomId}\0${name}`;
        presentKeys.add(cacheKey);
        if (eventCache.has(cacheKey)) {
          const cached = eventCache.get(cacheKey);
          cacheTouch(cacheKey, cached);
          scanProtectedKeys.add(cacheKey);
          rawEvents.push(cached.value);
          sigMetaById.set(expectedId, cached.sigMeta || { present: false });
          continue;
        }
        const readRes = readSafeRoomJsonFileWithSize(path.join(safe.eventsDir, name), safe.eventsDir);
        const parsed = readRes ? readRes.data : null;
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || parsed.schema !== 'cg-room-event.v1' || parsed.roomId !== roomId || parsed.eventId !== expectedId || !['message', 'share_card', 'ai_reply', 'status'].includes(parsed.kind)) {
          unreadableCount++;
          continue;
        }
        const norm = normalizeRoomEvent(parsed, expectedId, roomId);
        if (!norm) {
          unreadableCount++;
          continue;
        }
        const sigMeta = preVerifyRoomEventSig(parsed, expectedId, roomId);
        if (!scanCacheFull) {
          if (!cacheInsertIfRoom(roomId, cacheKey, norm, sigMeta, readRes.bytes, scanProtectedKeys)) {
            scanCacheFull = true;
          }
        }
        rawEvents.push(norm);
        sigMetaById.set(expectedId, sigMeta);
      }
    }
    const prevSet = roomCacheKeys.get(roomId);
    if (prevSet) {
      for (const oldKey of [...prevSet]) {
        if (!presentKeys.has(oldKey)) cacheDelete(oldKey);
      }
    }

    rawEvents.sort((a, b) =>
      ((Number(a.createdAtMs) || 0) - (Number(b.createdAtMs) || 0))
      || String(a.eventId || '').localeCompare(String(b.eventId || ''))
    );

    const redactedByEventId = {};
    let titleRedacted = false;
    let topicRedacted = false;
    for (const ev of rawEvents) {
      if (ev.kind === 'status' && ev.action === 'redact' && typeof ev.targetEventId === 'string' && ROOM_EVENT_ID_RE.test(ev.targetEventId)) {
        redactedByEventId[ev.targetEventId] = {
          actorId: ev.actorId,
          actorName: ev.actorName,
          createdAt: ev.createdAt,
          byEventId: ev.eventId
        };
      } else if (ev.kind === 'status' && ev.action === 'redact_meta' && Array.isArray(ev.value)) {
        if (ev.value.includes('title')) titleRedacted = true;
        if (ev.value.includes('topic')) topicRedacted = true;
      }
    }

    const baseTitle = titleRedacted ? '(redacted)' : meta.title;
    let title = baseTitle;
    const topic = topicRedacted ? '' : meta.topic;
    let archived = false;
    let pinnedFiles = [...meta.pinnedFiles];
    let pinnedFounder = undefined;
    for (const ev of rawEvents) {
      if (ev.kind !== 'status') continue;
      // A broken signature or spoofed founder key means the file cannot be trusted to change the room. Redactions still hide text (fail closed).
      const sm = sigMetaById.get(ev.eventId);
      if (sm && sm.present) {
        if (!sm.mathValid) continue;
        if (ev.action === 'rename' || ev.action === 'archive' || ev.action === 'reopen' || ev.action === 'pin_files') {
          if (pinnedFounder === undefined) pinnedFounder = getPinnedFounder();
          if (pinnedFounder && sm.signerMemberId === pinnedFounder.founderMemberId && sm.signerKey !== pinnedFounder.founderPubKey) {
            continue;
          }
        }
      }
      if (ev.action === 'rename') {
        if (redactedByEventId[ev.eventId]) continue;
        if (typeof ev.value === 'string' && ev.value) title = ev.value;
      } else if (ev.action === 'archive') {
        archived = true;
      } else if (ev.action === 'reopen') {
        archived = false;
      } else if (ev.action === 'pin_files') {
        if (redactedByEventId[ev.eventId]) continue;
        if (Array.isArray(ev.value)) pinnedFiles = sanitizeRoomPinnedFiles(ev.value);
      }
    }
    const lastEv = rawEvents.length ? rawEvents[rawEvents.length - 1] : null;
    const room = {
      schema: 'cg-room.v1',
      roomId: meta.roomId,
      baseTitle,
      title,
      topic,
      titleRedacted,
      topicRedacted,
      pinnedFiles,
      archived,
      createdBy: meta.createdBy,
      createdById: meta.createdById,
      createdAt: meta.createdAt,
      createdAtMs: meta.createdAtMs,
      eventCount: rawEvents.length,
      unreadableCount,
      lastEventId: lastEv ? lastEv.eventId : null,
      lastEventAt: lastEv ? lastEv.createdAt : meta.createdAt,
      lastEventAtMs: lastEv ? (Number(lastEv.createdAtMs) || 0) : meta.createdAtMs,
      redactedByEventId
    };
    return { safe, room, rawEvents, sigMetaById, unreadableCount };
  }

  function createRoom(actor, input = {}) {
    const title = sanitizeDecisionText(input.title || '', 120);
    if (!title) throw Object.assign(new Error('Room title is required'), { status: 400 });
    const topic = sanitizeDecisionText(input.topic || '', 400);
    const pinnedFiles = sanitizeRoomPinnedFiles(input.pinnedFiles);
    const baseSafe = assertSafeRoomPaths(dataDir);
    if (fs.existsSync(baseSafe.roomsRoot)) {
      const activeRooms = listRooms({ includeArchived: false });
      if (activeRooms.length >= ROOM_MAX_ROOMS) {
        throw Object.assign(new Error(`Room limit reached (${ROOM_MAX_ROOMS} active rooms). Archive or clean up old rooms first.`), { status: 409 });
      }
    }
    fs.mkdirSync(baseSafe.roomsRoot, { recursive: true, mode: 0o700 });
    const roomId = deriveRoomId(baseSafe.roomsRoot);
    const safe = assertSafeRoomPaths(dataDir, roomId);
    fs.mkdirSync(safe.eventsDir, { recursive: true, mode: 0o700 });
    // Re-verify immediately after creation
    assertSafeRoomPaths(dataDir, roomId);
    const createdAtMs = Date.now();
    const record = {
      schema: 'cg-room.v1',
      roomId,
      title,
      topic,
      pinnedFiles,
      createdBy: sanitizeDecisionText((actor && actor.displayName) || (actor && actor.id) || 'member', 80) || 'member',
      createdById: String((actor && actor.id) || 'member').slice(0, 80),
      createdAt: new Date(createdAtMs).toISOString(),
      createdAtMs
    };
    writeAtomicRoomJson(path.join(safe.roomDir, 'room.json'), record, {
      dataDir,
      roomId,
      expectedDirReal: safe.roomDir,
      roomDirReal: safe.roomDir
    });
    return {
      ...record,
      baseTitle: record.title,
      titleRedacted: false,
      topicRedacted: false,
      archived: false,
      eventCount: 0,
      unreadableCount: 0,
      lastEventId: null,
      lastEventAt: record.createdAt,
      lastEventAtMs: createdAtMs,
      redactedByEventId: {}
    };
  }

  function getRoom(roomId) {
    const res = readRoomMetaAndEvents(roomId);
    return res ? res.room : null;
  }

  function listRooms({ includeArchived = false } = {}) {
    const baseSafe = assertSafeRoomPaths(dataDir);
    if (!fs.existsSync(baseSafe.roomsRoot)) return [];
    let entries = [];
    try { entries = fs.readdirSync(baseSafe.roomsRoot, { withFileTypes: true }); }
    catch { return []; }
    const rooms = [];
    for (const ent of entries) {
      if (!ent || !ent.name || ent.name.startsWith('.')) continue;
      if (ROOM_NAS_JUNK.has(ent.name.toLowerCase())) continue;
      if (!ROOM_ID_RE.test(ent.name)) continue;
      if (ent.isSymbolicLink() || !ent.isDirectory()) continue;
      try {
        const loaded = readRoomMetaAndEvents(ent.name);
        if (!loaded) continue;
        if (!includeArchived && loaded.room.archived) continue;
        const { redactedByEventId: _omitRedacted, ...summary } = loaded.room;
        rooms.push({
          ...summary,
          eventIds: loaded.rawEvents.map(e => e.eventId)
        });
      } catch { /* skip unsafe or unreadable room dir */ }
    }
    rooms.sort((a, b) =>
      ((Number(b.lastEventAtMs) || 0) - (Number(a.lastEventAtMs) || 0))
      || String(a.roomId || '').localeCompare(String(b.roomId || ''))
    );
    return rooms;
  }

  function appendEvent(roomId, actor, input = {}, appendOpts = {}) {
    const loaded = readRoomMetaAndEvents(roomId);
    if (!loaded) throw Object.assign(new Error('Room not found'), { status: 404 });
    const kind = String(input.kind || '').trim();
    if (!['message', 'share_card', 'ai_reply', 'status'].includes(kind)) {
      throw Object.assign(new Error('Invalid room event kind'), { status: 400 });
    }
    if (loaded.room.archived && !(kind === 'status' && ['reopen', 'redact', 'redact_meta'].includes(input.action))) {
      throw Object.assign(new Error('Room is archived. Reopen it before posting.'), { status: 409 });
    }
    let createdAtMs = typeof input._createdAtMs === 'number' && Number.isFinite(input._createdAtMs)
      ? Math.max(1000000000000, Math.min(ROOM_MAX_VALID_MS, Math.floor(input._createdAtMs)))
      : Date.now();
    if (kind === 'status' && loaded.rawEvents.length) {
      const latestMs = Math.max(0, Number(loaded.rawEvents[loaded.rawEvents.length - 1].createdAtMs) || 0);
      if (latestMs > 0 && createdAtMs <= latestMs) {
        createdAtMs = Math.min(ROOM_MAX_VALID_MS, latestMs + 1);
      }
    }
    const createdAt = new Date(createdAtMs).toISOString();
    const actorId = String((actor && actor.id) || 'member').slice(0, 80);
    const actorName = sanitizeDecisionText((actor && actor.displayName) || actorId, 80) || actorId;
    const eventId = `${createdAtMs}-${actorRoomSlug(actorId)}-${crypto.randomBytes(4).toString('hex')}`;
    const env = { schema: 'cg-room-event.v1', eventId, roomId, kind, createdAt, createdAtMs };
    let record;

    if (kind === 'message') {
      const text = sanitizeRoomMultilineText(input.text || '');
      if (!text) throw Object.assign(new Error('Message text is required'), { status: 400 });
      if (Buffer.byteLength(text, 'utf8') > ROOM_MSG_MAX_BYTES) {
        throw Object.assign(new Error(`Message text exceeds ${ROOM_MSG_MAX_BYTES} byte limit`), { status: 413 });
      }
      let clientRequestId = null;
      if (input.clientRequestId != null && input.clientRequestId !== '') {
        const crid = String(input.clientRequestId).trim();
        if (!ROOM_REQUEST_ID_RE.test(crid)) {
          throw Object.assign(new Error('Invalid clientRequestId'), { status: 400 });
        }
        clientRequestId = crid;
      }
      const replyTo = (typeof input.replyToEventId === 'string' && ROOM_EVENT_ID_RE.test(input.replyToEventId))
        ? input.replyToEventId
        : null;
      record = {
        ...env,
        authorId: actorId,
        authorName: actorName,
        text,
        ...(replyTo ? { replyToEventId: replyTo } : {}),
        ...(clientRequestId ? { clientRequestId } : {}),
        refs: sanitizeRoomCitations(input.refs)
      };
    } else if (kind === 'share_card') {
      const sourceKind = ROOM_SHARE_KINDS.has(input.sourceKind) ? input.sourceKind : 'chat';
      const title = sanitizeDecisionText(input.title || '', 140) || 'Shared item';
      const summary = sanitizeRoomMultilineText(input.summary || '');
      if (!summary) throw Object.assign(new Error('Share card summary is required'), { status: 400 });
      const payloadBytes = Buffer.byteLength(summary, 'utf8') + Buffer.byteLength(title, 'utf8');
      if (payloadBytes > ROOM_SHARE_MAX_BYTES) {
        throw Object.assign(new Error(`Share card exceeds ${ROOM_SHARE_MAX_BYTES} byte limit`), { status: 413 });
      }
      record = {
        ...env,
        authorId: actorId,
        authorName: actorName,
        sourceKind,
        title,
        summary,
        citations: sanitizeRoomCitations(input.citations),
        sourceHashes: sanitizeRoomSourceHashes(input.sourceHashes)
      };
    } else if (kind === 'ai_reply') {
      const text = sanitizeRoomMultilineText(input.text || '');
      if (!text) throw Object.assign(new Error('AI reply text is required'), { status: 400 });
      if (Buffer.byteLength(text, 'utf8') > ROOM_AI_MAX_BYTES) {
        throw Object.assign(new Error(`AI reply exceeds ${ROOM_AI_MAX_BYTES} byte limit`), { status: 413 });
      }
      let clientRequestId = null;
      if (input.clientRequestId != null && input.clientRequestId !== '') {
        const crid = String(input.clientRequestId).trim();
        if (!ROOM_REQUEST_ID_RE.test(crid)) {
          throw Object.assign(new Error('Invalid clientRequestId'), { status: 400 });
        }
        clientRequestId = crid;
      }
      const inReplyTo = (typeof input.inReplyToEventId === 'string' && ROOM_EVENT_ID_RE.test(input.inReplyToEventId))
        ? input.inReplyToEventId
        : null;
      const providerKind = ROOM_PROVIDER_KINDS.has(input.providerKind) ? input.providerKind : 'openai-compatible';
      const rawDig = (input.evidenceDigest && typeof input.evidenceDigest === 'object') ? input.evidenceDigest : {};
      const requestQuestionHash = (typeof input.requestQuestionHash === 'string' && ROOM_REQ_HASH_RE.test(input.requestQuestionHash))
        ? input.requestQuestionHash
        : null;
      record = {
        ...env,
        triggeredById: actorId,
        triggeredByName: actorName,
        inReplyToEventId: inReplyTo,
        ...(clientRequestId ? { clientRequestId } : {}),
        ...(requestQuestionHash ? { requestQuestionHash } : {}),
        modelLabel: sanitizeRoomModelLabel(input.modelLabel),
        providerKind,
        text,
        evidenceDigest: {
          files: sanitizeRoomPinnedFiles(rawDig.files),
          totalChars: Math.max(0, Math.floor(Number(rawDig.totalChars) || 0)),
          truncated: Boolean(rawDig.truncated),
          truncatedFields: Array.isArray(rawDig.truncatedFields) ? rawDig.truncatedFields.map(x => sanitizeDecisionText(x, 60)).filter(Boolean).slice(0, 12) : [],
          roomHistoryTruncated: Boolean(rawDig.roomHistoryTruncated),
          roomEventsIncluded: Math.max(0, Math.floor(Number(rawDig.roomEventsIncluded) || 0))
        },
        sourceHashes: sanitizeRoomSourceHashes(input.sourceHashes)
      };
    } else {
      const action = String(input.action || '').trim();
      if (!ROOM_STATUS_ACTIONS.has(action)) {
        throw Object.assign(new Error('Invalid room status action'), { status: 400 });
      }
      const note = sanitizeDecisionText(input.note || '', 300);
      let targetEventId = null;
      let value = null;
      if (action === 'redact') {
        if (typeof input.targetEventId !== 'string' || !ROOM_EVENT_ID_RE.test(input.targetEventId)) {
          throw Object.assign(new Error('Valid targetEventId is required for redact'), { status: 400 });
        }
        const exists = loaded.rawEvents.some(e => e.eventId === input.targetEventId && isRedactableRoomEvent(e));
        if (!exists) throw Object.assign(new Error('Target event not found in room'), { status: 404 });
        targetEventId = input.targetEventId;
      } else if (action === 'rename') {
        value = sanitizeDecisionText(input.value || '', 120);
        if (!value) throw Object.assign(new Error('New room title is required'), { status: 400 });
      } else if (action === 'pin_files') {
        value = sanitizeRoomPinnedFiles(input.value);
      } else if (action === 'redact_meta') {
        const fields = sanitizeRoomMetaFields(input.value);
        if (!fields.length) {
          throw Object.assign(new Error('redact_meta requires non-empty value containing "title" and/or "topic"'), { status: 400 });
        }
        value = fields;
      }
      record = {
        ...env,
        actorId,
        actorName,
        action,
        ...(targetEventId ? { targetEventId } : {}),
        ...(value !== null ? { value } : {}),
        ...(note ? { note } : {})
      };
      if (Buffer.byteLength(JSON.stringify(record), 'utf8') > ROOM_STATUS_MAX_BYTES) {
        throw Object.assign(new Error(`Status event exceeds ${ROOM_STATUS_MAX_BYTES} byte limit`), { status: 413 });
      }
    }

    let sigMeta = { present: false };
    if (appendOpts && appendOpts.signingKey) {
      record = signRoomEventRecord(record, appendOpts.signingKey);
      sigMeta = preVerifyRoomEventSig(record, eventId, roomId);
    }

    fs.mkdirSync(loaded.safe.eventsDir, { recursive: true, mode: 0o700 });
    assertSafeRoomPaths(dataDir, roomId);
    writeAtomicRoomJson(path.join(loaded.safe.eventsDir, `${eventId}.json`), record, {
      dataDir,
      roomId,
      expectedDirReal: loaded.safe.eventsDir,
      roomDirReal: loaded.safe.roomDir
    });
    const normOut = normalizeRoomEvent(record, eventId, roomId) || record;
    return annotateEventSignature(normOut, sigMeta, resolveTrustedRoomRoster());
  }

  function findByClientRequestId(roomId, actorId, clientRequestId) {
    if (!actorId || typeof clientRequestId !== 'string' || !ROOM_REQUEST_ID_RE.test(clientRequestId)) return null;
    const loaded = readRoomMetaAndEvents(roomId);
    if (!loaded) return null;
    const aiRaw = loaded.rawEvents.find(ev =>
      ev && ev.kind === 'ai_reply' && ev.triggeredById === actorId && ev.clientRequestId === clientRequestId
    );
    if (!aiRaw) return null;
    const qRaw = loaded.rawEvents.find(ev =>
      ev && ev.kind === 'message' && ev.authorId === actorId && ev.clientRequestId === clientRequestId
    );
    const ids = qRaw ? [qRaw.eventId, aiRaw.eventId] : [aiRaw.eventId];
    const readRes = readEvents(roomId, { ids });
    if (!readRes) return null;
    const event = readRes.events.find(e => e.eventId === aiRaw.eventId) || null;
    const questionEvent = qRaw ? (readRes.events.find(e => e.eventId === qRaw.eventId) || null) : null;
    return event ? {
      event,
      questionEvent,
      requestQuestionHash: aiRaw.requestQuestionHash || '',
      rawQuestionText: qRaw ? qRaw.text : null
    } : null;
  }

  function readEvents(roomId, opts = {}) {
    const loaded = readRoomMetaAndEvents(roomId);
    if (!loaded) return null;
    const { room, rawEvents, sigMetaById, unreadableCount } = loaded;
    const rosterInfo = resolveTrustedRoomRoster();
    const lookbackMs = Math.max(0, Math.min(3600000, Number.isFinite(Number(opts.lookbackMs)) ? Number(opts.lookbackMs) : 60000));
    const limit = Math.max(1, Math.min(1000, Math.floor(Number(opts.limit) || 200)));
    const includeRedactedRaw = Boolean(opts.includeRedactedRaw);
    const after = typeof opts.after === 'string' ? opts.after.trim() : '';
    const before = typeof opts.before === 'string' ? opts.before.trim() : '';

    const redactorName = (red) => {
      const sm = sigMetaById.get(red.byEventId);
      const m = sm && sm.present && sm.mathValid && rosterInfo.ok ? rosterInfo.members.get(sm.signerMemberId) : null;
      return (m && m.pubKey === sm.signerKey) ? m.name : red.actorName;
    };
    const masked = rawEvents.map(ev => {
      const sigMeta = sigMetaById.get(ev.eventId) || { present: false };
      const red = room.redactedByEventId[ev.eventId];
      if (!red || includeRedactedRaw || !isRedactableRoomEvent(ev)) {
        return annotateEventSignature(ev, sigMeta, rosterInfo);
      }
      const baseRed = {
        schema: ev.schema,
        eventId: ev.eventId,
        roomId: ev.roomId,
        kind: ev.kind,
        createdAt: ev.createdAt,
        createdAtMs: ev.createdAtMs,
        redacted: true,
        redactedBy: redactorName(red),
        redactedById: red.actorId,
        redactedAt: red.createdAt
      };
      let outEv;
      if (ev.kind === 'message') {
        outEv = { ...baseRed, authorId: ev.authorId, authorName: ev.authorName, text: '', refs: [] };
      } else if (ev.kind === 'share_card') {
        outEv = { ...baseRed, authorId: ev.authorId, authorName: ev.authorName, sourceKind: ev.sourceKind, title: '', summary: '', citations: [], sourceHashes: {} };
      } else if (ev.kind === 'ai_reply') {
        outEv = { ...baseRed, triggeredById: ev.triggeredById, triggeredByName: ev.triggeredByName, modelLabel: ev.modelLabel, providerKind: ev.providerKind, text: '', evidenceDigest: null, sourceHashes: {} };
      } else if (ev.action === 'archive' || ev.action === 'reopen' || ev.action === 'redact' || ev.action === 'redact_meta') {
        outEv = {
          ...baseRed,
          actorId: ev.actorId,
          actorName: ev.actorName,
          action: ev.action,
          ...(ev.targetEventId ? { targetEventId: ev.targetEventId } : {}),
          ...(ev.action === 'redact_meta' && Array.isArray(ev.value) ? { value: ev.value } : {}),
          note: ''
        };
      } else {
        outEv = { ...baseRed, actorId: ev.actorId, actorName: ev.actorName, action: ev.action, value: ev.action === 'pin_files' ? [] : '', note: '' };
      }
      return annotateEventSignature(outEv, sigMeta, rosterInfo);
    });

    const allEventIds = masked.map(e => e.eventId);
    if (Array.isArray(opts.ids)) {
      const want = new Set(opts.ids);
      const { redactedByEventId: _r, ...pub } = room;
      return {
        room: pub,
        events: masked.filter(e => want.has(e.eventId)),
        totalEvents: masked.length,
        hasMore: false,
        latestEventId: allEventIds.length ? allEventIds[allEventIds.length - 1] : null,
        eventIds: allEventIds,
        unreadableCount
      };
    }

    let filtered = masked;
    let hasMore = false;
    if (after && ROOM_EVENT_ID_RE.test(after)) {
      const exact = masked.find(e => e.eventId === after);
      const afterMs = exact ? (Number(exact.createdAtMs) || 0) : (Number(after.split('-')[0]) || 0);
      const cutoff = Math.max(0, afterMs - lookbackMs);
      filtered = masked.filter(e => (Number(e.createdAtMs) || 0) >= cutoff);
      if (filtered.length > limit) {
        hasMore = true;
        filtered = filtered.slice(filtered.length - limit);
      }
    } else if (before && ROOM_EVENT_ID_RE.test(before)) {
      const idx = masked.findIndex(e => e.eventId === before);
      if (idx >= 0) {
        const sliceEnd = idx;
        const sliceStart = Math.max(0, sliceEnd - limit);
        hasMore = sliceStart > 0;
        filtered = masked.slice(sliceStart, sliceEnd);
      } else {
        const beforeMs = Number(before.split('-')[0]) || 0;
        const older = masked.filter(e => (Number(e.createdAtMs) || 0) < beforeMs);
        hasMore = older.length > limit;
        filtered = older.slice(-limit);
      }
    } else if (masked.length > limit) {
      hasMore = true;
      filtered = masked.slice(-limit);
    }

    const { redactedByEventId: _omitRed, ...publicRoom } = room;
    return {
      room: publicRoom,
      events: filtered,
      totalEvents: masked.length,
      hasMore,
      latestEventId: allEventIds.length ? allEventIds[allEventIds.length - 1] : null,
      eventIds: allEventIds,
      unreadableCount
    };
  }

  return { createRoom, getRoom, listRooms, appendEvent, readEvents, findByClientRequestId, assertSafeRoomPaths };
}

export function annotateRoomEventsStaleness(events, model) {
  const currentHashes = new Map();
  const hashesPresent = new Set();
  if (model && Array.isArray(model.files)) {
    for (const fl of model.files) {
      if (fl && fl.rel && fl.hash) {
        currentHashes.set(fl.rel, fl.hash);
        hashesPresent.add(fl.hash);
      }
    }
  }
  return (Array.isArray(events) ? events : []).map(ev => {
    if (!ev || ev.redacted || !ev.sourceHashes || typeof ev.sourceHashes !== 'object') return ev;
    const entries = Object.entries(ev.sourceHashes);
    if (!entries.length) {
      return {
        ...ev,
        staleness: { state: 'none', stale: false, changedFiles: [], missingFiles: [], freshFiles: [], label: '' },
        stale: false,
        changedFiles: [],
        missingFiles: []
      };
    }
    const changedFiles = [];
    const missingFiles = [];
    const freshFiles = [];
    for (const [rel, expectedHash] of entries) {
      if (currentHashes.has(rel)) {
        if (currentHashes.get(rel) === expectedHash) freshFiles.push(rel);
        else changedFiles.push(rel);
      } else if (hashesPresent.has(expectedHash)) {
        freshFiles.push(rel);
      } else {
        missingFiles.push(rel);
      }
    }
    const stale = changedFiles.length > 0;
    const state = stale
      ? 'stale'
      : (missingFiles.length === entries.length ? 'missing' : (missingFiles.length > 0 ? 'partial-missing' : 'fresh'));
    const label = stale
      ? 'Source files changed'
      : (state === 'fresh' ? 'Source files unchanged' : (state === 'partial-missing' ? "Can't check some files here" : "Can't check here"));
    return {
      ...ev,
      staleness: { state, stale, changedFiles, missingFiles, freshFiles, label },
      stale,
      changedFiles,
      missingFiles
    };
  });
}

/* ===================== v0.7.0 Modular Read-Only Connector Contract (cg-connector.v1 / RFC-0003) ===================== */

export const CONNECTOR_CONTRACT_VERSION = 'cg-connector.v1';
export const SNAPSHOT_BUNDLE_CONTRACT_VERSION = 'cg-connector-snapshot.v1';
export const VALID_CONNECTOR_CAPABILITIES = new Set(['list', 'read', 'status', 'fingerprint']);
export const SNAPSHOT_ALLOWED_EXTS = new Set(['.csv', '.tsv', '.json', '.jsonl', '.ndjson', '.md', '.txt', '.yaml', '.yml', '.xml', '.ini', '.log', '.eml', '.html', '.htm', '.sql']);
export const SNAPSHOT_MAX_BUNDLE_BYTES = 15 * 1024 * 1024;
export const SNAPSHOT_MAX_ITEM_BYTES = 5 * 1024 * 1024;
export const SNAPSHOT_MAX_TOTAL_BYTES = 50 * 1024 * 1024;
export const SNAPSHOT_MAX_ITEMS = 500;
export const SNAPSHOT_MAX_ITEMS_HARD_CAP = 2000;
export const SNAPSHOT_MAX_ROWS_PER_ITEM = 25000;

const CONNECTOR_KIND_RE = /^[a-z][a-z0-9-]{1,31}$/;
const CONNECTOR_PROV_KEY_RE = /^[a-zA-Z0-9_-]{1,32}$/;
const CONNECTOR_SNAPSHOT_ID_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const CONNECTOR_UTC_ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const CONNECTOR_SHA256_RE = /^sha256:[a-f0-9]{64}$/;
const BUILTIN_CONNECTOR_KINDS = new Set(['local-folder', 'snapshot-bundle']);
const UNSAFE_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function invalidManifest(msg) {
  return Object.assign(new Error(msg), { status: 400, code: 'E_INVALID_CONNECTOR_MANIFEST' });
}

export function validateConnectorManifest(manifest) {
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    throw invalidManifest('Connector manifest must be a plain object.');
  }
  if (manifest.contractVersion !== CONNECTOR_CONTRACT_VERSION) {
    throw invalidManifest(`Connector manifest contractVersion must be "${CONNECTOR_CONTRACT_VERSION}".`);
  }
  const kind = String(manifest.kind ?? '');
  if (!CONNECTOR_KIND_RE.test(kind)) {
    throw invalidManifest('Connector manifest kind must match /^[a-z][a-z0-9-]{1,31}$/.');
  }
  if (manifest.readOnly !== true) {
    throw invalidManifest('Connector manifest must declare readOnly: true.');
  }
  const label = sanitizeTerminalText(manifest.label, 64);
  if (!label) {
    throw invalidManifest('Connector manifest label is required.');
  }
  const description = sanitizeTerminalText(manifest.description ?? '', 240);
  if (!Array.isArray(manifest.capabilities) || manifest.capabilities.length === 0) {
    throw invalidManifest('Connector manifest capabilities must be a non-empty array.');
  }
  const seenCap = new Set();
  const capabilities = [];
  for (const rawCap of manifest.capabilities) {
    if (typeof rawCap !== 'string' || !VALID_CONNECTOR_CAPABILITIES.has(rawCap)) {
      throw invalidManifest(`Connector manifest declares unsupported or mutating capability: ${sanitizeTerminalText(rawCap, 32)}`);
    }
    if (!seenCap.has(rawCap)) {
      seenCap.add(rawCap);
      capabilities.push(rawCap);
    }
  }
  const network = manifest.network === undefined ? 'none' : manifest.network;
  if (network !== 'none' && network !== 'https-readonly') {
    throw invalidManifest('Connector manifest network must be "none" or "https-readonly".');
  }
  return {
    contractVersion: CONNECTOR_CONTRACT_VERSION,
    kind,
    label,
    description,
    readOnly: true,
    capabilities,
    network
  };
}

export function sanitizeConnectorProvenance(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const out = {};
  let count = 0;
  for (const [k, v] of Object.entries(raw)) {
    if (count >= 8) break;
    if (!CONNECTOR_PROV_KEY_RE.test(k) || UNSAFE_PROTO_KEYS.has(k)) continue;
    if (typeof v === 'string') {
      out[k] = sanitizeTerminalText(v, 160);
      count++;
    } else if (typeof v === 'number' && Number.isFinite(v)) {
      out[k] = v;
      count++;
    } else if (typeof v === 'boolean') {
      out[k] = v;
      count++;
    }
  }
  return count ? out : null;
}

export function normalizeConnectorRecord(c) {
  if (!c || typeof c !== 'object' || Array.isArray(c)) return null;
  const rawKind = typeof c.kind === 'string' && c.kind.trim() ? c.kind.trim().toLowerCase() : 'local-folder';
  const kind = CONNECTOR_KIND_RE.test(rawKind) ? rawKind : 'unknown';
  const out = {
    ...c,
    kind,
    contractVersion: CONNECTOR_CONTRACT_VERSION,
    readOnly: true
  };
  if (out.provider !== undefined) {
    out.provider = sanitizeTerminalText(out.provider, 64);
  }
  return out;
}

export function validateSnapshotBundlePath(rawPath, opts = {}) {
  const rawClean = String(rawPath || '').trim();
  if (!rawClean) throw Object.assign(new Error('Snapshot bundle path is required'), { status: 400 });
  if (/[\x00-\x1f]/.test(rawClean)) {
    throw Object.assign(new Error('Refusing snapshot bundle path with control characters'), { status: 403, code: 'E_UNSAFE_CONNECTOR_PATH' });
  }
  if (hasExtendedOrDevicePrefix(rawClean) || isLoopbackAdminShareUnc(rawClean)) {
    throw Object.assign(new Error('Refusing a Windows extended-length, device, or loopback admin-share path'), { status: 403, code: 'E_UNSAFE_CONNECTOR_PATH' });
  }
  const clean = (rawClean.startsWith('~/') || rawClean.startsWith('~\\'))
    ? path.join(os.homedir(), rawClean.slice(2))
    : rawClean;
  if (hasExtendedOrDevicePrefix(clean) || isLoopbackAdminShareUnc(clean)) {
    throw Object.assign(new Error('Refusing a Windows extended-length, device, or loopback admin-share path'), { status: 403, code: 'E_UNSAFE_CONNECTOR_PATH' });
  }
  let lst;
  try { lst = fs.lstatSync(clean); }
  catch { throw Object.assign(new Error(`Snapshot bundle not found: ${sanitizeTerminalText(path.basename(clean), 80)}`), { status: 400 }); }
  if (lst.isSymbolicLink()) {
    throw Object.assign(new Error('Refusing symlinked snapshot bundle file'), { status: 403, code: 'E_UNSAFE_CONNECTOR_PATH' });
  }
  let real;
  try { real = canonicalPath(clean); }
  catch { throw Object.assign(new Error('Snapshot bundle path could not be resolved'), { status: 400 }); }
  const st = fs.statSync(real);
  if (!st.isFile()) {
    throw Object.assign(new Error('Snapshot bundle path must be a regular file'), { status: 400 });
  }
  const ext = path.extname(real).toLowerCase();
  if (SENSITIVE_KEY_EXTS.has(ext) || ext !== '.json') {
    throw Object.assign(new Error('Snapshot bundle must be a regular .json file'), { status: 400 });
  }
  if (st.size > SNAPSHOT_MAX_BUNDLE_BYTES) {
    throw Object.assign(new Error('Snapshot bundle exceeds 15 MB size limit'), { status: 413, code: 'E_CONNECTOR_LIMIT' });
  }
  if (path.dirname(real) === real) {
    throw Object.assign(new Error('Refusing filesystem root path'), { status: 403, code: 'E_UNSAFE_CONNECTOR_PATH' });
  }
  try {
    const homeReal = canonicalPath(os.homedir());
    if (isPathInsideDir(homeReal, real)) {
      throw Object.assign(new Error('Refusing home directory or parent path'), { status: 403, code: 'E_UNSAFE_CONNECTOR_PATH' });
    }
    for (const anc of listAncestorPaths(homeReal)) {
      if (sameFileIdentity(real, anc)) {
        throw Object.assign(new Error('Refusing home directory or parent path (alias matched)'), { status: 403, code: 'E_UNSAFE_CONNECTOR_PATH' });
      }
    }
  } catch (e) { if (e && e.status === 403) throw e; }

  const localDirs = new Set();
  if (opts && opts.localDir) localDirs.add(opts.localDir);
  try { localDirs.add(resolveDefaultDirs().localDir); } catch {}
  for (const ld of localDirs) {
    let locReal;
    try { locReal = canonicalPath(ld); } catch { continue; }
    if (isPathInsideDir(locReal, real) || isPathInsideDir(real, locReal)) {
      throw Object.assign(new Error('Refusing snapshot bundle inside machine-local secrets directory'), { status: 403, code: 'E_UNSAFE_CONNECTOR_PATH' });
    }
    for (const rAnc of listAncestorPaths(real)) {
      if (sameFileIdentity(rAnc, locReal)) {
        throw Object.assign(new Error('Refusing snapshot bundle inside machine-local secrets directory (alias matched)'), { status: 403, code: 'E_UNSAFE_CONNECTOR_PATH' });
      }
    }
  }

  const rawParts = clean.replace(/\\/g, '/').split('/').filter(Boolean);
  if (rawParts.some(seg => (seg.startsWith('.') && seg !== '.' && seg !== '..') || seg.startsWith('~$'))) {
    throw Object.assign(new Error('Refusing hidden or temporary snapshot bundle path'), { status: 403, code: 'E_UNSAFE_CONNECTOR_PATH' });
  }
  const realParts = real.replace(/\\/g, '/').split('/').filter(Boolean);
  if (realParts.some(seg => seg.startsWith('.') || seg.startsWith('~$'))) {
    throw Object.assign(new Error('Refusing hidden or temporary snapshot bundle path'), { status: 403, code: 'E_UNSAFE_CONNECTOR_PATH' });
  }
  return { real, stat: st };
}

function escapeSnapshotCsvCell(raw) {
  const s = raw === null || raw === undefined ? '' : String(raw);
  if (/[",\r\n]/.test(s)) return '"' + s.replace(/"/g, '""') + '"';
  return s;
}

function materializeSnapshotRows(ext, rows, explicitCols) {
  if (!Array.isArray(rows)) {
    throw Object.assign(new Error('Snapshot item rows must be an array'), { status: 400 });
  }
  if (rows.length > SNAPSHOT_MAX_ROWS_PER_ITEM) {
    throw Object.assign(new Error(`Snapshot item exceeds ${SNAPSHOT_MAX_ROWS_PER_ITEM} row limit`), { status: 413, code: 'E_CONNECTOR_LIMIT' });
  }
  const cleanRows = [];
  const colSet = new Set();
  const cols = [];
  if (Array.isArray(explicitCols)) {
    for (const c of explicitCols) {
      if (typeof c !== 'string') continue;
      if (!c || UNSAFE_PROTO_KEYS.has(c) || colSet.has(c)) continue;
      colSet.add(c);
      cols.push(c);
    }
  }
  for (const r of rows) {
    if (!r || typeof r !== 'object' || Array.isArray(r)) {
      throw Object.assign(new Error('Each snapshot row must be a plain object'), { status: 400 });
    }
    const clean = Object.create(null);
    for (const [k, v] of Object.entries(r)) {
      if (UNSAFE_PROTO_KEYS.has(k)) continue;
      if (!colSet.has(k)) { colSet.add(k); cols.push(k); }
      if (v === null || v === undefined) clean[k] = '';
      else if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') clean[k] = v;
      else clean[k] = JSON.stringify(v);
    }
    cleanRows.push(clean);
  }
  if (ext === '.json') return JSON.stringify(cleanRows, null, 2);
  if (ext === '.jsonl' || ext === '.ndjson') return cleanRows.map(r => JSON.stringify(r)).join('\n') + (cleanRows.length ? '\n' : '');
  if (ext === '.tsv') {
    const cleanTsv = v => String(v === null || v === undefined ? '' : v).replace(/[\t\r\n]+/g, ' ');
    const lines = [cols.map(cleanTsv).join('\t')];
    for (const r of cleanRows) lines.push(cols.map(c => cleanTsv(r[c])).join('\t'));
    return lines.join('\n') + '\n';
  }
  if (ext === '.csv') {
    const lines = [cols.map(escapeSnapshotCsvCell).join(',')];
    for (const r of cleanRows) lines.push(cols.map(c => escapeSnapshotCsvCell(r[c])).join(','));
    return lines.join('\n') + '\n';
  }
  throw Object.assign(new Error(`Snapshot rows payload is supported for .csv, .tsv, .json, .jsonl, and .ndjson only (got ${ext})`), { status: 400 });
}

export function parseAndValidateSnapshotBundle(rawBuf, opts = {}) {
  const buf = Buffer.isBuffer(rawBuf) ? rawBuf : Buffer.from(String(rawBuf || ''), 'utf8');
  if (buf.byteLength > SNAPSHOT_MAX_BUNDLE_BYTES) {
    throw Object.assign(new Error('Snapshot bundle exceeds 15 MB size limit'), { status: 413, code: 'E_CONNECTOR_LIMIT' });
  }
  let doc;
  try { doc = JSON.parse(buf.toString('utf8')); }
  catch (err) { throw Object.assign(new Error(`Snapshot bundle is not valid JSON: ${err.message}`), { status: 400 }); }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    throw Object.assign(new Error('Snapshot bundle must be a JSON object'), { status: 400 });
  }
  if (doc.contractVersion !== SNAPSHOT_BUNDLE_CONTRACT_VERSION) {
    throw Object.assign(new Error(`Snapshot bundle contractVersion must be "${SNAPSHOT_BUNDLE_CONTRACT_VERSION}"`), { status: 400 });
  }
  if (doc.readOnly !== true) {
    throw Object.assign(new Error('Snapshot bundle must declare readOnly: true'), { status: 400 });
  }
  const provider = sanitizeTerminalText(doc.provider, 64);
  if (!provider) {
    throw Object.assign(new Error('Snapshot bundle provider is required'), { status: 400 });
  }
  const capturedAt = String(doc.capturedAt || '').trim();
  if (!CONNECTOR_UTC_ISO_RE.test(capturedAt) || !Number.isFinite(Date.parse(capturedAt))) {
    throw Object.assign(new Error('Snapshot bundle capturedAt must be a valid UTC ISO-8601 timestamp ending in Z'), { status: 400 });
  }
  let snapshotId = '';
  if (doc.snapshotId !== undefined && doc.snapshotId !== null && doc.snapshotId !== '') {
    const sid = String(doc.snapshotId);
    if (!CONNECTOR_SNAPSHOT_ID_RE.test(sid)) {
      throw Object.assign(new Error('Snapshot bundle snapshotId must match /^[a-zA-Z0-9._-]{1,64}$/'), { status: 400 });
    }
    snapshotId = sid;
  }
  const bundleProv = sanitizeConnectorProvenance(doc.provenance);
  if (!Array.isArray(doc.items)) {
    throw Object.assign(new Error('Snapshot bundle items must be an array'), { status: 400 });
  }
  const maxItems = Math.min(Math.max(1, Number(opts.maxItems) || SNAPSHOT_MAX_ITEMS), SNAPSHOT_MAX_ITEMS_HARD_CAP);
  if (doc.items.length > maxItems) {
    throw Object.assign(new Error(`Snapshot bundle exceeds maximum item count (${maxItems})`), { status: 413, code: 'E_CONNECTOR_LIMIT' });
  }

  const seenRels = new Set();
  const items = [];
  let totalBytes = 0;

  for (let i = 0; i < doc.items.length; i++) {
    const rawItem = doc.items[i];
    if (!rawItem || typeof rawItem !== 'object' || Array.isArray(rawItem)) {
      throw Object.assign(new Error(`Snapshot item #${i + 1} must be an object`), { status: 400 });
    }
    const rawRel = String(rawItem.rel || '').replace(/\\/g, '/').trim();
    if (!rawRel || rawRel.length > 180) {
      throw Object.assign(new Error(`Snapshot item #${i + 1} rel must be 1..180 characters`), { status: 400 });
    }
    if (/[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/.test(rawRel)) {
      throw Object.assign(new Error(`Snapshot item #${i + 1} rel contains forbidden control or bidi characters`), { status: 400 });
    }
    if (rawRel.startsWith('/') || rawRel.includes(':') || hasUnsafeRelPathChars(rawRel)) {
      throw Object.assign(new Error(`Snapshot item #${i + 1} rel contains unsafe path syntax`), { status: 403, code: 'E_UNSAFE_CONNECTOR_PATH' });
    }
    const segs = rawRel.split('/');
    if (segs.some(s => !s || s === '.' || s === '..' || s.startsWith('.') || s.startsWith('~$'))) {
      throw Object.assign(new Error(`Snapshot item #${i + 1} rel contains traversal, empty, or hidden path segments`), { status: 403, code: 'E_UNSAFE_CONNECTOR_PATH' });
    }
    const normRel = segs.join('/');
    const relKey = normRel.toLowerCase();
    if (seenRels.has(relKey)) {
      throw Object.assign(new Error(`Duplicate snapshot item path (case-insensitive): ${normRel}`), { status: 400 });
    }
    seenRels.add(relKey);

    const ext = path.posix.extname(normRel).toLowerCase();
    if (SENSITIVE_KEY_EXTS.has(ext) || !SNAPSHOT_ALLOWED_EXTS.has(ext)) {
      throw Object.assign(new Error(`Snapshot item extension not allowed: ${ext || '(none)'}`), { status: 403, code: 'E_UNSAFE_CONNECTOR_PATH' });
    }

    const hasText = rawItem.text !== undefined;
    const hasRows = rawItem.rows !== undefined;
    if ((hasText && hasRows) || (!hasText && !hasRows)) {
      throw Object.assign(new Error(`Snapshot item "${normRel}" must provide exactly one of text or rows`), { status: 400 });
    }
    let text;
    if (hasText) {
      if (typeof rawItem.text !== 'string') {
        throw Object.assign(new Error(`Snapshot item "${normRel}" text must be a string`), { status: 400 });
      }
      text = rawItem.text;
    } else {
      text = materializeSnapshotRows(ext, rawItem.rows, rawItem.columns);
    }

    const itemBuf = Buffer.from(text, 'utf8');
    if (itemBuf.byteLength > SNAPSHOT_MAX_ITEM_BYTES) {
      throw Object.assign(new Error(`Snapshot item "${normRel}" exceeds 5 MB size limit`), { status: 413, code: 'E_CONNECTOR_LIMIT' });
    }
    totalBytes += itemBuf.byteLength;
    if (totalBytes > SNAPSHOT_MAX_TOTAL_BYTES) {
      throw Object.assign(new Error('Snapshot bundle materialized content exceeds 50 MB total limit'), { status: 413, code: 'E_CONNECTOR_LIMIT' });
    }

    const textHash = 'sha256:' + sha256(itemBuf).toString('hex');
    if (rawItem.sha256 !== undefined && rawItem.sha256 !== null && rawItem.sha256 !== '') {
      const declared = String(rawItem.sha256).trim().toLowerCase();
      if (!CONNECTOR_SHA256_RE.test(declared)) {
        throw Object.assign(new Error(`Snapshot item "${normRel}" sha256 must match sha256:<64 hex chars>`), { status: 400 });
      }
      let okHash = declared === textHash;
      if (!okHash && hasRows) {
        const rowsCanonHash = 'sha256:' + sha256(Buffer.from(jcs(rawItem.rows), 'utf8')).toString('hex');
        okHash = declared === rowsCanonHash;
      }
      if (!okHash) {
        throw Object.assign(new Error(`Hash mismatch in snapshot item "${normRel}" (expected ${declared}, got ${textHash})`), { status: 422, code: 'E_CONNECTOR_HASH_MISMATCH' });
      }
    }

    const mtimeRaw = rawItem.mtime !== undefined && rawItem.mtime !== null ? String(rawItem.mtime).trim() : '';
    const mtime = (mtimeRaw && CONNECTOR_UTC_ISO_RE.test(mtimeRaw) && Number.isFinite(Date.parse(mtimeRaw))) ? mtimeRaw : capturedAt;
    const itemProv = sanitizeConnectorProvenance(rawItem.provenance);
    const mergedProv = bundleProv || itemProv ? { ...(bundleProv || {}), ...(itemProv || {}) } : null;
    items.push({
      rel: normRel,
      name: path.posix.basename(normRel),
      ext,
      size: itemBuf.byteLength,
      mtime,
      hash: textHash,
      text,
      provenance: mergedProv ? sanitizeConnectorProvenance({ provider, ...(snapshotId ? { snapshotId } : {}), ...mergedProv }) : { provider, ...(snapshotId ? { snapshotId } : {}) }
    });
  }

  return {
    contractVersion: SNAPSHOT_BUNDLE_CONTRACT_VERSION,
    readOnly: true,
    provider,
    capturedAt,
    snapshotId: snapshotId || null,
    provenance: bundleProv,
    itemCount: items.length,
    totalBytes,
    items
  };
}

function statFolderFingerprintSync(rootDir, prefixLabel, outLines, maxFiles = 2000, maxDepth = 10) {
  if (!rootDir) return;
  let rootReal;
  try { rootReal = fs.realpathSync(rootDir); } catch { return; }
  let seen = 0;
  function walk(cur, depth) {
    if (depth > maxDepth || seen >= maxFiles) return;
    let ents;
    try { ents = fs.readdirSync(cur, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name)); } catch { return; }
    for (const ent of ents) {
      if (seen >= maxFiles) break;
      if (ent.name.startsWith('.') || ent.name.startsWith('~$') || SKIP_DIRS.has(ent.name)) continue;
      const full = path.join(cur, ent.name);
      if (ent.isDirectory()) { walk(full, depth + 1); continue; }
      if (!ent.isFile()) continue;
      try {
        const st = fs.statSync(full);
        const rel = path.relative(rootReal, full).replace(/\\/g, '/');
        outLines.push(`${prefixLabel}:${rel}:${st.size}:${Math.round(st.mtimeMs)}`);
        seen++;
      } catch { /* skip unreadable */ }
    }
  }
  walk(rootReal, 0);
}

async function statFolderFingerprintAsync(rootDir, prefixLabel, outLines, maxFiles = 2000, maxDepth = 10) {
  if (!rootDir) return;
  let rootReal;
  try { rootReal = await fs.promises.realpath(rootDir); } catch { return; }
  let seen = 0;
  async function walk(cur, depth) {
    if (depth > maxDepth || seen >= maxFiles) return;
    let ents;
    try {
      ents = (await fs.promises.readdir(cur, { withFileTypes: true })).sort((a, b) => a.name.localeCompare(b.name));
    } catch { return; }
    const filesToStat = [];
    for (const ent of ents) {
      if (seen >= maxFiles) break;
      if (ent.name.startsWith('.') || ent.name.startsWith('~$') || SKIP_DIRS.has(ent.name)) continue;
      const full = path.join(cur, ent.name);
      if (ent.isDirectory()) { await walk(full, depth + 1); continue; }
      if (!ent.isFile()) continue;
      filesToStat.push(full);
      seen++;
    }
    const BATCH = 32;
    for (let i = 0; i < filesToStat.length; i += BATCH) {
      const slice = filesToStat.slice(i, i + BATCH);
      const stats = await Promise.all(slice.map(async full => {
        try {
          const st = await fs.promises.stat(full);
          const rel = path.relative(rootReal, full).replace(/\\/g, '/');
          return `${prefixLabel}:${rel}:${st.size}:${Math.round(st.mtimeMs)}`;
        } catch { return null; }
      }));
      for (const ln of stats) if (ln) outLines.push(ln);
    }
  }
  await walk(rootReal, 0);
}

function createLocalFolderAdapter() {
  return {
    manifest: validateConnectorManifest({
      contractVersion: CONNECTOR_CONTRACT_VERSION,
      kind: 'local-folder',
      label: 'Local Folder / Share',
      description: 'Read-only local folder, mounted SMB/NAS share, or synced cloud-drive directory.',
      readOnly: true,
      capabilities: ['list', 'read', 'status', 'fingerprint'],
      network: 'none'
    }),
    validateConfig(input, opts = {}) {
      const real = validateConnectorRoot(input && input.path, {
        localDir: opts.localDir,
        dataDir: opts.dataDir
      });
      return { path: real, defaultLabel: path.basename(real) || 'folder' };
    },
    inspectStatus(conn) {
      const mountType = classifyConnectorPath(conn.path);
      let online = false;
      try {
        const real = fs.realpathSync(conn.path);
        online = fs.statSync(real).isDirectory();
      } catch { online = false; }
      let hint = '';
      if (!online) {
        if (mountType === 'smb-volume') {
          hint = 'Network share appears unmounted — press Cmd+K in Finder (or reconnect your mapped drive), then click Re-scan.';
        } else if (mountType === 'cloud-sync') {
          hint = 'Synced folder is unreachable — check that OneDrive/SharePoint sync is running, then click Re-scan.';
        } else {
          hint = 'Folder is currently unreachable or moved — verify it exists on disk, then click Re-scan.';
        }
      }
      return { id: conn.id, label: conn.label || conn.id, kind: 'local-folder', contractVersion: CONNECTOR_CONTRACT_VERSION, readOnly: true, mountType, online, hint };
    },
    listItems(conn, query = '', opts = {}) {
      const results = [];
      const q = String(query || '').trim().toLowerCase();
      const maxPerSource = Number(opts.maxFilesPerSource) || 2000;
      const maxDepth = Number(opts.maxDepth) || 10;
      let rootReal;
      try {
        rootReal = validateConnectorRoot(conn.path, {
          localDir: conn._localDir || opts.localDir,
          dataDir: conn._dataDir || opts.dataDir
        });
        if (!fs.statSync(rootReal).isDirectory()) return results;
      } catch { return results; }

      function walk(dir, depth, state) {
        if (depth > maxDepth || state.count >= maxPerSource) return;
        let entries;
        try { entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name)); } catch { return; }
        for (const ent of entries) {
          if (state.count >= maxPerSource) break;
          if (ent.name.startsWith('.') || ent.name.startsWith('~$') || SKIP_DIRS.has(ent.name)) continue;
          if (typeof ent.isSymbolicLink === 'function' && ent.isSymbolicLink()) continue;
          const full = path.join(dir, ent.name);
          if (ent.isDirectory()) { walk(full, depth + 1, state); continue; }
          if (!ent.isFile()) continue;
          const ext = path.extname(ent.name).toLowerCase();
          if (!TEXT_EXTS.has(ext) && !IMG_EXTS.has(ext) && !OFFICE_EXTS.has(ext)) continue;
          const rel = path.relative(rootReal, full);
          if (q && !rel.toLowerCase().includes(q) && !ent.name.toLowerCase().includes(q)) continue;
          let st;
          try { st = fs.statSync(full); } catch { continue; }
          results.push({ sourceId: conn.id, sourceLabel: conn.label, connectorKind: 'local-folder', root: rootReal, rel, name: ent.name, ext, size: st.size, mtime: st.mtime.toISOString() });
          state.count++;
        }
      }
      walk(rootReal, 0, { count: 0 });
      return results;
    },
    readItem(conn, relPath, opts = {}) {
      if (hasUnsafeRelPathChars(relPath)) {
        throw Object.assign(new Error('Refusing unsafe or extended path syntax'), { status: 403 });
      }
      if (hasHiddenOrTempSegment(relPath)) {
        throw Object.assign(new Error('Refusing to read hidden or temporary path'), { status: 403 });
      }
      const rootReal = validateConnectorRoot(conn.path, {
        localDir: conn._localDir || opts.localDir,
        dataDir: conn._dataDir || opts.dataDir
      });
      const resolved = path.resolve(rootReal, relPath);
      if (!isPathInsideDir(resolved, rootReal)) {
        throw Object.assign(new Error('Path traversal blocked'), { status: 403 });
      }
      let realTarget;
      try { realTarget = canonicalPath(resolved); }
      catch { throw Object.assign(new Error('File not found'), { status: 404 }); }
      if (!isPathInsideDir(realTarget, rootReal)) {
        throw Object.assign(new Error('Path traversal blocked'), { status: 403 });
      }
      const relFromRoot = path.relative(rootReal, realTarget);
      if (hasHiddenOrTempSegment(relFromRoot)) {
        throw Object.assign(new Error('Refusing to read hidden or temporary path'), { status: 403 });
      }
      const localDirsToBlock = new Set();
      if (opts && opts.localDir) localDirsToBlock.add(opts.localDir);
      if (conn._localDir) localDirsToBlock.add(conn._localDir);
      try { localDirsToBlock.add(resolveDefaultDirs().localDir); } catch {}
      for (const ld of localDirsToBlock) {
        let locReal = path.resolve(stripWinExtendedPrefix(ld));
        try { locReal = canonicalPath(ld); } catch { continue; }
        if (isPathInsideDir(realTarget, locReal)) {
          throw Object.assign(new Error('Refusing to read machine-local secrets directory'), { status: 403 });
        }
        for (const anc of listAncestorPaths(realTarget)) {
          if (sameFileIdentity(anc, locReal)) {
            throw Object.assign(new Error('Refusing to read machine-local secrets directory (alias matched)'), { status: 403 });
          }
        }
      }
      const st = fs.statSync(realTarget);
      if (!st.isFile()) throw Object.assign(new Error('Not a regular file'), { status: 400 });
      if (isCloudPlaceholderStat(st, realTarget)) {
        throw Object.assign(new Error('Cloud-only placeholder file (not downloaded locally) — choose Always Keep on This Device'), { status: 409, code: 'E_CLOUD_PLACEHOLDER' });
      }
      if (st.size > 5 * 1024 * 1024) throw Object.assign(new Error('File exceeds 5 MB read cap'), { status: 413 });
      const ext = path.extname(realTarget).toLowerCase();
      if (SENSITIVE_KEY_EXTS.has(ext)) {
        throw Object.assign(new Error('Refusing to read private key or certificate bundle'), { status: 403 });
      }
      const raw = fs.readFileSync(realTarget);
      const hash = 'sha256:' + sha256(raw).toString('hex');

      if (IMG_EXTS.has(ext)) {
        const mime = ext === '.png' ? 'image/png' : ext === '.webp' ? 'image/webp' : 'image/jpeg';
        return { sourceId: conn.id, name: path.basename(realTarget), rel: path.relative(rootReal, realTarget), kind: 'image', hash, size: st.size, dataUrl: `data:${mime};base64,${raw.toString('base64')}` };
      }
      if (ext === '.docx') {
        const tables = parseDocxTables(raw);
        return { sourceId: conn.id, name: path.basename(realTarget), rel: path.relative(rootReal, realTarget), kind: 'docx', hash, size: st.size, text: extractDocxText(raw).slice(0, 24000), tables, rawBuf: raw };
      }
      if (ext === '.xlsx') {
        const sheets = parseXlsxSheets(raw);
        const text = sheets.map(s => `### Sheet: ${s.name}\n${s.rawPreview}`).join('\n\n').slice(0, 24000);
        return { sourceId: conn.id, name: path.basename(realTarget), rel: path.relative(rootReal, realTarget), kind: 'xlsx', hash, size: st.size, text, sheets, rawBuf: raw };
      }
      if (ext === '.pptx') {
        const slides = parsePptxSlides(raw);
        return { sourceId: conn.id, name: path.basename(realTarget), rel: path.relative(rootReal, realTarget), kind: 'pptx', hash, size: st.size, text: slides.text, slides, rawBuf: raw };
      }
      if (ext === '.pdf') {
        const pdf = parsePdfRecords(raw);
        return { sourceId: conn.id, name: path.basename(realTarget), rel: path.relative(rootReal, realTarget), kind: 'pdf', hash, size: st.size, text: pdf.text, pdf, rawBuf: raw };
      }
      if (TEXT_EXTS.has(ext)) {
        return { sourceId: conn.id, name: path.basename(realTarget), rel: path.relative(rootReal, realTarget), kind: 'text', hash, size: st.size, text: raw.toString('utf8'), ...(ext === '.eml' ? { rawBuf: raw } : {}) };
      }
      throw Object.assign(new Error('Unsupported file type'), { status: 415 });
    },
    fingerprint(conn) {
      const lines = [];
      statFolderFingerprintSync(conn.path, `src:${conn.id}`, lines);
      return lines;
    },
    async fingerprintAsync(conn) {
      const lines = [];
      await statFolderFingerprintAsync(conn.path, `src:${conn.id}`, lines);
      return lines;
    }
  };
}

function createSnapshotBundleAdapter() {
  const bundleCache = new Map();
  const MAX_CACHE = 8;

  function loadBundle(conn, opts = {}) {
    const { real, stat } = validateSnapshotBundlePath(conn.path, {
      localDir: conn._localDir || opts.localDir,
      dataDir: conn._dataDir || opts.dataDir
    });
    const cacheKey = `${real}:${stat.size}:${Math.round(stat.mtimeMs)}`;
    const hit = bundleCache.get(cacheKey);
    if (hit) return { real, stat, bundle: hit };
    const rawBuf = fs.readFileSync(real);
    const bundle = parseAndValidateSnapshotBundle(rawBuf, opts);
    if (bundleCache.size >= MAX_CACHE) {
      const oldest = bundleCache.keys().next().value;
      if (oldest !== undefined) bundleCache.delete(oldest);
    }
    bundleCache.set(cacheKey, bundle);
    return { real, stat, bundle };
  }

  return {
    manifest: validateConnectorManifest({
      contractVersion: CONNECTOR_CONTRACT_VERSION,
      kind: 'snapshot-bundle',
      label: 'Snapshot Bundle (.json)',
      description: 'Read-only, hash-verified cg-connector-snapshot.v1 JSON bundle exported by an external connector.',
      readOnly: true,
      capabilities: ['list', 'read', 'status', 'fingerprint'],
      network: 'none'
    }),
    validateConfig(input, opts = {}) {
      const { real } = validateSnapshotBundlePath(input && input.path, {
        localDir: opts.localDir,
        dataDir: opts.dataDir
      });
      const rawBuf = fs.readFileSync(real);
      const bundle = parseAndValidateSnapshotBundle(rawBuf, opts);
      const base = path.basename(real).replace(/\.cg-snapshot\.json$/i, '').replace(/\.json$/i, '');
      return {
        path: real,
        defaultLabel: bundle.provider || base || 'snapshot',
        provider: bundle.provider
      };
    },
    inspectStatus(conn, opts = {}) {
      try {
        const { bundle } = loadBundle(conn, opts);
        return {
          id: conn.id,
          label: conn.label || conn.id,
          kind: 'snapshot-bundle',
          contractVersion: CONNECTOR_CONTRACT_VERSION,
          readOnly: true,
          mountType: 'snapshot-bundle',
          online: true,
          hint: '',
          provider: bundle.provider,
          capturedAt: bundle.capturedAt,
          itemCount: bundle.itemCount
        };
      } catch (err) {
        return {
          id: conn.id,
          label: conn.label || conn.id,
          kind: 'snapshot-bundle',
          contractVersion: CONNECTOR_CONTRACT_VERSION,
          readOnly: true,
          mountType: 'snapshot-bundle',
          online: false,
          ...(err && err.code ? { code: String(err.code) } : {}),
          hint: sanitizeTerminalText(err && err.message ? err.message : 'Snapshot bundle could not be loaded.', 220)
        };
      }
    },
    listItems(conn, query = '', opts = {}) {
      const { bundle } = loadBundle(conn, opts);
      const q = String(query || '').trim().toLowerCase();
      const maxPerSource = Number(opts.maxFilesPerSource) || SNAPSHOT_MAX_ITEMS;
      const out = [];
      for (const it of bundle.items) {
        if (out.length >= maxPerSource) break;
        if (q && !it.rel.toLowerCase().includes(q) && !it.name.toLowerCase().includes(q)) continue;
        out.push({
          sourceId: conn.id,
          sourceLabel: conn.label,
          connectorKind: 'snapshot-bundle',
          rel: it.rel,
          name: it.name,
          ext: it.ext,
          size: it.size,
          mtime: it.mtime,
          provenance: it.provenance
        });
      }
      return out;
    },
    readItem(conn, relPath, opts = {}) {
      const { bundle } = loadBundle(conn, opts);
      const normReq = String(relPath || '').replace(/\\/g, '/').trim();
      const item = bundle.items.find(it => it.rel === normReq);
      if (!item) throw Object.assign(new Error('File not found in snapshot bundle'), { status: 404 });
      return {
        sourceId: conn.id,
        name: item.name,
        rel: item.rel,
        kind: 'text',
        connectorKind: 'snapshot-bundle',
        readOnly: true,
        hash: item.hash,
        size: item.size,
        text: item.text,
        provenance: item.provenance
      };
    },
    fingerprint(conn, opts = {}) {
      try {
        const { stat } = validateSnapshotBundlePath(conn.path, {
          localDir: conn._localDir || opts.localDir,
          dataDir: conn._dataDir || opts.dataDir
        });
        return [`src:${conn.id}:bundle:${stat.size}:${Math.round(stat.mtimeMs)}`];
      } catch {
        return [`src:${conn.id}:bundle:offline`];
      }
    },
    async fingerprintAsync(conn, opts = {}) {
      return this.fingerprint(conn, opts);
    }
  };
}

export function createConnectorRegistry({ includeBuiltins = true } = {}) {
  const adapters = new Map();

  function registerInternal(adapter, allowBuiltin) {
    if (!adapter || typeof adapter !== 'object') {
      throw invalidManifest('Connector adapter must be an object.');
    }
    const manifest = validateConnectorManifest(adapter.manifest);
    if (!allowBuiltin && BUILTIN_CONNECTOR_KINDS.has(manifest.kind)) {
      throw Object.assign(new Error(`Cannot override built-in connector kind: ${manifest.kind}`), { status: 400, code: 'E_INVALID_CONNECTOR_MANIFEST' });
    }
    for (const fnName of ['validateConfig', 'inspectStatus', 'listItems', 'readItem']) {
      if (typeof adapter[fnName] !== 'function') {
        throw invalidManifest(`Connector adapter "${manifest.kind}" must implement ${fnName}().`);
      }
    }
    adapters.set(manifest.kind, { ...adapter, manifest });
    return manifest;
  }

  if (includeBuiltins) {
    registerInternal(createLocalFolderAdapter(), true);
    registerInternal(createSnapshotBundleAdapter(), true);
  }

  function register(adapter) {
    return registerInternal(adapter, false);
  }
  function get(kind) {
    return adapters.get(String(kind || 'local-folder')) || null;
  }
  function has(kind) {
    return adapters.has(String(kind || 'local-folder'));
  }
  function isBuiltinKind(kind) {
    return BUILTIN_CONNECTOR_KINDS.has(String(kind || 'local-folder'));
  }
  function listManifests() {
    return [...adapters.values()].map(a => ({ ...a.manifest, capabilities: [...a.manifest.capabilities] }));
  }

  function inspectStatus(connectors, opts = {}) {
    const out = [];
    for (const rawC of connectors || []) {
      const c = normalizeConnectorRecord(rawC);
      if (!c || !c.id) continue;
      const adapter = get(c.kind);
      if (!adapter) {
        out.push({
          id: sanitizeTerminalText(c.id, 64),
          label: sanitizeTerminalText(c.label || c.id, 64),
          kind: c.kind,
          contractVersion: CONNECTOR_CONTRACT_VERSION,
          readOnly: true,
          mountType: 'unknown',
          online: false,
          code: 'E_UNKNOWN_CONNECTOR_KIND',
          hint: 'Connector kind is not registered on this device.'
        });
        continue;
      }
      let res;
      try {
        res = adapter.inspectStatus(c, opts) || {};
      } catch (err) {
        res = {
          online: false,
          ...(err && err.code ? { code: String(err.code) } : {}),
          hint: sanitizeTerminalText(err && err.message ? err.message : 'Connector unavailable.', 220)
        };
      }
      const clean = {
        id: sanitizeTerminalText(c.id, 64),
        label: sanitizeTerminalText(res.label || c.label || c.id, 64),
        kind: adapter.manifest.kind,
        contractVersion: CONNECTOR_CONTRACT_VERSION,
        readOnly: true,
        mountType: sanitizeTerminalText(res.mountType || adapter.manifest.kind, 32),
        online: Boolean(res.online),
        hint: sanitizeTerminalText(res.hint || '', 240)
      };
      if (res.code) clean.code = sanitizeTerminalText(res.code, 48);
      if (res.provider) clean.provider = sanitizeTerminalText(res.provider, 64);
      if (res.capturedAt && CONNECTOR_UTC_ISO_RE.test(String(res.capturedAt))) clean.capturedAt = String(res.capturedAt);
      if (typeof res.itemCount === 'number' && Number.isFinite(res.itemCount)) clean.itemCount = Math.max(0, Math.floor(res.itemCount));
      out.push(clean);
    }
    return out;
  }

  function listItems(connectors, query = '', opts = {}) {
    const out = [];
    const maxPerSource = Number(opts.maxFilesPerSource) || 2000;
    for (const rawC of connectors || []) {
      const c = normalizeConnectorRecord(rawC);
      if (!c || !c.id) continue;
      const adapter = get(c.kind);
      if (!adapter) continue;
      let items;
      try {
        items = adapter.listItems(c, query, opts);
      } catch (err) {
        if (err && err.code === 'E_CONNECTOR_HASH_MISMATCH') throw err;
        continue;
      }
      let added = 0;
      const hasTraversalSeg = rel => String(rel || '').replace(/\\/g, '/').split('/').some(seg => seg === '..');
      for (const it of Array.isArray(items) ? items : []) {
        if (added >= maxPerSource) break;
        if (!it || typeof it.rel !== 'string') continue;
        if (hasUnsafeRelPathChars(it.rel) || hasHiddenOrTempSegment(it.rel) || hasTraversalSeg(it.rel)) continue;
        const ext = String(it.ext || path.extname(it.rel)).toLowerCase();
        if (SENSITIVE_KEY_EXTS.has(ext)) continue;
        const cleanItem = {
          ...it,
          sourceId: c.id,
          sourceLabel: c.label || c.id,
          connectorKind: adapter.manifest.kind,
          ext
        };
        if (it.provenance) {
          const sp = sanitizeConnectorProvenance(it.provenance);
          if (sp) cleanItem.provenance = sp;
          else delete cleanItem.provenance;
        }
        out.push(cleanItem);
        added++;
      }
    }
    return out;
  }

  function readItem(connectors, sourceId, relPath, opts = {}) {
    const rawC = (connectors || []).find(c => c && c.id === sourceId);
    const conn = normalizeConnectorRecord(rawC);
    if (!conn) throw Object.assign(new Error('Source not granted to this member'), { status: 403 });
    if (hasUnsafeRelPathChars(relPath)) {
      throw Object.assign(new Error('Refusing unsafe or extended path syntax'), { status: 403 });
    }
    if (String(relPath || '').replace(/\\/g, '/').split('/').some(seg => seg === '..')) {
      throw Object.assign(new Error('Path traversal blocked'), { status: 403 });
    }
    if (hasHiddenOrTempSegment(relPath)) {
      throw Object.assign(new Error('Refusing to read hidden or temporary path'), { status: 403 });
    }
    const extReq = path.extname(String(relPath || '')).toLowerCase();
    if (SENSITIVE_KEY_EXTS.has(extReq)) {
      throw Object.assign(new Error('Refusing to read private key or certificate bundle'), { status: 403 });
    }
    const adapter = get(conn.kind);
    if (!adapter) {
      throw Object.assign(new Error(`Connector kind not registered: ${conn.kind}`), { status: 400, code: 'E_UNKNOWN_CONNECTOR_KIND' });
    }
    const item = adapter.readItem(conn, relPath, opts);
    if (!item || typeof item !== 'object') {
      throw Object.assign(new Error('Connector returned invalid item payload'), { status: 502 });
    }
    const hasValidDeclaredHash = CONNECTOR_SHA256_RE.test(String(item.hash || ''));
    let computedHash;
    let finalSize;
    if (conn.kind === 'local-folder' && hasValidDeclaredHash) {
      finalSize = Number(item.size || 0);
      if (finalSize > SNAPSHOT_MAX_ITEM_BYTES) {
        throw Object.assign(new Error('File exceeds 5 MB read cap'), { status: 413 });
      }
      computedHash = String(item.hash);
    } else {
      const byteBuf = Buffer.isBuffer(item.rawBuf)
        ? item.rawBuf
        : (typeof item.text === 'string' ? Buffer.from(item.text, 'utf8') : null);
      if (byteBuf && byteBuf.byteLength > SNAPSHOT_MAX_ITEM_BYTES) {
        throw Object.assign(new Error('File exceeds 5 MB read cap'), { status: 413 });
      }
      computedHash = byteBuf ? ('sha256:' + sha256(byteBuf).toString('hex')) : (hasValidDeclaredHash ? String(item.hash) : '');
      if (byteBuf && hasValidDeclaredHash && String(item.hash) !== computedHash) {
        throw Object.assign(new Error('Connector item hash mismatch'), { status: 422, code: 'E_CONNECTOR_HASH_MISMATCH' });
      }
      finalSize = byteBuf ? byteBuf.byteLength : Number(item.size || 0);
    }
    const out = {
      ...item,
      sourceId: conn.id,
      connectorKind: adapter.manifest.kind,
      readOnly: true,
      hash: computedHash,
      size: finalSize
    };
    if (item.provenance !== undefined) {
      const sp = sanitizeConnectorProvenance(item.provenance);
      if (sp) out.provenance = sp;
      else delete out.provenance;
    }
    return out;
  }

  function fingerprintConnector(rawConn, opts = {}) {
    const conn = normalizeConnectorRecord(rawConn);
    if (!conn || !conn.id) return [];
    const adapter = get(conn.kind);
    if (!adapter || typeof adapter.fingerprint !== 'function') return [`src:${conn.id}:${conn.kind}`];
    const lines = adapter.fingerprint(conn, opts);
    return Array.isArray(lines) ? lines.map(String) : [];
  }

  async function fingerprintConnectorAsync(rawConn, opts = {}) {
    const conn = normalizeConnectorRecord(rawConn);
    if (!conn || !conn.id) return [];
    const adapter = get(conn.kind);
    if (!adapter) return [`src:${conn.id}:${conn.kind}`];
    if (typeof adapter.fingerprintAsync === 'function') {
      const lines = await adapter.fingerprintAsync(conn, opts);
      return Array.isArray(lines) ? lines.map(String) : [];
    }
    if (typeof adapter.fingerprint === 'function') {
      const lines = adapter.fingerprint(conn, opts);
      return Array.isArray(lines) ? lines.map(String) : [];
    }
    return [`src:${conn.id}:${conn.kind}`];
  }

  return {
    register,
    get,
    has,
    isBuiltinKind,
    listManifests,
    inspectStatus,
    listItems,
    readItem,
    fingerprintConnector,
    fingerprintConnectorAsync
  };
}

export const DEFAULT_CONNECTOR_REGISTRY = createConnectorRegistry({ includeBuiltins: true });

export function grantConnector(store, input = {}, registry = DEFAULT_CONNECTOR_REGISTRY) {
  const rawKind = typeof input.kind === 'string' && input.kind.trim() ? input.kind.trim().toLowerCase() : 'local-folder';
  if (!CONNECTOR_KIND_RE.test(rawKind)) {
    throw Object.assign(new Error('Invalid connector kind'), { status: 400, code: 'E_INVALID_CONNECTOR_MANIFEST' });
  }
  const adapter = registry.get(rawKind);
  if (!adapter) {
    throw Object.assign(new Error(`Unknown connector kind: ${rawKind}`), { status: 400, code: 'E_UNKNOWN_CONNECTOR_KIND' });
  }
  const validated = adapter.validateConfig(input, {
    localDir: store && store.localDir,
    dataDir: store && store.dataDir
  }) || {};
  const list = store.getConnectors();
  const targetPath = validated.path;
  let conn = targetPath ? list.find(c => (c.kind || 'local-folder') === rawKind && c.path === targetPath) : null;
  if (!conn) {
    const cleanLabel = sanitizeTerminalText(input.label || validated.defaultLabel || rawKind, 60) || rawKind;
    const baseId = safeSlug(cleanLabel);
    let id = baseId;
    let n = 2;
    while (list.some(c => c.id === id)) { id = `${baseId}-${n++}`; }
    conn = normalizeConnectorRecord({
      id,
      label: cleanLabel,
      kind: rawKind,
      ...(targetPath ? { path: targetPath } : {}),
      ...(validated.provider ? { provider: validated.provider } : {}),
      ...(validated.config ? { config: validated.config } : {}),
      addedAt: nowISO()
    });
    list.push(conn);
    store.saveConnectors(list);
  }
  return {
    connector: conn,
    connectors: list,
    files: listAllowedFiles([conn], '', { registry, localDir: store && store.localDir, dataDir: store && store.dataDir })
  };
}
