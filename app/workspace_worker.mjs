// SPDX-License-Identifier: Apache-2.0
// Zero-dependency worker thread for non-blocking folder loading & deconstruction.
import fs from 'node:fs';
import { parentPort, workerData } from 'node:worker_threads';
import {
  inspectConnectorStatus,
  loadFolderFiles,
  readGrantedFilesSafe,
  deconstructFolder
} from './core.mjs';

function loadDropDirFilesWorker(dropDir) {
  if (!dropDir || !fs.existsSync(dropDir)) return { files: [], skipped: [] };
  try {
    const loaded = loadFolderFiles(dropDir);
    const files = loaded.files.filter(f => String(f.rel || '').toLowerCase() !== 'readme.txt');
    return { files, skipped: loaded.skipped || [] };
  } catch {
    return { files: [], skipped: [] };
  }
}

try {
  const { dropDir, scoped, includeDrop, fp } = workerData || {};
  const list = Array.isArray(scoped) ? scoped : [];
  const sourceStatuses = inspectConnectorStatus(list);
  const offlineSkipped = sourceStatuses
    .filter(s => !s.online)
    .map(s => ({ name: s.label, ext: '', reason: 'source-offline', hint: s.hint }));
  const dropRes = includeDrop ? loadDropDirFilesWorker(dropDir) : { files: [], skipped: [] };
  const grantedRes = readGrantedFilesSafe(list);
  const combined = [...dropRes.files, ...grantedRes.files];
  const allSkipped = [...offlineSkipped, ...dropRes.skipped, ...grantedRes.skipped];
  const prioritySkipped = [];
  const otherSkipped = [];
  for (const s of allSkipped) {
    if (s && (s.reason === 'source-offline' || s.reason === 'connector-hash-mismatch' || String(s.ext || '').toLowerCase() === '.eml' || /\.eml$/i.test(String(s.name || '')))) prioritySkipped.push(s);
    else otherSkipped.push(s);
  }
  const skippedFiles = [...prioritySkipped, ...otherSkipped].slice(0, Math.max(200, prioritySkipped.length));
  const hasUserFiles = combined.length > 0;
  const rootName = dropRes.files.length && !grantedRes.files.length
    ? 'drop-files-here'
    : (list.length === 1 && !dropRes.files.length ? list[0].label : 'workspace-sources');
  const model = hasUserFiles ? deconstructFolder(combined, { rootName }) : null;
  parentPort.postMessage({
    ok: true,
    result: {
      fingerprint: fp,
      indexedAt: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
      combined,
      skippedFiles,
      sourceStatuses,
      hasUserFiles,
      rootName,
      model
    }
  });
} catch (err) {
  parentPort.postMessage({
    ok: false,
    error: err && err.message ? err.message : String(err)
  });
}
