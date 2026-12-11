

















import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import { canonicalJson, readJsonSafe, writeJsonAtomic, nowSec, sha256Hex } from '../shared/crypto.mjs';
import { files } from './state.mjs';
import { fingerprint, stateKey, compareAnchors, resetFingerprintCache } from './fingerprint.mjs';

export const TAMPER_LOCK_THRESHOLD = 8;
export const LEDGER_MAX_LINES = 4000;
export const LEDGER_KEEP_LINES = 2000;
export const LEDGER_DOMAIN = 'WBPS-LEDGER-V1';
export const PLANE_DOMAIN = 'WBPS-PLANE-V1';
export const PLANE_VERSION = 1;

function kidOf(key) {
  return sha256Hex(key).slice(0, 16);
}

function macRaw(domain, body, key) {
  return crypto.createHmac('sha256', key).update(`${domain}|${canonicalJson(body)}`, 'utf8').digest('hex');
}


function ledgerTag(line, key) {
  return macRaw(LEDGER_DOMAIN, {
    seq: line.seq, at: line.at, ev: line.ev, detail: line.detail, prev: line.prev,
  }, key).slice(0, 32);
}


function sanitize(value, depth = 0) {
  if (value === null || value === undefined) return null;
  const t = typeof value;
  if (t === 'number') return Number.isFinite(value) ? value : null;
  if (t === 'boolean') return value;
  if (t === 'string') return value.length > 240 ? `${value.slice(0, 240)}…` : value;
  if (depth >= 3) return null;
  if (Array.isArray(value)) return value.slice(0, 20).map((v) => sanitize(v, depth + 1));
  if (t === 'object') {
    const out = {};
    for (const k of Object.keys(value).slice(0, 20)) out[String(k).slice(0, 40)] = sanitize(value[k], depth + 1);
    return out;
  }
  return null;
}



function readLedger() {
  let text = '';
  try {
    text = fs.readFileSync(files.guardLedger(), 'utf8');
  } catch {
    return { present: false, lines: [], problems: [] };
  }
  const lines = [];
  const problems = [];
  const rows = text.split('\n');
  for (let i = 0; i < rows.length; i += 1) {
    const t = rows[i].trim();
    if (!t) continue;
    let obj = null;
    try { obj = JSON.parse(t); } catch {
      problems.push({ line: i + 1, kind: 'unparsable' });
      continue;
    }
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)
      || typeof obj.tag !== 'string' || !Number.isFinite(obj.seq)
      || typeof obj.ev !== 'string' || typeof obj.prev !== 'string') {
      problems.push({ line: i + 1, kind: 'malformed' });
      continue;
    }
    lines.push(obj);
  }
  return { present: true, lines, problems };
}


export function verifyLedger(key = stateKey()) {
  const { present, lines, problems } = readLedger();
  if (!present) return { ok: true, present: false, seq: 0, head: '', count: 0, tamperEvents: 0, problems: [] };

  const issues = problems.slice();
  let prevTag = '';
  let prevSeq = 0;
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (i > 0) {
      if (line.prev !== prevTag) issues.push({ line: i + 1, kind: 'broken-link' });
      if (line.seq !== prevSeq + 1) issues.push({ line: i + 1, kind: 'seq-gap' });
    }
    if (line.tag !== ledgerTag(line, key)) issues.push({ line: i + 1, kind: 'bad-tag' });
    prevTag = line.tag;
    prevSeq = line.seq;
  }

  const last = lines[lines.length - 1];
  return {
    ok: issues.length === 0,
    present: true,
    seq: last ? last.seq : 0,
    head: last ? last.tag : '',
    count: lines.length,
    tamperEvents: lines.filter((l) => l.ev === 'tamper').length,
    problems: issues.slice(0, 20),
  };
}

function appendLine(line) {
  fs.mkdirSync(path.dirname(files.guardLedger()), { recursive: true });
  fs.appendFileSync(files.guardLedger(), `${JSON.stringify(line)}\n`, 'utf8');
}






function compactLedger() {
  const { present, lines } = readLedger();
  if (!present || lines.length <= LEDGER_MAX_LINES) return false;
  const keep = lines.slice(-LEDGER_KEEP_LINES);
  const tmp = `${files.guardLedger()}.${process.pid}.tmp`;
  try {
    fs.writeFileSync(tmp, `${keep.map((l) => JSON.stringify(l)).join('\n')}\n`, 'utf8');
    fs.renameSync(tmp, files.guardLedger());
    return true;
  } catch {
    try { fs.rmSync(tmp, { force: true }); } catch { }
    return false;
  }
}



function defaultPlane(fp) {
  return {
    counter: 0,
    lastSeenMs: 0,
    ledgerSeq: 0,
    ledgerHead: '',
    ledgerEpoch: 0,
    tamperCount: 0,
    anchors: fp.anchors,
    machineCode: fp.machineCode,
    coreSource: fp.coreSource,
    hardAnchorCount: fp.hardAnchorCount,
    weak: fp.weak,
    boundAt: nowSec(),
  };
}

function sealPlane(body, key) {
  const b = { ...body, kid: kidOf(key) };
  return { v: PLANE_VERSION, alg: 'hmac-sha256', domain: PLANE_DOMAIN, body: b, sig: macRaw(PLANE_DOMAIN, b, key) };
}

function openPlane(raw, key) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { ok: false, reason: 'no-record', body: null };
  if (raw.v !== PLANE_VERSION || raw.domain !== PLANE_DOMAIN || !raw.body
    || typeof raw.body !== 'object' || typeof raw.sig !== 'string') {
    return { ok: false, reason: 'bad-schema', body: null };
  }
  const body = raw.body;
  
  if (typeof body.kid !== 'string' || body.kid !== kidOf(key)) {
    return { ok: false, reason: 'foreign-machine', body };
  }
  if (macRaw(PLANE_DOMAIN, body, key) !== raw.sig) return { ok: false, reason: 'bad-mac', body };
  return { ok: true, reason: '', body };
}

function driftOf(plane, fp) {
  if (!plane || !plane.anchors || typeof plane.anchors !== 'object') return null;
  if (plane.weak) return { ok: true, skipped: 'weak-binding', score: 0, threshold: 0, totalWeight: 0, hardMissing: 0, changed: [], missing: [], coreSource: fp.coreSource, machineCode: fp.machineCode };
  const r = compareAnchors(plane.anchors, fp);
  return { ...r, skipped: '' };
}









export function loadPlane(key = stateKey()) {
  const fp = fingerprint();
  const ledger = verifyLedger(key);
  const raw = readJsonSafe(files.guardPlane(), null);
  const opened = openPlane(raw, key);

  if (!raw) {
    if (ledger.present) {
      return { ok: false, state: 'rolled-back', reason: 'plane-missing', plane: null, ledger, tamperCount: ledger.tamperEvents, drift: null };
    }
    return { ok: true, state: 'fresh', reason: '', plane: null, ledger, tamperCount: 0, drift: null };
  }

  if (!opened.ok) {
    const tamperCount = Math.max(Number(opened.body?.tamperCount) || 0, ledger.tamperEvents);
    return { ok: false, state: 'tampered', reason: opened.reason, plane: null, ledger, tamperCount, drift: null };
  }

  const plane = opened.body;
  const tamperCount = Math.max(Number(plane.tamperCount) || 0, ledger.tamperEvents);

  if (!ledger.ok) {
    return { ok: false, state: 'tampered', reason: 'ledger-broken', plane, ledger, tamperCount, drift: null };
  }
  if (Number(plane.ledgerSeq) !== ledger.seq || String(plane.ledgerHead || '') !== ledger.head) {
    return { ok: false, state: 'rolled-back', reason: 'ledger-head-mismatch', plane, ledger, tamperCount, drift: null };
  }
  if (tamperCount >= TAMPER_LOCK_THRESHOLD) {
    return { ok: false, state: 'tamper-lock', reason: 'tamper-threshold', plane, ledger, tamperCount, drift: driftOf(plane, fp) };
  }

  return { ok: true, state: 'clean', reason: '', plane, ledger, tamperCount, drift: driftOf(plane, fp) };
}




export function record(ev, detail = {}, opts = {}) {
  try {
    const key = opts.key || stateKey();
    const fp = fingerprint();
    const res = loadPlane(key);
    
    const recovered = !res.plane && res.state !== 'fresh';
    let plane = res.plane || { ...defaultPlane(fp), recoveredFrom: recovered ? res.reason : '' };
    let epoch = Number(plane.ledgerEpoch) || 0;
    let seq = (res.ledger.seq || 0) + 1;
    let prev = res.ledger.head || '';

    if (res.ledger.present && !res.ledger.ok) {
      epoch += 1;
      try {
        fs.renameSync(files.guardLedger(), `${files.guardLedger()}.broken-${nowSec()}`);
      } catch { }
      seq = 1;
      prev = '';
    }

    const line = {
      seq, at: nowSec(), ev: String(ev).slice(0, 40), detail: sanitize(detail), prev,
    };
    line.tag = ledgerTag(line, key);
    
    const compacted = compactLedger();
    appendLine(line);

    const bumped = res.state === 'tampered' || res.state === 'rolled-back';

    
    
    
    
    let head = line;
    if (bumped && line.ev !== 'tamper') {
      const mark = {
        seq: seq + 1,
        at: nowSec(),
        ev: 'tamper',
        detail: sanitize({ state: res.state, reason: res.reason, via: line.ev }),
        prev: line.tag,
      };
      mark.tag = ledgerTag(mark, key);
      appendLine(mark);
      head = mark;
    }

    const next = {
      ...plane,
      counter: (Number(plane.counter) || 0) + 1,
      lastSeenMs: Date.now(),
      ledgerSeq: head.seq,
      ledgerHead: head.tag,
      ledgerEpoch: epoch,
      compacted: compacted ? 1 : 0,
      tamperCount: bumped
        ? Math.min(TAMPER_LOCK_THRESHOLD, (Number(res.tamperCount) || 0) + 1)
        : (Number(plane.tamperCount) || 0),
    };
    writeJsonAtomic(files.guardPlane(), sealPlane(next, key));
    return { ok: true, seq: head.seq, tag: head.tag, epoch, compacted, bumped };
  } catch (err) {
    return { ok: false, error: String(err?.message || err) };
  }
}



export function heartbeat(opts = {}) {
  try {
    const key = opts.key || stateKey();
    const fp = fingerprint();
    const res = loadPlane(key);
    if (!res.ok) return { ok: false, state: res.state, reason: res.reason, drift: res.drift };

    if (!res.plane) {
      const init = record('init', {
        machineCode: fp.machineCode,
        coreSource: fp.coreSource,
        hardAnchorCount: fp.hardAnchorCount,
        weak: fp.weak,
      }, { key });
      return { ok: init.ok, state: 'clean', reason: '', drift: null, created: true };
    }

    const next = {
      ...res.plane,
      counter: (Number(res.plane.counter) || 0) + 1,
      lastSeenMs: Date.now(),
    };
    writeJsonAtomic(files.guardPlane(), sealPlane(next, key));
    return { ok: true, state: res.state, reason: '', drift: res.drift, created: false };
  } catch (err) {
    return { ok: false, state: 'error', reason: String(err?.message || err), drift: null };
  }
}



export function rebind(opts = {}) {
  try {
    resetFingerprintCache();
    const fp = fingerprint();
    const key = fp.stateKey;

    const prevRaw = readJsonSafe(files.guardPlane(), null);
    const epoch = (Number(prevRaw?.body?.ledgerEpoch) || 0) + 1;

    try {
      if (fs.existsSync(files.guardLedger())) {
        fs.renameSync(files.guardLedger(), `${files.guardLedger()}.rebind-${nowSec()}`);
      }
    } catch { }
    try { fs.rmSync(files.guardPlane(), { force: true }); } catch { }

    const plane = { ...defaultPlane(fp), ledgerEpoch: epoch };
    writeJsonAtomic(files.guardPlane(), sealPlane(plane, key));

    const line = {
      seq: 1, at: nowSec(), ev: 'rebind', detail: sanitize({
        machineCode: fp.machineCode,
        coreSource: fp.coreSource,
        hardAnchorCount: fp.hardAnchorCount,
        weak: fp.weak,
        reason: opts.reason || 'manual',
      }), prev: '',
    };
    line.tag = ledgerTag(line, key);
    appendLine(line);

    const next = { ...plane, counter: 1, lastSeenMs: Date.now(), ledgerSeq: 1, ledgerHead: line.tag };
    writeJsonAtomic(files.guardPlane(), sealPlane(next, key));
    return { ok: true, machineCode: fp.machineCode, coreSource: fp.coreSource, hardAnchorCount: fp.hardAnchorCount, weak: fp.weak, epoch };
  } catch (err) {
    return { ok: false, error: String(err?.message || err) };
  }
}


export function planeMeta() {
  try {
    const fp = fingerprint();
    const res = loadPlane();
    return {
      state: res.state,
      reason: res.reason,
      tamperCount: res.tamperCount,
      tamperLimit: TAMPER_LOCK_THRESHOLD,
      ledger: {
        present: res.ledger.present,
        ok: res.ledger.ok,
        seq: res.ledger.seq,
        count: res.ledger.count,
        problems: res.ledger.problems.slice(0, 5),
      },
      plane: res.plane ? {
        counter: Number(res.plane.counter) || 0,
        lastSeenMs: Number(res.plane.lastSeenMs) || 0,
        ledgerSeq: Number(res.plane.ledgerSeq) || 0,
        ledgerEpoch: Number(res.plane.ledgerEpoch) || 0,
        boundAt: Number(res.plane.boundAt) || 0,
        machineCode: String(res.plane.machineCode || ''),
        coreSource: String(res.plane.coreSource || ''),
        hardAnchorCount: Number(res.plane.hardAnchorCount) || 0,
        weak: Boolean(res.plane.weak),
      } : null,
      drift: res.drift,
      machine: {
        code: fp.machineCode,
        display: fp.machineCodeDisplay,
        coreSource: fp.coreSource,
        hardAnchorCount: fp.hardAnchorCount,
        weak: fp.weak,
        anchors: Object.keys(fp.anchors),
      },
    };
  } catch (err) {
    return { state: 'error', reason: String(err?.message || err), tamperCount: 0, tamperLimit: TAMPER_LOCK_THRESHOLD, ledger: { present: false, ok: true, seq: 0, count: 0, problems: [] }, plane: null, drift: null, machine: { code: '', display: '', coreSource: 'none', hardAnchorCount: 0, weak: true, anchors: [] } };
  }
}
