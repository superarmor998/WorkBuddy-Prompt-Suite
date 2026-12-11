






import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import {
  canonicalJson, readJsonSafe, writeJsonAtomic, nowSec, sha256Hex, sha256File,
} from '../shared/crypto.mjs';
import { files, stateDir, GUARD_SALT } from './state.mjs';
import { CLOCK_TOLERANCE_SEC } from './config.mjs';
import { IS_SEA, manifestRoot } from './runtime.mjs';
import { BUILTIN_MANIFEST } from './attest.mjs';
import { stateKey, fingerprint } from './fingerprint.mjs';
import { record as ledgerRecord, heartbeat as ledgerHeartbeat, planeMeta } from './ledger.mjs';

const ROOT = manifestRoot();

const DEFAULTS = {
  strikeLimit: 3,
  strikeWindowMin: 15,
  punish: 'lock',
  fileCheckSec: 30,
  parentPollMs: 4000,
  longRunSec: 300,
  quietMs: 15000,
  quietSkewSec: 120,
};


const BOUNDS = {
  strikeLimit: [1, 10],
  strikeWindowMin: [5, 1440],
  fileCheckSec: [10, 300],
  parentPollMs: [1000, 60000],
  longRunSec: [60, 86400],
  quietMs: [0, 120000],
  quietSkewSec: [0, 3600],
};














export const STATE_DOMAIN_PREFIX = 'WBPS-STATE-V2';

export const DOMAIN = Object.freeze({
  config: 'guard.config',
  manifest: 'guard.manifest',
  lock: 'guard.lock',
  clock: 'guard.clock',
});


function hmacLegacy(obj) {
  return crypto.createHmac('sha256', GUARD_SALT).update(canonicalJson(obj)).digest('hex');
}

function kidOf(key) {
  return sha256Hex(key).slice(0, 16);
}

export function macNew(domain, body, key = stateKey()) {
  return crypto.createHmac('sha256', key)
    .update(`${STATE_DOMAIN_PREFIX}|${domain}|${canonicalJson(body)}`, 'utf8')
    .digest('hex');
}

export function sealState(domain, body) {
  const key = stateKey();
  const signed = { ...body, kid: kidOf(key) };
  return { v: 2, alg: 'hmac-sha256', domain, body: signed, sig: macNew(domain, signed, key) };
}


export function openState(domain, raw, legacy = null) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, body: null, legacy: false, reason: 'no-record' };
  }
  if (raw.v === 2 && raw.domain === domain && raw.body && typeof raw.body === 'object'
    && !Array.isArray(raw.body) && typeof raw.sig === 'string') {
    const body = raw.body;
    if (typeof body.kid !== 'string' || !body.kid) return { ok: false, body: null, legacy: false, reason: 'no-kid' };
    let key;
    try { key = stateKey(); } catch { return { ok: false, body: null, legacy: false, reason: 'no-key' }; }
    if (body.kid !== kidOf(key)) return { ok: false, body: null, legacy: false, reason: 'foreign-machine' };
    if (macNew(domain, body, key) !== raw.sig) return { ok: false, body: null, legacy: false, reason: 'bad-mac' };
    return { ok: true, body, legacy: false, reason: '' };
  }
  if (legacy) {
    try {
      const r = legacy(raw);
      if (r && r.ok) return { ok: true, body: r.body, legacy: true, reason: 'legacy' };
    } catch { }
  }
  return { ok: false, body: null, legacy: false, reason: 'bad-schema' };
}


function clampField(key, value, dflt) {
  const n = Number(value);
  if (!Number.isFinite(n)) return dflt;
  const [lo, hi] = BOUNDS[key];
  return Math.min(Math.max(Math.round(n), lo), hi);
}


function normalize(base) {
  const c = { ...DEFAULTS };
  for (const key of Object.keys(BOUNDS)) {
    if (base[key] !== undefined) c[key] = clampField(key, base[key], DEFAULTS[key]);
  }
  c.punish = base.punish === 'destroy' ? 'destroy' : 'lock';
  return c;
}

function plainOf(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  
  const body = raw.cfg && typeof raw.cfg === 'object' && !Array.isArray(raw.cfg) ? raw.cfg : raw;
  return body;
}


function plainConfigPaths() {
  return [
    path.join(ROOT, 'guard.config.json'),
    path.join(stateDir(), 'guard.config.json'),
  ];
}







function openConfig() {
  const raw = readJsonSafe(files.guardConfig(), null);
  const st = openState(DOMAIN.config, raw, (r) => (
    r.alg === 'hmac-sha256' && typeof r.sig === 'string' && r.cfg
      && typeof r.cfg === 'object' && !Array.isArray(r.cfg)
      && r.sig === hmacLegacy(r.cfg)
      ? { ok: true, body: r.cfg }
      : { ok: false, body: null }
  ));
  if (st.ok && st.legacy) {
    
    try { writeJsonAtomic(files.guardConfig(), sealState(DOMAIN.config, normalize(st.body))); } catch { }
  }
  return st;
}

export function config() {
  const st = openConfig();
  if (st.ok) return normalize(st.body);

  let merged = {};
  for (const file of plainConfigPaths()) {
    const body = plainOf(readJsonSafe(file, null));
    if (body) merged = { ...merged, ...body };
  }
  return normalize(merged);
}

export function configSource() {
  const st = openConfig();
  if (st.ok) return 'signed';
  for (const file of plainConfigPaths()) {
    if (readJsonSafe(file, null)) return file;
  }
  return 'default';
}


export function buildFingerprint() {
  return sha256Hex(Buffer.from(canonicalJson({
    product: 'workbuddy-prompt-suite',
    manifest: BUILTIN_MANIFEST,
  }), 'utf8'));
}



const SKIP = new Set(['version.json']);













export const SOURCE_TRIPWIRES = Object.freeze([
  { file: 'client/guard.mjs', markers: ['verifyManifest(', 'macNew(', 'openState(', 'addStrike(', 'punish(', "punish: 'lock'", 'strikeLimit: 3'] },
  { file: 'client/antidebug.mjs', markers: ['antidebug(', 'inspectorAttached(', 'parentName('] },
  { file: 'client/attest.mjs', markers: ['BUILTIN_MANIFEST', '"client/guard.mjs"', '"shared/crypto.mjs"'] },
  { file: 'client/runtime.mjs', markers: ['IS_SEA', 'manifestRoot('] },
  { file: 'client/main.mjs', markers: ['./guard.mjs', './gate.mjs', 'evaluateGate('] },
  { file: 'client/config.mjs', markers: ['CLOCK_TOLERANCE_SEC = 300'] },
  { file: 'client/fingerprint.mjs', markers: ['hkdfSync(', 'compareAnchors(', 'stateKey('] },
  { file: 'client/ledger.mjs', markers: ['verifyLedger(', 'appendLine(', 'heartbeat('] },
  { file: 'client/gate.mjs', markers: ['evaluateGate('] },
  { file: 'client/business/injector.mjs', markers: ['CANARY', 'atomicWrite(', 'resolveFile(', 'readPassport(', 'writePassport(', 'healBaseline('] },
  { file: 'client/business/targets.mjs', markers: ['applyManagedBlock(', 'stripManagedBlock(', 'dshPaths(', 'targetById(', 'filesTree('] },
  { file: 'client/console-server.mjs', markers: ['tokenMatches(', 'sameOrigin(', 'rateLimit('] },
]);






export const MANIFEST_MEMO_MS = 5000;

let manifestMemo = null;
let tripwireMemo = null;

export function resetIntegrityCache() {
  manifestMemo = null;
  tripwireMemo = null;
}

function memoHit(memo, builtin) {
  return Boolean(memo) && memo.builtin === builtin && Date.now() - memo.at < MANIFEST_MEMO_MS;
}

export function verifyManifest(builtin = {}, opts = {}) {
  if (!opts.force && memoHit(manifestMemo, builtin)) return manifestMemo.result;

  const problems = [];

  for (const [name, want] of Object.entries(builtin || {})) {
    if (SKIP.has(name)) continue;
    
    
    if (IS_SEA && !/\.(md|txt)$/i.test(name)) continue;

    
    
    let got = '';
    try {
      got = sha256File(path.join(ROOT, name));
    } catch (err) {
      problems.push({
        name,
        kind: err?.code === 'ENOENT' ? 'missing' : 'unreadable',
        code: err?.code || '',
      });
      continue;
    }
    if (got !== want) problems.push({ name, kind: 'modified', want, got });
  }

  const saved = openManifest();
  if (saved.present && !saved.ok) {
    problems.push({ name: 'guard.manifest.json', kind: 'bad-signature', reason: saved.reason });
  }

  const result = { ok: problems.length === 0, problems, signed: true };
  manifestMemo = { at: Date.now(), builtin, result };
  return result;
}


export function verifyTripwires(opts = {}) {
  if (IS_SEA) return { ok: true, problems: [], skipped: 'sea' };
  if (!opts.force && memoHit(tripwireMemo, SOURCE_TRIPWIRES)) return tripwireMemo.result;

  const problems = [];
  for (const item of SOURCE_TRIPWIRES) {
    let text = '';
    try {
      text = fs.readFileSync(path.join(ROOT, item.file), 'utf8');
    } catch (err) {
      problems.push({ name: item.file, kind: 'tripwire-unreadable', code: err?.code || '' });
      continue;
    }
    const missing = item.markers.filter((marker) => !text.includes(marker));
    if (missing.length) problems.push({ name: item.file, kind: 'tripwire', missing });
  }

  const result = { ok: problems.length === 0, problems, skipped: '' };
  tripwireMemo = { at: Date.now(), builtin: SOURCE_TRIPWIRES, result };
  return result;
}


export function integrityReport(builtin = BUILTIN_MANIFEST, opts = {}) {
  const manifest = verifyManifest(builtin, opts);
  const tripwires = verifyTripwires(opts);
  return {
    ok: manifest.ok && tripwires.ok,
    manifest,
    tripwires,
    memoMs: MANIFEST_MEMO_MS,
    at: new Date().toISOString(),
  };
}




export function quietState(builtin = {}) {
  const { quietMs, quietSkewSec } = config();
  if (!quietMs) return { quiet: false, skewMs: 0, ageMs: 0, waitMs: 0, clockSkew: false };

  let newest = 0;
  for (const name of Object.keys(builtin || {})) {
    if (SKIP.has(name)) continue;
    if (IS_SEA && !/\.(md|txt)$/i.test(name)) continue;
    try {
      const m = fs.statSync(path.join(ROOT, name)).mtimeMs;
      if (m > newest) newest = m;
    } catch { }
  }
  if (!newest) return { quiet: false, skewMs: 0, ageMs: 0, waitMs: 0, clockSkew: false };

  const now = Date.now();
  const skewMs = newest - now;
  if (skewMs > quietSkewSec * 1000) {
    return { quiet: false, skewMs, ageMs: 0, waitMs: 0, clockSkew: true };
  }
  const ageMs = now - newest;
  if (ageMs < quietMs) {
    return { quiet: true, skewMs, ageMs, waitMs: Math.max(0, quietMs - ageMs), clockSkew: false };
  }
  return { quiet: false, skewMs, ageMs, waitMs: 0, clockSkew: false };
}

export function saveManifest(manifest) {
  writeJsonAtomic(files.guardManifest(), sealState(DOMAIN.manifest, {
    product: 'workbuddy-prompt-suite', manifest, savedAt: nowSec(),
  }));
}


function openManifest() {
  const raw = readJsonSafe(files.guardManifest(), null);
  if (!raw) return { present: false, ok: true, body: null, legacy: false, reason: 'no-record' };

  const st = openState(DOMAIN.manifest, raw, (r) => (
    r.alg === 'hmac-sha256' && typeof r.sig === 'string' && r.manifest
      && typeof r.manifest === 'object' && !Array.isArray(r.manifest)
      && r.sig === hmacLegacy(r.manifest)
      ? { ok: true, body: { product: r.product, manifest: r.manifest, savedAt: r.savedAt } }
      : { ok: false, body: null }
  ));

  if (st.ok && st.legacy && st.body?.manifest) {
    try { saveManifest(st.body.manifest); } catch { }
  }
  return { present: true, ok: st.ok, body: st.body, legacy: st.legacy, reason: st.reason };
}



function recentStrikes() {
  const raw = readJsonSafe(files.guardStrikes(), { list: [] }) || { list: [] };
  const { strikeWindowMin } = config();
  const floor = nowSec() - strikeWindowMin * 60;
  return (raw.list || []).filter((t) => t >= floor);
}

export function strikes() {
  return recentStrikes();
}

export function addStrike(reason) {
  const list = [...recentStrikes(), nowSec()];
  writeJsonAtomic(files.guardStrikes(), { list, reason, at: nowSec() });
  return list.length;
}

export function clearStrikes() {
  writeJsonAtomic(files.guardStrikes(), { list: [], at: nowSec() });
}




export function lockSig(obj) {
  return macNew(DOMAIN.lock, { ...obj, kid: kidOf(stateKey()) });
}

function openLock() {
  const raw = readJsonSafe(files.locked(), null);
  if (!raw) return { present: false, ok: true, body: null, legacy: false, reason: 'no-record' };
  const st = openState(DOMAIN.lock, raw, (r) => {
    const { sig, ...rest } = r;
    return typeof sig === 'string' && sig === hmacLegacy(rest) ? { ok: true, body: rest } : { ok: false, body: null };
  });
  return { present: true, ok: st.ok, body: st.body, legacy: st.legacy, reason: st.reason };
}

export function lockState() {
  const st = openLock();
  if (!st.present) return null;
  return {
    ...(st.body || {}),
    tampered: !st.ok,
    tamperReason: st.ok ? '' : st.reason,
    legacy: st.legacy,
  };
}

export function isLocked() {
  const st = lockState();
  if (!st) return null;
  
  if (st.tampered || !st.locked) return st.tampered ? { ...st, locked: true } : null;
  return st;
}

export function lock(reason, extra = {}) {
  const body = {
    locked: true, at: nowSec(), reason, fingerprint: buildFingerprint(), ...extra,
  };
  writeJsonAtomic(files.locked(), sealState(DOMAIN.lock, body));
  try { ledgerRecord('lock', { reason: String(reason).slice(0, 120), fingerprint: body.fingerprint }); } catch { }
  return body;
}

export function unlock() {
  try { fs.rmSync(files.locked(), { force: true }); } catch { }
  clearStrikes();
  try { ledgerRecord('unlock', {}); } catch { }
}




export function selfHeal(builtin = BUILTIN_MANIFEST) {
  const st = lockState();
  if (!st || !st.locked) return { healed: false, reason: 'not-locked' };
  if (st.tampered) return { healed: false, reason: 'lock-tampered', tamperReason: st.tamperReason };

  const cur = buildFingerprint();
  if (st.fingerprint && st.fingerprint === cur) {
    return { healed: false, reason: 'same-build', fingerprint: cur };
  }

  const check = verifyManifest(builtin, { force: true });
  if (!check.ok) {
    return { healed: false, reason: 'manifest-mismatch', problems: check.problems.slice(0, 8) };
  }
  const trip = verifyTripwires({ force: true });
  if (!trip.ok) {
    return { healed: false, reason: 'tripwire-tripped', problems: trip.problems.slice(0, 8) };
  }

  unlock();
  try { ledgerRecord('selfheal', { from: st.fingerprint || '', to: cur, lockReason: String(st.reason || '').slice(0, 120) }); } catch { }
  return {
    healed: true,
    from: st.fingerprint || null,
    to: cur,
    lockReason: st.reason || '',
    lockAt: st.at || 0,
  };
}


function destroyState() {
  const saved = openManifest();
  const names = Object.keys(saved.body?.manifest?.files || {});
  let removed = 0;
  for (const name of names) {
    if (/\.(mjs|js|html|css)$/.test(name)) {
      try { fs.rmSync(path.join(stateDir(), name), { force: true }); removed += 1; } catch { }
    }
  }
  return removed;
}

export function punish(reason, extra = {}) {
  const { punish: mode } = config();
  const body = lock(reason, extra);
  if (mode === 'destroy') {
    body.removed = destroyState();
    
    writeJsonAtomic(files.locked(), sealState(DOMAIN.lock, body));
  }
  return body;
}






function openClock() {
  const raw = readJsonSafe(files.clock(), null);
  if (!raw) return { present: false, ok: true, body: null, legacy: false, reason: 'no-record' };
  const st = openState(DOMAIN.clock, raw, (r) => {
    const { sig, ...rest } = r;
    return typeof sig === 'string' && sig === hmacLegacy(rest) ? { ok: true, body: rest } : { ok: false, body: null };
  });
  return { present: true, ok: st.ok, body: st.body, legacy: st.legacy, reason: st.reason };
}

export function clockGuard(opts = {}) {
  const tolerance = Number(opts.toleranceSec) > 0 ? Number(opts.toleranceSec) : CLOCK_TOLERANCE_SEC;
  const now = nowSec();
  const st = openClock();

  if (opts.reset) {
    const body = { last: now, at: now, reset: true };
    try { writeJsonAtomic(files.clock(), sealState(DOMAIN.clock, body)); } catch { }
    try { ledgerRecord('clock-reset', { at: now }); } catch { }
    return { ok: true, reset: true, skew: 0, last: now, now };
  }

  let last = 0;
  if (st.present) {
    if (!st.ok) {
      return {
        ok: false, reason: 'clock-record-tampered', skew: 0,
        last: Number(st.body?.last) || 0, now, detail: st.reason,
      };
    }
    last = Number(st.body.last) || 0;
    const skew = last - now;
    if (skew > tolerance) {
      return { ok: false, reason: 'clock-rollback', skew, last, now };
    }
  }

  const body = { last: Math.max(now, last), at: now };
  try { writeJsonAtomic(files.clock(), sealState(DOMAIN.clock, body)); } catch { }
  return { ok: true, skew: 0, last: body.last, now };
}


export function inspectClock() {
  const now = nowSec();
  const st = openClock();
  if (!st.present) return { present: false, ok: true, reason: 'no-record', skew: 0, last: 0, now };
  if (!st.ok) {
    return {
      present: true, ok: false, reason: 'clock-record-tampered', skew: 0,
      last: Number(st.body?.last) || 0, now, detail: st.reason,
    };
  }
  const last = Number(st.body.last) || 0;
  const skew = last - now;
  if (skew > CLOCK_TOLERANCE_SEC) {
    return { present: true, ok: false, reason: 'clock-rollback', skew, last, now };
  }
  return { present: true, ok: true, reason: '', skew, last, now };
}


export function markClean(pid = process.pid) {
  try {
    writeJsonAtomic(files.cleanExit(), { pid, at: nowSec() });
  } catch { }
}

function consumeClean() {
  const raw = readJsonSafe(files.cleanExit(), null);
  try { fs.rmSync(files.cleanExit(), { force: true }); } catch { }
  if (!raw?.at) return false;
  return nowSec() - raw.at <= 90;
}

function alive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return e.code === 'EPERM';
  }
}



export async function runWatchdog(argv = process.argv.slice(2)) {
  const argOf = (name, dflt = '') => {
    const i = argv.indexOf(`--${name}`);
    return i > -1 && argv[i + 1] ? argv[i + 1] : dflt;
  };
  const parentPid = Number(argOf('parent', '0'));
  const cfg = config();
  const startedAt = nowSec();
  let lastFileCheck = 0;
  let driftReported = false;

  const tailLaunchLog = () => {
    try {
      const t = fs.readFileSync(files.launchLog(), 'utf8');
      return t.trim().split('\n').filter(Boolean).slice(-4)
        .map((l) => l.replace(/\s+/g, ' ').trim().slice(0, 160)).join(' ⏎ ');
    } catch {
      return '';
    }
  };

  const finish = (info) => {
    const tail = info.mode === 'strike' || info.locked ? tailLaunchLog() : '';
    writeJsonAtomic(files.guardLast(), { at: nowSec(), ...info, tail });
    process.stdout.write(
      `[watchdog ${new Date().toISOString()}] ${info.mode} locked=${Boolean(info.locked)} ${info.reason || ''}`
      + `${tail ? ` ｜ 控制台最后几行：${tail}` : ''}\n`,
    );
    return info.locked ? 2 : 0;
  };

  process.stdout.write(
    `[watchdog ${new Date().toISOString()}] start parent=${parentPid} home=${stateDir()} cfg=${JSON.stringify(cfg)}\n`,
  );

  for (;;) {
    await new Promise((r) => setTimeout(r, cfg.parentPollMs));

    
    if (Date.now() / 1000 - lastFileCheck >= cfg.fileCheckSec) {
      let updating = false;
      try { updating = fs.existsSync(path.join(stateDir(), '.updating')); } catch { }

      
      let deferMs = 0;
      let skipIntegrity = false;
      if (!updating) {
        const q = quietState(BUILTIN_MANIFEST);
        if (q.quiet) {
          deferMs = Math.max(1000, q.waitMs);
          process.stdout.write(
            `[watchdog ${new Date().toISOString()}] 守卫：目录刚被写过（`
            + `${Math.round(q.ageMs / 1000)} 秒前），${Math.round(deferMs / 1000)} 秒后重试\n`,
          );
        } else if (q.clockSkew) {
          process.stdout.write(
            `[watchdog ${new Date().toISOString()}] 守卫：文件时间戳比现在快 `
            + `${Math.round(q.skewMs / 1000)} 秒，判为时钟偏差，忽略本次安静期检查\n`,
          );
        }
      }

      if (deferMs > 0) {
        await new Promise((r) => setTimeout(r, deferMs));
        
        const again = quietState(BUILTIN_MANIFEST);
        if (again.quiet) {
          skipIntegrity = true;
          process.stdout.write(
            `[watchdog ${new Date().toISOString()}] 守卫：目录仍在写入，本轮跳过完整性检查\n`,
          );
        }
      }
      lastFileCheck = Date.now() / 1000;

      if (!updating && !skipIntegrity) {
        const check = verifyManifest(BUILTIN_MANIFEST, { force: true });
        const trip = verifyTripwires({ force: true });
        if (!check.ok || !trip.ok) {
          const problems = [...check.problems, ...trip.problems];
          const locked = punish('运行中文件被改动', { problems: problems.slice(0, 8) });
          return finish({
            locked: true, reason: locked.reason, problems, mode: 'tamper',
          });
        }
      }

      
      const clock = clockGuard();
      if (!clock.ok) {
        return finish({
          locked: false, reason: '系统时间被调回去了', mode: 'clock',
          skew: clock.skew, last: clock.last, now: clock.now,
        });
      }

      
      
      const hb = ledgerHeartbeat();
      if (!hb.ok) {
        process.stdout.write(
          `[watchdog ${new Date().toISOString()}] 状态平面异常：${hb.state}/${hb.reason}\n`,
        );
      } else if (hb.drift && !hb.drift.ok && !hb.drift.skipped) {
        process.stdout.write(
          `[watchdog ${new Date().toISOString()}] 机器指纹漂移：${hb.drift.changed.join('，')}`
          + `（得分 ${hb.drift.score}/${hb.drift.threshold}）。用 --rebind 重绑一次。\n`,
        );
        if (!driftReported) {
          driftReported = true;
          try {
            ledgerRecord('anchor-drift', {
              changed: hb.drift.changed,
              score: hb.drift.score,
              threshold: hb.drift.threshold,
              hardMissing: hb.drift.hardMissing,
            });
          } catch { }
        }
      }
    }

    if (parentPid && alive(parentPid)) continue;

    if (consumeClean()) {
      return finish({ locked: false, reason: '正常退出', mode: 'clean' });
    }

    const lived = nowSec() - startedAt;
    if (lived >= (cfg.longRunSec || 300)) {
      return finish({
        locked: false,
        reason: `运行 ${Math.round(lived / 60)} 分钟后退出`,
        mode: 'ended',
        lived,
      });
    }

    const n = addStrike('进程非正常结束');
    if (n >= cfg.strikeLimit) {
      const locked = punish(`连续 ${n} 次非正常退出`, { strikes: n });
      return finish({ locked: true, reason: locked.reason, strikes: n, mode: 'strike' });
    }
    return finish({
      locked: false,
      reason: `记了一次异常退出（${n}/${cfg.strikeLimit}）`,
      strikes: n,
      mode: 'strike',
    });
  }
}


export function fingerprintState() {
  try {
    const fp = fingerprint();
    return {
      machineCode: fp.machineCode,
      display: fp.machineCodeDisplay,
      coreSource: fp.coreSource,
      hardAnchorCount: fp.hardAnchorCount,
      weak: fp.weak,
      anchors: Object.keys(fp.anchors),
    };
  } catch {
    return { machineCode: '', display: '', coreSource: 'none', hardAnchorCount: 0, weak: true, anchors: [] };
  }
}


export function guardStatus() {
  const cfg = config();
  const saved = openManifest();
  const clock = openClock();
  let plane = null;
  try { plane = planeMeta(); } catch { }
  return {
    locked: isLocked(),
    strikes: recentStrikes().length,
    strikeLimit: cfg.strikeLimit,
    strikeWindowMin: cfg.strikeWindowMin,
    punish: cfg.punish,
    quietMs: cfg.quietMs,
    quietSkewSec: cfg.quietSkewSec,
    configSource: configSource(),
    fingerprint: buildFingerprint(),
    clockToleranceSec: CLOCK_TOLERANCE_SEC,
    clock: clock.present && clock.body
      ? { last: Number(clock.body.last) || 0, at: Number(clock.body.at) || 0 }
      : null,
    manifest: saved.present && saved.body
      ? { files: Object.keys(saved.body.manifest?.files || {}).length, savedAt: saved.body.savedAt }
      : null,
    machine: fingerprintState(),
    plane,
    last: readJsonSafe(files.guardLast(), null),
  };
}
