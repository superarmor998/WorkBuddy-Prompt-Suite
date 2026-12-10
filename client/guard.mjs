import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  canonicalJson,
  readJsonSafe,
  writeJsonAtomic,
  nowSec,
  sha256Hex,
  sha256File
} from "../shared/crypto.mjs";
import { files, stateDir, GUARD_SALT } from "./state.mjs";
import { CLOCK_TOLERANCE_SEC } from "./config.mjs";
import { IS_SEA, manifestRoot } from "./runtime.mjs";
import { BUILTIN_MANIFEST } from "./attest.mjs";
const ROOT = manifestRoot();
const DEFAULTS = {
  strikeLimit: 3,
  strikeWindowMin: 15,
  punish: "lock",
  fileCheckSec: 30,
  parentPollMs: 4e3,
  longRunSec: 300,
  quietMs: 15e3,
  quietSkewSec: 120
};
const BOUNDS = {
  strikeLimit: [1, 10],
  strikeWindowMin: [5, 1440],
  fileCheckSec: [10, 300],
  parentPollMs: [1e3, 6e4],
  longRunSec: [60, 86400],
  quietMs: [0, 12e4],
  quietSkewSec: [0, 3600]
};
function hmac(obj) {
  return crypto.createHmac("sha256", GUARD_SALT).update(canonicalJson(obj)).digest("hex");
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
    if (base[key] !== void 0) c[key] = clampField(key, base[key], DEFAULTS[key]);
  }
  c.punish = base.punish === "destroy" ? "destroy" : "lock";
  return c;
}
function plainOf(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const body = raw.cfg && typeof raw.cfg === "object" && !Array.isArray(raw.cfg) ? raw.cfg : raw;
  return body;
}
function plainConfigPaths() {
  return [
    path.join(ROOT, "guard.config.json"),
    path.join(stateDir(), "guard.config.json")
  ];
}
export function config() {
  const raw = readJsonSafe(files.guardConfig(), null);
  if (raw && raw.alg === "hmac-sha256" && typeof raw.sig === "string" && raw.cfg && raw.sig === hmac(raw.cfg)) {
    return normalize(raw.cfg);
  }
  let merged = {};
  for (const file of plainConfigPaths()) {
    const body = plainOf(readJsonSafe(file, null));
    if (body) merged = { ...merged, ...body };
  }
  return normalize(merged);
}
export function configSource() {
  const raw = readJsonSafe(files.guardConfig(), null);
  if (raw && raw.alg === "hmac-sha256" && typeof raw.sig === "string" && raw.cfg && raw.sig === hmac(raw.cfg)) return "signed";
  for (const file of plainConfigPaths()) {
    if (readJsonSafe(file, null)) return file;
  }
  return "default";
}
export function buildFingerprint() {
  return sha256Hex(Buffer.from(canonicalJson({
    product: "workbuddy-prompt-suite",
    manifest: BUILTIN_MANIFEST
  }), "utf8"));
}
const SKIP =  new Set(["version.json"]);
export const SOURCE_TRIPWIRES = Object.freeze([
  { file: "client/guard.mjs", markers: ["verifyManifest(", "hmac(", "addStrike(", "punish(", "punish: 'lock'", "strikeLimit: 3"] },
  { file: "client/antidebug.mjs", markers: ["antidebug(", "inspectorAttached(", "parentName("] },
  { file: "client/attest.mjs", markers: ["BUILTIN_MANIFEST", '"client/guard.mjs"', '"shared/crypto.mjs"'] },
  { file: "client/runtime.mjs", markers: ["IS_SEA", "manifestRoot("] },
  { file: "client/main.mjs", markers: ["./guard.mjs", "./antidebug.mjs", "verifyManifest("] },
  { file: "client/config.mjs", markers: ["CLOCK_TOLERANCE_SEC = 300"] },
  { file: "client/business/injector.mjs", markers: ["CANARY", "atomicWrite(", "resolveFile("] },
  { file: "client/console-server.mjs", markers: ["tokenMatches(", "sameOrigin(", "rateLimit("] }
]);
export const MANIFEST_MEMO_MS = 5e3;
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
    let got = "";
    try {
      got = sha256File(path.join(ROOT, name));
    } catch (err) {
      problems.push({
        name,
        kind: err?.code === "ENOENT" ? "missing" : "unreadable",
        code: err?.code || ""
      });
      continue;
    }
    if (got !== want) problems.push({ name, kind: "modified", want, got });
  }
  const saved = readJsonSafe(files.guardManifest(), null);
  if (saved?.manifest?.files) {
    if (saved.alg !== "hmac-sha256" || typeof saved.sig !== "string" || saved.sig !== hmac(saved.manifest)) {
      problems.push({ name: "guard.manifest.json", kind: "bad-signature" });
    }
  }
  const result = { ok: problems.length === 0, problems, signed: true };
  manifestMemo = { at: Date.now(), builtin, result };
  return result;
}
export function verifyTripwires(opts = {}) {
  if (IS_SEA) return { ok: true, problems: [], skipped: "sea" };
  if (!opts.force && memoHit(tripwireMemo, SOURCE_TRIPWIRES)) return tripwireMemo.result;
  const problems = [];
  for (const item of SOURCE_TRIPWIRES) {
    let text = "";
    try {
      text = fs.readFileSync(path.join(ROOT, item.file), "utf8");
    } catch (err) {
      problems.push({ name: item.file, kind: "tripwire-unreadable", code: err?.code || "" });
      continue;
    }
    const missing = item.markers.filter((marker) => !text.includes(marker));
    if (missing.length) problems.push({ name: item.file, kind: "tripwire", missing });
  }
  const result = { ok: problems.length === 0, problems, skipped: "" };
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
    at: ( new Date()).toISOString()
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
    } catch {
    }
  }
  if (!newest) return { quiet: false, skewMs: 0, ageMs: 0, waitMs: 0, clockSkew: false };
  const now = Date.now();
  const skewMs = newest - now;
  if (skewMs > quietSkewSec * 1e3) {
    return { quiet: false, skewMs, ageMs: 0, waitMs: 0, clockSkew: true };
  }
  const ageMs = now - newest;
  if (ageMs < quietMs) {
    return { quiet: true, skewMs, ageMs, waitMs: Math.max(0, quietMs - ageMs), clockSkew: false };
  }
  return { quiet: false, skewMs, ageMs, waitMs: 0, clockSkew: false };
}
export function saveManifest(manifest) {
  writeJsonAtomic(files.guardManifest(), {
    product: "workbuddy-prompt-suite",
    manifest,
    sig: hmac(manifest),
    alg: "hmac-sha256",
    savedAt: nowSec()
  });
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
  return hmac(obj);
}
export function lockState() {
  const raw = readJsonSafe(files.locked(), null);
  if (!raw) return null;
  const { sig, ...rest } = raw;
  return { ...rest, tampered: sig !== lockSig(rest) };
}
export function isLocked() {
  const st = lockState();
  if (!st) return null;
  if (st.tampered || !st.locked) return st.tampered ? { ...st, locked: true } : null;
  return st;
}
export function lock(reason, extra = {}) {
  const body = {
    locked: true,
    at: nowSec(),
    reason,
    fingerprint: buildFingerprint(),
    ...extra
  };
  writeJsonAtomic(files.locked(), { ...body, sig: lockSig(body) });
  return body;
}
export function unlock() {
  try {
    fs.rmSync(files.locked(), { force: true });
  } catch {
  }
  clearStrikes();
}
export function selfHeal(builtin = BUILTIN_MANIFEST) {
  const st = lockState();
  if (!st || !st.locked) return { healed: false, reason: "not-locked" };
  if (st.tampered) return { healed: false, reason: "lock-tampered" };
  const cur = buildFingerprint();
  if (st.fingerprint && st.fingerprint === cur) {
    return { healed: false, reason: "same-build", fingerprint: cur };
  }
  const check = verifyManifest(builtin, { force: true });
  if (!check.ok) {
    return { healed: false, reason: "manifest-mismatch", problems: check.problems.slice(0, 8) };
  }
  const trip = verifyTripwires({ force: true });
  if (!trip.ok) {
    return { healed: false, reason: "tripwire-tripped", problems: trip.problems.slice(0, 8) };
  }
  unlock();
  return {
    healed: true,
    from: st.fingerprint || null,
    to: cur,
    lockReason: st.reason || "",
    lockAt: st.at || 0
  };
}
function destroyState() {
  const saved = readJsonSafe(files.guardManifest(), null);
  const names = Object.keys(saved?.manifest?.files || {});
  let removed = 0;
  for (const name of names) {
    if (/\.(mjs|js|html|css)$/.test(name)) {
      try {
        fs.rmSync(path.join(stateDir(), name), { force: true });
        removed += 1;
      } catch {
      }
    }
  }
  return removed;
}
export function punish(reason, extra = {}) {
  const { punish: mode } = config();
  const body = lock(reason, extra);
  if (mode === "destroy") {
    body.removed = destroyState();
    writeJsonAtomic(files.locked(), { ...body, sig: lockSig(body) });
  }
  return body;
}
export function clockGuard(opts = {}) {
  const tolerance = Number(opts.toleranceSec) > 0 ? Number(opts.toleranceSec) : CLOCK_TOLERANCE_SEC;
  const now = nowSec();
  const raw = readJsonSafe(files.clock(), null);
  if (opts.reset) {
    const body2 = { last: now, at: now, reset: true };
    writeJsonAtomic(files.clock(), { ...body2, sig: hmac(body2) });
    return { ok: true, reset: true, skew: 0, last: now, now };
  }
  if (raw) {
    const { sig, ...rest } = raw;
    if (typeof sig !== "string" || sig !== hmac(rest)) {
      return { ok: false, reason: "clock-record-tampered", skew: 0, last: Number(rest.last) || 0, now };
    }
    const last = Number(rest.last) || 0;
    const skew = last - now;
    if (skew > tolerance) {
      return { ok: false, reason: "clock-rollback", skew, last, now };
    }
  }
  const body = { last: Math.max(now, Number(raw?.last) || 0), at: now };
  try {
    writeJsonAtomic(files.clock(), { ...body, sig: hmac(body) });
  } catch {
  }
  return { ok: true, skew: 0, last: body.last, now };
}
export function inspectClock() {
  const now = nowSec();
  const raw = readJsonSafe(files.clock(), null);
  if (!raw) return { present: false, ok: true, reason: "no-record", skew: 0, last: 0, now };
  const { sig, ...rest } = raw;
  if (typeof sig !== "string" || sig !== hmac(rest)) {
    return { present: true, ok: false, reason: "clock-record-tampered", skew: 0, last: Number(rest.last) || 0, now };
  }
  const last = Number(rest.last) || 0;
  const skew = last - now;
  if (skew > CLOCK_TOLERANCE_SEC) {
    return { present: true, ok: false, reason: "clock-rollback", skew, last, now };
  }
  return { present: true, ok: true, reason: "", skew, last, now };
}
export function markClean(pid = process.pid) {
  try {
    writeJsonAtomic(files.cleanExit(), { pid, at: nowSec() });
  } catch {
  }
}
function consumeClean() {
  const raw = readJsonSafe(files.cleanExit(), null);
  try {
    fs.rmSync(files.cleanExit(), { force: true });
  } catch {
  }
  if (!raw?.at) return false;
  return nowSec() - raw.at <= 90;
}
function alive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return e.code === "EPERM";
  }
}
export async function runWatchdog(argv = process.argv.slice(2)) {
  const argOf = (name, dflt = "") => {
    const i = argv.indexOf(`--${name}`);
    return i > -1 && argv[i + 1] ? argv[i + 1] : dflt;
  };
  const parentPid = Number(argOf("parent", "0"));
  const cfg = config();
  const startedAt = nowSec();
  let lastFileCheck = 0;
  const tailLaunchLog = () => {
    try {
      const t = fs.readFileSync(files.launchLog(), "utf8");
      return t.trim().split("\n").filter(Boolean).slice(-4).map((l) => l.replace(/\s+/g, " ").trim().slice(0, 160)).join(" ⏎ ");
    } catch {
      return "";
    }
  };
  const finish = (info) => {
    const tail = info.mode === "strike" || info.locked ? tailLaunchLog() : "";
    writeJsonAtomic(files.guardLast(), { at: nowSec(), ...info, tail });
    process.stdout.write(
      `[watchdog ${( new Date()).toISOString()}] ${info.mode} locked=${Boolean(info.locked)} ${info.reason || ""}${tail ? ` ｜ 控制台最后几行：${tail}` : ""}
`
    );
    return info.locked ? 2 : 0;
  };
  process.stdout.write(
    `[watchdog ${( new Date()).toISOString()}] start parent=${parentPid} home=${stateDir()} cfg=${JSON.stringify(cfg)}
`
  );
  for (; ; ) {
    await new Promise((r) => setTimeout(r, cfg.parentPollMs));
    if (Date.now() / 1e3 - lastFileCheck >= cfg.fileCheckSec) {
      let updating = false;
      try {
        updating = fs.existsSync(path.join(stateDir(), ".updating"));
      } catch {
      }
      let deferMs = 0;
      let skipIntegrity = false;
      if (!updating) {
        const q = quietState(BUILTIN_MANIFEST);
        if (q.quiet) {
          deferMs = Math.max(1e3, q.waitMs);
          process.stdout.write(
            `[watchdog ${( new Date()).toISOString()}] 守卫：目录刚被写过（${Math.round(q.ageMs / 1e3)} 秒前），${Math.round(deferMs / 1e3)} 秒后重试
`
          );
        } else if (q.clockSkew) {
          process.stdout.write(
            `[watchdog ${( new Date()).toISOString()}] 守卫：文件时间戳比现在快 ${Math.round(q.skewMs / 1e3)} 秒，判为时钟偏差，忽略本次安静期检查
`
          );
        }
      }
      if (deferMs > 0) {
        await new Promise((r) => setTimeout(r, deferMs));
        const again = quietState(BUILTIN_MANIFEST);
        if (again.quiet) {
          skipIntegrity = true;
          process.stdout.write(
            `[watchdog ${( new Date()).toISOString()}] 守卫：目录仍在写入，本轮跳过完整性检查
`
          );
        }
      }
      lastFileCheck = Date.now() / 1e3;
      if (!updating && !skipIntegrity) {
        const check = verifyManifest(BUILTIN_MANIFEST, { force: true });
        const trip = verifyTripwires({ force: true });
        if (!check.ok || !trip.ok) {
          const problems = [...check.problems, ...trip.problems];
          const locked = punish("运行中文件被改动", { problems: problems.slice(0, 8) });
          return finish({
            locked: true,
            reason: locked.reason,
            problems,
            mode: "tamper"
          });
        }
      }
      const clock = clockGuard();
      if (!clock.ok) {
        return finish({
          locked: false,
          reason: "系统时间被调回去了",
          mode: "clock",
          skew: clock.skew,
          last: clock.last,
          now: clock.now
        });
      }
    }
    if (parentPid && alive(parentPid)) continue;
    if (consumeClean()) {
      return finish({ locked: false, reason: "正常退出", mode: "clean" });
    }
    const lived = nowSec() - startedAt;
    if (lived >= (cfg.longRunSec || 300)) {
      return finish({
        locked: false,
        reason: `运行 ${Math.round(lived / 60)} 分钟后退出`,
        mode: "ended",
        lived
      });
    }
    const n = addStrike("进程非正常结束");
    if (n >= cfg.strikeLimit) {
      const locked = punish(`连续 ${n} 次非正常退出`, { strikes: n });
      return finish({ locked: true, reason: locked.reason, strikes: n, mode: "strike" });
    }
    return finish({
      locked: false,
      reason: `记了一次异常退出（${n}/${cfg.strikeLimit}）`,
      strikes: n,
      mode: "strike"
    });
  }
}
export function guardStatus() {
  const cfg = config();
  const saved = readJsonSafe(files.guardManifest(), null);
  const clock = readJsonSafe(files.clock(), null);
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
    clock: clock ? { last: Number(clock.last) || 0, at: Number(clock.at) || 0 } : null,
    manifest: saved ? { files: Object.keys(saved.manifest?.files || {}).length, savedAt: saved.savedAt } : null,
    last: readJsonSafe(files.guardLast(), null)
  };
}
