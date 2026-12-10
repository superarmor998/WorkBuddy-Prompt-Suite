import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  canonicalJson,
  readJsonSafe,
  writeJsonAtomic,
  nowSec,
  sha256Hex
} from "../shared/crypto.mjs";
import { files, stateDir, GUARD_SALT } from "./state.mjs";
import { IS_SEA, manifestRoot } from "./runtime.mjs";
import { BUILTIN_MANIFEST } from "./attest.mjs";
const ROOT = manifestRoot();
const DEFAULTS = {
  strikeLimit: 3,
  strikeWindowMin: 15,
  punish: "lock",
  fileCheckSec: 30,
  parentPollMs: 4e3,
  longRunSec: 300
};
function hmac(obj) {
  return crypto.createHmac("sha256", GUARD_SALT).update(canonicalJson(obj)).digest("hex");
}
function config() {
  const raw = readJsonSafe(files.guardConfig(), null);
  if (!raw || raw.alg !== "hmac-sha256" || typeof raw.sig !== "string" || !raw.cfg) {
    return { ...DEFAULTS };
  }
  if (raw.sig !== hmac(raw.cfg)) return { ...DEFAULTS };
  const c = { ...DEFAULTS, ...raw.cfg };
  c.strikeLimit = Math.min(Math.max(Number(c.strikeLimit) || DEFAULTS.strikeLimit, 1), 10);
  c.strikeWindowMin = Math.min(Math.max(Number(c.strikeWindowMin) || DEFAULTS.strikeWindowMin, 5), 1440);
  c.fileCheckSec = Math.min(Math.max(Number(c.fileCheckSec) || DEFAULTS.fileCheckSec, 10), 300);
  c.parentPollMs = Math.min(Math.max(Number(c.parentPollMs) || DEFAULTS.parentPollMs, 1e3), 6e4);
  c.longRunSec = Math.min(Math.max(Number(c.longRunSec) || DEFAULTS.longRunSec, 60), 86400);
  c.punish = c.punish === "destroy" ? "destroy" : "lock";
  return c;
}
const SKIP = new Set(["version.json"]);
function verifyManifest(builtin = {}) {
  const problems = [];
  for (const [name, want] of Object.entries(builtin || {})) {
    if (SKIP.has(name)) continue;
    if (IS_SEA && !/\.(md|txt)$/i.test(name)) continue;
    const p = path.join(ROOT, name);
    if (!fs.existsSync(p)) {
      problems.push({ name, kind: "missing" });
      continue;
    }
    const got = sha256Hex(fs.readFileSync(p));
    if (got !== want) problems.push({ name, kind: "modified", want, got });
  }
  const saved = readJsonSafe(files.guardManifest(), null);
  if (saved?.manifest?.files) {
    if (saved.alg !== "hmac-sha256" || typeof saved.sig !== "string" || saved.sig !== hmac(saved.manifest)) {
      problems.push({ name: "guard.manifest.json", kind: "bad-signature" });
    }
  }
  return { ok: problems.length === 0, problems, signed: true };
}
function saveManifest(manifest) {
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
function strikes() {
  return recentStrikes();
}
function addStrike(reason) {
  const list = [...recentStrikes(), nowSec()];
  writeJsonAtomic(files.guardStrikes(), { list, reason, at: nowSec() });
  return list.length;
}
function clearStrikes() {
  writeJsonAtomic(files.guardStrikes(), { list: [], at: nowSec() });
}
function lockSig(obj) {
  return hmac(obj);
}
function lockState() {
  const raw = readJsonSafe(files.locked(), null);
  if (!raw) return null;
  const { sig, ...rest } = raw;
  return { ...rest, tampered: sig !== lockSig(rest) };
}
function isLocked() {
  const st = lockState();
  if (!st) return null;
  if (st.tampered || !st.locked) return st.tampered ? { ...st, locked: true } : null;
  return st;
}
function lock(reason, extra = {}) {
  const body = { locked: true, at: nowSec(), reason, ...extra };
  writeJsonAtomic(files.locked(), { ...body, sig: lockSig(body) });
  return body;
}
function unlock() {
  try {
    fs.rmSync(files.locked(), { force: true });
  } catch {
  }
  clearStrikes();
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
function punish(reason, extra = {}) {
  const { punish: mode } = config();
  const body = lock(reason, extra);
  if (mode === "destroy") {
    body.removed = destroyState();
    writeJsonAtomic(files.locked(), { ...body, sig: lockSig(body) });
  }
  return body;
}
function markClean(pid = process.pid) {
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
async function runWatchdog(argv = process.argv.slice(2)) {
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
      `[watchdog ${(new Date()).toISOString()}] ${info.mode} locked=${Boolean(info.locked)} ${info.reason || ""}${tail ? ` ｜ 控制台最后几行：${tail}` : ""}
`
    );
    return info.locked ? 2 : 0;
  };
  process.stdout.write(
    `[watchdog ${(new Date()).toISOString()}] start parent=${parentPid} home=${stateDir()} cfg=${JSON.stringify(cfg)}
`
  );
  for (; ; ) {
    await new Promise((r) => setTimeout(r, cfg.parentPollMs));
    if (Date.now() / 1e3 - lastFileCheck >= cfg.fileCheckSec) {
      lastFileCheck = Date.now() / 1e3;
      let updating = false;
      try {
        updating = fs.existsSync(path.join(stateDir(), ".updating"));
      } catch {
      }
      if (!updating) {
        const check = verifyManifest(BUILTIN_MANIFEST);
        if (!check.ok) {
          const locked = punish("运行中文件被改动", { problems: check.problems.slice(0, 8) });
          return finish({
            locked: true,
            reason: locked.reason,
            problems: check.problems,
            mode: "tamper"
          });
        }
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
function guardStatus() {
  const cfg = config();
  const saved = readJsonSafe(files.guardManifest(), null);
  return {
    locked: isLocked(),
    strikes: recentStrikes().length,
    strikeLimit: cfg.strikeLimit,
    strikeWindowMin: cfg.strikeWindowMin,
    punish: cfg.punish,
    manifest: saved ? { files: Object.keys(saved.manifest?.files || {}).length, savedAt: saved.savedAt } : null,
    last: readJsonSafe(files.guardLast(), null)
  };
}
export {
  addStrike,
  clearStrikes,
  config,
  guardStatus,
  isLocked,
  lock,
  lockSig,
  lockState,
  markClean,
  punish,
  runWatchdog,
  saveManifest,
  strikes,
  unlock,
  verifyManifest
};
