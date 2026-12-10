import { antidebug } from "./antidebug.mjs";
import * as guard from "./guard.mjs";
import { CLOCK_TOLERANCE_SEC, PRODUCT } from "./config.mjs";
import { BUILTIN_MANIFEST } from "./attest.mjs";
import { IS_SEA, manifestRoot } from "./runtime.mjs";
import { appendAudit, stateDir } from "./state.mjs";
import { fingerprint } from "./fingerprint.mjs";
import {
  loadPlane,
  heartbeat,
  rebind,
  planeMeta,
  record as ledgerRecord,
  TAMPER_LOCK_THRESHOLD
} from "./ledger.mjs";
import { classifyIntegrity, describeReason, READ_ONLY_NOTE } from "./reasons.mjs";
function audit(action, result, detail) {
  try {
    appendAudit({ action, result, detail: String(detail || "").slice(0, 400) });
  } catch {
  }
}
function degrade(state, code, ctx = {}) {
  const r = describeReason(code, ctx);
  const full = `${r.detail} ${r.fix} ${READ_ONLY_NOTE}`.trim();
  state.readOnly = state.readOnly ? { reason: `${state.readOnly.reason}；${r.title}`, detail: `${state.readOnly.detail} ${full}` } : { reason: r.title, detail: full };
  state.findings.push({ code, level: "error", title: r.title, detail: r.detail, fix: r.fix });
  audit("launch.readonly", "degraded", `${code} ${r.detail}`);
}
export function evaluateGate(opts = {}) {
  const state = {
    allowed: true,
    abort: null,
    readOnly: null,
    findings: [],
    healed: null,
    clockReset: false,
    rebound: null,
    antidebug: null,
    fingerprint: null,
    plane: null
  };
  const strict = opts.strictAntidebug ?? IS_SEA;
  let ad = { hit: false, detail: "" };
  try {
    ad = antidebug({ strict });
  } catch {
  }
  state.antidebug = ad;
  if (ad.hit && strict) {
    state.allowed = false;
    state.abort = { reason: "检测到调试环境", detail: ad.detail };
    audit("launch.abort", "deny", `antidebug ${ad.detail}`);
    return state;
  }
  if (ad.hit) {
    state.findings.push({ code: "antidebug", level: "warn", title: "反调试命中（非严格模式）", detail: ad.detail, fix: "" });
  }
  if (opts.rebind) {
    let rb = { ok: false, error: "rebind 未执行" };
    try {
      rb = rebind({ reason: "cli" });
    } catch (err) {
      rb = { ok: false, error: String(err?.message || err) };
    }
    state.rebound = rb;
    if (rb.ok) {
      try {
        guard.unlock();
      } catch {
      }
      try {
        guard.clockGuard({ reset: true });
      } catch {
      }
      state.clockReset = true;
      state.findings.push({
        code: "rebind",
        level: "info",
        title: "已按 --rebind 重新绑定本机",
        detail: `本机码 ${rb.machineCode}，核心锚点 ${rb.coreSource}，硬锚点 ${rb.hardAnchorCount} 个`,
        fix: ""
      });
      audit("guard.rebind", "ok", `machineCode=${rb.machineCode} core=${rb.coreSource}`);
    } else {
      state.findings.push({ code: "rebind-failed", level: "error", title: "重绑失败", detail: rb.error || "", fix: "检查状态目录是否可写。" });
    }
  }
  let fp;
  try {
    fp = fingerprint();
  } catch {
    fp = null;
  }
  state.fingerprint = fp ? {
    machineCode: fp.machineCode,
    display: fp.machineCodeDisplay,
    coreSource: fp.coreSource,
    hardAnchorCount: fp.hardAnchorCount,
    weak: fp.weak,
    anchors: Object.keys(fp.anchors)
  } : null;
  let pl = { ok: true, state: "error", reason: "fingerprint-unavailable", drift: null, tamperCount: 0 };
  try {
    pl = loadPlane();
  } catch (err) {
    pl = { ok: false, state: "error", reason: String(err?.message || err), drift: null, tamperCount: 0 };
  }
  if (pl.state === "fresh") {
    try {
      heartbeat();
    } catch {
    }
  } else if (pl.state === "tampered") {
    const code = pl.reason === "ledger-broken" ? "integrity-ledger-broken" : "integrity-plane-tampered";
    degrade(state, code, {
      reason: pl.reason,
      head: (pl.ledger?.problems || []).slice(0, 3).map((p) => `第${p.line}行:${p.kind}`).join("，")
    });
    try {
      ledgerRecord("tamper", { state: pl.state, reason: pl.reason });
    } catch {
    }
  } else if (pl.state === "rolled-back") {
    degrade(state, "integrity-rolled-back", { reason: pl.reason });
    try {
      ledgerRecord("tamper", { state: pl.state, reason: pl.reason });
    } catch {
    }
  } else if (pl.state === "tamper-lock") {
    degrade(state, "integrity-tamper-lock", { count: pl.tamperCount, limit: TAMPER_LOCK_THRESHOLD });
  } else if (pl.state === "clean") {
    if (pl.drift && !pl.drift.ok && !pl.drift.skipped) {
      degrade(state, "integrity-anchor-drift", {
        head: pl.drift.changed.join("，"),
        score: pl.drift.score,
        threshold: pl.drift.threshold
      });
    } else if (pl.drift && pl.drift.skipped === "weak-binding") {
      state.findings.push({
        code: "integrity-fingerprint-weak",
        level: "warn",
        title: describeReason("integrity-fingerprint-weak").title,
        detail: describeReason("integrity-fingerprint-weak").detail,
        fix: describeReason("integrity-fingerprint-weak").fix
      });
    }
  } else {
    state.findings.push({ code: "plane-error", level: "warn", title: "状态平面读取异常", detail: pl.reason || "", fix: "用 --diagnose 导出报告后排查。" });
  }
  state.plane = pl;
  let locked = null;
  try {
    locked = guard.isLocked();
  } catch {
  }
  if (locked) {
    let heal = { healed: false, reason: "unknown" };
    try {
      heal = guard.selfHeal(BUILTIN_MANIFEST);
    } catch (err) {
      heal = { healed: false, reason: String(err?.message || err) };
    }
    if (heal.healed) {
      state.healed = heal;
      state.findings.push({
        code: "selfheal",
        level: "info",
        title: "旧版误锁已自动解开",
        detail: `原因为「${heal.lockReason || "未知"}」，构建指纹 ${heal.from || "none"} → ${heal.to}`,
        fix: ""
      });
      audit("guard.selfheal", "ok", `from=${heal.from || "none"} to=${heal.to} reason=${heal.lockReason}`);
    } else {
      state.allowed = false;
      state.abort = {
        reason: "程序处于锁定状态",
        detail: `${locked.reason || "未知"}（${locked.at ? new Date(locked.at * 1e3).toISOString() : "时间未知"}）${locked.tamperReason ? `；锁记录校验失败：${locked.tamperReason}` : ""}`
      };
      audit("launch.abort", "deny", `locked ${locked.reason || ""} ${locked.tamperReason || ""}`);
      return state;
    }
  }
  let clock = { ok: true, reset: false };
  try {
    clock = guard.clockGuard({ reset: Boolean(opts.resetClock) });
  } catch {
  }
  if (!clock.ok) {
    degrade(state, clock.reason, {
      lastIso: new Date((clock.last || 0) * 1e3).toISOString(),
      nowIso: new Date((clock.now || 0) * 1e3).toISOString(),
      skew: clock.skew,
      toleranceSec: CLOCK_TOLERANCE_SEC
    });
  } else if (clock.reset) {
    state.clockReset = true;
  }
  let manifestCheck = { ok: true, problems: [] };
  let tripwireCheck = { ok: true, problems: [] };
  try {
    manifestCheck = guard.verifyManifest(opts.builtin || BUILTIN_MANIFEST, { force: true });
    tripwireCheck = guard.verifyTripwires({ force: true });
  } catch (err) {
    state.findings.push({ code: "integrity-crash", level: "error", title: "完整性检查自身异常", detail: String(err?.message || err), fix: "" });
  }
  if (!manifestCheck.ok || !tripwireCheck.ok) {
    for (const { code, ctx } of classifyIntegrity(manifestCheck.problems, tripwireCheck.problems)) {
      degrade(state, code, ctx);
    }
  }
  return state;
}
export function diagnose() {
  const meta = (() => {
    try {
      return planeMeta();
    } catch {
      return null;
    }
  })();
  let status = null;
  try {
    status = guard.guardStatus();
  } catch {
  }
  const stripLock = (l) => l ? {
    locked: Boolean(l.locked),
    reason: String(l.reason || ""),
    at: Number(l.at) || 0,
    tampered: Boolean(l.tampered),
    tamperReason: String(l.tamperReason || "")
  } : null;
  return {
    product: PRODUCT,
    at: ( new Date()).toISOString(),
    runtime: IS_SEA ? "sea" : "source",
    manifestRoot: manifestRoot(),
    stateDir: stateDir(),
    machine: meta ? meta.machine : null,
    plane: meta ? {
      state: meta.state,
      reason: meta.reason,
      tamperCount: meta.tamperCount,
      tamperLimit: meta.tamperLimit,
      ledger: meta.ledger,
      bound: meta.plane,
      drift: meta.drift
    } : null,
    guard: status ? {
      locked: stripLock(status.locked),
      strikes: status.strikes,
      strikeLimit: status.strikeLimit,
      strikeWindowMin: status.strikeWindowMin,
      punish: status.punish,
      configSource: status.configSource,
      buildFingerprint: status.fingerprint,
      clockToleranceSec: status.clockToleranceSec,
      clock: status.clock,
      manifest: status.manifest,
      last: status.last
    } : null,
    integrity: (() => {
      try {
        return guard.integrityReport(BUILTIN_MANIFEST, { force: true });
      } catch {
        return null;
      }
    })()
  };
}
