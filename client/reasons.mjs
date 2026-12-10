export const REASON_TEXT = Object.freeze({
  "clock-record-tampered": {
    title: "时钟记录校验不过",
    detail: () => "clock.json 的签名对不上：记录被改过，或来自 schema 不同的旧版本。",
    fix: "确认系统时间正确后用 --reset-clock 复位一次。"
  },
  "clock-rollback": {
    title: "系统时间被调回去了",
    detail: (ctx = {}) => `上次记录 ${ctx.lastIso || "未知"}，当前 ${ctx.nowIso || "未知"}，回拨 ${ctx.skew ?? 0} 秒（容差 ${ctx.toleranceSec ?? 0} 秒）。`,
    fix: "校准系统时间后用 --reset-clock 复位一次。"
  },
  "integrity-manifest": {
    title: "程序文件完整性校验失败",
    detail: (ctx = {}) => `${ctx.count ?? 0} 项异常：${ctx.head || "无明细"}。`,
    fix: "重新安装本程序，或确认没有杀毒软件隔离过文件。"
  },
  "integrity-tripwire": {
    title: "源码关键锚点缺失",
    detail: (ctx = {}) => `${ctx.count ?? 0} 处关键调用或安全常量被移除/改写：${ctx.head || "无明细"}。`,
    fix: "重新安装本程序；若你确实调了安全常量，需同步更新 guard.mjs 的 SOURCE_TRIPWIRES。"
  },
  "integrity-unreadable": {
    title: "程序文件读不出来",
    detail: (ctx = {}) => `${ctx.count ?? 0} 个文件无法读取：${ctx.head || "无明细"}。`,
    fix: "检查目录权限与杀毒软件占用后重试。"
  }
});
export const READ_ONLY_NOTE = "控制台已降级为只读：可查看状态与诊断，不能执行写入操作。";
export function reasonTitle(code) {
  return REASON_TEXT[code]?.title || String(code || "未知原因");
}
export function reasonDetail(code, ctx = {}) {
  const item = REASON_TEXT[code];
  if (!item) return "";
  try {
    return String(item.detail(ctx) || "");
  } catch {
    return "";
  }
}
export function reasonFix(code) {
  return REASON_TEXT[code]?.fix || "";
}
export function describeReason(code, ctx = {}) {
  const item = REASON_TEXT[code];
  if (!item) return { code, title: reasonTitle(code), detail: "", fix: "", text: reasonTitle(code) };
  const detail = reasonDetail(code, ctx);
  const fix = item.fix;
  return {
    code,
    title: item.title,
    detail,
    fix,
    text: `${item.title}：${detail}${fix ? ` ${fix}` : ""}`.trim()
  };
}
export function classifyIntegrity(manifestProblems = [], tripwireProblems = []) {
  const manifest = Array.isArray(manifestProblems) ? manifestProblems : [];
  const trip = Array.isArray(tripwireProblems) ? tripwireProblems : [];
  const head = (list, n = 5) => list.slice(0, n).map((p) => p.missing?.length ? `${p.name}:${p.kind}(${p.missing.join("+")})` : `${p.name}:${p.kind}`).join("，");
  const codes = [];
  if (trip.length) codes.push({ code: "integrity-tripwire", ctx: { count: trip.length, head: head(trip) } });
  const unreadable = manifest.filter((p) => p.kind === "unreadable");
  if (unreadable.length) {
    codes.push({ code: "integrity-unreadable", ctx: { count: unreadable.length, head: head(unreadable) } });
  }
  const hashed = manifest.filter((p) => p.kind !== "unreadable");
  if (hashed.length) codes.push({ code: "integrity-manifest", ctx: { count: hashed.length, head: head(hashed) } });
  return codes;
}
