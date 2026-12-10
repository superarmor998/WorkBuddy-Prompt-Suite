import fs from "node:fs";
import path from "node:path";
import { spawn, execFile } from "node:child_process";
import { pathToFileURL } from "node:url";
import { PRODUCT, APP_DIR_NAME, CLOCK_TOLERANCE_SEC } from "./config.mjs";
import {
  files,
  ensureStateDir,
  appendAudit,
  stateDir
} from "./state.mjs";
import { status as localStatus } from "./license-client.mjs";
import * as guard from "./guard.mjs";
import { createConsoleServer } from "./console-server.mjs";
import { antidebug } from "./antidebug.mjs";
import { READ_ONLY_NOTE, classifyIntegrity, describeReason } from "./reasons.mjs";
import { IS_SEA } from "./runtime.mjs";
import { BUILTIN_MANIFEST } from "./attest.mjs";
import { startTray } from "../shared/tray.mjs";
import { sessionConsentedNow } from "./terms-gate.mjs";
import { runDoctor } from "./business/doctor.mjs";
function logLine(msg) {
  const line = `[${( new Date()).toISOString()}] ${msg}`;
  try {
    ensureStateDir();
    fs.appendFileSync(files.launchLog(), `${line}
`, "utf8");
    const st = fs.statSync(files.launchLog());
    if (st.size > 512 * 1024) {
      const tail = fs.readFileSync(files.launchLog(), "utf8").split("\n").slice(-500).join("\n");
      fs.writeFileSync(files.launchLog(), `${tail}
`, "utf8");
    }
  } catch {
  }
  process.stdout.write(`${line}
`);
}
function die(reason, detail = "") {
  logLine(`启动中止：${reason}${detail ? ` — ${detail}` : ""}`);
  appendAudit({ action: "launch.abort", result: "deny", detail: `${reason} ${detail}` });
  return { ok: false, reason, detail };
}
function openBrowser(url) {
  try {
    if (process.platform === "win32") {
      const child = spawn("rundll32.exe", ["url.dll,FileProtocolHandler", url], {
        detached: true,
        stdio: "ignore",
        windowsHide: true
      });
      child.unref();
    } else {
      execFile(process.platform === "darwin" ? "open" : "xdg-open", [url], { windowsHide: true }, () => {
      });
    }
  } catch (err) {
    logLine(`自动打开浏览器失败，请手动打开控制台链接：${err.message}`);
  }
}
export async function bootstrap(opts = {}) {
  ensureStateDir();
  logLine(`启动 product=${PRODUCT} home=${stateDir()}`);
  const strict = opts.strictAntidebug ?? IS_SEA;
  const ad = antidebug({ strict });
  if (ad.hit) {
    if (strict) return die("检测到调试环境", ad.detail);
    logLine(`反调试命中但非严格模式，继续：${ad.detail}`);
  }
  let readOnly = null;
  const locked = guard.isLocked();
  if (locked) {
    const heal = guard.selfHeal(BUILTIN_MANIFEST);
    if (heal.healed) {
      logLine(`误锁自愈：旧版锁定已自动解开（原因为「${heal.lockReason || "未知"}」）`);
      appendAudit({
        action: "guard.selfheal",
        result: "ok",
        detail: `from=${heal.from || "none"} to=${heal.to} reason=${heal.lockReason}`
      });
    } else {
      return die("程序处于锁定状态", `${locked.reason || "未知"}（${new Date(locked.at * 1e3).toISOString()}）`);
    }
  }
  const clock = guard.clockGuard({ reset: Boolean(opts.resetClock) });
  if (!clock.ok) {
    const r = describeReason(clock.reason, {
      lastIso: new Date(clock.last * 1e3).toISOString(),
      nowIso: new Date(clock.now * 1e3).toISOString(),
      skew: clock.skew,
      toleranceSec: CLOCK_TOLERANCE_SEC
    });
    readOnly = { reason: r.title, detail: `${r.detail} ${r.fix} ${READ_ONLY_NOTE}`.trim() };
    logLine(`进入只读降级：${r.title} — ${r.detail}`);
    appendAudit({ action: "launch.readonly", result: "degraded", detail: `${clock.reason} ${r.detail}` });
  } else if (clock.reset) {
    logLine("时钟记录已按 --reset-clock 复位");
  }
  const manifestCheck = guard.verifyManifest(BUILTIN_MANIFEST, { force: true });
  const tripwireCheck = guard.verifyTripwires({ force: true });
  if (!manifestCheck.ok || !tripwireCheck.ok) {
    const codes = classifyIntegrity(manifestCheck.problems, tripwireCheck.problems);
    for (const { code, ctx } of codes) {
      const r = describeReason(code, ctx);
      const full = `${r.detail} ${r.fix} ${READ_ONLY_NOTE}`.trim();
      readOnly = readOnly ? { reason: `${readOnly.reason}；${r.title}`, detail: `${readOnly.detail} ${full}` } : { reason: r.title, detail: full };
      logLine(`进入只读降级：${r.title} — ${r.detail}`);
      appendAudit({ action: "launch.readonly", result: "degraded", detail: `${code} ${r.detail}` });
    }
  }
  const consoleSrv = createConsoleServer({ port: opts.port || void 0, readOnly });
  let url;
  try {
    url = await consoleSrv.listen();
  } catch (err) {
    if (err.code === "EADDRINUSE") {
      return die("控制台端口已被占用", `端口 ${err.port || consoleSrv.port} 不属于本程序，请用 --port 指定其他端口`);
    }
    return die("控制台启动失败", err.message);
  }
  try {
    fs.writeFileSync(files.consoleToken(), consoleSrv.token, { encoding: "utf8", mode: 384 });
    fs.chmodSync(files.consoleToken(), 384);
  } catch {
  }
  const base = url;
  const consoleUrl = `${base}/?token=${consoleSrv.token}`;
  const home = sessionConsentedNow() ? consoleUrl : `${base}/terms`;
  try {
    fs.writeFileSync(path.join(stateDir(), "console-url.txt"), consoleUrl, "utf8");
  } catch {
  }
  logLine(`控制台 ${url}`);
  if (opts.openBrowser !== false) openBrowser(home);
  if (!readOnly) {
    const wdArgs = IS_SEA ? ["--watchdog", "--parent", String(process.pid)] : [path.join(process.cwd(), "client", "watchdog-entry.mjs"), "--parent", String(process.pid)];
    const wd = spawn(process.execPath, wdArgs, {
      detached: true,
      stdio: "ignore",
      windowsHide: true,
      cwd: IS_SEA ? path.dirname(process.execPath) : process.cwd()
    });
    wd.unref();
    logLine(`watchdog 已启动 pid=${wd.pid} mode=${IS_SEA ? "sea" : "source"}`);
  } else {
    logLine("只读降级：守卫巡检未启动");
  }
  if (IS_SEA && opts.openBrowser !== false) {
    startTray({
      exePath: process.execPath,
      baseUrl: base,
      url: consoleUrl,
      token: consoleSrv.token,
      title: "WorkBuddy Prompt Suite · 运行中",
      openLabel: "打开控制台",
      logPath: files.launchLog(),
      exitPath: "/api/tray/exit"
    });
    logLine("托盘已启动");
  }
  let closing = false;
  async function shutdown(code = 0) {
    if (closing) return;
    closing = true;
    guard.markClean();
    try {
      await consoleSrv.close();
    } catch {
    }
    logLine(`退出 code=${code}`);
    process.exit(code);
  }
  consoleSrv.onExit = () => {
    shutdown(0);
  };
  process.on("SIGINT", () => shutdown(0));
  process.on("SIGTERM", () => shutdown(0));
  process.on("SIGHUP", () => shutdown(0));
  return {
    ok: true,
    url,
    consoleUrl,
    consoleHome: home,
    token: consoleSrv.token,
    readOnly,
    shutdown
  };
}
const isEntry = IS_SEA || globalThis.__SAW_ENTRY__ === true || process.argv[1] && /(main|bundle)\.(mjs|cjs|js)$/.test(process.argv[1]);
if (isEntry) {
  const argv = process.argv.slice(2);
  if (argv.includes("--watchdog")) {
    guard.runWatchdog(argv).then((code) => process.exit(code)).catch((err) => {
      process.stderr.write(`[watchdog] 崩溃：${err?.stack || err}
`);
      process.exit(3);
    });
  } else if (argv[0] === "--tool") {
    const script = argv[1];
    const valid = script && /^(?:sync-armor|preset-profile|test-armor)\.mjs$/.test(path.basename(script)) && path.resolve(path.dirname(script)) === path.resolve(stateDir(), "tools");
    if (!valid) {
      console.error("只允许执行本程序 tools 目录中的受支持脚本");
      process.exit(2);
    }
    process.argv = [process.execPath, script, ...argv.slice(2)];
    import(pathToFileURL(script).href).catch((err) => {
      console.error(`工具执行失败：${err.stack || err.message}`);
      process.exit(1);
    });
  } else if (argv.includes("--status")) {
    const st = localStatus();
    const g = guard.guardStatus();
    console.log(JSON.stringify({
      product: PRODUCT,
      stateDir: stateDir(),
      status: st,
      guard: {
        locked: Boolean(g.locked),
        strikes: g.strikes,
        strikeLimit: g.strikeLimit,
        punish: g.punish,
        quietMs: g.quietMs,
        configSource: g.configSource,
        fingerprint: g.fingerprint,
        last: g.last
      }
    }, null, 2));
    process.exit(0);
  } else if (argv.includes("--doctor")) {
    runDoctor().then((report) => {
      console.log(JSON.stringify(report, null, 2));
      process.exit(report.ok ? 0 : 2);
    }).catch((err) => {
      console.error(`诊断失败：${err?.message || err}`);
      process.exit(3);
    });
  } else {
    const bootstrapOptions = {};
    const portIndex = argv.indexOf("--port");
    if (portIndex >= 0) bootstrapOptions.port = Number(argv[portIndex + 1]);
    if (argv.includes("--no-browser")) bootstrapOptions.openBrowser = false;
    if (argv.includes("--strict")) bootstrapOptions.strictAntidebug = true;
    if (argv.includes("--reset-clock")) bootstrapOptions.resetClock = true;
    bootstrap(bootstrapOptions).then((r) => {
      if (!r.ok) {
        console.error(`
启动中止：${r.reason}`);
        if (r.detail) console.error(`原因：${r.detail}`);
        console.error("\n处置：");
        console.error("  - 锁定问题：确认没有杀毒软件隔离过文件");
        console.error("  - 完整性：重新安装本程序");
        console.error("  - 时间：把系统时间校准后加 --reset-clock 重启一次");
        process.exit(1);
      }
      console.log(`
Web 控制台已就绪 ${r.url}`);
      console.log(`浏览器链接: ${r.consoleUrl}`);
      console.log("浏览器未自动打开时，复制上面的完整链接。");
      if (r.readOnly) {
        console.log(`
⚠ 只读降级：${r.readOnly.reason}`);
        console.log(`  ${r.readOnly.detail}`);
      }
    });
  }
}
