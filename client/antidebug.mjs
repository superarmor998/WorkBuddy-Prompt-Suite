import { execFileSync } from "node:child_process";
const TOOLS = [
  "x64dbg",
  "x32dbg",
  "ida",
  "ida64",
  "idaq",
  "ollydbg",
  "windbg",
  "cdb",
  "processhacker",
  "procmon",
  "procexp",
  "systeminformer",
  "apimonitor",
  "frida",
  "ghidra",
  "dnspy",
  "ilspy",
  "httpdebugger",
  "charles",
  "burpsuite",
  "cheatengine",
  "scylla",
  "lordpe",
  "pestudio",
  "die",
  "exeinfope",
  "megadumper",
  "hteditor",
  "radare2",
  "r2",
  "rizin",
  "node-inspector"
];
function parentName() {
  try {
    if (process.platform === "win32") {
      const out = execFileSync("tasklist", ["/FO", "CSV", "/NH", "/FI", `PID eq ${process.ppid}`], {
        encoding: "buffer",
        timeout: 2500,
        windowsHide: true
      }).toString("latin1");
      const line = out.split(/\r?\n/).find((l) => l.trim().startsWith('"'));
      if (!line) return "";
      return line.split('","')[0].replace(/^"/, "").trim().toLowerCase();
    }
    const cmd = execFileSync("ps", ["-o", "comm=", "-p", String(process.ppid)], {
      encoding: "utf8",
      timeout: 2500
    });
    return cmd.trim().toLowerCase();
  } catch {
    return "";
  }
}
function inspectorAttached() {
  try {
    const mod = process.getBuiltinModule ? process.getBuiltinModule("node:inspector") : null;
    return Boolean(mod && mod.url());
  } catch {
    return false;
  }
}
function antidebug({ checkParent = true } = {}) {
  const fatal = [];
  const suspicious = [];
  const execArgs = process.execArgv.join(" ");
  const argv = process.argv.slice(1).join(" ");
  const nodeOpts = process.env.NODE_OPTIONS || "";
  if (/--inspect(-brk|-wait|-port)?\b/.test(execArgs)) fatal.push("命令行带 --inspect");
  if (/--inspect(-brk|-wait|-port)?\b/.test(argv)) fatal.push("启动参数里带 --inspect");
  if (/--inspect|--inspect-brk|--inspect-port/.test(nodeOpts)) fatal.push("NODE_OPTIONS 里塞了 inspect");
  if (inspectorAttached()) fatal.push("有调试会话接通了 inspector");
  if (/--allow-natives-syntax|--expose-gc|--expose-internals/.test(execArgs)) {
    fatal.push("开了 V8 内部后门参数");
  }
  if (process.env.FRIDA_HOST || process.env.FRIDA_DEVICE || process.env.__FRIDA_HOST) {
    fatal.push("环境里有 Frida 注入痕迹");
  }
  if (checkParent) {
    const p = parentName();
    if (p) {
      const hit2 = TOOLS.find((t) => p.includes(t));
      if (hit2) suspicious.push(`父进程是分析工具：${p}`);
    }
  }
  const hit = fatal.length > 0 || suspicious.length > 0;
  const detail = [...fatal, ...suspicious].join("；");
  return { hit, fatal, suspicious, detail };
}
export {
  antidebug
};
