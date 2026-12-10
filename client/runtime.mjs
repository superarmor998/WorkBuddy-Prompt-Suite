import path from "node:path";
function selfDir() {
  if (typeof __dirname !== "undefined" && __dirname) return __dirname;
  try {
    if (typeof import.meta !== "undefined" && import.meta.url) {
      return path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"));
    }
  } catch {
  }
  return process.cwd();
}
const IS_SEA = (() => {
  if (globalThis.__SAW_SEA__ === true) return true;
  try {
    if (typeof require === "function") {
      const sea = require("node:sea");
      if (sea && typeof sea.isSea === "function" && sea.isSea()) return true;
    }
  } catch {
  }
  if (typeof __filename === "undefined") return false;
  try {
    return path.resolve(__filename) === path.resolve(process.execPath);
  } catch {
    return false;
  }
})();
function runtimeDir() {
  return IS_SEA ? path.dirname(process.execPath) : selfDir();
}
function manifestRoot() {
  return IS_SEA ? path.dirname(process.execPath) : path.resolve(selfDir(), "..");
}
function buildVersion() {
  if (typeof __SAW_VERSION__ !== "undefined") return __SAW_VERSION__;
  return null;
}
export {
  IS_SEA,
  buildVersion,
  manifestRoot,
  runtimeDir
};
