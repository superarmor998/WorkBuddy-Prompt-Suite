import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { stateDir } from "../state.mjs";
const PRODUCT_NAME = "WorkBuddy Prompt Suite";
const PRODUCT_TITLE = "WorkBuddy Prompt Suite";
function injectedVersion() {
  if (typeof __SAW_VERSION__ !== "undefined") return __SAW_VERSION__;
  return "0.1.0";
}
const VERSION = injectedVersion();
const BUILD_ID = (() => {
  if (typeof __SAW_BUILD__ !== "undefined") return __SAW_BUILD__;
  return "dev";
})();
const CHANNEL = "stable";
const HOST = "127.0.0.1";
const PORT = Number(process.env.SAW_PORT) || 7813;
const STATE_DIR = stateDir();
const WORKBUDDY_HOME = path.resolve(process.env.SAW_WB_HOME || path.join(os.homedir(), ".workbuddy"));
const STARTED_AT = Date.now();
const LIMITS = Object.freeze({
  bodyBytes: 256 * 1024,
  events: 200,
  jobs: 80,
  jobConcurrency: 3,
  archiveFiles: 600,
  archiveFileBytes: 4 * 1024 * 1024,
  scannedFileBytes: 1024 * 1024,
  quarantineFileBytes: 16 * 1024 * 1024,
  peFileBytes: 128 * 1024 * 1024,
  rateWindowMs: 60 * 1e3,
  rateMax: 300,
  loginRateMax: 12,
  sseHeartbeatMs: 20 * 1e3
});
const MIME = Object.freeze({
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".svg": "image/svg+xml",
  ".md": "text/markdown; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
  ".woff2": "font/woff2"
});
const STATIC_ALLOW = new Set(Object.keys(MIME));
for (const dir of [
  STATE_DIR,
  path.join(STATE_DIR, "quarantine"),
  path.join(STATE_DIR, "archive"),
  path.join(STATE_DIR, "backups"),
  path.join(STATE_DIR, "logs")
]) {
  fs.mkdirSync(dir, { recursive: true });
}
export {
  BUILD_ID,
  CHANNEL,
  HOST,
  LIMITS,
  MIME,
  PORT,
  PRODUCT_NAME,
  PRODUCT_TITLE,
  STARTED_AT,
  STATE_DIR,
  STATIC_ALLOW,
  VERSION,
  WORKBUDDY_HOME
};
