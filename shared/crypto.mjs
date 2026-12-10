import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
function canonicalJson(value) {
  if (value === null || value === void 0) return "null";
  const t = typeof value;
  if (t === "number") return Number.isFinite(value) ? JSON.stringify(value) : "null";
  if (t === "boolean" || t === "string") return JSON.stringify(value);
  if (t !== "object") return "null";
  if (Array.isArray(value)) {
    return `[${value.map((v) => v === void 0 ? "null" : canonicalJson(v)).join(",")}]`;
  }
  const keys = Object.keys(value).filter((k) => value[k] !== void 0).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
}
function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}
function nowSec() {
  return Math.floor(Date.now() / 1e3);
}
function writeJsonAtomic(file, value) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, `${JSON.stringify(value, null, 2)}
`, "utf8");
  fs.renameSync(tmp, file);
}
function readJsonSafe(file, fallback = null) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8").replace(/^\uFEFF/, ""));
  } catch {
    return fallback;
  }
}
export {
  canonicalJson,
  nowSec,
  readJsonSafe,
  sha256Hex,
  writeJsonAtomic
};
