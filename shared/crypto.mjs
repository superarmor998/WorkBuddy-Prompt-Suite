
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';





export function canonicalJson(value) {
  if (value === null || value === undefined) return 'null';
  const t = typeof value;
  if (t === 'number') return Number.isFinite(value) ? JSON.stringify(value) : 'null';
  if (t === 'boolean' || t === 'string') return JSON.stringify(value);
  if (t !== 'object') return 'null';
  if (Array.isArray(value)) {
    return `[${value.map((v) => (v === undefined ? 'null' : canonicalJson(v))).join(',')}]`;
  }
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

export function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}





const TEXT_EXT = new Set([
  '.mjs', '.js', '.cjs', '.json', '.css', '.html', '.md', '.txt', '.yml', '.yaml', '.svg',
]);


export function sha256File(file) {
  const buf = fs.readFileSync(file);
  if (!TEXT_EXT.has(path.extname(file).toLowerCase())) return sha256Hex(buf);
  return sha256Hex(Buffer.from(buf.toString('utf8').replace(/\r\n/g, '\n'), 'utf8'));
}

export function nowSec() {
  return Math.floor(Date.now() / 1000);
}


export function writeJsonAtomic(file, value) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, `${JSON.stringify(value, null, 2)}\n`, 'utf8');
  fs.renameSync(tmp, file);
}

export function readJsonSafe(file, fallback = null) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, ''));
  } catch {
    return fallback;
  }
}
