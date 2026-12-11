















import { createHash, hkdfSync } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';

export const MC_DOMAIN = 'WBPS-MC-V1';
export const ANCHOR_DOMAIN = 'WBPS-ANCHOR-V1';
export const KDF_SALT = 'wb-prompt-suite-state-v1';
export const KDF_INFO = 'wb-guard-state-mac';
export const MATCH_THRESHOLD_PCT = 60;
export const CODE_LEN = 16;

const CACHE_TTL_MS = 60 * 1000;
const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';


const BOGUS_STRINGS = new Set([
  '', 'TO BE FILLED BY O.E.M.', 'TO BE FILLED BY OEM', 'DEFAULT STRING',
  'SYSTEM SERIAL NUMBER', 'BASE BOARD SERIAL NUMBER', 'CHASSIS SERIAL NUMBER',
  'NOT SPECIFIED', 'NOT APPLICABLE', 'NONE', 'N/A', 'UNKNOWN', 'INVALID',
  '0123456789', '123456789', '1234567890', '0123456789ABCDEF', 'OEM', 'OEM_STRING',
  'XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX',
]);


const BOGUS_UUIDS = new Set([
  '', '00000000000000000000000000000000', 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF',
  '03000200040005000006000700080009', '00020003000400050006000700080009',
]);

function base32Crockford(buf) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (let i = 0; i < buf.length; i += 1) {
    value = (value << 8) | buf[i];
    bits += 8;
    while (bits >= 5) {
      out += CROCKFORD[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
    value &= (1 << bits) - 1;
  }
  if (bits > 0) out += CROCKFORD[(value << (5 - bits)) & 31];
  return out;
}

function run(file, args, timeout = 5000) {
  try {
    return String(execFileSync(file, args, {
      encoding: 'utf8',
      windowsHide: true,
      timeout,
      stdio: ['ignore', 'pipe', 'ignore'],
      maxBuffer: 8 * 1024 * 1024,
    }) || '');
  } catch {
    return '';
  }
}

function readText(file) {
  try { return fs.readFileSync(file, 'utf8'); } catch { return ''; }
}


function clean(raw) {
  const v = String(raw || '').replace(/\0/g, '').replace(/[\s\u00a0]+/g, ' ').trim().toUpperCase();
  if (BOGUS_STRINGS.has(v)) return '';
  if (/^0+$/.test(v) || /^X+$/.test(v) || /^F+$/.test(v)) return '';
  if (v.length > 0 && v.length < 4) return '';
  return v;
}

function regValue(key, name) {
  const out = run('reg.exe', ['query', key, '/v', name], 4000);
  if (!out) return '';
  const m = new RegExp(`${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s+REG_[A-Z_]+\\s+(.+)`).exec(out);
  return m ? m[1].trim() : '';
}



let smbiosMemo;

function smbiosStructures() {
  if (smbiosMemo !== undefined) return smbiosMemo;
  smbiosMemo = [];

  const out = run('reg.exe', [
    'query',
    'HKLM\\SYSTEM\\CurrentControlSet\\Services\\mssmbios\\Data',
    '/v',
    'SMBiosData',
  ], 6000);
  const marker = out.indexOf('REG_BINARY');
  if (marker < 0) return smbiosMemo;

  
  let hex = '';
  for (const line of out.slice(marker + 'REG_BINARY'.length).split(/\r?\n/)) {
    const t = line.trim();
    if (!t) break;
    if (!/^[0-9A-Fa-f]+$/.test(t)) break;
    hex += t;
  }
  if (hex.length % 2 === 1) hex = hex.slice(0, -1);
  const buf = Buffer.from(hex, 'hex');
  if (buf.length < 16) return smbiosMemo;

  
  const end = Math.min(buf.length, 8 + (buf.readUInt32LE(4) || (buf.length - 8)));
  const structs = [];
  let off = 8;
  let guard = 0;
  while (off + 4 <= end && guard < 512) {
    guard += 1;
    const type = buf[off];
    const len = buf[off + 1];
    if (len < 4 || off + len > end) break;
    let strEnd = off + len;
    while (strEnd + 1 < end && !(buf[strEnd] === 0 && buf[strEnd + 1] === 0)) strEnd += 1;
    const strings = buf.subarray(off + len, strEnd).toString('latin1').split('\0');
    structs.push({ type, body: buf.subarray(off, off + len), strings });
    off = strEnd + 2;
    if (type === 127) break;
  }
  smbiosMemo = structs;
  return structs;
}

function strAt(s, index) {
  if (!s) return '';
  const idx = s.body[index];
  if (!idx) return '';
  return s.strings[idx - 1] || '';
}

function emptyFacts() {
  return {
    uuid: '', sysSerial: '', sysModel: '', boardSerial: '', boardModel: '',
    chassisSerial: '', cpuVersion: '', biosVersion: '',
  };
}

function smbiosFactsWindows() {
  const facts = emptyFacts();
  for (const s of smbiosStructures()) {
    if (s.type === 0) {
      facts.biosVersion = [clean(strAt(s, 4)), clean(strAt(s, 5))].filter(Boolean).join(' ');
    } else if (s.type === 1) {
      if (s.body.length >= 24) {
        const u = s.body.subarray(8, 24);
        const hex = [...u].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
        if (!BOGUS_UUIDS.has(hex)) {
          facts.uuid = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
        }
      }
      facts.sysSerial = clean(strAt(s, 7));
      facts.sysModel = [clean(strAt(s, 4)), clean(strAt(s, 5)), clean(strAt(s, 6))].filter(Boolean).join(' ');
    } else if (s.type === 2) {
      facts.boardSerial = clean(strAt(s, 7));
      facts.boardModel = [clean(strAt(s, 4)), clean(strAt(s, 5))].filter(Boolean).join(' ');
    } else if (s.type === 3) {
      facts.chassisSerial = clean(strAt(s, 6));
    } else if (s.type === 4) {
      facts.cpuVersion = clean(strAt(s, 16));
    }
  }
  return facts;
}


function smbiosFactsPosix() {
  const facts = emptyFacts();
  const dmi = '/sys/class/dmi/id';
  const uuid = clean(readText(`${dmi}/product_uuid`));
  if (uuid && !BOGUS_UUIDS.has(uuid.replace(/-/g, ''))) facts.uuid = uuid;
  facts.sysSerial = clean(readText(`${dmi}/product_serial`));
  facts.sysModel = [clean(readText(`${dmi}/product_name`)), clean(readText(`${dmi}/product_version`))]
    .filter(Boolean).join(' ');
  facts.boardSerial = clean(readText(`${dmi}/board_serial`));
  facts.boardModel = [clean(readText(`${dmi}/board_name`)), clean(readText(`${dmi}/board_version`))]
    .filter(Boolean).join(' ');
  facts.chassisSerial = clean(readText(`${dmi}/chassis_serial`));
  facts.biosVersion = [clean(readText(`${dmi}/bios_version`)), clean(readText(`${dmi}/bios_date`))]
    .filter(Boolean).join(' ');
  facts.cpuVersion = clean(os.cpus()?.[0]?.model || '');
  return facts;
}

let factsMemo;

function smbiosFacts() {
  if (factsMemo !== undefined) return factsMemo;
  factsMemo = process.platform === 'win32' ? smbiosFactsWindows() : smbiosFactsPosix();
  return factsMemo;
}



function digest(id, raw) {
  return base32Crockford(
    createHash('sha256').update(`${ANCHOR_DOMAIN}|${id}|${raw}`, 'utf8').digest(),
  ).slice(0, 10);
}

function anchors() {
  const f = smbiosFacts();
  const list = [];
  const add = (id, raw, hard, weight) => {
    list.push({ id, hard, weight, present: Boolean(raw), digest: raw ? digest(id, raw) : '' });
  };

  add('hw.uuid', f.uuid, true, 4);
  add('hw.sys.serial', f.sysSerial, true, 4);
  add('hw.board.serial', f.boardSerial, true, 3);
  add('hw.chassis.serial', f.chassisSerial, true, 2);
  add('hw.model', f.sysModel + (f.boardModel ? `|${f.boardModel}` : ''), true, 1);
  add('hw.cpu', f.cpuVersion, true, 1);
  add('hw.bios', f.biosVersion, false, 1);

  
  if (process.platform === 'win32') {
    add('os.mguid', clean(regValue('HKLM\\SOFTWARE\\Microsoft\\Cryptography', 'MachineGuid')), false, 2);
    const volOut = run('cmd.exe', ['/c', 'vol', 'C:'], 4000);
    const volMatch = /([0-9A-F]{4}-[0-9A-F]{4})/i.exec(volOut);
    add('os.vol', volMatch ? volMatch[1].toUpperCase() : '', false, 1);
    add('os.osid', [
      clean(regValue('HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion', 'ProductId')),
      clean(regValue('HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion', 'InstallDate')),
    ].filter(Boolean).join('|'), false, 1);
  } else {
    add('os.mguid', clean(readText('/etc/machine-id') || readText('/var/lib/dbus/machine-id')), false, 2);
    const osRel = readText('/etc/os-release');
    const pretty = /^PRETTY_NAME=(.*)$/m.exec(osRel);
    add('os.osid', clean(pretty ? pretty[1].replace(/^"|"$/g, '') : ''), false, 1);
  }
  add('os.host', clean(process.env.COMPUTERNAME || '') || clean(os.hostname()), false, 1);

  return list;
}


export const CORE_PRIORITY = Object.freeze([
  'hw.uuid', 'hw.sys.serial', 'hw.board.serial', 'hw.chassis.serial', 'os.mguid', 'hw.model',
]);

let fpCache = null;

export function fingerprint(now = Date.now()) {
  if (fpCache && now - fpCache.at < CACHE_TTL_MS) return fpCache;

  const list = anchors();
  const byId = Object.fromEntries(list.map((a) => [a.id, a]));

  let core = '';
  let coreSource = 'none';
  for (const id of CORE_PRIORITY) {
    if (byId[id]?.present) {
      core = byId[id].digest;
      coreSource = id;
      break;
    }
  }

  const code = base32Crockford(
    createHash('sha256').update(`${MC_DOMAIN}|${coreSource}|${core}`, 'utf8').digest(),
  ).slice(0, CODE_LEN);

  
  
  
  const hardIds = list.filter((a) => a.hard && a.present).map((a) => `${a.id}=${a.digest}`);
  const material = hardIds.join(';') || `soft=${byId['os.mguid']?.digest || 'none'}`;
  const key = Buffer.from(hkdfSync(
    'sha256',
    Buffer.from(material, 'utf8'),
    Buffer.from(KDF_SALT, 'utf8'),
    Buffer.from(KDF_INFO, 'utf8'),
    32,
  ));

  fpCache = {
    at: now,
    anchors: Object.fromEntries(list.filter((a) => a.present).map((a) => [a.id, a.digest])),
    anchorMeta: list,
    core,
    coreSource,
    machineCode: code,
    machineCodeDisplay: code.replace(/(.{4})(?=.)/g, '$1-'),
    stateKey: key,
    hardAnchorCount: hardIds.length,
    weak: hardIds.length === 0,
    facts: smbiosFacts(),
  };
  return fpCache;
}

export function machineCode(now = Date.now()) {
  return fingerprint(now).machineCode;
}

export function machineCodeDisplay(now = Date.now()) {
  return fingerprint(now).machineCodeDisplay;
}

export function stateKey(now = Date.now()) {
  return fingerprint(now).stateKey;
}

export function resetFingerprintCache() {
  fpCache = null;
  smbiosMemo = undefined;
  factsMemo = undefined;
}







export function compareAnchors(recorded, fp = fingerprint()) {
  const ids = Object.keys(recorded || {});
  const meta = fp.anchorMeta;
  let totalWeight = 0;
  let score = 0;
  let hardMissing = 0;
  const changed = [];
  const missing = [];

  for (const id of ids) {
    const want = recorded[id];
    if (!want) continue;
    const m = meta.find((a) => a.id === id);
    const weight = m?.weight ?? 1;
    totalWeight += weight;
    const got = fp.anchors[id] || '';
    if (got === want) {
      score += weight;
      continue;
    }
    changed.push(id);
    if (!got) missing.push(id);
    if (m?.hard) hardMissing += 1;
  }

  const threshold = Math.max(1, Math.round(totalWeight * (MATCH_THRESHOLD_PCT / 100)));
  return {
    ok: totalWeight > 0 && hardMissing === 0 && score >= threshold,
    score,
    threshold,
    totalWeight,
    hardMissing,
    changed,
    missing,
    coreSource: fp.coreSource,
    machineCode: fp.machineCode,
  };
}
