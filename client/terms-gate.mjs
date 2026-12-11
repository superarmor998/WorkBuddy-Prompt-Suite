





import fs from 'node:fs';

import { writeJsonAtomic, readJsonSafe, nowSec } from '../shared/crypto.mjs';
import { files, stateDir } from './state.mjs';
import { TERMS_VERSION, TERMS_DATE } from './terms.mjs';

function ackFile() {
  return files.termsAck();
}



let sessionConsented = false;

export function sessionConsentedNow() {
  return sessionConsented;
}

export function readAck() {
  const raw = readJsonSafe(ackFile(), null);
  if (!raw || raw.v !== 1) return null;
  if (raw.version !== TERMS_VERSION) return null;
  return raw;
}

export function hasAckRecord() {
  return Boolean(readAck());
}

export function termsState() {
  const ack = readAck();
  return {
    version: TERMS_VERSION,
    date: TERMS_DATE,
    acked: sessionConsented,
    lastAckedAt: ack?.ackedAt || 0,
    hasRecord: Boolean(ack),
  };
}


export function ackTerms(confirmation = '我已了解免责声明') {
  const record = {
    v: 1,
    version: TERMS_VERSION,
    date: TERMS_DATE,
    confirmation: String(confirmation || '').slice(0, 200),
    ackedAt: nowSec(),
  };
  fs.mkdirSync(stateDir(), { recursive: true });
  writeJsonAtomic(ackFile(), record);
  try { fs.chmodSync(ackFile(), 0o600); } catch { }
  sessionConsented = true;
  return termsState();
}
