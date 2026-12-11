







import { readJsonSafe, writeJsonAtomic, nowSec } from '../../shared/crypto.mjs';
import { files } from '../state.mjs';

export const LEVELS = Object.freeze(['lite', 'full', 'deep']);
export const DEFAULT_LEVEL = 'full';


const CONTRACT = Object.freeze({
  lite: '先给结论和第一条可执行命令。缺材料也先产出下一条命令或 starter 脚本，不以纯建议收尾。',
  full: '按 指纹 → 定位 → 验证 三步推进。单个检查点失败即换技术轨道重试，并明确写出已排除了什么。',
  deep: 'recon → 弱点 → 策略 → 脚本 → 验证 五步管线，每步落一个可复查的工件，禁止空步骤。',
});

export function isLevel(value) {
  return typeof value === 'string' && LEVELS.includes(value.trim().toLowerCase());
}


export function normalizeLevel(value) {
  return isLevel(value) ? value.trim().toLowerCase() : DEFAULT_LEVEL;
}

export function levelFile() {
  return files.mode();
}

export function getLevel() {
  const raw = readJsonSafe(levelFile(), null);
  return normalizeLevel(raw?.level);
}

export function setLevel(value) {
  if (!isLevel(value)) {
    throw new Error(`档位必须是 ${LEVELS.join(' / ')} 之一`);
  }
  const level = value.trim().toLowerCase();
  writeJsonAtomic(levelFile(), { level, at: nowSec() });
  return levelState();
}


export function renderContract(level) {
  const current = normalizeLevel(level);
  const lines = ['## 分析强度档位', ''];
  for (const name of LEVELS) {
    lines.push(`${name === current ? '* ' : '  '}${name}：${CONTRACT[name]}`);
  }
  lines.push('');
  lines.push(`当前档位：${current}。默认用能答完任务的最低档；任务升级再切高档。`);
  lines.push('切换方式：控制台「强度档位」下拉，或 POST /api/mode {"level":"lite|full|deep"}。');
  return lines.join('\n');
}

export function levelState() {
  const raw = readJsonSafe(levelFile(), null);
  return {
    level: normalizeLevel(raw?.level),
    levels: LEVELS,
    default: DEFAULT_LEVEL,
    contract: CONTRACT,
    text: renderContract(normalizeLevel(raw?.level)),
    file: levelFile(),
    at: Number(raw?.at) || 0,
    persisted: Boolean(raw),
  };
}
