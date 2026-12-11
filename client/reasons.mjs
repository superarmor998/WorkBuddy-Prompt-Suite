










export const REASON_TEXT = Object.freeze({
  'clock-record-tampered': {
    title: '时钟记录校验不过',
    detail: () => 'clock.json 的签名对不上：记录被改过，或来自 schema 不同的旧版本。',
    fix: '确认系统时间正确后用 --reset-clock 复位一次。',
  },
  'clock-rollback': {
    title: '系统时间被调回去了',
    detail: (ctx = {}) => `上次记录 ${ctx.lastIso || '未知'}，当前 ${ctx.nowIso || '未知'}，`
      + `回拨 ${ctx.skew ?? 0} 秒（容差 ${ctx.toleranceSec ?? 0} 秒）。`,
    fix: '校准系统时间后用 --reset-clock 复位一次。',
  },
  'integrity-manifest': {
    title: '程序文件完整性校验失败',
    detail: (ctx = {}) => `${ctx.count ?? 0} 项异常：${ctx.head || '无明细'}。`,
    fix: '重新安装本程序，或确认没有杀毒软件隔离过文件。',
  },
  'integrity-tripwire': {
    title: '源码关键锚点缺失',
    detail: (ctx = {}) => `${ctx.count ?? 0} 处关键调用或安全常量被移除/改写：${ctx.head || '无明细'}。`,
    fix: '重新安装本程序；若你确实调了安全常量，需同步更新 guard.mjs 的 SOURCE_TRIPWIRES。',
  },
  'integrity-unreadable': {
    title: '程序文件读不出来',
    detail: (ctx = {}) => `${ctx.count ?? 0} 个文件无法读取：${ctx.head || '无明细'}。`,
    fix: '检查目录权限与杀毒软件占用后重试。',
  },
  'integrity-state-signature': {
    title: '本机状态记录签名校验不过',
    detail: (ctx = {}) => `${ctx.count ?? 0} 份状态记录签名失败：${ctx.head || '无明细'}。`
      + '签名密钥来自机器指纹，记录可能来自另一台机器，或被改写过。',
    fix: '确认这是本机原状态后用 --rebind 重绑一次；若是拷贝过来的旧状态，删掉状态目录重新启动。',
  },
  'integrity-plane-tampered': {
    title: '本机状态平面校验不过',
    detail: (ctx = {}) => `guard.plane.json 校验失败（${ctx.reason || '未知'}）。`
      + `状态目录可能被搬到另一台机器，或文件被改写。`,
    fix: '确认这是本机原状态后，用 --rebind 重新绑定一次；若是拷贝过来的旧状态，直接删掉状态目录重新启动。',
  },
  'integrity-ledger-broken': {
    title: '审计账本链断了',
    detail: (ctx = {}) => `guard.ledger.jsonl 的 HMAC 链校验失败：${ctx.head || '无明细'}。`
      + `说明中间有记录被改写或删除。`,
    fix: '账本会被自动留档并开启新纪元；如需彻底重置，删掉状态目录后重新启动。',
  },
  'integrity-rolled-back': {
    title: '状态平面被回滚',
    detail: (ctx = {}) => `plane 记录的链头与账本末行不一致（${ctx.reason || '未知'}）：`
      + `有人用旧文件覆盖了当前状态。`,
    fix: '确认没有备份工具在回写状态目录；必要时用 --rebind 重绑一次。',
  },
  'integrity-tamper-lock': {
    title: '篡改计数已达上限',
    detail: (ctx = {}) => `累计 ${ctx.count ?? 0} 次状态异常，达到上限 ${ctx.limit ?? 0} 次。`,
    fix: '状态目录已不可信：删掉状态目录后重新启动，并排查是否有程序在改写它。',
  },
  'integrity-anchor-drift': {
    title: '机器指纹与绑定时不一致',
    detail: (ctx = {}) => `变化的锚点：${ctx.head || '无明细'}；`
      + `匹配得分 ${ctx.score ?? 0}/${ctx.threshold ?? 0}。`,
    fix: '换主板、克隆虚机或固件升级都会触发。用 --rebind 重绑一次即可恢复写入。',
  },
  'integrity-fingerprint-weak': {
    title: '机器指纹为弱绑定',
    detail: () => '读不到任何固件序列号，状态密钥退化为操作系统级标识，'
      + '本机性保护大幅削弱（状态目录仍可被搬到同类机器）。',
    fix: '在 BIOS/UEFI 里填入主板序列号，或在虚拟机里启用 SMBIOS 序列号后用 --rebind 重绑。',
  },
});


export const READ_ONLY_NOTE = '控制台已降级为只读：可查看状态与诊断，不能执行写入操作。';

export function reasonTitle(code) {
  return REASON_TEXT[code]?.title || String(code || '未知原因');
}

export function reasonDetail(code, ctx = {}) {
  const item = REASON_TEXT[code];
  if (!item) return '';
  try {
    return String(item.detail(ctx) || '');
  } catch {
    return '';
  }
}

export function reasonFix(code) {
  return REASON_TEXT[code]?.fix || '';
}


export function describeReason(code, ctx = {}) {
  const item = REASON_TEXT[code];
  if (!item) return { code, title: reasonTitle(code), detail: '', fix: '', text: reasonTitle(code) };
  const detail = reasonDetail(code, ctx);
  const fix = item.fix;
  return {
    code,
    title: item.title,
    detail,
    fix,
    text: `${item.title}：${detail}${fix ? ` ${fix}` : ''}`.trim(),
  };
}




export function classifyIntegrity(manifestProblems = [], tripwireProblems = []) {
  const manifest = Array.isArray(manifestProblems) ? manifestProblems : [];
  const trip = Array.isArray(tripwireProblems) ? tripwireProblems : [];
  const head = (list, n = 5) => list.slice(0, n)
    .map((p) => (p.missing?.length ? `${p.name}:${p.kind}(${p.missing.join('+')})` : `${p.name}:${p.kind}`))
    .join('，');

  const codes = [];
  if (trip.length) codes.push({ code: 'integrity-tripwire', ctx: { count: trip.length, head: head(trip) } });
  
  
  const signed = manifest.filter((p) => p.kind === 'bad-signature');
  if (signed.length) {
    codes.push({ code: 'integrity-state-signature', ctx: { count: signed.length, head: head(signed) } });
  }
  const unreadable = manifest.filter((p) => p.kind === 'unreadable');
  if (unreadable.length) {
    codes.push({ code: 'integrity-unreadable', ctx: { count: unreadable.length, head: head(unreadable) } });
  }
  const hashed = manifest.filter((p) => p.kind !== 'unreadable' && p.kind !== 'bad-signature');
  if (hashed.length) codes.push({ code: 'integrity-manifest', ctx: { count: hashed.length, head: head(hashed) } });

  return codes;
}
