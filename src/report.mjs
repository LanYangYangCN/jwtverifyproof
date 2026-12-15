// L4：报告渲染 —— 把审计结果变成屏幕文本 / JSON / Markdown。
// 与生产者（audit.mjs）之间靠**字段名契约**连接，测试里有渲染级断言（铁律 25/84）。
//
// 三态折叠（铁律 107/108）：
//   · 结论行永远第一屏可见；
//   · findings 按严重度分组，unproven 单独成组并说明「不冒充 sound」；
//   · 每条见证都打印具体令牌（场景 + 紧凑令牌串）、逐闸观测、受控归因。
import { LAYER_LABELS } from './rules.mjs';
import { VERDICTS, EXIT_CODES, exitCodeForVerdict } from './verdict.mjs';

const VERDICT_MARK = { sound: '✔', bypassable: '✘', unproven: '？' };

function severityTag(sev) {
  return { critical: '严重', error: '错误', warning: '提示', unproven: '未决' }[sev] ?? sev;
}

export function layerShort(layer) {
  return LAYER_LABELS[layer]?.split(' ')[0] ?? `${layer}`;
}

function clip(text, max = 72) {
  const flat = String(text).replace(/\s+/g, ' ').trim();
  return flat.length > max ? `${flat.slice(0, max - 1)}…` : flat;
}

const mark = (passed) => (passed ? '✔' : '✘');

// 令牌场景一行描述：场景名 + 归一时刻 + 令牌头关键字段。
export function scenarioLabel(w) {
  const t = w.token;
  const s = w.scenario;
  return `${s.name}｜now=${s.now}｜alg=${t.alg} · signature=${t.signature} · kid=${t.kid} · jku=${t.jku ?? '-'} · jwk=${t.jwk ? '是' : '否'}`;
}

export function claimsLabel(w) {
  return `claims=${JSON.stringify(w.token.claims)}｜期望 aud=${w.expected.audience} · iss=${w.expected.issuer}`;
}

function sigLabel(g) {
  if (g.unsigned) return 'alg=none 无签名';
  if (g.confusion) return 'HMAC 用公钥字节签名 · 算法混淆';
  if (g.keyKind === 'attacker') return `攻击者密钥 · signature=${g.signature}`;
  return `${g.algorithm} · ${g.keyKind === 'public' ? '公钥' : '共享密钥'} · signature=${g.signature}`;
}

// 逐闸时间线：从算法闸一路走到最后一个闸，每个闸的启用 / 通过状态与关键数字。
export function observationLabel(w) {
  const g = w.gates;
  const now = w.scenario.now;
  const parts = [];
  parts.push(`算法闸 ${mark(g.alg.passed)}（alg=${g.alg.algorithm} · 允许 [${g.alg.allowed.join(', ')}]）`);
  if (g.key.active) {
    parts.push(`密钥闸（source=${g.key.source} → ${g.key.effective === 'attacker' ? '攻击者密钥' : `受信任${g.key.configuredKind === 'public' ? '公钥' : '共享密钥'}`}）`);
  }
  parts.push(`签名闸 ${mark(g.sig.passed)}（${sigLabel(g.sig)}）`);
  if (g.exp.active) {
    parts.push(`exp 闸 ${mark(g.exp.passed)}（exp=${g.exp.exp ?? '缺失'} · now=${now} · 容差=${g.exp.leewaySec}s${g.exp.expired ? ' · 已过期' : ''}${g.exp.leewayApplied ? ' · 容差放行' : ''}）`);
  } else {
    parts.push('exp 闸 未启用（requireExp=false）');
  }
  if (g.nbf.active) {
    parts.push(`nbf 闸 ${mark(g.nbf.passed)}（nbf=${g.nbf.nbf ?? '缺失'} · now=${now} · 容差=${g.nbf.leewaySec}s${g.nbf.future ? ' · 尚未生效' : ''}）`);
  } else {
    parts.push('nbf 闸 未启用（requireNbf=false）');
  }
  if (g.aud.active) {
    parts.push(`aud 闸 ${mark(g.aud.passed)}（aud=${JSON.stringify(g.aud.aud)} · 期望=${g.aud.expected}）`);
  } else {
    parts.push('aud 闸 未启用（requireAud=false）');
  }
  if (g.iss.active) {
    parts.push(`iss 闸 ${mark(g.iss.passed)}（iss=${JSON.stringify(g.iss.iss)} · 期望=${g.iss.expected}）`);
  } else {
    parts.push('iss 闸 未启用（requireIss=false）');
  }
  const result = w.accepted ? '结果：接受' : `结果：在 ${w.rejectedAt} 闸拒绝`;
  return `${parts.join(' → ')}｜${result}`;
}

function renderFinding(f, verbose) {
  const out = [];
  out.push(`  [${severityTag(f.severity)}] ${f.code} ${f.title}（${layerShort(f.layer)}）`);
  out.push(`      ${f.message}`);
  const w = f.witness;
  if (w) {
    out.push(`      场景：${scenarioLabel(w)}`);
    out.push(`      声明：${claimsLabel(w)}`);
    out.push(`      观测：${observationLabel(w)}`);
    out.push(`      令牌串：${clip(w.compact, 96)}`);
    out.push(`      归因：${w.necessity === 'masked'
      ? '原策略上被其他 dial 遮蔽；隔离该 dial 后独立复现'
      : '只把该 dial 改回默认值，该见证消失（受控）'}`);
    if (verbose) {
      out.push(`      见证类型：${w.kind}`);
      out.push(`      根因 dial：${w.rootDial ?? '（补充证据）'}`);
    }
  }
  return out;
}

export function renderText(result, options = {}) {
  const { verbose = false } = options;
  const L = [];
  const vm = VERDICT_MARK[result.verdict] ?? '?';
  const exit = exitCodeForVerdict(result.verdict);

  L.push(`策略：${result.policy}`);
  L.push(`结论：${vm} ${result.verdict}（结构证明 ${result.proof.status}｜见证 ${result.witnesses.length} 条｜发现 ${result.findings.length} 条）`);
  L.push('');

  if (result.findings.length === 0) {
    L.push('未发现任何会改变结论的发现。');
    L.push('结构证明的每条义务都成立，见证搜索也未构造出「被验证器接受、却越过算法 / 密钥 / 声明闸」的令牌。');
  } else {
    const deciding = result.findings.filter((f) => f.severity === 'critical' || f.severity === 'error');
    const hints = result.findings.filter((f) => f.severity === 'warning');
    const unproven = result.findings.filter((f) => f.severity === 'unproven');
    if (deciding.length > 0) {
      L.push(`── 会改变结论的发现（${deciding.length}）${'─'.repeat(30)}`);
      for (const f of deciding) L.push(...renderFinding(f, verbose));
      L.push('');
    }
    if (hints.length > 0) {
      L.push(`── 提示（${hints.length}）· 不改变结论，仅供排查 ${'─'.repeat(16)}`);
      for (const f of hints) L.push(...renderFinding(f, verbose));
      L.push('');
    }
    if (unproven.length > 0) {
      L.push(`── 模型外行为与弃权（${unproven.length}）${'─'.repeat(28)}`);
      for (const f of unproven) L.push(...renderFinding(f, verbose));
      L.push('');
    }
  }

  if (result.opaqueDials.length > 0) {
    L.push(`  声明为 opaque 的 dial：${result.opaqueDials.join('、')}`);
    L.push('  这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「不知道」当成「没问题」。');
    L.push('');
  }

  if (verbose) {
    L.push(`── 结构证明义务（${result.proof.obligations.length}）${'─'.repeat(24)}`);
    for (const o of result.proof.obligations) {
      const m = o.status === 'sound' ? '✔' : o.status === 'unsound' ? '✘' : '？';
      L.push(`  ${m} ${o.id} [${o.status}] ${o.detail}`);
    }
    L.push('');
  }

  L.push(`退出码：${exit}`);
  return L.join('\n');
}

export function renderJson(result) {
  return JSON.stringify({
    schema: 'jwtverifyproof.report.v1',
    policy: result.policy,
    verdict: result.verdict,
    exitCode: exitCodeForVerdict(result.verdict),
    proof: result.proof,
    witnessCount: result.witnesses.length,
    opaqueDials: result.opaqueDials,
    findings: result.findings.map((f) => ({
      code: f.code,
      layer: f.layer,
      severity: f.severity,
      title: f.title,
      subject: f.subject,
      message: f.message,
      ...(f.witness ? { witness: f.witness } : {}),
    })),
  }, null, 2);
}

export function renderMarkdown(result) {
  const L = [];
  L.push(`# JWT 验证策略审计 — ${result.policy}`);
  L.push('');
  L.push(`**结论：${result.verdict}**（结构证明 ${result.proof.status}，见证 ${result.witnesses.length} 条，发现 ${result.findings.length} 条）`);
  L.push('');
  L.push('## 结构证明义务');
  L.push('');
  L.push('| 义务 | 主张 | 状态 | 说明 |');
  L.push('|---|---|---|---|');
  for (const o of result.proof.obligations) {
    L.push(`| \`${o.id}\` | ${o.claim} | ${o.status} | ${o.detail} |`);
  }
  L.push('');
  L.push('## 发现');
  L.push('');
  if (result.findings.length === 0) {
    L.push('无。');
  } else {
    L.push('| 规则 | 严重度 | 层级 | 标题 | 说明 |');
    L.push('|---|---|---|---|---|');
    for (const f of result.findings) {
      L.push(`| \`${f.code}\` | ${f.severity} | ${f.layer} | ${f.title} | ${f.message} |`);
    }
  }
  L.push('');
  if (result.witnesses.length > 0) {
    L.push('## 可复现令牌');
    L.push('');
    for (const w of result.witnesses) {
      L.push(`- \`${w.code}\` — ${scenarioLabel(w.witness)}；${w.message}`);
      L.push(`  - 声明：${claimsLabel(w.witness)}`);
      L.push(`  - 观测：${observationLabel(w.witness)}`);
      L.push(`  - 根因 dial：\`${w.witness.rootDial}\`（${w.witness.necessity}）`);
      L.push(`  - 令牌串：\`${w.witness.compact}\``);
    }
    L.push('');
  }
  return L.join('\n');
}

export function render(result, format, options = {}) {
  if (format === 'json') return renderJson(result);
  if (format === 'markdown' || format === 'md') return renderMarkdown(result);
  return renderText(result, options);
}

export { VERDICT_MARK, severityTag, VERDICTS, EXIT_CODES };
