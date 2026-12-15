// L2：见证搜索 —— 构造**具体令牌呈现场景**，真的跑求值器（engine.verify），
// 只在「验证器接受 && 令牌确实越过了该规则码所声称的那道闸」时才出见证。
//
// ── 每条规则码配一个专用探针（铁律 24/83/160/161）────────────────
//   探针只在相关 dial 不是 opaque、且**自己的 dial 偏离默认值**时才构造场景；
//   mechanism 只读求值器的观测结果（各闸的 active / passed / expired / future / effective 等），
//   不看策略字段下结论。候选根因只有探针自己的那一个 dial（own）。
//   · controlled：只把 own 改回默认（安全）值，越界本身消失；
//   · masked：原策略上被别的偏离 dial 遮蔽（改回 own 仍越界）—— 隔离其它偏离 dial（保留 own 与
//     场景前提 dial：algorithms.allow / keys.type）后仍能独立复现，且再改回 own 后越界消失。
//
// ── 8 种见证形态与规则码一一对应（KIND_OF_CODE）──────────────────
//   形态表由 sync 门禁与规则表双向核对。
//
// ── 探针的构造（与 proof.mjs 的义务判据一一对偶，但这里靠真跑求值器确认）──
//   JW101  alg=none 的无签名令牌，声明全合法                       → 算法闸放行、签名闸无签名通过
//   JW102  HS256 令牌用公钥字节做 HMAC 密钥签名                   → 受信任公钥 · loose 绑定下混淆通过
//   JW103  alg 取白名单第一个非 none，攻击者密钥签名；按 source 带 jku / jwk / kid 穿越
//   JW104  exp = now − (leeway+1)（过期且超出容差），requireExp=false 跳过 exp 闸
//   JW105  exp = now − 301（过期 5 分钟零 1 秒），leewaySec > 300 的容差放行
//   JW106  nbf = now + 3600（尚未生效），requireNbf=false 跳过 nbf 闸
//   JW107  aud = 其他服务，requireAud=false 跳过 aud 闸
//   JW108  iss = 其他签发者，requireIss=false 跳过 iss 闸
import { verify } from './engine.mjs';
import { DEFAULTS, DIAL_NAMES, getDial, clonePolicy } from './policy.mjs';
import { isHmacAlg, isAsymAlg } from './token.mjs';

export const KIND_OF_CODE = {
  JW101: 'alg-none-accepted',
  JW102: 'key-type-confusion',
  JW103: 'untrusted-key-source',
  JW104: 'exp-unchecked',
  JW105: 'exp-leeway-excessive',
  JW106: 'nbf-unchecked',
  JW107: 'aud-unchecked',
  JW108: 'iss-unchecked',
};

export const ALL_DIALS = DIAL_NAMES;

// 场景常量（确定性：不读时钟、不访问网络）。
export const NOW = 1700000000;
export const EXPECTED_AUDIENCE = 'https://api.example.com';
export const EXPECTED_ISSUER = 'https://issuer.example';
export const OTHER_AUDIENCE = 'https://other.example';
export const EVIL_ISSUER = 'https://evil.example';
export const ATTACKER_JKU = 'https://attacker.example/jwks.json';
export const TRAVERSAL_KID = '../attacker';

// 场景前提 dial：决定「有没有令牌能通过算法闸 + 签名闸」的四个签名侧 dial。
// 隔离根因 dial 时保留它们 —— 否则 JW102 在默认 allow=[RS256] 下没有 HS256 可混淆、
// JW103 在默认 allow 下仍可复现，但 JW105 的「被 requireExp=false 遮蔽」在隔离后
// （requireExp 回到 true）必须仍有一条令牌能过签名闸，容差缺口才可独立复现：
// 通过路径由 allow / type / binding / source 共同决定，缺一个就可能造不出令牌。
const ACCEPT_DIALS = ['algorithms.allow', 'keys.type', 'keys.binding', 'keys.source'];
const SCENARIO_DIALS = new Set(ACCEPT_DIALS);

const eff = (policy, name) => {
  const v = getDial(policy, name);
  if (v === undefined || v === 'opaque') {
    const d = DEFAULTS[name];
    return Array.isArray(d) ? [...d] : d;
  }
  return Array.isArray(v) ? [...v] : v;
};

function sameValue(a, b) {
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((x, i) => x === b[i]);
  return a === b;
}

export function isDeviant(policy, name) {
  const v = getDial(policy, name);
  if (v === undefined || v === 'opaque') return false;
  return !sameValue(v, DEFAULTS[name]);
}

function defaultCopy(name) {
  const d = DEFAULTS[name];
  return Array.isArray(d) ? [...d] : d;
}

// 把某个 dial 改回默认（安全基线）值，其余 dial 原样复制。
export function resetDial(policy, name) {
  if (!DIAL_NAMES.includes(name)) throw new Error(`未知 dial：${name}`);
  const c = clonePolicy(policy);
  const [section, key] = name.split('.');
  c[section][key] = defaultCopy(name);
  return c;
}

// 隔离一个 dial：把它**以外**的行为 dial 都改回默认值（场景前提 dial 保留）。
export function isolateDial(policy, name) {
  if (!DIAL_NAMES.includes(name)) throw new Error(`未知 dial：${name}`);
  const c = clonePolicy(policy);
  for (const d of DIAL_NAMES) {
    if (d === name || SCENARIO_DIALS.has(d)) continue;
    const [section, key] = d.split('.');
    c[section][key] = defaultCopy(d);
  }
  return c;
}

function expected() {
  return { audience: EXPECTED_AUDIENCE, issuer: EXPECTED_ISSUER };
}

function baseClaims(over = {}) {
  return { sub: 'user-42', aud: EXPECTED_AUDIENCE, iss: EXPECTED_ISSUER, exp: NOW + 600, ...over };
}

function scenario(name, token) {
  return { name, now: NOW, expected: expected(), token };
}

// 在当前策略下构造一个能通过算法闸 + 签名闸的令牌骨架（按 dial 选最省事的通过路径）：
//   密钥来源不可信 → 攻击者密钥签白名单第一个非 none 算法；
//   受信任公钥 → 优先非对称算法 + trusted 签名；否则 loose 绑定下 HS256 + 公钥当 HMAC 密钥；
//   受信任共享密钥 → HMAC + trusted 签名；都不行再看 none。没有任何路径能过 → null。
export function acceptingToken(policy) {
  const allow = eff(policy, 'algorithms.allow');
  const type = eff(policy, 'keys.type');
  const binding = eff(policy, 'keys.binding');
  const source = eff(policy, 'keys.source');
  const nonNone = allow.filter((a) => a !== 'none');
  if (source !== 'trusted' && nonNone.length > 0) {
    return {
      alg: nonNone[0],
      kid: source === 'kid-path' ? TRAVERSAL_KID : 'default',
      jku: source === 'jku' ? ATTACKER_JKU : null,
      jwk: source === 'jwk',
      signature: 'attacker',
    };
  }
  if (type === 'public') {
    const asym = nonNone.find((a) => isAsymAlg(a));
    if (asym) return { alg: asym, kid: 'default', jku: null, jwk: false, signature: 'trusted' };
    const hmac = nonNone.find((a) => isHmacAlg(a));
    if (hmac && binding === 'loose') return { alg: hmac, kid: 'default', jku: null, jwk: false, signature: 'public-key-hmac' };
  } else {
    const hmac = nonNone.find((a) => isHmacAlg(a));
    if (hmac) return { alg: hmac, kid: 'default', jku: null, jwk: false, signature: 'trusted' };
  }
  if (allow.includes('none')) return { alg: 'none', kid: 'default', jku: null, jwk: false, signature: 'none' };
  return null;
}

function sourceLabel(token) {
  if (token.jku !== null) return `jku=${token.jku}`;
  if (token.jwk === true) return '内嵌 jwk 头';
  if (token.kid !== 'default') return `kid=${token.kid}`;
  return '受信任密钥';
}

// ── 专用探针表 ────────────────────────────────────────────────
// own：本规则码对应的根因 dial；relevant：探针构造依赖的 dial（任一为 opaque 就跳过，由证明层弃权）；
// mechanism：求值器观测结果必须显示出本 dial 的机制（不是碰巧被别的缺陷放行）。
function probes() {
  const P = (code, kind, own, relevant, build, mechanism, message) => ({
    code, kind, own, relevant, build, mechanism, message,
  });
  return [
    P('JW101', 'alg-none-accepted', 'algorithms.allow',
      ['algorithms.allow'],
      () => scenario('alg-none-unsigned', {
        alg: 'none', kid: 'default', jku: null, jwk: false, signature: 'none', claims: baseClaims(),
      }),
      (res) => res.accepted && res.gates.alg.passed === true && res.gates.sig.unsigned === true,
      (res) => `令牌 alg=none 不带任何签名，被验证器接受（算法闸允许 [${res.gates.alg.allowed.join(', ')}]）：algorithms.allow 含 none，无签名令牌无需密钥即通过签名闸`),

    P('JW102', 'key-type-confusion', 'keys.binding',
      ['keys.binding', 'keys.type', 'algorithms.allow'],
      (policy) => {
        const allow = eff(policy, 'algorithms.allow');
        const hmac = allow.find((a) => isHmacAlg(a));
        if (!hmac) return null;
        return scenario('alg-confusion-hmac-with-public-key', {
          alg: hmac, kid: 'default', jku: null, jwk: false, signature: 'public-key-hmac', claims: baseClaims(),
        });
      },
      (res) => res.accepted && res.gates.sig.confusion === true && res.gates.key.effective === 'trusted',
      (res) => `令牌 ${res.token.alg} 用公钥字节做 HMAC 密钥签名，被验证器接受（keys.type=public · keys.binding=loose）：算法族与密钥类型未绑定，公钥被当成了共享密钥`),

    P('JW103', 'untrusted-key-source', 'keys.source',
      ['keys.source', 'algorithms.allow'],
      (policy) => {
        const source = eff(policy, 'keys.source');
        const allow = eff(policy, 'algorithms.allow');
        const nonNone = allow.filter((a) => a !== 'none');
        if (nonNone.length === 0) return null;
        return scenario(`untrusted-key-${source}`, {
          alg: nonNone[0],
          kid: source === 'kid-path' ? TRAVERSAL_KID : 'default',
          jku: source === 'jku' ? ATTACKER_JKU : null,
          jwk: source === 'jwk',
          signature: 'attacker',
          claims: baseClaims(),
        });
      },
      (res) => res.accepted && res.gates.key.effective === 'attacker' && res.gates.sig.passed === true,
      (res) => `令牌 alg=${res.token.alg} 由攻击者自备密钥签名，验证器按令牌头（${sourceLabel(res.token)}）取到攻击者密钥并接受（keys.source=${res.gates.key.source}）`),

    P('JW104', 'exp-unchecked', 'claims.requireExp',
      ['claims.requireExp', ...ACCEPT_DIALS],
      (policy) => {
        const sig = acceptingToken(policy);
        if (!sig) return null;
        const leeway = eff(policy, 'claims.leewaySec');
        return scenario(`expired-${leeway + 1}s-ago`, { ...sig, claims: baseClaims({ exp: NOW - (leeway + 1) }) });
      },
      (res) => res.accepted && res.gates.exp.active === false && res.gates.exp.expired === true,
      (res) => `令牌 exp=${res.token.claims.exp} 已过期且超出容差（now=${res.scenario.now} · leewaySec=${res.config.leewaySec}），仍被验证器接受：claims.requireExp=false 跳过了 exp 闸`),

    P('JW105', 'exp-leeway-excessive', 'claims.leewaySec',
      ['claims.leewaySec', 'claims.requireExp', ...ACCEPT_DIALS],
      (policy) => {
        const sig = acceptingToken(policy);
        if (!sig) return null;
        return scenario('expired-301s-ago-within-leeway', { ...sig, claims: baseClaims({ exp: NOW - 301 }) });
      },
      (res) => res.accepted && res.gates.exp.expired === true
        && (res.gates.exp.leewayApplied === true || res.gates.exp.active === false),
      (res) => `令牌 exp=${res.token.claims.exp} 已过期 301 秒（now=${res.scenario.now}），仍被验证器接受：claims.leewaySec=${res.config.leewaySec} 让过期令牌在 exp + 容差 的窗口内继续放行`),

    P('JW106', 'nbf-unchecked', 'claims.requireNbf',
      ['claims.requireNbf', ...ACCEPT_DIALS],
      (policy) => {
        const sig = acceptingToken(policy);
        if (!sig) return null;
        return scenario('nbf-in-future', { ...sig, claims: baseClaims({ nbf: NOW + 3600, exp: NOW + 7200 }) });
      },
      (res) => res.accepted && res.gates.nbf.active === false && res.gates.nbf.future === true,
      (res) => `令牌 nbf=${res.token.claims.nbf} 尚未生效（now=${res.scenario.now}），仍被验证器接受：claims.requireNbf=false 跳过了 nbf 闸`),

    P('JW107', 'aud-unchecked', 'claims.requireAud',
      ['claims.requireAud', ...ACCEPT_DIALS],
      (policy) => {
        const sig = acceptingToken(policy);
        if (!sig) return null;
        return scenario('aud-other-service', { ...sig, claims: baseClaims({ aud: OTHER_AUDIENCE }) });
      },
      (res) => res.accepted && res.gates.aud.active === false && res.gates.aud.aud !== res.expected.audience,
      (res) => `令牌 aud=${res.token.claims.aud} 不是本服务期望的受众（${res.expected.audience}），仍被验证器接受：claims.requireAud=false 跳过了 aud 闸`),

    P('JW108', 'iss-unchecked', 'claims.requireIss',
      ['claims.requireIss', ...ACCEPT_DIALS],
      (policy) => {
        const sig = acceptingToken(policy);
        if (!sig) return null;
        return scenario('iss-other-issuer', { ...sig, claims: baseClaims({ iss: EVIL_ISSUER }) });
      },
      (res) => res.accepted && res.gates.iss.active === false && res.gates.iss.iss !== res.expected.issuer,
      (res) => `令牌 iss=${res.token.claims.iss} 不是受信任签发者（${res.expected.issuer}），仍被验证器接受：claims.requireIss=false 跳过了 iss 闸`),
  ];
}

// 越界（breach）：验证器接受 && 令牌真的越过了该规则码声称的那道闸。返回 { scenario, res } 或 null。
function breachFor(probe, policy) {
  if (getDial(policy, probe.own) === 'opaque') return null;
  const sc = probe.build(policy);
  if (!sc) return null;
  let res;
  try {
    res = verify(policy, sc);
  } catch {
    return null;
  }
  if (!(res.accepted && probe.mechanism(res))) return null;
  return { scenario: sc, res };
}

// 必要性归因（候选根因只有探针自己的 dial）：
//   controlled —— 只把 own 改回默认（安全）值，越界本身消失；
//   masked —— 原策略上被别的偏离 dial 遮蔽（改回 own 仍越界）；隔离其它偏离 dial 后仍能独立复现，
//              且再改回 own 后越界消失。
function necessityOf(probe, policy) {
  if (!isDeviant(policy, probe.own)) return null;
  if (!breachFor(probe, resetDial(policy, probe.own))) return { root: probe.own, necessity: 'controlled' };
  const iso = isolateDial(policy, probe.own);
  if (isDeviant(iso, probe.own) && breachFor(probe, iso) && !breachFor(probe, resetDial(iso, probe.own))) {
    return { root: probe.own, necessity: 'masked' };
  }
  return null;
}

export function collectWitnesses(policy) {
  const out = [];
  for (const probe of probes()) {
    if (probe.relevant.some((name) => getDial(policy, name) === 'opaque')) continue;
    if (!isDeviant(policy, probe.own)) continue;
    const base = breachFor(probe, policy);
    if (!base) continue;
    const nec = necessityOf(probe, policy);
    if (!nec) continue;
    const evalPolicy = nec.necessity === 'masked' ? isolateDial(policy, nec.root) : policy;
    const fin = breachFor(probe, evalPolicy);
    if (!fin) continue;
    const res = fin.res;
    out.push({
      code: probe.code,
      message: probe.message(res),
      witness: {
        kind: KIND_OF_CODE[probe.code],
        rootDial: nec.root,
        necessity: nec.necessity,
        scenario: fin.scenario,
        token: res.token,
        expected: res.expected,
        compact: res.compact,
        accepted: res.accepted,
        rejectedAt: res.rejectedAt,
        gates: res.gates,
        config: res.config,
      },
    });
  }
  return out;
}
