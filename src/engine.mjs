// L1：确定性求值器 —— 给定「一份 JWT 验证策略」与「一个令牌呈现场景」，逐闸求值：
//
//   alg 闸   令牌头 alg 是否在 algorithms.allow 白名单内（精确匹配）；
//   key 闸   验证密钥从哪来：keys.source=trusted 只用受信任配置；jku / jwk / kid-path 会读令牌头
//            （带 jku 头 / 带内嵌 jwk / kid 不是 default 时）→ 取到攻击者自备的密钥；
//   sig 闸   按「算法族 × 密钥类型 × 密钥绑定 × 签名方式」判定签名是否通过：
//              · alg=none：无签名直接通过（只要 alg 闸放行）；
//              · 攻击者密钥（effective=attacker）：签名方式为 attacker 即通过；
//              · 受信任密钥 · HMAC 算法：keys.type=secret 时 trusted 签名通过；keys.type=public 时
//                只有 keys.binding=loose 且「用公钥字节做 HMAC 密钥」的签名（public-key-hmac）才通过
//                （算法混淆）；binding=enforced 直接拒绝；
//              · 受信任密钥 · 非对称算法：keys.type=public 且 trusted 签名通过；secret 密钥验不了非对称签名；
//   exp 闸   claims.requireExp=true 时必须带 exp 且 now ≤ exp + leewaySec（过期但落在容差内放行）；
//            requireExp=false 时整道闸跳过（过期 / 缺失 exp 的令牌都放行）；
//   nbf 闸   claims.requireNbf=true 时，带 nbf 的令牌必须满足 now ≥ nbf − leewaySec（缺失 nbf 不拒）；
//   aud 闸   claims.requireAud=true 时必须带 aud 且等于（或数组包含）期望受众；
//   iss 闸   claims.requireIss=true 时必须带 iss 且等于期望签发者。
//
// 放行 = 所有启用的闸依次通过；rejectedAt 记录第一个拒绝的闸（alg / sig / exp / nbf / aud / iss）。
// 不读文件、不看时钟、不访问网络。opaque dial 按安全默认值运行（弃权由结构证明与审计负责）。
import { ScenarioError } from './errors.mjs';
import {
  ALGORITHMS, SIGNATURES, isHmacAlg, isAsymAlg, compactToken, canonicalClaims, canonicalHeader,
} from './token.mjs';

// 与 policy.DEFAULTS 一致的安全默认值（engine 不 import policy，避免求值器与策略声明耦合；
// engine.test.mjs 断言两者逐项相等）。
export const DIAL_DEFAULTS = {
  'algorithms.allow': ['RS256'],
  'keys.type': 'public',
  'keys.binding': 'enforced',
  'keys.source': 'trusted',
  'claims.requireExp': true,
  'claims.requireNbf': true,
  'claims.requireAud': true,
  'claims.requireIss': true,
  'claims.leewaySec': 0,
};

export function effectiveDial(policy, name) {
  const [section, key] = name.split('.');
  const v = policy?.[section]?.[key];
  if (v === undefined || v === 'opaque') {
    const d = DIAL_DEFAULTS[name];
    return Array.isArray(d) ? [...d] : d;
  }
  return Array.isArray(v) ? [...v] : v;
}

export function allowOf(policy) {
  return effectiveDial(policy, 'algorithms.allow');
}

export function configOf(policy) {
  return {
    allow: allowOf(policy),
    type: effectiveDial(policy, 'keys.type'),
    binding: effectiveDial(policy, 'keys.binding'),
    source: effectiveDial(policy, 'keys.source'),
    requireExp: effectiveDial(policy, 'claims.requireExp'),
    requireNbf: effectiveDial(policy, 'claims.requireNbf'),
    requireAud: effectiveDial(policy, 'claims.requireAud'),
    requireIss: effectiveDial(policy, 'claims.requireIss'),
    leewaySec: effectiveDial(policy, 'claims.leewaySec'),
  };
}

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function normalizeClaims(raw) {
  if (raw === undefined) return {};
  if (!isPlainObject(raw)) throw new ScenarioError('token.claims 必须是对象');
  for (const k of ['exp', 'nbf']) {
    if (raw[k] !== undefined && !Number.isInteger(raw[k])) {
      throw new ScenarioError(`token.claims.${k} 必须是整数（Unix 秒，收到 ${JSON.stringify(raw[k])}）`);
    }
  }
  if (raw.aud !== undefined) {
    const ok = typeof raw.aud === 'string' || (Array.isArray(raw.aud) && raw.aud.every((x) => typeof x === 'string'));
    if (!ok) throw new ScenarioError('token.claims.aud 必须是字符串或字符串数组');
  }
  if (raw.iss !== undefined && typeof raw.iss !== 'string') {
    throw new ScenarioError('token.claims.iss 必须是字符串');
  }
  return canonicalClaims(raw);
}

export function normalizeScenario(scenario) {
  if (!isPlainObject(scenario)) throw new ScenarioError('场景必须是对象');
  const name = typeof scenario.name === 'string' && scenario.name.length > 0 ? scenario.name : 'scenario';
  if (!Number.isInteger(scenario.now)) throw new ScenarioError('now 必须是整数（Unix 秒）');
  if (!isPlainObject(scenario.expected)) throw new ScenarioError('expected 必须是 { audience, issuer } 对象');
  const { audience, issuer } = scenario.expected;
  if (typeof audience !== 'string' || audience.length === 0) throw new ScenarioError('expected.audience 必须是非空字符串');
  if (typeof issuer !== 'string' || issuer.length === 0) throw new ScenarioError('expected.issuer 必须是非空字符串');
  if (!isPlainObject(scenario.token)) throw new ScenarioError('token 必须是对象');
  const raw = scenario.token;
  if (!ALGORITHMS.includes(raw.alg)) {
    throw new ScenarioError(`token.alg 必须是 ${ALGORITHMS.join(' / ')} 之一（收到 ${JSON.stringify(raw.alg)}）`);
  }
  if (!SIGNATURES.includes(raw.signature)) {
    throw new ScenarioError(`token.signature 必须是 ${SIGNATURES.join(' / ')} 之一（收到 ${JSON.stringify(raw.signature)}）`);
  }
  const kid = raw.kid === undefined ? 'default' : raw.kid;
  if (typeof kid !== 'string' || kid.length === 0) throw new ScenarioError('token.kid 必须是非空字符串');
  const jku = raw.jku === undefined ? null : raw.jku;
  if (jku !== null && (typeof jku !== 'string' || jku.length === 0)) {
    throw new ScenarioError('token.jku 必须是 null 或非空字符串');
  }
  const jwk = raw.jwk === undefined ? false : raw.jwk;
  if (typeof jwk !== 'boolean') throw new ScenarioError('token.jwk 必须是布尔值');
  const claims = normalizeClaims(raw.claims);
  return {
    name,
    now: scenario.now,
    expected: { audience, issuer },
    token: { alg: raw.alg, kid, jku, jwk, claims, signature: raw.signature },
  };
}

export function verify(policy, scenario) {
  const sc = normalizeScenario(scenario);
  const cfg = configOf(policy);
  const { now, expected, token } = sc;
  const { alg } = token;
  const leeway = cfg.leewaySec;
  const unsigned = alg === 'none';

  // ── 闸 1：算法白名单 ──────────────────────────────────────────
  const algPassed = cfg.allow.includes(alg);

  // ── 闸 2：密钥来源（决定用受信任密钥还是攻击者密钥）──────────
  let effective = 'none';
  if (algPassed && !unsigned) {
    effective = 'trusted';
    if (cfg.source === 'jku' && token.jku !== null) effective = 'attacker';
    else if (cfg.source === 'jwk' && token.jwk === true) effective = 'attacker';
    else if (cfg.source === 'kid-path' && token.kid !== 'default') effective = 'attacker';
  }

  // ── 闸 3：签名 ────────────────────────────────────────────────
  let sigPassed = false;
  let confusion = false;
  if (algPassed) {
    if (unsigned) {
      sigPassed = true;
    } else if (effective === 'attacker') {
      sigPassed = token.signature === 'attacker';
    } else if (isHmacAlg(alg)) {
      if (cfg.type === 'secret') {
        sigPassed = token.signature === 'trusted';
      } else {
        confusion = token.signature === 'public-key-hmac';
        sigPassed = cfg.binding === 'loose' && confusion;
      }
    } else if (isAsymAlg(alg)) {
      sigPassed = cfg.type === 'public' && token.signature === 'trusted';
    }
  }
  const sigReached = algPassed && sigPassed;

  // ── 闸 4：exp ─────────────────────────────────────────────────
  const expVal = Number.isInteger(token.claims.exp) ? token.claims.exp : null;
  const expired = expVal !== null && expVal < now;
  let expPassed = sigReached;
  let leewayApplied = false;
  if (sigReached && cfg.requireExp) {
    if (expVal === null) {
      expPassed = false;
    } else {
      expPassed = now <= expVal + leeway;
      leewayApplied = expPassed && expired;
    }
  }

  // ── 闸 5：nbf ─────────────────────────────────────────────────
  const nbfVal = Number.isInteger(token.claims.nbf) ? token.claims.nbf : null;
  const future = nbfVal !== null && nbfVal > now;
  const expReached = sigReached && expPassed;
  let nbfPassed = expReached;
  if (expReached && cfg.requireNbf) {
    if (nbfVal === null) nbfPassed = true;
    else nbfPassed = now >= nbfVal - leeway;
  }

  // ── 闸 6：aud ─────────────────────────────────────────────────
  const audVal = token.claims.aud === undefined ? null : token.claims.aud;
  const nbfReached = expReached && nbfPassed;
  let audPassed = nbfReached;
  if (nbfReached && cfg.requireAud) {
    if (audVal === null) audPassed = false;
    else if (Array.isArray(audVal)) audPassed = audVal.includes(expected.audience);
    else audPassed = audVal === expected.audience;
  }

  // ── 闸 7：iss ─────────────────────────────────────────────────
  const issVal = token.claims.iss === undefined ? null : token.claims.iss;
  const audReached = nbfReached && audPassed;
  let issPassed = audReached;
  if (audReached && cfg.requireIss) issPassed = issVal === expected.issuer;

  let rejectedAt = null;
  if (!algPassed) rejectedAt = 'alg';
  else if (!sigPassed) rejectedAt = 'sig';
  else if (!expPassed) rejectedAt = 'exp';
  else if (!nbfPassed) rejectedAt = 'nbf';
  else if (!audPassed) rejectedAt = 'aud';
  else if (!issPassed) rejectedAt = 'iss';

  const gates = {
    alg: { active: true, reached: true, passed: algPassed, algorithm: alg, allowed: [...cfg.allow] },
    key: {
      active: !unsigned,
      reached: algPassed && !unsigned,
      passed: true,
      source: cfg.source,
      effective,
      configuredKind: cfg.type,
    },
    sig: {
      active: !unsigned,
      reached: algPassed && !unsigned,
      passed: algPassed && sigPassed,
      algorithm: alg,
      signature: token.signature,
      unsigned,
      confusion,
      keyKind: unsigned ? 'none' : (effective === 'attacker' ? 'attacker' : cfg.type),
    },
    exp: {
      active: cfg.requireExp,
      reached: sigReached,
      passed: expPassed,
      exp: expVal,
      expired,
      leewayApplied,
      leewaySec: leeway,
    },
    nbf: { active: cfg.requireNbf, reached: expReached, passed: nbfPassed, nbf: nbfVal, future, leewaySec: leeway },
    aud: { active: cfg.requireAud, reached: nbfReached, passed: audPassed, aud: audVal, expected: expected.audience },
    iss: { active: cfg.requireIss, reached: audReached, passed: issPassed, iss: issVal, expected: expected.issuer },
  };

  return {
    scenario: sc,
    accepted: rejectedAt === null,
    rejectedAt,
    gates,
    token,
    expected,
    compact: compactToken(token),
    header: canonicalHeader(token),
    config: { ...cfg, allow: [...cfg.allow] },
  };
}
