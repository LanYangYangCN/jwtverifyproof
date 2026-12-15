#!/usr/bin/env node
// 门禁⑥：与独立重实现交叉验证。
//
// 本工具的核心主张是「求值器按策略 dial 逐闸求值、每条见证都真的复现了它声称的越界、结论由发现独立决定」。
// 这些主张不能由实现自己证明，所以这里用 **不经过 proof.mjs / witness.mjs / engine.mjs / token.mjs 的编码**
// 独立路径逐点对账：
//
//   A. 语义向量表：手写期望（接受 / 在第几道闸被拒）↔ 独立参考求值器 ↔ engine.verify；
//   B. engine.verify vs 独立重写的参考求值器：策略网格（算法白名单 × 密钥三 dial × 声明四闸 × 容差档）
//      × 19 个令牌场景逐字段比对（accepted / rejectedAt / effective / confusion / expired / leewayApplied / future …）；
//   C. 见证复核：每条见证用参考求值器重跑 + 独立机制谓词确认它真的越界，必要性归因（controlled / masked）
//      由参考实现完整重算；令牌紧凑串独立重新编码后逐字节比对；
//   D. 结论 / 退出码 / opaque dial 列表 / 结构证明义务 / 发现集合与顺序由策略独立重算；
//   E. 策略网格不变量：全部网格策略不抛错、不出现两层矛盾 JW112、结论与发现一致、结构证明义务与参考重算一致；
//   F. 受控实验：把被对账的对象改坏，对账器必须报红（不是只会打印「一致」的机器）。

import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  verify, validatePolicy, auditPolicy, RULES, RULES_BY_CODE, exitCodeForVerdict,
} from '../src/index.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..');
const FIX = join(ROOT, 'examples', 'fixtures');
const SCHEMA = 'jwtverifyproof.policy.v1';

// ── 独立参照实现（不 import proof.mjs / witness.mjs / engine.mjs / token.mjs）──
// 自己的默认值表、自己的求值器、自己的义务推导、自己的探针构造与归因。
const REF_DIALS = [
  'algorithms.allow', 'keys.type', 'keys.binding', 'keys.source',
  'claims.requireExp', 'claims.requireNbf', 'claims.requireAud', 'claims.requireIss', 'claims.leewaySec',
];
const REF_DEFAULTS = {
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
const REF_ALGS = ['none', 'HS256', 'RS256', 'ES256'];
const REF_HMAC = ['HS256'];
const REF_ASYM = ['RS256', 'ES256'];
const REF_SAFE_LEEWAY = 300;
const REF_ACCEPT_DIALS = ['algorithms.allow', 'keys.type', 'keys.binding', 'keys.source'];
const REF_ACCEPT_SET = new Set(REF_ACCEPT_DIALS);
const REF_RULES = {
  JW101: { layer: 'alg', severity: 'critical', kind: 'alg-none-accepted' },
  JW102: { layer: 'key', severity: 'critical', kind: 'key-type-confusion' },
  JW103: { layer: 'key', severity: 'critical', kind: 'untrusted-key-source' },
  JW104: { layer: 'claims', severity: 'error', kind: 'exp-unchecked' },
  JW105: { layer: 'clock', severity: 'error', kind: 'exp-leeway-excessive' },
  JW106: { layer: 'claims', severity: 'error', kind: 'nbf-unchecked' },
  JW107: { layer: 'claims', severity: 'error', kind: 'aud-unchecked' },
  JW108: { layer: 'claims', severity: 'error', kind: 'iss-unchecked' },
  JW111: { layer: 'meta', severity: 'unproven', kind: null },
  JW112: { layer: 'meta', severity: 'unproven', kind: null },
};
const REF_ORDER = Object.keys(REF_RULES);
const REF_EXIT = { sound: 0, bypassable: 1, unproven: 3 };
const REF_NOW = 1700000000;
const REF_AUD = 'https://api.example.com';
const REF_ISS = 'https://issuer.example';
const REF_OTHER_AUD = 'https://other.example';
const REF_EVIL_ISS = 'https://evil.example';
const REF_ATTACKER_JKU = 'https://attacker.example/jwks.json';
const REF_TRAVERSAL_KID = '../attacker';

function refGet(policy, name) {
  const [s, k] = name.split('.');
  return policy?.[s]?.[k];
}
function refCopy(v) {
  return Array.isArray(v) ? [...v] : v;
}
function refEffective(policy, name) {
  const v = refGet(policy, name);
  return v === undefined || v === 'opaque' ? refCopy(REF_DEFAULTS[name]) : refCopy(v);
}
function refDeviant(policy, name) {
  const v = refGet(policy, name);
  if (v === undefined || v === 'opaque') return false;
  const d = REF_DEFAULTS[name];
  if (Array.isArray(v) && Array.isArray(d)) return v.length !== d.length || v.some((x, i) => x !== d[i]);
  return v !== d;
}
function refClone(policy) {
  return {
    ...policy,
    algorithms: { ...policy.algorithms, allow: refCopy(policy.algorithms?.allow ?? REF_DEFAULTS['algorithms.allow']) },
    keys: { ...policy.keys },
    claims: { ...policy.claims },
  };
}
function refSetDial(policy, name, value) {
  const c = refClone(policy);
  const [s, k] = name.split('.');
  c[s][k] = refCopy(value);
  return c;
}
function refReset(policy, name) {
  return refSetDial(policy, name, REF_DEFAULTS[name]);
}
function refIsolate(policy, name) {
  const c = refClone(policy);
  for (const d of REF_DIALS) {
    if (d === name || REF_ACCEPT_SET.has(d)) continue;
    const [s, k] = d.split('.');
    c[s][k] = refCopy(REF_DEFAULTS[d]);
  }
  return c;
}
function refOpaque(policy) {
  return REF_DIALS.filter((d) => refGet(policy, d) === 'opaque');
}
function refCfg(policy) {
  return {
    allow: refEffective(policy, 'algorithms.allow'),
    type: refEffective(policy, 'keys.type'),
    binding: refEffective(policy, 'keys.binding'),
    source: refEffective(policy, 'keys.source'),
    requireExp: refEffective(policy, 'claims.requireExp'),
    requireNbf: refEffective(policy, 'claims.requireNbf'),
    requireAud: refEffective(policy, 'claims.requireAud'),
    requireIss: refEffective(policy, 'claims.requireIss'),
    leewaySec: refEffective(policy, 'claims.leewaySec'),
  };
}

// 独立重写的参考求值器：按九条 dial 逐闸求值，输出与 engine 同形的投影。
function refVerify(policy, scenario) {
  const cfg = refCfg(policy);
  const { now, expected, token: t } = scenario;
  const kid = t.kid === undefined ? 'default' : t.kid;
  const jku = t.jku === undefined ? null : t.jku;
  const jwk = t.jwk === undefined ? false : t.jwk;
  const claims = t.claims ?? {};
  const { alg, signature } = t;
  const unsigned = alg === 'none';
  const leeway = cfg.leewaySec;

  const algPassed = cfg.allow.includes(alg);

  let effective = 'none';
  if (algPassed && !unsigned) {
    const fromHeader = (cfg.source === 'jku' && jku !== null)
      || (cfg.source === 'jwk' && jwk === true)
      || (cfg.source === 'kid-path' && kid !== 'default');
    effective = fromHeader ? 'attacker' : 'trusted';
  }

  let sigPassed = false;
  let confusion = false;
  if (algPassed) {
    if (unsigned) {
      sigPassed = true;
    } else if (effective === 'attacker') {
      sigPassed = signature === 'attacker';
    } else if (REF_HMAC.includes(alg)) {
      if (cfg.type === 'secret') {
        sigPassed = signature === 'trusted';
      } else {
        confusion = signature === 'public-key-hmac';
        sigPassed = cfg.binding === 'loose' && confusion;
      }
    } else if (REF_ASYM.includes(alg)) {
      sigPassed = cfg.type === 'public' && signature === 'trusted';
    }
  }
  const sigReached = algPassed && sigPassed;

  const expVal = Number.isInteger(claims.exp) ? claims.exp : null;
  const expired = expVal !== null && expVal < now;
  let expPassed = sigReached;
  let leewayApplied = false;
  if (sigReached && cfg.requireExp) {
    if (expVal === null) expPassed = false;
    else {
      expPassed = now <= expVal + leeway;
      leewayApplied = expPassed && expired;
    }
  }

  const nbfVal = Number.isInteger(claims.nbf) ? claims.nbf : null;
  const future = nbfVal !== null && nbfVal > now;
  const expReached = sigReached && expPassed;
  let nbfPassed = expReached;
  if (expReached && cfg.requireNbf) {
    if (nbfVal === null) nbfPassed = true;
    else nbfPassed = now >= nbfVal - leeway;
  }

  const audVal = claims.aud === undefined ? null : claims.aud;
  const nbfReached = expReached && nbfPassed;
  let audPassed = nbfReached;
  if (nbfReached && cfg.requireAud) {
    if (audVal === null) audPassed = false;
    else if (Array.isArray(audVal)) audPassed = audVal.includes(expected.audience);
    else audPassed = audVal === expected.audience;
  }

  const issVal = claims.iss === undefined ? null : claims.iss;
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

  return {
    accepted: rejectedAt === null,
    rejectedAt,
    effective,
    confusion,
    expired,
    leewayApplied,
    future,
    unsigned,
    active: { exp: cfg.requireExp, nbf: cfg.requireNbf, aud: cfg.requireAud, iss: cfg.requireIss },
    passed: { exp: expPassed, nbf: nbfPassed, aud: audPassed, iss: issPassed },
  };
}

function engineOutcome(res) {
  return {
    accepted: res.accepted,
    rejectedAt: res.rejectedAt,
    effective: res.gates.key.effective,
    confusion: res.gates.sig.confusion,
    expired: res.gates.exp.expired,
    leewayApplied: res.gates.exp.leewayApplied,
    future: res.gates.nbf.future,
    unsigned: res.gates.sig.unsigned,
    active: {
      exp: res.gates.exp.active, nbf: res.gates.nbf.active, aud: res.gates.aud.active, iss: res.gates.iss.active,
    },
    passed: {
      exp: res.gates.exp.passed, nbf: res.gates.nbf.passed, aud: res.gates.aud.passed, iss: res.gates.iss.passed,
    },
  };
}

const stable = (v) => JSON.stringify(v);

// 参考接受路径：能否构造出一个通过算法闸 + 签名闸的令牌。
function refAcceptingPath(policy) {
  const allow = refEffective(policy, 'algorithms.allow');
  const type = refEffective(policy, 'keys.type');
  const binding = refEffective(policy, 'keys.binding');
  const source = refEffective(policy, 'keys.source');
  if (allow.length === 0) return false;
  if (allow.includes('none')) return true;
  if (source !== 'trusted') return true;
  const asym = allow.some((a) => REF_ASYM.includes(a));
  const hmac = allow.some((a) => REF_HMAC.includes(a));
  return type === 'public' ? (asym || (binding === 'loose' && hmac)) : hmac;
}

// 独立重写的义务推导：与 proof.mjs 的八条义务同判据（只读 dial，不构造令牌）。
function refObligations(policy) {
  const opaque = refOpaque(policy);
  const out = [];
  const add = (id, status, detail) => out.push({ id, status, detail });
  for (const name of opaque) add(`OPAQUE-${name}`, 'unproven', `${name} 标为 opaque：该处行为未声明，无法证明`);
  const isOpaque = (n) => refGet(policy, n) === 'opaque';
  const blocked = (id, names) => {
    const list = names.filter(isOpaque);
    if (list.length === 0) return false;
    add(id, 'unproven', `${list.join('、')} 标为 opaque：该义务无法证明`);
    return true;
  };
  const allow = refEffective(policy, 'algorithms.allow');

  if (!blocked('P-ALG-NONE', ['algorithms.allow'])) {
    if (allow.includes('none')) add('P-ALG-NONE', 'unsound', 'allow 含 none');
    else add('P-ALG-NONE', 'sound', 'allow 不含 none');
  }
  if (!blocked('P-KEY-BINDING', ['keys.binding'])) {
    const binding = refEffective(policy, 'keys.binding');
    if (binding === 'enforced') add('P-KEY-BINDING', 'sound', 'enforced');
    else if (!blocked('P-KEY-BINDING', ['keys.type', 'algorithms.allow'])) {
      const type = refEffective(policy, 'keys.type');
      if (type !== 'public') add('P-KEY-BINDING', 'sound', 'secret 无公钥可混淆');
      else if (!allow.some((a) => REF_HMAC.includes(a))) add('P-KEY-BINDING', 'sound', '不含 HMAC 算法');
      else add('P-KEY-BINDING', 'unsound', 'loose + public + HMAC');
    }
  }
  if (!blocked('P-KEY-SOURCE', ['keys.source'])) {
    const source = refEffective(policy, 'keys.source');
    if (source === 'trusted') add('P-KEY-SOURCE', 'sound', 'trusted');
    else if (!blocked('P-KEY-SOURCE', ['algorithms.allow'])) {
      const nonNone = allow.filter((a) => a !== 'none');
      if (nonNone.length === 0) add('P-KEY-SOURCE', 'sound', '无需验签算法（休眠）');
      else add('P-KEY-SOURCE', 'unsound', `source=${source}`);
    }
  }
  if (!blocked('P-EXP-REQUIRED', ['claims.requireExp'])) {
    if (refEffective(policy, 'claims.requireExp') === true) add('P-EXP-REQUIRED', 'sound', 'requireExp=true');
    else if (!blocked('P-EXP-REQUIRED', REF_ACCEPT_DIALS)) {
      add('P-EXP-REQUIRED', refAcceptingPath(policy) ? 'unsound' : 'sound', 'requireExp=false');
    }
  }
  if (!blocked('P-LEEWAY-BOUND', ['claims.leewaySec'])) {
    const leeway = refEffective(policy, 'claims.leewaySec');
    if (leeway <= REF_SAFE_LEEWAY) add('P-LEEWAY-BOUND', 'sound', `leeway=${leeway}`);
    else if (!blocked('P-LEEWAY-BOUND', ['claims.requireExp', ...REF_ACCEPT_DIALS])) {
      add('P-LEEWAY-BOUND', refAcceptingPath(policy) ? 'unsound' : 'sound', `leeway=${leeway}`);
    }
  }
  const boolClaims = [
    ['P-NBF-CHECKED', 'claims.requireNbf'],
    ['P-AUD-CHECKED', 'claims.requireAud'],
    ['P-ISS-CHECKED', 'claims.requireIss'],
  ];
  for (const [id, dial] of boolClaims) {
    if (blocked(id, [dial])) continue;
    if (refEffective(policy, dial) === true) add(id, 'sound', `${dial}=true`);
    else if (!blocked(id, REF_ACCEPT_DIALS)) {
      add(id, refAcceptingPath(policy) ? 'unsound' : 'sound', `${dial}=false`);
    }
  }
  const statuses = out.map((o) => o.status);
  const status = statuses.includes('unsound') ? 'unsound' : (statuses.includes('unproven') ? 'proven-or-opaque' : 'sound');
  return { out, status: status === 'proven-or-opaque' ? 'unproven' : status };
}

// ── 独立探针表（构造具体令牌场景 + 机制谓词都独立重写）────────────────
const baseClaims = (over = {}) => ({ sub: 'user-42', aud: REF_AUD, iss: REF_ISS, exp: REF_NOW + 600, ...over });
function refScenario(name, token) {
  return {
    name, now: REF_NOW, expected: { audience: REF_AUD, issuer: REF_ISS }, token: { ...token, claims: token.claims ?? baseClaims() },
  };
}

function refAcceptingToken(policy) {
  const allow = refEffective(policy, 'algorithms.allow');
  const type = refEffective(policy, 'keys.type');
  const binding = refEffective(policy, 'keys.binding');
  const source = refEffective(policy, 'keys.source');
  const nonNone = allow.filter((a) => a !== 'none');
  if (source !== 'trusted' && nonNone.length > 0) {
    return {
      alg: nonNone[0],
      kid: source === 'kid-path' ? REF_TRAVERSAL_KID : 'default',
      jku: source === 'jku' ? REF_ATTACKER_JKU : null,
      jwk: source === 'jwk',
      signature: 'attacker',
    };
  }
  if (type === 'public') {
    const asym = nonNone.find((a) => REF_ASYM.includes(a));
    if (asym) return { alg: asym, kid: 'default', jku: null, jwk: false, signature: 'trusted' };
    const hmac = nonNone.find((a) => REF_HMAC.includes(a));
    if (hmac && binding === 'loose') return { alg: hmac, kid: 'default', jku: null, jwk: false, signature: 'public-key-hmac' };
  } else {
    const hmac = nonNone.find((a) => REF_HMAC.includes(a));
    if (hmac) return { alg: hmac, kid: 'default', jku: null, jwk: false, signature: 'trusted' };
  }
  if (allow.includes('none')) return { alg: 'none', kid: 'default', jku: null, jwk: false, signature: 'none' };
  return null;
}

const REF_PROBES = [
  {
    code: 'JW101', own: 'algorithms.allow', relevant: ['algorithms.allow'],
    build: () => refScenario('alg-none-unsigned', { alg: 'none', kid: 'default', jku: null, jwk: false, signature: 'none' }),
    mechanism: (sc, r) => r.accepted && r.unsigned,
  },
  {
    code: 'JW102', own: 'keys.binding', relevant: ['keys.binding', 'keys.type', 'algorithms.allow'],
    build: (policy) => {
      const hmac = refEffective(policy, 'algorithms.allow').find((a) => REF_HMAC.includes(a));
      if (!hmac) return null;
      return refScenario('alg-confusion-hmac-with-public-key', {
        alg: hmac, kid: 'default', jku: null, jwk: false, signature: 'public-key-hmac',
      });
    },
    mechanism: (sc, r) => r.accepted && r.confusion && r.effective === 'trusted',
  },
  {
    code: 'JW103', own: 'keys.source', relevant: ['keys.source', 'algorithms.allow'],
    build: (policy) => {
      const source = refEffective(policy, 'keys.source');
      const nonNone = refEffective(policy, 'algorithms.allow').filter((a) => a !== 'none');
      if (nonNone.length === 0) return null;
      return refScenario(`untrusted-key-${source}`, {
        alg: nonNone[0],
        kid: source === 'kid-path' ? REF_TRAVERSAL_KID : 'default',
        jku: source === 'jku' ? REF_ATTACKER_JKU : null,
        jwk: source === 'jwk',
        signature: 'attacker',
      });
    },
    mechanism: (sc, r) => r.accepted && r.effective === 'attacker',
  },
  {
    code: 'JW104', own: 'claims.requireExp', relevant: ['claims.requireExp', ...REF_ACCEPT_DIALS],
    build: (policy) => {
      const sig = refAcceptingToken(policy);
      if (!sig) return null;
      const leeway = refEffective(policy, 'claims.leewaySec');
      return refScenario(`expired-${leeway + 1}s-ago`, { ...sig, claims: baseClaims({ exp: REF_NOW - (leeway + 1) }) });
    },
    mechanism: (sc, r) => r.accepted && r.active.exp === false && r.expired === true,
  },
  {
    code: 'JW105', own: 'claims.leewaySec', relevant: ['claims.leewaySec', 'claims.requireExp', ...REF_ACCEPT_DIALS],
    build: (policy) => {
      const sig = refAcceptingToken(policy);
      if (!sig) return null;
      return refScenario('expired-301s-ago-within-leeway', { ...sig, claims: baseClaims({ exp: REF_NOW - 301 }) });
    },
    mechanism: (sc, r) => r.accepted && r.expired === true && (r.leewayApplied === true || r.active.exp === false),
  },
  {
    code: 'JW106', own: 'claims.requireNbf', relevant: ['claims.requireNbf', ...REF_ACCEPT_DIALS],
    build: (policy) => {
      const sig = refAcceptingToken(policy);
      if (!sig) return null;
      return refScenario('nbf-in-future', { ...sig, claims: baseClaims({ nbf: REF_NOW + 3600, exp: REF_NOW + 7200 }) });
    },
    mechanism: (sc, r) => r.accepted && r.active.nbf === false && r.future === true,
  },
  {
    code: 'JW107', own: 'claims.requireAud', relevant: ['claims.requireAud', ...REF_ACCEPT_DIALS],
    build: (policy) => {
      const sig = refAcceptingToken(policy);
      if (!sig) return null;
      return refScenario('aud-other-service', { ...sig, claims: baseClaims({ aud: REF_OTHER_AUD }) });
    },
    mechanism: (sc, r) => r.accepted && r.active.aud === false && sc.token.claims.aud !== REF_AUD,
  },
  {
    code: 'JW108', own: 'claims.requireIss', relevant: ['claims.requireIss', ...REF_ACCEPT_DIALS],
    build: (policy) => {
      const sig = refAcceptingToken(policy);
      if (!sig) return null;
      return refScenario('iss-other-issuer', { ...sig, claims: baseClaims({ iss: REF_EVIL_ISS }) });
    },
    mechanism: (sc, r) => r.accepted && r.active.iss === false && sc.token.claims.iss !== REF_ISS,
  },
];
const REF_PROBE_BY_CODE = Object.fromEntries(REF_PROBES.map((p) => [p.code, p]));

// 纯越界检查（不要求 own dial 偏离默认）：归因实验里重置 own 后仍要用它判断越界是否消失。
function refBreachRaw(probe, policy) {
  const sc = probe.build(policy);
  if (!sc) return null;
  let r;
  try {
    r = refVerify(policy, sc);
  } catch {
    return null;
  }
  if (!(r.accepted && probe.mechanism(sc, r))) return null;
  return { scenario: sc, res: r };
}

function refBreach(probe, policy) {
  if (refGet(policy, probe.own) === 'opaque') return null;
  if (probe.relevant.some((n) => refGet(policy, n) === 'opaque')) return null;
  if (!refDeviant(policy, probe.own)) return null;
  return refBreachRaw(probe, policy);
}

function refNecessity(probe, policy) {
  if (!refDeviant(policy, probe.own)) return null;
  if (!refBreachRaw(probe, refReset(policy, probe.own))) return { root: probe.own, necessity: 'controlled' };
  const iso = refIsolate(policy, probe.own);
  if (refDeviant(iso, probe.own) && refBreachRaw(probe, iso) && !refBreachRaw(probe, refReset(iso, probe.own))) {
    return { root: probe.own, necessity: 'masked' };
  }
  return null;
}

// 参考发现集合：规则表顺序，带见证的 8 条 + opaque 的 JW111。
function refExpectedFindings(policy) {
  const codes = [];
  for (const probe of REF_PROBES) {
    if (refBreach(probe, policy) && refNecessity(probe, policy)) codes.push(probe.code);
  }
  if (refOpaque(policy).length > 0) codes.push('JW111');
  return codes.sort((a, b) => REF_ORDER.indexOf(a) - REF_ORDER.indexOf(b));
}

function refVerdict(codes) {
  if (codes.some((c) => REF_RULES[c]?.severity === 'critical' || REF_RULES[c]?.severity === 'error')) return 'bypassable';
  if (codes.some((c) => REF_RULES[c]?.severity === 'unproven')) return 'unproven';
  return 'sound';
}

// 独立的紧凑令牌编码（不 import token.mjs）：头 / 声明固定键序 + base64url。
function refCompact(t) {
  const b = (x) => Buffer.from(JSON.stringify(x), 'utf8').toString('base64url');
  const raw = (s) => Buffer.from(s, 'utf8').toString('base64url');
  const header = { alg: t.alg, typ: 'JWT' };
  if (t.kid !== 'default') header.kid = t.kid;
  if (t.jku !== null) header.jku = t.jku;
  if (t.jwk === true) header.jwk = { kty: 'RSA', n: 'attacker-key', e: 'AQAB' };
  const order = ['sub', 'iss', 'aud', 'nbf', 'exp'];
  const claims = {};
  for (const k of order) if (t.claims[k] !== undefined) claims[k] = t.claims[k];
  for (const k of Object.keys(t.claims).sort()) {
    if (!order.includes(k) && t.claims[k] !== undefined) claims[k] = t.claims[k];
  }
  const sig = t.signature === 'none' ? '' : raw(`sig:${t.signature}`);
  return `${b(header)}.${b(claims)}.${sig}`;
}

// ── A. 语义向量表（手写期望）────────────────────────────────────────
function scenarioOf(over = {}) {
  const token = { alg: 'RS256', kid: 'default', jku: null, jwk: false, signature: 'trusted', claims: baseClaims(), ...(over.token ?? {}) };
  return { name: over.name ?? 'vector', now: over.now ?? REF_NOW, expected: { audience: REF_AUD, issuer: REF_ISS }, token };
}
function policyOf(over = {}) {
  return {
    schema: SCHEMA,
    name: 'vector',
    algorithms: { allow: ['RS256'], ...(over.algorithms ?? {}) },
    keys: { type: 'public', binding: 'enforced', source: 'trusted', ...(over.keys ?? {}) },
    claims: { requireExp: true, requireNbf: true, requireAud: true, requireIss: true, leewaySec: 0, ...(over.claims ?? {}) },
  };
}

const VECTORS = [
  { tag: '严格策略 + RS256 trusted 有效令牌', policy: policyOf(), scenario: scenarioOf(), want: { accepted: true, rejectedAt: null } },
  { tag: 'allow 含 none + alg=none 无签名', policy: policyOf({ algorithms: { allow: ['RS256', 'none'] } }), scenario: scenarioOf({ token: { alg: 'none', signature: 'none' } }), want: { accepted: true, rejectedAt: null } },
  { tag: 'allow=[RS256] 时 alg=none 在算法闸被拒', policy: policyOf(), scenario: scenarioOf({ token: { alg: 'none', signature: 'none' } }), want: { accepted: false, rejectedAt: 'alg' } },
  { tag: 'HS256 不在白名单 → alg 闸', policy: policyOf(), scenario: scenarioOf({ token: { alg: 'HS256' } }), want: { accepted: false, rejectedAt: 'alg' } },
  { tag: 'HS256 + 公钥 + loose + public-key-hmac → 接受（算法混淆）', policy: policyOf({ algorithms: { allow: ['HS256'] }, keys: { binding: 'loose' } }), scenario: scenarioOf({ token: { alg: 'HS256', signature: 'public-key-hmac' } }), want: { accepted: true, rejectedAt: null } },
  { tag: '同场景 binding=enforced → sig 闸', policy: policyOf({ algorithms: { allow: ['HS256'] }, keys: { binding: 'enforced' } }), scenario: scenarioOf({ token: { alg: 'HS256', signature: 'public-key-hmac' } }), want: { accepted: false, rejectedAt: 'sig' } },
  { tag: 'HS256 + secret + trusted → 接受', policy: policyOf({ algorithms: { allow: ['HS256'] }, keys: { type: 'secret' } }), scenario: scenarioOf({ token: { alg: 'HS256', signature: 'trusted' } }), want: { accepted: true, rejectedAt: null } },
  { tag: 'RS256 + secret → sig 闸（共享密钥验不了非对称签名）', policy: policyOf({ keys: { type: 'secret' } }), scenario: scenarioOf(), want: { accepted: false, rejectedAt: 'sig' } },
  { tag: 'HS256 + public + loose 但签名为 trusted → sig 闸', policy: policyOf({ algorithms: { allow: ['HS256'] }, keys: { binding: 'loose' } }), scenario: scenarioOf({ token: { alg: 'HS256', signature: 'trusted' } }), want: { accepted: false, rejectedAt: 'sig' } },
  { tag: 'source=jku + 令牌头带 jku + attacker 签名 → 接受', policy: policyOf({ keys: { source: 'jku' } }), scenario: scenarioOf({ token: { jku: REF_ATTACKER_JKU, signature: 'attacker' } }), want: { accepted: true, rejectedAt: null } },
  { tag: 'source=jku + 令牌头无 jku → 仍用受信任密钥（trusted 签名接受）', policy: policyOf({ keys: { source: 'jku' } }), scenario: scenarioOf(), want: { accepted: true, rejectedAt: null } },
  { tag: 'source=jku + 令牌头带 jku 但用 trusted 签名 → sig 闸', policy: policyOf({ keys: { source: 'jku' } }), scenario: scenarioOf({ token: { jku: REF_ATTACKER_JKU, signature: 'trusted' } }), want: { accepted: false, rejectedAt: 'sig' } },
  { tag: 'source=jwk + 内嵌 jwk + attacker → 接受', policy: policyOf({ keys: { source: 'jwk' } }), scenario: scenarioOf({ token: { jwk: true, signature: 'attacker' } }), want: { accepted: true, rejectedAt: null } },
  { tag: 'source=kid-path + kid 穿越 + attacker → 接受', policy: policyOf({ keys: { source: 'kid-path' } }), scenario: scenarioOf({ token: { kid: REF_TRAVERSAL_KID, signature: 'attacker' } }), want: { accepted: true, rejectedAt: null } },
  { tag: 'exp 已过 1 秒（leeway 0）→ exp 闸', policy: policyOf(), scenario: scenarioOf({ token: { claims: baseClaims({ exp: REF_NOW - 1 }) } }), want: { accepted: false, rejectedAt: 'exp' } },
  { tag: 'exp == now 边界 → 接受（now ≤ exp）', policy: policyOf(), scenario: scenarioOf({ token: { claims: baseClaims({ exp: REF_NOW }) } }), want: { accepted: true, rejectedAt: null } },
  { tag: 'leeway=300 且 exp=now−300 边界 → 接受', policy: policyOf({ claims: { leewaySec: 300 } }), scenario: scenarioOf({ token: { claims: baseClaims({ exp: REF_NOW - 300 }) } }), want: { accepted: true, rejectedAt: null } },
  { tag: 'leeway=300 且 exp=now−301 → exp 闸', policy: policyOf({ claims: { leewaySec: 300 } }), scenario: scenarioOf({ token: { claims: baseClaims({ exp: REF_NOW - 301 }) } }), want: { accepted: false, rejectedAt: 'exp' } },
  { tag: 'requireExp=false 且 exp 已过 10000 秒 → 接受', policy: policyOf({ claims: { requireExp: false } }), scenario: scenarioOf({ token: { claims: baseClaims({ exp: REF_NOW - 10000 }) } }), want: { accepted: true, rejectedAt: null } },
  { tag: 'requireExp=true 但缺少 exp → exp 闸', policy: policyOf(), scenario: scenarioOf({ token: { claims: { sub: 'user-42', aud: REF_AUD, iss: REF_ISS } } }), want: { accepted: false, rejectedAt: 'exp' } },
  { tag: 'nbf = now+1 → nbf 闸', policy: policyOf(), scenario: scenarioOf({ token: { claims: baseClaims({ nbf: REF_NOW + 1 }) } }), want: { accepted: false, rejectedAt: 'nbf' } },
  { tag: 'nbf = now 边界 → 接受（now ≥ nbf）', policy: policyOf(), scenario: scenarioOf({ token: { claims: baseClaims({ nbf: REF_NOW }) } }), want: { accepted: true, rejectedAt: null } },
  { tag: 'requireNbf=false 且 nbf=now+3600 → 接受', policy: policyOf({ claims: { requireNbf: false } }), scenario: scenarioOf({ token: { claims: baseClaims({ nbf: REF_NOW + 3600 }) } }), want: { accepted: true, rejectedAt: null } },
  { tag: 'requireNbf=true 且缺少 nbf → 接受（缺失不拒）', policy: policyOf(), scenario: scenarioOf(), want: { accepted: true, rejectedAt: null } },
  { tag: 'aud 指向其他服务 → aud 闸', policy: policyOf(), scenario: scenarioOf({ token: { claims: baseClaims({ aud: REF_OTHER_AUD }) } }), want: { accepted: false, rejectedAt: 'aud' } },
  { tag: 'aud 为数组且含期望受众 → 接受', policy: policyOf(), scenario: scenarioOf({ token: { claims: baseClaims({ aud: [REF_OTHER_AUD, REF_AUD] }) } }), want: { accepted: true, rejectedAt: null } },
  { tag: 'aud 为数组但不含期望受众 → aud 闸', policy: policyOf(), scenario: scenarioOf({ token: { claims: baseClaims({ aud: [REF_OTHER_AUD, 'https://x.example'] }) } }), want: { accepted: false, rejectedAt: 'aud' } },
  { tag: 'requireAud=false 且 aud 为其他服务 → 接受', policy: policyOf({ claims: { requireAud: false } }), scenario: scenarioOf({ token: { claims: baseClaims({ aud: REF_OTHER_AUD }) } }), want: { accepted: true, rejectedAt: null } },
  { tag: 'iss 指向其他签发者 → iss 闸', policy: policyOf(), scenario: scenarioOf({ token: { claims: baseClaims({ iss: REF_EVIL_ISS }) } }), want: { accepted: false, rejectedAt: 'iss' } },
  { tag: 'requireIss=false 且 iss 为其他签发者 → 接受', policy: policyOf({ claims: { requireIss: false } }), scenario: scenarioOf({ token: { claims: baseClaims({ iss: REF_EVIL_ISS }) } }), want: { accepted: true, rejectedAt: null } },
  { tag: 'kid/jku/jwk 省略时按默认值归一', policy: policyOf(), scenario: { name: 'defaults', now: REF_NOW, expected: { audience: REF_AUD, issuer: REF_ISS }, token: { alg: 'RS256', signature: 'trusted', claims: baseClaims() } }, want: { accepted: true, rejectedAt: null } },
];

function checkVectors(refFn = refVerify) {
  const problems = [];
  let checks = 0;
  for (const v of VECTORS) {
    checks += 1;
    const policy = validatePolicy(v.policy);
    let eng;
    let ref;
    try {
      eng = engineOutcome(verify(policy, v.scenario));
      ref = refFn(policy, v.scenario);
    } catch (e) {
      problems.push(`向量「${v.tag}」抛错：${e.message}`);
      continue;
    }
    if (eng.accepted !== v.want.accepted || eng.rejectedAt !== v.want.rejectedAt) {
      problems.push(`向量「${v.tag}」：engine 得 accepted=${eng.accepted} rejectedAt=${eng.rejectedAt}，手写期望 accepted=${v.want.accepted} rejectedAt=${v.want.rejectedAt}`);
    }
    if (ref.accepted !== v.want.accepted || ref.rejectedAt !== v.want.rejectedAt) {
      problems.push(`向量「${v.tag}」：参考实现得 accepted=${ref.accepted} rejectedAt=${ref.rejectedAt}，手写期望 accepted=${v.want.accepted} rejectedAt=${v.want.rejectedAt}`);
    }
  }
  return { checks, problems };
}

// ── B. 求值网格：engine.verify vs 参考求值器 ──────────────────────────
const GRID_SCENARIOS = [
  scenarioOf({ name: 'valid-rs256' }),
  scenarioOf({ name: 'expired-1s', token: { claims: baseClaims({ exp: REF_NOW - 1 }) } }),
  scenarioOf({ name: 'exp-at-now', token: { claims: baseClaims({ exp: REF_NOW }) } }),
  scenarioOf({ name: 'expired-300s', token: { claims: baseClaims({ exp: REF_NOW - 300 }) } }),
  scenarioOf({ name: 'expired-301s', token: { claims: baseClaims({ exp: REF_NOW - 301 }) } }),
  scenarioOf({ name: 'no-exp', token: { claims: { sub: 'user-42', aud: REF_AUD, iss: REF_ISS } } }),
  scenarioOf({ name: 'nbf-future', token: { claims: baseClaims({ nbf: REF_NOW + 3600 }) } }),
  scenarioOf({ name: 'nbf-now', token: { claims: baseClaims({ nbf: REF_NOW }) } }),
  scenarioOf({ name: 'aud-other', token: { claims: baseClaims({ aud: REF_OTHER_AUD }) } }),
  scenarioOf({ name: 'aud-array-ok', token: { claims: baseClaims({ aud: [REF_OTHER_AUD, REF_AUD] }) } }),
  scenarioOf({ name: 'aud-missing', token: { claims: { sub: 'user-42', iss: REF_ISS, exp: REF_NOW + 600 } } }),
  scenarioOf({ name: 'iss-other', token: { claims: baseClaims({ iss: REF_EVIL_ISS }) } }),
  scenarioOf({ name: 'iss-missing', token: { claims: { sub: 'user-42', aud: REF_AUD, exp: REF_NOW + 600 } } }),
  scenarioOf({ name: 'hs-public-key-hmac', token: { alg: 'HS256', signature: 'public-key-hmac' } }),
  scenarioOf({ name: 'hs-trusted', token: { alg: 'HS256', signature: 'trusted' } }),
  scenarioOf({ name: 'none-unsigned', token: { alg: 'none', signature: 'none' } }),
  scenarioOf({ name: 'rs-attacker-jku', token: { jku: REF_ATTACKER_JKU, signature: 'attacker' } }),
  scenarioOf({ name: 'rs-attacker-jwk', token: { jwk: true, signature: 'attacker' } }),
  scenarioOf({ name: 'rs-attacker-kid', token: { kid: REF_TRAVERSAL_KID, signature: 'attacker' } }),
];

function buildGridPolicies() {
  const allows = [[], ['RS256'], ['HS256'], ['none'], ['RS256', 'HS256'], ['none', 'HS256'], ['RS256', 'ES256'], ['RS256', 'HS256', 'none']];
  const types = ['public', 'secret'];
  const bindings = ['enforced', 'loose'];
  const sources = ['trusted', 'jku', 'jwk', 'kid-path'];
  const claimProfiles = [
    {},
    { claims: { requireExp: false } },
    { claims: { requireNbf: false } },
    { claims: { requireAud: false } },
    { claims: { requireIss: false } },
    { claims: { leewaySec: 300 } },
    { claims: { leewaySec: 301 } },
    { claims: { leewaySec: 86400 } },
    { claims: { requireExp: false, leewaySec: 86400 } },
    { claims: { requireExp: false, requireNbf: false, requireAud: false, requireIss: false, leewaySec: 86400 } },
    { claims: { leewaySec: 301, requireNbf: false } },
    { claims: { leewaySec: 300, requireAud: false, requireIss: false } },
  ];
  const out = [];
  for (const allow of allows) {
    for (const type of types) {
      for (const binding of bindings) {
        for (const source of sources) {
          for (let i = 0; i < claimProfiles.length; i += 1) {
            const cp = claimProfiles[i];
            out.push({
              tag: `allow=[${allow.join(',')}] type=${type} bind=${binding} src=${source} cp=${i}`,
              raw: { schema: SCHEMA, name: 'grid', algorithms: { allow }, keys: { type, binding, source }, ...cp },
            });
          }
        }
      }
    }
  }
  return out;
}

function checkEvaluator(refFn = refVerify) {
  const problems = [];
  let policies = 0;
  let cells = 0;
  for (const { tag, raw } of buildGridPolicies()) {
    const policy = validatePolicy(raw);
    policies += 1;
    for (const sc of GRID_SCENARIOS) {
      cells += 1;
      let eng;
      let ref;
      try {
        eng = engineOutcome(verify(policy, sc));
        ref = refFn(policy, sc);
      } catch (e) {
        if (problems.length < 20) problems.push(`网格 ${tag} × ${sc.name} 抛错：${e.message}`);
        continue;
      }
      if (stable(eng) !== stable(ref)) {
        if (problems.length < 20) {
          problems.push(`网格 ${tag} × ${sc.name} 不一致：engine=${stable(eng)} ref=${stable(ref)}`);
        }
      }
    }
  }
  return { problems, policies, scenarios: GRID_SCENARIOS.length, cells };
}

// ── C/D. 见证复核 + 结论 / 义务 / 退出码独立重算 ─────────────────────
function validFixtureNames() {
  return readdirSync(FIX).filter((n) => n.endsWith('.json') && !n.startsWith('invalid-')).sort();
}
function invalidFixtureNames() {
  return readdirSync(FIX).filter((n) => n.endsWith('.json') && n.startsWith('invalid-')).sort();
}

function checkWitnesses(opts = {}) {
  const problems = [];
  const probeByCode = opts.probes ?? REF_PROBE_BY_CODE;
  let fixtures = 0;
  let witnesses = 0;
  let predicatesChecked = 0;
  let negativeChecked = 0;
  let controlled = 0;
  let masked = 0;
  let findingsChecked = 0;
  let obligationsChecked = 0;

  for (const f of validFixtureNames()) {
    fixtures += 1;
    const raw = JSON.parse(readFileSync(join(FIX, f), 'utf8'));
    const policy = validatePolicy(raw);
    const res = auditPolicy(policy);

    // D1：发现集合 / 顺序 / 结论 / 退出码 / opaque
    findingsChecked += 1;
    const wantCodes = refExpectedFindings(policy);
    const gotCodes = res.findings.map((x) => x.code);
    if (stable(gotCodes) !== stable(wantCodes)) {
      problems.push(`夹具 ${f}：发现集合 ${stable(gotCodes)} 与参考重算 ${stable(wantCodes)} 不一致`);
    }
    const wantVerdict = refVerdict(wantCodes);
    if (res.verdict !== wantVerdict) problems.push(`夹具 ${f}：结论 ${res.verdict} 与参考重算 ${wantVerdict} 不一致`);
    if (exitCodeForVerdict(res.verdict) !== REF_EXIT[wantVerdict]) problems.push(`夹具 ${f}：退出码与参考重算不一致`);
    if (stable(res.opaqueDials) !== stable(refOpaque(policy))) problems.push(`夹具 ${f}：opaqueDials 与参考重算不一致`);
    if (res.findings.some((x) => x.code === 'JW112')) problems.push(`夹具 ${f}：合法夹具不应出现两层矛盾 JW112`);

    // D2：结构证明义务
    obligationsChecked += 1;
    const refObl = refObligations(policy);
    const gotObl = res.proof.obligations.map((o) => ({ id: o.id, status: o.status }));
    const wantObl = refObl.out.map((o) => ({ id: o.id, status: o.status }));
    if (stable(gotObl) !== stable(wantObl)) problems.push(`夹具 ${f}：结构证明义务与参考重算不一致`);
    if (res.proof.status !== refObl.status) problems.push(`夹具 ${f}：结构证明状态 ${res.proof.status} 与参考重算 ${refObl.status} 不一致`);

    // C：逐条见证复核
    const seen = new Set();
    for (const w of res.witnesses) {
      witnesses += 1;
      const code = w.code;
      if (seen.has(code)) problems.push(`夹具 ${f}：规则码 ${code} 出现两条见证`);
      seen.add(code);
      const spec = REF_RULES[code];
      const probe = probeByCode[code];
      if (!spec || !probe) {
        problems.push(`夹具 ${f}：见证引用了参考表里没有的规则码 ${code}`);
        continue;
      }
      const wi = w.witness;
      if (wi.kind !== spec.kind) problems.push(`夹具 ${f}：${code} 的见证形态 ${wi.kind} 与参考形态 ${spec.kind} 不一致`);

      // 归因由参考实现完整重算
      const nec = refNecessity(probe, policy);
      if (!nec) {
        problems.push(`夹具 ${f}：${code} 的见证在参考归因里不成立`);
        continue;
      }
      if (nec.root !== wi.rootDial || nec.necessity !== wi.necessity) {
        problems.push(`夹具 ${f}：${code} 的归因（${wi.rootDial}/${wi.necessity}）与参考重算（${nec.root}/${nec.necessity}）不一致`);
      }
      if (nec.necessity === 'masked') masked += 1; else controlled += 1;

      // 参考求值器重跑：在 evalPolicy 上越界成立、把根因 dial 改回默认后消失
      const evalPolicy = wi.necessity === 'masked' ? refIsolate(policy, wi.rootDial) : policy;
      const rEval = refVerify(evalPolicy, wi.scenario);
      predicatesChecked += 1;
      if (!(rEval.accepted && probe.mechanism(wi.scenario, rEval))) {
        problems.push(`夹具 ${f}：${code} 的见证场景在参考求值器下没有复现越界`);
      }
      const rReset = refVerify(refReset(evalPolicy, wi.rootDial), wi.scenario);
      if (rReset.accepted && probe.mechanism(wi.scenario, rReset)) {
        problems.push(`夹具 ${f}：${code} 的见证把根因 dial ${wi.rootDial} 改回默认值后仍成立（归因不成立）`);
      }
      // 反向对照：根因 dial 改回默认后，同一场景的求值结果上机制谓词必须不成立（否则谓词没有区分力）
      negativeChecked += 1;
      if (probe.mechanism(wi.scenario, rReset)) {
        problems.push(`夹具 ${f}：${code} 的机制谓词在根因 dial ${wi.rootDial} 改回默认后的结果上仍成立（谓词没有区分力）`);
      }

      // 令牌紧凑串独立重编码逐字节比对 + 解码回验
      const wantCompact = refCompact(wi.token);
      if (wi.compact !== wantCompact) problems.push(`夹具 ${f}：${code} 的紧凑令牌串与独立编码不一致`);
      const parts = wi.compact.split('.');
      if (parts.length !== 3) problems.push(`夹具 ${f}：${code} 的紧凑令牌串不是三段`);
      try {
        const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
        const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
        if (header.alg !== wi.token.alg || header.typ !== 'JWT') problems.push(`夹具 ${f}：${code} 的令牌头解码与场景不一致`);
        if (wi.token.claims.exp !== undefined && payload.exp !== wi.token.claims.exp) problems.push(`夹具 ${f}：${code} 的载荷 exp 与场景不一致`);
        if (wi.token.claims.aud !== undefined && stable(payload.aud) !== stable(wi.token.claims.aud)) problems.push(`夹具 ${f}：${code} 的载荷 aud 与场景不一致`);
      } catch (e) {
        problems.push(`夹具 ${f}：${code} 的紧凑令牌串无法解码（${e.message}）`);
      }

      // 发现与见证同码且带同一份见证对象
      const fin = res.findings.find((x) => x.code === code);
      if (!fin) problems.push(`夹具 ${f}：见证 ${code} 没有对应发现`);
      else if (stable(fin.witness) !== stable(wi)) problems.push(`夹具 ${f}：${code} 的发现 witness 字段与 witnesses 列表不一致`);
    }

    // 有见证的发现必须来自该夹具的见证（无对应见证的带形态发现不允许）
    for (const fin of res.findings) {
      const rr = REF_RULES[fin.code];
      if (rr?.kind && !seen.has(fin.code)) problems.push(`夹具 ${f}：带形态的发现 ${fin.code} 没有对应见证`);
    }
  }

  // 非法夹具必须被 validatePolicy 拒绝
  for (const f of invalidFixtureNames()) {
    let raw;
    let rejected = false;
    try {
      raw = JSON.parse(readFileSync(join(FIX, f), 'utf8'));
    } catch {
      rejected = true; // 非法夹具本身就是坏 JSON：解析即拒
    }
    if (!rejected) {
      try { validatePolicy(raw); } catch { rejected = true; }
    }
    if (!rejected) problems.push(`非法夹具 ${f} 没有被 validatePolicy 拒绝`);
  }

  return {
    problems, fixtures, witnesses, predicatesChecked, negativeChecked, controlled, masked, findingsChecked, obligationsChecked,
    invalid: invalidFixtureNames().length,
  };
}

// ── E. 策略网格不变量 ───────────────────────────────────────────────
function invariantViolations(res, label) {
  const out = [];
  const codes = res.findings.map((f) => f.code);
  if (codes.includes('JW112')) out.push(`${label}: 出现两层证据矛盾 JW112`);
  const expected = codes.some((c) => REF_RULES[c]?.severity === 'critical' || REF_RULES[c]?.severity === 'error')
    ? 'bypassable'
    : (codes.some((c) => REF_RULES[c]?.severity === 'unproven') ? 'unproven' : 'sound');
  if (res.verdict !== expected) out.push(`${label}: 结论 ${res.verdict} 与发现重算 ${expected} 不一致`);
  if (exitCodeForVerdict(res.verdict) !== REF_EXIT[expected]) out.push(`${label}: 退出码与结论不一致`);
  for (let i = 1; i < codes.length; i += 1) {
    if (!(REF_ORDER.indexOf(codes[i - 1]) < REF_ORDER.indexOf(codes[i]))) {
      out.push(`${label}: 发现顺序不是规则表顺序（${codes[i - 1]} → ${codes[i]}）`);
    }
  }
  for (const f of res.findings) {
    if (!RULES_BY_CODE.has(f.code)) out.push(`${label}: 发现引用了未登记规则码 ${f.code}`);
    const rr = REF_RULES[f.code];
    if (rr && f.severity !== rr.severity) out.push(`${label}: 发现 ${f.code} 的严重度与参考表不一致`);
    if (f.witness && f.witness.kind !== RULES_BY_CODE.get(f.code)?.witnessKind) {
      out.push(`${label}: 发现 ${f.code} 的见证形态与规则表不一致`);
    }
    if (f.witness && !res.witnesses.some((w) => w.code === f.code)) out.push(`${label}: 发现 ${f.code} 带着见证但 witnesses 里没有它`);
  }
  const withWitness = res.findings.filter((f) => f.witness).length;
  if (withWitness !== res.witnesses.length) out.push(`${label}: 带见证发现 ${withWitness} 条与 witnesses ${res.witnesses.length} 条不一致`);
  if ((res.opaqueDials.length > 0) !== codes.includes('JW111')) out.push(`${label}: JW111 的出现与 opaqueDials 数量（${res.opaqueDials.length}）不一致`);
  return out;
}

function checkInvariant() {
  const problems = [];
  let count = 0;
  for (const { tag, raw } of buildGridPolicies()) {
    count += 1;
    let policy;
    let res;
    try {
      policy = validatePolicy(raw);
      res = auditPolicy(policy);
    } catch (e) {
      if (problems.length < 20) problems.push(`策略网格抛错：${e.message} @ ${tag}`);
      continue;
    }
    const v = invariantViolations(res, `策略网格 ${tag}`);
    const wantFinding = refExpectedFindings(policy);
    if (stable(res.findings.map((f) => f.code)) !== stable(wantFinding)) {
      v.push(`策略网格 ${tag}: 发现集合 ${stable(res.findings.map((f) => f.code))} 与参考重算 ${stable(wantFinding)} 不一致`);
    }
    const refObl = refObligations(policy);
    const gotObl = res.proof.obligations.map((o) => ({ id: o.id, status: o.status }));
    const wantObl = refObl.out.map((o) => ({ id: o.id, status: o.status }));
    if (stable(gotObl) !== stable(wantObl)) v.push(`策略网格 ${tag}: 结构证明义务与参考重算不一致`);
    if (res.proof.status !== refObl.status) v.push(`策略网格 ${tag}: 结构证明状态与参考重算不一致`);
    if (v.length > 0 && problems.length < 20) problems.push(...v);
  }
  return { problems, count };
}

// ── F. 受控实验 ─────────────────────────────────────────────────────
function controlledExperiments() {
  const problems = [];
  let checks = 0;

  // 1) 参考求值器忽略 leeway（一律当 0）→ 语义向量表必须报红
  checks += 1;
  const ignoreLeeway = (policy, scenario) => refVerify(refReset(policy, 'claims.leewaySec'), scenario);
  if (checkVectors(ignoreLeeway).problems.length === 0) problems.push('受控实验 1 失败：让参考求值器忽略 leeway，向量表仍报一致');

  // 2) 参考求值器忽略 binding（一律当 enforced）→ 求值网格必须出现不一致
  checks += 1;
  const ignoreBinding = (policy, scenario) => refVerify(refReset(policy, 'keys.binding'), scenario);
  if (checkEvaluator(ignoreBinding).problems.length === 0) problems.push('受控实验 2 失败：让参考求值器忽略 binding，求值网格仍报一致');

  // 3) 参考求值器忽略 source（一律当 trusted）→ 求值网格必须出现不一致
  checks += 1;
  const ignoreSource = (policy, scenario) => refVerify(refReset(policy, 'keys.source'), scenario);
  if (checkEvaluator(ignoreSource).problems.length === 0) problems.push('受控实验 3 失败：让参考求值器忽略 source，求值网格仍报一致');

  // 4) 参考求值器忽略 requireExp（一律当 true）→ 求值网格必须出现不一致
  checks += 1;
  const forceExp = (policy, scenario) => refVerify(refReset(policy, 'claims.requireExp'), scenario);
  if (checkEvaluator(forceExp).problems.length === 0) problems.push('受控实验 4 失败：让参考求值器忽略 requireExp，求值网格仍报一致');

  // 5) 恒真机制谓词 → 见证复核必须抓到矛盾
  checks += 1;
  const alwaysTrue = new Proxy({}, { get: (_, code) => (code in REF_PROBE_BY_CODE ? { ...REF_PROBE_BY_CODE[code], mechanism: () => true } : undefined) });
  if (checkWitnesses({ probes: alwaysTrue }).problems.length === 0) problems.push('受控实验 5 失败：把见证机制谓词换成恒真，见证复核仍报一致');

  // 6) 不变量检查器自测：伪造一份含 JW112、结论不符、顺序颠倒、无见证的审计结果，必须报出违反项
  checks += 1;
  const fake = {
    findings: [
      { code: 'JW112', severity: 'unproven' },
      { code: 'JW101', severity: 'critical', witness: { kind: 'alg-none-accepted' } },
    ],
    verdict: 'sound',
    witnesses: [],
    opaqueDials: [],
    proof: { obligations: [], status: 'sound' },
  };
  const v = invariantViolations(fake, '自测');
  if (!v.some((s) => s.includes('JW112')) || !v.some((s) => s.includes('结论')) || !v.some((s) => s.includes('顺序'))
    || !v.some((s) => s.includes('witnesses'))) {
    problems.push(`受控实验 6 失败：不变量检查器没抓到伪造结果的违反项（${stable(v)}）`);
  }

  // 7) 参考发现重算的敏感性：同一份基准策略改动单个 dial，发现集合必须随之变化
  checks += 1;
  const mk = (over = {}) => validatePolicy(policyOf(over));
  const cases = [
    [mk(), []],
    [mk({ algorithms: { allow: ['RS256', 'none'] } }), ['JW101']],
    [mk({ algorithms: { allow: ['HS256'] }, keys: { binding: 'loose' } }), ['JW102']],
    [mk({ keys: { source: 'jku' } }), ['JW103']],
    [mk({ claims: { requireExp: false } }), ['JW104']],
    [mk({ claims: { leewaySec: 301 } }), ['JW105']],
    [mk({ claims: { requireNbf: false } }), ['JW106']],
    [mk({ claims: { requireAud: false } }), ['JW107']],
    [mk({ claims: { requireIss: false } }), ['JW108']],
    [mk({ claims: { requireAud: 'opaque' } }), ['JW111']],
    [mk({ algorithms: { allow: ['RS256', 'none'] }, keys: { source: 'jwk' }, claims: { requireExp: false } }), ['JW101', 'JW103', 'JW104']],
    [mk({ claims: { requireExp: false, leewaySec: 600 } }), ['JW104', 'JW105']],
    [mk({ algorithms: { allow: [] }, claims: { requireExp: false, requireNbf: false, requireAud: false, requireIss: false, leewaySec: 86400 } }), []],
  ];
  for (const [policy, want] of cases) {
    const got = refExpectedFindings(policy);
    if (stable(got) !== stable(want)) {
      problems.push(`受控实验 7 失败：参考发现重算对 dial 不敏感（期望 ${stable(want)}，实得 ${stable(got)}）`);
    }
  }

  // 8) 参考归因重算的敏感性：requireExp=false 单独 → controlled；叠加 leewaySec=600 → JW105 masked
  checks += 1;
  const probe105 = REF_PROBE_BY_CODE.JW105;
  const n1 = refNecessity(probe105, mk({ claims: { leewaySec: 600 } }));
  const n2 = refNecessity(probe105, mk({ claims: { requireExp: false, leewaySec: 600 } }));
  if (stable(n1) !== stable({ root: 'claims.leewaySec', necessity: 'controlled' })
    || stable(n2) !== stable({ root: 'claims.leewaySec', necessity: 'masked' })) {
    problems.push(`受控实验 8 失败：参考归因重算不区分 controlled / masked（${stable(n1)} / ${stable(n2)}）`);
  }

  return { problems, checks };
}

const vec = checkVectors();
const grid = checkEvaluator();
const wit = checkWitnesses();
const inv = checkInvariant();
const ctrl = controlledExperiments();

const problems = [...vec.problems, ...grid.problems, ...wit.problems, ...inv.problems, ...ctrl.problems];

if (problems.length === 0) {
  console.log(
    `语义向量 ${vec.checks}/${vec.checks} 逐条一致（手写期望 ↔ 参考求值器 ↔ engine）· `
    + `求值网格 ${grid.policies} 份策略 × ${grid.scenarios} 个场景 = ${grid.cells} 格逐字段一致 · `
    + `夹具复核 ${wit.fixtures} 份合法（${wit.invalid} 份非法全被拒）/ ${wit.witnesses} 条见证（机制谓词 ${wit.predicatesChecked}/${wit.witnesses} + 反向对照 ${wit.negativeChecked}/${wit.witnesses}；controlled ${wit.controlled} · masked ${wit.masked}；归因由参考实现重算）；发现集合 ${wit.findingsChecked} 份 / 结构证明 ${wit.obligationsChecked} 份独立重算 · `
    + `策略网格不变量 ${inv.count} 份策略无 JW112 / 结论与义务一致 · 受控实验 ${ctrl.checks} 项通过`,
  );
  console.log('退出码 0');
  process.exitCode = 0;
} else {
  for (const p of problems.slice(0, 20)) console.log(`问题 ${p}`);
  console.log(`问题 ${problems.length} 条`);
  console.log('退出码 1');
  process.exitCode = 1;
}
