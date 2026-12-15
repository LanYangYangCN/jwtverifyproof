// L1 engine 模块：确定性求值器（七道闸）与场景归一。
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DIAL_DEFAULTS, effectiveDial, allowOf, configOf, normalizeScenario, verify,
} from '../src/engine.mjs';
import { DEFAULTS, validatePolicy, SCHEMA } from '../src/policy.mjs';
import { ScenarioError } from '../src/errors.mjs';

const NOW = 1700000000;
const AUD = 'https://api.example.com';
const ISS = 'https://issuer.example';
const policyOf = (over = {}) => validatePolicy({ schema: SCHEMA, ...over });

const token = (over = {}) => ({
  alg: 'RS256', kid: 'default', jku: null, jwk: false, signature: 'trusted',
  claims: { sub: 'user-42', aud: AUD, iss: ISS, exp: NOW + 600 },
  ...over,
});
const scenario = (tok = {}, over = {}) => ({
  name: 'case', now: NOW, expected: { audience: AUD, issuer: ISS }, token: token(tok), ...over,
});
const verdictOf = (policy, sc) => {
  const r = verify(policy, sc);
  return r.accepted ? 'accepted' : `rejected@${r.rejectedAt}`;
};

test('engine：DIAL_DEFAULTS 与 policy.DEFAULTS 逐项相等', () => {
  assert.deepEqual(Object.keys(DIAL_DEFAULTS).sort(), Object.keys(DEFAULTS).sort());
  for (const k of Object.keys(DEFAULTS)) {
    assert.deepEqual(DIAL_DEFAULTS[k], DEFAULTS[k], k);
  }
  assert.deepEqual(DIAL_DEFAULTS['algorithms.allow'], ['RS256']);
  assert.equal(DIAL_DEFAULTS['claims.leewaySec'], 0);
});

test('engine：effectiveDial / allowOf / configOf 对 opaque 取默认值且返回副本', () => {
  const p = policyOf({ algorithms: { allow: 'opaque' }, keys: { source: 'opaque' }, claims: { requireExp: 'opaque', leewaySec: 'opaque' } });
  assert.deepEqual(effectiveDial(p, 'algorithms.allow'), ['RS256']);
  assert.equal(effectiveDial(p, 'keys.source'), 'trusted');
  assert.equal(effectiveDial(p, 'claims.requireExp'), true);
  assert.equal(effectiveDial(p, 'claims.leewaySec'), 0);
  assert.equal(effectiveDial({}, 'keys.type'), 'public');
  const a = allowOf(p);
  a.push('none');
  assert.deepEqual(effectiveDial(p, 'algorithms.allow'), ['RS256']);
  assert.deepEqual(allowOf(policyOf({ algorithms: { allow: ['none', 'HS256'] } })), ['none', 'HS256']);
  const c = configOf(policyOf({ algorithms: { allow: ['HS256'] }, keys: { type: 'secret' }, claims: { leewaySec: 30 } }));
  assert.deepEqual(c, {
    allow: ['HS256'], type: 'secret', binding: 'enforced', source: 'trusted',
    requireExp: true, requireNbf: true, requireAud: true, requireIss: true, leewaySec: 30,
  });
  c.allow.push('none');
  assert.deepEqual(allowOf(policyOf({ algorithms: { allow: ['HS256'] } })), ['HS256']);
  // configOf 的每个字段各取自己的 dial（requireNbf 不得错取 requireExp）
  const split = configOf(policyOf({ claims: { requireExp: true, requireNbf: false } }));
  assert.equal(split.requireExp, true);
  assert.equal(split.requireNbf, false);
});

test('engine：normalizeScenario 默认值、声明归一与错误路径', () => {
  const sc = normalizeScenario({ now: NOW, expected: { audience: AUD, issuer: ISS }, token: { alg: 'HS256', signature: 'trusted' } });
  assert.equal(sc.name, 'scenario');
  assert.equal(sc.token.kid, 'default');
  assert.equal(sc.token.jku, null);
  assert.equal(sc.token.jwk, false);
  assert.deepEqual(sc.token.claims, {});
  assert.equal(normalizeScenario({ name: '', now: NOW, expected: { audience: AUD, issuer: ISS }, token: { alg: 'HS256', signature: 'trusted' } }).name, 'scenario');
  assert.equal(normalizeScenario({ name: 'x', now: NOW, expected: { audience: AUD, issuer: ISS }, token: { alg: 'HS256', signature: 'trusted', kid: 'k', jku: 'u', jwk: true } }).token.kid, 'k');
  const raw = { now: NOW, expected: { audience: AUD, issuer: ISS }, token: { alg: 'HS256', signature: 'trusted', claims: { z: 1, exp: 5, sub: 's' } } };
  assert.deepEqual(Object.keys(normalizeScenario(raw).token.claims), ['sub', 'exp', 'z']);
  assert.throws(() => normalizeScenario(null), /场景必须是对象/);
  assert.throws(() => normalizeScenario([]), /场景必须是对象/);
  assert.throws(() => normalizeScenario('x'), /场景必须是对象/);
  assert.throws(() => normalizeScenario({ now: 1.5, expected: { audience: AUD, issuer: ISS }, token: { alg: 'HS256', signature: 'trusted' } }), /now 必须是整数/);
  assert.throws(() => normalizeScenario({ now: NOW, expected: null, token: { alg: 'HS256', signature: 'trusted' } }), /expected 必须是 \{ audience, issuer \} 对象/);
  assert.throws(() => normalizeScenario({ now: NOW, expected: { audience: '', issuer: ISS }, token: { alg: 'HS256', signature: 'trusted' } }), /expected.audience 必须是非空字符串/);
  assert.throws(() => normalizeScenario({ now: NOW, expected: { audience: AUD, issuer: 7 }, token: { alg: 'HS256', signature: 'trusted' } }), /expected.issuer 必须是非空字符串/);
  assert.throws(() => normalizeScenario({ now: NOW, expected: { audience: AUD, issuer: ISS }, token: null }), /token 必须是对象/);
  assert.throws(() => normalizeScenario({ now: NOW, expected: { audience: AUD, issuer: ISS }, token: { alg: 'HS512', signature: 'trusted' } }), /token.alg 必须是/);
  assert.throws(() => normalizeScenario({ now: NOW, expected: { audience: AUD, issuer: ISS }, token: { alg: 'HS256', signature: 'forged' } }), /token.signature 必须是/);
  assert.throws(() => normalizeScenario({ now: NOW, expected: { audience: AUD, issuer: ISS }, token: { alg: 'HS256', signature: 'trusted', kid: '' } }), /token.kid 必须是非空字符串/);
  assert.throws(() => normalizeScenario({ now: NOW, expected: { audience: AUD, issuer: ISS }, token: { alg: 'HS256', signature: 'trusted', jku: '' } }), /token.jku 必须是 null 或非空字符串/);
  assert.throws(() => normalizeScenario({ now: NOW, expected: { audience: AUD, issuer: ISS }, token: { alg: 'HS256', signature: 'trusted', jwk: 'yes' } }), /token.jwk 必须是布尔值/);
  assert.throws(() => normalizeScenario({ now: NOW, expected: { audience: AUD, issuer: ISS }, token: { alg: 'HS256', signature: 'trusted', claims: [] } }), /token.claims 必须是对象/);
  assert.throws(() => normalizeScenario({ now: NOW, expected: { audience: AUD, issuer: ISS }, token: { alg: 'HS256', signature: 'trusted', claims: { exp: 1.5 } } }), /token.claims.exp 必须是整数/);
  assert.throws(() => normalizeScenario({ now: NOW, expected: { audience: AUD, issuer: ISS }, token: { alg: 'HS256', signature: 'trusted', claims: { nbf: '1' } } }), /token.claims.nbf 必须是整数/);
  assert.throws(() => normalizeScenario({ now: NOW, expected: { audience: AUD, issuer: ISS }, token: { alg: 'HS256', signature: 'trusted', claims: { aud: 42 } } }), /token.claims.aud 必须是字符串或字符串数组/);
  assert.throws(() => normalizeScenario({ now: NOW, expected: { audience: AUD, issuer: ISS }, token: { alg: 'HS256', signature: 'trusted', claims: { aud: ['a', 1] } } }), /token.claims.aud 必须是字符串或字符串数组/);
  assert.throws(() => normalizeScenario({ now: NOW, expected: { audience: AUD, issuer: ISS }, token: { alg: 'HS256', signature: 'trusted', claims: { iss: 1 } } }), /token.claims.iss 必须是字符串/);
  assert.doesNotThrow(() => normalizeScenario({ now: NOW, expected: { audience: AUD, issuer: ISS }, token: { alg: 'HS256', signature: 'trusted' } }));
});

test('engine：算法闸按白名单精确匹配（未列入在 alg 闸拒绝）', () => {
  const strict = policyOf();
  assert.equal(verdictOf(strict, scenario()), 'accepted');
  const r = verify(strict, scenario({ alg: 'HS256' }));
  assert.equal(r.accepted, false);
  assert.equal(r.rejectedAt, 'alg');
  assert.equal(r.gates.alg.passed, false);
  assert.deepEqual(r.gates.alg.allowed, ['RS256']);
  assert.equal(r.gates.alg.algorithm, 'HS256');
  assert.equal(r.gates.key.reached, false);
  assert.equal(r.gates.key.effective, 'none');
  assert.equal(r.gates.sig.passed, false);
  const hs = policyOf({ algorithms: { allow: ['HS256'] }, keys: { type: 'secret' } });
  assert.equal(verdictOf(hs, scenario({ alg: 'HS256' })), 'accepted');
  assert.equal(verdictOf(hs, scenario({ alg: 'RS256' })), 'rejected@alg');
  const empty = policyOf({ algorithms: { allow: [] } });
  const e = verify(empty, scenario());
  assert.equal(e.accepted, false);
  assert.equal(e.rejectedAt, 'alg');
  assert.deepEqual(e.gates.alg.allowed, []);
});

test('engine：密钥闸按 source 与令牌头决定 effective（trusted / attacker）', () => {
  const jku = policyOf({ keys: { source: 'jku' } });
  const a = verify(jku, scenario({ jku: 'https://attacker.example/jwks.json', signature: 'attacker' }));
  assert.equal(a.accepted, true);
  assert.equal(a.gates.key.effective, 'attacker');
  assert.equal(a.gates.key.source, 'jku');
  assert.equal(a.gates.sig.keyKind, 'attacker');
  const b = verify(jku, scenario({ signature: 'attacker' }));
  assert.equal(b.gates.key.effective, 'trusted');
  assert.equal(b.accepted, false);
  assert.equal(b.rejectedAt, 'sig');
  assert.equal(verify(jku, scenario()).accepted, true);
  const jwk = policyOf({ keys: { source: 'jwk' } });
  assert.equal(verify(jwk, scenario({ jwk: true, signature: 'attacker' })).gates.key.effective, 'attacker');
  assert.equal(verify(jwk, scenario({ jwk: true, signature: 'trusted' })).rejectedAt, 'sig');
  assert.equal(verify(jwk, scenario({ signature: 'attacker' })).gates.key.effective, 'trusted');
  const kid = policyOf({ keys: { source: 'kid-path' } });
  assert.equal(verify(kid, scenario({ kid: '../attacker', signature: 'attacker' })).accepted, true);
  assert.equal(verify(kid, scenario({ kid: 'default', signature: 'attacker' })).gates.key.effective, 'trusted');
  const trusted = policyOf();
  assert.equal(verify(trusted, scenario({ jku: 'https://attacker.example/jwks.json', signature: 'attacker' })).gates.key.effective, 'trusted');
  assert.equal(verify(trusted, scenario({ jku: 'https://attacker.example/jwks.json', signature: 'attacker' })).rejectedAt, 'sig');
});

test('engine：alg=none 无签名直接通过签名闸（key 闸不活跃）', () => {
  const p = policyOf({ algorithms: { allow: ['none'] } });
  const r = verify(p, scenario({ alg: 'none', signature: 'none', claims: { sub: 'x', aud: AUD, iss: ISS, exp: NOW + 600 } }));
  assert.equal(r.accepted, true);
  assert.equal(r.rejectedAt, null);
  assert.equal(r.gates.alg.passed, true);
  assert.equal(r.gates.key.active, false);
  assert.equal(r.gates.key.reached, false);
  assert.equal(r.gates.key.effective, 'none');
  assert.equal(r.gates.sig.active, false);
  assert.equal(r.gates.sig.unsigned, true);
  assert.equal(r.gates.sig.passed, true);
  assert.equal(r.gates.sig.keyKind, 'none');
  assert.equal(r.gates.exp.passed, true);
  const mixed = policyOf({ algorithms: { allow: ['RS256', 'none'] } });
  assert.equal(verify(mixed, scenario({ alg: 'none', signature: 'none' })).accepted, true);
  // 非 none 算法在 allow=[none] 下被 alg 闸拒绝
  assert.equal(verify(p, scenario({ alg: 'RS256' })).rejectedAt, 'alg');
});

test('engine：HMAC 签名闸（secret 需 trusted；public 仅 loose + public-key-hmac 通过并记 confusion）', () => {
  const secret = policyOf({ algorithms: { allow: ['HS256'] }, keys: { type: 'secret' } });
  const ok = verify(secret, scenario({ alg: 'HS256', signature: 'trusted' }));
  assert.equal(ok.accepted, true);
  assert.equal(ok.gates.sig.passed, true);
  assert.equal(ok.gates.sig.confusion, false);
  assert.equal(ok.gates.sig.keyKind, 'secret');
  assert.equal(verify(secret, scenario({ alg: 'HS256', signature: 'public-key-hmac' })).rejectedAt, 'sig');
  assert.equal(verify(secret, scenario({ alg: 'HS256', signature: 'attacker' })).rejectedAt, 'sig');
  // 受信任密钥 · public · loose + public-key-hmac → 混淆通过
  const loose = policyOf({ algorithms: { allow: ['HS256'] }, keys: { type: 'public', binding: 'loose' } });
  const conf = verify(loose, scenario({ alg: 'HS256', signature: 'public-key-hmac' }));
  assert.equal(conf.accepted, true);
  assert.equal(conf.gates.sig.confusion, true);
  assert.equal(conf.gates.sig.keyKind, 'public');
  assert.equal(conf.gates.key.effective, 'trusted');
  const looseTrusted = verify(loose, scenario({ alg: 'HS256', signature: 'trusted' }));
  assert.equal(looseTrusted.accepted, false);
  assert.equal(looseTrusted.rejectedAt, 'sig');
  assert.equal(looseTrusted.gates.sig.confusion, false);
  // enforced 下混淆被拒
  const enforced = policyOf({ algorithms: { allow: ['HS256'] }, keys: { type: 'public', binding: 'enforced' } });
  const rej = verify(enforced, scenario({ alg: 'HS256', signature: 'public-key-hmac' }));
  assert.equal(rej.accepted, false);
  assert.equal(rej.rejectedAt, 'sig');
  assert.equal(rej.gates.sig.confusion, true);
  assert.equal(rej.gates.sig.passed, false);
  // 攻击者密钥下 HMAC 不需要公钥混淆
  const jku = policyOf({ algorithms: { allow: ['HS256'] }, keys: { source: 'jku' } });
  assert.equal(verify(jku, scenario({ alg: 'HS256', jku: 'u', signature: 'attacker' })).accepted, true);
  assert.equal(verify(jku, scenario({ alg: 'HS256', jku: 'u', signature: 'attacker' })).gates.sig.confusion, false);
});

test('engine：非对称签名闸（public + trusted 通过；secret 或 attacker 签名拒绝）', () => {
  for (const alg of ['RS256', 'ES256']) {
    const p = policyOf({ algorithms: { allow: [alg] } });
    const ok = verify(p, scenario({ alg }));
    assert.equal(ok.accepted, true, alg);
    assert.equal(ok.gates.sig.passed, true, alg);
    assert.equal(ok.gates.sig.keyKind, 'public', alg);
    assert.equal(verify(p, scenario({ alg, signature: 'attacker' })).rejectedAt, 'sig', alg);
    assert.equal(verify(p, scenario({ alg, signature: 'public-key-hmac' })).rejectedAt, 'sig', alg);
    const secret = policyOf({ algorithms: { allow: [alg] }, keys: { type: 'secret' } });
    const r = verify(secret, scenario({ alg }));
    assert.equal(r.accepted, false, alg);
    assert.equal(r.rejectedAt, 'sig', alg);
    assert.equal(r.gates.sig.passed, false, alg);
    assert.equal(r.gates.key.configuredKind, 'secret', alg);
  }
  // 攻击者密钥签非对称算法
  const jwk = policyOf({ keys: { source: 'jwk' } });
  assert.equal(verify(jwk, scenario({ jwk: true, signature: 'attacker' })).accepted, true);
});

test('engine：exp 闸（requireExp 时必须带 exp 且 now ≤ exp + leeway）', () => {
  const p = policyOf();
  assert.equal(verify(p, scenario()).gates.exp.passed, true);
  assert.equal(verify(p, scenario({ claims: { aud: AUD, iss: ISS, exp: NOW } })).gates.exp.passed, true);
  const past = verify(p, scenario({ claims: { aud: AUD, iss: ISS, exp: NOW - 1 } }));
  assert.equal(past.rejectedAt, 'exp');
  assert.equal(past.gates.exp.passed, false);
  assert.equal(past.gates.exp.expired, true);
  assert.equal(past.gates.exp.leewayApplied, false);
  const missing = verify(p, scenario({ claims: { aud: AUD, iss: ISS } }));
  assert.equal(missing.rejectedAt, 'exp');
  assert.equal(missing.gates.exp.exp, null);
  assert.equal(missing.gates.exp.expired, false);
  const off = policyOf({ claims: { requireExp: false } });
  const skip = verify(off, scenario({ claims: { aud: AUD, iss: ISS, exp: NOW - 99999 } }));
  assert.equal(skip.accepted, true);
  assert.equal(skip.gates.exp.active, false);
  assert.equal(skip.gates.exp.passed, true);
  assert.equal(skip.gates.exp.leewayApplied, false);
  assert.equal(verify(off, scenario({ claims: { aud: AUD, iss: ISS } })).accepted, true);
});

test('engine：过期容差（leewayApplied 仅在过期且在容差内时为 true）', () => {
  const p = policyOf({ claims: { leewaySec: 300 } });
  const within = verify(p, scenario({ claims: { aud: AUD, iss: ISS, exp: NOW - 300 } }));
  assert.equal(within.accepted, true);
  assert.equal(within.gates.exp.expired, true);
  assert.equal(within.gates.exp.leewayApplied, true);
  assert.equal(within.gates.exp.leewaySec, 300);
  const outside = verify(p, scenario({ claims: { aud: AUD, iss: ISS, exp: NOW - 301 } }));
  assert.equal(outside.rejectedAt, 'exp');
  assert.equal(outside.gates.exp.leewayApplied, false);
  const fresh = verify(p, scenario({ claims: { aud: AUD, iss: ISS, exp: NOW + 10 } }));
  assert.equal(fresh.gates.exp.expired, false);
  assert.equal(fresh.gates.exp.leewayApplied, false);
  // 恰好 now = exp + leeway 放行，now = exp + leeway + 1 拒绝
  assert.equal(verdictOf(p, scenario({ claims: { aud: AUD, iss: ISS, exp: NOW - 300 } })), 'accepted');
  assert.equal(verdictOf(p, scenario({ claims: { aud: AUD, iss: ISS, exp: NOW - 301 } })), 'rejected@exp');
  // 容差同样作用于 nbf：now = nbf − leeway 放行，早 1 秒拒绝
  assert.equal(verdictOf(p, scenario({ claims: { aud: AUD, iss: ISS, exp: NOW + 600, nbf: NOW + 300 } })), 'accepted');
  assert.equal(verdictOf(p, scenario({ claims: { aud: AUD, iss: ISS, exp: NOW + 600, nbf: NOW + 301 } })), 'rejected@nbf');
});

test('engine：nbf 闸（requireNbf 时带 nbf 须 now ≥ nbf − leeway；缺失不拒；关闭时跳过）', () => {
  const p = policyOf();
  assert.equal(verify(p, scenario({ claims: { aud: AUD, iss: ISS, exp: NOW + 600, nbf: NOW } })).accepted, true);
  assert.equal(verify(p, scenario({ claims: { aud: AUD, iss: ISS, exp: NOW + 600, nbf: NOW - 10 } })).accepted, true);
  const future = verify(p, scenario({ claims: { aud: AUD, iss: ISS, exp: NOW + 7200, nbf: NOW + 1 } }));
  assert.equal(future.rejectedAt, 'nbf');
  assert.equal(future.gates.nbf.passed, false);
  assert.equal(future.gates.nbf.future, true);
  assert.equal(future.gates.nbf.active, true);
  assert.equal(verify(p, scenario({ claims: { aud: AUD, iss: ISS, exp: NOW + 600 } })).accepted, true);
  const off = policyOf({ claims: { requireNbf: false } });
  const skip = verify(off, scenario({ claims: { aud: AUD, iss: ISS, exp: NOW + 7200, nbf: NOW + 3600 } }));
  assert.equal(skip.accepted, true);
  assert.equal(skip.gates.nbf.active, false);
  assert.equal(skip.gates.nbf.future, true);
  assert.equal(skip.gates.nbf.passed, true);
});

test('engine：aud 闸（字符串相等或数组包含；缺失拒绝；关闭时跳过）', () => {
  const p = policyOf();
  assert.equal(verify(p, scenario({ claims: { aud: AUD, iss: ISS, exp: NOW + 600 } })).accepted, true);
  assert.equal(verify(p, scenario({ claims: { aud: [AUD, 'other'], iss: ISS, exp: NOW + 600 } })).accepted, true);
  const other = verify(p, scenario({ claims: { aud: 'https://other.example', iss: ISS, exp: NOW + 600 } }));
  assert.equal(other.rejectedAt, 'aud');
  assert.equal(other.gates.aud.passed, false);
  assert.equal(other.gates.aud.aud, 'https://other.example');
  assert.equal(other.gates.aud.expected, AUD);
  assert.equal(verify(p, scenario({ claims: { aud: ['other', 'x'], iss: ISS, exp: NOW + 600 } })).rejectedAt, 'aud');
  assert.throws(() => verify(p, scenario({ claims: { aud: [42], iss: ISS, exp: NOW + 600 } })), ScenarioError);
  assert.equal(verify(p, scenario({ claims: { aud: [], iss: ISS, exp: NOW + 600 } })).rejectedAt, 'aud');
  assert.equal(verify(p, scenario({ claims: { aud: `${AUD}/extra`, iss: ISS, exp: NOW + 600 } })).rejectedAt, 'aud');
  assert.equal(verify(p, scenario({ claims: { iss: ISS, exp: NOW + 600 } })).rejectedAt, 'aud');
  assert.throws(() => verify(p, scenario({ claims: { aud: null, iss: ISS, exp: NOW + 600 } })), ScenarioError);
  const off = policyOf({ claims: { requireAud: false } });
  const skip = verify(off, scenario({ claims: { aud: 'https://other.example', iss: ISS, exp: NOW + 600 } }));
  assert.equal(skip.accepted, true);
  assert.equal(skip.gates.aud.active, false);
  assert.equal(skip.gates.aud.passed, true);
});

test('engine：iss 闸（严格相等；缺失拒绝；关闭时跳过）', () => {
  const p = policyOf();
  assert.equal(verify(p, scenario()).accepted, true);
  const other = verify(p, scenario({ claims: { aud: AUD, iss: 'https://evil.example', exp: NOW + 600 } }));
  assert.equal(other.rejectedAt, 'iss');
  assert.equal(other.gates.iss.passed, false);
  assert.equal(other.gates.iss.iss, 'https://evil.example');
  assert.equal(other.gates.iss.expected, ISS);
  assert.equal(verify(p, scenario({ claims: { aud: AUD, exp: NOW + 600 } })).rejectedAt, 'iss');
  assert.equal(verify(p, scenario({ claims: { aud: AUD, iss: 'https://issuer.example/', exp: NOW + 600 } })).rejectedAt, 'iss');
  const off = policyOf({ claims: { requireIss: false } });
  const skip = verify(off, scenario({ claims: { aud: AUD, iss: 'https://evil.example', exp: NOW + 600 } }));
  assert.equal(skip.accepted, true);
  assert.equal(skip.gates.iss.active, false);
  assert.equal(skip.gates.iss.passed, true);
});

test('engine：rejectedAt 记录第一个拒绝的闸（alg → sig → exp → nbf → aud → iss）', () => {
  const strict = policyOf();
  const badAll = { alg: 'HS256', signature: 'attacker', claims: { aud: 'x', iss: 'y', exp: NOW - 10, nbf: NOW + 10 } };
  assert.equal(verify(strict, scenario(badAll)).rejectedAt, 'alg');
  // 算法放行后：签名先于 exp / nbf / aud / iss
  const hs = policyOf({ algorithms: { allow: ['HS256'] }, keys: { type: 'secret' } });
  const r1 = verify(hs, scenario({ ...badAll }));
  assert.equal(r1.rejectedAt, 'sig');
  assert.equal(r1.gates.exp.reached, false);
  assert.equal(r1.gates.exp.passed, false);
  // 签名通过后：exp 先于 nbf / aud / iss
  const r2 = verify(strict, scenario({ signature: 'trusted', claims: { aud: 'x', iss: 'y', exp: NOW - 10, nbf: NOW + 10 } }));
  assert.equal(r2.rejectedAt, 'exp');
  assert.equal(r2.gates.nbf.reached, false);
  // exp 通过后：nbf 先于 aud / iss
  const r3 = verify(strict, scenario({ claims: { aud: 'x', iss: 'y', exp: NOW + 600, nbf: NOW + 10 } }));
  assert.equal(r3.rejectedAt, 'nbf');
  assert.equal(r3.gates.aud.reached, false);
  // nbf 通过后：aud 先于 iss
  const r4 = verify(strict, scenario({ claims: { aud: 'x', iss: 'y', exp: NOW + 600 } }));
  assert.equal(r4.rejectedAt, 'aud');
  assert.equal(r4.gates.iss.reached, false);
  // aud 通过后：iss
  const r5 = verify(strict, scenario({ claims: { aud: AUD, iss: 'y', exp: NOW + 600 } }));
  assert.equal(r5.rejectedAt, 'iss');
  assert.equal(r5.accepted, false);
  assert.equal(r5.gates.iss.passed, false);
});

test('engine：normalizeScenario 参数校验（场景 / now / expected / token / claims 非法抛 ScenarioError）', () => {
  assert.throws(() => normalizeScenario(undefined), ScenarioError);
  assert.throws(() => normalizeScenario(123), /场景必须是对象/);
  assert.throws(() => normalizeScenario({ now: '1', expected: { audience: AUD, issuer: ISS }, token: { alg: 'RS256', signature: 'trusted' } }), /now 必须是整数/);
  assert.throws(() => normalizeScenario({ now: NOW, expected: { audience: AUD }, token: { alg: 'RS256', signature: 'trusted' } }), /expected.issuer 必须是非空字符串/);
  assert.throws(() => normalizeScenario({ now: NOW, expected: { audience: AUD, issuer: ISS }, token: [] }), /token 必须是对象/);
  assert.throws(() => normalizeScenario({ now: NOW, expected: { audience: AUD, issuer: ISS }, token: { alg: 'none', signature: 'trusted', claims: 'x' } }), /token.claims 必须是对象/);
  // 合法边界：jku 显式 null、jwk 显式 false、kid 显式 default
  const ok = normalizeScenario({ now: NOW, expected: { audience: AUD, issuer: ISS }, token: { alg: 'none', signature: 'none', kid: 'default', jku: null, jwk: false } });
  assert.equal(ok.token.kid, 'default');
  assert.equal(ok.token.jku, null);
  assert.equal(ok.token.jwk, false);
});

test('engine：verify 不修改输入策略与场景，重复求值结果一致', () => {
  const policy = policyOf({ algorithms: { allow: ['HS256', 'none'] }, keys: { type: 'public', binding: 'loose', source: 'jku' }, claims: { leewaySec: 30 } });
  const sc = scenario({ alg: 'HS256', jku: 'https://attacker.example/jwks.json', signature: 'attacker' });
  const ps = JSON.stringify(policy);
  const ss = JSON.stringify(sc);
  const a = verify(policy, sc);
  const b = verify(policy, sc);
  assert.equal(JSON.stringify(policy), ps);
  assert.equal(JSON.stringify(sc), ss);
  assert.deepEqual(a, b);
  assert.equal(JSON.stringify(a), JSON.stringify(b));
  assert.equal(a.compact, b.compact);
  assert.equal(a.accepted, true);
  assert.deepEqual(a.header, { alg: 'HS256', typ: 'JWT', jku: 'https://attacker.example/jwks.json' });
  assert.equal(a.config.source, 'jku');
  assert.equal(a.scenario.name, 'case');
});
