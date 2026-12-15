// L2 witness 模块：专用探针、见证构造、受控 / 遮蔽归因。
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  KIND_OF_CODE, ALL_DIALS, NOW, EXPECTED_AUDIENCE, EXPECTED_ISSUER, OTHER_AUDIENCE, EVIL_ISSUER, ATTACKER_JKU, TRAVERSAL_KID,
  isDeviant, resetDial, isolateDial, acceptingToken, collectWitnesses,
} from '../src/witness.mjs';
import { validatePolicy, SCHEMA, DIAL_NAMES, DEFAULTS } from '../src/policy.mjs';
import { RULES } from '../src/rules.mjs';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const FIXDIR = join(ROOT, 'examples', 'fixtures');
const policyOf = (over = {}) => validatePolicy({ schema: SCHEMA, ...over });
const raw = (name) => JSON.parse(readFileSync(join(FIXDIR, name), 'utf8'));
const auditOf = (name) => validatePolicy(raw(name));

const SINGLE = {
  'jw101-alg-none.json': 'JW101',
  'jw101-alg-none-mixed.json': 'JW101',
  'jw101-none-only-jku.json': 'JW101',
  'jw102-key-type-confusion.json': 'JW102',
  'jw102-mixed-algs.json': 'JW102',
  'jw103-jku.json': 'JW103',
  'jw103-jwk.json': 'JW103',
  'jw103-kid-path.json': 'JW103',
  'jw104-exp-unchecked.json': 'JW104',
  'jw105-leeway.json': 'JW105',
  'jw105-leeway-max.json': 'JW105',
  'jw106-nbf-unchecked.json': 'JW106',
  'jw107-aud-unchecked.json': 'JW107',
  'jw108-iss-unchecked.json': 'JW108',
};
const SOUND = [
  'minimal.json', 'sound-strict.json', 'sound-empty-allow.json', 'sound-empty-allow-jku.json', 'sound-hs256-secret.json',
  'sound-mixed-allow-enforced.json', 'sound-leeway-within.json', 'sound-no-accepting-path.json', 'sound-claims-dormant.json',
];

test('collectWitnesses：默认严格策略与 sound 夹具 0 条见证', () => {
  assert.deepEqual(collectWitnesses(policyOf()), []);
  for (const f of SOUND) {
    assert.deepEqual(collectWitnesses(auditOf(f)), [], f);
  }
  assert.equal(SOUND.length, 9);
});

test('collectWitnesses：每个单缺陷夹具恰好 1 条见证，kind 与 KIND_OF_CODE 一致', () => {
  assert.equal(Object.keys(SINGLE).length, 14);
  for (const [f, code] of Object.entries(SINGLE)) {
    const ws = collectWitnesses(auditOf(f));
    assert.equal(ws.length, 1, f);
    assert.equal(ws[0].code, code, f);
    assert.equal(ws[0].witness.kind, KIND_OF_CODE[code], f);
    assert.equal(ws[0].witness.accepted, true, f);
    assert.equal(ws[0].witness.rejectedAt, null, f);
  }
});

test('collectWitnesses：8 种形态都能被对应夹具触发，KIND_OF_CODE 与规则表一致', () => {
  const hit = new Map();
  for (const f of Object.keys(SINGLE)) {
    const ws = collectWitnesses(auditOf(f));
    hit.set(ws[0].witness.kind, ws[0].code);
  }
  assert.equal(hit.size, 8);
  for (const [kind, code] of hit) assert.equal(KIND_OF_CODE[code], kind, code);
  assert.deepEqual([...hit.keys()].sort(), RULES.filter((r) => r.witnessKind).map((r) => r.witnessKind).sort());
  assert.deepEqual(Object.keys(KIND_OF_CODE), ['JW101', 'JW102', 'JW103', 'JW104', 'JW105', 'JW106', 'JW107', 'JW108']);
});

test('collectWitnesses：必要性归因为 controlled，根因 dial 是预期 dial', () => {
  const expectedRoot = {
    JW101: 'algorithms.allow', JW102: 'keys.binding', JW103: 'keys.source', JW104: 'claims.requireExp',
    JW105: 'claims.leewaySec', JW106: 'claims.requireNbf', JW107: 'claims.requireAud', JW108: 'claims.requireIss',
  };
  for (const [f, code] of Object.entries(SINGLE)) {
    const [w] = collectWitnesses(auditOf(f));
    assert.equal(w.witness.necessity, 'controlled', f);
    assert.equal(w.witness.rootDial, expectedRoot[code], f);
  }
});

test('collectWitnesses：masked 夹具里对应规则为 masked，且隔离后独立复现', () => {
  // masked-exp-leeway：requireExp=false 遮蔽了容差超限（JW104 controlled + JW105 masked）
  const ws = collectWitnesses(auditOf('masked-exp-leeway.json'));
  assert.deepEqual(ws.map((w) => w.code), ['JW104', 'JW105']);
  assert.equal(ws[0].witness.necessity, 'controlled');
  assert.equal(ws[0].witness.rootDial, 'claims.requireExp');
  assert.equal(ws[1].witness.necessity, 'masked');
  assert.equal(ws[1].witness.rootDial, 'claims.leewaySec');
  // masked 见证的场景是隔离后的策略上构造的：requireExp 回到默认 true，exp 恰好过期 301 秒
  assert.equal(ws[1].witness.config.requireExp, true);
  assert.equal(ws[1].witness.config.leewaySec, 700);
  assert.equal(ws[1].witness.config.allow.length, 1);
  assert.equal(ws[1].witness.token.claims.exp, NOW - 301);
  assert.equal(ws[1].witness.gates.exp.leewayApplied, true);
  assert.equal(ws[1].witness.gates.exp.active, true);
  assert.equal(ws[1].witness.accepted, true);
  // 而 JW104 的见证在 requireExp=false 下构造：exp 过期且超出容差
  assert.equal(ws[0].witness.config.requireExp, false);
  assert.equal(ws[0].witness.config.leewaySec, 700);
  assert.equal(ws[0].witness.token.claims.exp, NOW - 701);
  assert.equal(ws[0].witness.gates.exp.active, false);
});

test('collectWitnesses：opaque 相关 dial 时对应探针跳过', () => {
  for (const f of ['jw111-opaque-dial.json', 'jw111-opaque-multi.json', 'jw111-opaque-allow.json']) {
    assert.deepEqual(collectWitnesses(auditOf(f)), [], f);
  }
  // leewaySec=opaque 不在 JW104 探针的依赖集里（requireExp + 四个签名侧 dial）：
  // 求值器按安全默认 leewaySec=0 运行，exp 恰好过期 1 秒 → JW104 见证照出，config.leewaySec 记有效值 0
  const wsLeeway = collectWitnesses(policyOf({ claims: { requireExp: false, leewaySec: 'opaque' } }));
  assert.deepEqual(wsLeeway.map((w) => w.code), ['JW104']);
  assert.equal(wsLeeway[0].witness.necessity, 'controlled');
  assert.equal(wsLeeway[0].witness.config.leewaySec, 0);
  assert.equal(wsLeeway[0].witness.token.claims.exp, NOW - 1);
  assert.equal(wsLeeway[0].witness.scenario.name, 'expired-1s-ago');
  // 反过来：requireExp=opaque 时 JW104 跳过；leewaySec 偏离 301 时 JW105 因 requireExp=opaque 跳过
  assert.deepEqual(collectWitnesses(policyOf({ claims: { requireExp: 'opaque', leewaySec: 700 } })), []);
  // unsafe-plus-opaque：JW105 仍能构造见证，JW108（requireIss=opaque）跳过
  const ws = collectWitnesses(auditOf('unsafe-plus-opaque.json'));
  assert.deepEqual(ws.map((w) => w.code), ['JW105']);
  assert.equal(ws[0].witness.necessity, 'controlled');
});

test('collectWitnesses：multi-unsafe 八条见证，顺序 JW101..JW108，JW105 为 masked', () => {
  const ws = collectWitnesses(auditOf('multi-unsafe.json'));
  assert.deepEqual(ws.map((w) => w.code), ['JW101', 'JW102', 'JW103', 'JW104', 'JW105', 'JW106', 'JW107', 'JW108']);
  for (const w of ws) {
    assert.equal(w.witness.accepted, true, w.code);
    assert.equal(w.witness.necessity, w.code === 'JW105' ? 'masked' : 'controlled', w.code);
  }
  assert.equal(ws[4].witness.rootDial, 'claims.leewaySec');
  assert.equal(ws[4].witness.config.requireExp, true);
  assert.equal(ws[4].witness.config.leewaySec, 600);
  assert.equal(ws[0].witness.config.allow.includes('none'), true);
  assert.equal(ws[0].witness.config.allow.includes('HS256'), true);
  assert.equal(ws[1].witness.config.binding, 'loose');
  assert.equal(ws[2].witness.config.source, 'jku');
});

test('collectWitnesses：见证的字段完整，message 含关键证据', () => {
  const keys = ['kind', 'rootDial', 'necessity', 'scenario', 'token', 'expected', 'compact', 'accepted', 'rejectedAt', 'gates', 'config'];
  const mustSay = {
    'jw101-alg-none.json': ['alg=none', 'algorithms.allow 含 none'],
    'jw102-key-type-confusion.json': ['keys.binding=loose', '算法族与密钥类型未绑定'],
    'jw103-jku.json': ['攻击者', 'keys.source=jku', 'jku='],
    'jw104-exp-unchecked.json': ['claims.requireExp=false', '已过期'],
    'jw105-leeway.json': ['已过期 301 秒', 'claims.leewaySec=301'],
    'jw106-nbf-unchecked.json': ['claims.requireNbf=false', '尚未生效'],
    'jw107-aud-unchecked.json': ['claims.requireAud=false', '期望的受众'],
    'jw108-iss-unchecked.json': ['claims.requireIss=false', '受信任签发者'],
  };
  for (const [f, phrases] of Object.entries(mustSay)) {
    const [w] = collectWitnesses(auditOf(f));
    assert.deepEqual(Object.keys(w.witness), keys, f);
    assert.deepEqual(Object.keys(w.witness.gates), ['alg', 'key', 'sig', 'exp', 'nbf', 'aud', 'iss'], f);
    assert.equal(typeof w.witness.compact, 'string', f);
    assert.equal(w.witness.compact.split('.').length, 3, f);
    assert.deepEqual(w.witness.expected, { audience: EXPECTED_AUDIENCE, issuer: EXPECTED_ISSUER }, f);
    assert.equal(w.witness.scenario.now, NOW, f);
    assert.equal(w.witness.scenario.expected.audience, EXPECTED_AUDIENCE, f);
    for (const p of phrases) assert.equal(w.message.includes(p), true, `${f} 的 message 缺少「${p}」：${w.message}`);
  }
  // 三处 keys.source 变体的场景名与令牌头
  for (const source of ['jku', 'jwk', 'kid-path']) {
    const [w] = collectWitnesses(auditOf(`jw103-${source}.json`));
    assert.equal(w.witness.scenario.name, `untrusted-key-${source}`);
    assert.equal(w.witness.gates.key.source, source);
    assert.equal(w.witness.gates.key.effective, 'attacker');
  }
  assert.equal(collectWitnesses(auditOf('jw103-jku.json'))[0].witness.token.jku, ATTACKER_JKU);
  assert.equal(collectWitnesses(auditOf('jw103-jwk.json'))[0].witness.token.jwk, true);
  assert.equal(collectWitnesses(auditOf('jw103-kid-path.json'))[0].witness.token.kid, TRAVERSAL_KID);
});

test('collectWitnesses：JW102 探针在白名单不含 HMAC 算法时弃权', () => {
  for (const allow of [['RS256'], ['RS256', 'ES256']]) {
    const p = policyOf({ algorithms: { allow }, keys: { type: 'public', binding: 'loose' } });
    assert.deepEqual(collectWitnesses(p), [], allow.join(','));
  }
  // 白名单含 HS256 但 keys.type=secret：binding=loose 无公钥可混淆（休眠）
  const secret = policyOf({ algorithms: { allow: ['HS256'] }, keys: { type: 'secret', binding: 'loose' } });
  assert.deepEqual(collectWitnesses(secret), []);
  // 白名单含 HS256、public、loose → 出见证
  const conf = policyOf({ algorithms: { allow: ['RS256', 'HS256'] }, keys: { binding: 'loose' } });
  const ws = collectWitnesses(conf);
  assert.deepEqual(ws.map((w) => w.code), ['JW102']);
  assert.equal(ws[0].witness.token.alg, 'HS256');
  assert.equal(ws[0].witness.gates.sig.confusion, true);
});

test('collectWitnesses：JW103 探针在白名单没有非 none 算法时弃权', () => {
  for (const allow of [['none'], []]) {
    const p = policyOf({ algorithms: { allow }, keys: { source: 'jku' } });
    const codes = collectWitnesses(p).map((w) => w.code);
    assert.equal(codes.includes('JW103'), false, allow.join(','));
  }
  // allow=[none] 时仍出 JW101 见证；allow=[] 时一条都没有
  assert.deepEqual(collectWitnesses(policyOf({ algorithms: { allow: ['none'] }, keys: { source: 'jku' } })).map((w) => w.code), ['JW101']);
  assert.deepEqual(collectWitnesses(policyOf({ algorithms: { allow: [] }, keys: { source: 'jku' } })), []);
  // allow=['none','HS256']：非 none 第一个是 HS256，JW103 用攻击者密钥签它
  const ws = collectWitnesses(policyOf({ algorithms: { allow: ['none', 'HS256'] }, keys: { source: 'jku' } }));
  assert.deepEqual(ws.map((w) => w.code), ['JW101', 'JW103']);
  assert.equal(ws[1].witness.token.alg, 'HS256');
});

test('collectWitnesses：JW104 探针在 acceptingToken 为 null 时弃权', () => {
  const dead = policyOf({ algorithms: { allow: ['HS256'] }, keys: { type: 'public', binding: 'enforced' }, claims: { requireExp: false } });
  assert.equal(acceptingToken(dead), null);
  assert.deepEqual(collectWitnesses(dead), []);
  const deadLeeway = policyOf({ algorithms: { allow: [] }, claims: { leewaySec: 900 } });
  assert.equal(acceptingToken(deadLeeway), null);
  assert.deepEqual(collectWitnesses(deadLeeway), []);
  // 有通过路径时 JW104 见证的 exp 恰好比容差多 1 秒
  const ws = collectWitnesses(policyOf({ claims: { requireExp: false, leewaySec: 0 } }));
  assert.equal(ws.length, 1);
  assert.equal(ws[0].witness.token.claims.exp, NOW - 1);
  assert.equal(ws[0].witness.scenario.name, 'expired-1s-ago');
  const ws2 = collectWitnesses(policyOf({ claims: { requireExp: false, leewaySec: 120 } }));
  assert.equal(ws2[0].witness.token.claims.exp, NOW - 121);
  assert.equal(ws2[0].witness.scenario.name, 'expired-121s-ago');
});

test('resetDial：改回默认值不改原策略；未知 dial 抛错', () => {
  const p = policyOf({ algorithms: { allow: ['HS256', 'none'] }, keys: { source: 'jku' }, claims: { requireExp: false, leewaySec: 600 } });
  const snap = JSON.stringify(p);
  const r = resetDial(p, 'algorithms.allow');
  assert.deepEqual(r.algorithms.allow, ['RS256']);
  assert.notEqual(r.algorithms.allow, DEFAULTS['algorithms.allow']);
  assert.equal(r.keys.source, 'jku');
  assert.equal(r.claims.requireExp, false);
  assert.equal(JSON.stringify(p), snap);
  const r2 = resetDial(p, 'claims.leewaySec');
  assert.equal(r2.claims.leewaySec, 0);
  assert.equal(r2.claims.requireExp, false);
  assert.notEqual(r2.claims, p.claims);
  assert.throws(() => resetDial(p, 'keys.nope'), /未知 dial：keys.nope/);
  assert.throws(() => resetDial(p, ''), /未知 dial/);
});

test('isolateDial：保留根因 dial 与四个场景前提 dial（algorithms.allow / keys.type / keys.binding / keys.source），其余回默认', () => {
  const p = auditOf('multi-unsafe.json');
  const snap = JSON.stringify(p);
  const iso = isolateDial(p, 'keys.source');
  assert.deepEqual(iso.algorithms.allow, ['HS256', 'none']);
  assert.equal(iso.keys.type, 'public');
  assert.equal(iso.keys.binding, 'loose');
  assert.equal(iso.keys.source, 'jku');
  assert.equal(iso.claims.requireExp, true);
  assert.equal(iso.claims.requireNbf, true);
  assert.equal(iso.claims.requireAud, true);
  assert.equal(iso.claims.requireIss, true);
  assert.equal(iso.claims.leewaySec, 0);
  assert.equal(JSON.stringify(p), snap);
  assert.notEqual(iso.keys, p.keys);
  assert.notEqual(iso.algorithms, p.algorithms);
  // 隔离 leewaySec：保留根因与四个场景前提 dial，requireExp 回到默认 true
  const isoL = isolateDial(p, 'claims.leewaySec');
  assert.equal(isoL.claims.leewaySec, 600);
  assert.equal(isoL.claims.requireExp, true);
  assert.equal(isoL.keys.source, 'jku');
  assert.equal(isoL.keys.binding, 'loose');
  assert.deepEqual(isoL.algorithms.allow, ['HS256', 'none']);
  // 隔离场景前提 dial 本身：其余三个场景前提 dial 仍保留，claims 全部回默认
  const isoA = isolateDial(p, 'algorithms.allow');
  assert.deepEqual(isoA.algorithms.allow, ['HS256', 'none']);
  assert.equal(isoA.keys.source, 'jku');
  assert.equal(isoA.keys.binding, 'loose');
  assert.equal(isoA.keys.type, 'public');
  assert.equal(isoA.claims.leewaySec, 0);
  assert.equal(isoA.claims.requireExp, true);
  assert.throws(() => isolateDial(p, 'nope.x'), /未知 dial：nope.x/);
});

test('isDeviant：默认值不算偏离，opaque 不算偏离，数组逐项比较', () => {
  const p = policyOf();
  for (const name of DIAL_NAMES) assert.equal(isDeviant(p, name), false, name);
  assert.equal(isDeviant(policyOf({ algorithms: { allow: 'opaque' }, claims: { requireExp: 'opaque', leewaySec: 'opaque' } }), 'algorithms.allow'), false);
  assert.equal(isDeviant(policyOf({ algorithms: { allow: 'opaque' } }), 'claims.leewaySec'), false);
  assert.equal(isDeviant(policyOf({ algorithms: { allow: ['RS256'] } }), 'algorithms.allow'), false);
  assert.equal(isDeviant(policyOf({ algorithms: { allow: ['RS256', 'none'] } }), 'algorithms.allow'), true);
  assert.equal(isDeviant(policyOf({ algorithms: { allow: ['none', 'RS256'] } }), 'algorithms.allow'), true);
  assert.equal(isDeviant(policyOf({ algorithms: { allow: ['HS256'] } }), 'algorithms.allow'), true);
  assert.equal(isDeviant(policyOf({ algorithms: { allow: [] } }), 'algorithms.allow'), true);
  assert.equal(isDeviant(policyOf({ claims: { leewaySec: 0 } }), 'claims.leewaySec'), false);
  assert.equal(isDeviant(policyOf({ claims: { leewaySec: 1 } }), 'claims.leewaySec'), true);
  assert.equal(isDeviant(policyOf({ keys: { source: 'jku' } }), 'keys.source'), true);
  assert.equal(isDeviant(policyOf({ keys: { source: 'trusted' } }), 'keys.source'), false);
  assert.equal(isDeviant(policyOf({ claims: { requireExp: false } }), 'claims.requireExp'), true);
  assert.equal(isDeviant(policyOf({ claims: { requireExp: true } }), 'claims.requireExp'), false);
  assert.equal(isDeviant(null, 'keys.source'), false);
});

test('acceptingToken：按 dial 选通过路径（攻击者密钥 / 非对称 / 混淆 / 共享密钥 / none / null）', () => {
  const t = (over) => acceptingToken(policyOf(over));
  assert.deepEqual(t({ algorithms: { allow: ['RS256'] }, keys: { source: 'jku' } }), {
    alg: 'RS256', kid: 'default', jku: ATTACKER_JKU, jwk: false, signature: 'attacker',
  });
  assert.deepEqual(t({ algorithms: { allow: ['RS256', 'HS256'] }, keys: { source: 'jwk' } }), {
    alg: 'RS256', kid: 'default', jku: null, jwk: true, signature: 'attacker',
  });
  assert.deepEqual(t({ algorithms: { allow: ['none', 'HS256'] }, keys: { source: 'kid-path' } }), {
    alg: 'HS256', kid: TRAVERSAL_KID, jku: null, jwk: false, signature: 'attacker',
  });
  assert.deepEqual(t({ algorithms: { allow: ['none'] }, keys: { source: 'jku' } }), {
    alg: 'none', kid: 'default', jku: null, jwk: false, signature: 'none',
  });
  assert.deepEqual(t({ algorithms: { allow: ['RS256', 'HS256'] } }), {
    alg: 'RS256', kid: 'default', jku: null, jwk: false, signature: 'trusted',
  });
  assert.deepEqual(t({ algorithms: { allow: ['ES256'] } }), {
    alg: 'ES256', kid: 'default', jku: null, jwk: false, signature: 'trusted',
  });
  assert.deepEqual(t({ algorithms: { allow: ['HS256'] }, keys: { binding: 'loose' } }), {
    alg: 'HS256', kid: 'default', jku: null, jwk: false, signature: 'public-key-hmac',
  });
  assert.equal(t({ algorithms: { allow: ['HS256'] } }), null);
  assert.deepEqual(t({ algorithms: { allow: ['HS256'] }, keys: { type: 'secret' } }), {
    alg: 'HS256', kid: 'default', jku: null, jwk: false, signature: 'trusted',
  });
  assert.equal(t({ algorithms: { allow: ['RS256'] }, keys: { type: 'secret' } }), null);
  assert.equal(t({ algorithms: { allow: [] } }), null);
  assert.deepEqual(t({ algorithms: { allow: 'opaque' } }), {
    alg: 'RS256', kid: 'default', jku: null, jwk: false, signature: 'trusted',
  });
});

test('witness：场景常量固定（NOW / 受众 / 签发者 / jku / kid）', () => {
  assert.equal(NOW, 1700000000);
  assert.equal(EXPECTED_AUDIENCE, 'https://api.example.com');
  assert.equal(EXPECTED_ISSUER, 'https://issuer.example');
  assert.equal(OTHER_AUDIENCE, 'https://other.example');
  assert.equal(EVIL_ISSUER, 'https://evil.example');
  assert.equal(ATTACKER_JKU, 'https://attacker.example/jwks.json');
  assert.equal(TRAVERSAL_KID, '../attacker');
  assert.equal(ALL_DIALS, DIAL_NAMES);
  assert.equal(ALL_DIALS.length, 9);
  // 场景夹具矩阵与目录一致（14 单缺陷 + 9 sound + 1 masked + 1 multi + 3 opaque + 1 unsafe-plus-opaque = 29）
  const valid = readdirSync(FIXDIR).filter((n) => !n.startsWith('invalid-'));
  assert.equal(valid.length, 29);
});
