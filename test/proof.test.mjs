// L2 proof 模块：结构证明 —— 只读 dial 推义务，不构造令牌、不 import 求值器。
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { provePolicy, acceptingPathExists } from '../src/proof.mjs';
import { validatePolicy, SCHEMA, DIAL_NAMES, DEFAULTS } from '../src/policy.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const policyOf = (over = {}) => validatePolicy({ schema: SCHEMA, ...over });
const byId = (res, id) => res.obligations.find((o) => o.id === id);
const OBLIGATIONS = [
  'P-ALG-NONE', 'P-KEY-BINDING', 'P-KEY-SOURCE', 'P-EXP-REQUIRED', 'P-LEEWAY-BOUND',
  'P-NBF-CHECKED', 'P-AUD-CHECKED', 'P-ISS-CHECKED',
];

test('provePolicy：默认严格策略 8 条义务全部 sound，proof status sound', () => {
  const res = provePolicy(policyOf());
  assert.equal(res.status, 'sound');
  assert.deepEqual(res.obligations.map((o) => o.id), OBLIGATIONS);
  for (const o of res.obligations) {
    assert.equal(o.status, 'sound', o.id);
    assert.equal(typeof o.claim, 'string', o.id);
    assert.equal(o.detail.length >= 8, true, `${o.id} 的 detail 过短`);
  }
  assert.deepEqual(res.opaqueDials, []);
  assert.equal(byId(res, 'P-ALG-NONE').detail.includes('未包含 none'), true);
  assert.equal(byId(res, 'P-KEY-BINDING').detail.includes('enforced'), true);
  assert.equal(byId(res, 'P-KEY-SOURCE').detail.includes('trusted'), true);
  assert.equal(byId(res, 'P-EXP-REQUIRED').detail.includes('requireExp=true'), true);
  assert.equal(byId(res, 'P-LEEWAY-BOUND').detail.includes('300'), true);
});

test('provePolicy：allow 含 none → P-ALG-NONE unsound；空允许表 → sound（休眠）', () => {
  for (const allow of [['none'], ['RS256', 'none'], ['none', 'HS256']]) {
    const res = provePolicy(policyOf({ algorithms: { allow } }));
    assert.equal(byId(res, 'P-ALG-NONE').status, 'unsound', allow.join(','));
    assert.equal(res.status, 'unsound');
  }
  const empty = provePolicy(policyOf({ algorithms: { allow: [] } }));
  assert.equal(byId(empty, 'P-ALG-NONE').status, 'sound');
  assert.equal(byId(empty, 'P-ALG-NONE').detail.includes('空允许表'), true);
  assert.equal(empty.status, 'sound');
});

test('provePolicy：P-KEY-BINDING 的 unsound 与休眠判据（secret / 不含 HMAC）', () => {
  const unsound = provePolicy(policyOf({ algorithms: { allow: ['HS256'] }, keys: { type: 'public', binding: 'loose' } }));
  assert.equal(byId(unsound, 'P-KEY-BINDING').status, 'unsound');
  assert.equal(byId(unsound, 'P-KEY-BINDING').detail.includes('算法混淆'), true);
  const mixed = provePolicy(policyOf({ algorithms: { allow: ['RS256', 'HS256'] }, keys: { binding: 'loose' } }));
  assert.equal(byId(mixed, 'P-KEY-BINDING').status, 'unsound');
  const secret = provePolicy(policyOf({ algorithms: { allow: ['HS256'] }, keys: { type: 'secret', binding: 'loose' } }));
  assert.equal(byId(secret, 'P-KEY-BINDING').status, 'sound');
  assert.equal(byId(secret, 'P-KEY-BINDING').detail.includes('休眠'), true);
  const noHmac = provePolicy(policyOf({ algorithms: { allow: ['RS256', 'ES256'] }, keys: { binding: 'loose' } }));
  assert.equal(byId(noHmac, 'P-KEY-BINDING').status, 'sound');
  assert.equal(byId(noHmac, 'P-KEY-BINDING').detail.includes('不含 HMAC'), true);
  const enforced = provePolicy(policyOf({ algorithms: { allow: ['HS256'] }, keys: { binding: 'enforced' } }));
  assert.equal(byId(enforced, 'P-KEY-BINDING').status, 'sound');
  // 组合：binding=loose + type=opaque → 相关 dial 标为 opaque，义务弃权
  const opaqueType = provePolicy(policyOf({ algorithms: { allow: ['HS256'] }, keys: { type: 'opaque', binding: 'loose' } }));
  assert.equal(byId(opaqueType, 'P-KEY-BINDING').status, 'unproven');
  const opaqueAllow = provePolicy(policyOf({ algorithms: { allow: 'opaque' }, keys: { binding: 'loose' } }));
  assert.equal(byId(opaqueAllow, 'P-KEY-BINDING').status, 'unproven');
});

test('provePolicy：P-KEY-SOURCE 的 unsound 与休眠判据（无非 none 算法）', () => {
  for (const source of ['jku', 'jwk', 'kid-path']) {
    const res = provePolicy(policyOf({ keys: { source } }));
    assert.equal(byId(res, 'P-KEY-SOURCE').status, 'unsound', source);
    assert.equal(byId(res, 'P-KEY-SOURCE').detail.includes(`keys.source=${source}`), true, source);
    assert.equal(byId(res, 'P-KEY-SOURCE').detail.includes('攻击者'), true, source);
  }
  const noneOnly = provePolicy(policyOf({ algorithms: { allow: ['none'] }, keys: { source: 'jku' } }));
  assert.equal(byId(noneOnly, 'P-KEY-SOURCE').status, 'sound');
  assert.equal(byId(noneOnly, 'P-KEY-SOURCE').detail.includes('休眠'), true);
  const empty = provePolicy(policyOf({ algorithms: { allow: [] }, keys: { source: 'jwk' } }));
  assert.equal(byId(empty, 'P-KEY-SOURCE').status, 'sound');
  const trusted = provePolicy(policyOf());
  assert.equal(byId(trusted, 'P-KEY-SOURCE').status, 'sound');
  const opaqueAllow = provePolicy(policyOf({ algorithms: { allow: 'opaque' }, keys: { source: 'jku' } }));
  assert.equal(byId(opaqueAllow, 'P-KEY-SOURCE').status, 'unproven');
});

test('provePolicy：requireExp / requireNbf / requireAud / requireIss=false 各自对应义务 unsound', () => {
  const cases = [
    ['requireExp', 'P-EXP-REQUIRED'], ['requireNbf', 'P-NBF-CHECKED'],
    ['requireAud', 'P-AUD-CHECKED'], ['requireIss', 'P-ISS-CHECKED'],
  ];
  for (const [key, id] of cases) {
    const res = provePolicy(policyOf({ claims: { [key]: false } }));
    assert.equal(byId(res, id).status, 'unsound', key);
    assert.equal(byId(res, id).detail.includes(`claims.${key}=false`), true, key);
    assert.equal(res.status, 'unsound', key);
    for (const other of OBLIGATIONS) {
      if (other === id) continue;
      assert.equal(byId(res, other).status, 'sound', `${key} 不应影响 ${other}`);
    }
  }
  const allOff = provePolicy(policyOf({ claims: { requireExp: false, requireNbf: false, requireAud: false, requireIss: false } }));
  for (const [, id] of cases) assert.equal(byId(allOff, id).status, 'unsound', id);
});

test('provePolicy：P-LEEWAY-BOUND 边界（300 sound，301 unsound）', () => {
  assert.equal(byId(provePolicy(policyOf({ claims: { leewaySec: 300 } })), 'P-LEEWAY-BOUND').status, 'sound');
  assert.equal(byId(provePolicy(policyOf({ claims: { leewaySec: 0 } })), 'P-LEEWAY-BOUND').status, 'sound');
  const over = provePolicy(policyOf({ claims: { leewaySec: 301 } }));
  assert.equal(byId(over, 'P-LEEWAY-BOUND').status, 'unsound');
  assert.equal(byId(over, 'P-LEEWAY-BOUND').detail.includes('301'), true);
  assert.equal(byId(over, 'P-LEEWAY-BOUND').detail.includes('300'), true);
  assert.equal(byId(provePolicy(policyOf({ claims: { leewaySec: 86400 } })), 'P-LEEWAY-BOUND').status, 'unsound');
  // requireExp=false 不改变结构判断：容差超限仍是 unsound（见证层以 masked 归因）
  const masked = provePolicy(policyOf({ claims: { requireExp: false, leewaySec: 700 } }));
  assert.equal(byId(masked, 'P-EXP-REQUIRED').status, 'unsound');
  assert.equal(byId(masked, 'P-LEEWAY-BOUND').status, 'unsound');
});

test('provePolicy：acceptingPathExists=false 时声明闸与容差义务休眠判 sound', () => {
  const p = policyOf({ algorithms: { allow: ['HS256'] }, keys: { type: 'public', binding: 'enforced', source: 'trusted' } });
  assert.equal(acceptingPathExists(p), false);
  const res = provePolicy(policyOf({
    algorithms: { allow: ['HS256'] }, keys: { type: 'public', binding: 'enforced', source: 'trusted' },
    claims: { requireExp: false, requireNbf: false, requireAud: false, requireIss: false, leewaySec: 86400 },
  }));
  for (const id of ['P-EXP-REQUIRED', 'P-LEEWAY-BOUND', 'P-NBF-CHECKED', 'P-AUD-CHECKED', 'P-ISS-CHECKED']) {
    assert.equal(byId(res, id).status, 'sound', id);
    assert.equal(byId(res, id).detail.includes('休眠'), true, id);
  }
  assert.equal(res.status, 'sound');
  // 空允许表同样没有通过路径
  const empty = policyOf({ algorithms: { allow: [] }, claims: { requireExp: false, leewaySec: 900 } });
  assert.equal(acceptingPathExists(empty), false);
  const r2 = provePolicy(empty);
  for (const id of ['P-EXP-REQUIRED', 'P-LEEWAY-BOUND', 'P-NBF-CHECKED', 'P-AUD-CHECKED', 'P-ISS-CHECKED']) {
    assert.equal(byId(r2, id).status, 'sound', id);
  }
  // 但 allow=[none] 有通过路径（无签名令牌）→ 声明闸缺口可达
  const none = policyOf({ algorithms: { allow: ['none'] }, claims: { requireExp: false } });
  assert.equal(acceptingPathExists(none), true);
  assert.equal(byId(provePolicy(none), 'P-EXP-REQUIRED').status, 'unsound');
});

test('provePolicy：opaque dial 产生 OPAQUE-* 义务，相关义务 blocked 为 unproven', () => {
  const res = provePolicy(policyOf({ claims: { requireAud: 'opaque' } }));
  assert.equal(res.status, 'unproven');
  assert.deepEqual(res.opaqueDials, ['claims.requireAud']);
  assert.deepEqual(res.obligations.map((o) => o.id), ['OPAQUE-claims.requireAud', ...OBLIGATIONS]);
  assert.equal(res.obligations[0].status, 'unproven');
  assert.equal(res.obligations[0].claim, 'claims.requireAud 的行为已声明');
  assert.equal(res.obligations[0].detail.includes('opaque'), true);
  assert.equal(byId(res, 'P-AUD-CHECKED').status, 'unproven');
  assert.equal(byId(res, 'P-AUD-CHECKED').detail.includes('claims.requireAud'), true);
  for (const id of OBLIGATIONS.filter((x) => x !== 'P-AUD-CHECKED')) assert.equal(byId(res, id).status, 'sound', id);
  // 全部 dial 标为 opaque：9 条 OPAQUE-* + 8 条义务全部 unproven
  const all = {
    schema: SCHEMA,
    algorithms: { allow: 'opaque' },
    keys: { type: 'opaque', binding: 'opaque', source: 'opaque' },
    claims: { requireExp: 'opaque', requireNbf: 'opaque', requireAud: 'opaque', requireIss: 'opaque', leewaySec: 'opaque' },
  };
  const r = provePolicy(validatePolicy(all));
  assert.equal(r.obligations.length, 9 + 8);
  assert.equal(r.obligations.every((o) => o.status === 'unproven'), true);
  assert.equal(r.status, 'unproven');
  assert.deepEqual(r.opaqueDials, DIAL_NAMES);
  // opaque 与 unsound 并存：合成状态 unsound 优先
  const mix = provePolicy(policyOf({ claims: { leewaySec: 600, requireIss: 'opaque' } }));
  assert.equal(byId(mix, 'P-LEEWAY-BOUND').status, 'unsound');
  assert.equal(byId(mix, 'P-ISS-CHECKED').status, 'unproven');
  assert.equal(mix.status, 'unsound');
});

test('provePolicy：opaque 只阻塞依赖它的义务', () => {
  // leewaySec=opaque：只有 P-LEEWAY-BOUND 弃权；requireExp=false 仍 unsound
  const a = provePolicy(policyOf({ claims: { requireExp: false, leewaySec: 'opaque' } }));
  assert.equal(byId(a, 'P-LEEWAY-BOUND').status, 'unproven');
  assert.equal(byId(a, 'P-EXP-REQUIRED').status, 'unsound');
  assert.equal(a.status, 'unsound');
  // algorithms.allow=opaque：P-ALG-NONE 弃权；P-KEY-SOURCE（source=jku）也依赖 allow → 弃权
  const b = provePolicy(policyOf({ algorithms: { allow: 'opaque' }, keys: { source: 'jku' } }));
  assert.equal(byId(b, 'P-ALG-NONE').status, 'unproven');
  assert.equal(byId(b, 'P-KEY-SOURCE').status, 'unproven');
  assert.equal(byId(b, 'P-KEY-BINDING').status, 'sound');
  assert.equal(b.status, 'unproven');
  // keys.source=opaque：只有 P-KEY-SOURCE 弃权，其余 sound
  const c = provePolicy(policyOf({ keys: { source: 'opaque' } }));
  assert.equal(byId(c, 'P-KEY-SOURCE').status, 'unproven');
  for (const id of OBLIGATIONS.filter((x) => x !== 'P-KEY-SOURCE')) assert.equal(byId(c, id).status, 'sound', id);
  assert.equal(c.status, 'unproven');
  // requireExp=false 且 keys.source=opaque：ACCEPT_DIALS 含 opaque → 依赖通过路径的义务弃权
  const d = provePolicy(policyOf({ keys: { source: 'opaque' }, claims: { requireExp: false, leewaySec: 900 } }));
  for (const id of ['P-EXP-REQUIRED', 'P-LEEWAY-BOUND']) assert.equal(byId(d, id).status, 'unproven', id);
  for (const id of ['P-NBF-CHECKED', 'P-AUD-CHECKED', 'P-ISS-CHECKED']) assert.equal(byId(d, id).status, 'sound', id);
  assert.equal(d.status, 'unproven');
});

test('provePolicy：不 import engine / witness（分层静态检查）', () => {
  const src = readFileSync(join(ROOT, 'src', 'proof.mjs'), 'utf8');
  assert.equal(/from\s+['"]\.\/(engine|witness)\.mjs['"]/.test(src), false);
  assert.equal(/from\s+['"]\.\/audit\.mjs['"]/.test(src), false);
  assert.equal(src.includes("from './policy.mjs'"), true);
  assert.equal(src.includes("from './verdict.mjs'"), true);
  assert.equal(src.includes("from './token.mjs'"), true);
  assert.equal(src.includes('verify('), false);
  assert.equal(src.includes('collectWitnesses'), false);
});

test('provePolicy：不修改输入策略，重复调用结果一致', () => {
  const p = policyOf({ algorithms: { allow: ['HS256', 'none'] }, keys: { type: 'public', binding: 'loose', source: 'jku' }, claims: { requireExp: false, leewaySec: 500 } });
  const snap = JSON.stringify(p);
  const a = provePolicy(p);
  const b = provePolicy(p);
  assert.equal(JSON.stringify(p), snap);
  assert.equal(JSON.stringify(a), JSON.stringify(b));
  assert.deepEqual(a, b);
  assert.equal(a.status, 'unsound');
  const byId = Object.fromEntries(a.obligations.map((o) => [o.id, o.status]));
  assert.deepEqual(byId, {
    'P-ALG-NONE': 'unsound', 'P-KEY-BINDING': 'unsound', 'P-KEY-SOURCE': 'unsound',
    'P-EXP-REQUIRED': 'unsound', 'P-LEEWAY-BOUND': 'unsound',
    'P-NBF-CHECKED': 'sound', 'P-AUD-CHECKED': 'sound', 'P-ISS-CHECKED': 'sound',
  });
  // 默认值快照未被义务构造污染
  assert.deepEqual(DEFAULTS['algorithms.allow'], ['RS256']);
});

test('provePolicy：acceptingPathExists 逐条判据', () => {
  const ok = (over) => acceptingPathExists(policyOf(over));
  assert.equal(ok({ algorithms: { allow: [] } }), false);
  assert.equal(ok({ algorithms: { allow: ['none'] } }), true);
  assert.equal(ok({ algorithms: { allow: ['RS256', 'none'] } }), true);
  assert.equal(ok({ keys: { source: 'jku' } }), true);
  assert.equal(ok({ keys: { source: 'jwk' }, algorithms: { allow: ['RS256'] } }), true);
  assert.equal(ok({ algorithms: { allow: ['RS256'] } }), true);
  assert.equal(ok({ algorithms: { allow: ['ES256'] } }), true);
  assert.equal(ok({ algorithms: { allow: ['HS256'] } }), false);
  assert.equal(ok({ algorithms: { allow: ['HS256'] }, keys: { binding: 'loose' } }), true);
  assert.equal(ok({ algorithms: { allow: ['HS256'] }, keys: { type: 'secret' } }), true);
  assert.equal(ok({ algorithms: { allow: ['RS256'] }, keys: { type: 'secret' } }), false);
  assert.equal(ok({ algorithms: { allow: ['RS256', 'HS256'] }, keys: { type: 'secret' } }), true);
  assert.equal(ok({ algorithms: { allow: ['HS256'] }, keys: { type: 'public', binding: 'enforced' } }), false);
  // opaque 按默认值参与判断
  assert.equal(ok({ algorithms: { allow: 'opaque' } }), true);
  assert.equal(ok({ algorithms: { allow: 'opaque' }, keys: { type: 'secret' } }), false);
  // 缺省 / null 策略按 DEFAULTS 的严格策略处理（RS256 + public + trusted → 有通过路径）
  assert.equal(acceptingPathExists(null), true);
  assert.equal(acceptingPathExists(undefined), true);
});
