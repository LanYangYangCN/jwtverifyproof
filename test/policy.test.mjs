// L1 policy 模块：dial 登记表、默认值、结构校验（非法一律 PolicyError）、opaque、访问器。
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  SCHEMA, SECTIONS, OPAQUE, SAFE_LEEWAY_SEC, DIAL_SPECS, DEFAULTS, DIAL_NAMES, LIST_DIAL_NAMES, ENUM_DIAL_NAMES,
  BOOL_DIAL_NAMES, INT_DIAL_NAMES, validatePolicy, opaqueDials, getDial, setDial, clonePolicy,
} from '../src/policy.mjs';
import { PolicyError } from '../src/errors.mjs';
import { ALGORITHMS } from '../src/token.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const FIXDIR = join(ROOT, 'examples', 'fixtures');
const raw = (name) => JSON.parse(readFileSync(join(FIXDIR, name), 'utf8'));
const base = (over = {}) => ({ schema: SCHEMA, ...over });

test('policy：默认值是一份严格策略（DIAL_SPECS 9 项，默认与 DEFAULTS 一致）', () => {
  assert.equal(DIAL_SPECS.length, 9);
  assert.deepEqual(DIAL_NAMES, [
    'algorithms.allow', 'keys.type', 'keys.binding', 'keys.source',
    'claims.requireExp', 'claims.requireNbf', 'claims.requireAud', 'claims.requireIss', 'claims.leewaySec',
  ]);
  const expected = {
    'algorithms.allow': ['RS256'], 'keys.type': 'public', 'keys.binding': 'enforced', 'keys.source': 'trusted',
    'claims.requireExp': true, 'claims.requireNbf': true, 'claims.requireAud': true, 'claims.requireIss': true, 'claims.leewaySec': 0,
  };
  assert.deepEqual(DEFAULTS, expected);
  for (const spec of DIAL_SPECS) {
    assert.deepEqual(DEFAULTS[spec.name], spec.default, spec.name);
    assert.equal(spec.section, spec.name.split('.')[0]);
    assert.equal(spec.key, spec.name.split('.')[1]);
  }
  assert.deepEqual(DEFAULTS['algorithms.allow'], ['RS256']);
  assert.notEqual(DEFAULTS['algorithms.allow'], DIAL_SPECS[0].default);
});

test('policy：SCHEMA / SECTIONS / OPAQUE / SAFE_LEEWAY_SEC 常量', () => {
  assert.equal(SCHEMA, 'jwtverifyproof.policy.v1');
  assert.deepEqual(SECTIONS, ['algorithms', 'keys', 'claims']);
  assert.equal(OPAQUE, 'opaque');
  assert.equal(SAFE_LEEWAY_SEC, 300);
  const allowSpec = DIAL_SPECS[0];
  assert.equal(allowSpec.type, 'list');
  assert.deepEqual(allowSpec.values, ALGORITHMS);
  assert.equal(allowSpec.values, ALGORITHMS);
  const leeway = DIAL_SPECS.find((d) => d.name === 'claims.leewaySec');
  assert.equal(leeway.type, 'int');
  assert.equal(leeway.min, 0);
  assert.equal(leeway.max, 86400);
  assert.equal(leeway.default, 0);
});

test('policy：minimal 归一为全默认值，不修改输入', () => {
  const input = { schema: SCHEMA, name: 'minimal' };
  const snapshot = JSON.stringify(input);
  const p = validatePolicy(input);
  assert.equal(JSON.stringify(input), snapshot);
  assert.equal(p.schema, SCHEMA);
  assert.equal(p.name, 'minimal');
  assert.deepEqual(p, {
    schema: SCHEMA,
    name: 'minimal',
    algorithms: { allow: ['RS256'] },
    keys: { type: 'public', binding: 'enforced', source: 'trusted' },
    claims: { requireExp: true, requireNbf: true, requireAud: true, requireIss: true, leewaySec: 0 },
  });
  // 归一结果的数组不与默认值共享引用
  p.algorithms.allow.push('none');
  assert.deepEqual(DEFAULTS['algorithms.allow'], ['RS256']);
  // 缺省 name 回落为 unnamed
  assert.equal(validatePolicy({ schema: SCHEMA }).name, 'unnamed');
  // 归一结果不与输入共享节对象
  const src = { schema: SCHEMA, keys: { source: 'jku' } };
  const srcSnapshot = JSON.stringify(src);
  const q = validatePolicy(src);
  assert.equal(JSON.stringify(src), srcSnapshot, 'validatePolicy 不得把缺省 dial 写回输入（与输入共享节对象）');
  src.keys.source = 'trusted';
  assert.equal(q.keys.source, 'jku');
});

test('policy：int dial 越界 / 非整数 / 非数字抛 PolicyError', () => {
  assert.throws(() => validatePolicy(base({ claims: { leewaySec: -1 } })), /claims.leewaySec 必须在 \[0, 86400\] 内/);
  assert.throws(() => validatePolicy(base({ claims: { leewaySec: 86401 } })), /claims.leewaySec 必须在 \[0, 86400\] 内/);
  assert.throws(() => validatePolicy(base({ claims: { leewaySec: 1.5 } })), (e) => e instanceof PolicyError && e.message.includes('必须是整数或 "opaque"'));
  assert.throws(() => validatePolicy(base({ claims: { leewaySec: '300' } })), /claims.leewaySec 必须是整数或 "opaque"/);
  assert.throws(() => validatePolicy(base({ claims: { leewaySec: true } })), PolicyError);
  assert.throws(() => validatePolicy(base({ claims: { leewaySec: null } })), PolicyError);
});

test('policy：int 边界值（min / max）合法，越界 1 抛错', () => {
  assert.equal(validatePolicy(base({ claims: { leewaySec: 0 } })).claims.leewaySec, 0);
  assert.equal(validatePolicy(base({ claims: { leewaySec: 86400 } })).claims.leewaySec, 86400);
  assert.equal(validatePolicy(base({ claims: { leewaySec: 300 } })).claims.leewaySec, 300);
  assert.throws(() => validatePolicy(base({ claims: { leewaySec: -1 } })), PolicyError);
  assert.throws(() => validatePolicy(base({ claims: { leewaySec: 86401 } })), PolicyError);
});

test('policy：bool dial 非布尔抛 PolicyError', () => {
  for (const key of ['requireExp', 'requireNbf', 'requireAud', 'requireIss']) {
    assert.equal(validatePolicy(base({ claims: { [key]: false } })).claims[key], false, key);
    assert.equal(validatePolicy(base({ claims: { [key]: true } })).claims[key], true, key);
    assert.throws(() => validatePolicy(base({ claims: { [key]: 'true' } })), /必须是 true \/ false 或 "opaque"/, key);
    assert.throws(() => validatePolicy(base({ claims: { [key]: 1 } })), PolicyError, key);
    assert.throws(() => validatePolicy(base({ claims: { [key]: null } })), PolicyError, key);
  }
});

test('policy：opaque 对四类 dial 都合法，opaqueDials 按登记顺序', () => {
  const p = validatePolicy(base({
    algorithms: { allow: 'opaque' },
    keys: { type: 'opaque', binding: 'opaque', source: 'opaque' },
    claims: { requireExp: 'opaque', requireNbf: 'opaque', requireAud: 'opaque', requireIss: 'opaque', leewaySec: 'opaque' },
  }));
  assert.equal(p.algorithms.allow, OPAQUE);
  assert.equal(p.keys.type, OPAQUE);
  assert.equal(p.claims.requireExp, OPAQUE);
  assert.equal(p.claims.leewaySec, OPAQUE);
  assert.deepEqual(opaqueDials(p), DIAL_NAMES);
  const q = validatePolicy(base({ claims: { requireAud: 'opaque', leewaySec: 'opaque' }, keys: { source: 'opaque' } }));
  assert.deepEqual(opaqueDials(q), ['keys.source', 'claims.requireAud', 'claims.leewaySec']);
  assert.deepEqual(opaqueDials(validatePolicy(base())), []);
  assert.deepEqual(opaqueDials(null), []);
});

test('policy：未知顶层字段 / 未知节内字段 / 节类型不对 / 非对象抛 PolicyError', () => {
  assert.throws(() => validatePolicy(null), /策略必须是 JSON 对象/);
  assert.throws(() => validatePolicy([]), /策略必须是 JSON 对象/);
  assert.throws(() => validatePolicy('x'), /策略必须是 JSON 对象/);
  assert.throws(() => validatePolicy(42), /策略必须是 JSON 对象/);
  assert.throws(() => validatePolicy(base({ extra: 1 })), /策略里不认识的字段：extra/);
  assert.throws(() => validatePolicy(base({ algorithms: { allow: ['RS256'], max: 1 } })), /algorithms 里不认识的字段：max/);
  assert.throws(() => validatePolicy(base({ keys: { type: 'public', kid: 'x' } })), /keys 里不认识的字段：kid/);
  assert.throws(() => validatePolicy(base({ claims: { requireExp: true, exp: 1 } })), /claims 里不认识的字段：exp/);
  assert.throws(() => validatePolicy(base({ algorithms: 'RS256' })), /algorithms 必须是 JSON 对象/);
  assert.throws(() => validatePolicy(base({ keys: ['public'] })), /keys 必须是 JSON 对象/);
  assert.throws(() => validatePolicy(base({ claims: null })), /claims 必须是 JSON 对象/);
  assert.equal(validatePolicy(base({ keys: undefined })).keys.type, 'public');
});

test('policy：schema 不符 / name 非空字符串校验', () => {
  assert.throws(() => validatePolicy({ schema: 'jwtverifyproof.policy.v2' }), /schema 必须是 "jwtverifyproof.policy.v1"/);
  assert.throws(() => validatePolicy({}), /schema 必须是 "jwtverifyproof.policy.v1"/);
  assert.throws(() => validatePolicy(base({ name: '' })), /name 必须是非空字符串/);
  assert.throws(() => validatePolicy(base({ name: 42 })), /name 必须是非空字符串/);
  assert.throws(() => validatePolicy(base({ name: null })), /name 必须是非空字符串/);
  assert.equal(validatePolicy(base({ name: 'x' })).name, 'x');
});

test('policy：list dial 类型错 / 未知算法 / 重复元素 / 非字符串元素抛 PolicyError', () => {
  assert.throws(() => validatePolicy(base({ algorithms: { allow: 'RS256' } })), /algorithms.allow 必须是算法名数组或 "opaque"/);
  assert.throws(() => validatePolicy(base({ algorithms: { allow: null } })), PolicyError);
  assert.throws(() => validatePolicy(base({ algorithms: { allow: ['HS512'] } })), /algorithms.allow 含不认识的算法 "HS512"/);
  assert.throws(() => validatePolicy(base({ algorithms: { allow: ['rs256'] } })), /含不认识的算法/);
  assert.throws(() => validatePolicy(base({ algorithms: { allow: ['RS256', 'RS256'] } })), /algorithms.allow 里 RS256 出现了不止一次/);
  assert.throws(() => validatePolicy(base({ algorithms: { allow: [42] } })), /含不认识的算法 42/);
  assert.deepEqual(validatePolicy(base({ algorithms: { allow: [] } })).algorithms.allow, []);
  assert.deepEqual(validatePolicy(base({ algorithms: { allow: ['none', 'HS256', 'RS256', 'ES256'] } })).algorithms.allow, ['none', 'HS256', 'RS256', 'ES256']);
  const src = { schema: SCHEMA, algorithms: { allow: ['HS256'] } };
  const p = validatePolicy(src);
  src.algorithms.allow.push('none');
  assert.deepEqual(p.algorithms.allow, ['HS256']);
});

test('policy：getDial / setDial / clonePolicy 语义', () => {
  const p = validatePolicy(base({ name: 'a', keys: { source: 'jku' } }));
  assert.equal(getDial(p, 'keys.source'), 'jku');
  assert.equal(getDial(p, 'algorithms.allow').length, 1);
  assert.equal(getDial(p, 'no.such'), undefined);
  assert.equal(getDial(null, 'keys.source'), undefined);
  const q = setDial(p, 'keys.source', 'trusted');
  assert.equal(q.keys.source, 'trusted');
  assert.equal(p.keys.source, 'jku');
  assert.notEqual(q.keys, p.keys);
  const r = setDial(p, 'algorithms.allow', ['none']);
  assert.deepEqual(r.algorithms.allow, ['none']);
  assert.notEqual(r.algorithms.allow, p.algorithms.allow);
  assert.throws(() => setDial(p, 'keys.nope', 1), /未知 dial：keys.nope/);
  assert.throws(() => setDial(p, 'nope.source', 1), /未知 dial：nope.source/);
  const c = clonePolicy(p);
  assert.deepEqual(c, p);
  assert.notEqual(c.keys, p.keys);
  assert.notEqual(c.algorithms, p.algorithms);
  assert.notEqual(c.algorithms.allow, p.algorithms.allow);
  assert.notEqual(c.claims, p.claims);
  c.algorithms.allow.push('none');
  assert.equal(p.algorithms.allow.length, 1);
});

test('policy：DIAL_NAMES 顺序固定，LIST / ENUM / BOOL / INT 划分正确', () => {
  assert.deepEqual(LIST_DIAL_NAMES, ['algorithms.allow']);
  assert.deepEqual(ENUM_DIAL_NAMES, ['keys.type', 'keys.binding', 'keys.source']);
  assert.deepEqual(BOOL_DIAL_NAMES, ['claims.requireExp', 'claims.requireNbf', 'claims.requireAud', 'claims.requireIss']);
  assert.deepEqual(INT_DIAL_NAMES, ['claims.leewaySec']);
  const union = [...LIST_DIAL_NAMES, ...ENUM_DIAL_NAMES, ...BOOL_DIAL_NAMES, ...INT_DIAL_NAMES];
  assert.equal(union.length, 9);
  assert.deepEqual([...union].sort(), [...DIAL_NAMES].sort());
  for (const n of DIAL_NAMES) {
    assert.equal(typeof DEFAULTS[n] !== 'undefined', true, n);
  }
});

test('policy：全部非法夹具在结构校验层抛 PolicyError', () => {
  const invalid = readdirSync(FIXDIR).filter((n) => n.startsWith('invalid-')).sort();
  assert.equal(invalid.length, 23);
  for (const f of invalid) {
    if (f === 'invalid-json.json') {
      assert.throws(() => JSON.parse(readFileSync(join(FIXDIR, f), 'utf8')), SyntaxError, f);
      continue;
    }
    assert.throws(() => validatePolicy(raw(f)), (e) => e instanceof PolicyError, f);
  }
});
