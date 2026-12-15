// 夹具矩阵的整体测试：合法 / 非法 / 每条规则被命中 / 单缺陷隔离。
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { validatePolicy } from '../src/policy.mjs';
import { auditPolicy } from '../src/audit.mjs';
import { PolicyError } from '../src/errors.mjs';
import { RULES } from '../src/rules.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const FIXDIR = join(ROOT, 'examples', 'fixtures');
const ALL = readdirSync(FIXDIR).filter((n) => n.endsWith('.json')).sort();
const VALID = ALL.filter((n) => !n.startsWith('invalid-'));
const INVALID = ALL.filter((n) => n.startsWith('invalid-'));
const raw = (name) => JSON.parse(readFileSync(join(FIXDIR, name), 'utf8'));
const audit = (name) => auditPolicy(validatePolicy(raw(name)));

test('夹具矩阵：29 份合法夹具全部通过校验，52 = 29 合法 + 23 非法', () => {
  assert.equal(ALL.length, 52);
  assert.equal(VALID.length, 29);
  assert.equal(INVALID.length, 23);
  for (const f of VALID) {
    assert.doesNotThrow(() => validatePolicy(raw(f)), f);
  }
});

test('夹具矩阵：23 份非法夹具全部抛 PolicyError', () => {
  assert.equal(INVALID.length, 23);
  for (const f of INVALID) {
    let text;
    try {
      text = readFileSync(join(FIXDIR, f), 'utf8');
    } catch {
      text = '';
    }
    assert.throws(() => validatePolicy(JSON.parse(text)), (e) => e instanceof PolicyError || e instanceof SyntaxError, f);
  }
  // invalid-json.json 单独确认在 JSON.parse 阶段就失败
  assert.throws(() => JSON.parse(readFileSync(join(FIXDIR, 'invalid-json.json'), 'utf8')), SyntaxError);
  // 其余 22 份都能解析成 JSON，但结构校验失败
  for (const f of INVALID.filter((n) => n !== 'invalid-json.json')) {
    assert.doesNotThrow(() => JSON.parse(readFileSync(join(FIXDIR, f), 'utf8')), f);
    assert.throws(() => validatePolicy(raw(f)), PolicyError, f);
  }
});

test('夹具矩阵：每条规则码至少被一份夹具命中（JW112 除外）', () => {
  const hit = new Set();
  for (const f of VALID) {
    for (const fi of audit(f).findings) hit.add(fi.code);
  }
  for (const r of RULES) {
    if (r.code === 'JW112') {
      assert.equal(hit.has('JW112'), false);
      continue;
    }
    assert.equal(hit.has(r.code), true, `${r.code} 没有被任何夹具命中`);
  }
});

test('夹具矩阵：单缺陷夹具的发现集合恰好一条', () => {
  const SINGLE = [
    'jw101-alg-none.json', 'jw101-alg-none-mixed.json', 'jw101-none-only-jku.json',
    'jw102-key-type-confusion.json', 'jw102-mixed-algs.json',
    'jw103-jku.json', 'jw103-jwk.json', 'jw103-kid-path.json',
    'jw104-exp-unchecked.json', 'jw105-leeway.json', 'jw105-leeway-max.json',
    'jw106-nbf-unchecked.json', 'jw107-aud-unchecked.json', 'jw108-iss-unchecked.json',
  ];
  assert.equal(SINGLE.length, 14);
  for (const f of SINGLE) {
    const res = audit(f);
    assert.equal(res.findings.length, 1, f);
    assert.equal(res.witnesses.length, 1, f);
    assert.equal(res.findings[0].code, `JW${f.slice(2, 5)}`, f);
    assert.equal(res.findings[0].witness.necessity, 'controlled', f);
  }
});

test('夹具矩阵：opaque 夹具只出 JW111', () => {
  for (const f of ['jw111-opaque-dial.json', 'jw111-opaque-multi.json', 'jw111-opaque-allow.json']) {
    const res = audit(f);
    assert.deepEqual(res.findings.map((x) => x.code), ['JW111'], f);
    assert.equal(res.verdict, 'unproven', f);
    assert.equal(res.witnesses.length, 0, f);
  }
  const plus = audit('unsafe-plus-opaque.json');
  assert.equal(plus.findings.some((x) => x.code === 'JW111'), true);
  assert.equal(plus.verdict, 'bypassable');
});

test('夹具矩阵：sound 类夹具发现为空', () => {
  const sound = VALID.filter((n) => n === 'minimal.json' || n.startsWith('sound-'));
  assert.equal(sound.length, 9);
  for (const f of sound) {
    const res = audit(f);
    assert.deepEqual(res.findings, [], f);
    assert.equal(res.verdict, 'sound', f);
    assert.equal(res.proof.status, 'sound', f);
  }
});

test('夹具矩阵：所有夹具的审计结果不含 JW112', () => {
  for (const f of VALID) {
    const res = audit(f);
    assert.equal(res.findings.some((x) => x.code === 'JW112'), false, f);
    assert.equal(res.witnesses.some((w) => w.code === 'JW112'), false, f);
  }
});

test('夹具矩阵：夹具文件名与命中的规则码一致', () => {
  for (const f of VALID) {
    const res = audit(f);
    if (/^jw1\d\d-/.test(f)) {
      assert.equal(res.findings[0].code, `JW${f.slice(2, 5)}`, f);
    }
    if (f.startsWith('sound-')) {
      assert.equal(res.findings.length, 0, f);
    }
    if (f.startsWith('masked-') || f === 'multi-unsafe.json' || f === 'unsafe-plus-opaque.json') {
      assert.equal(res.verdict, 'bypassable', f);
    }
  }
});

test('夹具矩阵：遮蔽夹具（masked-*）同时含 controlled 与 masked 见证', () => {
  const masked = VALID.filter((n) => n.startsWith('masked-'));
  assert.equal(masked.length, 1);
  for (const f of masked) {
    const res = audit(f);
    const kinds = new Set(res.witnesses.map((w) => w.witness.necessity));
    assert.equal(kinds.has('controlled'), true, f);
    assert.equal(kinds.has('masked'), true, f);
    assert.deepEqual(res.findings.map((x) => x.code), ['JW104', 'JW105'], f);
    for (const w of res.witnesses) {
      assert.equal(w.witness.kind, res.findings.find((x) => x.code === w.code).witness.kind, f);
    }
  }
});

test('夹具矩阵：multi-unsafe 八条发现且 JW105 为 masked', () => {
  const res = audit('multi-unsafe.json');
  assert.deepEqual(res.findings.map((x) => x.code), ['JW101', 'JW102', 'JW103', 'JW104', 'JW105', 'JW106', 'JW107', 'JW108']);
  assert.equal(res.witnesses.length, 8);
  assert.equal(res.verdict, 'bypassable');
  for (const w of res.witnesses) {
    assert.equal(w.witness.necessity, w.code === 'JW105' ? 'masked' : 'controlled', w.code);
  }
});

test('夹具矩阵：夹具的 name 字段与文件名一致', () => {
  for (const f of VALID) {
    assert.equal(raw(f).name, f.replace(/\.json$/, ''), f);
  }
});
