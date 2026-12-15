// 审计编排（audit.mjs）的单元测试：发现集合 / 顺序 / 结论 / 两层证据交叉核对。
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditPolicy, crossCheck, OBLIGATION_CODES, CODE_TO_OBLIGATION } from '../src/audit.mjs';
import { validatePolicy, SCHEMA } from '../src/policy.mjs';
import { exitCodeForVerdict } from '../src/verdict.mjs';
import { finding } from '../src/rules.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const FIXDIR = join(ROOT, 'examples', 'fixtures');
const FIX = (name) => JSON.parse(readFileSync(join(FIXDIR, name), 'utf8'));
const P = (over = {}) => validatePolicy({ schema: SCHEMA, name: 't', ...over });
const run = (over) => auditPolicy(P(over));
const codes = (res) => res.findings.map((f) => f.code);
const validFiles = () => readdirSync(FIXDIR).filter((n) => n.endsWith('.json') && !n.startsWith('invalid-')).sort();
const W = (code, kind) => ({ code, witness: { kind } });

test('auditPolicy：单缺陷夹具只命中对应规则码（14 份）', () => {
  const EXPECT = {
    'jw101-alg-none.json': ['JW101', 'bypassable', 1],
    'jw101-alg-none-mixed.json': ['JW101', 'bypassable', 1],
    'jw101-none-only-jku.json': ['JW101', 'bypassable', 1],
    'jw102-key-type-confusion.json': ['JW102', 'bypassable', 1],
    'jw102-mixed-algs.json': ['JW102', 'bypassable', 1],
    'jw103-jku.json': ['JW103', 'bypassable', 1],
    'jw103-jwk.json': ['JW103', 'bypassable', 1],
    'jw103-kid-path.json': ['JW103', 'bypassable', 1],
    'jw104-exp-unchecked.json': ['JW104', 'bypassable', 1],
    'jw105-leeway.json': ['JW105', 'bypassable', 1],
    'jw105-leeway-max.json': ['JW105', 'bypassable', 1],
    'jw106-nbf-unchecked.json': ['JW106', 'bypassable', 1],
    'jw107-aud-unchecked.json': ['JW107', 'bypassable', 1],
    'jw108-iss-unchecked.json': ['JW108', 'bypassable', 1],
  };
  assert.equal(Object.keys(EXPECT).length, 14);
  for (const [file, [code, verdict, exit]] of Object.entries(EXPECT)) {
    const res = auditPolicy(validatePolicy(FIX(file)));
    assert.deepEqual(codes(res), [code], file);
    assert.equal(res.verdict, verdict, file);
    assert.equal(exitCodeForVerdict(res.verdict), exit, file);
    assert.equal(res.witnesses.length, 1, file);
    assert.equal(res.findings[0].witness.necessity, 'controlled', file);
  }
});

test('auditPolicy：sound 夹具无发现、结论 sound、无见证', () => {
  const sound = [
    'minimal.json', 'sound-strict.json', 'sound-empty-allow.json', 'sound-empty-allow-jku.json', 'sound-hs256-secret.json',
    'sound-mixed-allow-enforced.json', 'sound-leeway-within.json', 'sound-no-accepting-path.json', 'sound-claims-dormant.json',
  ];
  assert.equal(sound.length, 9);
  for (const file of sound) {
    const res = auditPolicy(validatePolicy(FIX(file)));
    assert.deepEqual(codes(res), [], file);
    assert.equal(res.verdict, 'sound', file);
    assert.equal(res.witnesses.length, 0, file);
    assert.equal(res.proof.status, 'sound', file);
    assert.equal(exitCodeForVerdict(res.verdict), 0, file);
  }
});

test('auditPolicy：opaque 夹具只出 JW111，结论 unproven，无见证', () => {
  for (const file of ['jw111-opaque-dial.json', 'jw111-opaque-multi.json', 'jw111-opaque-allow.json']) {
    const res = auditPolicy(validatePolicy(FIX(file)));
    assert.deepEqual(codes(res), ['JW111'], file);
    assert.equal(res.verdict, 'unproven', file);
    assert.equal(res.witnesses.length, 0, file);
    assert.equal(res.proof.status, 'unproven', file);
    assert.ok(res.opaqueDials.length > 0, file);
    assert.equal(exitCodeForVerdict(res.verdict), 3, file);
  }
  assert.deepEqual(auditPolicy(validatePolicy(FIX('jw111-opaque-dial.json'))).opaqueDials, ['claims.requireAud']);
  assert.deepEqual(
    auditPolicy(validatePolicy(FIX('jw111-opaque-multi.json'))).opaqueDials,
    ['keys.source', 'claims.leewaySec'],
  );
  assert.deepEqual(auditPolicy(validatePolicy(FIX('jw111-opaque-allow.json'))).opaqueDials, ['algorithms.allow']);
  // JW111 没有见证形态要求：交叉核对不得因为「没有见证」把它判成矛盾
  const soundProof = { status: 'sound', obligations: [] };
  assert.equal(crossCheck(soundProof, [], [finding('JW111', 'policy', '策略声明了模型外行为：claims.requireAud')]), null);
});

test('auditPolicy：unsafe 与 opaque 并存时 bypassable 优先', () => {
  const a = auditPolicy(validatePolicy(FIX('unsafe-plus-opaque.json')));
  assert.deepEqual(codes(a), ['JW105', 'JW111']);
  assert.equal(a.verdict, 'bypassable');
  assert.equal(exitCodeForVerdict(a.verdict), 1);
  assert.equal(a.witnesses.length, 1);
  assert.equal(a.witnesses[0].code, 'JW105');
});

test('auditPolicy：masked 夹具的发现集合与顺序', () => {
  const res = auditPolicy(validatePolicy(FIX('masked-exp-leeway.json')));
  assert.deepEqual(codes(res), ['JW104', 'JW105']);
  assert.equal(res.verdict, 'bypassable');
  assert.equal(res.proof.status, 'unsound');
  assert.equal(res.witnesses.length, 2);
  assert.equal(res.findings[0].witness.necessity, 'controlled');
  assert.equal(res.findings[1].witness.necessity, 'masked');
  assert.equal(res.findings[1].subject, 'claims.leewaySec');
});

test('auditPolicy：multi-unsafe 的发现集合与顺序', () => {
  const u = auditPolicy(validatePolicy(FIX('multi-unsafe.json')));
  assert.deepEqual(codes(u), ['JW101', 'JW102', 'JW103', 'JW104', 'JW105', 'JW106', 'JW107', 'JW108']);
  assert.equal(u.verdict, 'bypassable');
  assert.equal(u.proof.status, 'unsound');
  assert.equal(u.witnesses.length, 8);
  assert.deepEqual(
    u.findings.map((f) => f.witness.necessity),
    ['controlled', 'controlled', 'controlled', 'controlled', 'masked', 'controlled', 'controlled', 'controlled'],
  );
});

test('auditPolicy：带见证的发现 subject 是根因 dial，无见证发现不带 witness 字段', () => {
  const res = auditPolicy(validatePolicy(FIX('multi-unsafe.json')));
  for (const f of res.findings) {
    assert.equal(typeof f.subject, 'string');
    assert.ok(f.subject.includes('.'), f.code);
    assert.equal('witness' in f, true, f.code);
    assert.equal(f.subject, f.witness.rootDial, f.code);
  }
  const op = auditPolicy(validatePolicy(FIX('jw111-opaque-dial.json')));
  assert.equal('witness' in op.findings[0], false);
  assert.equal(op.findings[0].subject, 'policy');
});

test('auditPolicy：全部合法夹具不出现 JW112，verdict 与 exitCode 一致', () => {
  for (const file of validFiles()) {
    const res = auditPolicy(validatePolicy(FIX(file)));
    assert.equal(codes(res).includes('JW112'), false, file);
    assert.equal(exitCodeForVerdict(res.verdict), { sound: 0, bypassable: 1, unproven: 3 }[res.verdict], file);
    assert.equal(res.findings.length, res.witnesses.length + (res.findings.some((f) => f.code === 'JW111') ? 1 : 0), file);
  }
});

test('auditPolicy：不修改输入策略，重复调用结果一致', () => {
  const p = P({
    algorithms: { allow: ['HS256', 'none'] },
    keys: { type: 'public', binding: 'loose', source: 'jku' },
    claims: { requireExp: false, leewaySec: 600 },
  });
  const before = JSON.stringify(p);
  const a = JSON.stringify(auditPolicy(p));
  const b = JSON.stringify(auditPolicy(p));
  assert.equal(a, b);
  assert.equal(JSON.stringify(p), before);
});

test('auditPolicy：dial 组合网格（320 份策略）不出现 JW112', () => {
  const ALLOWS = [['RS256'], ['HS256'], ['RS256', 'HS256'], ['none'], []];
  const TYPES = ['public', 'secret'];
  const BINDINGS = ['enforced', 'loose'];
  const SOURCES = ['trusted', 'jku', 'jwk', 'kid-path'];
  const EXPS = [true, false];
  const LEEWAYS = [0, 301];
  let n = 0;
  for (const allow of ALLOWS) for (const type of TYPES) for (const binding of BINDINGS)
    for (const source of SOURCES) for (const requireExp of EXPS) for (const leewaySec of LEEWAYS) {
      const res = run({
        algorithms: { allow },
        keys: { type, binding, source },
        claims: { requireExp, requireNbf: true, requireAud: true, requireIss: true, leewaySec },
      });
      const label = JSON.stringify({ allow, type, binding, source, requireExp, leewaySec });
      assert.equal(codes(res).includes('JW112'), false, label);
      assert.equal(res.verdict === 'bypassable', res.findings.some((f) => f.severity === 'critical' || f.severity === 'error'), label);
      assert.equal(res.verdict === 'sound', res.findings.length === 0, label);
      n += 1;
    }
  assert.equal(n, 320);
});

test('crossCheck：四条矛盾判据各自返回说明，同向返回 null', () => {
  const ok = crossCheck(
    { status: 'unsound', obligations: [{ id: 'P-ALG-NONE', claim: 'c', status: 'unsound', detail: 'd' }] },
    [W('JW101', 'alg-none-accepted')],
    [finding('JW101', 'algorithms.allow', 'x')],
  );
  assert.equal(ok, null);

  // ① 证明判定某义务 unsound 但对应规则码无见证
  const badProof = { status: 'unsound', obligations: [{ id: 'P-KEY-SOURCE', claim: 'c', status: 'unsound', detail: 'd' }] };
  const m1 = crossCheck(badProof, [], [finding('JW103', 'keys.source', 'x')]);
  assert.ok(m1.includes('结构证明判定 P-KEY-SOURCE 不成立'));
  assert.ok(m1.includes('应发 JW103 之一'));
  assert.ok(m1.includes('两层证据矛盾'));

  // ② 见证复现了违规，但结构证明判定 sound
  const soundProof = { status: 'sound', obligations: [{ id: 'P-ALG-NONE', claim: 'c', status: 'sound', detail: 'd' }] };
  const m2 = crossCheck(soundProof, [W('JW101', 'alg-none-accepted')], [finding('JW101', 'algorithms.allow', 'x')]);
  assert.ok(m2.includes('见证搜索复现了违规（JW101）'));
  assert.ok(m2.includes('结构证明判定 sound'));

  // ④ 见证复现但对应义务判 sound / unproven（证明整体非 sound，避免先命中判据②）
  for (const status of ['sound', 'unproven']) {
    const mixed = { status: 'unproven', obligations: [{ id: 'P-ALG-NONE', claim: 'c', status, detail: 'd' }] };
    const m4 = crossCheck(mixed, [W('JW101', 'alg-none-accepted')], [finding('JW101', 'algorithms.allow', 'x')]);
    assert.ok(m4.includes('见证搜索复现了 JW101'));
    assert.ok(m4.includes(`P-ALG-NONE 判定 ${status}`));
    assert.ok(m4.includes('两层证据矛盾'));
  }
});

test('crossCheck：发现缺对应见证 / 形态不一致 → 矛盾', () => {
  const soundProof = { status: 'sound', obligations: [{ id: 'P-KEY-BINDING', claim: 'c', status: 'sound', detail: 'd' }] };
  const missing = crossCheck(soundProof, [], [finding('JW102', 'keys.binding', 'x')]);
  assert.ok(missing.includes('JW102 被判为缺陷（key-type-confusion）'));
  assert.ok(missing.includes('见证搜索未构造出任何复现'));

  const proof = { status: 'unsound', obligations: [{ id: 'P-KEY-BINDING', claim: 'c', status: 'unsound', detail: 'd' }] };
  const mismatch = crossCheck(proof, [W('JW102', 'alg-none-accepted')], [finding('JW102', 'keys.binding', 'x')]);
  assert.ok(mismatch.includes('要求 key-type-confusion 形态的见证'));
  assert.ok(mismatch.includes('实际只有 alg-none-accepted'));
  assert.ok(mismatch.includes('两层证据形态不一致'));
  const matched = crossCheck(proof, [W('JW102', 'key-type-confusion')], [finding('JW102', 'keys.binding', 'x')]);
  assert.equal(matched, null);
});

test('auditPolicy：unsound 义务必有同码见证，见证对应义务必为 unsound', () => {
  assert.deepEqual(Object.keys(CODE_TO_OBLIGATION).sort(), ['JW101', 'JW102', 'JW103', 'JW104', 'JW105', 'JW106', 'JW107', 'JW108']);
  for (const [obligation, list] of Object.entries(OBLIGATION_CODES)) {
    assert.equal(list.length, 1, obligation);
    assert.equal(CODE_TO_OBLIGATION[list[0]], obligation);
  }
  for (const file of validFiles()) {
    const res = auditPolicy(validatePolicy(FIX(file)));
    const wc = new Set(res.witnesses.map((w) => w.code));
    for (const o of res.proof.obligations) {
      if (o.status !== 'unsound') continue;
      const allowed = OBLIGATION_CODES[o.id] || [];
      assert.equal(allowed.some((c) => wc.has(c)), true, `${file} ${o.id}`);
    }
    for (const w of res.witnesses) {
      const o = res.proof.obligations.find((x) => x.id === CODE_TO_OBLIGATION[w.code]);
      assert.equal(o?.status, 'unsound', `${file} ${w.code}`);
    }
  }
});

test('auditPolicy：opaque 阻塞相关义务与见证（leewaySec=opaque 与 requireExp=opaque 两种方向）', () => {
  // requireExp=false 且 leewaySec=opaque：JW104 探针不依赖 leewaySec → 出 JW104 见证；P-LEEWAY-BOUND 弃权
  const a = run({ claims: { requireExp: false, leewaySec: 'opaque' } });
  assert.deepEqual(codes(a), ['JW104', 'JW111']);
  assert.equal(a.verdict, 'bypassable');
  assert.equal(a.witnesses.length, 1);
  assert.equal(a.witnesses[0].code, 'JW104');
  assert.equal(a.proof.obligations.find((o) => o.id === 'P-LEEWAY-BOUND').status, 'unproven');
  assert.equal(a.proof.obligations.find((o) => o.id === 'P-EXP-REQUIRED').status, 'unsound');
  // requireExp=opaque 且 leewaySec=700：JW105 依赖 requireExp → 跳过；JW104 自己的 dial 是 opaque → 跳过
  const b = run({ claims: { requireExp: 'opaque', leewaySec: 700 } });
  assert.deepEqual(codes(b), ['JW111']);
  assert.equal(b.verdict, 'unproven');
  assert.equal(b.witnesses.length, 0);
  assert.equal(b.proof.obligations.find((o) => o.id === 'P-EXP-REQUIRED').status, 'unproven');
  assert.equal(b.proof.obligations.find((o) => o.id === 'P-LEEWAY-BOUND').status, 'unproven');
});

test('auditPolicy：masked 归因的发现 witness 仍带完整观测（隔离后）', () => {
  const res = auditPolicy(validatePolicy(FIX('masked-exp-leeway.json')));
  const f = res.findings.find((x) => x.code === 'JW105');
  assert.equal(f.witness.necessity, 'masked');
  assert.equal(f.witness.scenario.name, 'expired-301s-ago-within-leeway');
  assert.equal(f.witness.token.claims.exp, 1700000000 - 301);
  assert.equal(f.witness.gates.exp.leewayApplied, true);
  assert.equal(f.witness.gates.exp.active, true);
  assert.equal(f.witness.config.requireExp, true);
  assert.equal(f.witness.config.leewaySec, 700);
  assert.equal(f.witness.config.allow.length, 1);
});
