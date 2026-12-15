// 报告渲染（report.mjs）的单元测试：文本 / JSON / Markdown 的字段契约与三态折叠。
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  VERDICT_MARK, severityTag, layerShort, scenarioLabel, claimsLabel, observationLabel,
  renderText, renderJson, renderMarkdown, render,
} from '../src/report.mjs';
import { auditPolicy } from '../src/audit.mjs';
import { validatePolicy } from '../src/policy.mjs';
import { finding } from '../src/rules.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const FIX = (name) => validatePolicy(JSON.parse(readFileSync(join(ROOT, 'examples', 'fixtures', name), 'utf8')));
const audit = (name) => auditPolicy(FIX(name));

test('renderText：首行策略、第二行结论、末行退出码', () => {
  const text = renderText(audit('jw103-jku.json'));
  const lines = text.split('\n');
  assert.equal(lines[0], '策略：jw103-jku');
  assert.ok(lines[1].startsWith('结论：✘ bypassable（结构证明 unsound｜见证 1 条｜发现 1 条）'));
  assert.equal(lines[lines.length - 1], '退出码：1');
  assert.equal(text.endsWith('\n'), false);
  const sound = renderText(audit('minimal.json'));
  assert.equal(sound.split('\n')[1], '结论：✔ sound（结构证明 sound｜见证 0 条｜发现 0 条）');
  assert.equal(sound.split('\n').pop(), '退出码：0');
  const unproven = renderText(audit('jw111-opaque-dial.json'));
  assert.ok(unproven.split('\n')[1].startsWith('结论：？ unproven'));
  assert.equal(unproven.split('\n').pop(), '退出码：3');
});

test('renderText：sound 无发现时的两行说明', () => {
  const text = renderText(audit('sound-strict.json'));
  assert.ok(text.includes('未发现任何会改变结论的发现。'));
  assert.ok(text.includes('结构证明的每条义务都成立，见证搜索也未构造出「被验证器接受、却越过算法 / 密钥 / 声明闸」的令牌。'));
  assert.equal(text.includes('──'), false);
});

test('renderText：按严重度分组（会改变结论 / 模型外）', () => {
  const j101 = renderText(audit('jw101-alg-none.json'));
  assert.ok(j101.includes('── 会改变结论的发现（1）'));
  assert.ok(j101.includes('[严重] JW101 alg-none-accepted（算法层）'));
  const j104 = renderText(audit('jw104-exp-unchecked.json'));
  assert.ok(j104.includes('[错误] JW104 exp-unchecked（声明层）'));
  const mixed = renderText(audit('unsafe-plus-opaque.json'));
  assert.ok(mixed.includes('── 会改变结论的发现（1）'));
  assert.ok(mixed.includes('── 模型外行为与弃权（1）'));
  assert.ok(mixed.includes('[未决] JW111 opaque-dial（元层）'));
  assert.ok(mixed.includes('声明为 opaque 的 dial：claims.requireIss'));
  const op = renderText(audit('jw111-opaque-dial.json'));
  assert.ok(op.includes('── 模型外行为与弃权（1）'));
  assert.equal(op.includes('── 会改变结论的发现'), false);
  assert.equal(op.includes('── 提示'), false);
});

test('renderText：每条见证带场景 / 声明 / 观测 / 令牌串 / 归因', () => {
  const text = renderText(audit('jw101-alg-none.json'));
  assert.ok(text.includes('场景：alg-none-unsigned｜now=1700000000｜alg=none · signature=none · kid=default · jku=- · jwk=否'));
  assert.ok(text.includes('声明：claims={"sub":"user-42","iss":"https://issuer.example","aud":"https://api.example.com","exp":1700000600}｜期望 aud=https://api.example.com · iss=https://issuer.example'));
  assert.ok(text.includes('观测：算法闸 ✔（alg=none · 允许 [none]） → 签名闸 ✔（alg=none 无签名） → exp 闸 ✔（exp=1700000600 · now=1700000000 · 容差=0s） → nbf 闸 ✔（nbf=缺失 · now=1700000000 · 容差=0s） → aud 闸 ✔（aud="https://api.example.com" · 期望=https://api.example.com） → iss 闸 ✔（iss="https://issuer.example" · 期望=https://issuer.example）｜结果：接受'));
  assert.ok(text.includes('令牌串：eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.'));
  assert.ok(text.includes('归因：只把该 dial 改回默认值，该见证消失（受控）'));
  const masked = renderText(audit('masked-exp-leeway.json'));
  assert.ok(masked.includes('归因：原策略上被其他 dial 遮蔽；隔离该 dial 后独立复现'));
  const j102 = renderText(audit('jw102-key-type-confusion.json'));
  assert.ok(j102.includes('密钥闸（source=trusted → 受信任公钥） → 签名闸 ✔（HMAC 用公钥字节签名 · 算法混淆）'));
  const j103 = renderText(audit('jw103-jku.json'));
  assert.ok(j103.includes('密钥闸（source=jku → 攻击者密钥） → 签名闸 ✔（攻击者密钥 · signature=attacker）'));
  const j105 = renderText(audit('jw105-leeway.json'));
  assert.ok(j105.includes('exp 闸 ✔（exp=1699999699 · now=1700000000 · 容差=301s · 已过期 · 容差放行）'));
  assert.ok(j105.includes('nbf 闸 ✔（nbf=缺失 · now=1700000000 · 容差=301s）'));
});

test('renderText：--verbose 追加见证类型、根因 dial 与结构证明义务', () => {
  const plain = renderText(audit('jw106-nbf-unchecked.json'));
  assert.equal(plain.includes('见证类型：'), false);
  assert.equal(plain.includes('根因 dial：'), false);
  assert.equal(plain.includes('结构证明义务'), false);
  const verbose = renderText(audit('jw106-nbf-unchecked.json'), { verbose: true });
  assert.ok(verbose.includes('见证类型：nbf-unchecked'));
  assert.ok(verbose.includes('根因 dial：claims.requireNbf'));
  assert.ok(verbose.includes('── 结构证明义务（8）'));
  assert.ok(verbose.includes('✘ P-NBF-CHECKED [unsound]'));
  assert.ok(verbose.includes('✔ P-ALG-NONE [sound] algorithms.allow=[RS256]：未包含 none'));
  assert.equal(verbose.split('\n').pop(), '退出码：1');
});

test('renderText：opaque 说明行', () => {
  const text = renderText(audit('jw111-opaque-multi.json'));
  assert.ok(text.includes('声明为 opaque 的 dial：keys.source、claims.leewaySec'));
  assert.ok(text.includes('这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「不知道」当成「没问题」。'));
});

test('renderText：warning 级发现归入提示组且不改变结论', () => {
  const res = audit('minimal.json');
  const warn = { code: 'JW199', layer: 'alg', severity: 'warning', title: 'demo-hint', subject: 'algorithms.allow', message: '仅供排查的提示' };
  const text = renderText({ ...res, findings: [warn] });
  assert.ok(text.includes('── 提示（1）· 不改变结论，仅供排查'));
  assert.ok(text.includes('[提示] JW199 demo-hint（算法层）'));
  assert.ok(text.includes('      仅供排查的提示'));
  assert.equal(text.includes('── 会改变结论的发现'), false);
  assert.equal(text.includes('── 模型外行为与弃权'), false);
  assert.equal(text.split('\n').pop(), '退出码：0');
});

test('scenarioLabel / claimsLabel：场景描述与声明行', () => {
  const w = {
    scenario: { name: 's', now: 1 },
    token: { alg: 'HS256', signature: 'public-key-hmac', kid: '../x', jku: 'https://a', jwk: true, claims: { sub: 'u' } },
    expected: { audience: 'aud-x', issuer: 'iss-x' },
  };
  assert.equal(scenarioLabel(w), 's｜now=1｜alg=HS256 · signature=public-key-hmac · kid=../x · jku=https://a · jwk=是');
  assert.equal(claimsLabel(w), 'claims={"sub":"u"}｜期望 aud=aud-x · iss=iss-x');
  const w2 = { ...w, token: { ...w.token, kid: 'default', jku: null, jwk: false } };
  assert.equal(scenarioLabel(w2), 's｜now=1｜alg=HS256 · signature=public-key-hmac · kid=default · jku=- · jwk=否');
});

test('observationLabel：七道闸的启用 / 通过 / 拒绝文案', () => {
  const g = {
    alg: { passed: false, algorithm: 'ES256', allowed: ['RS256'] },
    key: { active: false, source: 'trusted', effective: 'none', configuredKind: 'public' },
    sig: { passed: false, unsigned: false, confusion: false, keyKind: 'secret', algorithm: 'HS256', signature: 'trusted' },
    exp: { active: true, passed: false, exp: null, expired: false, leewayApplied: false, leewaySec: 0 },
    nbf: { active: false, passed: false, nbf: null, future: false, leewaySec: 0 },
    aud: { active: false, passed: false, aud: null, expected: 'a' },
    iss: { active: false, passed: false, iss: null, expected: 'i' },
  };
  const line = observationLabel({ scenario: { now: 5 }, gates: g, accepted: false, rejectedAt: 'alg' });
  assert.equal(
    line,
    '算法闸 ✘（alg=ES256 · 允许 [RS256]） → 签名闸 ✘（HS256 · 共享密钥 · signature=trusted） → exp 闸 ✘（exp=缺失 · now=5 · 容差=0s） → nbf 闸 未启用（requireNbf=false） → aud 闸 未启用（requireAud=false） → iss 闸 未启用（requireIss=false）｜结果：在 alg 闸拒绝',
  );
  const secretKey = observationLabel({ scenario: { now: 5 }, gates: { ...g, alg: { passed: true, algorithm: 'HS256', allowed: ['HS256'] }, key: { active: true, source: 'trusted', effective: 'trusted', configuredKind: 'secret' }, sig: { ...g.sig, passed: true }, exp: { ...g.exp, passed: true, exp: 9 }, nbf: { ...g.nbf, active: true, passed: true, nbf: 1 }, aud: { ...g.aud, active: true, passed: true, aud: 'a' }, iss: { ...g.iss, active: true, passed: true, iss: 'i' } }, accepted: true, rejectedAt: null });
  assert.ok(secretKey.includes('密钥闸（source=trusted → 受信任共享密钥）'));
  assert.ok(secretKey.includes('签名闸 ✔（HS256 · 共享密钥 · signature=trusted）'));
  assert.ok(secretKey.includes('exp 闸 ✔（exp=9 · now=5 · 容差=0s）'));
  assert.ok(secretKey.includes('nbf 闸 ✔（nbf=1 · now=5 · 容差=0s）'));
  assert.ok(secretKey.includes('aud 闸 ✔（aud="a" · 期望=a）'));
  assert.ok(secretKey.includes('iss 闸 ✔（iss="i" · 期望=i）｜结果：接受'));
  assert.equal(secretKey.includes('未启用'), false);
});

test('renderJson：schema / verdict / exitCode / findings 字段契约', () => {
  const json = JSON.parse(renderJson(audit('jw106-nbf-unchecked.json')));
  assert.equal(json.schema, 'jwtverifyproof.report.v1');
  assert.equal(json.policy, 'jw106-nbf-unchecked');
  assert.equal(json.verdict, 'bypassable');
  assert.equal(json.exitCode, 1);
  assert.equal(json.witnessCount, 1);
  assert.equal(json.proof.status, 'unsound');
  assert.equal(json.proof.obligations.length, 8);
  assert.equal(json.opaqueDials.length, 0);
  assert.equal(json.findings.length, 1);
  assert.deepEqual(Object.keys(json.findings[0]).sort(), ['code', 'layer', 'message', 'severity', 'subject', 'title', 'witness'].sort());
  assert.equal(json.findings[0].code, 'JW106');
  assert.equal(json.findings[0].witness.kind, 'nbf-unchecked');
  assert.equal(json.findings[0].witness.rootDial, 'claims.requireNbf');
  assert.equal(json.findings[0].witness.token.claims.nbf, 1700003600);
  assert.equal(json.findings[0].witness.gates.nbf.active, false);
  const op = JSON.parse(renderJson(audit('jw111-opaque-dial.json')));
  assert.equal(op.verdict, 'unproven');
  assert.equal(op.exitCode, 3);
  assert.deepEqual(op.opaqueDials, ['claims.requireAud']);
  assert.equal('witness' in op.findings[0], false);
  assert.equal(op.witnessCount, 0);
});

test('renderMarkdown：标题 / 义务表 / 发现表 / 可复现令牌', () => {
  const md = renderMarkdown(audit('jw106-nbf-unchecked.json'));
  assert.ok(md.startsWith('# JWT 验证策略审计 — jw106-nbf-unchecked\n'));
  assert.ok(md.includes('**结论：bypassable**（结构证明 unsound，见证 1 条，发现 1 条）'));
  assert.ok(md.includes('## 结构证明义务'));
  assert.ok(md.includes('| `P-NBF-CHECKED` |'));
  assert.ok(md.includes('## 发现'));
  assert.ok(md.includes('| `JW106` | error | claims | nbf-unchecked |'));
  assert.ok(md.includes('## 可复现令牌'));
  assert.ok(md.includes('- `JW106` — nbf-in-future｜'));
  assert.ok(md.includes('- 根因 dial：`claims.requireNbf`（controlled）'));
  assert.ok(md.includes('- 令牌串：`'));
  const empty = renderMarkdown(audit('minimal.json'));
  assert.ok(empty.includes('## 发现\n\n无。'));
  assert.equal(empty.includes('## 可复现令牌'), false);
  const op = renderMarkdown(audit('jw111-opaque-dial.json'));
  assert.ok(op.includes('**结论：unproven**（结构证明 unproven，见证 0 条，发现 1 条）'));
  assert.ok(op.includes('| `JW111` | unproven | meta | opaque-dial |'));
});

test('render：format 分发（text / json / markdown / md）', () => {
  const res = audit('jw105-leeway.json');
  assert.equal(render(res, 'text'), renderText(res));
  assert.equal(render(res, 'json'), renderJson(res));
  assert.equal(render(res, 'markdown'), renderMarkdown(res));
  assert.equal(render(res, 'md'), renderMarkdown(res));
  assert.equal(render(res, 'unknown'), renderText(res));
  assert.equal(render(res, 'text', { verbose: true }), renderText(res, { verbose: true }));
});

test('renderText：标签不重复拼接单位后缀（铁律 163）', () => {
  for (const name of ['jw101-alg-none.json', 'jw102-key-type-confusion.json', 'jw105-leeway.json', 'masked-exp-leeway.json', 'unsafe-plus-opaque.json', 'jw111-opaque-dial.json']) {
    const text = renderText(audit(name), { verbose: true });
    assert.doesNotMatch(text, /条条|位位|层层|））|（（/, name);
  }
  const res = audit('masked-exp-leeway.json');
  const w = res.findings[1].witness;
  const noW = renderText({ ...res, findings: [finding('JW105', 'claims.leewaySec', 'm')] });
  assert.equal(noW.includes('场景：'), false);
  const noRoot = renderText({ ...res, findings: [{ ...finding('JW105', 'x', 'm', { ...w, rootDial: null }) }] }, { verbose: true });
  assert.ok(noRoot.includes('根因 dial：（补充证据）'));
});

test('renderText：severityTag / layerShort / VERDICT_MARK 映射', () => {
  assert.equal(VERDICT_MARK.sound, '✔');
  assert.equal(VERDICT_MARK.bypassable, '✘');
  assert.equal(VERDICT_MARK.unproven, '？');
  assert.equal(severityTag('critical'), '严重');
  assert.equal(severityTag('error'), '错误');
  assert.equal(severityTag('warning'), '提示');
  assert.equal(severityTag('unproven'), '未决');
  assert.equal(severityTag('weird'), 'weird');
  assert.equal(layerShort('alg'), '算法层');
  assert.equal(layerShort('key'), '密钥层');
  assert.equal(layerShort('claims'), '声明层');
  assert.equal(layerShort('clock'), '时钟层');
  assert.equal(layerShort('meta'), '元层');
  assert.equal(layerShort('other'), 'other');
});
