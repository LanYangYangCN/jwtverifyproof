// CLI（cli.mjs / bin）的单元测试：参数解析、载入、退出码、三种格式、真实进程。
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { USAGE, parseArgs, loadPolicy, run, renderRules, renderExplain } from '../src/cli.mjs';
import { UsageError, PolicyError } from '../src/errors.mjs';
import { RULES, RULES_BY_CODE } from '../src/rules.mjs';
import { VERSION } from '../src/version.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin', 'jwtverifyproof.mjs');
const FIX = (name) => join(ROOT, 'examples', 'fixtures', name);
const sh = (args) => spawnSync(process.execPath, [BIN, ...args], { cwd: ROOT, encoding: 'utf8' });

test('parseArgs：默认值与子命令 / 位置参数', () => {
  assert.deepEqual(parseArgs([]), { command: null, file: null, format: 'text', verbose: false, quiet: false, code: null, help: false, version: false });
  const a = parseArgs(['audit', 'p.json']);
  assert.equal(a.command, 'audit');
  assert.equal(a.file, 'p.json');
  const e = parseArgs(['explain', 'JW101']);
  assert.equal(e.command, 'explain');
  assert.equal(e.code, 'JW101');
  const r = parseArgs(['rules']);
  assert.equal(r.command, 'rules');
  assert.equal(r.file, null);
});

test('parseArgs：--format 两种写法与非法值 / 缺值', () => {
  assert.equal(parseArgs(['audit', 'p.json', '--format', 'json']).format, 'json');
  assert.equal(parseArgs(['audit', 'p.json', '--format=markdown']).format, 'markdown');
  assert.equal(parseArgs(['rules', '--format', 'md']).format, 'md');
  assert.throws(() => parseArgs(['audit', 'p.json', '--format']), /--format 需要一个值/);
  assert.throws(() => parseArgs(['audit', 'p.json', '--format', 'yaml']), /--format 不支持 "yaml"/);
  assert.throws(() => parseArgs(['audit', 'p.json', '--format=xml']), /--format 不支持 "xml"/);
});

test('parseArgs：--verbose / --quiet / -q / --help / -h / --version / 未知选项', () => {
  const a = parseArgs(['audit', 'p.json', '--verbose', '--quiet']);
  assert.equal(a.verbose, true);
  assert.equal(a.quiet, true);
  assert.equal(parseArgs(['audit', 'p.json', '-q']).quiet, true);
  assert.equal(parseArgs(['--help']).help, true);
  assert.equal(parseArgs(['-h']).help, true);
  assert.equal(parseArgs(['--version']).version, true);
  assert.throws(() => parseArgs(['audit', 'p.json', '--nope']), /不认识的选项：--nope/);
  assert.throws(() => parseArgs(['-x']), UsageError);
});

test('loadPolicy：缺路径 / 读不到 → UsageError', () => {
  assert.throws(() => loadPolicy(null), /缺少策略文件路径/);
  assert.throws(() => loadPolicy(undefined), (e) => e instanceof UsageError && e.message.includes('缺少策略文件路径'));
  assert.throws(() => loadPolicy(''), (e) => e instanceof UsageError && e.message.includes('缺少策略文件路径'));
  assert.throws(() => loadPolicy(join(ROOT, 'no-such-file.json')), (e) => e instanceof UsageError && e.message.includes('读不到策略文件'));
});

test('loadPolicy：非 JSON / 结构非法 → PolicyError', () => {
  assert.throws(() => loadPolicy(FIX('invalid-json.json')), (e) => e instanceof PolicyError && e.message.includes('不是合法 JSON'));
  assert.throws(() => loadPolicy(FIX('invalid-schema.json')), PolicyError);
  assert.throws(() => loadPolicy(FIX('invalid-bool.json')), PolicyError);
  assert.throws(() => loadPolicy(FIX('invalid-keys-type.json')), PolicyError);
  const p = loadPolicy(FIX('minimal.json'));
  assert.equal(p.name, 'minimal');
  assert.deepEqual(p.algorithms.allow, ['RS256']);
  assert.equal(p.keys.binding, 'enforced');
  assert.equal(p.claims.leewaySec, 0);
});

test('run：--version / --help / -h / 无子命令', () => {
  assert.deepEqual(run(['--version']), { stdout: `jwtverifyproof ${VERSION}`, exitCode: 0 });
  assert.deepEqual(run(['--help']), { stdout: USAGE, exitCode: 0 });
  assert.deepEqual(run(['-h']), { stdout: USAGE, exitCode: 0 });
  assert.deepEqual(run([]), { stdout: USAGE, exitCode: 2 });
  assert.ok(USAGE.includes('jwtverifyproof.policy.v1'));
  assert.ok(USAGE.includes('退出码：'));
});

test('run：audit 三种结论的退出码与末行', () => {
  const s = run(['audit', FIX('minimal.json')]);
  assert.equal(s.exitCode, 0);
  assert.equal(s.stdout.split('\n').pop(), '退出码：0');
  assert.ok(s.stdout.includes('结论：✔ sound'));
  const b = run(['audit', FIX('jw103-jku.json')]);
  assert.equal(b.exitCode, 1);
  assert.equal(b.stdout.split('\n').pop(), '退出码：1');
  assert.ok(b.stdout.includes('结论：✘ bypassable'));
  const u = run(['audit', FIX('jw111-opaque-dial.json')]);
  assert.equal(u.exitCode, 3);
  assert.equal(u.stdout.split('\n').pop(), '退出码：3');
  assert.ok(u.stdout.includes('结论：？ unproven'));
});

test('run：audit --quiet / -q 只输出两行且不折叠退出码', () => {
  for (const flag of ['--quiet', '-q']) {
    const b = run(['audit', FIX('jw103-jku.json'), flag]);
    assert.equal(b.stdout, '结论：bypassable\n退出码：1');
    assert.equal(b.exitCode, 1);
    const s = run(['audit', FIX('minimal.json'), flag]);
    assert.equal(s.stdout, '结论：sound\n退出码：0');
    assert.equal(s.exitCode, 0);
    const u = run(['audit', FIX('jw111-opaque-dial.json'), flag]);
    assert.equal(u.stdout, '结论：unproven\n退出码：3');
    assert.equal(u.exitCode, 3);
  }
});

test('run：audit --format json / markdown / --verbose', () => {
  const j = run(['audit', FIX('jw106-nbf-unchecked.json'), '--format', 'json']);
  assert.equal(JSON.parse(j.stdout).schema, 'jwtverifyproof.report.v1');
  assert.equal(j.exitCode, 1);
  const md = run(['audit', FIX('jw106-nbf-unchecked.json'), '--format=markdown']);
  assert.ok(md.stdout.startsWith('# JWT 验证策略审计'));
  const md2 = run(['audit', FIX('jw106-nbf-unchecked.json'), '--format', 'md']);
  assert.equal(md2.stdout, md.stdout);
  const v = run(['audit', FIX('jw106-nbf-unchecked.json'), '--verbose']);
  assert.ok(v.stdout.includes('见证类型：nbf-unchecked'));
  assert.equal(v.exitCode, 1);
});

test('run：audit 失败路径抛 UsageError / PolicyError', () => {
  assert.throws(() => run(['audit']), /缺少策略文件路径/);
  assert.throws(() => run(['audit', FIX('invalid-bool.json')]), PolicyError);
  assert.throws(() => run(['audit', FIX('invalid-json.json')]), PolicyError);
  assert.throws(() => run(['audit', FIX('nope.json')]), UsageError);
});

test('run：rules 三种格式与 10 条规则码', () => {
  const t = run(['rules']);
  assert.equal(t.exitCode, 0);
  assert.ok(t.stdout.startsWith('规则码总表（按层级）'));
  assert.ok(t.stdout.includes('共 10 条规则码。'));
  for (const r of RULES) assert.ok(t.stdout.includes(r.code), r.code);
  assert.ok(t.stdout.indexOf('── alg ──') < t.stdout.indexOf('── key ──'));
  assert.ok(t.stdout.indexOf('── key ──') < t.stdout.indexOf('── claims ──'));
  assert.ok(t.stdout.indexOf('── claims ──') < t.stdout.indexOf('── clock ──'));
  assert.ok(t.stdout.indexOf('── clock ──') < t.stdout.indexOf('── meta ──'));
  const j = run(['rules', '--format', 'json']);
  const arr = JSON.parse(j.stdout);
  assert.equal(arr.length, 10);
  assert.deepEqual(Object.keys(arr[0]).sort(), ['breach', 'code', 'layer', 'severity', 'summary', 'title', 'witnessKind'].sort());
  assert.equal(arr[0].code, 'JW101');
  const md = run(['rules', '--format', 'markdown']);
  assert.equal(JSON.parse(md.stdout).length, 10);
});

test('run：explain 大小写不敏感，未知码 / 缺码 / 未知子命令抛 UsageError', () => {
  const a = run(['explain', 'jw101']);
  assert.equal(a.exitCode, 0);
  assert.ok(a.stdout.startsWith('JW101 — alg-none-accepted'));
  assert.ok(a.stdout.includes('层级：alg'));
  assert.ok(a.stdout.includes('严重度：critical'));
  assert.equal(a.stdout.includes('（提示，不改变结论）'), false);
  assert.ok(a.stdout.includes('是否说明「存在被接受的越界令牌」：是'));
  const w = run(['explain', 'Jw102']);
  assert.ok(w.stdout.includes('必须构造出 key-type-confusion 形态的见证'));
  assert.ok(w.stdout.includes('受控实验归因'));
  const c112 = run(['explain', 'JW112']);
  assert.ok(c112.stdout.includes('严重度：unproven'));
  assert.ok(c112.stdout.includes('是否说明「存在被接受的越界令牌」：否'));
  assert.ok(c112.stdout.includes('该规则码由结构证明与见证搜索的交叉核对触发'));
  assert.throws(() => run(['explain']), /缺少规则码/);
  assert.throws(() => run(['explain', 'JW999']), /未登记的规则码：JW999/);
  assert.throws(() => run(['nope']), /不认识的子命令：nope/);
});

test('renderRules / renderExplain：分组顺序、warning 附注与判据句', () => {
  const text = renderRules(RULES, 'text');
  assert.ok(text.indexOf('  JW101 [critical] alg-none-accepted') > 0);
  assert.ok(text.includes('  JW105 [error] exp-leeway-excessive'));
  assert.ok(text.includes('  JW111 [unproven] opaque-dial'));
  const explain = renderExplain(RULES_BY_CODE.get('JW101'));
  assert.ok(explain.includes('层级：alg'));
  assert.ok(explain.includes('判据：'));
  assert.ok(explain.includes('必须构造出 alg-none-accepted 形态的见证'));
  const warn = renderExplain({ code: 'X1', title: 't', layer: 'alg', severity: 'warning', breach: false, summary: 's', witnessKind: null });
  assert.ok(warn.includes('严重度：warning（提示，不改变结论）'));
  assert.ok(warn.includes('该规则码由结构证明与见证搜索的交叉核对触发'));
  assert.equal(renderRules(RULES, 'json'), renderRules(RULES, 'md'));
});

test('bin：真实进程退出码与输出（sound=0 / bypassable=1 / unproven=3 / 非法策略=2）', () => {
  const s = sh(['audit', FIX('sound-strict.json')]);
  assert.equal(s.status, 0);
  assert.equal(s.stdout.split('\n').filter(Boolean).pop(), '退出码：0');
  const b = sh(['audit', FIX('jw102-key-type-confusion.json')]);
  assert.equal(b.status, 1);
  assert.equal(b.stdout.split('\n').filter(Boolean).pop(), '退出码：1');
  const u = sh(['audit', FIX('jw111-opaque-dial.json')]);
  assert.equal(u.status, 3);
  assert.equal(u.stdout.split('\n').filter(Boolean).pop(), '退出码：3');
  const bad = sh(['audit', FIX('invalid-schema.json')]);
  assert.equal(bad.status, 2);
  assert.ok(bad.stderr.includes('错误：'));
  assert.ok(bad.stderr.includes('退出码：2'));
  assert.equal(bad.stdout, '');
  const missing = sh(['audit', FIX('nope.json')]);
  assert.equal(missing.status, 2);
  assert.ok(missing.stderr.includes('读不到策略文件'));
  const quiet = sh(['audit', FIX('jw102-key-type-confusion.json'), '--quiet']);
  assert.equal(quiet.status, 1);
  assert.equal(quiet.stdout, '结论：bypassable\n退出码：1\n');
  const help = sh(['--help']);
  assert.equal(help.status, 0);
  assert.ok(help.stdout.startsWith('jwtverifyproof — 审一份「JWT 验证策略」'));
  const ver = sh(['--version']);
  assert.equal(ver.stdout, `jwtverifyproof ${VERSION}\n`);
  const noCmd = sh([]);
  assert.equal(noCmd.status, 2);
});
