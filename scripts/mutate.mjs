#!/usr/bin/env node
// 门禁④：变异测试 —— 故意把实现改坏，验证测试真的会红（而且红在该红的用例上）。
//
// 每条变异都写清楚：
//   file/find/replace  —— 变异点（铁律 159：find 必须在目标文件里**唯一**，否则会落到别的函数上）
//   why                —— 这条变异模拟的是什么缺陷
//   expect             —— 必须由哪一条用例失败来抓（铁律 129/139：断言必须因果上由该变异直接决定）
//
// 状态：
//   被杀   —— 测试失败且失败集合里含 expect 指定的用例
//   存活   —— 全部用例仍绿（说明断言没覆盖到这条缺陷）
//   指错   —— 测试红了，但 expect 指定的用例没红（变异点或 expect 选错了）
//   无效   —— 变异点在文件里找不到，或出现不止一次
//
// 另外对 scripts/check-rules-sync.mjs 做受控实验（铁律 136）：故意把规则表 / 见证形态 /
// README / 分层表 / 夹具命中改错，确认同步门禁真的会退出非 0，而不是永远打印「通过」。
//
// 用法：
//   node scripts/mutate.mjs            # 全部变异 + 全部对账实验
//   node scripts/mutate.mjs P,Q        # 只跑 id 以 P 或 Q 开头的
//   node scripts/mutate.mjs --lint     # 只核对每条 find 在目标文件里是否恰好出现 1 次

import { readFileSync, writeFileSync, mkdirSync, mkdtempSync, cpSync, rmSync, existsSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..');
const ARG = process.argv[2] ?? null;
const ONLY = ARG && ARG !== '--lint' ? ARG.split(',') : null;
const picked = (id) => !ONLY || ONLY.some((p) => id.startsWith(p));

const T = {
  // ── audit.test.mjs ────────────────────────────────────────────
  AU_SINGLE: 'auditPolicy：单缺陷夹具只命中对应规则码（14 份）',
  AU_SOUND: 'auditPolicy：sound 夹具无发现、结论 sound、无见证',
  AU_OPAQUE: 'auditPolicy：opaque 夹具只出 JW111，结论 unproven，无见证',
  AU_MIXOP: 'auditPolicy：unsafe 与 opaque 并存时 bypassable 优先',
  AU_MASKED: 'auditPolicy：masked 夹具的发现集合与顺序',
  AU_MULTI: 'auditPolicy：multi-unsafe 的发现集合与顺序',
  AU_SUBJECT: 'auditPolicy：带见证的发现 subject 是根因 dial，无见证发现不带 witness 字段',
  AU_NO112: 'auditPolicy：全部合法夹具不出现 JW112，verdict 与 exitCode 一致',
  AU_PURE: 'auditPolicy：不修改输入策略，重复调用结果一致',
  AU_GRID: 'auditPolicy：dial 组合网格（320 份策略）不出现 JW112',
  AU_CROSS: 'crossCheck：四条矛盾判据各自返回说明，同向返回 null',
  AU_CROSS_FORM: 'crossCheck：发现缺对应见证 / 形态不一致 → 矛盾',
  AU_PROVEN: 'auditPolicy：unsound 义务必有同码见证，见证对应义务必为 unsound',
  AU_OPAQUE_BLOCK: 'auditPolicy：opaque 阻塞相关义务与见证（leewaySec=opaque 与 requireExp=opaque 两种方向）',
  AU_MASKED_W: 'auditPolicy：masked 归因的发现 witness 仍带完整观测（隔离后）',
  // ── cli.test.mjs ──────────────────────────────────────────────
  CL_DEFAULT: 'parseArgs：默认值与子命令 / 位置参数',
  CL_FMT: 'parseArgs：--format 两种写法与非法值 / 缺值',
  CL_FLAGS: 'parseArgs：--verbose / --quiet / -q / --help / -h / --version / 未知选项',
  CL_LOAD_USAGE: 'loadPolicy：缺路径 / 读不到 → UsageError',
  CL_LOAD_POLICY: 'loadPolicy：非 JSON / 结构非法 → PolicyError',
  CL_VER: 'run：--version / --help / -h / 无子命令',
  CL_AUDIT: 'run：audit 三种结论的退出码与末行',
  CL_QUIET: 'run：audit --quiet / -q 只输出两行且不折叠退出码',
  CL_FORMATS: 'run：audit --format json / markdown / --verbose',
  CL_FAIL: 'run：audit 失败路径抛 UsageError / PolicyError',
  CL_RULES: 'run：rules 三种格式与 10 条规则码',
  CL_EXPLAIN: 'run：explain 大小写不敏感，未知码 / 缺码 / 未知子命令抛 UsageError',
  CL_RENDER: 'renderRules / renderExplain：分组顺序、warning 附注与判据句',
  CL_BIN: 'bin：真实进程退出码与输出（sound=0 / bypassable=1 / unproven=3 / 非法策略=2）',
  // ── engine.test.mjs ───────────────────────────────────────────
  EN_DEFAULTS: 'engine：DIAL_DEFAULTS 与 policy.DEFAULTS 逐项相等',
  EN_EFFECTIVE: 'engine：effectiveDial / allowOf / configOf 对 opaque 取默认值且返回副本',
  EN_NORM: 'engine：normalizeScenario 默认值、声明归一与错误路径',
  EN_ALG: 'engine：算法闸按白名单精确匹配（未列入在 alg 闸拒绝）',
  EN_KEY: 'engine：密钥闸按 source 与令牌头决定 effective（trusted / attacker）',
  EN_NONE: 'engine：alg=none 无签名直接通过签名闸（key 闸不活跃）',
  EN_HMAC: 'engine：HMAC 签名闸（secret 需 trusted；public 仅 loose + public-key-hmac 通过并记 confusion）',
  EN_ASYM: 'engine：非对称签名闸（public + trusted 通过；secret 或 attacker 签名拒绝）',
  EN_EXP: 'engine：exp 闸（requireExp 时必须带 exp 且 now ≤ exp + leeway）',
  EN_LEEWAY: 'engine：过期容差（leewayApplied 仅在过期且在容差内时为 true）',
  EN_NBF: 'engine：nbf 闸（requireNbf 时带 nbf 须 now ≥ nbf − leeway；缺失不拒；关闭时跳过）',
  EN_AUD: 'engine：aud 闸（字符串相等或数组包含；缺失拒绝；关闭时跳过）',
  EN_ISS: 'engine：iss 闸（严格相等；缺失拒绝；关闭时跳过）',
  EN_REJECTED: 'engine：rejectedAt 记录第一个拒绝的闸（alg → sig → exp → nbf → aud → iss）',
  EN_NORM_ERR: 'engine：normalizeScenario 参数校验（场景 / now / expected / token / claims 非法抛 ScenarioError）',
  EN_PURE: 'engine：verify 不修改输入策略与场景，重复求值结果一致',
  // ── fixtures.test.mjs ─────────────────────────────────────────
  FX_MATRIX: '夹具矩阵：29 份合法夹具全部通过校验，52 = 29 合法 + 23 非法',
  FX_INVALID: '夹具矩阵：23 份非法夹具全部抛 PolicyError',
  FX_EACH: '夹具矩阵：每条规则码至少被一份夹具命中（JW112 除外）',
  FX_SINGLE: '夹具矩阵：单缺陷夹具的发现集合恰好一条',
  FX_OPAQUE: '夹具矩阵：opaque 夹具只出 JW111',
  FX_SOUND: '夹具矩阵：sound 类夹具发现为空',
  FX_NO112: '夹具矩阵：所有夹具的审计结果不含 JW112',
  FX_NAME: '夹具矩阵：夹具文件名与命中的规则码一致',
  FX_MASKED: '夹具矩阵：遮蔽夹具（masked-*）同时含 controlled 与 masked 见证',
  FX_MULTI: '夹具矩阵：multi-unsafe 八条发现且 JW105 为 masked',
  FX_NAME2: '夹具矩阵：夹具的 name 字段与文件名一致',
  // ── policy.test.mjs ───────────────────────────────────────────
  PO_DEFAULTS: 'policy：默认值是一份严格策略（DIAL_SPECS 9 项，默认与 DEFAULTS 一致）',
  PO_CONST: 'policy：SCHEMA / SECTIONS / OPAQUE / SAFE_LEEWAY_SEC 常量',
  PO_MINIMAL: 'policy：minimal 归一为全默认值，不修改输入',
  PO_INT: 'policy：int dial 越界 / 非整数 / 非数字抛 PolicyError',
  PO_BOUND: 'policy：int 边界值（min / max）合法，越界 1 抛错',
  PO_BOOL: 'policy：bool dial 非布尔抛 PolicyError',
  PO_OPAQUE: 'policy：opaque 对四类 dial 都合法，opaqueDials 按登记顺序',
  PO_UNKNOWN: 'policy：未知顶层字段 / 未知节内字段 / 节类型不对 / 非对象抛 PolicyError',
  PO_SCHEMA: 'policy：schema 不符 / name 非空字符串校验',
  PO_LIST: 'policy：list dial 类型错 / 未知算法 / 重复元素 / 非字符串元素抛 PolicyError',
  PO_ACCESS: 'policy：getDial / setDial / clonePolicy 语义',
  PO_NAMES: 'policy：DIAL_NAMES 顺序固定，LIST / ENUM / BOOL / INT 划分正确',
  PO_INVALID: 'policy：全部非法夹具在结构校验层抛 PolicyError',
  // ── proof.test.mjs ────────────────────────────────────────────
  PR_DEFAULT: 'provePolicy：默认严格策略 8 条义务全部 sound，proof status sound',
  PR_ALG: 'provePolicy：allow 含 none → P-ALG-NONE unsound；空允许表 → sound（休眠）',
  PR_BIND: 'provePolicy：P-KEY-BINDING 的 unsound 与休眠判据（secret / 不含 HMAC）',
  PR_SOURCE: 'provePolicy：P-KEY-SOURCE 的 unsound 与休眠判据（无非 none 算法）',
  PR_CLAIMS: 'provePolicy：requireExp / requireNbf / requireAud / requireIss=false 各自对应义务 unsound',
  PR_LEEWAY: 'provePolicy：P-LEEWAY-BOUND 边界（300 sound，301 unsound）',
  PR_DORMANT: 'provePolicy：acceptingPathExists=false 时声明闸与容差义务休眠判 sound',
  PR_OPAQUE: 'provePolicy：opaque dial 产生 OPAQUE-* 义务，相关义务 blocked 为 unproven',
  PR_OPAQUE_ONLY: 'provePolicy：opaque 只阻塞依赖它的义务',
  PR_PURE: 'provePolicy：不 import engine / witness（分层静态检查）',
  PR_NOMUT: 'provePolicy：不修改输入策略，重复调用结果一致',
  PR_ACCEPT: 'provePolicy：acceptingPathExists 逐条判据',
  // ── report.test.mjs ───────────────────────────────────────────
  RE_HEAD: 'renderText：首行策略、第二行结论、末行退出码',
  RE_SOUND: 'renderText：sound 无发现时的两行说明',
  RE_GROUP: 'renderText：按严重度分组（会改变结论 / 模型外）',
  RE_WITNESS: 'renderText：每条见证带场景 / 声明 / 观测 / 令牌串 / 归因',
  RE_VERBOSE: 'renderText：--verbose 追加见证类型、根因 dial 与结构证明义务',
  RE_OPAQUE: 'renderText：opaque 说明行',
  RE_WARN: 'renderText：warning 级发现归入提示组且不改变结论',
  RE_LABELS: 'scenarioLabel / claimsLabel：场景描述与声明行',
  RE_OBS: 'observationLabel：七道闸的启用 / 通过 / 拒绝文案',
  RE_JSON: 'renderJson：schema / verdict / exitCode / findings 字段契约',
  RE_MD: 'renderMarkdown：标题 / 义务表 / 发现表 / 可复现令牌',
  RE_RENDER: 'render：format 分发（text / json / markdown / md）',
  RE_SUFFIX: 'renderText：标签不重复拼接单位后缀（铁律 163）',
  RE_MAPS: 'renderText：severityTag / layerShort / VERDICT_MARK 映射',
  // ── token.test.mjs ────────────────────────────────────────────
  TO_CONST: 'token：ALGORITHMS / HMAC_ALGS / ASYM_ALGS / SIGNATURES 常量与分类函数',
  TO_B64: 'token：base64url 按 UTF-8 编码为无填充 URL 安全串',
  TO_CLAIMS: 'token：canonicalClaims 固定键序（sub/iss/aud/nbf/exp 在前，其余字典序）且丢弃 undefined',
  TO_HEADER: 'token：canonicalHeader 固定 alg/typ 在前，kid/jku/jwk 按条件出现',
  TO_COMPACT: 'token：compactToken 三段式，none 签名段为空',
  TO_DET: 'token：compactToken 确定性（重复调用逐字节一致）',
  // ── verdict.test.mjs ──────────────────────────────────────────
  VE_RULES: '规则表：10 条规则码按 JW101..JW112 登记，层级与严重度合法',
  VE_BREACH: '规则表：BREACH_CODES 只含会改变结论且 breach=true 的规则码',
  VE_KINDS: '规则表：WITNESS_KINDS 与带 witnessKind 的规则一一对应且无重复',
  VE_LABELS: '规则表：LAYER_LABELS 覆盖每个层级且含中文说明',
  VE_FINDING: 'finding：未登记的规则码抛错',
  VE_FINDING2: 'finding：带 witness 才出现 witness 键，字段与规则表一致',
  VE_EFFECT: 'verdict：effectOfSeverity 映射（critical/error→bypassable，unproven→unproven，warning→null）',
  VE_VERDICT: 'verdict：verdictFromFindings 优先级 bypassable > unproven > sound',
  VE_EXIT: 'verdict：exitCodeForVerdict 与未知结论回落 2',
  VE_COMBINE: 'verdict：combineProofStatuses 合成顺序 unsound > unproven > sound',
  VE_ERRORS: 'errors：UsageError / PolicyError / ScenarioError 的 name 与 code',
  VE_VERSION: 'version：VERSION 与 package.json 一致',
  // ── witness.test.mjs ──────────────────────────────────────────
  WI_ZERO: 'collectWitnesses：默认严格策略与 sound 夹具 0 条见证',
  WI_SINGLE: 'collectWitnesses：每个单缺陷夹具恰好 1 条见证，kind 与 KIND_OF_CODE 一致',
  WI_KINDS: 'collectWitnesses：8 种形态都能被对应夹具触发，KIND_OF_CODE 与规则表一致',
  WI_CONTROLLED: 'collectWitnesses：必要性归因为 controlled，根因 dial 是预期 dial',
  WI_MASKED: 'collectWitnesses：masked 夹具里对应规则为 masked，且隔离后独立复现',
  WI_OPAQUE: 'collectWitnesses：opaque 相关 dial 时对应探针跳过',
  WI_MULTI: 'collectWitnesses：multi-unsafe 八条见证，顺序 JW101..JW108，JW105 为 masked',
  WI_FIELDS: 'collectWitnesses：见证的字段完整，message 含关键证据',
  WI_JW102_SKIP: 'collectWitnesses：JW102 探针在白名单不含 HMAC 算法时弃权',
  WI_JW103_SKIP: 'collectWitnesses：JW103 探针在白名单没有非 none 算法时弃权',
  WI_JW104_SKIP: 'collectWitnesses：JW104 探针在 acceptingToken 为 null 时弃权',
  WI_RESET: 'resetDial：改回默认值不改原策略；未知 dial 抛错',
  WI_ISOLATE: 'isolateDial：保留根因 dial 与四个场景前提 dial（algorithms.allow / keys.type / keys.binding / keys.source），其余回默认',
  WI_DEVIANT: 'isDeviant：默认值不算偏离，opaque 不算偏离，数组逐项比较',
  WI_ACCEPT: 'acceptingToken：按 dial 选通过路径（攻击者密钥 / 非对称 / 混淆 / 共享密钥 / none / null）',
  WI_CONST: 'witness：场景常量固定（NOW / 受众 / 签发者 / jku / kid）',
};

const MUTATIONS = [
  // ════════════════ src/policy.mjs ════════════════
  { id: 'P01', why: 'SCHEMA 版本串改了（校验与文档/CLI 不符）', file: 'src/policy.mjs',
    find: "export const SCHEMA = 'jwtverifyproof.policy.v1';", replace: "export const SCHEMA = 'jwtverifyproof.policy.v2';", expect: T.PO_CONST },
  { id: 'P02', why: 'OPAQUE 关键字改了 → "opaque" 不再被识别为弃权', file: 'src/policy.mjs',
    find: "export const OPAQUE = 'opaque';", replace: "export const OPAQUE = 'opaque-x';", expect: T.PO_CONST },
  { id: 'P03', why: '安全容差上限改了（300 → 301）', file: 'src/policy.mjs',
    find: 'export const SAFE_LEEWAY_SEC = 300;', replace: 'export const SAFE_LEEWAY_SEC = 301;', expect: T.PO_CONST },
  { id: 'P04', why: '默认算法白名单从 RS256 改成 none（默认策略不再严格）', file: 'src/policy.mjs',
    find: "default: ['RS256'] },", replace: "default: ['none'] },", expect: T.PO_DEFAULTS },
  { id: 'P05', why: 'DEFAULTS 的数组默认值不再复制 → 与 DIAL_SPECS 共享引用', file: 'src/policy.mjs',
    find: '[d.name, Array.isArray(d.default) ? [...d.default] : d.default]', replace: '[d.name, d.default]', expect: T.PO_DEFAULTS },
  { id: 'P06', why: 'pickList 的 opaque 被当默认值归一（opaque 丢失）', file: 'src/policy.mjs',
    find: "  if (value === undefined) return [...spec.default];\n  if (value === OPAQUE) return OPAQUE;",
    replace: "  if (value === undefined) return [...spec.default];\n  if (value === OPAQUE) return [...spec.default];", expect: T.PO_OPAQUE },
  { id: 'P07', why: 'list dial 类型错时的错误信息变了（提示失真）', file: 'src/policy.mjs',
    find: 'throw new PolicyError(`${name} 必须是算法名数组或 "opaque"（收到 ${JSON.stringify(value)}）`);',
    replace: 'throw new PolicyError(`${name} 必须是数组或 "opaque"（收到 ${JSON.stringify(value)}）`);', expect: T.PO_LIST },
  { id: 'P08', why: 'pickList 不再拒绝未知算法名', file: 'src/policy.mjs',
    find: "if (typeof v !== 'string' || !spec.values.includes(v)) {", replace: "if (typeof v !== 'string') {", expect: T.PO_LIST },
  { id: 'P09', why: 'pickList 不再拒绝重复元素', file: 'src/policy.mjs',
    find: '    if (seen.has(v)) throw new PolicyError(`${name} 里 ${v} 出现了不止一次`);\n', replace: '', expect: T.PO_LIST },
  { id: 'P10', why: 'pickList 归一结果与输入数组共享引用', file: 'src/policy.mjs',
    find: '  return [...value];\n}\n\nfunction pickEnum', replace: '  return value;\n}\n\nfunction pickEnum', expect: T.PO_LIST },
  { id: 'P11', why: 'pickEnum 不再检查取值在枚举内', file: 'src/policy.mjs',
    find: "if (typeof value !== 'string' || !spec.values.includes(value)) {", replace: "if (typeof value !== 'string') {", expect: T.PO_INVALID },
  { id: 'P12', why: 'pickBool 不再拒绝非布尔值（字符串/数字会被放行）', file: 'src/policy.mjs',
    find: "if (typeof value !== 'boolean') {", replace: 'if (value === null) {', expect: T.PO_BOOL },
  { id: 'P13', why: 'pickInt 不再拒绝非整数（1.5 被放行）', file: 'src/policy.mjs',
    find: "if (typeof value !== 'number' || !Number.isInteger(value)) {", replace: "if (typeof value !== 'number') {", expect: T.PO_INT },
  { id: 'P14', why: 'pickInt 不再检查上界（86401 被放行）', file: 'src/policy.mjs',
    find: 'if (value < spec.min || value > spec.max) {', replace: 'if (value < spec.min) {', expect: T.PO_BOUND },
  { id: 'P15', why: 'pickInt 下界从闭区间变成开区间（0 被拒绝）', file: 'src/policy.mjs',
    find: 'if (value < spec.min || value > spec.max) {', replace: 'if (value <= spec.min || value > spec.max) {', expect: T.PO_BOUND },
  { id: 'P16', why: 'validatePolicy 不再拒绝未知顶层字段', file: 'src/policy.mjs',
    find: 'if (!TOP_KEYS.includes(k)) throw new PolicyError(`策略里不认识的字段：${k}`);',
    replace: 'if (!TOP_KEYS.includes(k) && false) throw new PolicyError(`策略里不认识的字段：${k}`);', expect: T.PO_UNKNOWN },
  { id: 'P17', why: 'validatePolicy 允许缺 schema（只校验「存在时正确」）', file: 'src/policy.mjs',
    find: 'if (raw.schema !== SCHEMA) {', replace: 'if (raw.schema !== SCHEMA && raw.schema !== undefined) {', expect: T.PO_SCHEMA },
  { id: 'P18', why: 'name 空串被放行', file: 'src/policy.mjs',
    find: "if (typeof name !== 'string' || name.length === 0) throw new PolicyError('name 必须是非空字符串');",
    replace: "if (typeof name !== 'string') throw new PolicyError('name 必须是非空字符串');", expect: T.PO_SCHEMA },
  { id: 'P19', why: '节类型校验放宽成只拒 null（数组被当成对象）', file: 'src/policy.mjs',
    find: '    } else if (!isPlainObject(rawSection)) {', replace: '    } else if (rawSection === null) {', expect: T.PO_UNKNOWN },
  { id: 'P20', why: 'validatePolicy 不再拒绝节内未知字段', file: 'src/policy.mjs',
    find: 'if (!allowed.includes(k)) throw new PolicyError(`${section} 里不认识的字段：${k}`);',
    replace: 'if (!allowed.includes(k) && false) throw new PolicyError(`${section} 里不认识的字段：${k}`);', expect: T.PO_UNKNOWN },
  { id: 'P21', why: '归一结果与输入的节对象共享引用（输入后续被改会污染结果）', file: 'src/policy.mjs',
    find: '      sections[section] = { ...rawSection };', replace: '      sections[section] = rawSection;', expect: T.PO_MINIMAL },
  { id: 'P22', why: 'opaqueDials 顺序反转（登记顺序是契约）', file: 'src/policy.mjs',
    find: '  for (const spec of DIAL_SPECS) {\n    if (policy?.[spec.section]?.[spec.key] === OPAQUE) out.push(spec.name);',
    replace: '  for (const spec of DIAL_SPECS) {\n    if (policy?.[spec.section]?.[spec.key] === OPAQUE) out.unshift(spec.name);', expect: T.PO_OPAQUE },
  { id: 'P23', why: 'setDial 不再校验 dial 名的 key 部分', file: 'src/policy.mjs',
    find: 'if (!SECTIONS.includes(section) || !DIAL_NAMES.includes(name)) throw new Error(`未知 dial：${name}`);',
    replace: 'if (!SECTIONS.includes(section)) throw new Error(`未知 dial：${name}`);', expect: T.PO_ACCESS },
  { id: 'P24', why: 'setDial 原地修改输入策略（而非返回副本）', file: 'src/policy.mjs',
    find: '  return {\n    ...policy,\n    [section]: { ...policy[section], [key]: Array.isArray(value) ? [...value] : value },\n  };',
    replace: '  policy[section] = { ...policy[section], [key]: Array.isArray(value) ? [...value] : value };\n  return policy;', expect: T.PO_ACCESS },
  { id: 'P25', why: 'clonePolicy 共享 algorithms 对象', file: 'src/policy.mjs',
    find: 'algorithms: { ...policy.algorithms, allow: Array.isArray(policy.algorithms.allow) ? [...policy.algorithms.allow] : policy.algorithms.allow },',
    replace: 'algorithms: policy.algorithms,', expect: T.PO_ACCESS },
  { id: 'P26', why: 'clonePolicy 共享 keys 对象', file: 'src/policy.mjs',
    find: '    keys: { ...policy.keys },', replace: '    keys: policy.keys,', expect: T.PO_ACCESS },
  { id: 'P27', why: 'clonePolicy 共享 claims 对象', file: 'src/policy.mjs',
    find: '    claims: { ...policy.claims },', replace: '    claims: policy.claims,', expect: T.PO_ACCESS },
  { id: 'P28', why: 'ENUM_DIAL_NAMES 用错类型过滤（enum → list）', file: 'src/policy.mjs',
    find: "export const ENUM_DIAL_NAMES = DIAL_SPECS.filter((d) => d.type === 'enum').map((d) => d.name);",
    replace: "export const ENUM_DIAL_NAMES = DIAL_SPECS.filter((d) => d.type === 'list').map((d) => d.name);", expect: T.PO_NAMES },
  { id: 'P29', why: 'BOOL_DIAL_NAMES 用错类型过滤（bool → enum）', file: 'src/policy.mjs',
    find: "export const BOOL_DIAL_NAMES = DIAL_SPECS.filter((d) => d.type === 'bool').map((d) => d.name);",
    replace: "export const BOOL_DIAL_NAMES = DIAL_SPECS.filter((d) => d.type === 'enum').map((d) => d.name);", expect: T.PO_NAMES },
  { id: 'P30', why: 'INT_DIAL_NAMES 用错类型过滤（int → bool）', file: 'src/policy.mjs',
    find: "export const INT_DIAL_NAMES = DIAL_SPECS.filter((d) => d.type === 'int').map((d) => d.name);",
    replace: "export const INT_DIAL_NAMES = DIAL_SPECS.filter((d) => d.type === 'bool').map((d) => d.name);", expect: T.PO_NAMES },
  { id: 'P31', why: 'validatePolicy 丢弃节内实际值（全部回落默认）', file: 'src/policy.mjs',
    find: '    const rawValue = sections[spec.section][spec.key];', replace: '    const rawValue = undefined;', expect: T.PO_ACCESS },

  // ════════════════ src/rules.mjs ════════════════
  { id: 'RU01', why: 'JW101 严重度 critical → error（严重度标签错位）', file: 'src/rules.mjs',
    find: "{ code: 'JW101', layer: 'alg', severity: 'critical',", replace: "{ code: 'JW101', layer: 'alg', severity: 'error',", expect: T.RE_GROUP },
  { id: 'RU02', why: 'JW111 summary 过短（违反「每条规则有充分说明」）', file: 'src/rules.mjs',
    find: "summary: '某个 dial 被声明为 opaque：该处行为不在模型内，相关义务无法证明，结论弃权',", replace: "summary: '短',", expect: T.VE_RULES },
  { id: 'RU03', why: 'JW105 标题漂移（规则名与文档/CLI 不一致）', file: 'src/rules.mjs',
    find: "title: 'exp-leeway-excessive',", replace: "title: 'exp-leeway',", expect: T.CL_RENDER },
  { id: 'RU04', why: 'finding 不再拒绝未登记的规则码', file: 'src/rules.mjs',
    find: '  if (!rule) throw new Error(`未登记的规则码：${code}`);',
    replace: '  if (!rule) return null;', expect: T.VE_FINDING },
  { id: 'RU05', why: '无 witness 的发现也带 witness: null 键（字段契约破坏）', file: 'src/rules.mjs',
    find: '    ...(witness ? { witness } : {}),', replace: '    witness,', expect: T.VE_FINDING2 },
  { id: 'RU06', why: 'BREACH_CODES 漏掉 error 级规则码', file: 'src/rules.mjs',
    find: "RULES.filter((r) => r.breach && (r.severity === 'critical' || r.severity === 'error')).map((r) => r.code),",
    replace: "RULES.filter((r) => r.breach && r.severity === 'critical').map((r) => r.code),", expect: T.VE_BREACH },
  { id: 'RU07', why: 'WITNESS_KINDS 里 exp-unchecked 拼错', file: 'src/rules.mjs',
    find: "  'exp-unchecked', 'exp-leeway-excessive', 'nbf-unchecked', 'aud-unchecked', 'iss-unchecked',",
    replace: "  'exp-uncheck', 'exp-leeway-excessive', 'nbf-unchecked', 'aud-unchecked', 'iss-unchecked',", expect: T.VE_KINDS },
  { id: 'RU08', why: 'LAYER_LABELS.claims 的前缀漂移（层名不再是「声明层」）', file: 'src/rules.mjs',
    find: "  claims: '声明层 —— exp / nbf / aud / iss 是否被强制校验',",
    replace: "  claims: '声明 —— exp / nbf / aud / iss 是否被强制校验',", expect: T.VE_LABELS },
  { id: 'RU09', why: 'LAYERS 多出一个未定义层级', file: 'src/rules.mjs',
    find: "export const LAYERS = ['alg', 'key', 'claims', 'clock', 'meta'];",
    replace: "export const LAYERS = ['alg', 'key', 'claims', 'clock', 'meta', 'extra'];", expect: T.VE_RULES },
  { id: 'RU10', why: 'RULE_ORDER 序号从 0 起变成 1 起（排序基准错）', file: 'src/rules.mjs',
    find: 'export const RULE_ORDER = new Map(RULES.map((r, i) => [r.code, i]));',
    replace: 'export const RULE_ORDER = new Map(RULES.map((r, i) => [r.code, i + 1]));', expect: T.VE_RULES },
  { id: 'RU11', why: 'DECIDING_SEVERITIES 漏掉 unproven', file: 'src/rules.mjs',
    find: "export const DECIDING_SEVERITIES = ['critical', 'error', 'unproven'];",
    replace: "export const DECIDING_SEVERITIES = ['critical', 'error'];", expect: T.VE_BREACH },

  // ════════════════ src/verdict.mjs ════════════════
  { id: 'V01', why: 'critical/error 的结论效果从 bypassable 改成 unproven', file: 'src/verdict.mjs',
    find: "if (severity === 'critical' || severity === 'error') return VERDICTS.BYPASSABLE;",
    replace: "if (severity === 'critical' || severity === 'error') return VERDICTS.UNPROVEN;", expect: T.VE_EFFECT },
  { id: 'V02', why: 'unproven 的结论效果从 unproven 改成 bypassable', file: 'src/verdict.mjs',
    find: "if (severity === 'unproven') return VERDICTS.UNPROVEN;",
    replace: "if (severity === 'unproven') return VERDICTS.BYPASSABLE;", expect: T.VE_EFFECT },
  { id: 'V03', why: 'verdictFromFindings 的 bypassable 不再短路（会被后面的 unproven 覆盖）', file: 'src/verdict.mjs',
    find: 'if (effect === VERDICTS.BYPASSABLE) return VERDICTS.BYPASSABLE;',
    replace: 'if (effect === VERDICTS.BYPASSABLE) verdict = VERDICTS.BYPASSABLE;', expect: T.VE_VERDICT },
  { id: 'V04', why: 'unproven 退出码从 3 改成 2', file: 'src/verdict.mjs',
    find: 'if (verdict === VERDICTS.UNPROVEN) return EXIT_CODES.UNPROVEN;',
    replace: 'if (verdict === VERDICTS.UNPROVEN) return EXIT_CODES.USAGE;', expect: T.VE_EXIT },
  { id: 'V05', why: '未知结论回落成 0（sound）而不是 2', file: 'src/verdict.mjs',
    find: '  return EXIT_CODES.USAGE;\n}', replace: '  return 0;\n}', expect: T.VE_EXIT },
  { id: 'V06', why: 'combineProofStatuses 的 unsound 优先级被降成 unproven', file: 'src/verdict.mjs',
    find: "if (statuses.includes('unsound')) return 'unsound';",
    replace: "if (statuses.includes('unsound')) return 'unproven';", expect: T.VE_COMBINE },
  { id: 'V07', why: 'combineProofStatuses 的 unproven 被折叠成 sound', file: 'src/verdict.mjs',
    find: "if (statuses.includes('unproven')) return 'unproven';",
    replace: "if (statuses.includes('unproven')) return 'sound';", expect: T.VE_COMBINE },

  // ════════════════ src/errors.mjs / version.mjs ════════════════
  { id: 'ER01', why: 'UsageError.name 拼错', file: 'src/errors.mjs',
    find: "    this.name = 'UsageError';", replace: "    this.name = 'UsageErr';", expect: T.VE_ERRORS },
  { id: 'ER02', why: 'PolicyError.code 错用 ERR_USAGE', file: 'src/errors.mjs',
    find: "    this.name = 'PolicyError';\n    this.code = ERR_POLICY;",
    replace: "    this.name = 'PolicyError';\n    this.code = ERR_USAGE;", expect: T.VE_ERRORS },
  { id: 'ER03', why: 'ERR_SCENARIO 常量串改了', file: 'src/errors.mjs',
    find: "export const ERR_SCENARIO = 'ERR_SCENARIO';", replace: "export const ERR_SCENARIO = 'ERR_SCENARIO_X';", expect: T.VE_ERRORS },
  { id: 'VR01', why: 'VERSION 与 package.json 不一致', file: 'src/version.mjs',
    find: "export const VERSION = '0.1.0';", replace: "export const VERSION = '0.2.0';", expect: T.VE_VERSION },

  // ════════════════ src/token.mjs ════════════════
  { id: 'TO01', why: 'ALGORITHMS 漏掉 ES256', file: 'src/token.mjs',
    find: "export const ALGORITHMS = ['none', 'HS256', 'RS256', 'ES256'];",
    replace: "export const ALGORITHMS = ['none', 'HS256', 'RS256'];", expect: T.TO_CONST },
  { id: 'TO02', why: 'HMAC_ALGS 多出 HS512', file: 'src/token.mjs',
    find: "export const HMAC_ALGS = ['HS256'];", replace: "export const HMAC_ALGS = ['HS256', 'HS512'];", expect: T.TO_CONST },
  { id: 'TO03', why: 'ASYM_ALGS 漏掉 ES256', file: 'src/token.mjs',
    find: "export const ASYM_ALGS = ['RS256', 'ES256'];", replace: "export const ASYM_ALGS = ['RS256'];", expect: T.TO_CONST },
  { id: 'TO04', why: 'SIGNATURES 常量顺序变了', file: 'src/token.mjs',
    find: "export const SIGNATURES = ['trusted', 'public-key-hmac', 'attacker', 'none'];",
    replace: "export const SIGNATURES = ['trusted', 'attacker', 'public-key-hmac', 'none'];", expect: T.TO_CONST },
  { id: 'TO05', why: 'isKnownAlg 永远为真（未知算法被当成已知）', file: 'src/token.mjs',
    find: 'return ALGORITHMS.includes(alg);', replace: 'return true;', expect: T.TO_CONST },
  { id: 'TO06', why: 'isHmacAlg 错用非对称表', file: 'src/token.mjs',
    find: 'return HMAC_ALGS.includes(alg);', replace: 'return ASYM_ALGS.includes(alg);', expect: T.TO_CONST },
  { id: 'TO07', why: 'isAsymAlg 错用 HMAC 表', file: 'src/token.mjs',
    find: 'return ASYM_ALGS.includes(alg);', replace: 'return HMAC_ALGS.includes(alg);', expect: T.TO_CONST },
  { id: 'TO08', why: 'base64url 用了带填充的 base64（URL 安全与无填充承诺破坏）', file: 'src/token.mjs',
    find: "return Buffer.from(text, 'utf8').toString('base64url');", replace: "return Buffer.from(text, 'utf8').toString('base64');", expect: T.TO_B64 },
  { id: 'TO09', why: 'CLAIM_ORDER 里 exp/nbf 顺序颠倒', file: 'src/token.mjs',
    find: "const CLAIM_ORDER = ['sub', 'iss', 'aud', 'nbf', 'exp'];",
    replace: "const CLAIM_ORDER = ['sub', 'iss', 'aud', 'exp', 'nbf'];", expect: T.TO_CLAIMS },
  { id: 'TO10', why: 'canonicalClaims 不丢弃 undefined 声明', file: 'src/token.mjs',
    find: '    if (claims[k] !== undefined) out[k] = claims[k];', replace: '    out[k] = claims[k];', expect: T.TO_CLAIMS },
  { id: 'TO11', why: 'canonicalClaims 其余键不按字典序（插入顺序泄漏）', file: 'src/token.mjs',
    find: 'for (const k of Object.keys(claims).sort()) {', replace: 'for (const k of Object.keys(claims)) {', expect: T.TO_CLAIMS },
  { id: 'TO12', why: 'canonicalHeader 不再写非默认 kid', file: 'src/token.mjs',
    find: "if (token.kid !== 'default') header.kid = token.kid;",
    replace: "if (token.kid !== 'default' && false) header.kid = token.kid;", expect: T.TO_HEADER },
  { id: 'TO13', why: 'canonicalHeader 的 jku 值被写成 null', file: 'src/token.mjs',
    find: 'if (token.jku !== null) header.jku = token.jku;', replace: 'if (token.jku !== null) header.jku = null;', expect: T.TO_HEADER },
  { id: 'TO14', why: 'canonicalHeader 内嵌 jwk 公钥占位的 n 字段变了', file: 'src/token.mjs',
    find: "if (token.jwk === true) header.jwk = { kty: 'RSA', n: 'attacker-key', e: 'AQAB' };",
    replace: "if (token.jwk === true) header.jwk = { kty: 'RSA', n: 'attacker', e: 'AQAB' };", expect: T.TO_HEADER },
  { id: 'TO15', why: 'alg=none 也写非空签名段（none 签名段应为空）', file: 'src/token.mjs',
    find: "const sig = token.signature === 'none' ? '' : base64url(`sig:${token.signature}`);",
    replace: 'const sig = base64url(`sig:${token.signature}`);', expect: T.TO_COMPACT },
  { id: 'TO16', why: 'compactToken 头段直接序列化原始 token（未走 canonicalHeader）', file: 'src/token.mjs',
    find: 'const header = base64url(JSON.stringify(canonicalHeader(token)));',
    replace: 'const header = base64url(JSON.stringify(token));', expect: T.TO_COMPACT },
  { id: 'TO17', why: 'compactToken 只输出两段（丢签名段）', file: 'src/token.mjs',
    find: 'return `${header}.${payload}.${sig}`;', replace: 'return `${header}.${payload}`;', expect: T.TO_COMPACT },

  // ════════════════ src/engine.mjs ════════════════
  { id: 'EN01', why: 'DIAL_DEFAULTS 的 allow 默认值变了', file: 'src/engine.mjs',
    find: "'algorithms.allow': ['RS256'],", replace: "'algorithms.allow': ['ES256'],", expect: T.EN_DEFAULTS },
  { id: 'EN02', why: 'DIAL_DEFAULTS 的 leeway 默认值变了', file: 'src/engine.mjs',
    find: "'claims.leewaySec': 0,", replace: "'claims.leewaySec': 1,", expect: T.EN_DEFAULTS },
  { id: 'EN03', why: 'effectiveDial 不再把 opaque 当默认值（返回字符串 "opaque"）', file: 'src/engine.mjs',
    find: "if (v === undefined || v === 'opaque') {", replace: 'if (v === undefined) {', expect: T.EN_EFFECTIVE },
  { id: 'EN04', why: 'effectiveDial 对默认数组不返回副本（调用方会污染默认值）', file: 'src/engine.mjs',
    find: 'return Array.isArray(d) ? [...d] : d;', replace: 'return d;', expect: T.EN_EFFECTIVE },
  { id: 'EN05', why: 'configOf 的 requireNbf 错取 requireExp', file: 'src/engine.mjs',
    find: "requireNbf: effectiveDial(policy, 'claims.requireNbf'),", replace: "requireNbf: effectiveDial(policy, 'claims.requireExp'),", expect: T.EN_EFFECTIVE },
  { id: 'EN06', why: 'normalizeScenario 的缺省场景名从 scenario 改成 case', file: 'src/engine.mjs',
    find: "const name = typeof scenario.name === 'string' && scenario.name.length > 0 ? scenario.name : 'scenario';",
    replace: "const name = typeof scenario.name === 'string' && scenario.name.length > 0 ? scenario.name : 'case';", expect: T.EN_NORM },
  { id: 'EN07', why: 'normalizeScenario 的缺省 kid 从 default 改成 k', file: 'src/engine.mjs',
    find: "const kid = raw.kid === undefined ? 'default' : raw.kid;", replace: "const kid = raw.kid === undefined ? 'k' : raw.kid;", expect: T.EN_NORM },
  { id: 'EN08', why: 'normalizeScenario 的缺省 jku 从 null 改成空串', file: 'src/engine.mjs',
    find: 'const jku = raw.jku === undefined ? null : raw.jku;', replace: "const jku = raw.jku === undefined ? '' : raw.jku;", expect: T.EN_NORM },
  { id: 'EN09', why: 'normalizeScenario 的缺省 jwk 从 false 改成 true', file: 'src/engine.mjs',
    find: 'const jwk = raw.jwk === undefined ? false : raw.jwk;', replace: 'const jwk = raw.jwk === undefined ? true : raw.jwk;', expect: T.EN_NORM },
  { id: 'EN10', why: 'normalizeClaims 缺省返回带 sub 的对象而不是空对象', file: 'src/engine.mjs',
    find: 'if (raw === undefined) return {};', replace: "if (raw === undefined) return { sub: 'x' };", expect: T.EN_NORM },
  { id: 'EN11', why: 'normalizeClaims 不再拒绝非整数的 exp/nbf（1.5 被放行）', file: 'src/engine.mjs',
    find: 'if (raw[k] !== undefined && !Number.isInteger(raw[k])) {', replace: "if (raw[k] !== undefined && typeof raw[k] !== 'number') {", expect: T.EN_NORM },
  { id: 'EN12', why: 'normalizeClaims 对 aud 数组不再校验元素为字符串', file: 'src/engine.mjs',
    find: "const ok = typeof raw.aud === 'string' || (Array.isArray(raw.aud) && raw.aud.every((x) => typeof x === 'string'));",
    replace: "const ok = typeof raw.aud === 'string' || Array.isArray(raw.aud);", expect: T.EN_NORM },
  { id: 'EN13', why: 'normalizeClaims 不再拒绝非字符串 iss', file: 'src/engine.mjs',
    find: "if (raw.iss !== undefined && typeof raw.iss !== 'string') {", replace: 'if (false) {', expect: T.EN_NORM },
  { id: 'EN14', why: '算法闸恒通过（白名单不生效）', file: 'src/engine.mjs',
    find: 'const algPassed = cfg.allow.includes(alg);', replace: 'const algPassed = true;', expect: T.EN_ALG },
  { id: 'EN15', why: '密钥闸 source=jku 不看令牌是否带 jku 头（一律 attacker）', file: 'src/engine.mjs',
    find: "if (cfg.source === 'jku' && token.jku !== null) effective = 'attacker';",
    replace: "if (cfg.source === 'jku') effective = 'attacker';", expect: T.EN_KEY },
  { id: 'EN16', why: '密钥闸 source=jwk 不看令牌是否带内嵌 jwk', file: 'src/engine.mjs',
    find: "else if (cfg.source === 'jwk' && token.jwk === true) effective = 'attacker';",
    replace: "else if (cfg.source === 'jwk') effective = 'attacker';", expect: T.EN_KEY },
  { id: 'EN17', why: '密钥闸 source=kid-path 不看 kid 是否为默认值', file: 'src/engine.mjs',
    find: "else if (cfg.source === 'kid-path' && token.kid !== 'default') effective = 'attacker';",
    replace: "else if (cfg.source === 'kid-path') effective = 'attacker';", expect: T.EN_KEY },
  { id: 'EN18', why: 'alg=none 不再无签名直通签名闸', file: 'src/engine.mjs',
    find: "    if (unsigned) {\n      sigPassed = true;\n    } else if (effective === 'attacker') {",
    replace: "    if (unsigned) {\n      sigPassed = false;\n    } else if (effective === 'attacker') {", expect: T.EN_NONE },
  { id: 'EN19', why: '攻击者密钥分支接受 trusted 而不是 attacker 签名', file: 'src/engine.mjs',
    find: "sigPassed = token.signature === 'attacker';", replace: "sigPassed = token.signature === 'trusted';", expect: T.EN_KEY },
  { id: 'EN20', why: '共享密钥 HMAC 分支错认 attacker 签名', file: 'src/engine.mjs',
    find: "      if (cfg.type === 'secret') {\n        sigPassed = token.signature === 'trusted';",
    replace: "      if (cfg.type === 'secret') {\n        sigPassed = token.signature === 'attacker';", expect: T.EN_HMAC },
  { id: 'EN21', why: '公钥 HMAC 分支始终标记 confusion（不管签名形态）', file: 'src/engine.mjs',
    find: "confusion = token.signature === 'public-key-hmac';", replace: 'confusion = true;', expect: T.EN_HMAC },
  { id: 'EN22', why: 'loose 绑定下任何签名形态都放行（不要求 public-key-hmac）', file: 'src/engine.mjs',
    find: "sigPassed = cfg.binding === 'loose' && confusion;", replace: "sigPassed = cfg.binding === 'loose';", expect: T.EN_HMAC },
  { id: 'EN23', why: '非对称分支只要 public 就放行（不要求 trusted 签名）', file: 'src/engine.mjs',
    find: "sigPassed = cfg.type === 'public' && token.signature === 'trusted';",
    replace: "sigPassed = cfg.type === 'public';", expect: T.EN_ASYM },
  { id: 'EN24', why: 'requireExp=true 时缺 exp 不再拒绝', file: 'src/engine.mjs',
    find: '    if (expVal === null) {\n      expPassed = false;', replace: '    if (expVal === null) {\n      expPassed = true;', expect: T.EN_EXP },
  { id: 'EN25', why: 'exp 边界从 now ≤ exp+leeway 变成严格小于（恰好等于被拒）', file: 'src/engine.mjs',
    find: 'expPassed = now <= expVal + leeway;', replace: 'expPassed = now < expVal + leeway;', expect: T.EN_LEEWAY },
  { id: 'EN26', why: 'leewayApplied 不再要求「确实过期」（未过期也标容差放行）', file: 'src/engine.mjs',
    find: 'leewayApplied = expPassed && expired;', replace: 'leewayApplied = expPassed;', expect: T.EN_LEEWAY },
  { id: 'EN27', why: 'nbf 缺失时被拒绝（缺失不拒的承诺破坏）', file: 'src/engine.mjs',
    find: 'if (nbfVal === null) nbfPassed = true;', replace: 'if (nbfVal === null) nbfPassed = false;', expect: T.EN_NBF },
  { id: 'EN28', why: 'nbf 边界从 now ≥ nbf−leeway 变成严格大于', file: 'src/engine.mjs',
    find: 'else nbfPassed = now >= nbfVal - leeway;', replace: 'else nbfPassed = now > nbfVal - leeway;', expect: T.EN_LEEWAY },
  { id: 'EN29', why: 'aud 数组分支只要非空就放行（不做包含判定）', file: 'src/engine.mjs',
    find: 'else if (Array.isArray(audVal)) audPassed = audVal.includes(expected.audience);',
    replace: 'else if (Array.isArray(audVal)) audPassed = audVal.length > 0;', expect: T.EN_AUD },
  { id: 'EN30', why: 'aud 字符串分支用前缀匹配（期望+后缀也被放行）', file: 'src/engine.mjs',
    find: 'else audPassed = audVal === expected.audience;', replace: 'else audPassed = audVal.startsWith(expected.audience);', expect: T.EN_AUD },
  { id: 'EN31', why: '缺少 aud 不再拒绝', file: 'src/engine.mjs',
    find: 'if (audVal === null) audPassed = false;', replace: 'if (audVal === null) audPassed = true;', expect: T.EN_AUD },
  { id: 'EN32', why: 'iss 闸只判非空不判相等', file: 'src/engine.mjs',
    find: 'if (audReached && cfg.requireIss) issPassed = issVal === expected.issuer;',
    replace: 'if (audReached && cfg.requireIss) issPassed = issVal !== null;', expect: T.EN_ISS },
  { id: 'EN33', why: 'rejectedAt 把 nbf 排在 exp 前面（顺序契约破坏）', file: 'src/engine.mjs',
    find: "  else if (!expPassed) rejectedAt = 'exp';\n  else if (!nbfPassed) rejectedAt = 'nbf';",
    replace: "  else if (!nbfPassed) rejectedAt = 'nbf';\n  else if (!expPassed) rejectedAt = 'exp';", expect: T.EN_REJECTED },
  { id: 'EN34', why: 'sig 闸 keyKind 不再区分 attacker/none', file: 'src/engine.mjs',
    find: "keyKind: unsigned ? 'none' : (effective === 'attacker' ? 'attacker' : cfg.type),",
    replace: 'keyKind: cfg.type,', expect: T.EN_NONE },
  { id: 'EN35', why: 'expired 标记恒为 false', file: 'src/engine.mjs',
    find: 'const expired = expVal !== null && expVal < now;', replace: 'const expired = false;', expect: T.EN_EXP },
  { id: 'EN36', why: 'future 标记恒为 false', file: 'src/engine.mjs',
    find: 'const future = nbfVal !== null && nbfVal > now;', replace: 'const future = false;', expect: T.EN_NBF },
  { id: 'EN37', why: 'sigReached 只看算法闸不看签名闸', file: 'src/engine.mjs',
    find: 'const sigReached = algPassed && sigPassed;', replace: 'const sigReached = algPassed;', expect: T.EN_REJECTED },
  { id: 'EN38', why: 'requireExp=false 时仍执行 exp 闸', file: 'src/engine.mjs',
    find: 'if (sigReached && cfg.requireExp) {', replace: 'if (sigReached) {', expect: T.EN_EXP },
  { id: 'EN39', why: 'expected.audience 空串被放行', file: 'src/engine.mjs',
    find: "if (typeof audience !== 'string' || audience.length === 0) throw new ScenarioError('expected.audience 必须是非空字符串');",
    replace: "if (typeof audience !== 'string') throw new ScenarioError('expected.audience 必须是非空字符串');", expect: T.EN_NORM },
  { id: 'EN40', why: 'normalizeScenario 不再校验 token.alg', file: 'src/engine.mjs',
    find: 'if (!ALGORITHMS.includes(raw.alg)) {', replace: 'if (false) {', expect: T.EN_NORM },
  { id: 'EN41', why: 'normalizeScenario 不再校验 token.signature', file: 'src/engine.mjs',
    find: 'if (!SIGNATURES.includes(raw.signature)) {', replace: 'if (false) {', expect: T.EN_NORM },
  { id: 'EN42', why: '密钥闸对 unsigned 令牌也活跃（key 闸不活跃承诺破坏）', file: 'src/engine.mjs',
    find: 'if (algPassed && !unsigned) {', replace: 'if (algPassed) {', expect: T.EN_NONE },
  { id: 'EN43', why: 'gates.exp.expired 恒 false（观测与判定不一致）', file: 'src/engine.mjs',
    find: '      exp: expVal,\n      expired,', replace: '      exp: expVal,\n      expired: false,', expect: T.EN_EXP },
  { id: 'EN44', why: 'gates.nbf.future 恒 false（观测与判定不一致）', file: 'src/engine.mjs',
    find: 'future, leewaySec: leeway },', replace: 'future: false, leewaySec: leeway },', expect: T.EN_NBF },

  // ════════════════ src/proof.mjs ════════════════
  { id: 'PR01', why: 'acceptingPathExists 不再把 allow 含 none 视为有通过路径', file: 'src/proof.mjs',
    find: "if (allow.includes('none')) return true;", replace: "if (allow.includes('none')) return false;", expect: T.PR_ACCEPT },
  { id: 'PR02', why: 'acceptingPathExists 不再把非 trusted 密钥来源视为有通过路径', file: 'src/proof.mjs',
    find: "if (source !== 'trusted') return true;", replace: "if (source !== 'trusted') return false;", expect: T.PR_ACCEPT },
  { id: 'PR03', why: 'acceptingPathExists 忽略非对称算法', file: 'src/proof.mjs',
    find: 'const asym = allow.some((a) => isAsymAlg(a));', replace: 'const asym = false;', expect: T.PR_ACCEPT },
  { id: 'PR04', why: 'acceptingPathExists 在 enforced 绑定下也把 HMAC 当通过路径', file: 'src/proof.mjs',
    find: "if (type === 'public') return asym || (binding === 'loose' && hmac);",
    replace: "if (type === 'public') return asym || hmac;", expect: T.PR_ACCEPT },
  { id: 'PR05', why: 'acceptingPathExists 的 secret 分支恒 false', file: 'src/proof.mjs',
    find: '  return hmac;\n}', replace: '  return false;\n}', expect: T.PR_ACCEPT },
  { id: 'PR06', why: 'P-ALG-NONE 不再把 allow 含 none 判 unsound', file: 'src/proof.mjs',
    find: '      if (allow.includes(\'none\')) {', replace: '      if (false) {', expect: T.PR_ALG },
  { id: 'PR07', why: 'P-ALG-NONE 空允许表的说明丢了「空允许表」字样', file: 'src/proof.mjs',
    find: "'algorithms.allow=[]：空允许表，任何令牌都在算法闸被拒绝'",
    replace: "'algorithms.allow=[]：任何令牌都在算法闸被拒绝'", expect: T.PR_ALG },
  { id: 'PR08', why: 'P-KEY-BINDING 的 enforced 分支被跳过（enforced 也被判休眠/缺口）', file: 'src/proof.mjs',
    find: "      if (binding === 'enforced') {", replace: '      if (false) {', expect: T.PR_DEFAULT },
  { id: 'PR09', why: 'P-KEY-BINDING 的 secret 休眠判据反向', file: 'src/proof.mjs',
    find: "        if (type !== 'public') {", replace: "        if (type === 'public') {", expect: T.PR_BIND },
  { id: 'PR10', why: 'P-KEY-BINDING 的「白名单不含 HMAC」休眠判据失效', file: 'src/proof.mjs',
    find: '        } else if (!allow.some((a) => isHmacAlg(a))) {', replace: '        } else if (allow.length === 0) {', expect: T.PR_BIND },
  { id: 'PR11', why: 'P-KEY-SOURCE trusted 分支判成 unproven 而不是 sound', file: 'src/proof.mjs',
    find: "add(id, claim, 'sound', 'keys.source=trusted：验证密钥只来自受信任配置，不读令牌头');",
    replace: "add(id, claim, 'unproven', 'keys.source=trusted：验证密钥只来自受信任配置，不读令牌头');", expect: T.PR_DEFAULT },
  { id: 'PR12', why: 'P-KEY-SOURCE 不再过滤 none（none-only 白名单被误判 unsound）', file: 'src/proof.mjs',
    find: "const nonNone = allow.filter((a) => a !== 'none');", replace: 'const nonNone = allow.filter(() => true);', expect: T.PR_SOURCE },
  { id: 'PR13', why: 'P-KEY-SOURCE 非 trusted 判成 sound 而不是 unsound', file: 'src/proof.mjs',
    find: "add(id, claim, 'unsound', `keys.source=${source}：验证器按令牌头取密钥",
    replace: "add(id, claim, 'sound', `keys.source=${source}：验证器按令牌头取密钥", expect: T.PR_SOURCE },
  { id: 'PR14', why: 'P-EXP-REQUIRED 把 requireExp=true 误判为缺口', file: 'src/proof.mjs',
    find: "if (eff(policy, 'claims.requireExp') === true) {", replace: "if (eff(policy, 'claims.requireExp') === false) {", expect: T.PR_DEFAULT },
  { id: 'PR15', why: 'P-EXP-REQUIRED 的 opaque 依赖集不再含 ACCEPT_DIALS', file: 'src/proof.mjs',
    find: "      if (eff(policy, 'claims.requireExp') === true) {\n        add(id, claim, 'sound', 'claims.requireExp=true：缺少 exp 或 now > exp + 容差 的令牌一律拒绝');\n      } else if (blocked(id, claim, ACCEPT_DIALS)) {",
    replace: "      if (eff(policy, 'claims.requireExp') === true) {\n        add(id, claim, 'sound', 'claims.requireExp=true：缺少 exp 或 now > exp + 容差 的令牌一律拒绝');\n      } else if (blocked(id, claim, [])) {", expect: T.PR_OPAQUE_ONLY },
  { id: 'PR16', why: 'P-EXP-REQUIRED 的休眠判据被跳过（无通过路径也判 unsound）', file: 'src/proof.mjs',
    find: "      } else if (!acceptingPathExists(policy)) {\n        add(id, claim, 'sound', '没有任何令牌能通过算法闸与签名闸（休眠：exp 检查关不关都无关，验证器不放行任何令牌）');",
    replace: "      } else if (false) {\n        add(id, claim, 'sound', '没有任何令牌能通过算法闸与签名闸（休眠：exp 检查关不关都无关，验证器不放行任何令牌）');", expect: T.PR_DORMANT },
  { id: 'PR17', why: 'P-NBF-CHECKED 恒判 sound（requireNbf=false 漏报）', file: 'src/proof.mjs',
    find: "if (eff(policy, 'claims.requireNbf') === true) {", replace: 'if (true) {', expect: T.PR_CLAIMS },
  { id: 'PR18', why: 'P-AUD-CHECKED 恒判 sound（requireAud=false 漏报）', file: 'src/proof.mjs',
    find: "if (eff(policy, 'claims.requireAud') === true) {", replace: 'if (true) {', expect: T.PR_CLAIMS },
  { id: 'PR19', why: 'P-ISS-CHECKED 恒判 sound（requireIss=false 漏报）', file: 'src/proof.mjs',
    find: "if (eff(policy, 'claims.requireIss') === true) {", replace: 'if (true) {', expect: T.PR_CLAIMS },
  { id: 'PR20', why: 'P-LEEWAY-BOUND 边界从 ≤300 变成 <300（300 被误判 unsound）', file: 'src/proof.mjs',
    find: 'if (leeway <= SAFE_LEEWAY_SEC) {', replace: 'if (leeway < SAFE_LEEWAY_SEC) {', expect: T.PR_LEEWAY },
  { id: 'PR21', why: 'P-LEEWAY-BOUND 超限判成 sound 而不是 unsound', file: 'src/proof.mjs',
    find: "add(id, claim, 'unsound', `claims.leewaySec=${leeway} > ${SAFE_LEEWAY_SEC}：",
    replace: "add(id, claim, 'sound', `claims.leewaySec=${leeway} > ${SAFE_LEEWAY_SEC}：", expect: T.PR_LEEWAY },
  { id: 'PR22', why: 'OPAQUE-* 义务的主张文案反向（「已声明」→「未声明」）', file: 'src/proof.mjs',
    find: "add(`OPAQUE-${name}`, `${name} 的行为已声明`, 'unproven',", replace: "add(`OPAQUE-${name}`, `${name} 的行为未声明`, 'unproven',", expect: T.PR_OPAQUE },
  { id: 'PR23', why: 'blocked 未命中任何 opaque 时也返回 true（正常义务被阻塞）', file: 'src/proof.mjs',
    find: 'if (list.length === 0) return false;', replace: 'if (list.length === 0) return true;', expect: T.PR_DEFAULT },
  { id: 'PR24', why: 'provePolicy 不收集 opaque dial（OPAQUE-* 义务消失）', file: 'src/proof.mjs',
    find: 'const opaque = opaqueDials(policy);', replace: 'const opaque = [];', expect: T.PR_OPAQUE },
  { id: 'PR25', why: 'proof.status 恒为 sound（不合成义务状态）', file: 'src/proof.mjs',
    find: 'status: combineProofStatuses(obligations.map((o) => o.status)),', replace: "status: 'sound',", expect: T.PR_OPAQUE },
  { id: 'PR26', why: 'proof.mjs 偷偷 import 求值器（分层静态检查应抓到）', file: 'src/proof.mjs',
    find: "import { isHmacAlg, isAsymAlg } from './token.mjs';",
    replace: "import { isHmacAlg, isAsymAlg } from './token.mjs';\nimport { verify } from './engine.mjs';", expect: T.PR_PURE },

  // ════════════════ src/witness.mjs ════════════════
  { id: 'WI01', why: 'KIND_OF_CODE 的 JW101 形态名拼错', file: 'src/witness.mjs',
    find: "  JW101: 'alg-none-accepted',", replace: "  JW101: 'alg-none',", expect: T.WI_KINDS },
  { id: 'WI02', why: 'KIND_OF_CODE 少了 JW108', file: 'src/witness.mjs',
    find: "  JW107: 'aud-unchecked',\n  JW108: 'iss-unchecked',\n};", replace: "  JW107: 'aud-unchecked',\n};", expect: T.WI_KINDS },
  { id: 'WI03', why: 'ALL_DIALS 少一个 dial', file: 'src/witness.mjs',
    find: 'export const ALL_DIALS = DIAL_NAMES;', replace: 'export const ALL_DIALS = [...DIAL_NAMES].slice(1);', expect: T.WI_CONST },
  { id: 'WI04', why: '场景常量 NOW 变了（见证不可复现）', file: 'src/witness.mjs',
    find: 'export const NOW = 1700000000;', replace: 'export const NOW = 1700000001;', expect: T.WI_CONST },
  { id: 'WI05', why: 'EXPECTED_AUDIENCE 多了尾斜杠', file: 'src/witness.mjs',
    find: "export const EXPECTED_AUDIENCE = 'https://api.example.com';", replace: "export const EXPECTED_AUDIENCE = 'https://api.example.com/';", expect: T.WI_CONST },
  { id: 'WI06', why: 'EVIL_ISSUER 多了尾斜杠', file: 'src/witness.mjs',
    find: "export const EVIL_ISSUER = 'https://evil.example';", replace: "export const EVIL_ISSUER = 'https://evil.example/';", expect: T.WI_CONST },
  { id: 'WI07', why: 'ATTACKER_JKU 文件名变了', file: 'src/witness.mjs',
    find: "export const ATTACKER_JKU = 'https://attacker.example/jwks.json';", replace: "export const ATTACKER_JKU = 'https://attacker.example/jwk.json';", expect: T.WI_CONST },
  { id: 'WI08', why: 'TRAVERSAL_KID 穿越串变了', file: 'src/witness.mjs',
    find: "export const TRAVERSAL_KID = '../attacker';", replace: "export const TRAVERSAL_KID = '../evil';", expect: T.WI_CONST },
  { id: 'WI09', why: 'isDeviant 的数组分支被删（默认数组也被当偏离）', file: 'src/witness.mjs',
    find: '  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((x, i) => x === b[i]);\n', replace: '', expect: T.WI_DEVIANT },
  { id: 'WI10', why: 'isDeviant 把 opaque 当偏离值', file: 'src/witness.mjs',
    find: "if (v === undefined || v === 'opaque') return false;", replace: 'if (v === undefined) return false;', expect: T.WI_DEVIANT },
  { id: 'WI11', why: 'resetDial 不再校验未知 dial', file: 'src/witness.mjs',
    find: "export function resetDial(policy, name) {\n  if (!DIAL_NAMES.includes(name)) throw new Error(`未知 dial：${name}`);",
    replace: "export function resetDial(policy, name) {\n  if (false) throw new Error(`未知 dial：${name}`);", expect: T.WI_RESET },
  { id: 'WI12', why: 'resetDial 原地改输入策略', file: 'src/witness.mjs',
    find: "  const c = clonePolicy(policy);\n  const [section, key] = name.split('.');\n  c[section][key] = defaultCopy(name);\n  return c;",
    replace: "  const [section, key] = name.split('.');\n  policy[section][key] = defaultCopy(name);\n  return policy;", expect: T.WI_RESET },
  { id: 'WI13', why: 'defaultCopy 对数组默认值不复制（返回共享引用）', file: 'src/witness.mjs',
    find: '  return Array.isArray(d) ? [...d] : d;\n}\n\n// 把某个 dial 改回默认', replace: '  return d;\n}\n\n// 把某个 dial 改回默认', expect: T.WI_RESET },
  { id: 'WI14', why: 'isolateDial 不再保留场景前提 dial', file: 'src/witness.mjs',
    find: 'if (d === name || SCENARIO_DIALS.has(d)) continue;', replace: 'if (d === name) continue;', expect: T.WI_ISOLATE },
  { id: 'WI15', why: 'SCENARIO_DIALS 是空集（场景前提 dial 全被重置）', file: 'src/witness.mjs',
    find: 'const SCENARIO_DIALS = new Set(ACCEPT_DIALS);', replace: 'const SCENARIO_DIALS = new Set();', expect: T.WI_ISOLATE },
  { id: 'WI16', why: 'isolateDial 连根因 dial 也一并重置', file: 'src/witness.mjs',
    find: 'if (d === name || SCENARIO_DIALS.has(d)) continue;', replace: 'if (SCENARIO_DIALS.has(d)) continue;', expect: T.WI_ISOLATE },
  { id: 'WI17', why: 'isolateDial 不再校验未知 dial', file: 'src/witness.mjs',
    find: "export function isolateDial(policy, name) {\n  if (!DIAL_NAMES.includes(name)) throw new Error(`未知 dial：${name}`);",
    replace: "export function isolateDial(policy, name) {\n  if (false) throw new Error(`未知 dial：${name}`);", expect: T.WI_ISOLATE },
  { id: 'WI18', why: 'acceptingToken 在无非 none 算法时也走攻击者密钥分支（alg undefined）', file: 'src/witness.mjs',
    find: "if (source !== 'trusted' && nonNone.length > 0) {", replace: "if (source !== 'trusted') {", expect: T.WI_ACCEPT },
  { id: 'WI19', why: 'acceptingToken 的攻击者分支条件取反（trusted 时反而走攻击者密钥）', file: 'src/witness.mjs',
    find: "if (source !== 'trusted' && nonNone.length > 0) {", replace: "if (source === 'trusted' && nonNone.length > 0) {", expect: T.WI_ACCEPT },
  { id: 'WI20', why: 'acceptingToken 的 kid-path 分支不再带穿越 kid', file: 'src/witness.mjs',
    find: "    return {\n      alg: nonNone[0],\n      kid: source === 'kid-path' ? TRAVERSAL_KID : 'default',",
    replace: "    return {\n      alg: nonNone[0],\n      kid: 'default',", expect: T.WI_ACCEPT },
  { id: 'WI21', why: 'acceptingToken 的 jku 分支不再带攻击者 jku', file: 'src/witness.mjs',
    find: "      alg: nonNone[0],\n      kid: source === 'kid-path' ? TRAVERSAL_KID : 'default',\n      jku: source === 'jku' ? ATTACKER_JKU : null,",
    replace: "      alg: nonNone[0],\n      kid: source === 'kid-path' ? TRAVERSAL_KID : 'default',\n      jku: null,", expect: T.WI_ACCEPT },
  { id: 'WI22', why: 'acceptingToken 的 public + 非对称判定错用 HMAC 匹配', file: 'src/witness.mjs',
    find: 'const asym = nonNone.find((a) => isAsymAlg(a));', replace: 'const asym = nonNone.find((a) => isHmacAlg(a));', expect: T.WI_ACCEPT },
  { id: 'WI23', why: 'acceptingToken 忽略 binding 约束（enforced 下也造 public-key-hmac）', file: 'src/witness.mjs',
    find: "if (hmac && binding === 'loose') return { alg: hmac, kid: 'default', jku: null, jwk: false, signature: 'public-key-hmac' };",
    replace: "if (hmac) return { alg: hmac, kid: 'default', jku: null, jwk: false, signature: 'public-key-hmac' };", expect: T.WI_ACCEPT },
  { id: 'WI24', why: 'acceptingToken 的 secret 分支不再只认 HMAC（RS256 也返回对象）', file: 'src/witness.mjs',
    find: "    const hmac = nonNone.find((a) => isHmacAlg(a));\n    if (hmac) return { alg: hmac, kid: 'default', jku: null, jwk: false, signature: 'trusted' };",
    replace: "    if (nonNone.length) return { alg: nonNone[0], kid: 'default', jku: null, jwk: false, signature: 'trusted' };", expect: T.WI_ACCEPT },
  { id: 'WI25', why: 'sourceLabel 不再输出 jku=…（观测行丢关键证据）', file: 'src/witness.mjs',
    find: 'if (token.jku !== null) return `jku=${token.jku}`;', replace: "if (token.jku !== null) return 'jku';", expect: T.WI_FIELDS },
  { id: 'WI26', why: 'JW101 探针的 message 丢了 alg=none 证据', file: 'src/witness.mjs',
    find: '令牌 alg=none 不带任何签名', replace: '无签名令牌', expect: T.WI_FIELDS },
  { id: 'WI27', why: 'JW102 探针用 trusted 签名代替 public-key-hmac（混淆路径造不出来）', file: 'src/witness.mjs',
    find: "alg: hmac, kid: 'default', jku: null, jwk: false, signature: 'public-key-hmac', claims: baseClaims(),",
    replace: "alg: hmac, kid: 'default', jku: null, jwk: false, signature: 'trusted', claims: baseClaims(),", expect: T.WI_SINGLE },
  { id: 'WI28', why: 'JW102 探针找错算法（找非 HMAC 而不是 HMAC）', file: 'src/witness.mjs',
    find: 'const hmac = allow.find((a) => isHmacAlg(a));', replace: 'const hmac = allow.find((a) => !isHmacAlg(a));', expect: T.WI_SINGLE },
  { id: 'WI29', why: 'JW102 探针的 message 把 loose 写成 enforced', file: 'src/witness.mjs',
    find: '被验证器接受（keys.type=public · keys.binding=loose）：算法族与密钥类型未绑定',
    replace: '被验证器接受（keys.type=public · keys.binding=enforced）：算法族与密钥类型未绑定', expect: T.WI_FIELDS },
  { id: 'WI30', why: 'JW103 探针的 jwk 分支不再切到 jwk: true', file: 'src/witness.mjs',
    find: "          jwk: source === 'jwk',\n          signature: 'attacker',",
    replace: "          jwk: false,\n          signature: 'attacker',", expect: T.WI_FIELDS },
  { id: 'WI31', why: 'JW103 探针的 kid-path 分支不再带穿越 kid', file: 'src/witness.mjs',
    find: "          kid: source === 'kid-path' ? TRAVERSAL_KID : 'default',\n          jku: source === 'jku' ? ATTACKER_JKU : null,",
    replace: "          kid: 'default',\n          jku: source === 'jku' ? ATTACKER_JKU : null,", expect: T.WI_FIELDS },
  { id: 'WI32', why: 'JW103 探针的 jku 分支不再带 attacker jku', file: 'src/witness.mjs',
    find: "          jku: source === 'jku' ? ATTACKER_JKU : null,\n          jwk: source === 'jwk',",
    replace: "          jku: null,\n          jwk: source === 'jwk',", expect: T.WI_FIELDS },
  { id: 'WI33', why: 'JW103 探针的 message 把根因 dial 值写死成 trusted', file: 'src/witness.mjs',
    find: '验证器按令牌头（${sourceLabel(res.token)}）取到攻击者密钥并接受（keys.source=${res.gates.key.source}）',
    replace: '验证器按令牌头（${sourceLabel(res.token)}）取到攻击者密钥并接受（keys.source=trusted）', expect: T.WI_FIELDS },
  { id: 'WI34', why: 'JW104 探针的 exp 不再比容差多 1 秒（leeway=0 时未过期）', file: 'src/witness.mjs',
    find: 'claims: baseClaims({ exp: NOW - (leeway + 1) }) });', replace: 'claims: baseClaims({ exp: NOW - leeway }) });', expect: T.WI_JW104_SKIP },
  { id: 'WI35', why: 'JW104 探针的 message 把 requireExp=false 写成 true', file: 'src/witness.mjs',
    find: 'claims.requireExp=false 跳过了 exp 闸', replace: 'claims.requireExp=true 跳过了 exp 闸', expect: T.WI_FIELDS },
  { id: 'WI36', why: 'JW105 探针的 exp 从 301 秒改回 300 秒（数值契约破坏）', file: 'src/witness.mjs',
    find: "return scenario('expired-301s-ago-within-leeway', { ...sig, claims: baseClaims({ exp: NOW - 301 }) });",
    replace: "return scenario('expired-301s-ago-within-leeway', { ...sig, claims: baseClaims({ exp: NOW - 300 }) });", expect: T.WI_MASKED },
  { id: 'WI37', why: 'JW105 探针的 message 把 301 秒写成 300 秒', file: 'src/witness.mjs',
    find: '已过期 301 秒（now=${res.scenario.now}）', replace: '已过期 300 秒（now=${res.scenario.now}）', expect: T.WI_FIELDS },
  { id: 'WI38', why: 'JW105 探针的 message 把 leewaySec 值写死为 0', file: 'src/witness.mjs',
    find: 'claims.leewaySec=${res.config.leewaySec} 让过期令牌', replace: 'claims.leewaySec=0 让过期令牌', expect: T.WI_FIELDS },
  { id: 'WI39', why: 'JW106 探针的 nbf 从 +3600 改成 +300', file: 'src/witness.mjs',
    find: "return scenario('nbf-in-future', { ...sig, claims: baseClaims({ nbf: NOW + 3600, exp: NOW + 7200 }) });",
    replace: "return scenario('nbf-in-future', { ...sig, claims: baseClaims({ nbf: NOW + 300, exp: NOW + 7200 }) });", expect: T.RE_JSON },
  { id: 'WI40', why: 'JW106 探针的 message 把 requireNbf=false 写成 true', file: 'src/witness.mjs',
    find: 'claims.requireNbf=false 跳过了 nbf 闸', replace: 'claims.requireNbf=true 跳过了 nbf 闸', expect: T.WI_FIELDS },
  { id: 'WI41', why: 'JW107 探针的 aud 用了本服务期望受众（越界消失）', file: 'src/witness.mjs',
    find: "return scenario('aud-other-service', { ...sig, claims: baseClaims({ aud: OTHER_AUDIENCE }) });",
    replace: "return scenario('aud-other-service', { ...sig, claims: baseClaims({ aud: EXPECTED_AUDIENCE }) });", expect: T.WI_SINGLE },
  { id: 'WI42', why: 'JW107 探针的 message 把 requireAud=false 写成 true', file: 'src/witness.mjs',
    find: 'claims.requireAud=false 跳过了 aud 闸', replace: 'claims.requireAud=true 跳过了 aud 闸', expect: T.WI_FIELDS },
  { id: 'WI43', why: 'JW108 探针的 iss 用了受信任签发者（越界消失）', file: 'src/witness.mjs',
    find: "return scenario('iss-other-issuer', { ...sig, claims: baseClaims({ iss: EVIL_ISSUER }) });",
    replace: "return scenario('iss-other-issuer', { ...sig, claims: baseClaims({ iss: EXPECTED_ISSUER }) });", expect: T.WI_SINGLE },
  { id: 'WI44', why: 'JW108 探针的 message 把 requireIss=false 写成 true', file: 'src/witness.mjs',
    find: 'claims.requireIss=false 跳过了 iss 闸', replace: 'claims.requireIss=true 跳过了 iss 闸', expect: T.WI_FIELDS },
  { id: 'WI45', why: 'baseClaims 的 exp 从 NOW+600 改成 NOW+10（声明篡改）', file: 'src/witness.mjs',
    find: 'return { sub: \'user-42\', aud: EXPECTED_AUDIENCE, iss: EXPECTED_ISSUER, exp: NOW + 600, ...over };',
    replace: 'return { sub: \'user-42\', aud: EXPECTED_AUDIENCE, iss: EXPECTED_ISSUER, exp: NOW + 10, ...over };', expect: T.RE_WITNESS },
  { id: 'WI46', why: 'expected() 的期望签发者写成 EVIL_ISSUER', file: 'src/witness.mjs',
    find: 'return { audience: EXPECTED_AUDIENCE, issuer: EXPECTED_ISSUER };',
    replace: 'return { audience: EXPECTED_AUDIENCE, issuer: EVIL_ISSUER };', expect: T.WI_FIELDS },
  { id: 'WI47', why: 'breachFor 只在 own 不是 opaque 时构造（条件取反 → 全部弃权）', file: 'src/witness.mjs',
    find: "if (getDial(policy, probe.own) === 'opaque') return null;",
    replace: "if (getDial(policy, probe.own) !== 'opaque') return null;", expect: T.WI_SINGLE },
  { id: 'WI48', why: 'necessityOf 把 controlled 归因标成 masked', file: 'src/witness.mjs',
    find: "if (!breachFor(probe, resetDial(policy, probe.own))) return { root: probe.own, necessity: 'controlled' };",
    replace: "if (!breachFor(probe, resetDial(policy, probe.own))) return { root: probe.own, necessity: 'masked' };", expect: T.WI_CONTROLLED },
  { id: 'WI49', why: 'necessityOf 的 masked 分支被禁用（被遮蔽的缺口丢见证）', file: 'src/witness.mjs',
    find: 'if (isDeviant(iso, probe.own) && breachFor(probe, iso) && !breachFor(probe, resetDial(iso, probe.own))) {',
    replace: 'if (false) {', expect: T.AU_MASKED },
  { id: 'WI50', why: 'necessityOf 的隔离策略不是 isolateDial（遮蔽归因错误）', file: 'src/witness.mjs',
    find: 'const iso = isolateDial(policy, probe.own);', replace: 'const iso = clonePolicy(policy);', expect: T.AU_MASKED },
  { id: 'WI51', why: 'collectWitnesses 对 masked 见证不在隔离策略上求值', file: 'src/witness.mjs',
    find: "const evalPolicy = nec.necessity === 'masked' ? isolateDial(policy, nec.root) : policy;",
    replace: 'const evalPolicy = policy;', expect: T.WI_MASKED },
  { id: 'WI52', why: 'collectWitnesses 不再跳过 relevant 含 opaque 的探针', file: 'src/witness.mjs',
    find: "if (probe.relevant.some((name) => getDial(policy, name) === 'opaque')) continue;",
    replace: 'if (false) continue;', expect: T.WI_OPAQUE },
  { id: 'WI53', why: 'eff 不再把 opaque 当安全默认值（直接返回字符串 "opaque"）', file: 'src/witness.mjs',
    find: "if (v === undefined || v === 'opaque') {\n    const d = DEFAULTS[name];",
    replace: 'if (v === undefined) {\n    const d = DEFAULTS[name];', expect: T.AU_OPAQUE_BLOCK },
  { id: 'WI54', why: 'KIND_OF_CODE 的 JW105 形态名拼错', file: 'src/witness.mjs',
    find: "  JW105: 'exp-leeway-excessive',", replace: "  JW105: 'exp-leeway',", expect: T.WI_KINDS },

  // ════════════════ src/audit.mjs ════════════════
  { id: 'AU01', why: 'OBLIGATION_CODES 把 P-ISS-CHECKED 映射到错的规则码', file: 'src/audit.mjs',
    find: "'P-ISS-CHECKED': ['JW108'],", replace: "'P-ISS-CHECKED': ['JW107'],", expect: T.AU_PROVEN },
  { id: 'AU02', why: 'crossCheck 判据①的「无见证」条件取反（有见证也算矛盾）', file: 'src/audit.mjs',
    find: 'if (o.status === \'unsound\' && !allowed.some((c) => witnessCodes.has(c))) {',
    replace: 'if (o.status === \'unsound\' && allowed.every((c) => witnessCodes.has(c))) {', expect: T.AU_CROSS },
  { id: 'AU03', why: 'crossCheck 判据②不再限制 proof.status===sound（抢先命中别的判据）', file: 'src/audit.mjs',
    find: "if (witnesses.length > 0 && proof.status === 'sound') {", replace: 'if (witnesses.length > 0) {', expect: T.AU_CROSS },
  { id: 'AU04', why: 'crossCheck 判据③不再检查见证形态是否匹配', file: 'src/audit.mjs',
    find: 'if (!ws.some((w) => w.witness?.kind === rule.witnessKind)) {', replace: 'if (false) {', expect: T.AU_CROSS_FORM },
  { id: 'AU05', why: 'crossCheck 判据③的缺见证说明文案漂移', file: 'src/audit.mjs',
    find: '但见证搜索未构造出任何复现`;', replace: '但见证搜索未构造出复现`;', expect: T.AU_CROSS_FORM },
  { id: 'AU06', why: 'crossCheck 判据④条件取反（同向也报矛盾）', file: 'src/audit.mjs',
    find: "if (o.status !== 'unsound') {", replace: "if (o.status === 'unsound') {", expect: T.AU_CROSS },
  { id: 'AU07', why: '带见证发现的 subject 写成规则码而不是根因 dial', file: 'src/audit.mjs',
    find: 'finding(w.code, w.witness.rootDial ?? w.witness.kind, w.message, w.witness)',
    replace: 'finding(w.code, w.code, w.message, w.witness)', expect: T.AU_SUBJECT },
  { id: 'AU08', why: 'JW111 的 subject 从 policy 改成 opaque', file: 'src/audit.mjs',
    find: "finding('JW111', 'policy',", replace: "finding('JW111', 'opaque',", expect: T.AU_SUBJECT },
  { id: 'AU09', why: '发现排序反向（规则码顺序契约破坏）', file: 'src/audit.mjs',
    find: 'findings.sort((a, b) => (RULE_ORDER.get(a.code) ?? 999) - (RULE_ORDER.get(b.code) ?? 999));',
    replace: 'findings.sort((a, b) => (RULE_ORDER.get(b.code) ?? 999) - (RULE_ORDER.get(a.code) ?? 999));', expect: T.AU_MULTI },
  { id: 'AU10', why: 'auditPolicy 的 verdict 恒为 sound', file: 'src/audit.mjs',
    find: 'verdict: verdictFromFindings(findings),', replace: "verdict: 'sound',", expect: T.AU_SINGLE },
  { id: 'AU11', why: '审计结果里的 proof.status 恒为 sound', file: 'src/audit.mjs',
    find: 'proof: { status: proof.status, obligations: proof.obligations },',
    replace: "proof: { status: 'sound', obligations: proof.obligations },", expect: T.AU_OPAQUE },
  { id: 'AU12', why: 'crossCheck 判据③的形态不一致说明文案漂移', file: 'src/audit.mjs',
    find: '两层证据形态不一致`;', replace: '两层证据不一致`;', expect: T.AU_CROSS_FORM },
  { id: 'AU13', why: 'crossCheck 判据②的说明文案漂移', file: 'src/audit.mjs',
    find: '但结构证明判定 sound：两层证据矛盾`;', replace: '但证明判定 sound：两层证据矛盾`;', expect: T.AU_CROSS },
  { id: 'AU14', why: '审计不再对 opaque dial 发 JW111', file: 'src/audit.mjs',
    find: 'if (opaque.length > 0) {', replace: 'if (false) {', expect: T.AU_OPAQUE },
  { id: 'AU15', why: '审计结果不带 witnesses（见证丢失）', file: 'src/audit.mjs',
    find: '    witnesses,\n    findings,', replace: '    witnesses: [],\n    findings,', expect: T.AU_SINGLE },
  { id: 'AU16', why: '审计结果的 obligations 丢了（结构证明义务不可见）', file: 'src/audit.mjs',
    find: 'proof: { status: proof.status, obligations: proof.obligations },',
    replace: 'proof: { status: proof.status, obligations: [] },', expect: T.AU_OPAQUE_BLOCK },

  // ════════════════ src/report.mjs ════════════════
  { id: 'RE01', why: 'VERDICT_MARK.sound 符号变了', file: 'src/report.mjs',
    find: "const VERDICT_MARK = { sound: '✔', bypassable: '✘', unproven: '？' };",
    replace: "const VERDICT_MARK = { sound: '✓', bypassable: '✘', unproven: '？' };", expect: T.RE_MAPS },
  { id: 'RE02', why: 'severityTag 的 critical 映射改成「高危」', file: 'src/report.mjs',
    find: "return { critical: '严重', error: '错误', warning: '提示', unproven: '未决' }[sev] ?? sev;",
    replace: "return { critical: '高危', error: '错误', warning: '提示', unproven: '未决' }[sev] ?? sev;", expect: T.RE_MAPS },
  { id: 'RE03', why: 'layerShort 取了层标签说明段而不是层名', file: 'src/report.mjs',
    find: "return LAYER_LABELS[layer]?.split(' ')[0] ?? `${layer}`;",
    replace: "return LAYER_LABELS[layer]?.split(' ')[1] ?? `${layer}`;", expect: T.RE_MAPS },
  { id: 'RE04', why: 'scenarioLabel 的 jwk 是/否取反', file: 'src/report.mjs',
    find: "${t.kid} · jku=${t.jku ?? '-'} · jwk=${t.jwk ? '是' : '否'}`;",
    replace: "${t.kid} · jku=${t.jku ?? '-'} · jwk=${t.jwk ? '否' : '是'}`;", expect: T.RE_LABELS },
  { id: 'RE05', why: 'claimsLabel 的 iss 标签漂移', file: 'src/report.mjs',
    find: '｜期望 aud=${w.expected.audience} · iss=${w.expected.issuer}`;',
    replace: '｜期望 aud=${w.expected.audience} · issuer=${w.expected.issuer}`;', expect: T.RE_LABELS },
  { id: 'RE06', why: 'sigLabel 无签名文案少了「无签名」', file: 'src/report.mjs',
    find: "if (g.unsigned) return 'alg=none 无签名';", replace: "if (g.unsigned) return 'alg=none';", expect: T.RE_WITNESS },
  { id: 'RE07', why: 'sigLabel 混淆文案丢了「算法混淆」', file: 'src/report.mjs',
    find: "if (g.confusion) return 'HMAC 用公钥字节签名 · 算法混淆';", replace: "if (g.confusion) return 'HMAC 用公钥字节签名';", expect: T.RE_WITNESS },
  { id: 'RE08', why: 'sigLabel 攻击者密钥文案的字段名漂移', file: 'src/report.mjs',
    find: "if (g.keyKind === 'attacker') return `攻击者密钥 · signature=${g.signature}`;",
    replace: "if (g.keyKind === 'attacker') return `攻击者密钥 · sig=${g.signature}`;", expect: T.RE_WITNESS },
  { id: 'RE09', why: 'observationLabel 密钥闸把公钥/共享密钥文案对调', file: 'src/report.mjs',
    find: "`受信任${g.key.configuredKind === 'public' ? '公钥' : '共享密钥'}`",
    replace: "`受信任${g.key.configuredKind === 'public' ? '共享密钥' : '公钥'}`", expect: T.RE_WITNESS },
  { id: 'RE10', why: 'observationLabel exp 闸的「已过期」写成「过期」', file: 'src/report.mjs',
    find: "${g.exp.expired ? ' · 已过期' : ''}", replace: "${g.exp.expired ? ' · 过期' : ''}", expect: T.RE_WITNESS },
  { id: 'RE11', why: 'observationLabel nbf 闸缺失时不打印「缺失」（打印 null）', file: 'src/report.mjs',
    find: "nbf=${g.nbf.nbf ?? '缺失'}", replace: 'nbf=${g.nbf.nbf}', expect: T.RE_WITNESS },
  { id: 'RE12', why: 'observationLabel aud 闸不 JSON 化 aud 值（引号丢失）', file: 'src/report.mjs',
    find: 'aud=${JSON.stringify(g.aud.aud)}', replace: 'aud=${g.aud.aud}', expect: T.RE_WITNESS },
  { id: 'RE13', why: 'observationLabel iss 闸不 JSON 化 iss 值（引号丢失）', file: 'src/report.mjs',
    find: 'iss=${JSON.stringify(g.iss.iss)}', replace: 'iss=${g.iss.iss}', expect: T.RE_WITNESS },
  { id: 'RE14', why: 'observationLabel 的接受文案从「结果：接受」变成「结果：通过」', file: 'src/report.mjs',
    find: "const result = w.accepted ? '结果：接受' : `结果：在 ${w.rejectedAt} 闸拒绝`;",
    replace: "const result = w.accepted ? '结果：通过' : `结果：在 ${w.rejectedAt} 闸拒绝`;", expect: T.RE_WITNESS },
  { id: 'RE15', why: '发现标题行丢了层级标签', file: 'src/report.mjs',
    find: 'out.push(`  [${severityTag(f.severity)}] ${f.code} ${f.title}（${layerShort(f.layer)}）`);',
    replace: 'out.push(`  [${severityTag(f.severity)}] ${f.code} ${f.title}`);', expect: T.RE_GROUP },
  { id: 'RE16', why: '发现说明行缩进从 6 空格变成 4 空格', file: 'src/report.mjs',
    find: 'out.push(`      ${f.message}`);', replace: 'out.push(`    ${f.message}`);', expect: T.RE_WARN },
  { id: 'RE17', why: 'masked 归因文案少了「隔离该 dial 后独立复现」', file: 'src/report.mjs',
    find: "? '原策略上被其他 dial 遮蔽；隔离该 dial 后独立复现'", replace: "? '原策略上被其他 dial 遮蔽'", expect: T.RE_WITNESS },
  { id: 'RE18', why: 'controlled 归因文案少了「（受控）」', file: 'src/report.mjs',
    find: ": '只把该 dial 改回默认值，该见证消失（受控）'}`);", replace: ": '只把该 dial 改回默认值，该见证消失'}`);", expect: T.RE_WITNESS },
  { id: 'RE19', why: 'verbose 的见证类型打印成归因值', file: 'src/report.mjs',
    find: 'out.push(`      见证类型：${w.kind}`);', replace: 'out.push(`      见证类型：${w.necessity}`);', expect: T.RE_VERBOSE },
  { id: 'RE20', why: 'verbose 的根因 dial 缺省文案漂移', file: 'src/report.mjs',
    find: "out.push(`      根因 dial：${w.rootDial ?? '（补充证据）'}`);", replace: "out.push(`      根因 dial：${w.rootDial ?? '（补充）'}`);", expect: T.RE_SUFFIX },
  { id: 'RE21', why: '首行策略标签少了全角冒号', file: 'src/report.mjs',
    find: 'L.push(`策略：${result.policy}`);', replace: 'L.push(`策略 ${result.policy}`);', expect: T.RE_HEAD },
  { id: 'RE22', why: '结论行「结构证明」写成「证明」', file: 'src/report.mjs',
    find: 'L.push(`结论：${vm} ${result.verdict}（结构证明 ${result.proof.status}｜见证 ${result.witnesses.length} 条｜发现 ${result.findings.length} 条）`);',
    replace: 'L.push(`结论：${vm} ${result.verdict}（证明 ${result.proof.status}｜见证 ${result.witnesses.length} 条｜发现 ${result.findings.length} 条）`);', expect: T.RE_HEAD },
  { id: 'RE23', why: 'sound 说明句的「声明闸」写成「声明」', file: 'src/report.mjs',
    find: 'L.push(\'结构证明的每条义务都成立，见证搜索也未构造出「被验证器接受、却越过算法 / 密钥 / 声明闸」的令牌。\');',
    replace: 'L.push(\'结构证明的每条义务都成立，见证搜索也未构造出「被验证器接受、却越过算法 / 密钥 / 声明」的令牌。\');', expect: T.RE_SOUND },
  { id: 'RE24', why: '会改变结论分组标题的计数用 findings 总数', file: 'src/report.mjs',
    find: "L.push(`── 会改变结论的发现（${deciding.length}）${'─'.repeat(30)}`);",
    replace: "L.push(`── 会改变结论的发现（${result.findings.length}）${'─'.repeat(30)}`);", expect: T.RE_GROUP },
  { id: 'RE25', why: 'deciding 分组漏掉 critical 级', file: 'src/report.mjs',
    find: "const deciding = result.findings.filter((f) => f.severity === 'critical' || f.severity === 'error');",
    replace: "const deciding = result.findings.filter((f) => f.severity === 'error');", expect: T.RE_GROUP },
  { id: 'RE26', why: '提示分组被禁用（warning 发现不再显示）', file: 'src/report.mjs',
    find: 'if (hints.length > 0) {', replace: 'if (false) {', expect: T.RE_WARN },
  { id: 'RE27', why: 'unproven 分组被禁用（opaque 发现不再显示）', file: 'src/report.mjs',
    find: 'if (unproven.length > 0) {', replace: 'if (false) {', expect: T.RE_GROUP },
  { id: 'RE28', why: 'opaque dial 列表分隔符改成英文逗号', file: 'src/report.mjs',
    find: "L.push(`  声明为 opaque 的 dial：${result.opaqueDials.join('、')}`);",
    replace: "L.push(`  声明为 opaque 的 dial：${result.opaqueDials.join(', ')}`);", expect: T.RE_OPAQUE },
  { id: 'RE29', why: 'opaque 弃权说明句被删减（不再声明不冒充 sound）', file: 'src/report.mjs',
    find: "L.push('  这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「不知道」当成「没问题」。');",
    replace: "L.push('  这些地方的行为无法从策略文本判读；结论为 unproven。');", expect: T.RE_OPAQUE },
  { id: 'RE30', why: 'verbose 义务列表的 sound 符号变成 ✘', file: 'src/report.mjs',
    find: "const m = o.status === 'sound' ? '✔' : o.status === 'unsound' ? '✘' : '？';",
    replace: "const m = o.status === 'sound' ? '✘' : o.status === 'unsound' ? '✘' : '？';", expect: T.RE_VERBOSE },
  { id: 'RE31', why: 'verbose 结构证明义务标题的计数写成 N-1', file: 'src/report.mjs',
    find: "L.push(`── 结构证明义务（${result.proof.obligations.length}）${'─'.repeat(24)}`);",
    replace: "L.push(`── 结构证明义务（${result.proof.obligations.length - 1}）${'─'.repeat(24)}`);", expect: T.RE_VERBOSE },
  { id: 'RE32', why: '末行退出码标签少了全角冒号', file: 'src/report.mjs',
    find: 'L.push(`退出码：${exit}`);', replace: 'L.push(`退出码 ${exit}`);', expect: T.RE_HEAD },
  { id: 'RE33', why: 'renderJson 的 schema 版本串改了', file: 'src/report.mjs',
    find: "schema: 'jwtverifyproof.report.v1',", replace: "schema: 'jwtverifyproof.report.v2',", expect: T.RE_JSON },
  { id: 'RE34', why: 'renderJson 的 exitCode 恒 0（与 verdict 不一致）', file: 'src/report.mjs',
    find: 'exitCode: exitCodeForVerdict(result.verdict),', replace: 'exitCode: result.exitCode ?? 0,', expect: T.RE_JSON },
  { id: 'RE35', why: 'renderJson 无见证的发现也带 witness: null 键', file: 'src/report.mjs',
    find: '...(f.witness ? { witness: f.witness } : {}),', replace: 'witness: f.witness ?? null,', expect: T.RE_JSON },
  { id: 'RE36', why: 'renderJson 的 witnessCount 取 findings 数量', file: 'src/report.mjs',
    find: 'witnessCount: result.witnesses.length,', replace: 'witnessCount: result.findings.length,', expect: T.RE_JSON },
  { id: 'RE37', why: 'renderJson 的 proof 不带 obligations', file: 'src/report.mjs',
    find: 'proof: result.proof,', replace: 'proof: { status: result.proof.status },', expect: T.RE_JSON },
  { id: 'RE38', why: 'renderMarkdown 标题少了「验证」', file: 'src/report.mjs',
    find: 'L.push(`# JWT 验证策略审计 — ${result.policy}`);', replace: 'L.push(`# JWT 策略审计 — ${result.policy}`);', expect: T.RE_MD },
  { id: 'RE39', why: 'renderMarkdown 结论行的「见证」写成「见证数」', file: 'src/report.mjs',
    find: 'L.push(`**结论：${result.verdict}**（结构证明 ${result.proof.status}，见证 ${result.witnesses.length} 条，发现 ${result.findings.length} 条）`);',
    replace: 'L.push(`**结论：${result.verdict}**（结构证明 ${result.proof.status}，见证数 ${result.witnesses.length} 条，发现 ${result.findings.length} 条）`);', expect: T.RE_MD },
  { id: 'RE40', why: 'renderMarkdown 义务表的义务 id 变小写', file: 'src/report.mjs',
    find: 'L.push(`| \\`${o.id}\\` | ${o.claim} | ${o.status} | ${o.detail} |`);',
    replace: 'L.push(`| \\`${o.id.toLowerCase()}\\` | ${o.claim} | ${o.status} | ${o.detail} |`);', expect: T.RE_MD },
  { id: 'RE41', why: 'renderMarkdown 空发现文案漂移', file: 'src/report.mjs',
    find: "L.push('无。');", replace: "L.push('（无）');", expect: T.RE_MD },
  { id: 'RE42', why: 'renderMarkdown 发现表的列顺序换了（严重度/层级对调）', file: 'src/report.mjs',
    find: 'L.push(`| \\`${f.code}\\` | ${f.severity} | ${f.layer} | ${f.title} | ${f.message} |`);',
    replace: 'L.push(`| \\`${f.code}\\` | ${f.layer} | ${f.severity} | ${f.title} | ${f.message} |`);', expect: T.RE_MD },
  { id: 'RE43', why: 'renderMarkdown 可复现令牌行的破折号换成冒号', file: 'src/report.mjs',
    find: 'L.push(`- \\`${w.code}\\` — ${scenarioLabel(w.witness)}；${w.message}`);',
    replace: 'L.push(`- \\`${w.code}\\`：${scenarioLabel(w.witness)}；${w.message}`);', expect: T.RE_MD },
  { id: 'RE44', why: 'renderMarkdown 根因 dial 的归因取错对象', file: 'src/report.mjs',
    find: '（${w.witness.necessity}）`);', replace: '（${w.necessity}）`);', expect: T.RE_MD },
  { id: 'RE45', why: 'renderMarkdown 令牌串标签漂移', file: 'src/report.mjs',
    find: '- 令牌串：\\`${w.witness.compact}\\`', replace: '- 令牌：\\`${w.witness.compact}\\`', expect: T.RE_MD },
  { id: 'RE46', why: 'render 不再把 md 当 markdown 分发', file: 'src/report.mjs',
    find: "if (format === 'markdown' || format === 'md') return renderMarkdown(result);",
    replace: "if (format === 'markdown') return renderMarkdown(result);", expect: T.RE_RENDER },
  { id: 'RE47', why: 'render 分发 text 时丢失 options（--verbose 失效）', file: 'src/report.mjs',
    find: '  return renderText(result, options);\n}', replace: '  return renderText(result);\n}', expect: T.RE_RENDER },
  { id: 'RE48', why: 'renderText 的 verbose 默认值变成 true', file: 'src/report.mjs',
    find: 'const { verbose = false } = options;', replace: 'const { verbose = true } = options;', expect: T.RE_VERBOSE },

  // ════════════════ src/cli.mjs ════════════════
  { id: 'CL01', why: 'parseArgs 的 --format 取值表漏掉 md', file: 'src/cli.mjs',
    find: "if (!['text', 'json', 'markdown', 'md'].includes(v))", replace: "if (!['text', 'json', 'markdown'].includes(v))", expect: T.CL_FMT },
  { id: 'CL02', why: 'parseArgs 不再识别 -q 简写', file: 'src/cli.mjs',
    find: "else if (a === '--quiet' || a === '-q') out.quiet = true;", replace: "else if (a === '--quiet') out.quiet = true;", expect: T.CL_FLAGS },
  { id: 'CL03', why: '未知选项的错误文案漂移', file: 'src/cli.mjs',
    find: 'throw new UsageError(`不认识的选项：${a}`);', replace: 'throw new UsageError(`未知选项：${a}`);', expect: T.CL_FLAGS },
  { id: 'CL04', why: '无子命令时默认落成 audit', file: 'src/cli.mjs',
    find: 'out.command = rest[0] ?? null;', replace: "out.command = rest[0] ?? 'audit';", expect: T.CL_DEFAULT },
  { id: 'CL05', why: 'audit 的文件参数取错位置（rest[0] 而不是 rest[1]）', file: 'src/cli.mjs',
    find: "if (out.command === 'audit') out.file = rest[1] ?? null;", replace: "if (out.command === 'audit') out.file = rest[0] ?? null;", expect: T.CL_DEFAULT },
  { id: 'CL06', why: 'explain 的规则码参数取错位置', file: 'src/cli.mjs',
    find: "if (out.command === 'explain') out.code = rest[1] ?? null;", replace: "if (out.command === 'explain') out.code = rest[0] ?? null;", expect: T.CL_DEFAULT },
  { id: 'CL07', why: 'parseArgs 不再识别 --verbose', file: 'src/cli.mjs',
    find: "else if (a === '--verbose') out.verbose = true;", replace: "else if (a === '--verbose-x') out.verbose = true;", expect: T.CL_FLAGS },
  { id: 'CL08', why: 'loadPolicy 只拒 undefined 路径（null/空串会走读文件报错）', file: 'src/cli.mjs',
    find: "if (!path) throw new UsageError('缺少策略文件路径：jwtverifyproof audit <policy.json>');",
    replace: "if (path === undefined) throw new UsageError('缺少策略文件路径：jwtverifyproof audit <policy.json>');", expect: T.CL_LOAD_USAGE },
  { id: 'CL09', why: '读不到文件时抛 PolicyError 而不是 UsageError（退出码语义错）', file: 'src/cli.mjs',
    find: 'throw new UsageError(`读不到策略文件 ${path}：${e.message}`);', replace: 'throw new PolicyError(`读不到策略文件 ${path}：${e.message}`);', expect: T.CL_LOAD_USAGE },
  { id: 'CL10', why: '非 JSON 文件抛 UsageError 而不是 PolicyError', file: 'src/cli.mjs',
    find: 'throw new PolicyError(`策略文件不是合法 JSON：${e.message}`);', replace: 'throw new UsageError(`策略文件不是合法 JSON：${e.message}`);', expect: T.CL_LOAD_POLICY },
  { id: 'CL11', why: '--version 输出多了一个 v', file: 'src/cli.mjs',
    find: 'if (args.version) return { stdout: `jwtverifyproof ${VERSION}`, exitCode: EXIT_CODES.SOUND };',
    replace: 'if (args.version) return { stdout: `jwtverifyproof v${VERSION}`, exitCode: EXIT_CODES.SOUND };', expect: T.CL_VER },
  { id: 'CL12', why: '无子命令时退出码从 2 变成 0', file: 'src/cli.mjs',
    find: 'if (args.command === null) return { stdout: USAGE, exitCode: EXIT_CODES.USAGE };',
    replace: 'if (args.command === null) return { stdout: USAGE, exitCode: EXIT_CODES.SOUND };', expect: T.CL_VER },
  { id: 'CL13', why: '--quiet 输出丢掉退出码行（铁律 128）', file: 'src/cli.mjs',
    find: 'return { stdout: `结论：${result.verdict}\\n退出码：${code}`, exitCode: code };',
    replace: 'return { stdout: `结论：${result.verdict}`, exitCode: code };', expect: T.CL_QUIET },
  { id: 'CL14', why: '--quiet 的进程退出码恒 0', file: 'src/cli.mjs',
    find: 'return { stdout: `结论：${result.verdict}\\n退出码：${code}`, exitCode: code };',
    replace: 'return { stdout: `结论：${result.verdict}\\n退出码：${code}`, exitCode: EXIT_CODES.SOUND };', expect: T.CL_QUIET },
  { id: 'CL15', why: 'audit 分发丢 --verbose 选项', file: 'src/cli.mjs',
    find: 'return { stdout: render(result, args.format, { verbose: args.verbose }), exitCode: exitCodeForVerdict(result.verdict) };',
    replace: 'return { stdout: render(result, args.format, { verbose: false }), exitCode: exitCodeForVerdict(result.verdict) };', expect: T.CL_FORMATS },
  { id: 'CL16', why: 'rules 子命令忽略 --format（总输出 text）', file: 'src/cli.mjs',
    find: 'return { stdout: renderRules(RULES, args.format), exitCode: EXIT_CODES.SOUND };',
    replace: 'return { stdout: renderRules(RULES), exitCode: EXIT_CODES.SOUND };', expect: T.CL_RULES },
  { id: 'CL17', why: 'explain 不再大小写不敏感', file: 'src/cli.mjs',
    find: 'const rule = RULES_BY_CODE.get(args.code.toUpperCase());', replace: 'const rule = RULES_BY_CODE.get(args.code);', expect: T.CL_EXPLAIN },
  { id: 'CL18', why: 'explain 缺码时不再抛 UsageError（TypeError 漏出）', file: 'src/cli.mjs',
    find: "if (!args.code) throw new UsageError('缺少规则码：jwtverifyproof explain JW102');",
    replace: "if (args.code === '') throw new UsageError('缺少规则码：jwtverifyproof explain JW102');", expect: T.CL_EXPLAIN },
  { id: 'CL19', why: '未知子命令文案漂移', file: 'src/cli.mjs',
    find: 'throw new UsageError(`不认识的子命令：${args.command}`);', replace: 'throw new UsageError(`未知子命令：${args.command}`);', expect: T.CL_EXPLAIN },
  { id: 'CL20', why: 'renderRules 的分组标题少了后半条横线', file: 'src/cli.mjs',
    find: 'L.push(`── ${layer} ──`);', replace: 'L.push(`── ${layer} ─`);', expect: T.CL_RULES },
  { id: 'CL21', why: 'renderRules 末行计数文案漂移', file: 'src/cli.mjs',
    find: 'L.push(`共 ${rules.length} 条规则码。`);', replace: 'L.push(`共 ${rules.length} 条规则。`);', expect: T.CL_RULES },
  { id: 'CL22', why: 'renderRules 的 json 字段漏 summary', file: 'src/cli.mjs',
    find: 'code: r.code, layer: r.layer, severity: r.severity, title: r.title, summary: r.summary, breach: r.breach, witnessKind: r.witnessKind,',
    replace: 'code: r.code, layer: r.layer, severity: r.severity, title: r.title, breach: r.breach, witnessKind: r.witnessKind,', expect: T.CL_RULES },
  { id: 'CL23', why: 'renderExplain 对非 warning 也附加「提示，不改变结论」', file: 'src/cli.mjs',
    find: "`严重度：${rule.severity}${rule.severity === 'warning' ? '（提示，不改变结论）' : ''}`,",
    replace: "`严重度：${rule.severity}（提示，不改变结论）`,", expect: T.CL_EXPLAIN },
  { id: 'CL24', why: 'renderExplain 的是否 breach 取值对调', file: 'src/cli.mjs',
    find: "`是否说明「存在被接受的越界令牌」：${rule.breach ? '是' : '否'}`,",
    replace: "`是否说明「存在被接受的越界令牌」：${rule.breach ? '否' : '是'}`," , expect: T.CL_EXPLAIN },
  { id: 'CL25', why: 'renderExplain 对无 witnessKind 规则的判据句被删减', file: 'src/cli.mjs',
    find: "'  该规则码由结构证明与见证搜索的交叉核对触发，不需要单独的可复现令牌。',",
    replace: "'  不需要单独的可复现令牌。',", expect: T.CL_EXPLAIN },
  { id: 'CL26', why: 'renderExplain 的判据句「必须构造出」改成「需构造出」', file: 'src/cli.mjs',
    find: '必须构造出 ${rule.witnessKind} 形态的见证', replace: '需构造出 ${rule.witnessKind} 形态的见证', expect: T.CL_EXPLAIN },
  { id: 'CL27', why: 'USAGE 首行标题漂移', file: 'src/cli.mjs',
    find: 'const USAGE = `jwtverifyproof — 审一份「JWT 验证策略」', replace: 'const USAGE = `jwtverifyproof — JWT 验证策略', expect: T.CL_BIN },
  { id: 'CL28', why: '--format= 值的切片位置错', file: 'src/cli.mjs',
    find: "const v = a === '--format' ? argv[i + 1] : a.slice('--format='.length);",
    replace: "const v = a === '--format' ? argv[i + 1] : a.slice('--format'.length);", expect: T.CL_FMT },
  { id: 'CL29', why: 'parseArgs 不再识别 -h 简写', file: 'src/cli.mjs',
    find: "if (a === '--help' || a === '-h') out.help = true;", replace: "if (a === '--help') out.help = true;", expect: T.CL_VER },
  { id: 'CL30', why: '--help 退出码从 0 变成 2', file: 'src/cli.mjs',
    find: 'if (args.help) return { stdout: USAGE, exitCode: EXIT_CODES.SOUND };',
    replace: 'if (args.help) return { stdout: USAGE, exitCode: EXIT_CODES.USAGE };', expect: T.CL_VER },

  // ════════════════ bin/jwtverifyproof.mjs ════════════════
  { id: 'B01', why: 'bin 不把 exitCode 写进 process.exitCode（永远 0）', file: 'bin/jwtverifyproof.mjs',
    find: '  process.exitCode = exitCode;', replace: '  process.exitCode = 0;', expect: T.CL_BIN },
  { id: 'B02', why: 'bin 的错误输出丢掉退出码行', file: 'bin/jwtverifyproof.mjs',
    find: 'process.stderr.write(`错误：${e.message}\\n退出码：2\\n`);', replace: 'process.stderr.write(`错误：${e.message}\\n`);', expect: T.CL_BIN },
  { id: 'B03', why: 'bin 把用法错误的退出码写成 1 而不是 2', file: 'bin/jwtverifyproof.mjs',
    find: '    process.exitCode = 2;', replace: '    process.exitCode = 1;', expect: T.CL_BIN },
  { id: 'B04', why: 'bin 输出末尾不再补换行', file: 'bin/jwtverifyproof.mjs',
    find: 'process.stdout.write(`${stdout}\\n`);', replace: 'process.stdout.write(`${stdout}`);', expect: T.CL_BIN },

  // ════════════════ examples/fixtures ════════════════
  { id: 'X01', why: 'jw101 夹具的 allow 从 none 改成 RS256（不再命中 JW101）', file: 'examples/fixtures/jw101-alg-none.json',
    find: '"none"', replace: '"RS256"', expect: T.AU_SINGLE },
  { id: 'X02', why: 'jw102 夹具的 binding 从 loose 改成 enforced（混淆路径消失）', file: 'examples/fixtures/jw102-key-type-confusion.json',
    find: '"loose"', replace: '"enforced"', expect: T.AU_SINGLE },
  { id: 'X03', why: 'jw104 夹具把 requireExp 改成 true（过期检查被启用）', file: 'examples/fixtures/jw104-exp-unchecked.json',
    find: '"requireExp": false', replace: '"requireExp": true', expect: T.AU_SINGLE },
  { id: 'X04', why: 'jw105 夹具的 leewaySec 从 301 改成 300（回到安全边界内）', file: 'examples/fixtures/jw105-leeway.json',
    find: '301', replace: '300', expect: T.AU_SINGLE },
  { id: 'X05', why: 'jw111 夹具把 requireAud:opaque 改成 true（opaque 消失）', file: 'examples/fixtures/jw111-opaque-dial.json',
    find: '"requireAud": "opaque"', replace: '"requireAud": true', expect: T.AU_OPAQUE },
  { id: 'X06', why: 'masked 夹具的 leewaySec 从 700 改成 300（掩蔽场景不再成立）', file: 'examples/fixtures/masked-exp-leeway.json',
    find: '"leewaySec": 700', replace: '"leewaySec": 300', expect: T.AU_MASKED },
  { id: 'X07', why: 'multi-unsafe 夹具的 leewaySec 从 600 改成 0（JW105 缺口消失）', file: 'examples/fixtures/multi-unsafe.json',
    find: '"leewaySec": 600', replace: '"leewaySec": 0', expect: T.AU_MULTI },
  { id: 'X08', why: 'invalid-schema 夹具的 schema 改回正确值（不再是非法夹具）', file: 'examples/fixtures/invalid-schema.json',
    find: 'jwtproof.policy.v1', replace: 'jwtverifyproof.policy.v1', expect: T.FX_INVALID },
];

// ── 对账脚本受控实验：故意改错规则表 / 见证形态 / README / 分层表，sync 门禁必须退出非 0 ──
const SYNC_EXPERIMENTS = [
  {
    id: 'S01',
    why: '把 witness 的 KIND_OF_CODE 的 JW101 形态名改错（规则表声明 alg-none-accepted）',
    file: 'src/witness.mjs',
    find: "  JW101: 'alg-none-accepted',",
    replace: "  JW101: 'alg-none-accepted-x',",
  },
  {
    id: 'S02',
    why: '在 src/ 里引用未登记的规则码 JW999',
    file: 'src/audit.mjs',
    find: "import { opaqueDials } from './policy.mjs';",
    replace: "import { opaqueDials } from './policy.mjs';\nconst _UNREGISTERED = 'JW999';",
  },
  {
    id: 'S03',
    why: '把规则表里 JW112 的码改成 JW199（规则表与 witness/README/audit 失配）',
    file: 'src/rules.mjs',
    find: "  { code: 'JW112', layer: 'meta',",
    replace: "  { code: 'JW199', layer: 'meta',",
  },
  {
    id: 'S04',
    why: '在 README 里多写一个未登记的规则码 JW999',
    file: 'README.md',
    find: '## License',
    replace: '## License\n\n另见 JW999。',
  },
  {
    id: 'S05',
    why: '把 LAYER_LABELS 的 meta 键改名（层级标签缺 meta）',
    file: 'src/rules.mjs',
    find: "  meta: '元层 —— 超出模型或两层证据矛盾时弃权',",
    replace: "  metaX: '元层 —— 超出模型或两层证据矛盾时弃权',",
  },
  {
    id: 'S06',
    why: '删掉 JW101 的 witnessKind（KIND_OF_CODE 仍有 JW101，规则表说它是 null）',
    file: 'src/rules.mjs',
    find: "witness: 'fixture', breach: true, witnessKind: 'alg-none-accepted' },",
    replace: "witness: 'fixture', breach: true },",
  },
  {
    id: 'S07',
    why: '规则表的 JW101 witnessKind 改成不存在的形态名',
    file: 'src/rules.mjs',
    find: "witness: 'fixture', breach: true, witnessKind: 'alg-none-accepted' },",
    replace: "witness: 'fixture', breach: true, witnessKind: 'alg-none-accepted-typo' },",
  },
  {
    id: 'S08',
    why: '把 JW102 的 witnessKind 改成 JW101 的形态名（与 KIND_OF_CODE 不一致）',
    file: 'src/rules.mjs',
    find: "witness: 'fixture', breach: true, witnessKind: 'key-type-confusion' },",
    replace: "witness: 'fixture', breach: true, witnessKind: 'alg-none-accepted' },",
  },
  {
    id: 'S09',
    why: '把 JW103 从 fixture 触发改成 mutation 触发（带形态却不是夹具触发）',
    file: 'src/rules.mjs',
    find: "witness: 'fixture', breach: true, witnessKind: 'untrusted-key-source' },",
    replace: "witness: 'mutation', breach: true, witnessKind: 'untrusted-key-source' },",
  },
  {
    id: 'S10',
    why: '在 KIND_OF_CODE 里给没有形态的 JW111 也写一条',
    file: 'src/witness.mjs',
    find: "  JW108: 'iss-unchecked',\n};",
    replace: "  JW108: 'iss-unchecked',\n  JW111: 'opaque',\n};",
  },
  {
    id: 'S11',
    why: 'KIND_OF_CODE 里 JW101 重复出现两次',
    file: 'src/witness.mjs',
    find: "  JW108: 'iss-unchecked',\n};",
    replace: "  JW108: 'iss-unchecked',\n  JW101: 'alg-none-accepted',\n};",
  },
  {
    id: 'S12',
    why: 'KIND_OF_CODE 引用未登记的规则码 JW199',
    file: 'src/witness.mjs',
    find: "  JW108: 'iss-unchecked',\n};",
    replace: "  JW108: 'iss-unchecked',\n  JW199: 'ghost',\n};",
  },
  {
    id: 'S13',
    why: 'ARCHITECTURE.md 分层表 L2 漏掉 witness 模块',
    file: 'ARCHITECTURE.md',
    find: '| L2 | proof, witness | L0–L1 |',
    replace: '| L2 | proof | L0–L1 |',
  },
  {
    id: 'S14',
    why: 'ARCHITECTURE.md 分层表 L3 多列一个不存在的模块 ghost',
    file: 'ARCHITECTURE.md',
    find: '| L3 | audit | L0–L2 |',
    replace: '| L3 | audit, ghost | L0–L2 |',
  },
  {
    id: 'S15',
    why: 'ARCHITECTURE.md 把 cli 的允许 import 收紧到 L0–L3（llow report L4）',
    file: 'ARCHITECTURE.md',
    find: '| L5 | cli | L0–L4 |',
    replace: '| L5 | cli | L0–L3 |',
  },
  {
    id: 'S16',
    why: 'ARCHITECTURE.md 把 audit 的允许 import 收紧到 L0–L1（漏 L2 proof/witness）',
    file: 'ARCHITECTURE.md',
    find: '| L3 | audit | L0–L2 |',
    replace: '| L3 | audit | L0–L1 |',
  },
  {
    id: 'S17',
    why: 'ARCHITECTURE.md 把 index 的允许 import 收紧到 L0–L4（漏 cli L5）',
    file: 'ARCHITECTURE.md',
    find: '| L6 | index | L0–L5 |',
    replace: '| L6 | index | L0–L4 |',
  },
  {
    id: 'S18',
    why: 'ARCHITECTURE.md 分层表 L0 漏掉 rules 模块',
    file: 'ARCHITECTURE.md',
    find: '| L0 | version, errors, verdict, rules, token | （无内部依赖） |',
    replace: '| L0 | version, errors, verdict, token | （无内部依赖） |',
  },
  {
    id: 'S19',
    why: 'proof.mjs 违反分层：import 同层 witness（表里 L2 只允许 L0–L1）',
    file: 'src/proof.mjs',
    find: "import { combineProofStatuses } from './verdict.mjs';",
    replace: "import { combineProofStatuses } from './verdict.mjs';\nimport { collectWitnesses } from './witness.mjs';",
  },
  {
    id: 'S20',
    why: 'engine.mjs 违反分层：import 上层 proof（L1 只允许 L0）',
    file: 'src/engine.mjs',
    find: "import { ScenarioError } from './errors.mjs';",
    replace: "import { ScenarioError } from './errors.mjs';\nimport { provePolicy } from './proof.mjs';",
  },
  {
    id: 'S21',
    why: '在规则表里插入一条只存在于规则表的幽灵规则 JW113（README 没有、夹具命中不了）',
    file: 'src/rules.mjs',
    find: '\n];\n\nexport const RULES_BY_CODE',
    replace: "\n  { code: 'JW113', layer: 'meta', severity: 'unproven', title: 'ghost-rule', summary: '一条只存在于规则表的幽灵规则，没有任何夹具能命中它', witness: 'fixture', breach: false, witnessKind: null },\n];\n\nexport const RULES_BY_CODE",
  },
  {
    id: 'S22',
    why: 'README 规则码总表里 JW106 的代码格写错成 JW106x（表行对不上）',
    file: 'README.md',
    find: '| `JW106` | claims | error |',
    replace: '| `JW106x` | claims | error |',
  },
  {
    id: 'S23',
    why: '把 JW112 的 witness 从 mutation 改成 fixture（没有任何合法夹具命中 JW112）',
    file: 'src/rules.mjs',
    find: "witness: 'mutation', breach: false, witnessKind: null },",
    replace: "witness: 'fixture', breach: false, witnessKind: null },",
  },
];

function cleanEnv() {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  return env;
}

function runTests(dir) {
  const files = readdirSync(join(dir, 'test')).filter((n) => n.endsWith('.test.mjs')).sort().map((n) => join('test', n));
  const r = spawnSync(process.execPath, ['--test', ...files], {
    cwd: dir,
    encoding: 'utf8',
    env: cleanEnv(),
    maxBuffer: 32 * 1024 * 1024,
  });
  const text = `${r.stdout ?? ''}\n${r.stderr ?? ''}`;
  // TAP 输出把反斜杠转义成 \\、# 转义成 \#；还原后再与 test/ 里的用例名逐字比对（铁律 167）
  const failed = [...text.matchAll(/^not ok \d+ - (.+)$/gm)].map((m) => m[1].trim().replace(/\\(.)/g, '$1'));
  const total = Number((/# tests (\d+)/.exec(text) ?? [])[1] ?? -1);
  const pass = Number((/# pass (\d+)/.exec(text) ?? [])[1] ?? -1);
  return { status: r.status, failed, total, pass, text };
}

const countOf = (haystack, needle) => haystack.split(needle).length - 1;

// ── --lint：只核对 find 唯一性（铁律 159：replace 只替换第一次出现）─────
if (ARG === '--lint') {
  let bad = 0;
  for (const m of MUTATIONS) {
    if (!existsSync(join(ROOT, m.file))) {
      process.stdout.write(`无效 ${m.id} ${m.file} 文件不存在\n`);
      bad += 1;
      continue;
    }
    const n = countOf(readFileSync(join(ROOT, m.file), 'utf8'), m.find);
    if (n !== 1) {
      process.stdout.write(`无效 ${m.id} ${m.file} 出现 ${n} 次：${m.find.slice(0, 60).replace(/\n/g, '\\n')}\n`);
      bad += 1;
    }
  }
  for (const e of SYNC_EXPERIMENTS) {
    if (!existsSync(join(ROOT, e.file))) {
      process.stdout.write(`无效 ${e.id} ${e.file} 文件不存在\n`);
      bad += 1;
      continue;
    }
    const n = countOf(readFileSync(join(ROOT, e.file), 'utf8'), e.find);
    if (n !== 1) {
      process.stdout.write(`无效 ${e.id} ${e.file} 出现 ${n} 次：${e.find.slice(0, 60).replace(/\n/g, '\\n')}\n`);
      bad += 1;
    }
  }
  process.stdout.write(`lint：${MUTATIONS.length} 条变异 + ${SYNC_EXPERIMENTS.length} 条对账实验，find 不唯一 ${bad} 条\n`);
  process.exitCode = bad === 0 ? 0 : 1;
} else {
  // ── 基线 ──────────────────────────────────────────────────────
  const base = runTests(ROOT);
  if (base.status !== 0 || base.failed.length > 0) {
    process.stderr.write(`基线不是全绿（${base.pass}/${base.total}），变异测试无意义：\n${base.failed.join('\n')}\n`);
    process.exit(2);
  }

  const selected = MUTATIONS.filter((m) => picked(m.id));
  const work = mkdtempSync(join(tmpdir(), 'jwtverifyproof-mutate-'));
  const rows = [];
  let survived = 0;
  let misdirected = 0;

  try {
    for (const m of selected) {
      const dir = join(work, m.id);
      mkdirSync(dir, { recursive: true });
      for (const sub of ['src', 'test', 'examples', 'bin']) {
        cpSync(join(ROOT, sub), join(dir, sub), { recursive: true });
      }
      cpSync(join(ROOT, 'package.json'), join(dir, 'package.json'));

      const target = join(dir, m.file);
      const before = readFileSync(target, 'utf8');
      const n = countOf(before, m.find);
      if (n !== 1) {
        rows.push({ id: m.id, state: '无效', detail: `变异点在 ${m.file} 里出现 ${n} 次（必须恰好 1 次）：${m.find.slice(0, 48)}` });
        misdirected += 1;
        continue;
      }
      writeFileSync(target, before.replace(m.find, () => m.replace));
      const r = runTests(dir);
      writeFileSync(target, before);

      if (r.status === 0) {
        rows.push({ id: m.id, state: '存活', detail: `${m.why}（${r.pass}/${r.total} 仍全绿）` });
        survived += 1;
        continue;
      }
      const hit = r.failed.some((name) => name === m.expect);
      if (!hit) {
        rows.push({ id: m.id, state: '指错', detail: `${m.why} → 红在：${r.failed.slice(0, 2).join(' / ') || '（未捕获）'}；期望 ${m.expect}` });
        misdirected += 1;
        continue;
      }
      rows.push({ id: m.id, state: '被杀', detail: `${m.why} → ${r.failed.length} 条红，含预期用例` });
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }

  // ── 对账脚本受控实验 ────────────────────────────────────────────
  function runSync(dir) {
    const r = spawnSync(process.execPath, ['scripts/check-rules-sync.mjs'], {
      cwd: dir,
      encoding: 'utf8',
      env: cleanEnv(),
      maxBuffer: 32 * 1024 * 1024,
    });
    return { status: r.status, out: `${r.stdout ?? ''}${r.stderr ?? ''}` };
  }

  const selectedSync = SYNC_EXPERIMENTS.filter((e) => picked(e.id));
  const syncRows = [];
  let syncMissed = 0;
  const work2 = mkdtempSync(join(tmpdir(), 'jwtverifyproof-sync-'));
  try {
    for (const e of selectedSync) {
      const dir = join(work2, e.id);
      mkdirSync(dir, { recursive: true });
      for (const sub of ['src', 'scripts', 'test', 'examples', 'bin']) {
        cpSync(join(ROOT, sub), join(dir, sub), { recursive: true });
      }
      for (const f of ['package.json', 'README.md', 'ARCHITECTURE.md']) {
        if (existsSync(join(ROOT, f))) cpSync(join(ROOT, f), join(dir, f));
      }
      const target = join(dir, e.file);
      const before = readFileSync(target, 'utf8');
      const n = countOf(before, e.find);
      if (n !== 1) {
        syncRows.push({ id: e.id, state: '无效', detail: `实验点在 ${e.file} 里出现 ${n} 次（必须恰好 1 次）：${e.find.slice(0, 40)}` });
        syncMissed += 1;
        continue;
      }
      writeFileSync(target, before.replace(e.find, () => e.replace));
      const r = runSync(dir);
      writeFileSync(target, before);
      if (r.status === 0) {
        syncRows.push({ id: e.id, state: '漏检', detail: `${e.why}（sync 仍然退出 0）` });
        syncMissed += 1;
      } else {
        const firstFail = (r.out.match(/· (.+)/) ?? [])[1] ?? '（有失败但没印原因）';
        syncRows.push({ id: e.id, state: '被抓', detail: `${e.why} → ${firstFail}` });
      }
    }
  } finally {
    rmSync(work2, { recursive: true, force: true });
  }

  const out = [];
  out.push('jwtverifyproof · 变异测试');
  out.push('');
  out.push(`基线 ${base.pass}/${base.total} 全绿，变异 ${selected.length} 条，对账受控实验 ${selectedSync.length} 条`);
  out.push('');
  out.push('【源码变异】');
  for (const row of rows) {
    out.push(`  ${row.id}  ${row.state.padEnd(2, '　')}  ${row.detail}`);
  }
  out.push('');
  out.push('【对账脚本受控实验】');
  for (const row of syncRows) {
    out.push(`  ${row.id}  ${row.state.padEnd(2, '　')}  ${row.detail}`);
  }
  out.push('');
  out.push(`被杀 ${rows.filter((r) => r.state === '被杀').length} / 存活 ${survived} / 指错 ${misdirected}`
    + ` / 对账漏检 ${syncMissed}`);
  const ok = survived === 0 && misdirected === 0 && syncMissed === 0;
  out.push(ok ? '结论 全部变异被杀，对账脚本的每条断言都能被证伪' : '结论 有变异存活、expect 指错或对账漏检');
  out.push(`退出码 ${ok ? 0 : 1}`);
  process.stdout.write(`${out.join('\n')}\n`);
  process.exitCode = ok ? 0 : 1;
}
