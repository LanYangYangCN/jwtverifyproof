// 纯叶子模块：规则表 + 发现构造函数。零内部 import。
//
// ── 收录纪律（铁律 24/83/160/161）──────────────────────────────
//   ① 每条带见证形态的规则码必须配一个**能把它单独隔离出来**的夹具
//      （examples/fixtures 里各有一条），且该夹具的发现集合里只有这一条；
//   ② 严重度两档会改变结论：`error` / `critical`；`warning` 是提示（当前未使用，保留档位）；
//   ③ 故意**不收**的观察：
//      · 真实密码学运算（HMAC / RSA / ECDSA 的具体实现、密钥长度、曲线强度）—— 求值器只按
//        「算法族 × 密钥类型 × 密钥来源 × 签名方式」建模签名闸是否放行；
//      · 令牌头里除 kid / jku / jwk 之外的字段（typ / cty / crit / x5u / x5c 不在模型内）；
//      · 声明里的业务语义（sub / scope / role / iat 是否合理），只审 exp / nbf / aud / iss 四个闸；
//      · 多受众的数组语义只做「包含期望受众」判定；嵌套的 aud 对象 / 非字符串元素视为不匹配。

export const LAYERS = ['alg', 'key', 'claims', 'clock', 'meta'];

export const LAYER_LABELS = {
  alg: '算法层 —— 令牌头声明的签名算法是否被白名单约束',
  key: '密钥层 —— 验证密钥的类型绑定与来源是否可信',
  claims: '声明层 —— exp / nbf / aud / iss 是否被强制校验',
  clock: '时钟层 —— exp 容差是否被限制在安全窗口内',
  meta: '元层 —— 超出模型或两层证据矛盾时弃权',
};

export const SEVERITIES = ['critical', 'error', 'warning', 'unproven'];
export const DECIDING_SEVERITIES = ['critical', 'error', 'unproven'];

// witness: 'fixture' = 必须被夹具矩阵真实触发；'mutation' = 只在变异 / 注入测试里触发。
// breach: true 表示这条规则本身说明「存在被接受的越界令牌」（结论 bypassable）。
// witnessKind: 该规则码的发现必须伴随的见证形态（交叉核对会验形态）。
export const RULES = [
  // ── 算法层 ────────────────────────────────────────────────────
  { code: 'JW101', layer: 'alg', severity: 'critical', title: 'alg-none-accepted', summary: '算法白名单包含 none（algorithms.allow 含 none）：alg=none 的无签名令牌无需任何密钥即通过签名闸，验证器接受攻击者伪造的任意声明', witness: 'fixture', breach: true, witnessKind: 'alg-none-accepted' },

  // ── 密钥层 ────────────────────────────────────────────────────
  { code: 'JW102', layer: 'key', severity: 'critical', title: 'key-type-confusion', summary: '算法族与密钥类型未绑定（keys.binding=loose 且 keys.type=public 且白名单含 HS256）：攻击者用公钥字节做 HMAC 密钥伪造 HS256 令牌，验证器接受', witness: 'fixture', breach: true, witnessKind: 'key-type-confusion' },
  { code: 'JW103', layer: 'key', severity: 'critical', title: 'untrusted-key-source', summary: '验证密钥取自令牌头（keys.source=jku / jwk / kid-path）：攻击者用自备密钥签名任意被允许的算法，验证器按令牌头取到攻击者的密钥并接受', witness: 'fixture', breach: true, witnessKind: 'untrusted-key-source' },

  // ── 声明层 ────────────────────────────────────────────────────
  { code: 'JW104', layer: 'claims', severity: 'error', title: 'exp-unchecked', summary: '过期检查被关闭（claims.requireExp=false）：exp 已过（甚至缺失）的令牌仍被接受，过期令牌可无限重放', witness: 'fixture', breach: true, witnessKind: 'exp-unchecked' },

  // ── 时钟层 ────────────────────────────────────────────────────
  { code: 'JW105', layer: 'clock', severity: 'error', title: 'exp-leeway-excessive', summary: '过期容差超过安全上限（claims.leewaySec > 300）：exp 已过去最多 leewaySec 秒的令牌仍被接受，过期令牌在容差窗口内可继续重放', witness: 'fixture', breach: true, witnessKind: 'exp-leeway-excessive' },

  // ── 声明层（续）──────────────────────────────────────────────
  { code: 'JW106', layer: 'claims', severity: 'error', title: 'nbf-unchecked', summary: '生效时间检查被关闭（claims.requireNbf=false）：nbf 晚于当前时间的令牌仍被接受，尚未生效的令牌可提前使用', witness: 'fixture', breach: true, witnessKind: 'nbf-unchecked' },
  { code: 'JW107', layer: 'claims', severity: 'error', title: 'aud-unchecked', summary: '受众检查被关闭（claims.requireAud=false）：aud 不是本服务的令牌仍被接受，别处签发给其他服务的令牌可跨服务重放', witness: 'fixture', breach: true, witnessKind: 'aud-unchecked' },
  { code: 'JW108', layer: 'claims', severity: 'error', title: 'iss-unchecked', summary: '签发者检查被关闭（claims.requireIss=false）：iss 不是受信任签发者的令牌仍被接受，攻击者自建签发者的令牌可混入', witness: 'fixture', breach: true, witnessKind: 'iss-unchecked' },

  // ── 元层 ──────────────────────────────────────────────────────
  { code: 'JW111', layer: 'meta', severity: 'unproven', title: 'opaque-dial', summary: '某个 dial 被声明为 opaque：该处行为不在模型内，相关义务无法证明，结论弃权', witness: 'fixture', breach: false, witnessKind: null },
  { code: 'JW112', layer: 'meta', severity: 'unproven', title: 'proof-witness-contradiction', summary: '结构证明与见证搜索互相矛盾（证明判定 unsound 但造不出见证 / 见证复现了违规但证明判定 sound / 见证缺少对应形态 / 见证对应义务不是 unsound）', witness: 'mutation', breach: false, witnessKind: null },
];

export const RULES_BY_CODE = new Map(RULES.map((r) => [r.code, r]));
export const RULE_ORDER = new Map(RULES.map((r, i) => [r.code, i]));

// 说明「存在被接受的越界令牌」的规则码：出现时必须伴随一条已复现的见证，否则两层证据矛盾（JW112）。
export const BREACH_CODES = new Set(
  RULES.filter((r) => r.breach && (r.severity === 'critical' || r.severity === 'error')).map((r) => r.code),
);

// 全部见证形态。witness.mjs 的 KIND_OF_CODE 必须与此一致（sync 门禁核对）。
export const WITNESS_KINDS = [
  'alg-none-accepted', 'key-type-confusion', 'untrusted-key-source',
  'exp-unchecked', 'exp-leeway-excessive', 'nbf-unchecked', 'aud-unchecked', 'iss-unchecked',
];

export function finding(code, subject, message, witness = null) {
  const rule = RULES_BY_CODE.get(code);
  if (!rule) throw new Error(`未登记的规则码：${code}`);
  return {
    code,
    layer: rule.layer,
    severity: rule.severity,
    title: rule.title,
    subject,
    message,
    ...(witness ? { witness } : {}),
  };
}
