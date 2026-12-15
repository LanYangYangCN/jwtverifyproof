// L1：策略校验与归一 —— 把「一份被声明的 JWT 验证策略」变成带默认值的规范对象。
// 结构不合法一律 PolicyError（CLI 退出 2），不静默回落到默认值。
//
// 被审对象是一份「验证器配置」：algorithms（算法白名单）· keys（密钥类型 / 类型绑定 / 密钥来源）·
// claims（exp / nbf / aud / iss 四个闸与过期容差）。
// 任何 dial 都可以写成字符串 "opaque" —— 表示该处行为不在模型内（弃权，不冒充 sound）。
import { PolicyError } from './errors.mjs';
import { ALGORITHMS } from './token.mjs';

export const SCHEMA = 'jwtverifyproof.policy.v1';

export const SECTIONS = ['algorithms', 'keys', 'claims'];

export const OPAQUE = 'opaque';

// 过期容差的安全上限：超过 5 分钟即视为「容差过宽」（JW105 的判据阈值）。
export const SAFE_LEEWAY_SEC = 300;

// 全部 dial 的登记表（顺序固定：列表 / 枚举 / 布尔 / 整数，按 section 分组）。
// 默认值是一份严格策略：只允许 RS256、公钥验证且算法族与密钥类型绑定、密钥只来自受信任配置、
// 四个声明闸全开、过期容差 0。
export const DIAL_SPECS = [
  { name: 'algorithms.allow', section: 'algorithms', key: 'allow', type: 'list', values: ALGORITHMS, default: ['RS256'] },
  { name: 'keys.type', section: 'keys', key: 'type', type: 'enum', values: ['public', 'secret'], default: 'public' },
  { name: 'keys.binding', section: 'keys', key: 'binding', type: 'enum', values: ['enforced', 'loose'], default: 'enforced' },
  { name: 'keys.source', section: 'keys', key: 'source', type: 'enum', values: ['trusted', 'jku', 'jwk', 'kid-path'], default: 'trusted' },
  { name: 'claims.requireExp', section: 'claims', key: 'requireExp', type: 'bool', default: true },
  { name: 'claims.requireNbf', section: 'claims', key: 'requireNbf', type: 'bool', default: true },
  { name: 'claims.requireAud', section: 'claims', key: 'requireAud', type: 'bool', default: true },
  { name: 'claims.requireIss', section: 'claims', key: 'requireIss', type: 'bool', default: true },
  { name: 'claims.leewaySec', section: 'claims', key: 'leewaySec', type: 'int', min: 0, max: 86400, default: 0 },
];

export const DEFAULTS = Object.fromEntries(DIAL_SPECS.map((d) => [d.name, Array.isArray(d.default) ? [...d.default] : d.default]));
export const DIAL_NAMES = DIAL_SPECS.map((d) => d.name);
export const LIST_DIAL_NAMES = DIAL_SPECS.filter((d) => d.type === 'list').map((d) => d.name);
export const ENUM_DIAL_NAMES = DIAL_SPECS.filter((d) => d.type === 'enum').map((d) => d.name);
export const BOOL_DIAL_NAMES = DIAL_SPECS.filter((d) => d.type === 'bool').map((d) => d.name);
export const INT_DIAL_NAMES = DIAL_SPECS.filter((d) => d.type === 'int').map((d) => d.name);

const TOP_KEYS = ['schema', 'name', ...SECTIONS];

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function pickList(value, name, spec) {
  if (value === undefined) return [...spec.default];
  if (value === OPAQUE) return OPAQUE;
  if (!Array.isArray(value)) {
    throw new PolicyError(`${name} 必须是算法名数组或 "opaque"（收到 ${JSON.stringify(value)}）`);
  }
  const seen = new Set();
  for (const v of value) {
    if (typeof v !== 'string' || !spec.values.includes(v)) {
      throw new PolicyError(`${name} 含不认识的算法 ${JSON.stringify(v)}（可用：${spec.values.join(' / ')}）`);
    }
    if (seen.has(v)) throw new PolicyError(`${name} 里 ${v} 出现了不止一次`);
    seen.add(v);
  }
  return [...value];
}

function pickEnum(value, name, spec) {
  if (value === undefined) return spec.default;
  if (value === OPAQUE) return OPAQUE;
  if (typeof value !== 'string' || !spec.values.includes(value)) {
    throw new PolicyError(`${name} 必须是 ${spec.values.join(' / ')} 或 "opaque"（收到 ${JSON.stringify(value)}）`);
  }
  return value;
}

function pickBool(value, name, spec) {
  if (value === undefined) return spec.default;
  if (value === OPAQUE) return OPAQUE;
  if (typeof value !== 'boolean') {
    throw new PolicyError(`${name} 必须是 true / false 或 "opaque"（收到 ${JSON.stringify(value)}）`);
  }
  return value;
}

function pickInt(value, name, spec) {
  if (value === undefined) return spec.default;
  if (value === OPAQUE) return OPAQUE;
  if (typeof value !== 'number' || !Number.isInteger(value)) {
    throw new PolicyError(`${name} 必须是整数或 "opaque"（收到 ${JSON.stringify(value)}）`);
  }
  if (value < spec.min || value > spec.max) {
    throw new PolicyError(`${name} 必须在 [${spec.min}, ${spec.max}] 内（收到 ${value}）`);
  }
  return value;
}

const PICKERS = { list: pickList, enum: pickEnum, bool: pickBool, int: pickInt };

export function validatePolicy(raw) {
  if (!isPlainObject(raw)) throw new PolicyError('策略必须是 JSON 对象');
  for (const k of Object.keys(raw)) {
    if (!TOP_KEYS.includes(k)) throw new PolicyError(`策略里不认识的字段：${k}`);
  }
  if (raw.schema !== SCHEMA) {
    throw new PolicyError(`schema 必须是 "${SCHEMA}"（收到 ${JSON.stringify(raw.schema)}）`);
  }
  const name = raw.name === undefined ? 'unnamed' : raw.name;
  if (typeof name !== 'string' || name.length === 0) throw new PolicyError('name 必须是非空字符串');

  const sections = {};
  for (const section of SECTIONS) {
    const rawSection = raw[section];
    if (rawSection === undefined) {
      sections[section] = {};
    } else if (!isPlainObject(rawSection)) {
      throw new PolicyError(`${section} 必须是 JSON 对象`);
    } else {
      sections[section] = { ...rawSection };
    }
  }

  for (const section of SECTIONS) {
    const allowed = DIAL_SPECS.filter((s) => s.section === section).map((s) => s.key);
    for (const k of Object.keys(sections[section])) {
      if (!allowed.includes(k)) throw new PolicyError(`${section} 里不认识的字段：${k}`);
    }
  }

  for (const spec of DIAL_SPECS) {
    const rawValue = sections[spec.section][spec.key];
    sections[spec.section][spec.key] = PICKERS[spec.type](rawValue, spec.name, spec);
  }

  return {
    schema: SCHEMA,
    name,
    algorithms: {
      allow: sections.algorithms.allow,
    },
    keys: {
      type: sections.keys.type,
      binding: sections.keys.binding,
      source: sections.keys.source,
    },
    claims: {
      requireExp: sections.claims.requireExp,
      requireNbf: sections.claims.requireNbf,
      requireAud: sections.claims.requireAud,
      requireIss: sections.claims.requireIss,
      leewaySec: sections.claims.leewaySec,
    },
  };
}

// 哪些 dial 被声明为 opaque —— 顺序固定（按 DIAL_SPECS 登记顺序），供 JW111 与结构证明的义务使用。
export function opaqueDials(policy) {
  const out = [];
  for (const spec of DIAL_SPECS) {
    if (policy?.[spec.section]?.[spec.key] === OPAQUE) out.push(spec.name);
  }
  return out;
}

export function getDial(policy, name) {
  const [section, key] = name.split('.');
  return policy?.[section]?.[key];
}

export function setDial(policy, name, value) {
  const [section, key] = name.split('.');
  if (!SECTIONS.includes(section) || !DIAL_NAMES.includes(name)) throw new Error(`未知 dial：${name}`);
  return {
    ...policy,
    [section]: { ...policy[section], [key]: Array.isArray(value) ? [...value] : value },
  };
}

export function clonePolicy(policy) {
  return {
    ...policy,
    algorithms: { ...policy.algorithms, allow: Array.isArray(policy.algorithms.allow) ? [...policy.algorithms.allow] : policy.algorithms.allow },
    keys: { ...policy.keys },
    claims: { ...policy.claims },
  };
}
