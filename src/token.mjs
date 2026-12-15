// L0：JWT 紧凑序列化（header.payload.signature）的确定性编码。
// 不验签、不做密码学运算 —— 只把「令牌场景」里的头与声明按固定键序编成可复现的紧凑令牌文本，
// 供见证与报告展示。真正的签名语义由求值器（engine.mjs）按策略 dial 判定。
//
// 键序固定是输出契约的一部分（stress 门禁逐字节比对）：任何键序漂移都会让报告不稳定。
export const ALGORITHMS = ['none', 'HS256', 'RS256', 'ES256'];
export const HMAC_ALGS = ['HS256'];
export const ASYM_ALGS = ['RS256', 'ES256'];
export const SIGNATURES = ['trusted', 'public-key-hmac', 'attacker', 'none'];

export function isKnownAlg(alg) {
  return ALGORITHMS.includes(alg);
}

export function isHmacAlg(alg) {
  return HMAC_ALGS.includes(alg);
}

export function isAsymAlg(alg) {
  return ASYM_ALGS.includes(alg);
}

export function base64url(text) {
  return Buffer.from(text, 'utf8').toString('base64url');
}

// 声明按固定键序排列：sub / iss / aud / nbf / exp，其余键按字典序追加。
const CLAIM_ORDER = ['sub', 'iss', 'aud', 'nbf', 'exp'];

export function canonicalClaims(claims) {
  const out = {};
  for (const k of CLAIM_ORDER) {
    if (claims[k] !== undefined) out[k] = claims[k];
  }
  for (const k of Object.keys(claims).sort()) {
    if (!CLAIM_ORDER.includes(k) && claims[k] !== undefined) out[k] = claims[k];
  }
  return out;
}

// 头：alg / typ 固定在前；kid 仅在非默认值时出现；jku 仅在非 null 时出现；
// jwk 为 true 时写入一个占位的内嵌公钥对象（攻击者自备）。
export function canonicalHeader(token) {
  const header = { alg: token.alg, typ: 'JWT' };
  if (token.kid !== 'default') header.kid = token.kid;
  if (token.jku !== null) header.jku = token.jku;
  if (token.jwk === true) header.jwk = { kty: 'RSA', n: 'attacker-key', e: 'AQAB' };
  return header;
}

export function compactToken(token) {
  const header = base64url(JSON.stringify(canonicalHeader(token)));
  const payload = base64url(JSON.stringify(canonicalClaims(token.claims)));
  const sig = token.signature === 'none' ? '' : base64url(`sig:${token.signature}`);
  return `${header}.${payload}.${sig}`;
}
