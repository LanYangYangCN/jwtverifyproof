// L0 token 模块：常量、base64url、规范化头与声明、紧凑令牌。
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ALGORITHMS, HMAC_ALGS, ASYM_ALGS, SIGNATURES,
  isKnownAlg, isHmacAlg, isAsymAlg, base64url, canonicalClaims, canonicalHeader, compactToken,
} from '../src/token.mjs';

const TOKEN = (over = {}) => ({
  alg: 'RS256',
  kid: 'default',
  jku: null,
  jwk: false,
  signature: 'trusted',
  claims: { sub: 'user-42', aud: 'https://api.example.com', iss: 'https://issuer.example', exp: 1700000600 },
  ...over,
});

test('token：ALGORITHMS / HMAC_ALGS / ASYM_ALGS / SIGNATURES 常量与分类函数', () => {
  assert.deepEqual(ALGORITHMS, ['none', 'HS256', 'RS256', 'ES256']);
  assert.deepEqual(HMAC_ALGS, ['HS256']);
  assert.deepEqual(ASYM_ALGS, ['RS256', 'ES256']);
  assert.deepEqual(SIGNATURES, ['trusted', 'public-key-hmac', 'attacker', 'none']);
  for (const a of ALGORITHMS) assert.equal(isKnownAlg(a), true, a);
  assert.equal(isKnownAlg('HS512'), false);
  assert.equal(isKnownAlg('rs256'), false);
  assert.equal(isHmacAlg('HS256'), true);
  assert.equal(isHmacAlg('RS256'), false);
  assert.equal(isAsymAlg('RS256'), true);
  assert.equal(isAsymAlg('ES256'), true);
  assert.equal(isAsymAlg('HS256'), false);
  assert.equal(isAsymAlg('none'), false);
});

test('token：base64url 按 UTF-8 编码为无填充 URL 安全串', () => {
  assert.equal(base64url(''), '');
  assert.equal(base64url('f'), 'Zg');
  assert.equal(base64url('fo'), 'Zm8');
  assert.equal(base64url('foo'), 'Zm9v');
  assert.equal(base64url('{"alg":"none"}'), 'eyJhbGciOiJub25lIn0');
  assert.equal(/[+/=]/.test(base64url('中文✓?>>')), false);
  assert.equal(base64url('中文'), Buffer.from('中文', 'utf8').toString('base64url'));
});

test('token：canonicalClaims 固定键序（sub/iss/aud/nbf/exp 在前，其余字典序）且丢弃 undefined', () => {
  const out = canonicalClaims({ zeta: 1, exp: 10, alpha: 2, iss: 'i', aud: 'a', sub: 's', nbf: 5, middle: undefined });
  assert.deepEqual(Object.keys(out), ['sub', 'iss', 'aud', 'nbf', 'exp', 'alpha', 'zeta']);
  assert.deepEqual(out, { sub: 's', iss: 'i', aud: 'a', nbf: 5, exp: 10, alpha: 2, zeta: 1 });
  assert.deepEqual(canonicalClaims({}), {});
  assert.deepEqual(canonicalClaims({ b: 1, a: 2 }), { a: 2, b: 1 });
});

test('token：canonicalHeader 固定 alg/typ 在前，kid/jku/jwk 按条件出现', () => {
  assert.deepEqual(canonicalHeader(TOKEN()), { alg: 'RS256', typ: 'JWT' });
  assert.deepEqual(canonicalHeader(TOKEN({ kid: 'k1' })), { alg: 'RS256', typ: 'JWT', kid: 'k1' });
  assert.deepEqual(canonicalHeader(TOKEN({ jku: 'https://attacker.example/jwks.json' })), {
    alg: 'RS256', typ: 'JWT', jku: 'https://attacker.example/jwks.json',
  });
  assert.deepEqual(canonicalHeader(TOKEN({ jwk: true })), {
    alg: 'RS256', typ: 'JWT', jwk: { kty: 'RSA', n: 'attacker-key', e: 'AQAB' },
  });
  assert.deepEqual(Object.keys(canonicalHeader(TOKEN({ jku: 'u', kid: 'k', jwk: true }))), ['alg', 'typ', 'kid', 'jku', 'jwk']);
});

test('token：compactToken 三段式，none 签名段为空', () => {
  const signed = compactToken(TOKEN());
  const parts = signed.split('.');
  assert.equal(parts.length, 3);
  assert.equal(parts[0], base64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' })));
  assert.equal(parts[2], base64url('sig:trusted'));
  assert.deepEqual(JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')), {
    sub: 'user-42', iss: 'https://issuer.example', aud: 'https://api.example.com', exp: 1700000600,
  });
  const unsigned = compactToken(TOKEN({ alg: 'none', signature: 'none' }));
  assert.equal(unsigned.endsWith('.'), true);
  assert.equal(unsigned.split('.')[2], '');
});

test('token：compactToken 确定性（重复调用逐字节一致）', () => {
  const t = TOKEN({ kid: '../attacker', jku: 'https://attacker.example/jwks.json', jwk: true, signature: 'attacker' });
  assert.equal(compactToken(t), compactToken(t));
  assert.equal(compactToken(t), compactToken({ ...t, claims: { ...t.claims } }));
});
