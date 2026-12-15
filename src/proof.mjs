// L2：结构证明 —— 只读策略 dial，不构造令牌、不 import 求值器（engine）与见证搜索（witness）。
//
// 它只从 dial 之间的结构性关系推导：这份「算法白名单 + 密钥配置 + 声明闸」策略有没有结构性缺口。
// 输出 { status: 'sound' | 'unsound' | 'unproven', obligations[], opaqueDials[] }。
// 义务状态有四种：
//   sound     该缺口在结构上被封死（或不可达 / 休眠）；
//   unsound   结构性缺口：必有反例令牌（见证层应能构造出来）；
//   warning   提示级偏离：不改变结论（当前未使用，保留档位）；
//   unproven  相关 dial 被声明为 opaque，该义务无法证明。
//
// ── 每条义务都做成「精确判据」──────────────────────────────────
//   P-ALG-NONE        algorithms.allow 含 none ⇒ 必有反例：alg=none 的无签名令牌直接通过算法闸与签名闸。
//   P-KEY-BINDING     keys.binding=loose 且 keys.type=public 且白名单含 HS256 ⇒ 必有反例：
//                     HS256 令牌用公钥字节做 HMAC 密钥签名即被接受（算法混淆）。
//                     休眠：keys.type=secret（没有公钥可被当 HMAC 密钥）；白名单不含 HMAC 算法。
//   P-KEY-SOURCE      keys.source≠trusted ⇒ 必有反例：令牌头带 jku / 内嵌 jwk / kid 指向非默认路径时，
//                     验证器取到攻击者自备密钥，攻击者签任意白名单内的非 none 算法即被接受。
//                     休眠：白名单里没有任何需要验签的算法（只剩 none 或为空）。
//   P-EXP-REQUIRED    claims.requireExp=false ⇒ 必有反例：exp 已过（按容差再减 1 秒）的令牌被接受。
//                     休眠：没有任何令牌能通过算法闸 + 签名闸（空允许表 / 算法与密钥类型对不上且未放开绑定 /
//                     白名单只有 none 之外的算法但密钥是 secret 等 —— acceptingPathExists=false）。
//   P-LEEWAY-BOUND    claims.leewaySec > 300 ⇒ 必有反例：exp = now−300 的已过期令牌落在容差内被接受。
//                     休眠：acceptingPathExists=false（容差再大也放不进令牌）。
//                     注意：requireExp=false 是「遮蔽」而不是休眠 —— 结构上该容差仍超限，见证层以 masked 归因。
//   P-NBF-CHECKED     claims.requireNbf=false ⇒ 必有反例：nbf = now+3600 的尚未生效令牌被接受。休眠同上。
//   P-AUD-CHECKED     claims.requireAud=false ⇒ 必有反例：aud 指向其他服务的令牌被接受。休眠同上。
//   P-ISS-CHECKED     claims.requireIss=false ⇒ 必有反例：iss 来自其他签发者的令牌被接受。休眠同上。
// 不可达的缺口判 sound（休眠），而不是 unsound —— 否则见证层造不出反例，会被误报成两层矛盾（JW112）。
import { opaqueDials, getDial, DEFAULTS, SAFE_LEEWAY_SEC } from './policy.mjs';
import { combineProofStatuses } from './verdict.mjs';
import { isHmacAlg, isAsymAlg } from './token.mjs';

const eff = (policy, name) => {
  const v = getDial(policy, name);
  return v === undefined || v === 'opaque' ? DEFAULTS[name] : v;
};

// 能否构造出一个通过算法闸 + 签名闸的令牌（决定声明闸的缺口是否可达）。
// 只看 dial：空允许表 → 否；含 none → 是；密钥来源不可信 → 攻击者密钥可签任意非 none 算法 → 是；
// 受信任密钥：public 时非对称算法可验、或 loose 绑定下 HS256 可用公钥字节签；secret 时只有 HMAC 算法可验。
export function acceptingPathExists(policy) {
  const allow = eff(policy, 'algorithms.allow');
  const type = eff(policy, 'keys.type');
  const binding = eff(policy, 'keys.binding');
  const source = eff(policy, 'keys.source');
  if (!Array.isArray(allow) || allow.length === 0) return false;
  if (allow.includes('none')) return true;
  if (source !== 'trusted') return true;
  const asym = allow.some((a) => isAsymAlg(a));
  const hmac = allow.some((a) => isHmacAlg(a));
  if (type === 'public') return asym || (binding === 'loose' && hmac);
  return hmac;
}

const ACCEPT_DIALS = ['algorithms.allow', 'keys.type', 'keys.binding', 'keys.source'];

export function provePolicy(policy) {
  const opaque = opaqueDials(policy);
  const obligations = [];
  const add = (id, claim, status, detail) => obligations.push({ id, claim, status, detail });

  for (const name of opaque) {
    add(`OPAQUE-${name}`, `${name} 的行为已声明`, 'unproven', `${name} 标为 opaque：该处行为未声明，无法证明`);
  }

  const blocked = (id, claim, names) => {
    const list = names.filter((n) => getDial(policy, n) === 'opaque');
    if (list.length === 0) return false;
    add(id, claim, 'unproven', `${list.join('、')} 标为 opaque：该义务无法证明`);
    return true;
  };

  // ── P-ALG-NONE → JW101：算法白名单不含 none ───────────────────
  {
    const id = 'P-ALG-NONE';
    const claim = '算法白名单不含 none（algorithms.allow 不含 none）：无签名令牌不能通过算法闸';
    if (!blocked(id, claim, ['algorithms.allow'])) {
      const allow = eff(policy, 'algorithms.allow');
      if (allow.includes('none')) {
        add(id, claim, 'unsound', 'algorithms.allow 含 none：alg=none 的无签名令牌无需密钥即通过算法闸与签名闸，任意声明都可被伪造');
      } else if (allow.length === 0) {
        add(id, claim, 'sound', 'algorithms.allow=[]：空允许表，任何令牌都在算法闸被拒绝');
      } else {
        add(id, claim, 'sound', `algorithms.allow=[${allow.join(', ')}]：未包含 none`);
      }
    }
  }

  // ── P-KEY-BINDING → JW102：算法族与密钥类型绑定 ───────────────
  {
    const id = 'P-KEY-BINDING';
    const claim = '算法族与密钥类型绑定（keys.binding=enforced）：HS* 只能配共享密钥、RS*/ES* 只能配公钥，公钥不会被当成 HMAC 密钥';
    if (!blocked(id, claim, ['keys.binding'])) {
      const binding = eff(policy, 'keys.binding');
      if (binding === 'enforced') {
        add(id, claim, 'sound', 'keys.binding=enforced：签名算法族必须与密钥类型匹配，公钥当 HMAC 密钥的混淆路径被封死');
      } else if (blocked(id, claim, ['keys.type', 'algorithms.allow'])) {
        // 相关 dial 标为 opaque：无法判定是否存在混淆路径，该义务弃权
      } else {
        const type = eff(policy, 'keys.type');
        const allow = eff(policy, 'algorithms.allow');
        if (type !== 'public') {
          add(id, claim, 'sound', 'keys.type=secret：验证密钥是共享密钥，没有公钥可被当作 HMAC 密钥（休眠）');
        } else if (!allow.some((a) => isHmacAlg(a))) {
          add(id, claim, 'sound', `algorithms.allow=[${allow.join(', ')}] 不含 HMAC 算法：公钥当 HMAC 密钥的路径不存在（休眠）`);
        } else {
          add(id, claim, 'unsound', 'keys.binding=loose 且 keys.type=public 且 algorithms.allow 含 HS256：攻击者用公钥字节做 HMAC 密钥签 HS256 令牌，验证器接受（算法混淆）');
        }
      }
    }
  }

  // ── P-KEY-SOURCE → JW103：验证密钥只来自受信任配置 ────────────
  {
    const id = 'P-KEY-SOURCE';
    const claim = '验证密钥只来自受信任配置（keys.source=trusted）：不按令牌头的 jku / jwk / kid 取密钥';
    if (!blocked(id, claim, ['keys.source'])) {
      const source = eff(policy, 'keys.source');
      if (source === 'trusted') {
        add(id, claim, 'sound', 'keys.source=trusted：验证密钥只来自受信任配置，不读令牌头');
      } else if (blocked(id, claim, ['algorithms.allow'])) {
        // 允许表标为 opaque：无法判定是否存在需要验签的算法，该义务弃权
      } else {
        const allow = eff(policy, 'algorithms.allow');
        const nonNone = allow.filter((a) => a !== 'none');
        if (nonNone.length === 0) {
          add(id, claim, 'sound', `keys.source=${source} 但 algorithms.allow 不含任何需验签的算法（休眠：none 不需要密钥，空允许表不放行任何令牌）`);
        } else {
          add(id, claim, 'unsound', `keys.source=${source}：验证器按令牌头取密钥（${source === 'jku' ? 'jku 指向的远程 JWKS' : source === 'jwk' ? '令牌内嵌 jwk' : 'kid 解析成文件路径'}），攻击者用自备密钥签任意 ${nonNone[0]} 令牌即被接受`);
        }
      }
    }
  }

  // ── P-EXP-REQUIRED → JW104：exp 闸启用 ────────────────────────
  {
    const id = 'P-EXP-REQUIRED';
    const claim = '过期检查启用（claims.requireExp=true）：缺少 exp 或已过期的令牌一律拒绝';
    if (!blocked(id, claim, ['claims.requireExp'])) {
      if (eff(policy, 'claims.requireExp') === true) {
        add(id, claim, 'sound', 'claims.requireExp=true：缺少 exp 或 now > exp + 容差 的令牌一律拒绝');
      } else if (blocked(id, claim, ACCEPT_DIALS)) {
        // 决定「有没有令牌能过签名闸」的 dial 标为 opaque：该义务弃权
      } else if (!acceptingPathExists(policy)) {
        add(id, claim, 'sound', '没有任何令牌能通过算法闸与签名闸（休眠：exp 检查关不关都无关，验证器不放行任何令牌）');
      } else {
        add(id, claim, 'unsound', 'claims.requireExp=false：过期检查被跳过，exp 已过（甚至缺失）的令牌也被接受');
      }
    }
  }

  // ── P-LEEWAY-BOUND → JW105：过期容差不超过 300 秒 ─────────────
  {
    const id = 'P-LEEWAY-BOUND';
    const claim = `过期容差不超过 ${SAFE_LEEWAY_SEC} 秒（claims.leewaySec ≤ ${SAFE_LEEWAY_SEC}）：过期令牌不会在容差窗口内继续被接受`;
    if (!blocked(id, claim, ['claims.leewaySec'])) {
      const leeway = eff(policy, 'claims.leewaySec');
      if (leeway <= SAFE_LEEWAY_SEC) {
        add(id, claim, 'sound', `claims.leewaySec=${leeway} ≤ ${SAFE_LEEWAY_SEC}：过期容差在安全窗口内`);
      } else if (blocked(id, claim, ['claims.requireExp', ...ACCEPT_DIALS])) {
        // requireExp 标为 opaque：无法确定 exp 闸是否启用，容差缺口是否可达未知，该义务弃权
      } else if (!acceptingPathExists(policy)) {
        add(id, claim, 'sound', '没有任何令牌能通过算法闸与签名闸（休眠：容差再大也放不进令牌）');
      } else {
        add(id, claim, 'unsound', `claims.leewaySec=${leeway} > ${SAFE_LEEWAY_SEC}：exp 已过去最多 ${leeway} 秒的令牌仍被接受，过期令牌在容差窗口内可继续重放`);
      }
    }
  }

  // ── P-NBF-CHECKED → JW106：nbf 闸启用 ─────────────────────────
  {
    const id = 'P-NBF-CHECKED';
    const claim = '生效时间检查启用（claims.requireNbf=true）：nbf 晚于当前时间的令牌被拒绝';
    if (!blocked(id, claim, ['claims.requireNbf'])) {
      if (eff(policy, 'claims.requireNbf') === true) {
        add(id, claim, 'sound', 'claims.requireNbf=true：带 nbf 且 now < nbf − 容差 的令牌被拒绝');
      } else if (blocked(id, claim, ACCEPT_DIALS)) {
        // 相关 dial 标为 opaque：该义务弃权
      } else if (!acceptingPathExists(policy)) {
        add(id, claim, 'sound', '没有任何令牌能通过算法闸与签名闸（休眠：nbf 检查关不关都无关）');
      } else {
        add(id, claim, 'unsound', 'claims.requireNbf=false：生效时间检查被跳过，nbf 晚于当前时间的令牌也被接受');
      }
    }
  }

  // ── P-AUD-CHECKED → JW107：aud 闸启用 ─────────────────────────
  {
    const id = 'P-AUD-CHECKED';
    const claim = '受众检查启用（claims.requireAud=true）：aud 必须等于期望受众';
    if (!blocked(id, claim, ['claims.requireAud'])) {
      if (eff(policy, 'claims.requireAud') === true) {
        add(id, claim, 'sound', 'claims.requireAud=true：缺少 aud 或 aud 不包含期望受众的令牌被拒绝');
      } else if (blocked(id, claim, ACCEPT_DIALS)) {
        // 相关 dial 标为 opaque：该义务弃权
      } else if (!acceptingPathExists(policy)) {
        add(id, claim, 'sound', '没有任何令牌能通过算法闸与签名闸（休眠：aud 检查关不关都无关）');
      } else {
        add(id, claim, 'unsound', 'claims.requireAud=false：受众检查被跳过，aud 指向其他服务的令牌也被接受');
      }
    }
  }

  // ── P-ISS-CHECKED → JW108：iss 闸启用 ─────────────────────────
  {
    const id = 'P-ISS-CHECKED';
    const claim = '签发者检查启用（claims.requireIss=true）：iss 必须等于期望签发者';
    if (!blocked(id, claim, ['claims.requireIss'])) {
      if (eff(policy, 'claims.requireIss') === true) {
        add(id, claim, 'sound', 'claims.requireIss=true：缺少 iss 或 iss 不等于期望签发者的令牌被拒绝');
      } else if (blocked(id, claim, ACCEPT_DIALS)) {
        // 相关 dial 标为 opaque：该义务弃权
      } else if (!acceptingPathExists(policy)) {
        add(id, claim, 'sound', '没有任何令牌能通过算法闸与签名闸（休眠：iss 检查关不关都无关）');
      } else {
        add(id, claim, 'unsound', 'claims.requireIss=false：签发者检查被跳过，iss 来自其他签发者的令牌也被接受');
      }
    }
  }

  return {
    status: combineProofStatuses(obligations.map((o) => o.status)),
    obligations,
    opaqueDials: opaque,
  };
}
