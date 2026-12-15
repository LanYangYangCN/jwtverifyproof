// 演示：一条命令看完 jwtverifyproof 能回答的二十九个问题。node examples/demo.mjs
//   1. minimal.json                        —— 默认严格口径（RS256 · 公钥 · 绑定 · 受信任密钥 · 四闸全开 · 容差 0）→ sound
//   2. sound-strict.json                   —— 显式写全的严格口径 → sound
//   3. sound-empty-allow.json              —— allow=[]：空允许表，任何令牌都在算法闸被拒绝（休眠）→ sound
//   4. sound-empty-allow-jku.json          —— allow=[] 且 source=jku：没有需验签的算法可被攻击者密钥签（休眠）→ sound
//   5. sound-hs256-secret.json             —— HS256 + 共享密钥 + 绑定：HMAC 用共享密钥验签，公钥不会被当 HMAC 密钥 → sound
//   6. sound-mixed-allow-enforced.json     —— 白名单含 HS256 但 binding=enforced：混淆路径被封死 → sound
//   7. sound-leeway-within.json            —— leewaySec=300：恰在安全上限上 → sound
//   8. sound-no-accepting-path.json        —— HS256 + 公钥 + enforced：没有任何令牌能过签名闸，声明闸休眠 → sound
//   9. sound-claims-dormant.json           —— allow=[] 且四闸全关 + 容差 86400：没有任何令牌被放行（休眠）→ sound
//  10. jw101-alg-none.json                 —— allow=["none"]：alg=none 的无签名令牌被接受 → bypassable（JW101）
//  11. jw101-alg-none-mixed.json           —— allow=["RS256","none"]：无签名令牌混在白名单里 → bypassable（JW101）
//  12. jw101-none-only-jku.json            —— allow=["none"] 且 source=jku：none 不需要密钥，JW103 休眠 → bypassable（JW101）
//  13. jw102-key-type-confusion.json       —— HS256 + 公钥 + loose：公钥字节被当成 HMAC 密钥 → bypassable（JW102）
//  14. jw102-mixed-algs.json               —— RS256+HS256 + 公钥 + loose：混淆路径 → bypassable（JW102）
//  15. jw103-jku.json                      —— source=jku：验证器按令牌头的 jku 取攻击者 JWKS → bypassable（JW103）
//  16. jw103-jwk.json                      —— source=jwk：验证器信任令牌内嵌的 jwk → bypassable（JW103）
//  17. jw103-kid-path.json                 —— source=kid-path：kid 解析成文件路径（穿越）→ bypassable（JW103）
//  18. jw104-exp-unchecked.json            —— requireExp=false：过期令牌被接受 → bypassable（JW104）
//  19. jw105-leeway.json                   —— leewaySec=301：过期 301 秒的令牌仍在容差内被接受 → bypassable（JW105）
//  20. jw105-leeway-max.json               —— leewaySec=86400：容差一整天 → bypassable（JW105）
//  21. jw106-nbf-unchecked.json            —— requireNbf=false：尚未生效的令牌被接受 → bypassable（JW106）
//  22. jw107-aud-unchecked.json            —— requireAud=false：别处签发给其他服务的令牌被接受 → bypassable（JW107）
//  23. jw108-iss-unchecked.json            —— requireIss=false：攻击者自建签发者的令牌被接受 → bypassable（JW108）
//  24. masked-exp-leeway.json              —— requireExp=false 遮蔽容差超限；隔离后独立复现 → bypassable（JW104 + JW105）
//  25. multi-unsafe.json                   —— 八处偏离叠加（JW105 被 requireExp=false 遮蔽）→ bypassable（JW101..JW108）
//  26. jw111-opaque-dial.json              —— requireAud=opaque → unproven（JW111）
//  27. jw111-opaque-multi.json             —— source 与 leewaySec 为 opaque → unproven（JW111）
//  28. jw111-opaque-allow.json             —— allow=opaque 让 P-ALG-NONE 无法证明 → unproven（JW111）
//  29. unsafe-plus-opaque.json             —— bypassable 与 opaque 并存：已证实的违规优先 → bypassable（JW105 + JW111）
//
// 每个场景都断言「结论 + 退出码 + 规则码数组」，对不上就以退出码 1 结束 —— 演示本身也是一次端到端校验。

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditPolicy, validatePolicy, render, exitCodeForVerdict, EXIT_CODES } from '../src/index.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const FIX = (name) => JSON.parse(readFileSync(join(HERE, 'fixtures', name), 'utf8'));

const SCENARIOS = [
  { file: 'minimal.json', verdict: 'sound', exit: EXIT_CODES.SOUND, codes: [], note: '默认严格口径（RS256 · 公钥 · 绑定 · 受信任密钥 · 四闸全开 · 容差 0）' },
  { file: 'sound-strict.json', verdict: 'sound', exit: EXIT_CODES.SOUND, codes: [], note: '显式写全的严格口径' },
  { file: 'sound-empty-allow.json', verdict: 'sound', exit: EXIT_CODES.SOUND, codes: [], note: 'allow=[]：空允许表（休眠）' },
  { file: 'sound-empty-allow-jku.json', verdict: 'sound', exit: EXIT_CODES.SOUND, codes: [], note: 'allow=[] 且 source=jku：没有需验签的算法（休眠）' },
  { file: 'sound-hs256-secret.json', verdict: 'sound', exit: EXIT_CODES.SOUND, codes: [], note: 'HS256 + 共享密钥 + 绑定' },
  { file: 'sound-mixed-allow-enforced.json', verdict: 'sound', exit: EXIT_CODES.SOUND, codes: [], note: '白名单含 HS256 但 binding=enforced' },
  { file: 'sound-leeway-within.json', verdict: 'sound', exit: EXIT_CODES.SOUND, codes: [], note: 'leewaySec=300：恰在安全上限上' },
  { file: 'sound-no-accepting-path.json', verdict: 'sound', exit: EXIT_CODES.SOUND, codes: [], note: 'HS256 + 公钥 + enforced：没有任何令牌能过签名闸（休眠）' },
  { file: 'sound-claims-dormant.json', verdict: 'sound', exit: EXIT_CODES.SOUND, codes: [], note: 'allow=[] 且四闸全关 + 容差 86400：没有任何令牌被放行（休眠）' },
  { file: 'jw101-alg-none.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['JW101'], note: 'allow=["none"]：无签名令牌被接受' },
  { file: 'jw101-alg-none-mixed.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['JW101'], note: 'allow=["RS256","none"]：无签名令牌混在白名单里' },
  { file: 'jw101-none-only-jku.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['JW101'], note: 'allow=["none"] 且 source=jku：JW103 休眠' },
  { file: 'jw102-key-type-confusion.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['JW102'], note: 'HS256 + 公钥 + loose：公钥字节被当成 HMAC 密钥' },
  { file: 'jw102-mixed-algs.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['JW102'], note: 'RS256+HS256 + 公钥 + loose：混淆路径' },
  { file: 'jw103-jku.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['JW103'], note: 'source=jku：按令牌头 jku 取攻击者 JWKS' },
  { file: 'jw103-jwk.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['JW103'], note: 'source=jwk：信任令牌内嵌 jwk' },
  { file: 'jw103-kid-path.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['JW103'], note: 'source=kid-path：kid 解析成文件路径（穿越）' },
  { file: 'jw104-exp-unchecked.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['JW104'], note: 'requireExp=false：过期令牌被接受' },
  { file: 'jw105-leeway.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['JW105'], note: 'leewaySec=301：过期 301 秒的令牌仍在容差内被接受' },
  { file: 'jw105-leeway-max.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['JW105'], note: 'leewaySec=86400：容差一整天' },
  { file: 'jw106-nbf-unchecked.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['JW106'], note: 'requireNbf=false：尚未生效的令牌被接受' },
  { file: 'jw107-aud-unchecked.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['JW107'], note: 'requireAud=false：其他受众的令牌被接受' },
  { file: 'jw108-iss-unchecked.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['JW108'], note: 'requireIss=false：其他签发者的令牌被接受' },
  { file: 'masked-exp-leeway.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['JW104', 'JW105'], note: 'requireExp=false 遮蔽容差超限；隔离后独立复现' },
  { file: 'multi-unsafe.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['JW101', 'JW102', 'JW103', 'JW104', 'JW105', 'JW106', 'JW107', 'JW108'], note: '八处偏离叠加（JW105 被 requireExp=false 遮蔽）' },
  { file: 'jw111-opaque-dial.json', verdict: 'unproven', exit: EXIT_CODES.UNPROVEN, codes: ['JW111'], note: 'requireAud=opaque：弃权' },
  { file: 'jw111-opaque-multi.json', verdict: 'unproven', exit: EXIT_CODES.UNPROVEN, codes: ['JW111'], note: 'source 与 leewaySec 为 opaque：多处弃权' },
  { file: 'jw111-opaque-allow.json', verdict: 'unproven', exit: EXIT_CODES.UNPROVEN, codes: ['JW111'], note: 'allow=opaque 让 P-ALG-NONE 无法证明' },
  { file: 'unsafe-plus-opaque.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['JW105', 'JW111'], note: 'bypassable 与 opaque 并存：已证实的违规优先' },
];

const out = [];
const rows = [];
let failures = 0;

for (const sc of SCENARIOS) {
  const result = auditPolicy(validatePolicy(FIX(sc.file)));
  const code = exitCodeForVerdict(result.verdict);
  const codes = result.findings.map((f) => f.code);
  const ok = result.verdict === sc.verdict && code === sc.exit && JSON.stringify(codes) === JSON.stringify(sc.codes);
  if (!ok) failures += 1;
  rows.push({ file: sc.file, verdict: result.verdict, exit: code, codes, expectVerdict: sc.verdict, expectExit: sc.exit, expectCodes: sc.codes, ok, note: sc.note });
  out.push(render(result, 'text'));
}

const lines = [];
lines.push('jwtverifyproof 演示：二十九份 JWT 验证策略，三种结论（全部离线，零网络）');
lines.push('');
lines.push(out.join('\n\n'));
lines.push('');
lines.push('── 场景小结 ──────────────────────────────────────────');
for (const r of rows) {
  const mark = r.ok ? '✔' : '✘';
  const expect = r.ok ? '' : `（期望 ${r.expectVerdict} / 退出码 ${r.expectExit} / 规则码 ${r.expectCodes.join('+') || '无'}）`;
  lines.push(`  ${mark} ${r.file.padEnd(38)} ${r.verdict.padEnd(10)} 退出码 ${r.exit}  ${r.note}${expect}`);
}
lines.push(failures === 0 ? `${SCENARIOS.length} 个场景全过` : `${failures} 个场景不符（共 ${SCENARIOS.length} 个）`);
lines.push(`退出码 ${failures === 0 ? 0 : 1}`);

process.stdout.write(`${lines.join('\n')}\n`);
process.exitCode = failures === 0 ? 0 : 1;
