# ARCHITECTURE — jwtverifyproof

`jwtverifyproof` 审的是一份 **JWT 验证策略**（JSON，schema `jwtverifyproof.policy.v1`）：
算法白名单是否混进 `none`、算法族与密钥类型是否绑定、密钥来源是否可信、四个声明闸（`exp` / `nbf` / `aud` / `iss`）是否启用、过期容差是否在安全窗口内。

输出三值结论：`sound`（0）/ `bypassable`（1）/ `unproven`（3）；策略或参数不合法退出码 2。
全部离线、零运行时依赖、Node.js ≥ 20.6（ESM）。

---

## 1. 被审对象：一份策略

9 个 dial，分 3 个 section：

| dial | 取值 | 默认 | 决定什么 |
|---|---|---|---|
| `algorithms.allow` | 算法数组（元素 ∈ `none` / `HS256` / `RS256` / `ES256`，不得重复）或 `"opaque"` | `["RS256"]` | 算法白名单；含 `none` 允许无签名令牌，含 `HS256` 才给算法混淆留路径 |
| `keys.type` | `public` / `secret` 或 `"opaque"` | `public` | 验证密钥是公钥还是共享密钥 |
| `keys.binding` | `enforced` / `loose` 或 `"opaque"` | `enforced` | `loose` 且 `type=public` 时 HS* 可用公钥字节做 HMAC 密钥（算法混淆） |
| `keys.source` | `trusted` / `jku` / `jwk` / `kid-path` 或 `"opaque"` | `trusted` | 密钥只来自受信任配置，还是按令牌头 `jku` / 内嵌 `jwk` / `kid` 解析 |
| `claims.requireExp` | 布尔或 `"opaque"` | `true` | 是否强制校验 `exp`（关闭后过期 / 缺失 `exp` 都放行） |
| `claims.requireNbf` | 布尔或 `"opaque"` | `true` | 是否强制校验 `nbf`（关闭后尚未生效的令牌也放行） |
| `claims.requireAud` | 布尔或 `"opaque"` | `true` | 是否强制校验 `aud` 包含期望受众 |
| `claims.requireIss` | 布尔或 `"opaque"` | `true` | 是否强制校验 `iss` 等于期望签发者 |
| `claims.leewaySec` | 整数 `[0, 86400]` 或 `"opaque"` | `0` | 过期 / 生效时间容差（秒）；超过 `SAFE_LEEWAY_SEC = 300` 视为过宽 |

任一 dial 都可写成字符串 `"opaque"` —— 表示该处行为不在模型内：求值器按默认（安全）值运行（不凭 opaque 造见证），
结构证明发 `OPAQUE-<dial>` 义务并让相关义务 `unproven`，审计出 `JW111`，结论 `unproven`（退出码 3）。

---

## 2. 依赖分层

| 层 | 模块 | 允许 import |
|---|---|---|
| L0 | version, errors, verdict, rules, token | （无内部依赖） |
| L1 | policy, engine | L0 |
| L2 | proof, witness | L0–L1 |
| L3 | audit | L0–L2 |
| L4 | report | L0 |
| L5 | cli | L0–L4 |
| L6 | index | L0–L5 |

- `proof.mjs` 与 `witness.mjs` 同处 L2 但**互不 import**：结构证明不 import 求值器（`engine.mjs`）与见证层，
  见证搜索不 import 结构证明。这条边界是「两层独立证据」的代码化，`scripts/check-rules-sync.mjs` 第 6 项
  会解析 `src/` 的实际 import 方向，与上表逐条核对（表比代码旧会直接红）。
- `scripts/mutate.mjs` 的受控实验 `S19` 故意让 `proof.mjs` import 同层的 `witness.mjs`、`S20` 让 `engine.mjs` 向上 import `proof.mjs`，
  确认门禁真的会报红；`S13`–`S18` 故意改坏本表（漏模块 / 多幽灵模块 / 收紧允许层号），确认表与代码的单向核对会抓到。
- `token.mjs` 在 L0：只做确定性紧凑令牌编码（头 / 声明固定键序 + base64url），不做密码学运算。

---

## 3. 数据流

```
policy.json
   │  cli.loadPolicy() → policy.validatePolicy()        L1 校验 + 归一 + 不修改输入
   ▼
policy（9 个 dial，固定字段顺序）
   ├──► proof.provePolicy(policy)       L2  只看 dial：8 条义务 + OPAQUE-* → { status, obligations, opaqueDials }
   └──► witness.collectWitnesses(policy) L2 8 个专用探针 → 构造令牌场景 → engine.verify() 真跑 → 受控归因
   ▼
audit.auditPolicy(policy)               L3  合成发现（同码见证覆盖基线）+ crossCheck 四条判据 → JW112 弃权
   ▼
{ policy, proof, witnesses, findings, opaqueDials, verdict }
   ▼
report.render(result, format)           L4  text / json / markdown；末行「退出码：N」
   ▼
cli.run(argv) → { stdout, exitCode }    L5  bin/jwtverifyproof.mjs 写 stdout 并设 process.exitCode
```

---

## 4. 求值器与令牌模型（token.mjs / engine.mjs）

### 4.1 令牌与场景模型

- 算法：`ALGORITHMS = ['none', 'HS256', 'RS256', 'ES256']`；HMAC 族 `HS256`；非对称族 `RS256` / `ES256`。
- 签名方式：`SIGNATURES = ['trusted', 'public-key-hmac', 'attacker', 'none']`。
- 场景：`{ name, now, expected: { audience, issuer }, token }`；`token = { alg, kid, jku, jwk, signature, claims }`，
  `kid` 缺省 `default`，`jku` 缺省 `null`，`jwk` 缺省 `false`；`claims.exp` / `nbf` 必须是整数，`aud` 是字符串或字符串数组，`iss` 是字符串。
- 紧凑令牌串：`canonicalHeader`（`alg` / `typ` 固定，`kid` 非默认才写，`jku` 非 `null` 才写，`jwk=true` 写占位内嵌公钥）+
  `canonicalClaims`（键序 `sub` / `iss` / `aud` / `nbf` / `exp`，其余键按字典序）+ 签名段 `base64url("sig:<signature>")`（`none` 为空串）。

### 4.2 七道闸（`verify(policy, scenario)`）

`verify` 按固定顺序求值：**alg → key → sig → exp → nbf → aud → iss**，`rejectedAt` 记录第一道拒绝的闸：

1. **alg 闸**：令牌 `alg` 是否在 `algorithms.allow` 内（精确匹配）。
2. **key 闸**：`unsigned`（`alg=none`）不需要密钥；否则按 `keys.source` 决定 `effective`：
   `jku` 且令牌带 `jku`、`jwk` 且令牌 `jwk=true`、`kid-path` 且 `kid≠default` → `effective='attacker'`（取到攻击者密钥），否则 `'trusted'`。
3. **sig 闸**：
   - `alg=none`：无签名直接通过；
   - `effective='attacker'`：仅 `signature='attacker'` 通过；
   - 受信任密钥 · HMAC 算法：`keys.type=secret` 时 `signature='trusted'` 通过；`keys.type=public` 时仅
     `keys.binding=loose` 且 `signature='public-key-hmac'` 通过（算法混淆，`confusion=true`），`enforced` 直接拒；
   - 受信任密钥 · 非对称算法：`keys.type=public` 且 `signature='trusted'` 通过。
4. **exp 闸**：`requireExp=true` 时必须带 `exp` 且 `now ≤ exp + leewaySec`（`expired` 且落在容差内时 `leewayApplied=true`）；
   `requireExp=false` 时整道闸跳过。
5. **nbf 闸**：`requireNbf=true` 且带 `nbf` 时必须 `now ≥ nbf − leewaySec`（缺失 `nbf` 不拒）；关闭时跳过。
6. **aud 闸**：`requireAud=true` 时必须带 `aud` 且等于期望受众或数组包含它；关闭时跳过。
7. **iss 闸**：`requireIss=true` 时必须 `iss === expected.issuer`；关闭时跳过。

放行 = 所有启用的闸依次通过（`accepted = rejectedAt === null`）。不读文件、不读时钟、不访问网络；opaque dial 按安全默认值运行。
`gates` 返回逐闸观测（`active` / `reached` / `passed` / 算法 / 签名方式 / 容差 / 声明值 / 期望值），报告与见证直接引用它们。

`DIAL_DEFAULTS` 与 `policy.DEFAULTS` 逐项相等，`engine.test.mjs` 断言两者一致（engine 不 import policy）。

---

## 5. 结构证明（proof.mjs，L2）

`provePolicy(policy)` 只读 dial，**不构造令牌、不 import engine / witness**。先为每个 opaque dial 发一条 `OPAQUE-<dial>`（unproven），
再按固定顺序推导 8 条义务（每条对应一个规则码）：

| 义务 | 规则码 | 判据（只看 dial） |
|---|---|---|
| `P-ALG-NONE` | `JW101` | `allow` 含 `none` → unsound；`allow=[]` 或全非 none → sound；`allow` opaque → unproven |
| `P-KEY-BINDING` | `JW102` | `binding=enforced` → sound；`loose` 时：`type=secret` 或白名单不含 HMAC → sound（休眠）；`type=public` 且含 HS256 → unsound；`type` / `allow` opaque → unproven |
| `P-KEY-SOURCE` | `JW103` | `source=trusted` → sound；非 trusted 时：白名单不含任何需验签算法（空或只有 none）→ sound（休眠）；否则 unsound；`allow` opaque → unproven |
| `P-EXP-REQUIRED` | `JW104` | `requireExp=true` → sound；`false` 时 `acceptingPathExists=false` → sound（休眠），否则 unsound |
| `P-LEEWAY-BOUND` | `JW105` | `leewaySec ≤ 300` → sound；`> 300` 时 `acceptingPathExists=false` → sound（休眠），否则 unsound（`requireExp=false` 是遮蔽，不是休眠） |
| `P-NBF-CHECKED` | `JW106` | `requireNbf=true` → sound；`false` 时无接受路径 → sound（休眠），否则 unsound |
| `P-AUD-CHECKED` | `JW107` | `requireAud=true` → sound；`false` 时无接受路径 → sound（休眠），否则 unsound |
| `P-ISS-CHECKED` | `JW108` | `requireIss=true` → sound；`false` 时无接受路径 → sound（休眠），否则 unsound |

`acceptingPathExists(policy)` 只看 dial：空允许表 → 否；含 `none` → 是；`source≠trusted` → 是；受信任公钥 → 有非对称算法或（`loose` 且有 HMAC 算法）；
受信任共享密钥 → 有 HMAC 算法。`status = combineProofStatuses(obligations.map(o => o.status))`：`unsound > unproven > sound`。
**休眠缺口判 sound 而不是 unsound**：否则见证层造不出反例，会被误报成两层矛盾（`JW112`）。

---

## 6. 见证搜索（witness.mjs，L2）

`collectWitnesses(policy)` 为 8 个规则码各配一个**专用探针**，构造具体 JWT 令牌场景，真的跑 `engine.verify`：

| 规则码 | 形态（`witnessKind`） | 构造的令牌场景 | 观测目标 |
|---|---|---|---|
| `JW101` | `alg-none-accepted` | `alg=none`、`signature=none` | `accepted && alg 闸通过 && 签名闸 unsigned` |
| `JW102` | `key-type-confusion` | `alg=HS256`、`signature=public-key-hmac` | `accepted && 签名闸 confusion` |
| `JW103` | `untrusted-key-source` | 按 `source` 带 `jku` / `jwk=true` / `kid=../attacker`，`signature=attacker` | `accepted && 密钥闸 effective=attacker` |
| `JW104` | `exp-unchecked` | `exp = now − (leeway + 1)` | `accepted && exp 闸未启用 && expired` |
| `JW105` | `exp-leeway-excessive` | `exp = now − 301` | `accepted && expired && (leewayApplied || exp 闸未启用)` |
| `JW106` | `nbf-unchecked` | `nbf = now + 3600`、`exp = now + 7200` | `accepted && nbf 闸未启用 && future` |
| `JW107` | `aud-unchecked` | `aud = https://other.example` | `accepted && aud 闸未启用 && aud ≠ 期望受众` |
| `JW108` | `iss-unchecked` | `iss = https://evil.example` | `accepted && iss 闸未启用 && iss ≠ 期望签发者` |

流程（每个探针）：

1. `relevant` 里任一 dial 为 opaque → 跳过（由证明层弃权）；自己的 `own` dial 不偏离默认值 → 跳过；
2. `breachFor(probe, policy)`：探针构造场景 → `verify` → 必须 `accepted && mechanism(res)` 为真；
3. `necessityOf(probe, policy)` 受控归因：
   - **controlled**：只把 `own` 改回默认值，越界消失；
   - **masked**：原策略上被别的偏离 dial 遮蔽（改回 `own` 仍越界）→ 用 `isolateDial` 把其它行为 dial 改回默认
     （保留场景前提 dial `ACCEPT_DIALS = algorithms.allow / keys.type / keys.binding / keys.source`），隔离后仍能独立复现，且再改回 `own` 后越界消失；
4. masked 见证在隔离后的策略上重新求值并产出最终场景与观测；否则用原策略；
5. 产出 `{ code, message, witness: { kind, rootDial, necessity, scenario, token, expected, compact, accepted, rejectedAt, gates, config } }`。

`KIND_OF_CODE` 的 8 条形态表由门禁②与规则表 `witnessKind` 双向核对。
`acceptingToken(policy)` 按 dial 选最省事的通过路径（不可信来源 → 攻击者密钥签非 none 算法；受信任公钥 → 非对称算法或 loose 下的 HS256；
受信任共享密钥 → HMAC；兜底 `none`），没有任何接受路径时返回 `null`。

---

## 7. 审计编排与交叉核对（audit.mjs，L3）

`auditPolicy(policy)` 依次调用 `provePolicy` 与 `collectWitnesses`，把每条见证变成一条发现
（`finding(code, rootDial ?? kind, message, witness)`），再 `crossCheck(proof, witnesses, findings)` 检四条矛盾判据：

1. 某条义务判 `unsound`，但对应规则码一条见证也没造出来 → `JW112`；
2. 有见证但 `proof.status === 'sound'` → `JW112`；
3. 带 `witnessKind` 的规则码发现缺少对应形态的见证 → `JW112`；
4. 某规则码有见证，但对应义务状态不是 `unsound` → `JW112`。

有矛盾 → `JW112`（`meta` / `unproven` / `witness: mutation`）；有 opaque dial → `JW111`（`meta` / `unproven`）。
发现按 `RULE_ORDER` 排序，结论 `verdictFromFindings`：`bypassable > unproven > sound`。

规则表（`rules.mjs`，L0）10 条：

| 规则码 | 层级 | 严重度 | 标题 | 是否说明「存在被接受的越界令牌」 | 证据 |
|---|---|---|---|---|---|
| `JW101` | alg | critical | alg-none-accepted | 是 | fixture · `alg-none-accepted` |
| `JW102` | key | critical | key-type-confusion | 是 | fixture · `key-type-confusion` |
| `JW103` | key | critical | untrusted-key-source | 是 | fixture · `untrusted-key-source` |
| `JW104` | claims | error | exp-unchecked | 是 | fixture · `exp-unchecked` |
| `JW105` | clock | error | exp-leeway-excessive | 是 | fixture · `exp-leeway-excessive` |
| `JW106` | claims | error | nbf-unchecked | 是 | fixture · `nbf-unchecked` |
| `JW107` | claims | error | aud-unchecked | 是 | fixture · `aud-unchecked` |
| `JW108` | claims | error | iss-unchecked | 是 | fixture · `iss-unchecked` |
| `JW111` | meta | unproven | opaque-dial | 否 | fixture |
| `JW112` | meta | unproven | proof-witness-contradiction | 否 | mutation |

---

## 8. 报告与 CLI（report.mjs / cli.mjs）

- `render(result, 'text' | 'json' | 'markdown', { verbose })`；`--quiet` 只折叠发现列表，输出 `结论：…` 与 `退出码：…` 两行（退出码行不折叠）。
- `renderText` 末行「退出码：N」由 `cli` 统一追加，`bin/jwtverifyproof.mjs` 写 stdout 并设 `process.exitCode`；
  用法 / 策略 / 场景错误写 stderr：`错误：<message>` + `退出码：2`，退出码 2。
- JSON 输出 schema 为 `jwtverifyproof.report.v1`；Markdown 输出含 `## 结构证明义务` / `## 发现` / `## 可复现令牌`。
- `rules` 子命令按层级打印规则码总表（text / json / markdown）；`explain <规则码>` 解释含义、层级、严重度与判据（大小写不敏感）。
- `cli.run(argv)` 返回 `{ stdout, exitCode }`，不直接 `process.exit`，便于测试。

---

## 9. 门禁（七道，`npm run gates`）

| # | 脚本 | 证明什么 |
|---|---|---|
| ① | `npm test` | 129 条用例（10 个文件）全绿 |
| ② | `npm run sync` | 10 条规则码在 rules / witness / audit / README 四处一致；`ARCHITECTURE.md` 分层表 ↔ 实际 import 方向；每条 `fixture` 规则码被合法夹具命中 |
| ③ | `npm run check:readme` | README 每个 `console` 块真跑逐字节一致 + 用例数三向对齐 + 项目树 sha256 前后一致 |
| ④ | `npm run mutate` | 300 条源码变异全部被「预期的那条用例」杀死 + 23 条对账脚本受控实验全部被抓（无存活 / 指错 / 漏检） |
| ⑤ | `npm run stress` | 157 条命令 × 3 轮逐字节一致 + 库级重跑 36 项一致 + 受控实验 5 项（比对器会红） |
| ⑥ | `npm run crosscheck` | 独立参考实现（不 import proof / witness / engine / token）对账：语义向量、1536 策略 × 19 场景求值网格、见证谓词与反向对照、策略网格不变量、受控实验 |
| ⑦ | `npm run demo` | 29 份合法夹具的结论 / 退出码 / 规则码逐项符合预期 |
