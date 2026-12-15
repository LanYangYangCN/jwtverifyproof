# jwtverifyproof

> 审一份「JWT 验证策略」：算法白名单、算法族与密钥类型绑定、密钥来源、exp / nbf / aud / iss 四个声明闸、过期容差——
> 有没有一条具体令牌被验证器接受、却越过了它声称把守的那道闸？
> 结构证明 × 令牌见证，两层独立证据；结论三值 `sound` / `bypassable` / `unproven`。零运行时依赖，全离线。

```console
$ node bin/jwtverifyproof.mjs audit examples/fixtures/sound-strict.json
策略：sound-strict
结论：✔ sound（结构证明 sound｜见证 0 条｜发现 0 条）

未发现任何会改变结论的发现。
结构证明的每条义务都成立，见证搜索也未构造出「被验证器接受、却越过算法 / 密钥 / 声明闸」的令牌。
退出码：0
```

## 1. 它解决什么问题

**痛点**：JWT 验证的配置从来不是一个 `verify(token, secret)` 就完了，而是一组互相掩护的 dial：

- **算法层**：`algorithms.allow` 里混进 `none`，无签名令牌直接过闸；白名单过宽（比如 `HS256` + `RS256` 都允许）给算法混淆留门。
- **密钥层**：`keys.type`（公钥 / 共享密钥）、`keys.binding`（算法族与密钥类型是否绑定）、`keys.source`（密钥只来自受信任配置，还是按令牌头的
  `jku` / `jwk` / `kid` 去取）三者任意一个退化，攻击者就能用自备密钥或公钥字节伪造令牌。
- **声明层**：`requireExp` / `requireNbf` / `requireAud` / `requireIss` 任一被关掉，过期令牌、尚未生效的令牌、别处签发的令牌就被放进来。
- **时钟层**：`leewaySec` 写宽了（超过 5 分钟安全上限），过期令牌在容差窗口里继续可重放。

现实里出问题的往往不是某一处代码，而是**策略组合**：白名单、密钥配置、四个声明闸、容差阈值散落在中间件配置、框架默认值、
环境变量里——**任何一处退化，验证器就被绕过，而平时一切全绿**，只有被构造出那一条令牌时才暴露。
更麻烦的是「被遮蔽的缺口」：`requireExp=false` 会掩盖 `leewaySec=700` 的超限（改回 `requireExp` 之后容差缺口才独立暴露），
一笔带过会归因到错的 dial。

已有的工具分三类：一类是**运行时验证库**（`jsonwebtoken`、`jose`、各类 JWT 中间件），在请求路径上**执行**验签；
一类是**扫描器 / 靶场工具**，对着站点或令牌样本找算法混淆（`alg=none`、公钥当 HMAC 密钥）；
还有一类是**最佳实践清单 / 配置文档**，只回答「有没有某个坏味道」。
**没有人把验证策略当成一份可审的声明，回答「这份策略声明本身是否健全、缺哪条义务、改哪个 dial 见证就消失」。**

**jwtverifyproof 的做法**：把策略写成一份可读的 JSON（9 个 dial），然后：

1. **结构证明**（`proof.mjs`）只看 dial 之间的结构性关系，推导 8 条义务（`P-ALG-NONE` … `P-ISS-CHECKED`），不构造任何令牌、不 import 求值器；
2. **见证搜索**（`witness.mjs`）用 8 个专用探针构造**具体 JWT 令牌呈现场景**，真的跑确定性求值器（`engine.mjs`），
   只在「验证器接受 && 令牌越过对应闸」时才出见证，并做受控归因（只把根因 dial 改回默认值，见证必须消失；
   被别的 dial 遮蔽时先隔离再归因）；
3. **交叉核对**（`audit.mjs`）要求两层证据同向，否则发 `JW112` 弃权；任何 dial 写成 `opaque` 就发 `JW111` 弃权——**不把「不知道」当成「没问题」**。

**与同类的差异**：

| 同类 | 它做什么 | jwtverifyproof 的差异 |
|---|---|---|
| `jsonwebtoken` / `jose` / JWT 验证中间件 | 在**运行时执行**验签与声明校验 | 不实现运行时，审**验证策略声明本身**：不需要真实服务，就能回答「这套配置健全吗、缺哪一条」 |
| 算法混淆扫描器（如 `JWTLens`） | 对着令牌样本或线上令牌判断「是否用了 none / 算法混淆」 | jwtverifyproof 按 9 个 dial 的结构关系**构造**具体令牌场景并给出可复现的 `scenario`（头 / 声明 / 签名方式 / `now`）；把 `scenario` 喂给任何验证器即可复验 |
| OWASP / 最佳实践文档 | 汇总建议与攻击手法 | jwtverifyproof 把绕过归因到策略 dial：结论由**结构证明 + 真跑求值器的令牌见证**两层独立证据支撑，并给出受控归因（改哪个 dial 见证消失） |
| 通用静态分析 / 配置审计工具 | 读源码或配置文件找坏味道 | jwtverifyproof 不读源码，读一份 9 dial 的声明式策略；门禁⑥用**独立重写的参考求值器**逐格对账，避免「测试和实现犯同一个误解」 |
| `signatureproof` / `sigproof`（同作者） | 审 Webhook 签名验证策略（原始请求体、时间戳、重放窗口） | jwtverifyproof 审 JWT 特有的**算法白名单 + 密钥绑定 / 来源 + 四个声明闸 + 过期容差**，不建模密码学强度本身 |

## 2. 安装与运行

要求 Node.js ≥ 20.6（ESM），**零运行时依赖，无需 `npm install`**。

```bash
# 直接运行（仓库内）
node bin/jwtverifyproof.mjs audit <policy.json> [--format text|json|markdown] [--verbose] [--quiet]
node bin/jwtverifyproof.mjs explain <规则码>          # 解释某条规则码的含义与判据
node bin/jwtverifyproof.mjs rules [--format text|json|markdown]
node bin/jwtverifyproof.mjs --version | --help

# 或全局安装（提供 jwtverifyproof 命令）
npm install -g .
```

**退出码**（CI 门禁直接用）：

| 退出码 | 结论 | 含义 |
|---|---|---|
| 0 | `sound` | 未发现可复现的「被验证器接受、却越过算法 / 密钥 / 声明闸」的令牌 |
| 1 | `bypassable` | 至少一条具体令牌被验证器接受，但它越过了策略声称把守的某道闸 |
| 3 | `unproven` | 存在 opaque dial 或两层证据矛盾（**不冒充 sound**） |
| 2 | 用法错误 | 参数 / 策略结构 / 令牌场景不合法（绝不静默回落） |

**作为库使用**：

```js
import { auditPolicy, validatePolicy, render } from 'jwtverifyproof';
// 或按子路径导入：'jwtverifyproof/policy'、'jwtverifyproof/engine'、'jwtverifyproof/audit'、'jwtverifyproof/rules'
const result = auditPolicy(validatePolicy(rawPolicy));
console.log(render(result, 'text'));
```

### 2.1 看一条可复现的绕过（`bypassable`，退出码 1）

`examples/fixtures/jw101-alg-none.json`：`algorithms.allow=["none"]`，无签名令牌即可通过算法闸与签名闸。

```console
$ node bin/jwtverifyproof.mjs audit examples/fixtures/jw101-alg-none.json
策略：jw101-alg-none
结论：✘ bypassable（结构证明 unsound｜见证 1 条｜发现 1 条）

── 会改变结论的发现（1）──────────────────────────────
  [严重] JW101 alg-none-accepted（算法层）
      令牌 alg=none 不带任何签名，被验证器接受（算法闸允许 [none]）：algorithms.allow 含 none，无签名令牌无需密钥即通过签名闸
      场景：alg-none-unsigned｜now=1700000000｜alg=none · signature=none · kid=default · jku=- · jwk=否
      声明：claims={"sub":"user-42","iss":"https://issuer.example","aud":"https://api.example.com","exp":1700000600}｜期望 aud=https://api.example.com · iss=https://issuer.example
      观测：算法闸 ✔（alg=none · 允许 [none]） → 签名闸 ✔（alg=none 无签名） → exp 闸 ✔（exp=1700000600 · now=1700000000 · 容差=0s） → nbf 闸 ✔（nbf=缺失 · now=1700000000 · 容差=0s） → aud 闸 ✔（aud="https://api.example.com" · 期望=https://api.example.com） → iss 闸 ✔（iss="https://issuer.example" · 期望=https://issuer.example）｜结果：接受
      令牌串：eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ1c2VyLTQyIiwiaXNzIjoiaHR0cHM6Ly9pc3N1ZXIuZXhhbXB…
      归因：只把该 dial 改回默认值，该见证消失（受控）

退出码：1
```

### 2.2 被遮蔽的缺口也要归因（`masked-exp-leeway`）

`claims.requireExp=false` 关掉了过期闸，同时 `claims.leewaySec=700` 超限。`JW105` 在原策略上被 `JW104` 遮蔽（把 `leewaySec` 改回
`0` 仍会越界），jwtverifyproof 会隔离其它行为 dial（保留场景前提 dial）后独立复现，并在输出里明确写出归因方式：

```console
$ node bin/jwtverifyproof.mjs audit examples/fixtures/masked-exp-leeway.json
策略：masked-exp-leeway
结论：✘ bypassable（结构证明 unsound｜见证 2 条｜发现 2 条）

── 会改变结论的发现（2）──────────────────────────────
  [错误] JW104 exp-unchecked（声明层）
      令牌 exp=1699999299 已过期且超出容差（now=1700000000 · leewaySec=700），仍被验证器接受：claims.requireExp=false 跳过了 exp 闸
      场景：expired-701s-ago｜now=1700000000｜alg=RS256 · signature=trusted · kid=default · jku=- · jwk=否
      声明：claims={"sub":"user-42","iss":"https://issuer.example","aud":"https://api.example.com","exp":1699999299}｜期望 aud=https://api.example.com · iss=https://issuer.example
      观测：算法闸 ✔（alg=RS256 · 允许 [RS256]） → 密钥闸（source=trusted → 受信任公钥） → 签名闸 ✔（RS256 · 公钥 · signature=trusted） → exp 闸 未启用（requireExp=false） → nbf 闸 ✔（nbf=缺失 · now=1700000000 · 容差=700s） → aud 闸 ✔（aud="https://api.example.com" · 期望=https://api.example.com） → iss 闸 ✔（iss="https://issuer.example" · 期望=https://issuer.example）｜结果：接受
      令牌串：eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTQyIiwiaXNzIjoiaHR0cHM6Ly9pc3N1ZXIuZXhhbX…
      归因：只把该 dial 改回默认值，该见证消失（受控）
  [错误] JW105 exp-leeway-excessive（时钟层）
      令牌 exp=1699999699 已过期 301 秒（now=1700000000），仍被验证器接受：claims.leewaySec=700 让过期令牌在 exp + 容差 的窗口内继续放行
      场景：expired-301s-ago-within-leeway｜now=1700000000｜alg=RS256 · signature=trusted · kid=default · jku=- · jwk=否
      声明：claims={"sub":"user-42","iss":"https://issuer.example","aud":"https://api.example.com","exp":1699999699}｜期望 aud=https://api.example.com · iss=https://issuer.example
      观测：算法闸 ✔（alg=RS256 · 允许 [RS256]） → 密钥闸（source=trusted → 受信任公钥） → 签名闸 ✔（RS256 · 公钥 · signature=trusted） → exp 闸 ✔（exp=1699999699 · now=1700000000 · 容差=700s · 已过期 · 容差放行） → nbf 闸 ✔（nbf=缺失 · now=1700000000 · 容差=700s） → aud 闸 ✔（aud="https://api.example.com" · 期望=https://api.example.com） → iss 闸 ✔（iss="https://issuer.example" · 期望=https://issuer.example）｜结果：接受
      令牌串：eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTQyIiwiaXNzIjoiaHR0cHM6Ly9pc3N1ZXIuZXhhbX…
      归因：原策略上被其他 dial 遮蔽；隔离该 dial 后独立复现

退出码：1
```

### 2.3 不知道就说不知道（`unproven`，退出码 3）

`examples/fixtures/jw111-opaque-dial.json`：`claims.requireAud` 写成 `"opaque"` —— 该处行为不在模型内，结论弃权。

```console
$ node bin/jwtverifyproof.mjs audit examples/fixtures/jw111-opaque-dial.json
策略：jw111-opaque-dial
结论：？ unproven（结构证明 unproven｜见证 0 条｜发现 1 条）

── 模型外行为与弃权（1）────────────────────────────
  [未决] JW111 opaque-dial（元层）
      策略声明了模型外行为：claims.requireAud

  声明为 opaque 的 dial：claims.requireAud
  这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「不知道」当成「没问题」。

退出码：3
```

### 2.4 给 CI 用的两行输出（`--quiet`）

`--quiet` 只折叠发现列表，不折叠退出码行：

```console
$ node bin/jwtverifyproof.mjs audit examples/fixtures/jw101-alg-none.json --quiet
结论：bypassable
退出码：1
```

### 2.5 解释一条规则码

运行 `node bin/jwtverifyproof.mjs explain JW105` 输出：

```text
JW105 — exp-leeway-excessive

层级：clock
严重度：error
是否说明「存在被接受的越界令牌」：是

含义：
  过期容差超过安全上限（claims.leewaySec > 300）：exp 已过去最多 leewaySec 秒的令牌仍被接受，过期令牌在容差窗口内可继续重放

判据：
  必须构造出 exp-leeway-excessive 形态的见证（一条具体 JWT 令牌呈现场景真跑求值器，观测到「验证器接受且令牌越过对应闸」），且「只把根因 dial 改回默认值」后该见证消失（受控实验归因）。
```

### 2.6 策略不合法绝不静默回落（退出码 2）

```console
$ node bin/jwtverifyproof.mjs audit examples/fixtures/invalid-schema.json
错误：schema 必须是 "jwtverifyproof.policy.v1"（收到 "jwtproof.policy.v1"）
退出码：2
```

## 3. 策略 schema（`jwtverifyproof.policy.v1`）

```json
{
  "schema": "jwtverifyproof.policy.v1",
  "name": "sound-strict",
  "algorithms": { "allow": ["RS256"] },
  "keys": { "type": "public", "binding": "enforced", "source": "trusted" },
  "claims": {
    "requireExp": true,
    "requireNbf": true,
    "requireAud": true,
    "requireIss": true,
    "leewaySec": 0
  }
}
```

9 个 dial（缺省按默认值归一；不认识的字段、越界整数、非法类型、重复算法一律 `PolicyError`）：

| dial | 取值 | 默认 | 决定什么 |
|---|---|---|---|
| `algorithms.allow` | 算法名数组或 `"opaque"`（元素 ∈ `none` / `HS256` / `RS256` / `ES256`，不得重复） | `["RS256"]` | 算法白名单；含 `none` 即允许无签名令牌，含 `HS256` 才可能算法混淆 |
| `keys.type` | `public` / `secret` 或 `"opaque"` | `public` | 验证密钥是公钥还是共享密钥（`public` 才能验 RS/ES，`secret` 才能验 HS） |
| `keys.binding` | `enforced` / `loose` 或 `"opaque"` | `enforced` | `loose` 且 `type=public` 时允许 HS* 用公钥字节做 HMAC 密钥（算法混淆） |
| `keys.source` | `trusted` / `jku` / `jwk` / `kid-path` 或 `"opaque"` | `trusted` | 密钥只来自受信任配置，还是按令牌头 `jku` / 内嵌 `jwk` / `kid` 解析 |
| `claims.requireExp` | 布尔或 `"opaque"` | `true` | 是否强制校验 `exp`（关掉后过期 / 缺失 `exp` 都放行） |
| `claims.requireNbf` | 布尔或 `"opaque"` | `true` | 是否强制校验 `nbf`（关掉后尚未生效的令牌也放行） |
| `claims.requireAud` | 布尔或 `"opaque"` | `true` | 是否强制校验 `aud` 包含期望受众 |
| `claims.requireIss` | 布尔或 `"opaque"` | `true` | 是否强制校验 `iss` 等于期望签发者 |
| `claims.leewaySec` | 整数 `[0, 86400]` 或 `"opaque"` | `0` | 过期 / 生效时间容差（秒）；超过 `300` 视为过宽 |

任一 dial 都可以写成字符串 `"opaque"`：求值器按默认（安全）值运行、不凭 opaque 造见证，结构证明发 `OPAQUE-<dial>` 义务，
审计出 `JW111`，结论 `unproven`（退出码 3）。

## 4. 规则码总表

| 规则码 | 层级 | 严重度 | 标题 | 说明 |
|---|---|---|---|---|
| `JW101` | alg | critical | alg-none-accepted | 算法白名单包含 `none`（`algorithms.allow` 含 `none`）：`alg=none` 的无签名令牌无需任何密钥即通过签名闸，验证器接受攻击者伪造的任意声明 |
| `JW102` | key | critical | key-type-confusion | 算法族与密钥类型未绑定（`keys.binding=loose` 且 `keys.type=public` 且白名单含 `HS256`）：攻击者用公钥字节做 HMAC 密钥伪造 `HS256` 令牌，验证器接受 |
| `JW103` | key | critical | untrusted-key-source | 验证密钥取自令牌头（`keys.source=jku` / `jwk` / `kid-path`）：攻击者用自备密钥签名任意被允许的算法，验证器按令牌头取到攻击者的密钥并接受 |
| `JW104` | claims | error | exp-unchecked | 过期检查被关闭（`claims.requireExp=false`）：`exp` 已过（甚至缺失）的令牌仍被接受，过期令牌可无限重放 |
| `JW105` | clock | error | exp-leeway-excessive | 过期容差超过安全上限（`claims.leewaySec > 300`）：`exp` 已过去最多 `leewaySec` 秒的令牌仍被接受，过期令牌在容差窗口内可继续重放 |
| `JW106` | claims | error | nbf-unchecked | 生效时间检查被关闭（`claims.requireNbf=false`）：`nbf` 晚于当前时间的令牌仍被接受，尚未生效的令牌可提前使用 |
| `JW107` | claims | error | aud-unchecked | 受众检查被关闭（`claims.requireAud=false`）：`aud` 不是本服务的令牌仍被接受，别处签发给其他服务的令牌可跨服务重放 |
| `JW108` | claims | error | iss-unchecked | 签发者检查被关闭（`claims.requireIss=false`）：`iss` 不是受信任签发者的令牌仍被接受，攻击者自建签发者的令牌可混入 |
| `JW111` | meta | unproven | opaque-dial | 某个 dial 被声明为 `opaque`：该处行为不在模型内，相关义务无法证明，结论弃权 |
| `JW112` | meta | unproven | proof-witness-contradiction | 结构证明与见证搜索互相矛盾（证明判定 unsound 但造不出见证 / 见证复现了违规但证明判定 sound / 见证缺少对应形态 / 见证对应义务不是 unsound） |

`JW101`–`JW108` 都是「说明存在被接受的越界令牌」的缺陷（`breach=true`），由 `fixture` 见证触发；
`JW111` / `JW112` 是元层弃权（`breach=false`），分别由 `fixture` 与 `mutation` 触发。
**没有见证就不出对应缺陷发现**；两层证据矛盾只会变成 `JW112` 弃权，绝不会冒充 `sound`。

## 5. 两层证据如何工作

- **结构证明**（`proof.mjs`）：只读 9 个 dial，推 8 条义务：`P-ALG-NONE`、`P-KEY-BINDING`、`P-KEY-SOURCE`、`P-EXP-REQUIRED`、
  `P-LEEWAY-BOUND`、`P-NBF-CHECKED`、`P-AUD-CHECKED`、`P-ISS-CHECKED`。休眠缺口判 `sound`（例如 `allow=[]` 空允许表、
  `keys.type=secret` 没有公钥可当 HMAC 密钥、白名单不含 HMAC 算法、`source≠trusted` 但不需要验签、`acceptingPathExists=false` 时四个声明闸的缺口不可达）。
- **见证搜索**（`witness.mjs`）：8 个专用探针构造令牌场景并真跑 `engine.verify`：
  `alg=none` 无签名令牌（`JW101`）、`HS256` + `public-key-hmac`（`JW102`）、按 `jku` / `jwk` / `kid-path` 准备攻击者密钥（`JW103`）、
  `exp = now − (容差 + 1)`（`JW104`）、`exp = now − 301`（`JW105`）、`nbf = now + 3600`（`JW106`）、其他受众（`JW107`）、其他签发者（`JW108`）。
  受控归因分两级：**controlled**（只把根因 dial 改回默认值，越界消失）与 **masked**（原策略上被别的 dial 遮蔽 → 隔离后独立复现 → 再改回根因 dial 后越界消失）。
- **交叉核对**（`audit.mjs`）：证明说 `unsound` 但造不出见证 / 有见证但证明说 `sound` / 见证缺少对应形态 / 见证对应义务不是 `unsound`，任一条成立即发 `JW112`。

## 6. 门禁与测试

`npm run gates` 依次跑七道门禁（全部离线、零依赖）：

| # | 命令 | 证明什么 |
|---|---|---|
| ① | `npm test` | **129 个用例**（10 个文件）全绿 |
| ② | `npm run sync` | 10 条规则码在 rules / witness / audit / README 四处一致；13 个模块的依赖分层与 `ARCHITECTURE.md` 一致；9 条需夹具触发的规则码被 29 份合法夹具全部命中 |
| ③ | `npm run check:readme` | README 6 段 `console` 块真跑逐字节一致 + 用例数三向对齐（129 = 129 = 文档）+ 项目树 sha256 前后一致 |
| ④ | `npm run mutate` | 300 条源码变异全部被「预期的那条用例」杀死 + 23 条对账脚本受控实验全部被抓（无存活 / 指错 / 漏检） |
| ⑤ | `npm run stress` | 157 条命令 × 3 轮逐字节一致（比对 314 次）+ 库级重跑 36 项一致 + 受控实验 5 项（比对器会红、换 cwd / TMPDIR 输出不变） |
| ⑥ | `npm run crosscheck` | 独立参考实现（不 import proof / witness / engine / token）对账：语义向量 31 条、1536 策略 × 19 场景 = 29184 格求值网格、29 份合法夹具 / 25 条见证（机制谓词 25/25 + 反向对照 25/25；controlled 23 · masked 2）、发现集合与结构证明义务 29 份重算、1536 份策略无 `JW112`、受控实验 8 项 |
| ⑦ | `npm run demo` | 29 份合法夹具的结论 / 退出码 / 规则码逐项符合预期 |

夹具位于 `examples/fixtures/`：29 份合法策略（覆盖 sound / bypassable / unproven / masked 归因 / 休眠缺口）+ 23 份非法策略（schema / 字段 / 类型 / 范围 / opaque 拼写 / 坏 JSON）。

## 7. 限制与不做清单

- **不读业务源码、不连真实服务**：被审对象只有一份 JSON 策略；不推断框架 / 中间件实现，也不对运行中的验证端点发请求。
- **不做密码学运算**：求值器只按「算法族 × 密钥类型 × 密钥绑定 × 签名方式」建模签名闸是否放行，不实现 HMAC / RSA / ECDSA，
  不检查密钥长度、曲线强度、签名编码规范（如 ECDSA 的 `s` 值 malleability）。
- **令牌头只建模 `alg` / `typ` / `kid` / `jku` / `jwk`**：`crit` / `x5u` / `x5c` / `cty` 等头部字段不在模型内。
- **声明只审 `exp` / `nbf` / `aud` / `iss`**：`sub` / `scope` / `role` / `iat` 的业务语义不在模型内；`aud` 数组只做「包含期望受众」判定。
- **`now` 是场景声明值**：不读系统时钟；每个见证自带固定 `now=1700000000`，确定性可复现。
- **`opaque` 是弃权而不是通过**：`opaque` dial 不参与造见证，相关义务 `unproven`，结论至少为 `unproven`（退出码 3）。
- **零运行时依赖、全离线**：不访问网络、不读时钟、不写被审对象。

## License

MIT © 2026 LanYangYangCN
