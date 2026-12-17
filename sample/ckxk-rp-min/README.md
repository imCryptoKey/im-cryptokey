# ckxk-rp-min —— 最小 RP 参考实现（零依赖）

一个能用 20 分钟读完、跑起来就能联调的 CKX-K 接入参考。**没有 npm 依赖**（Node ≥ 20 内置 WebCrypto）。

```
examples/ckxk-rp-min/
├─ server.mjs    Node 20 服务（默认 https://app.localhost:8787，自签证书）+ 单页控制台
├─ rp.mjs        RP 核心：出载荷 / 验签 / 一次性认领 / 成员表（多设备）
├─ middleware.mjs      会话层（R-1）：封条令牌 / cookie 作用域 / 逐请求持有证明 / 错误码映射
├─ approval.mjs  高价值操作审批（R-4 v1）：冷静期 + 两次 im-CryptoKey 交易签名 + 一次性取消令牌
├─ index.html    浏览器控制台（复制载荷进 im-CryptoKey，粘回传提交）
├─ test.mjs      端到端自测：扮演 RP + im-CryptoKey，跑注册→多设备→换钥→撤销（22 项）
├─ middleware.test.mjs 会话层回归：62 项（含「持有私钥的坏人能做什么、不能做什么」）
├─ approval.test.mjs   审批回归：71 项（四动作 / 无钥拒绝 / 冷静期 / 改交易即拒 / 跨单与过期）
└─ README.md     本文件
```

线上可下载包（含 SDK 与类型）：`https://cryptokey.im/ckx/key/sample/ckxk-rp-min.zip`

> **关于这里的会话（v1.9.3 起已换成绑定会话）**：以前的 `ckxk_demo_session=1` 是一枚不绑定任何东西的 cookie，
> 谁拿到它谁就能签 enroll / revoke。现在 `middleware.mjs` 是这一层的**发布形态**，它做四件事：
>
> 1. **令牌由 RP 封条**：cookie 里是 `base64url(token) . seal`，`seal` 是 RP 用**自己的** Ed25519 钥对
>    `serializeToken(token)` 的签名。客户端把 `gen` / `aal` / `epoch` 改一个字符，封条当场碎
>    （`CKXK_SESSION_UNVERIFIED`）。
> 2. **逐请求一份持有证明**：签名字节由 `canonicalProofInput` 唯一决定（方法 + 规范化路径 + **body 原始字节**的哈希 +
>    ts + nonce + 令牌哈希）。改了金额、换了路径、重放 nonce 都不成立。
> 3. **令牌一次性**：`jti` 记账 → 一次请求一枚令牌，中间件用 `Set-Cookie` 轮换（保留 `sid/gen/epoch/aal/presid/exp`，
>    只换 `iat`/`jti`）。**接入方最容易漏的就是把轮换 cookie 丢掉**，那样第二个请求就会撞 `CKXK_DPOP_REPLAY`。
> 4. **等级门默认开**：`minAal = max(调用方传入, ACTION_MIN_AAL[action])`，未知动作按 1 级。高价值动作在弱档下**拒绝**，
>    不降级。
>
> 示例默认跑在 `demo` 模式（浏览器控制台里没有私钥，签不出证明）：封条照验、证明跳过，并在每个响应上写
> `x-ckxk-session-bound: no`，启动时也会告警。要验证真正的绑定路径：
>
> ```bash
> CKXK_REQUIRE_PROOF=1 node server.mjs   # 此时控制台的 enroll/revoke 会 401 —— 这是**正确**行为
> ```
>
> 生产接入请把 `demoUnbound` 去掉；`middleware.mjs` 顶部逐条写明了每一处「默认收紧」的理由与可放宽的代价。
>
> 三个容易踩的点，都在 `middleware.test.mjs` 里有断言：
>
> - **cookie 值不是 JSON**：是 `base64url(token) . seal`。把令牌原文塞进 cookie 会带上 `"` `,` `{`，而 RFC 6265 的
>   `cookie-octet` 排除这些字符 —— 不同浏览器有的静默改写、有的整枚丢弃，症状是「会话莫名其妙掉」。
> - **轮换只在 `CKXK_AAL_TOO_LOW` 时发生**：坏证明 / 重放 / 过期一律不换票（否则一枚被偷的 cookie 能靠发假证明续命）。
>   轮换后的令牌**不带 `seq`**：序号已在仪式里消费过，带上会让「只认严格递增」的存储拒掉下一个请求。
> - **服务默认只监听 `127.0.0.1`**：demo 模式会签发 `aal=1` 的会话，不该让同一局域网里的人拿到它。
>   要别的机器访问，显式 `HOST=0.0.0.0`（并自己承担后果）。

> **关于 npm**：SDK **没有发布到 npm**——`npm view @cryptokey/ckxk` 会 404，`@cryptokey/ckxk-server` 从来不存在。
> 请用站点直出的 ESM `https://cryptokey.im/ckx/key/sdk/ckxk.esm.js`（类型 `ckxk.d.ts`、哈希 `MANIFEST.json`），
> 或 clone 仓库取 `src/index.js`。**不要**写 `npm i @cryptokey/...`。

---

## 跑起来

```bash
# 本项目仓库里：先用构建产物里的 SDK（zip 包里已自带 ckxk.esm.js）
node the implementation
cp sdk/ckxk.esm.js examples/ckxk-rp-min/

cd examples/ckxk-rp-min
node test.mjs              # 期望：22 项全 PASS（无需网络、无需 App）
node middleware.test.mjs   # 期望：62 项全 PASS（会话层：封条 / 轮换 / 撤销 / 等级门 / 重放）
node approval.test.mjs     # 期望：71 项全 PASS（冷静期 + 两次 im-CryptoKey 签名 + 交易绑定）
node server.mjs            # → https://app.localhost:8787（首次自动生成自签证书）
CKXK_REQUIRE_PROOF=1 node server.mjs   # 绑定模式（控制台会 401：浏览器里没有私钥）
```

`server.mjs` 默认值本身就是**合规 origin**，不是临时凑出来的：

- `origin = https://app.localhost:8787`、`rpId = app.localhost`（有 `https`、有带点的合法 host，`assertOrigin` 通过）；
- 自签证书首次用 `openssl` 生成到系统临时目录（`<tmp>/ckxk-rp-min-dev-cert/`），之后复用；
- 浏览器第一次会提示「证书不受信任」→ 接受一次即可（只影响本机）；
- 启动失败会直接告诉你原因：证书生成不了（没装 openssl）→ 或者 origin 不合规（你改了 `RPORIGIN`）。

**逃生口**：机器上没有 `openssl` 时，可以 `node server.mjs --insecure-local` 起 `http://app.localhost:8787`。
它**显式跳过** origin 校验、打印两条警告；这种 origin 不合规，**真机 im-CryptoKey 会拒**，只适合看本地 UI。绝不可上线。

改端口/改用你自己域名：

```bash
PORT=9000 RPD=app.example.com RPORIGIN=https://app.example.com node server.mjs
```

浏览器打开后：

1. 点「生成配对载荷」→ 复制 JSON（或整段 `ckxk://<json>`）粘进 im-CryptoKey（在线版 `/key/` 或单文件版）。
2. 核对两边显示的 RP 指纹（4-4 分组，如 `K7QM-3XPD`）后确认配对。
3. 点「生成注册载荷」→ 粘进 im-CryptoKey → 把 `enroll-resp` 整段粘回 → 提交。
4. 登录、再注册一次（= 加第二台设备，**不踢掉第一台**）、换钥（带 `replaces`）、撤销同法。
5. 换钥只让被点名的那把失效；撤销一把后其它设备照常登录。

> **多设备是协议的一部分，不是可选项。** 如果只实现「一个账号一个 active 凭据」，用户在手机上注册完、
> 再在笔记本上注册时，手机立刻登不上——这是真实用户报过的问题，也是 2026-12 之前本站自己的实现。

---

## 这个示例刻意做的三件事

**1. 只信自己存的字节。**
登录载荷签发时就把 `M` 算好存进挑战记录（`credId` + `generation` 已确定），验签时用这份字节，
**不用客户端回传的字段重新拼 M**。

**2. 挑战一次性认领。**
`claim()` 先置 `used` 再判过期/用途/`credId`，失败的提交也不会给第二次机会。
本地示例是单线程内存表；生产要换成唯一约束或 `SETNX`（见 `pitfalls.md` §3）。

**3. 成员表（多设备）+ 每把钥自己的代次 + 失败原因不外泄。**
授权只看「这把 `credId` 在不在成员表里」，**不**看「是不是唯一那把」——所以加第二台设备不会踢掉第一台。
每把钥有**自己的** `generation`（新 credId 一律从 1 起，同 credId 重绑才是旧 + 1）；账号级代次只当围栏，
成员表一变就 +1，在途挑战据此作废（`CKXK_STALE_GENERATION`）。
换钥必须**显式**点名：`replaces: '<旧 credId>'` 只撤那一把，绝不隐式撤销。
成员表上限 10 把，超了回 `409 CKXK_TOO_MANY_CREDS`，不要静默替换。
断言失败**只对外回一个** `401 CKXK_ASSERTION_INVALID`——「从未登记 / 已撤销 / 已被换钥取代」这些细分原因
只进服务端日志（`rp.mjs` 的 `reject()`），否则任何一个 `credId` 都能被拿来探「存在 / 被撤销」，就是账号凭据枚举口。

---

## 高价值操作冷静期（R-4 v1）

`approval.mjs` 把一个可选的审批门包在 `rp.mjs` 外面，只对四个高价值动作开放：`payout`、`delegation.issue`、
`source.disconnect`、`device.remove`。没有 active im-CryptoKey 时 `request` 直接 403 `CKXK_KEYER_REQUIRED`，
**没有 TOTP / 解锁口令 / 邮箱回退**。

流程：`request` 冻结 `canonicalTx` + `txDigest`（并只返回一次 `cancelToken`）→ `approve` 用当前 active 钥做**第一次**独立签名 →
默认 15 分钟冷静期（`coolingMs` 可调但必须 > 0）→ `execute` 用新的 sid/challenge 做**第二次**独立签名（同一 `txDigest`）→
状态进入 `executed`，RP 此时才执行真实动作。执行前可用 `cancelToken` 取消；TTL 24 小时；改交易字段 →
`CKXK_TX_MISMATCH` 且状态不变。

`server.mjs` 暴露的路由：`POST /api/approval/request`、`GET /api/approval`、`POST /api/approval/keyer`、
`POST /api/approval/submit`、`POST /api/approval/cancel`（均要求已登录会话；`payout` 等级门走中间件）。
参考实现的账本在内存里，不执行真实副作用，也使用 RP 自己的时钟 —— 上生产时要持久化并只在 `executed` 后动钱/动权。
详见 `/ckx/key/assurance.md` §7 与 `/ckx/key/rp.md` §15.4。

---

## 上生产要替换的东西

| 示例里的 | 生产里应该是 |
|---|---|
| `Map` 挑战表 / 凭据表 | 数据库：**一对多**成员表（`credential(user_id, cred_id, generation, status)`，`cred_id` 唯一），**不要** `UNIQUE(user_id) WHERE status='active'` |
| `used` 标志 | 原子认领（唯一索引 / `SETNX` / 认领令牌 + 回读） |
| RP 私钥进程内生成 | 部署时生成一次、离线备份（它只用于签 F1 信封） |
| `https://app.localhost:8787`（自签证书） | 真实 **HTTPS ASCII 域名**（`origin` 规范式：端口可省略，省略即 443；选定写法后载荷/M/信封逐字节一致） |
| 内存 session | 你自己的会话机制（CKX-K 只证明「持有私钥」，授权仍归你） |

红线：challenge / 签名 / 公钥 / `sid` **不进日志、不进错误上报、不进 URL**。

---

## 相关文档

- RP 接入说明：<https://cryptokey.im/ckx/key/rp.md>
- 避坑清单：<https://cryptokey.im/ckx/key/pitfalls.md>
- 规范（冻结字节）：<https://cryptokey.im/ckx/key/spec.md>
- 载荷与 F1 信封：<https://cryptokey.im/ckx/key/payloads.md>
- 直出 SDK + 哈希清单：<https://cryptokey.im/ckx/key/sdk/MANIFEST.json>
- 自检工具：`node https://cryptokey.im/ckx/key/tools/ckxk-selftest.mjs --vectors`（下载后本地跑，见该文件头）
