# ckxk-coexist —— 并存集成示例（< 1 人日）

**一句话**：主登录（密码 / 你现有的方案）一行不动，旁边加一条并行的 im-CryptoKey 通路。
用户登录后点一次「绑定第二把钥匙」，从此换机 / 丢设备有一条救生通道。

零依赖（Node ≥ 20），`node test.mjs` 全绿即协议契约成立。

---

## 20 行核心（`coexist.mjs` 的有效部分）

```js
// ① 出挑战：载荷由 RP 私钥签名（envSig 让钓鱼页造不出合法载荷）
async function challenge(userId) {
  const cred = activeOf(userId).at(-1);
  const sid = randomBytes(32), chal = randomBytes(32);
  const { signature: envSig } = await signEnvelope(rpKey, { kind: KIND.login, origin, challenge: chal, sid: new Uint8Array(0) });
  challenges.set(b64u(sid), { userId, credId: cred.credId, challenge: chal, createdAt: Date.now(), used: false });
  return { ckxk: 'login', v: 4, rpId, origin, algs: ['ed25519'], sid: b64u(sid), challenge: b64u(chal), envSig: b64u(envSig) };
}

// ② 验回执：**先占位再验**（验签失败也作废，不给第二次机会）
async function verify({ sid, credId, sig }) {
  const rec = challenges.get(String(sid));
  if (!rec || rec.used) return { ok: false, code: 'CKXK_INVALID_CHALLENGE' };
  rec.used = true;
  if (Date.now() - rec.createdAt > CHAL_TTL_MS) return { ok: false, code: 'CKXK_INVALID_CHALLENGE' };
  const cred = creds.get(rec.credId);
  const r = await verifyAssertion({ publicKeyRaw: unb64u(cred.pub), credId: unb64u(cred.credId), rpId, origin,
    challenge: rec.challenge, generation: cred.generation, signature: unb64u(sig), expectKind: KIND.login });
  return r.ok ? { ok: true, userId: rec.userId } : { ok: false, code: 'CKXK_ASSERTION_INVALID' };
}

// ③ 绑第二把钥匙：只在用户已登录时调用（enroll 载荷同样要 envSig）
async function bind(userId, { pub, credId }) {
  const sid = randomBytes(32), nonce = randomBytes(32);
  const { signature: envSig } = await signEnvelope(rpKey, { kind: KIND.enroll, origin, challenge: nonce, sid });
  challenges.set(b64u(sid), { userId, nonce, pub, credId, kind: 'enroll', createdAt: Date.now(), used: false });
  return { ckxk: 'enroll', v: 4, rpId, origin, sid: b64u(sid), nonce: b64u(nonce), envSig: b64u(envSig) };
}
```

**这就是全部集成面**：3 个端点 + 1 个按钮 + 1 张表。其余是 demo 脚手架。

---

## 跑起来

```bash
cd sample/ckxk-coexist
node test.mjs            # 28 passed（协议契约 + 在场证明，纯内存）
node server.mjs          # https://localhost:8787（自签证书，浏览器接受一次）
```

- `test.mjs`：出挑战 → 验回执（一次性 / 重放 / 错签名 / 过期）→ 绑第二把 → **加设备不踢旧设备**。
- `server.mjs`：浏览器 demo（`GET /api/state` 看成员表）。
- `migrate.mjs`：盘点 + 邀请清单 + 建表 SQL。

---

## 三种并存形态（按你的 V1 阶段选）

| 形态 | 改动面 | 人日 |
|---|---|---|
| **A. 第二把钥匙**（主登录不动） | 3 个 API 转发 + 1 个按钮 + 1 张 `credential` 表 | **0.5** |
| **B. 换机恢复通道** | 同 A + 「绑定第二把钥匙」入口（admin 或用户自助） | **0.5** |
| **C. 私密条目加密**（CKX 免费层，不碰登录） | 前端 `packages/ckx` 一行加密调用 + 导出 | **当天** |

**回归影响为零**：两条通路各自发挑战、各自验签、各自发会话；任一条挂了另一条照常。
**回滚**：删掉 3 个端点 + 按钮即可，主登录从未被修改。

---

## 可选但建议：让「人在场」变成服务端可验证的事实

默认形态下 UV 只是客户端门闩（keyer 验完 UV 位就把断言丢了）。v1.6.93 起有第二条路：

1. **配对时** `bind(userId, { pub, credId, attestation })` —— 传浏览器给的 `attestationObject`，
   本示例解析出平台认证器公钥并随凭据落库（`uvPub`/`uvAlg`/`uvFp`）。
2. **每次登录** 客户端在载荷里带 `uvProof = {authData, clientDataJSON, signature}`（签名覆盖 `authData‖SHA-256(clientDataJSON)`）。
3. **服务端** `verify({ ..., uvProof })` 用登记的公钥验五项：rpIdHash / UV 位 / 挑战 / origin / 签名。
   验不过就是 `CKXK_UV_REQUIRED`（细分原因只进日志）。

```js
const c = rp.challenge(userId, { requireUv: true });   // 明确要求
const v = rp.verify({ sid, credId, sig, uvProof });    // 没证明 / 证明不对 → 拒
```

**它不能证明什么**：证明不了「屏幕前是一具人类肉身」—— 任何平台都证明不了，它们验的也是认证器自报的 UV 位。
它把「客户端说它验过了」升级成「服务端能验」，仅此而已。详见 `https://cryptokey.im/ckx/key/presence-proof.md`。

---

## 三个必须做对的点（做错就会「第二台设备一绑，第一台登不上」）

1. **挑战认领是原子的**：`DELETE ... RETURNING` / 唯一约束 + 回读，**不是**「先查再写」。本示例用 `used` 标志模拟（Node 单线程内安全）。
2. **成员表是一对多**：`credential(user_id, cred_id, generation, status)`，按 `cred_id` 唯一。
   **不要** `UNIQUE(user_id) WHERE status='active'` —— 那正是「一绑就踢」的成因。
3. **对外只回一个错误码**（`CKXK_ASSERTION_INVALID`），细分原因只进服务端日志 —— 否则就是账号枚举口。

---

## 迁移（`migrate.mjs`）

```bash
echo '[{"id":"u-alice","email":"a@example.com","hasCkxk":false}]' > users.json
node migrate.mjs users.json --sql --out report.json --csv invites.csv
```

- **不改你的密码表**，不生成任何密钥（enroll 载荷必须现签，RP 私钥只在你的服务端）。
- 输出：覆盖率、待绑定名单（含邀请深链）、建表 SQL、`invites.csv`（按 50 人一批，直接给客服/运营）。
- 分批通知即可，不需要停机窗口。

---

## 相关

- 能力矩阵与结构性边界：`https://cryptokey.im/ckx/key/capabilities.md`
- 三档锚定（不可导出）：`https://cryptokey.im/ckx/key/platform-anchoring.md`
- 服务端可验证的在场证明：`https://cryptokey.im/ckx/key/presence-proof.md`
- 安全主张 → 机制 → 怎么验：`https://cryptokey.im/ckx/key/security.md`
- 完整 RP 参考实现（注册 / 登录 / 换钥 / 撤销）：`../ckxk-rp-min/`
