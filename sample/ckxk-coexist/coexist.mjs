/**
 * coexist.mjs —— **20 行胶水**：把 im-CryptoKey 作为「第二把钥匙」接进你已有的登录。
 *
 * 前提：你的主登录（密码 / 你现有的方案）**一行都不动**。这里只加一条**并行的**通路：
 *   ① challenge(userId)  出挑战（载荷由 RP 私钥签名，`envSig` 让钓鱼页造不出合法载荷）
 *   ② verify({sid,credId,sig})  sid 一次性消费（先占位再验，失败也作废）+ 验签 → 你的 userId
 *   ③ bind(userId,{pub,credId})  用户已登录后，再绑一把（换机 / 第二台设备）
 *
 * 生产替换点只有三处（本文件里用 `store` 抽象标出来）：
 *   - `challenges`：换成你的表，**sid 唯一约束 + 原子认领**（不是「先查再写」）；
 *   - `creds`：换成 `credential(user_id, cred_id, generation, status)` 一对多表
 *     （**不要** `UNIQUE(user_id) WHERE status='active'` —— 那会让第二台设备一绑就踢掉第一台）；
 *   - `rpPrivateKey`：从你的密钥变量读（`CKX_RP_SEED` 同口径），**绝不**进仓库。
 *
 * 零依赖，只 import `node:crypto` 与 `packages/ckxk`（纯 WebCrypto）。
 */

import { randomBytes } from 'node:crypto';
import {
  buildM, signEnvelope, verifyAssertion, importPrivateKeyPkcs8, KIND,
} from '../../src/index.js';
/* A-1：让「在场证明」服务端可验（配对时登记平台公钥 → 每次 step-up 验签） */
import { verifyUvProof, parseAttestation, publicKeyFingerprintLocal } from '../../src/uvproof.js';

const b64u = (b) => Buffer.from(b).toString('base64url');
const unb64u = (s) => Buffer.from(String(s || ''), 'base64url');
const CHAL_TTL_MS = 600_000; // 与本站同口径：10 分钟（存储 TTL 必须与核销寿命成对）
const MAX_CREDS = 10;        // 每账号上限（本站同口径）

/**
 * @param {object} o
 * @param {string} o.rpId    你的域名（= origin 的 host）
 * @param {string} o.origin  规范 origin（`https://host[:port]`，无路径）
 * @param {Uint8Array} o.rpPrivateKey  Ed25519 私钥（PKCS#8 DER，32B seed 亦可由你自行封装）
 * @param {(reason:string)=>void} [o.log]
 */
export function createCoexist({ rpId, origin, rpPrivateKey, log = () => {} }) {
  /* ---- 这两行是「你的存储」------------------------------------------------
     生产：`challenges` = 表（sid TEXT PRIMARY KEY, user_id, cred_id, challenge, created_at, used）；
           `creds`      = 表（cred_id TEXT PRIMARY KEY, user_id, pub, generation, status）。
     本示例用 Map 模拟「单线程内读-改-写不被打断」；**上线前请换成 DB 的唯一约束**。
  ------------------------------------------------------------------------- */
  const challenges = new Map();
  const creds = new Map();
  const activeOf = (userId) => [...creds.values()].filter((c) => c.userId === userId && c.status === 'active');
  const sign = (fields) => signEnvelope(rpPrivateKey, fields);

  /* ① 出挑战：载荷由 RP 私钥签名（`envSig`）—— 这是「伪造载荷不可能」的全部来源 */
  async function challenge(userId, { credId, requireUv = false } = {}) {
    // 默认拿最近绑的那把；指定 credId 时必须是**这个用户**的 active 钥（授权只看成员表）
    const cred = credId ? creds.get(String(credId)) : activeOf(userId).at(-1);
    if (!cred || cred.status !== 'active' || cred.userId !== userId) return { ok: false, code: 'CKXK_CRED_UNKNOWN' };
    const sid = randomBytes(32);
    const chal = randomBytes(32);
    const { signature: envSig } = await sign({ kind: KIND.login, origin, challenge: chal, sid: new Uint8Array(0) });
    const m = buildM({ kind: KIND.login, rpId, origin, credId: unb64u(cred.credId), challenge: chal, generation: cred.generation });
    challenges.set(b64u(sid), { userId, credId: cred.credId, challenge: chal, m, requireUv, createdAt: Date.now(), used: false });
    return {
      ok: true,
      payload: {
        ckxk: 'login', v: 4, rpId, origin, algs: ['ed25519'],
        caps: requireUv ? ['uv-proof-required'] : ['uv-proof'],
        sid: b64u(sid), challenge: b64u(chal), envSig: b64u(envSig),
      },
    };
  }

  /* ② 验回执：**先占位再验** —— 验签失败也把这张挑战作废，不给第二次机会 */
  async function verify({ sid, credId, sig, uvProof }) {
    const rec = challenges.get(String(sid || ''));
    if (!rec || rec.used) return { ok: false, code: 'CKXK_INVALID_CHALLENGE' };
    rec.used = true; // 先占位：失败也作废（挑战一次性，防「试到对为止」）
    if (Date.now() - rec.createdAt > CHAL_TTL_MS) return { ok: false, code: 'CKXK_INVALID_CHALLENGE' };
    const cred = creds.get(rec.credId);
    // 对外只有 `CKXK_ASSERTION_INVALID` 一个码（不区分「没登记 / 已撤销」——否则就是账号枚举口）
    if (!cred || cred.status !== 'active') { log('cred_unknown_or_revoked'); return { ok: false, code: 'CKXK_ASSERTION_INVALID' }; }
    const r = await verifyAssertion({
      publicKeyRaw: unb64u(cred.pub), credId: unb64u(cred.credId), rpId, origin,
      challenge: rec.challenge, generation: cred.generation, signature: unb64u(sig), expectKind: KIND.login,
    });
    if (!r.ok) { log(r.code || 'signature_invalid'); return { ok: false, code: 'CKXK_ASSERTION_INVALID' }; }

    /* A-1：**服务端**验在场证明。cred.uvPub 是配对时登记的平台认证器公钥；
       证不出来 = 拒（这不是「客户端说它验过了」）。 */
    if (cred.uvPub) {
      const uv = await verifyUvProof({
        uvPub: cred.uvPub, uvAlg: cred.uvAlg, uvPubFingerprint: cred.uvFp,
        proof: uvProof, rpId, challenge: b64u(rec.challenge), origin,
      });
      if (!uv.ok) { log(`uv:${uv.code}`); return { ok: false, code: 'CKXK_UV_REQUIRED', reason: uv.code }; }
    } else if (rec.requireUv) {
      log('uv:not_registered');
      return { ok: false, code: 'CKXK_UV_REQUIRED', reason: 'CKXK_UV_NOT_REGISTERED' };
    }

    return { ok: true, userId: rec.userId, uv: Boolean(cred.uvPub) };
  }

  /* ③ 绑第二把钥匙：**只在用户已登录时**调用（enroll 载荷同样要 envSig） */
  async function bind(userId, { pub, credId, uvPub, uvAlg, attestation }) {
    // 载荷字段一律 b64u 字符串（与线上同口径）；Uint8Array 入参也兼容
    const cid = typeof credId === 'string' ? credId : b64u(credId);
    if (creds.has(cid)) return { ok: false, code: 'CKXK_CRED_EXISTS' };
    if (activeOf(userId).length >= MAX_CREDS) return { ok: false, code: 'CKXK_TOO_MANY_CREDS', max: MAX_CREDS };
    const sid = randomBytes(32);
    const nonce = randomBytes(32);
    const { signature: envSig } = await sign({ kind: KIND.enroll, origin, challenge: nonce, sid });
    /* 平台公钥登记：可以直接给 uvPub+uvAlg，也可以给 attestationObject（我们解析 COSE）。
       两者都给时以 attestation 为准（它才是浏览器真正交出来的字节）。 */
    let regPub = uvPub, regAlg = uvAlg;
    if (attestation) {
      const parsed = parseAttestation(unb64u(attestation));
      if (parsed.unsupported) return { ok: false, code: 'CKXK_UV_UNSUPPORTED', reason: parsed.unsupported };
      regPub = b64u(parsed.raw); regAlg = parsed.alg;
    }
    const uvFp = regPub ? await publicKeyFingerprintLocal(regPub) : undefined;
    challenges.set(b64u(sid), {
      userId, nonce, pub: String(pub), credId: cid, kind: 'enroll',
      uvPub: regPub, uvAlg: regAlg, uvFp,
      createdAt: Date.now(), used: false,
    });
    return {
      ok: true,
      payload: { ckxk: 'enroll', v: 4, rpId, origin, sid: b64u(sid), nonce: b64u(nonce), envSig: b64u(envSig), caps: ['uv-proof'] },
      /* 让调用方把指纹展示给用户核对（配对时的一次人工确认） */
      uvFingerprint: uvFp,
    };
  }

  /* ④ 提交绑定（客户端把 enroll 回执交回来；仍是一次性认领 + 验签） */
  async function submitBind({ sid, credId, pub, sig }) {
    const rec = challenges.get(String(sid || ''));
    if (!rec || rec.used || rec.kind !== 'enroll') return { ok: false, code: 'CKXK_INVALID_CHALLENGE' };
    rec.used = true;
    if (Date.now() - rec.createdAt > CHAL_TTL_MS) return { ok: false, code: 'CKXK_INVALID_CHALLENGE' };
    const r = await verifyAssertion({
      publicKeyRaw: unb64u(pub), credId: unb64u(credId), rpId, origin,
      challenge: rec.nonce, generation: 1, signature: unb64u(sig), expectKind: KIND.enroll,
    });
    if (!r.ok) { log(r.code || 'enroll_signature_invalid'); return { ok: false, code: 'CKXK_ASSERTION_INVALID' }; }
    const cid = typeof credId === 'string' ? credId : b64u(credId);
    creds.set(cid, {
      credId: cid, userId: rec.userId, pub: String(pub), generation: 1, status: 'active',
      /* A-1：这把钥归属的平台认证器公钥 —— 之后每次 step-up 都在服务端验它 */
      uvPub: rec.uvPub, uvAlg: rec.uvAlg, uvFp: rec.uvFp,
    });
    return { ok: true, credId: cid, activeCount: activeOf(rec.userId).length };
  }

  return { challenge, verify, bind, submitBind, _creds: creds };
}

/** `CKX_RP_SEED`（b64u 32B seed）→ PKCS#8 DER（Ed25519 前缀固定）→ CryptoKey。 */
export async function loadRpPrivateKey(seedB64u) {
  const seed = Buffer.from(String(seedB64u || ''), 'base64url');
  if (seed.length !== 32) throw new Error('CKX_RP_SEED 必须是 32 字节（base64url）');
  const PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
  return importPrivateKeyPkcs8(new Uint8Array(Buffer.concat([PKCS8_PREFIX, seed])));
}
