/**
 * uvbridge.js —— 在**接入方自己域名**下取「服务端可验证的在场证明」的最小胶水（CKX-K v1.6.94）
 *
 * ## 为什么需要这个文件
 *
 * 平台认证器（设备安全芯片）产出的断言里，`authData[0..32] = SHA-256(rpId)`，而浏览器**强制**
 * `rpId` 必须等于调用页面的 host，或是它的可注册域后缀。于是：
 *
 *   - keyer 托管在 `cryptokey.im` → 只能出 `rpId = cryptokey.im` 的断言；
 *   - 你的 RP 在 `app.example.com` → 校验时 rpId 必须是 `app.example.com` → 断言对不上。
 *
 * 这不是策略，是浏览器行为（跨可注册域会直接抛 SecurityError）。所以「服务端可验的在场证明」
 * 必然要求**在接入方域名下发生一次平台认证器操作**。
 *
 * 结论不是「你必须自托管整个 keyer」，而是：**你只需要在自己域名下放这一个桥**。
 *   - Ed25519 登录密钥、加密备份、恢复码 —— 仍在 keyer 里（可携带、可恢复、可离线）；
 *   - 平台芯片那一步（人在场）—— 在你域名下的桥里发生。
 *
 * ## 三种形态
 *
 *   | 形态 | 谁托管 UV 那一步 | 强档可用 | 供应链单点 |
 *   |---|---|---|---|
 *   | 自托管 keyer（单文件） | 你 | ✅ | 无（你钉住哈希） |
 *   | 托管 keyer + 本桥 | 你（只这一页） | ✅ | 仅登录密钥部分 |
 *   | 我们子域 `<rp>.cryptokey.im` | 我们 | ✅ | 是（我们不推荐） |
 *
 * ## 用法（服务端 + 浏览器都只碰这四个函数）
 *
 *   // 浏览器（在你域名下）
 *   const opts = beginUvRegistration({ rpId: location.hostname, userName: 'alice' });
 *   const cred = await navigator.credentials.create(opts);
 *   const reg  = await finishUvRegistration(cred);          // { uvPub, uvAlg, uvFp, credentialId }
 *   await post('/bind', reg);                                // 服务端存 uvPub/uvAlg/uvFp
 *
 *   const aopts = beginUvAssertion({ rpId, challenge, credentialId, origin: location.origin });
 *   const asrt  = await navigator.credentials.get(aopts);
 *   const proof = await finishUvAssertion(asrt, { challenge, origin: location.origin });
 *   await post('/login', { ...loginPayload, uvProof: proof });
 *
 * 服务端用 uvproof.js 的 `verifyUvProof({ uvPub, uvAlg, proof, rpId, challenge, origin })` 验。
 *
 * 这个文件**不碰 DOM**：浏览器 API 由调用方注入（或直接跑在浏览器里，`globalThis.navigator` 可用）。
 * 这样同一份逻辑能在 Node 里被契约测试打（见 examples/ckxk-uv-bridge/test.mjs）。
 */

import { parseAttestation, publicKeyFingerprintLocal, packUvProof, b64u, unb64u, UV_FLAG, verifyUvProof } from './uvproof.js';

export const UV_BRIDGE_VERSION = '1.0.0';

/** postMessage 协议的通道名：接入方页面 ↔ 桥 iframe。 */
export const UV_BRIDGE_CHANNEL = 'ckxk-uv-bridge/v1';

/** 桥支持的能力（握手时回给父页，父页据此决定是否要求强档）。 */
export const UV_BRIDGE_CAPS = Object.freeze(['uv-register', 'uv-assert', 'uv-proof']);

const ERR = (code, message) => Object.assign(new Error(message || code), { code });

/* ------------------------------------------------------------------ 参数构造 */

/** 平台凭据的创建参数（`navigator.credentials.create` 的入参）。 */
export function beginUvRegistration({
  rpId,
  rpName = 'CKX-K',
  userName = 'ckxk-user',
  userDisplayName,
  challenge,
  prfSalt,
  timeoutMs = 60000,
} = {}) {
  if (!rpId) throw ERR('CKXK_UV_CONTEXT_MISSING', 'beginUvRegistration 需要 rpId');
  const userId = new Uint8Array(16);
  /* 不引入 rng 依赖：调用方没给就让它必须在浏览器里补（Node 里可用 crypto.getRandomValues） */
  const rnd = globalThis.crypto?.getRandomValues;
  if (!rnd) throw ERR('CKXK_UV_CONTEXT_MISSING', 'beginUvRegistration 需要 crypto.getRandomValues');
  rnd(userId);
  const pk = {
    challenge: challenge ? (typeof challenge === 'string' ? unb64u(challenge) : challenge) : userId.slice(),
    rp: { id: rpId, name: rpName },
    user: { id: userId, name: userName, displayName: userDisplayName || userName },
    /* 只请求我们需要的两条曲线；顺序即偏好 */
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
    authenticatorSelection: {
      /* 只要设备内置认证器：这是「人在场」的来源，不是可漫游的安全密钥 */
      authenticatorAttachment: 'platform',
      userVerification: 'required',
      /* 不可发现凭据：不产生云同步的通行密钥，只是本机一个 key handle */
      residentKey: 'discouraged',
      requireResidentKey: false,
    },
    timeout: timeoutMs,
    attestation: 'none',
  };
  if (prfSalt) {
    const salt = typeof prfSalt === 'string' ? unb64u(prfSalt) : prfSalt;
    pk.extensions = { prf: { eval: { first: salt } } };
  }
  return { publicKey: pk };
}

/** 断言的请求参数。`challenge` 必须是服务端本次下发的那个（逐字节相等）。 */
export function beginUvAssertion({ rpId, challenge, credentialId, origin, timeoutMs = 60000 } = {}) {
  if (!rpId) throw ERR('CKXK_UV_CONTEXT_MISSING', 'beginUvAssertion 需要 rpId');
  if (!challenge) throw ERR('CKXK_UV_CONTEXT_MISSING', 'beginUvAssertion 需要 challenge');
  if (!origin) throw ERR('CKXK_UV_CONTEXT_MISSING', 'beginUvAssertion 需要 origin');
  /* rpId 只能是 origin 的 host 或其可注册域后缀 —— 这里先挡一次，避免浏览器抛 SecurityError 时
     只看到一句 "The relying party ID is not a registrable domain suffix"，不知道该改什么。 */
  assertRpIdForOrigin(rpId, origin);
  const pk = {
    challenge: typeof challenge === 'string' ? unb64u(challenge) : challenge,
    rpId,
    userVerification: 'required',
    timeout: timeoutMs,
  };
  if (credentialId) {
    pk.allowCredentials = [{ type: 'public-key', id: typeof credentialId === 'string' ? unb64u(credentialId) : credentialId }];
  }
  return { publicKey: pk };
}

/** `rpId` 必须等于 origin 的 host 或是它的后缀。返回 true / 抛 CKXK_UV_RP_NOT_SUFFIX。 */
export function assertRpIdForOrigin(rpId, origin) {
  let host;
  try { host = new URL(origin).hostname.toLowerCase(); } catch { throw ERR('CKXK_UV_CONTEXT_MISSING', 'origin 不是合法 URL'); }
  const id = String(rpId).toLowerCase();
  /* 与浏览器的算法一致到「够用」为止：等于，或是 host 的父域边界（点分隔）。 */
  if (host === id || host.endsWith(`.${id}`)) return true;
  throw ERR('CKXK_UV_RP_NOT_SUFFIX', `rpId「${rpId}」不是 origin host「${host}」的可注册域后缀：平台认证器只能为本域名出断言`);
}

/* ------------------------------------------------------------------ 结果解析 */

/**
 * 解析 `navigator.credentials.create()` 的结果 → 可上送服务端的登记数据。
 * 与 keyer 的 enrollPrf 用同一套解析（parseAttestation），所以两条路径登记的 uvPub 格式一致。
 */
export async function finishUvRegistration(cred) {
  if (!cred || !cred.response) throw ERR('CKXK_UV_PROOF_MALFORMED', 'create() 没有返回 credential');
  const attObj = cred.response.attestationObject;
  if (!attObj) throw ERR('CKXK_UV_PROOF_MALFORMED', '缺少 attestationObject（浏览器可能要素 attestation: "none" 之外的策略）');
  const parsed = parseAttestation(new Uint8Array(attObj));
  if (!parsed || parsed.unsupported || !parsed.raw) {
    throw ERR('CKXK_UV_UNSUPPORTED_ALG', `认证器公钥算法不受支持：${parsed?.unsupported ?? 'unknown'}`);
  }
  const uvPub = b64u(parsed.raw);
  const uvAlg = parsed.alg;
  const uvFp = await publicKeyFingerprintLocal(parsed.raw);
  return {
    uvPub,
    uvAlg,
    uvFp,
    credentialId: b64u(new Uint8Array(cred.rawId)),
  };
}

/** 解析 `navigator.credentials.get()` 的结果 → `uvProof`（服务端 verifyUvProof 的入参）。 */
export async function finishUvAssertion(cred, { challenge, origin } = {}) {
  if (!cred || !cred.response) throw ERR('CKXK_UV_PROOF_MALFORMED', 'get() 没有返回 credential');
  const { authenticatorData, clientDataJSON, signature } = cred.response;
  if (!authenticatorData || !clientDataJSON || !signature) {
    throw ERR('CKXK_UV_PROOF_MALFORMED', '断言缺少 authenticatorData / clientDataJSON / signature');
  }
  const ad = new Uint8Array(authenticatorData);
  /* 本机先挡一层：服务端还会再验一遍。这里挡是为了给用户一句人话，而不是等 401。 */
  if (!(ad[32] & UV_FLAG)) throw ERR('CKXK_UV_NOT_PRESENT', '设备没有完成用户验证（指纹/面容/系统密码）');
  const cd = new Uint8Array(clientDataJSON);
  /* packUvProof 吃的是「整份 PublicKeyCredential」的形状（response.*），不是三个扁平字段。 */
  const proof = packUvProof({ response: { authenticatorData: ad, clientDataJSON: cd, signature: new Uint8Array(signature) } });
  if (!proof) throw ERR('CKXK_UV_PROOF_MALFORMED', '无法打包断言（字段缺失或不是 ArrayBuffer）');
  if (challenge || origin) {
    /* 只做「自检」：把服务端要验的上下文先按同一口径自查一遍，避免白跑一次往返。 */
    try {
      const cdJson = JSON.parse(new TextDecoder().decode(cd));
      if (challenge && cdJson.challenge !== challenge) throw ERR('CKXK_UV_CHALLENGE_MISMATCH', '断言的 challenge 与本次不符');
      if (origin && cdJson.origin !== origin) throw ERR('CKXK_UV_ORIGIN_MISMATCH', '断言的 origin 与本次不符');
    } catch (e) {
      if (e && e.code) throw e;
      throw ERR('CKXK_UV_PROOF_MALFORMED', 'clientDataJSON 不是合法 JSON');
    }
  }
  return proof;
}

/**
 * 服务端一步到位：已经登记过 uvPub 就必验；没登记就按你的策略（requireUv）决定。
 * 这是给 RP 的 10 行接入版，内部就是 verifyUvProof。
 */
export async function enforceUvProof({ cred, proof, rpId, challenge, origin, requireUv = false }) {
  if (!cred?.uvPub) {
    if (requireUv) return { ok: false, code: 'CKXK_UV_NOT_REGISTERED' };
    return { ok: true, uv: false, skipped: 'not-registered' };
  }
  if (!proof) return { ok: false, code: 'CKXK_UV_NOT_PRESENT' };
  return verifyUvProof({
    uvPub: cred.uvPub,
    uvAlg: cred.uvAlg,
    uvPubFingerprint: cred.uvFp,
    proof,
    rpId,
    challenge,
    origin,
  });
}

/* ------------------------------------------------------------------ iframe 协议 */

/** 父页 → 桥。`origin` 由父页在 postMessage 的 targetOrigin 里给出，不放在消息体里当授权凭据。 */
export function encodeBridgeRequest({ op, rpId, challenge, credentialId, origin, prfSalt }) {
  if (!['register', 'assert', 'caps'].includes(op)) throw ERR('CKXK_UV_BRIDGE_BAD_OP', `未知操作：${op}`);
  return { channel: UV_BRIDGE_CHANNEL, op, rpId, challenge, credentialId, origin, prfSalt };
}

/** 桥 → 父页。失败也返回结构体，不抛（postMessage 边界上抛异常会静默）。 */
export function encodeBridgeResponse(ok, payload) {
  return ok
    ? { channel: UV_BRIDGE_CHANNEL, ok: true, ...payload }
    : { channel: UV_BRIDGE_CHANNEL, ok: false, code: payload?.code || 'CKXK_UV_FAILED', message: payload?.message || '' };
}

/**
 * 父页侧校验：只接受**你指定的那个 origin** 发来的、通道名对得上的消息。
 * `event.origin` 是浏览器填的，不可伪造；**不要**用消息体里的 origin 做授权判断。
 */
export function acceptBridgeMessage(event, expectedOrigin) {
  if (!event || event.origin !== expectedOrigin) return null;
  const d = event.data;
  if (!d || typeof d !== 'object' || d.channel !== UV_BRIDGE_CHANNEL) return null;
  return d;
}

export default {
  UV_BRIDGE_VERSION,
  UV_BRIDGE_CHANNEL,
  UV_BRIDGE_CAPS,
  beginUvRegistration,
  beginUvAssertion,
  finishUvRegistration,
  finishUvAssertion,
  enforceUvProof,
  assertRpIdForOrigin,
  encodeBridgeRequest,
  encodeBridgeResponse,
  acceptBridgeMessage,
};
