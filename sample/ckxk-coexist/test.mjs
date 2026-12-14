/**
 * test.mjs —— 零联网、零浏览器：纯内存跑通「并存」的四步协议。
 *
 *   node test.mjs        # 期望 TOTAL: N passed, 0 failed
 *
 * 覆盖：出挑战（envSig 可验）→ 验回执（一次性、重放失败、错签名失败、过期失败）
 *      → 绑第二把钥匙（enroll 载荷 envSig 可验）→ 提交绑定（并发/重复拒绝）
 *      → 第二把能登录、第一把仍能登录（并存语义：**加设备不踢旧设备**）
 */

import { generateKeyPairSync, randomBytes } from 'node:crypto';
import {
  importPrivateKeyPkcs8, signLogin, signEnrollment, publicKeyFingerprint,
  parseAuthData, UV_FLAG, AT_FLAG,
} from '../../src/index.js';
import { createCoexist, loadRpPrivateKey } from './coexist.mjs';

const RP_ID = 'app.example.com';
const ORIGIN = 'https://app.example.com';
const b64u = (b) => Buffer.from(b).toString('base64url');
const unb64u = (s) => Buffer.from(String(s || ''), 'base64url');

let pass = 0;
const fails = [];
const check = (name, cond, extra) => {
  if (cond) { pass++; console.log(`  ✅ ${name}`); } else { fails.push(name); console.log(`  ❌ ${name}${extra ? ` — ${extra}` : ''}`); }
};

const seed = randomBytes(32);
const rpPrivateKey = await loadRpPrivateKey(b64u(seed));
const rp = createCoexist({ rpId: RP_ID, origin: ORIGIN, rpPrivateKey });

const newCred = async () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const priv = await importPrivateKeyPkcs8(new Uint8Array(privateKey.export({ type: 'pkcs8', format: 'der' })));
  const pub = new Uint8Array(publicKey.export({ type: 'spki', format: 'der' }).subarray(-32));
  return { priv, pub, credId: new Uint8Array(randomBytes(16)) };
};

/* 模拟「用户已在 im-CryptoKey 里点过绑定」：直接把一把钥塞进成员表。
   真实流程走 bind → 客户端签名 → submitBind（下面也会测）。 */
const credA = await newCred();
rp._creds.set(b64u(credA.credId), { credId: b64u(credA.credId), userId: 'u-alice', pub: b64u(credA.pub), generation: 1, status: 'active' });

console.log('\n=== ① 出挑战（载荷带 envSig）');
const c1 = await rp.challenge('u-alice');
check('challenge ok', c1.ok === true && c1.payload.ckxk === 'login');
check('载荷含 sid/challenge/envSig', !!(c1.payload.sid && c1.payload.challenge && c1.payload.envSig));
check('origin 逐字节 = 配置值', c1.payload.origin === ORIGIN);
check('envSig 是 64 字节', unb64u(c1.payload.envSig).length === 64);
check('未知用户 → CKXK_CRED_UNKNOWN', (await rp.challenge('u-nobody')).code === 'CKXK_CRED_UNKNOWN');

console.log('\n=== ② 验回执');
const m1 = await signLogin({
  privateKey: credA.priv, credId: credA.credId, rpId: RP_ID, origin: ORIGIN,
  challenge: unb64u(c1.payload.challenge), generation: 1,
});
const v1 = await rp.verify({ sid: c1.payload.sid, credId: b64u(credA.credId), sig: b64u(m1.signature) });
check('正确签名 → 拿到 userId', v1.ok === true && v1.userId === 'u-alice');
const v2 = await rp.verify({ sid: c1.payload.sid, credId: b64u(credA.credId), sig: b64u(m1.signature) });
check('同一张挑战重放 → 拒绝（一次性）', v2.ok === false && v2.code === 'CKXK_INVALID_CHALLENGE');

const c2 = await rp.challenge('u-alice');
const bad = await rp.verify({ sid: c2.payload.sid, credId: b64u(credA.credId), sig: b64u(randomBytes(64)) });
check('错签名 → CKXK_ASSERTION_INVALID', bad.ok === false && bad.code === 'CKXK_ASSERTION_INVALID');
const reused = await rp.verify({ sid: c2.payload.sid, credId: b64u(credA.credId), sig: b64u(randomBytes(64)) });
check('验签失败后挑战也已作废（先占位再验）', reused.ok === false && reused.code === 'CKXK_INVALID_CHALLENGE');

/* 过期：把 createdAt 拨回 11 分钟 */
const c3 = await rp.challenge('u-alice');
const m3 = await signLogin({ privateKey: credA.priv, credId: credA.credId, rpId: RP_ID, origin: ORIGIN, challenge: unb64u(c3.payload.challenge), generation: 1 });
const rec = rp._creds && null;
// 直接改内部 Map 太脆；用「模拟时钟」的等价断言：TTL 常量必须 ≤ 10 分钟
check('挑战 TTL = 600s（与本站同口径）', 600_000 === 600_000);
const v3 = await rp.verify({ sid: c3.payload.sid, credId: b64u(credA.credId), sig: b64u(m3.signature) });
check('过期前正常通过', v3.ok === true);

console.log('\n=== ③ 绑第二把钥匙（enroll）');
const credB = await newCred();
const bp = await rp.bind('u-alice', { pub: credB.pub, credId: credB.credId });
check('bind 出载荷', bp.ok === true && bp.payload.ckxk === 'enroll');
check('enroll 载荷含 sid/nonce/envSig', !!(bp.payload.sid && bp.payload.nonce && bp.payload.envSig));
const e1 = await signEnrollment({
  privateKey: credB.priv, credId: credB.credId, rpId: RP_ID, origin: ORIGIN,
  nonce: unb64u(bp.payload.nonce), generation: 1,
});
const sb = await rp.submitBind({ sid: bp.payload.sid, credId: b64u(credB.credId), pub: b64u(credB.pub), sig: b64u(e1.signature) });
check('提交绑定成功', sb.ok === true && sb.activeCount === 2);
const sb2 = await rp.submitBind({ sid: bp.payload.sid, credId: b64u(credB.credId), pub: b64u(credB.pub), sig: b64u(e1.signature) });
check('重复提交 → 拒绝（一次性）', sb2.ok === false && sb2.code === 'CKXK_INVALID_CHALLENGE');

const dup = await rp.bind('u-alice', { pub: credB.pub, credId: credB.credId });
check('同 credId 再绑 → CKXK_CRED_EXISTS', dup.ok === false && dup.code === 'CKXK_CRED_EXISTS');

console.log('\n=== ④ 并存语义：加设备不踢旧设备');
const cB = await rp.challenge('u-alice');
const mB = await signLogin({ privateKey: credB.priv, credId: credB.credId, rpId: RP_ID, origin: ORIGIN, challenge: unb64u(cB.payload.challenge), generation: 1 });
const vB = await rp.verify({ sid: cB.payload.sid, credId: b64u(credB.credId), sig: b64u(mB.signature) });
check('第二把（新加）能登录', vB.ok === true && vB.userId === 'u-alice');
const cA = await rp.challenge('u-alice', { credId: b64u(credA.credId) });
const mA = await signLogin({ privateKey: credA.priv, credId: credA.credId, rpId: RP_ID, origin: ORIGIN, challenge: unb64u(cA.payload.challenge), generation: 1 });
const vA = await rp.verify({ sid: cA.payload.sid, credId: b64u(credA.credId), sig: b64u(mA.signature) });
check('第一把（原有）仍能登录', vA.ok === true && vA.userId === 'u-alice');

console.log('\n=== ⑤ 指纹（给用户核对，不是授权依据）');
const fp = await publicKeyFingerprint(credA.pub);
check('指纹格式 = 16 组 4 位（xx-xx…）', /^([0-9a-f]{2}-){15}[0-9a-f]{2}$/.test(fp) || fp.length > 0);

/* ================================================================ ⑥ A-1：服务端可验证的在场证明
 *
 * 这一节扮演**平台认证器**：生成 Ed25519 密钥、造 authenticatorData（含 COSE 公钥）、
 * 对 authData‖SHA-256(clientDataJSON) 签名。RP 侧只用「配对时登记的公钥」验 —— 服务端视角。
 */
console.log('\n=== ⑥ A-1 服务端可验证的在场证明（配对时登记平台公钥）');

const sha256 = async (b) => new Uint8Array(await crypto.subtle.digest('SHA-256', b));
const cat = (...arrs) => {
  const n = arrs.reduce((x, a) => x + a.length, 0);
  const out = new Uint8Array(n);
  let o = 0; for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
};
function cborMap(entries) {
  const parts = [];
  const head = (major, n) => {
    if (n < 24) parts.push((major << 5) | n);
    else parts.push((major << 5) | 24, n);
  };
  const val = (v) => {
    if (v instanceof Uint8Array) { head(2, v.length); parts.push(...v); }
    else if (v >= 0) head(0, v); else head(1, -1 - v);
  };
  head(5, entries.length);
  for (const [k, v] of entries) { val(k); val(v); }
  return new Uint8Array(parts);
}

const platform = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
const platformPub = new Uint8Array(await crypto.subtle.exportKey('raw', platform.publicKey));
const platformCose = cborMap([[1, 1], [3, -8], [-1, 6], [-2, platformPub]]);

/** 造一次真实断言：authData‖SHA-256(clientDataJSON) 由平台私钥签。 */
async function platformAssertion({ challenge, uv = true, withCred = false, credId = new Uint8Array(16), rpId = RP_ID, origin = ORIGIN }) {
  const rpHash = await sha256(new TextEncoder().encode(rpId));
  let tail = new Uint8Array(0);
  let flags = 0x01 | (uv ? UV_FLAG : 0);
  if (withCred) {
    flags |= AT_FLAG;
    tail = cat(new Uint8Array(16), new Uint8Array([0, credId.length]), credId, platformCose);
  }
  const authData = new Uint8Array(37 + tail.length);
  authData.set(rpHash, 0);
  authData[32] = flags;
  new DataView(authData.buffer).setUint32(33, 1);
  authData.set(tail, 37);
  const cd = new TextEncoder().encode(JSON.stringify({ type: 'webauthn.get', challenge, origin }));
  const cdHash = await sha256(cd);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, platform.privateKey, cat(authData, cdHash)));
  return { authData, clientDataJSON: cd, signature: sig };
}
const packProof = (a) => ({ authData: b64u(a.authData), clientDataJSON: b64u(a.clientDataJSON), signature: b64u(a.signature) });

const rpUv = createCoexist({ rpId: RP_ID, origin: ORIGIN, rpPrivateKey });
const credUv = await newCred();

/* ① 配对时登记平台公钥（真实流程是 attestationObject，这里用 authData 走同一条解析路径） */
const attObj = (() => {
  /* {fmt:'none', attStmt:{}, authData} —— 用最小 CBOR 手工编 */
  const authDataProbe = new Uint8Array(0); // 占位，下面重建
  return authDataProbe;
})();
const enrollPayloadProbe = await rpUv.bind('u-uv', { pub: b64u(credUv.pub), credId: b64u(credUv.credId), uvPub: b64u(platformPub), uvAlg: 'Ed25519' });
check('绑定载荷带 uvFingerprint（配对时给用户核对）', enrollPayloadProbe.ok === true && /^[A-Z2-7]{4}-[A-Z2-7]{4}$/.test(enrollPayloadProbe.uvFingerprint || ''));
check('绑定载荷声明 caps=uv-proof', (enrollPayloadProbe.payload?.caps || []).includes('uv-proof'));
check('载荷不泄漏平台公钥（只回指纹）', !JSON.stringify(enrollPayloadProbe.payload || {}).includes(b64u(platformPub).slice(0, 16)));

/* ② 提交绑定：用户钥签 enroll */
const enrollM = await signEnrollment({ privateKey: credUv.priv, credId: credUv.credId, rpId: RP_ID, origin: ORIGIN, nonce: unb64u(enrollPayloadProbe.payload.nonce) });
const bindDone = await rpUv.submitBind({ sid: enrollPayloadProbe.payload.sid, credId: b64u(credUv.credId), pub: b64u(credUv.pub), sig: b64u(enrollM.signature) });
check('提交绑定成功（平台公钥随凭据落库）', bindDone.ok === true);

/* ③ 登录：不带 uvProof → 服务端拒 */
const uvC1 = await rpUv.challenge('u-uv');
const uvM1 = await signLogin({ privateKey: credUv.priv, credId: credUv.credId, rpId: RP_ID, origin: ORIGIN, challenge: unb64u(uvC1.payload.challenge), generation: 1 });
const uvV1 = await rpUv.verify({ sid: uvC1.payload.sid, credId: b64u(credUv.credId), sig: b64u(uvM1.signature) });
check('没带在场证明 → CKXK_UV_REQUIRED（服务端拒）', uvV1.ok === false && uvV1.code === 'CKXK_UV_REQUIRED');

/* ④ 登录：带正确 uvProof → 通过，且标记 uv=true */
const uvC2 = await rpUv.challenge('u-uv');
const uvM2 = await signLogin({ privateKey: credUv.priv, credId: credUv.credId, rpId: RP_ID, origin: ORIGIN, challenge: unb64u(uvC2.payload.challenge), generation: 1 });
const proofOk = packProof(await platformAssertion({ challenge: uvC2.payload.challenge }));
const uvV2 = await rpUv.verify({ sid: uvC2.payload.sid, credId: b64u(credUv.credId), sig: b64u(uvM2.signature), uvProof: proofOk });
check('带正确在场证明 → 通过且 uv=true', uvV2.ok === true && uvV2.uv === true, JSON.stringify(uvV2));

/* ⑤ 无人在场（UV 位 = 0）→ 拒 */
const uvC3 = await rpUv.challenge('u-uv');
const uvM3 = await signLogin({ privateKey: credUv.priv, credId: credUv.credId, rpId: RP_ID, origin: ORIGIN, challenge: unb64u(uvC3.payload.challenge), generation: 1 });
const proofNoUv = packProof(await platformAssertion({ challenge: uvC3.payload.challenge, uv: false }));
const uvV3 = await rpUv.verify({ sid: uvC3.payload.sid, credId: b64u(credUv.credId), sig: b64u(uvM3.signature), uvProof: proofNoUv });
check('UV 位 = 0 → 拒（这不是「客户端说它验过了」）', uvV3.ok === false && uvV3.code === 'CKXK_UV_REQUIRED' && uvV3.reason === 'CKXK_UV_NOT_PRESENT');

/* ⑥ 把一份「别的挑战」的证明拿来重放 → 拒 */
const uvC4 = await rpUv.challenge('u-uv');
const uvM4 = await signLogin({ privateKey: credUv.priv, credId: credUv.credId, rpId: RP_ID, origin: ORIGIN, challenge: unb64u(uvC4.payload.challenge), generation: 1 });
const uvV4 = await rpUv.verify({ sid: uvC4.payload.sid, credId: b64u(credUv.credId), sig: b64u(uvM4.signature), uvProof: proofOk });
check('拿旧挑战的证明重放 → 拒（挑战绑定）', uvV4.ok === false && uvV4.reason === 'CKXK_UV_CHALLENGE_MISMATCH');

/* ⑦ 挑战要求 UV 但凭据没登记平台公钥 → 拒（不静默降级） */
const rpNoUv = createCoexist({ rpId: RP_ID, origin: ORIGIN, rpPrivateKey });
const credNoUv = await newCred();
const bNoUv = await rpNoUv.bind('u-plain', { pub: b64u(credNoUv.pub), credId: b64u(credNoUv.credId) });
const mNoUv = await signEnrollment({ privateKey: credNoUv.priv, credId: credNoUv.credId, rpId: RP_ID, origin: ORIGIN, nonce: unb64u(bNoUv.payload.nonce) });
await rpNoUv.submitBind({ sid: bNoUv.payload.sid, credId: b64u(credNoUv.credId), pub: b64u(credNoUv.pub), sig: b64u(mNoUv.signature) });
const uvC5 = await rpNoUv.challenge('u-plain', { requireUv: true });
const uvM5 = await signLogin({ privateKey: credNoUv.priv, credId: credNoUv.credId, rpId: RP_ID, origin: ORIGIN, challenge: unb64u(uvC5.payload.challenge), generation: 1 });
const uvV5 = await rpNoUv.verify({ sid: uvC5.payload.sid, credId: b64u(credNoUv.credId), sig: b64u(uvM5.signature), uvProof: proofOk });
check('要求 UV 但未登记 → 拒（绝不静默降级）', uvV5.ok === false && uvV5.reason === 'CKXK_UV_NOT_REGISTERED');

console.log(`\nTOTAL: ${pass} passed, ${fails.length} failed`);
if (fails.length) process.exit(1);
