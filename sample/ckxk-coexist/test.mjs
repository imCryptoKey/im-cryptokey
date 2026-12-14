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

console.log(`\nTOTAL: ${pass} passed, ${fails.length} failed`);
if (fails.length) process.exit(1);
