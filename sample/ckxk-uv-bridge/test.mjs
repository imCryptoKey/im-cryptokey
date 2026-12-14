#!/usr/bin/env node
/**
 * test.mjs —— 桥的契约测试（无需浏览器，零依赖）。
 *
 * 两段：
 *   ① 纯函数：rpId 归属校验、参数构造、postMessage 边界
 *   ② **真 HTTP 端到端**：起 server.mjs，用软件模拟的平台认证器走
 *      /api/challenge → /api/bind → /api/login，断言服务端真的验了 UV 位与挑战，
 *      并且**同一挑战重放必被拒**（一次性认领）。
 *
 * 这里模拟的是「平台认证器」——真 Ed25519 / 真 ES256 密钥、真 authData、真签名。
 * 浏览器里那一步需要真指纹，但它调用的参数与这里完全同构（见 bridge.js）。
 */

import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { assertRpIdForOrigin, beginUvAssertion, finishUvAssertion, finishUvRegistration, enforceUvProof, encodeBridgeRequest, acceptBridgeMessage, UV_BRIDGE_CHANNEL } from '../../src/uvbridge.js';
import { UV_FLAG, publicKeyFingerprintLocal } from '../../src/uvproof.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const b64u = (b) => Buffer.from(b).toString('base64url');
const sha256 = async (b) => new Uint8Array(await crypto.subtle.digest('SHA-256', b));
const cat = (...arrs) => { const n = arrs.reduce((s, a) => s + a.length, 0); const o = new Uint8Array(n); let k = 0; for (const a of arrs) { o.set(a, k); k += a.length; } return o; };

let pass = 0, fail = 0;
const ok = (name, cond, detail = '') => {
  if (cond) { pass++; console.log(`  ✅ ${name}${detail ? `  — ${detail}` : ''}`); }
  else { fail++; console.log(`  ❌ ${name}${detail ? `  — ${detail}` : ''}`); }
};

/* ---------------------------------------------------------------- CBOR（造 attestationObject 用） */
function cborEncode(entries) {
  const parts = [];
  const head = (major, n) => {
    if (n < 24) parts.push((major << 5) | n);
    else if (n < 256) parts.push((major << 5) | 24, n);
    else if (n < 65536) parts.push((major << 5) | 25, (n >> 8) & 0xff, n & 0xff);
    else throw new Error('too big');
  };
  const val = (v) => {
    if (v instanceof Uint8Array) { head(2, v.length); parts.push(...v); }
    else if (typeof v === 'string') { const b = new TextEncoder().encode(v); head(3, b.length); parts.push(...b); }
    else if (v >= 0) head(0, v);
    else head(1, -1 - v);
  };
  head(5, entries.length);
  for (const [k, v] of entries) { val(k); val(v); }
  return new Uint8Array(parts);
}

async function makeAuthenticator(alg) {
  if (alg === 'Ed25519') {
    const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
    return { alg, kp, raw, cose: cborEncode([[1, 1], [3, -8], [-1, 6], [-2, raw]]) };
  }
  const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const raw = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  return { alg, kp, raw, cose: cborEncode([[1, 2], [3, -7], [-1, 1], [-2, raw.slice(1, 33)], [-3, raw.slice(33, 65)]]) };
}

/** 造一个真 attestationObject：CBOR {fmt:'none', attStmt:{}, authData}。 */
async function makeAttestationObject(auth, rpId) {
  const rpHash = await sha256(new TextEncoder().encode(rpId));
  const cid = crypto.getRandomValues(new Uint8Array(16));
  const ad = new Uint8Array(37 + 16 + 2 + cid.length + auth.cose.length);
  ad.set(rpHash, 0);
  ad[32] = 0x41 | UV_FLAG;                       // AT | UV
  new DataView(ad.buffer).setUint32(33, 0);
  ad.set(new Uint8Array(16), 37);                 // aaguid
  new DataView(ad.buffer).setUint16(53, cid.length);
  ad.set(cid, 55);
  ad.set(auth.cose, 55 + cid.length);
  /* {fmt, attStmt, authData} —— 用简写编码：3 元素 map，键是字符串 */
  const fmt = new TextEncoder().encode('none');
  const parts = [0xa3, 0x63, ...new TextEncoder().encode('fmt'), 0x64, ...fmt,
    0x67, ...new TextEncoder().encode('attStmt'), 0xa0,
    0x68, ...new TextEncoder().encode('authData')];
  const headLen = (n) => (n < 24 ? [0x40 | n] : n < 256 ? [0x58, n] : [0x59, (n >> 8) & 0xff, n & 0xff]);
  return new Uint8Array([...parts, ...headLen(ad.length), ...ad]);
}

/** Node 的 WebCrypto 给出 raw(r‖s)，浏览器的 WebAuthn 给 DER —— 这里转成 DER 以匹配浏览器形态。 */
function rawToDer(raw, size = 32) {
  const enc = (v) => {
    let i = 0; while (i < v.length - 1 && v[i] === 0) i++;
    let b = v.slice(i);
    if (b[0] & 0x80) b = cat(new Uint8Array([0]), b);
    return cat(new Uint8Array([0x02, b.length]), b);
  };
  const body = cat(enc(raw.slice(0, size)), enc(raw.slice(size)));
  return cat(new Uint8Array([0x30, body.length]), body);
}

async function makeAssertion(auth, { challenge, rpId, origin, uv = true, cid, signCount = 1 }) {
  const rpHash = await sha256(new TextEncoder().encode(rpId));
  const authData = new Uint8Array(37);
  authData.set(rpHash, 0);
  authData[32] = 0x01 | (uv ? UV_FLAG : 0);
  new DataView(authData.buffer).setUint32(33, signCount);
  const cd = new TextEncoder().encode(JSON.stringify({ type: 'webauthn.get', challenge, origin }));
  const cdHash = await sha256(cd);
  const signed = cat(authData, cdHash);
  const sigRaw = new Uint8Array(await crypto.subtle.sign(
    auth.alg === 'Ed25519' ? { name: 'Ed25519' } : { name: 'ECDSA', hash: 'SHA-256' },
    auth.kp.privateKey,
    signed,
  ));
  /* Node 的 ECDSA 输出 64 字节 raw；浏览器的 WebAuthn 给 DER。统一成 DER。 */
  const sig = auth.alg === 'ES256' ? rawToDer(sigRaw) : sigRaw;
  /* 两种字段名都给出：WebAuthn 原生叫 authenticatorData，uvProof 里叫 authData。
     这不是宽容，是防止「同一个签名换个键名就验不过」这种低级错误在示例里被固化。 */
  const a = b64u(authData);
  return { authData: a, authenticatorData: a, clientDataJSON: b64u(cd), signature: b64u(sig) };
}

/* ================================================================ ① 纯函数 */

console.log('\n① rpId 归属校验（浏览器规则的可读版）');
ok('localhost 用自己的 host 合法', assertRpIdForOrigin('localhost', 'http://localhost:8788') === true);
ok('父域可为子域出断言', assertRpIdForOrigin('example.com', 'https://app.example.com') === true);
ok('同域合法', assertRpIdForOrigin('app.example.com', 'https://app.example.com') === true);
try { assertRpIdForOrigin('cryptokey.im', 'https://aiplayer.im'); ok('跨可注册域必须抛错', false); }
catch (e) { ok('跨可注册域必须抛错', e.code === 'CKXK_UV_RP_NOT_SUFFIX', e.code); }
try { assertRpIdForOrigin('aiplayer.com', 'https://aiplayer.im'); ok('后缀相似但不同域必须抛错', false); }
catch (e) { ok('后缀相似但不同域必须抛错', e.code === 'CKXK_UV_RP_NOT_SUFFIX'); }

console.log('\n② 参数构造');
const aopts = beginUvAssertion({ rpId: 'app.example.com', challenge: b64u(crypto.randomBytes(32)), credentialId: b64u(crypto.randomBytes(16)), origin: 'https://app.example.com' });
ok('userVerification=required', aopts.publicKey.userVerification === 'required');
ok('allowCredentials 指向那把钥', aopts.publicKey.allowCredentials?.[0]?.id?.length === 16);
try { beginUvAssertion({ rpId: 'x.example', challenge: 'AA', origin: 'https://y.example' }); ok('构造期先挡跨域 rpId', false); }
catch (e) { ok('构造期先挡跨域 rpId', e.code === 'CKXK_UV_RP_NOT_SUFFIX'); }

console.log('\n③ postMessage 边界');
const req = encodeBridgeRequest({ op: 'assert', rpId: 'app.example.com', challenge: 'AA', origin: 'https://app.example.com' });
ok('通道名固定', req.channel === UV_BRIDGE_CHANNEL);
ok('非白名单 op 抛错', (() => { try { encodeBridgeRequest({ op: 'steal' }); return false; } catch { return true; } })());
ok('源 origin 不符的消息被丢弃', acceptBridgeMessage({ origin: 'https://evil.example', data: { channel: UV_BRIDGE_CHANNEL, ok: true } }, 'https://app.example.com') === null);
ok('通道名不符的消息被丢弃', acceptBridgeMessage({ origin: 'https://app.example.com', data: { channel: 'x' } }, 'https://app.example.com') === null);
ok('正确消息被接受', acceptBridgeMessage({ origin: 'https://app.example.com', data: { channel: UV_BRIDGE_CHANNEL, ok: true } }, 'https://app.example.com')?.ok === true);

console.log('\n④ finish* 的本机前置检查');
const auth = await makeAuthenticator('ES256');
{
  const uvOff = await makeAssertion(auth, { challenge: 'AA', rpId: 'localhost', origin: 'http://localhost:8788', uv: false });
  const cred = { response: { authenticatorData: Buffer.from(uvOff.authenticatorData, 'base64url'), clientDataJSON: Buffer.from(uvOff.clientDataJSON, 'base64url'), signature: Buffer.from(uvOff.signature, 'base64url') } };
  try { await finishUvAssertion(cred, { challenge: 'AA', origin: 'http://localhost:8788' }); ok('UV 位=0 → 本机先拒', false); }
  catch (e) { ok('UV 位=0 → 本机先拒', e.code === 'CKXK_UV_NOT_PRESENT'); }
}
{
  const good = await makeAssertion(auth, { challenge: 'AA', rpId: 'localhost', origin: 'http://localhost:8788' });
  const cred = { response: { authenticatorData: Buffer.from(good.authenticatorData, 'base64url'), clientDataJSON: Buffer.from(good.clientDataJSON, 'base64url'), signature: Buffer.from(good.signature, 'base64url') } };
  const p = await finishUvAssertion(cred, { challenge: 'AA', origin: 'http://localhost:8788' });
  ok('正常断言 → 产出 uvProof 三件套', !!(p.authData && p.clientDataJSON && p.signature));
  try { await finishUvAssertion(cred, { challenge: 'BB', origin: 'http://localhost:8788' }); ok('挑战不符 → 本机先拒', false); }
  catch (e) { ok('挑战不符 → 本机先拒', e.code === 'CKXK_UV_CHALLENGE_MISMATCH'); }
  try { await finishUvAssertion(cred, { challenge: 'AA', origin: 'https://evil.example' }); ok('origin 不符 → 本机先拒', false); }
  catch (e) { ok('origin 不符 → 本机先拒', e.code === 'CKXK_UV_ORIGIN_MISMATCH'); }
}
{
  const att = await makeAttestationObject(auth, 'localhost');
  const reg = await finishUvRegistration({ response: { attestationObject: att.buffer }, rawId: crypto.getRandomValues(new Uint8Array(16)).buffer });
  ok('finishUvRegistration 解析出 ES256 公钥', reg.uvAlg === 'ES256' && Buffer.from(reg.uvPub, 'base64url').length === 65);
  ok('登记时给出可核对指纹', /^[A-Z2-7]{4}-[A-Z2-7]{4}$/.test(reg.uvFp), reg.uvFp);
}

console.log('\n⑤ enforceUvProof 的三条策略');
const goodProof = await makeAssertion(auth, { challenge: 'CC', rpId: 'localhost', origin: 'http://localhost:8788' });
const uvPub = b64u(auth.raw);
const fp = await publicKeyFingerprintLocal(auth.raw);
{
  const r = await enforceUvProof({ cred: {}, proof: goodProof, rpId: 'localhost', challenge: 'CC', origin: 'http://localhost:8788', requireUv: true });
  ok('未登记 + 要求强档 → 拒', r.code === 'CKXK_UV_NOT_REGISTERED', r.code);
}
{
  const r = await enforceUvProof({ cred: {}, rpId: 'localhost', challenge: 'CC', origin: 'http://localhost:8788' });
  ok('未登记 + 不要求 → 放行且标明跳过', r.ok === true && r.uv === false, r.skipped);
}
{
  const r = await enforceUvProof({ cred: { uvPub, uvAlg: 'ES256', uvFp: fp }, rpId: 'localhost', challenge: 'CC', origin: 'http://localhost:8788' });
  ok('已登记 + 无证明 → 拒（不静默降级）', r.code === 'CKXK_UV_NOT_PRESENT', r.code);
}
{
  const r = await enforceUvProof({ cred: { uvPub, uvAlg: 'ES256', uvFp: fp }, proof: goodProof, rpId: 'localhost', challenge: 'CC', origin: 'http://localhost:8788' });
  ok('已登记 + 正确证明 → 通过', r.ok === true && r.uv === true, r.ok ? '' : `${r.code}`);
}

/* ================================================================ ⑥ 真 HTTP 端到端 */

console.log('\n⑥ 真 HTTP：起 server.mjs，走 challenge → bind → login');

const PORT = 18000 + Math.floor(Math.random() * 900);
const base = `http://localhost:${PORT}`;
const child = spawn(process.execPath, [path.join(HERE, 'server.mjs')], {
  env: { ...process.env, PORT: String(PORT), RP_ID: 'localhost', RP_ORIGIN: base },
  stdio: ['ignore', 'pipe', 'pipe'],
});
const logs = [];
child.stdout.on('data', (d) => logs.push(String(d)));
child.stderr.on('data', (d) => logs.push(String(d)));

const post = async (p, body) => {
  const res = await fetch(base + p, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body || {}) });
  return { status: res.status, json: await res.json().catch(() => ({})) };
};

try {
  /* 等服务起来 */
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(base + '/api/challenge', { method: 'POST' }); if (r.ok) break; } catch { /* retry */ }
    await new Promise((r) => setTimeout(r, 100));
  }

  const ch = await post('/api/challenge');
  ok('服务端下发挑战（rpId=localhost）', ch.status === 200 && ch.json.rpId === 'localhost', ch.json.rpId);

  const authHttp = await makeAuthenticator('ES256');
  const att = await makeAttestationObject(authHttp, 'localhost');
  const cid = b64u(crypto.getRandomValues(new Uint8Array(16)));
  const bind = await post('/api/bind', { credentialId: cid, attestationObject: b64u(att) });
  ok('/api/bind 登记成功并回指纹', bind.status === 200 && !!bind.json.uvFp, bind.json.uvFp);

  const p1 = await makeAssertion(authHttp, { challenge: ch.json.challenge, rpId: 'localhost', origin: base });
  const good = await post('/api/login', { sid: ch.json.sid, credentialId: cid, uvProof: p1 });
  ok('/api/login 强档通过（服务端验签 + UV 位）', good.status === 200 && good.json.uv === true);

  const replay = await post('/api/login', { sid: ch.json.sid, credentialId: cid, uvProof: p1 });
  ok('同一挑战重放被拒（一次性认领）', replay.status === 401, String(replay.status));

  const ch2 = await post('/api/challenge');
  const p2 = await makeAssertion(authHttp, { challenge: 'not-the-challenge', rpId: 'localhost', origin: base });
  const wrongChal = await post('/api/login', { sid: ch2.json.sid, credentialId: cid, uvProof: p2 });
  ok('挑战不符被拒', wrongChal.status === 401 && wrongChal.json.error === 'CKXK_ASSERTION_INVALID');

  const ch3 = await post('/api/challenge');
  const p3 = await makeAssertion(authHttp, { challenge: ch3.json.challenge, rpId: 'localhost', origin: base, uv: false });
  const noUv = await post('/api/login', { sid: ch3.json.sid, credentialId: cid, uvProof: p3 });
  ok('无人在场（UV=0）被拒', noUv.status === 401);

  const ch4 = await post('/api/challenge');
  const other = await makeAuthenticator('ES256');
  const p4 = await makeAssertion(other, { challenge: ch4.json.challenge, rpId: 'localhost', origin: base });
  const swapped = await post('/api/login', { sid: ch4.json.sid, credentialId: cid, uvProof: p4 });
  ok('换钥冒名被拒（用登记公钥验签）', swapped.status === 401);

  /* 服务端日志里必须能找到 rpId / authData 前 32 字节 / 期望哈希（外部核查者要的字段） */
  await new Promise((r) => setTimeout(r, 200));
  const text = logs.join('');
  ok('服务端日志含 rpId', text.includes('"rpId":"localhost"'));
  ok('服务端日志含 authData 前 32 字节', /"rpIdHashInAuthData":"[0-9a-f]{64}"/.test(text));
  ok('服务端日志含期望 rpIdHash', /"expectedRpIdHash":"[0-9a-f]{64}"/.test(text));
  ok('日志里成功与失败都有记录', text.includes('login-uv-ok') && text.includes('login-uv-fail'));

  if (process.env.SHOW_SERVER_LOG) {
    console.log('\n--- server.mjs 日志 ---');
    console.log(text.trim().split('\n').slice(-6).join('\n'));
  }
} finally {
  child.kill();
}

console.log(`\nTOTAL: ${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 2);
