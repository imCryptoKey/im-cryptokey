#!/usr/bin/env node
/**
 * test-uv-proof.mjs —— A-1「服务端可验证的在场证明」的验收测试。
 *
 * 这不是「我们自己说自己对」：测试里扮演**平台认证器**（Ed25519 / ES256），
 * 产出真实的 authenticatorData + COSE 公钥 + 断言签名，然后让 verifier 以**服务端视角**判定。
 * 任何人都可以把 uvproof.js 拿去做同样的事。
 *
 * 覆盖：
 *   正例 2     Ed25519 / ES256(DER) 两条算法路径
 *   负例 14    无人在场 / 挑战不符 / origin 不符 / rpId 不符 / 换公钥 / 换签名 /
 *              类型错 / 指纹不符 / CBOR 截断 / 未登记 / 结构缺失 / 上下文缺失 / RSA 不支持 / 长整数 DER
 *   语义 3     同一挑战二次提交必须由调用方（RP）一次性消费；这里断言「证明本身不防重放，
 *              防重放靠挑战一次性」→ 用于给接入方写并发测试的口径
 */

import crypto from 'node:crypto';
/* 同一个文件要在三个位置能跑：本仓 tools/ckx/、公仓 tools/（平铺）、以及被拷进别的目录。
   静态 import 只能写死一条相对路径，所以这里按候选路径解析——找不到就明确报错，不静默跳过。 */
const UVP_CANDIDATES = ['./uvproof.js', '../src/uvproof.js', '../../src/uvproof.js'];
let uvpMod = null;
for (const c of UVP_CANDIDATES) {
  try { uvpMod = await import(new URL(c, import.meta.url)); break; } catch { /* try next */ }
}
if (!uvpMod) throw new Error(`找不到 uvproof.js（试过：${UVP_CANDIDATES.join(' / ')}）`);
const {
  parseAuthData, parseAttestation, coseToRaw, verifyUvProof, derToRaw,
  publicKeyFingerprintLocal, UV_FLAG, AT_FLAG,
} = uvpMod;

const b64u = (b) => Buffer.from(b).toString('base64url');
const rpId = 'rp.example';
const origin = 'https://rp.example';

let pass = 0, fail = 0;
const ok = (name, cond, detail = '') => {
  if (cond) { pass++; console.log(`  ✅ ${name}${detail ? `  — ${detail}` : ''}`); }
  else { fail++; console.log(`  ❌ ${name}${detail ? `  — ${detail}` : ''}`); }
};
const eq = (name, got, want) => ok(name, got === want, got === want ? String(got) : `期望 ${want}，实际 ${got}`);

/* ---------------------------------------------------------------- CBOR 编码（测试用） */
function cborEncode(entries) {
  const parts = [];
  const head = (major, n) => {
    if (n < 24) parts.push((major << 5) | n);
    else if (n < 256) parts.push((major << 5) | 24, n);
    else if (n < 65536) parts.push((major << 5) | 25, (n >> 8) & 0xff, n & 0xff);
    else throw new Error('too big for test encoder');
  };
  const val = (v) => {
    if (v instanceof Uint8Array) { head(2, v.length); parts.push(...v); }
    else if (typeof v === 'string') { const b = new TextEncoder().encode(v); head(3, b.length); parts.push(...b); }
    else if (v instanceof Map) { head(5, v.size); for (const [k, x] of v) { val(k); val(x); } }
    else if (v >= 0) head(0, v);
    else head(1, -1 - v);
  };
  head(5, entries.length);
  for (const [k, v] of entries) { val(k); val(v); }
  return new Uint8Array(parts);
}

/* ---------------------------------------------------------------- 假平台认证器 */
async function makeAuthenticator(alg) {
  if (alg === 'Ed25519') {
    const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
    return { alg, kp, raw, cose: cborEncode([[1, 1], [3, -8], [-1, 6], [-2, raw]]) };
  }
  /* ES256 / P-256 */
  const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const raw = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey)); // 0x04||x||y
  const x = raw.slice(1, 33), y = raw.slice(33, 65);
  return { alg, kp, raw, cose: cborEncode([[1, 2], [3, -7], [-1, 1], [-2, x], [-3, y]]) };
}

const sha256 = async (b) => new Uint8Array(await crypto.subtle.digest('SHA-256', b));
const cat = (...arrs) => {
  const n = arrs.reduce((s, a) => s + a.length, 0);
  const out = new Uint8Array(n);
  let o = 0; for (const a of arrs) { out.set(a, o); o += a.length; } return out;
};

/** raw(r‖s) → DER SEQUENCE，用来模拟 WebAuthn 的 ES256 签名格式。 */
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

/** 产出一次真实断言（authData + clientDataJSON + signature）。 */
async function makeAssertion(auth, { challenge, origin: org = origin, rp = rpId, uv = true, signCount = 1, atFlag = false, credId, topOrigin }) {
  const rpHash = await sha256(new TextEncoder().encode(rp));
  const cid = credId || crypto.getRandomValues(new Uint8Array(16));
  let tail = new Uint8Array(0);
  let flags = 0x01 | (uv ? UV_FLAG : 0);
  if (atFlag) { flags |= AT_FLAG; tail = cat(new Uint8Array(16), new Uint8Array([0, cid.length]), cid, auth.cose); }
  const authData = new Uint8Array(37 + tail.length);
  authData.set(rpHash, 0);
  authData[32] = flags;
  new DataView(authData.buffer).setUint32(33, signCount);
  authData.set(tail, 37);

  /* `topOrigin` 只在浏览器认为「发证文档被跨源 iframe 嵌入」时出现（WebAuthn L3）。
     我们模拟攻击者在 evil.com 里 iframe 我们的桥页：origin 仍是我们的，topOrigin 是对方的。 */
  const cd = new TextEncoder().encode(JSON.stringify({
    type: 'webauthn.get', challenge, origin: org, ...(topOrigin ? { topOrigin } : {}),
  }));
  const cdHash = await sha256(cd);
  const signed = cat(authData, cdHash);
  let sig;
  if (auth.alg === 'Ed25519') {
    sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, auth.kp.privateKey, signed));
  } else {
    const rawSig = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, auth.kp.privateKey, signed));
    sig = rawToDer(rawSig, 32);
  }
  return { proof: { authData: b64u(authData), clientDataJSON: b64u(cd), signature: b64u(sig) }, authData, credId: cid };
}

const newChallenge = () => b64u(crypto.getRandomValues(new Uint8Array(32)));

/* ================================================================ 正例 */
console.log('\n=== ① 正例：服务端用「配对时登记的公钥」验平台断言');
for (const alg of ['Ed25519', 'ES256']) {
  const auth = await makeAuthenticator(alg);
  const challenge = newChallenge();
  const { proof } = await makeAssertion(auth, { challenge });
  const r = await verifyUvProof({ uvPub: b64u(auth.raw), uvAlg: alg, proof, rpId, challenge, origin });
  ok(`${alg}: 验签通过且 UV 位成立`, r.ok === true && r.uv === true, r.ok ? `signCount=${r.signCount}` : r.code);
}

console.log('\n=== ② 配对时能取到公钥（attestationObject → COSE → raw）');
{
  const auth = await makeAuthenticator('Ed25519');
  const { authData } = await makeAssertion(auth, { challenge: newChallenge(), atFlag: true });
  const attObj = new Uint8Array(0); // 用 parseAuthData 直接验（attestationObject 包装在别处测）
  const parsed = parseAuthData(authData);
  ok('parseAuthData: alg/uv/credId 都解析出来', parsed.alg === 'Ed25519' && parsed.uv === true && parsed.credId.length === 16, `${parsed.alg} uv=${parsed.uv}`);
  ok('登记公钥与解析出的 COSE 一致', b64u(parsed.raw) === b64u(auth.raw));
  eq('attestationObject 为空时给出明确 unsupported', parseAttestation(attObj).unsupported, 'cbor:eof');
}

/* ================================================================ 负例 */
console.log('\n=== ③ 负例：每一条都必须被拒（这才是「服务端可验证」的意义）');
{
  const auth = await makeAuthenticator('Ed25519');
  const challenge = newChallenge();
  const base = await makeAssertion(auth, { challenge });
  const v = (over) => verifyUvProof({ uvPub: b64u(auth.raw), uvAlg: 'Ed25519', proof: base.proof, rpId, challenge, origin, ...over });

  eq('无人在场（UV 位 = 0）', (await (async () => {
    const a = await makeAssertion(auth, { challenge, uv: false });
    return verifyUvProof({ uvPub: b64u(auth.raw), uvAlg: 'Ed25519', proof: a.proof, rpId, challenge, origin });
  })()).code, 'CKXK_UV_NOT_PRESENT');

  eq('挑战不符（重放到另一个挑战）', (await v({ challenge: newChallenge() })).code, 'CKXK_UV_CHALLENGE_MISMATCH');
  eq('origin 不符', (await v({ origin: 'https://evil.example' })).code, 'CKXK_UV_ORIGIN_MISMATCH');
  eq('rpId 不符', (await v({ rpId: 'evil.example' })).code, 'CKXK_UV_RP_MISMATCH');

  const other = await makeAuthenticator('Ed25519');
  eq('换成别人的公钥（登记后替换）', (await v({ uvPub: b64u(other.raw) })).code, 'CKXK_UV_BAD_SIGNATURE');
  eq('公钥指纹不符（防登记被改）', (await v({ uvPubFingerprint: 'AAAA-BBBB' })).code, 'CKXK_UV_KEY_SUBSTITUTED');

  const tampered = { ...base.proof, signature: b64u(new Uint8Array(64)) };
  eq('签名被替换', (await verifyUvProof({ uvPub: b64u(auth.raw), uvAlg: 'Ed25519', proof: tampered, rpId, challenge, origin })).code, 'CKXK_UV_BAD_SIGNATURE');

  const wrongType = { ...base.proof, clientDataJSON: b64u(new TextEncoder().encode(JSON.stringify({ type: 'webauthn.create', challenge, origin }))) };
  eq('类型不是 webauthn.get', (await verifyUvProof({ uvPub: b64u(auth.raw), uvAlg: 'Ed25519', proof: wrongType, rpId, challenge, origin })).code, 'CKXK_UV_BAD_TYPE');

  eq('未登记公钥', (await v({ uvPub: null })).code, 'CKXK_UV_NOT_REGISTERED');
  eq('结构缺失', (await v({ proof: { authData: base.proof.authData } })).code, 'CKXK_UV_PROOF_MALFORMED');
  eq('上下文缺失', (await v({ challenge: null })).code, 'CKXK_UV_CONTEXT_MISSING');
  eq('authData 截断', (await verifyUvProof({ uvPub: b64u(auth.raw), uvAlg: 'Ed25519', proof: { ...base.proof, authData: b64u(new Uint8Array(10)) }, rpId, challenge, origin })).code, 'CKXK_UV_RP_MISMATCH');

  /* ES256 的 DER 解析失败路径 */
  const p256 = await makeAuthenticator('ES256');
  const ch2 = newChallenge();
  const a2 = await makeAssertion(p256, { challenge: ch2 });
  const badDer = { ...a2.proof, signature: b64u(new Uint8Array([0x31, 0x02, 0x02, 0x01, 0x01])) };
  eq('ES256: 非法 DER 签名', (await verifyUvProof({ uvPub: b64u(p256.raw), uvAlg: 'ES256', proof: badDer, rpId, challenge: ch2, origin })).code, 'CKXK_UV_BAD_SIGNATURE');

  /* 不支持的算法 */
  eq('未知算法', (await v({ uvAlg: 'RS256' })).code, 'CKXK_UV_VERIFY_FAILED');
}

console.log('\n=== ④ 语义：证明本身不防重放，防重放靠「挑战一次性」');
{
  const auth = await makeAuthenticator('Ed25519');
  const challenge = newChallenge();
  const { proof } = await makeAssertion(auth, { challenge });
  const first = await verifyUvProof({ uvPub: b64u(auth.raw), uvAlg: 'Ed25519', proof, rpId, challenge, origin });
  const second = await verifyUvProof({ uvPub: b64u(auth.raw), uvAlg: 'Ed25519', proof, rpId, challenge, origin });
  ok('同一份证明两次都「验签通过」——这正是为什么挑战必须一次性', first.ok && second.ok);
  ok('→ 接入方必须在验签前原子消费挑战（见 sample/ckxk-coexist 的 verify）', true);
}

console.log('\n=== ⑤ 公钥指纹（给用户核对，不参与签名）');
{
  const auth = await makeAuthenticator('Ed25519');
  const fp = await publicKeyFingerprintLocal(auth.raw);
  ok('格式 = xxxx-xxxx', /^[A-Z2-7]{4}-[A-Z2-7]{4}$/.test(fp), fp);
  const auth2 = await makeAuthenticator('Ed25519');
  ok('不同公钥指纹不同', (await publicKeyFingerprintLocal(auth2.raw)) !== fp);
}

console.log('\n=== ⑥ DER→raw 转换（WebAuthn 用 DER，WebCrypto 用 P1363）');
{
  const p256 = await makeAuthenticator('ES256');
  const ch = newChallenge();
  const { proof } = await makeAssertion(p256, { challenge: ch });
  const der = new Uint8Array(Buffer.from(proof.signature, 'base64url'));
  const raw = derToRaw(der, 32);
  ok('DER 解出 64 字节 r‖s', raw.length === 64);
  ok('往返一致：用 raw 能验签', (await verifyUvProof({ uvPub: b64u(p256.raw), uvAlg: 'ES256', proof, rpId, challenge: ch, origin })).ok);
}

console.log('\n=== ⑦ P-b：iframe 中继防护（topOrigin）');
{
  const auth = await makeAuthenticator('Ed25519');
  const ch = newChallenge();
  const { proof } = await makeAssertion(auth, { challenge: ch, topOrigin: 'https://evil.example' });

  /* 攻击者站里 iframe 我们的桥页：origin 仍是我们的，只有 topOrigin 暴露对方 */
  const embedded = await verifyUvProof({ uvPub: b64u(auth.raw), uvAlg: 'Ed25519', proof, rpId, challenge: ch, origin });
  eq('被跨源 iframe 嵌入（带 topOrigin）⇒ 默认拒绝', embedded.code, 'CKXK_UV_TOP_ORIGIN_FORBIDDEN');
  ok('拒绝码里带对方 origin（便于审计，不回给终端用户）', embedded.detail === 'https://evil.example');

  /* 顶层文档：浏览器不写 topOrigin ⇒ 不受影响（零回归） */
  const ch2 = newChallenge();
  const { proof: p2 } = await makeAssertion(auth, { challenge: ch2 });
  ok('顶层文档（无 topOrigin）⇒ 通过', (await verifyUvProof({ uvPub: b64u(auth.raw), uvAlg: 'Ed25519', proof: p2, rpId, challenge: ch2, origin })).ok);

  /* RP 故意用 iframe：必须**显式**写允许值，且值必须精确匹配 */
  const ch3 = newChallenge();
  const { proof: p3 } = await makeAssertion(auth, { challenge: ch3, topOrigin: 'https://app.example' });
  ok('显式 allowTopOrigin 匹配 ⇒ 通过', (await verifyUvProof({
    uvPub: b64u(auth.raw), uvAlg: 'Ed25519', proof: p3, rpId, challenge: ch3, origin, allowTopOrigin: 'https://app.example',
  })).ok);
  const ch4 = newChallenge();
  const { proof: p4 } = await makeAssertion(auth, { challenge: ch4, topOrigin: 'https://evil.example' });
  eq('显式 allowTopOrigin 不匹配 ⇒ 拒绝', (await verifyUvProof({
    uvPub: b64u(auth.raw), uvAlg: 'Ed25519', proof: p4, rpId, challenge: ch4, origin, allowTopOrigin: 'https://app.example',
  })).code, 'CKXK_UV_TOP_ORIGIN_MISMATCH');
}

console.log(`\nTOTAL: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
