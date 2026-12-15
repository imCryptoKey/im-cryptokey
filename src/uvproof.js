/**
 * uvproof.js —— 让「在场证明」变成**服务端可验证**的东西（协议层，零依赖，浏览器 + Node 通用）。
 *
 * 为什么需要它（2026-12-14 接入方 RFP A-1）：
 *   旧口径是「UV 位只在客户端验，服务端拿不到」——这被正确地判为结构性缺口。
 *   但 WebAuthn 平台认证器的断言**本来就是可被服务端验证的**，前提是：
 *     ① 配对时把平台认证器的**公钥**登记到 RP（attestationObject 里的 COSE 公钥）；
 *     ② 每次 step-up 用该认证器签一个**绑定本次挑战**的断言；
 *     ③ RP 用登记的公钥验签 + 查 UV 位 + 查 rpIdHash + 查 clientData 里的挑战/origin。
 *
 *   这跟任何服务端验证 WebAuthn 的强度**同级**：服务端验的是「配对时登记的那台设备的安全芯片
 *   签了这次挑战，并且它声称做了用户验证」。差别只在「我们不声称能证明那是一具人类肉身」——
 *   任何平台都不声称这一点（它们验的也是认证器自报的 UV 位）。
 *
 * 绑定关系（三层，缺一不可）：
 *   平台私钥签名覆盖 → authData ‖ SHA-256(clientDataJSON)
 *   clientDataJSON      → {type:'webauthn.get', challenge:<本次挑战>, origin:<规范 origin>}
 *   authData[0..32]     → SHA-256(rpId)
 *   authData[32] & 0x04 → UV 位
 *
 * 不放进 M 的理由（对 A-1 的 (a) 的等价实现，且更安全）：
 *   uvProof 自身绑定了本次一次性挑战，服务端在消费挑战的同一步校验它 —— 它无法跨挑战重放，
 *   也无法被换成别的一把钥（公钥是配对时登记的）。所以不需要改 M 的字节布局，
 *   也就不会破坏已冻结的向量和已发布的客户端。
 */

export const UV_FLAG = 0x04;
export const AT_FLAG = 0x40;
export const ED_FLAG = 0x80;

/* ---------------------------------------------------------------- CBOR（够用即可）
 * attestationObject 是 CBOR map；credentialPublicKey 是 COSE_Key（CBOR map）。
 * 只实现 definite-length 的必要类型，遇到 indefinite/浮点/tag 直接抛（不猜）。 */

export class CborError extends Error {
  constructor(msg) { super(msg); this.name = 'CborError'; this.code = 'CKXK_CBOR_INVALID'; }
}

function readUint(buf, off, n) {
  let v = 0;
  for (let i = 0; i < n; i++) v = v * 256 + buf[off + i];
  return v;
}

/** @returns {{value:any, offset:number}} */
export function decodeCbor(buf, offset = 0) {
  if (offset >= buf.length) throw new CborError('eof');
  const b = buf[offset];
  const major = b >> 5;
  const ai = b & 0x1f;
  let off = offset + 1;
  let len;
  if (ai < 24) len = ai;
  else if (ai === 24) { len = readUint(buf, off, 1); off += 1; }
  else if (ai === 25) { len = readUint(buf, off, 2); off += 2; }
  else if (ai === 26) { len = readUint(buf, off, 4); off += 4; }
  else if (ai === 27) { len = readUint(buf, off, 8); off += 8; }
  else throw new CborError(`unsupported additional info ${ai}`);

  switch (major) {
    case 0: return { value: len, offset: off };
    case 1: return { value: -1 - len, offset: off };
    case 2: {
      if (off + len > buf.length) throw new CborError('bytes overrun');
      return { value: buf.slice(off, off + len), offset: off + len };
    }
    case 3: {
      if (off + len > buf.length) throw new CborError('text overrun');
      return { value: new TextDecoder().decode(buf.slice(off, off + len)), offset: off + len };
    }
    case 4: {
      const arr = [];
      for (let i = 0; i < len; i++) { const r = decodeCbor(buf, off); arr.push(r.value); off = r.offset; }
      return { value: arr, offset: off };
    }
    case 5: {
      const map = new Map();
      for (let i = 0; i < len; i++) {
        const k = decodeCbor(buf, off); off = k.offset;
        const v = decodeCbor(buf, off); off = v.offset;
        map.set(k.value, v.value);
      }
      return { value: map, offset: off };
    }
    case 7: {
      if (len === 20) return { value: false, offset: off };
      if (len === 21) return { value: true, offset: off };
      if (len === 22) return { value: null, offset: off };
      throw new CborError('unsupported simple value');
    }
    default: throw new CborError(`unsupported major ${major}`);
  }
}

/* ---------------------------------------------------------------- 公钥解析 */

/** COSE_Key → {alg, raw}（raw 为 raw 公钥字节，可直接 import）。
 * 支持 ES256(P-256) 与 EdDSA(Ed25519)；其余返回 {unsupported:true}。 */
export function coseToRaw(cose) {
  if (!(cose instanceof Map)) return { unsupported: 'not-a-map' };
  const kty = cose.get(1);
  const alg = cose.get(3);
  const crv = cose.get(-1);
  const x = cose.get(-2);
  const y = cose.get(-3);

  /* OKP / Ed25519：kty=1(OKP), alg=-8(EdDSA), crv=6(Ed25519) */
  if (kty === 1 && alg === -8 && crv === 6 && x instanceof Uint8Array && x.length === 32) {
    return { alg: 'Ed25519', raw: x, coseAlg: -8 };
  }
  /* EC2 / P-256：kty=2(EC2), alg=-7(ES256), crv=1(P-256) */
  if (kty === 2 && alg === -7 && crv === 1 && x instanceof Uint8Array && y instanceof Uint8Array
      && x.length === 32 && y.length === 32) {
    const raw = new Uint8Array(65);
    raw[0] = 0x04; raw.set(x, 1); raw.set(y, 33);
    return { alg: 'ES256', raw, coseAlg: -7 };
  }
  return { unsupported: `kty=${kty} alg=${alg} crv=${crv}` };
}

/** 从 attestationObject 里取 credentialPublicKey（配对时登记用）。
 * @returns {{alg:string, raw:Uint8Array, credId:Uint8Array, rpIdHash:Uint8Array} | {unsupported:string}} */
export function parseAttestation(attestationObject) {
  const buf = attestationObject instanceof Uint8Array ? attestationObject : new Uint8Array(attestationObject);
  let att;
  try { att = decodeCbor(buf).value; } catch (e) { return { unsupported: `cbor:${e.message}` }; }
  if (!(att instanceof Map)) return { unsupported: 'not-a-map' };
  const authData = att.get('authData');
  if (!(authData instanceof Uint8Array)) return { unsupported: 'no-authData' };
  return parseAuthData(authData);
}

/** 解析 authenticatorData（WebAuthn §6.1）。 */
export function parseAuthData(authData) {
  if (!(authData instanceof Uint8Array) || authData.length < 37) return { unsupported: 'too-short' };
  const rpIdHash = authData.slice(0, 32);
  const flags = authData[32];
  const signCount = readUint(authData, 33, 4);
  const out = { rpIdHash, flags, signCount, uv: (flags & UV_FLAG) !== 0 };
  if ((flags & AT_FLAG) === 0) return out; // 断言（无 attested credential data）

  let off = 37 + 16; // aaguid
  if (off + 2 > authData.length) return { unsupported: 'truncated-aaguid' };
  const credIdLen = readUint(authData, off, 2); off += 2;
  if (off + credIdLen > authData.length) return { unsupported: 'truncated-credId' };
  out.credId = authData.slice(off, off + credIdLen); off += credIdLen;
  if (off >= authData.length) return { unsupported: 'no-public-key' };
  let cose;
  try { const r = decodeCbor(authData, off); cose = r.value; } catch (e) { return { unsupported: `cose-cbor:${e.message}` }; }
  const key = coseToRaw(cose);
  if (key.unsupported) return { unsupported: `cose:${key.unsupported}` };
  return { ...out, alg: key.alg, raw: key.raw, coseAlg: key.coseAlg };
}

/* ---------------------------------------------------------------- 验签 */

/* base64url 用 atob/btoa 而不是 Buffer：本模块要同时跑在浏览器、Node、Cloudflare Workers
   （Workers 只有开了 nodejs_compat 才有 Buffer；不依赖它就没有这个隐性前提）。 */
const b64u = (b) => {
  let s = '';
  const bytes = b instanceof Uint8Array ? b : new Uint8Array(b);
  for (const x of bytes) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
const unb64u = (s) => {
  const t = String(s).replace(/-/g, '+').replace(/_/g, '/');
  const pad = t.length % 4 ? '='.repeat(4 - (t.length % 4)) : '';
  const bin = atob(t + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
};
const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
const concat = (...arrs) => {
  const total = arrs.reduce((n, a) => n + a.length, 0);
  const out = new Uint8Array(total);
  let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
};

/** DER(SEQUENCE{INTEGER r, INTEGER s}) → IEEE P1363 raw(r‖s)，每段 size 字节。 */
export function derToRaw(der, size = 32) {
  if (!(der instanceof Uint8Array) || der[0] !== 0x30) throw new CborError('not-a-der-sequence');
  let off = 2;
  if (der[1] & 0x80) off = 2 + (der[1] & 0x7f); // long form length
  const readInt = () => {
    if (der[off] !== 0x02) throw new CborError('expected-INTEGER');
    const len = der[off + 1];
    let start = off + 2;
    let v = der.slice(start, start + len);
    off = start + len;
    while (v.length > size && v[0] === 0) v = v.slice(1);
    if (v.length > size) throw new CborError('integer-too-long');
    const out = new Uint8Array(size);
    out.set(v, size - v.length);
    return out;
  };
  const r = readInt();
  const s = readInt();
  return concat(r, s);
}

async function importUvKey(alg, raw) {
  if (alg === 'Ed25519') {
    return crypto.subtle.importKey('raw', raw, { name: 'Ed25519' }, false, ['verify']);
  }
  if (alg === 'ES256') {
    return crypto.subtle.importKey('raw', raw, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  }
  throw new CborError(`unsupported alg ${alg}`);
}

/**
 * 服务端验「在场证明」。
 *
 * @param {object} p
 * @param {string} p.uvPub        配对时登记的平台公钥（raw，b64u）
 * @param {string} p.uvAlg        'ES256' | 'Ed25519'
 * @param {object} p.proof        {authData, clientDataJSON, signature}（均为 b64u）
 * @param {string} p.rpId         期望的 rpId
 * @param {string} p.challenge    本次挑战（b64u）—— 必须是**一次性**的
 * @param {string} p.origin       期望的规范 origin
 * @param {string} [p.uvPubFingerprint] 登记时的公钥指纹（防登记后被人替换；可选但建议）
 * @param {string} [p.allowTopOrigin]   仅当 RP **故意**在自己页面里用 iframe 时才传：允许的顶层 origin。
 *                                      不传（默认）= 任何带 `topOrigin` 的证明都拒绝（P-b 防 iframe 中继）
 * @returns {Promise<{ok:true, uv:true, signCount:number} | {ok:false, code:string, detail?:string}>}
 */
export async function verifyUvProof({ uvPub, uvAlg, proof, rpId, challenge, origin, uvPubFingerprint, allowTopOrigin }) {
  if (!uvPub || !uvAlg) return { ok: false, code: 'CKXK_UV_NOT_REGISTERED' };
  if (!proof?.authData || !proof?.clientDataJSON || !proof?.signature) return { ok: false, code: 'CKXK_UV_PROOF_MALFORMED' };
  if (!rpId || !challenge || !origin) return { ok: false, code: 'CKXK_UV_CONTEXT_MISSING' };

  let authData, clientDataJSON, signature, uvRaw;
  try {
    authData = unb64u(proof.authData);
    clientDataJSON = unb64u(proof.clientDataJSON);
    signature = unb64u(proof.signature);
    uvRaw = unb64u(uvPub);
  } catch { return { ok: false, code: 'CKXK_UV_PROOF_MALFORMED' }; }

  if (uvPubFingerprint && (await publicKeyFingerprintLocal(uvRaw)) !== uvPubFingerprint) {
    return { ok: false, code: 'CKXK_UV_KEY_SUBSTITUTED' };
  }

  /* ① 绑定 rpId：authData[0..32] == SHA-256(rpId) */
  const wantRp = await sha256(new TextEncoder().encode(rpId));
  if (authData.length < 37 || authData.slice(0, 32).some((b, i) => b !== wantRp[i])) {
    return { ok: false, code: 'CKXK_UV_RP_MISMATCH' };
  }
  /* ② UV 位 */
  const flags = authData[32];
  if ((flags & UV_FLAG) === 0) return { ok: false, code: 'CKXK_UV_NOT_PRESENT' };

  /* ③ clientDataJSON：type / challenge / origin 三项都必须命中 */
  let cd;
  try { cd = JSON.parse(new TextDecoder().decode(clientDataJSON)); } catch { return { ok: false, code: 'CKXK_UV_PROOF_MALFORMED' }; }
  if (cd.type !== 'webauthn.get') return { ok: false, code: 'CKXK_UV_BAD_TYPE' };
  if (cd.challenge !== challenge) return { ok: false, code: 'CKXK_UV_CHALLENGE_MISMATCH' };
  if (cd.origin !== origin) return { ok: false, code: 'CKXK_UV_ORIGIN_MISMATCH' };

  /*
   * ③b P-b：iframe 中继防护。
   *
   * `origin` 只是**发证文档**的 origin —— 攻击者在 evil.com 里 iframe 我们的桥页时，
   * 用户看到的是真 `cryptokey.im` 的提示，`cd.origin` 也是 `https://cryptokey.im`，
   * 只有 `cd.topOrigin` 会暴露 `https://evil.com`（WebAuthn L3 起追究顶层 origin）。
   *
   * 默认口径（最严）：**只要出现 `topOrigin` 就说明被嵌入了** ⇒ 拒绝。
   * 真要在自己页面里用 iframe 的 RP，必须显式传 `allowTopOrigin` 给出允许值 ——
   * 这样「允许被嵌入」是一个需要主动写下来的决定，而不是默认行为。
   */
  if (Object.prototype.hasOwnProperty.call(cd, 'topOrigin')) {
    if (!allowTopOrigin) return { ok: false, code: 'CKXK_UV_TOP_ORIGIN_FORBIDDEN', detail: String(cd.topOrigin) };
    if (cd.topOrigin !== allowTopOrigin) return { ok: false, code: 'CKXK_UV_TOP_ORIGIN_MISMATCH', detail: String(cd.topOrigin) };
  }

  /* ④ 用已登记的公钥验签：signature over authData ‖ SHA-256(clientDataJSON) */
  const cdHash = await sha256(clientDataJSON);
  const signed = concat(authData, cdHash);
  try {
    const key = await importUvKey(uvAlg, uvRaw);
    let ok;
    if (uvAlg === 'ES256') {
      let rawSig;
      try { rawSig = derToRaw(signature, 32); } catch { return { ok: false, code: 'CKXK_UV_BAD_SIGNATURE' }; }
      ok = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, rawSig, signed);
    } else {
      ok = await crypto.subtle.verify({ name: 'Ed25519' }, key, signature, signed);
    }
    if (!ok) return { ok: false, code: 'CKXK_UV_BAD_SIGNATURE' };
  } catch (e) {
    return { ok: false, code: 'CKXK_UV_VERIFY_FAILED', detail: String(e?.message || e) };
  }

  return { ok: true, uv: true, signCount: readUint(authData, 33, 4) };
}

/** 平台公钥指纹（登记时给用户核对 + 服务端防替换）。 */
export async function publicKeyFingerprintLocal(rawPub) {
  const bytes = rawPub instanceof Uint8Array ? rawPub : unb64u(rawPub);
  const digest = await sha256(bytes);
  const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0, value = 0, out = '';
  for (const b of digest.slice(0, 8)) {
    value = (value << 8) | b; bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  return `${out.slice(0, 4)}-${out.slice(4, 8)}`;
}

/** keyer 侧：把浏览器 assertion 整理成载荷里的 uvProof（b64u 三件套）。 */
export function packUvProof(assertion) {
  const authData = assertion?.response?.authenticatorData;
  const clientDataJSON = assertion?.response?.clientDataJSON;
  const signature = assertion?.response?.signature;
  if (!authData || !clientDataJSON || !signature) return null;
  return {
    authData: b64u(new Uint8Array(authData)),
    clientDataJSON: b64u(new Uint8Array(clientDataJSON)),
    signature: b64u(new Uint8Array(signature)),
  };
}

export { b64u, unb64u };
