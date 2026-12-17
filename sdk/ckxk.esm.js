/*! @cryptokey/ckxk v0.1.0 — CKX-K reference implementation (protocol v0.4)
 *  Served as a static ESM so integrators can `import` it without npm.
 *  Integrity: /ckx/key/sdk/MANIFEST.json · Docs: /ckx/key/rp.md
 *  Zero dependencies. WebCrypto only (browser or Node >= 20).
 */

// src/uvproof.js
var UV_FLAG = 4;
var AT_FLAG = 64;
var ED_FLAG = 128;
var CborError = class extends Error {
  constructor(msg) {
    super(msg);
    this.name = "CborError";
    this.code = "CKXK_CBOR_INVALID";
  }
};
function readUint(buf, off, n) {
  let v = 0;
  for (let i = 0; i < n; i++) v = v * 256 + buf[off + i];
  return v;
}
function decodeCbor(buf, offset = 0) {
  if (offset >= buf.length) throw new CborError("eof");
  const b = buf[offset];
  const major = b >> 5;
  const ai = b & 31;
  let off = offset + 1;
  let len;
  if (ai < 24) len = ai;
  else if (ai === 24) {
    len = readUint(buf, off, 1);
    off += 1;
  } else if (ai === 25) {
    len = readUint(buf, off, 2);
    off += 2;
  } else if (ai === 26) {
    len = readUint(buf, off, 4);
    off += 4;
  } else if (ai === 27) {
    len = readUint(buf, off, 8);
    off += 8;
  } else throw new CborError(`unsupported additional info ${ai}`);
  switch (major) {
    case 0:
      return { value: len, offset: off };
    case 1:
      return { value: -1 - len, offset: off };
    case 2: {
      if (off + len > buf.length) throw new CborError("bytes overrun");
      return { value: buf.slice(off, off + len), offset: off + len };
    }
    case 3: {
      if (off + len > buf.length) throw new CborError("text overrun");
      return { value: new TextDecoder().decode(buf.slice(off, off + len)), offset: off + len };
    }
    case 4: {
      const arr = [];
      for (let i = 0; i < len; i++) {
        const r = decodeCbor(buf, off);
        arr.push(r.value);
        off = r.offset;
      }
      return { value: arr, offset: off };
    }
    case 5: {
      const map = /* @__PURE__ */ new Map();
      for (let i = 0; i < len; i++) {
        const k = decodeCbor(buf, off);
        off = k.offset;
        const v = decodeCbor(buf, off);
        off = v.offset;
        map.set(k.value, v.value);
      }
      return { value: map, offset: off };
    }
    case 7: {
      if (len === 20) return { value: false, offset: off };
      if (len === 21) return { value: true, offset: off };
      if (len === 22) return { value: null, offset: off };
      throw new CborError("unsupported simple value");
    }
    default:
      throw new CborError(`unsupported major ${major}`);
  }
}
function coseToRaw(cose) {
  if (!(cose instanceof Map)) return { unsupported: "not-a-map" };
  const kty = cose.get(1);
  const alg = cose.get(3);
  const crv = cose.get(-1);
  const x = cose.get(-2);
  const y = cose.get(-3);
  if (kty === 1 && alg === -8 && crv === 6 && x instanceof Uint8Array && x.length === 32) {
    return { alg: "Ed25519", raw: x, coseAlg: -8 };
  }
  if (kty === 2 && alg === -7 && crv === 1 && x instanceof Uint8Array && y instanceof Uint8Array && x.length === 32 && y.length === 32) {
    const raw = new Uint8Array(65);
    raw[0] = 4;
    raw.set(x, 1);
    raw.set(y, 33);
    return { alg: "ES256", raw, coseAlg: -7 };
  }
  return { unsupported: `kty=${kty} alg=${alg} crv=${crv}` };
}
function parseAttestation(attestationObject) {
  const buf = attestationObject instanceof Uint8Array ? attestationObject : new Uint8Array(attestationObject);
  let att;
  try {
    att = decodeCbor(buf).value;
  } catch (e) {
    return { unsupported: `cbor:${e.message}` };
  }
  if (!(att instanceof Map)) return { unsupported: "not-a-map" };
  const authData = att.get("authData");
  if (!(authData instanceof Uint8Array)) return { unsupported: "no-authData" };
  return parseAuthData(authData);
}
function parseAuthData(authData) {
  if (!(authData instanceof Uint8Array) || authData.length < 37) return { unsupported: "too-short" };
  const rpIdHash = authData.slice(0, 32);
  const flags = authData[32];
  const signCount = readUint(authData, 33, 4);
  const out = { rpIdHash, flags, signCount, uv: (flags & UV_FLAG) !== 0 };
  if ((flags & AT_FLAG) === 0) return out;
  let off = 37 + 16;
  if (off + 2 > authData.length) return { unsupported: "truncated-aaguid" };
  const credIdLen = readUint(authData, off, 2);
  off += 2;
  if (off + credIdLen > authData.length) return { unsupported: "truncated-credId" };
  out.credId = authData.slice(off, off + credIdLen);
  off += credIdLen;
  if (off >= authData.length) return { unsupported: "no-public-key" };
  let cose;
  try {
    const r = decodeCbor(authData, off);
    cose = r.value;
  } catch (e) {
    return { unsupported: `cose-cbor:${e.message}` };
  }
  const key = coseToRaw(cose);
  if (key.unsupported) return { unsupported: `cose:${key.unsupported}` };
  return { ...out, alg: key.alg, raw: key.raw, coseAlg: key.coseAlg };
}
var b64u = (b) => {
  let s = "";
  const bytes = b instanceof Uint8Array ? b : new Uint8Array(b);
  for (const x of bytes) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
var unb64u = (s) => {
  const t = String(s).replace(/-/g, "+").replace(/_/g, "/");
  const pad = t.length % 4 ? "=".repeat(4 - t.length % 4) : "";
  const bin = atob(t + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
};
var sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
var concat = (...arrs) => {
  const total = arrs.reduce((n, a) => n + a.length, 0);
  const out = new Uint8Array(total);
  let o = 0;
  for (const a of arrs) {
    out.set(a, o);
    o += a.length;
  }
  return out;
};
function derToRaw(der, size = 32) {
  if (!(der instanceof Uint8Array) || der[0] !== 48) throw new CborError("not-a-der-sequence");
  let off = 2;
  if (der[1] & 128) off = 2 + (der[1] & 127);
  const readInt = () => {
    if (der[off] !== 2) throw new CborError("expected-INTEGER");
    const len = der[off + 1];
    let start = off + 2;
    let v = der.slice(start, start + len);
    off = start + len;
    while (v.length > size && v[0] === 0) v = v.slice(1);
    if (v.length > size) throw new CborError("integer-too-long");
    const out = new Uint8Array(size);
    out.set(v, size - v.length);
    return out;
  };
  const r = readInt();
  const s = readInt();
  return concat(r, s);
}
async function importUvKey(alg, raw) {
  if (alg === "Ed25519") {
    return crypto.subtle.importKey("raw", raw, { name: "Ed25519" }, false, ["verify"]);
  }
  if (alg === "ES256") {
    return crypto.subtle.importKey("raw", raw, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  }
  throw new CborError(`unsupported alg ${alg}`);
}
async function verifyUvProof({ uvPub, uvAlg, proof, rpId, challenge, origin, uvPubFingerprint, allowTopOrigin }) {
  if (!uvPub || !uvAlg) return { ok: false, code: "CKXK_UV_NOT_REGISTERED" };
  if (!proof?.authData || !proof?.clientDataJSON || !proof?.signature) return { ok: false, code: "CKXK_UV_PROOF_MALFORMED" };
  if (!rpId || !challenge || !origin) return { ok: false, code: "CKXK_UV_CONTEXT_MISSING" };
  let authData, clientDataJSON, signature, uvRaw;
  try {
    authData = unb64u(proof.authData);
    clientDataJSON = unb64u(proof.clientDataJSON);
    signature = unb64u(proof.signature);
    uvRaw = unb64u(uvPub);
  } catch {
    return { ok: false, code: "CKXK_UV_PROOF_MALFORMED" };
  }
  if (uvPubFingerprint && await publicKeyFingerprintLocal(uvRaw) !== uvPubFingerprint) {
    return { ok: false, code: "CKXK_UV_KEY_SUBSTITUTED" };
  }
  const wantRp = await sha256(new TextEncoder().encode(rpId));
  if (authData.length < 37 || authData.slice(0, 32).some((b, i) => b !== wantRp[i])) {
    return { ok: false, code: "CKXK_UV_RP_MISMATCH" };
  }
  const flags = authData[32];
  if ((flags & UV_FLAG) === 0) return { ok: false, code: "CKXK_UV_NOT_PRESENT" };
  let cd;
  try {
    cd = JSON.parse(new TextDecoder().decode(clientDataJSON));
  } catch {
    return { ok: false, code: "CKXK_UV_PROOF_MALFORMED" };
  }
  if (cd.type !== "webauthn.get") return { ok: false, code: "CKXK_UV_BAD_TYPE" };
  if (cd.challenge !== challenge) return { ok: false, code: "CKXK_UV_CHALLENGE_MISMATCH" };
  if (cd.origin !== origin) return { ok: false, code: "CKXK_UV_ORIGIN_MISMATCH" };
  if (Object.prototype.hasOwnProperty.call(cd, "topOrigin")) {
    if (!allowTopOrigin) return { ok: false, code: "CKXK_UV_TOP_ORIGIN_FORBIDDEN", detail: String(cd.topOrigin) };
    if (cd.topOrigin !== allowTopOrigin) return { ok: false, code: "CKXK_UV_TOP_ORIGIN_MISMATCH", detail: String(cd.topOrigin) };
  }
  const cdHash = await sha256(clientDataJSON);
  const signed = concat(authData, cdHash);
  try {
    const key = await importUvKey(uvAlg, uvRaw);
    let ok;
    if (uvAlg === "ES256") {
      let rawSig;
      try {
        rawSig = derToRaw(signature, 32);
      } catch {
        return { ok: false, code: "CKXK_UV_BAD_SIGNATURE" };
      }
      ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, rawSig, signed);
    } else {
      ok = await crypto.subtle.verify({ name: "Ed25519" }, key, signature, signed);
    }
    if (!ok) return { ok: false, code: "CKXK_UV_BAD_SIGNATURE" };
  } catch (e) {
    return { ok: false, code: "CKXK_UV_VERIFY_FAILED", detail: String(e?.message || e) };
  }
  return { ok: true, uv: true, signCount: readUint(authData, 33, 4) };
}
async function publicKeyFingerprintLocal(rawPub) {
  const bytes = rawPub instanceof Uint8Array ? rawPub : unb64u(rawPub);
  const digest = await sha256(bytes);
  const B322 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0, value = 0, out = "";
  for (const b of digest.slice(0, 8)) {
    value = value << 8 | b;
    bits += 8;
    while (bits >= 5) {
      out += B322[value >>> bits - 5 & 31];
      bits -= 5;
    }
  }
  return `${out.slice(0, 4)}-${out.slice(4, 8)}`;
}
function packUvProof(assertion) {
  const authData = assertion?.response?.authenticatorData;
  const clientDataJSON = assertion?.response?.clientDataJSON;
  const signature = assertion?.response?.signature;
  if (!authData || !clientDataJSON || !signature) return null;
  return {
    authData: b64u(new Uint8Array(authData)),
    clientDataJSON: b64u(new Uint8Array(clientDataJSON)),
    signature: b64u(new Uint8Array(signature))
  };
}

// src/uvbridge.js
var UV_BRIDGE_VERSION = "1.0.0";
var UV_BRIDGE_CHANNEL = "ckxk-uv-bridge/v1";
var UV_BRIDGE_CAPS = Object.freeze(["uv-register", "uv-assert", "uv-proof"]);
var ERR = (code, message) => Object.assign(new Error(message || code), { code });
function beginUvRegistration({
  rpId,
  rpName = "CKX-K",
  userName = "ckxk-user",
  userDisplayName,
  challenge,
  prfSalt,
  timeoutMs = 6e4
} = {}) {
  if (!rpId) throw ERR("CKXK_UV_CONTEXT_MISSING", "beginUvRegistration \u9700\u8981 rpId");
  const userId = new Uint8Array(16);
  const rnd = globalThis.crypto?.getRandomValues;
  if (!rnd) throw ERR("CKXK_UV_CONTEXT_MISSING", "beginUvRegistration \u9700\u8981 crypto.getRandomValues");
  rnd(userId);
  const pk = {
    challenge: challenge ? typeof challenge === "string" ? unb64u(challenge) : challenge : userId.slice(),
    rp: { id: rpId, name: rpName },
    user: { id: userId, name: userName, displayName: userDisplayName || userName },
    /* 只请求我们需要的两条曲线；顺序即偏好 */
    pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
    authenticatorSelection: {
      /* 只要设备内置认证器：这是「人在场」的来源，不是可漫游的安全密钥 */
      authenticatorAttachment: "platform",
      userVerification: "required",
      /* 不可发现凭据：不产生云同步的通行密钥，只是本机一个 key handle */
      residentKey: "discouraged",
      requireResidentKey: false
    },
    timeout: timeoutMs,
    attestation: "none"
  };
  if (prfSalt) {
    const salt = typeof prfSalt === "string" ? unb64u(prfSalt) : prfSalt;
    pk.extensions = { prf: { eval: { first: salt } } };
  }
  return { publicKey: pk };
}
function beginUvAssertion({ rpId, challenge, credentialId, origin, timeoutMs = 6e4 } = {}) {
  if (!rpId) throw ERR("CKXK_UV_CONTEXT_MISSING", "beginUvAssertion \u9700\u8981 rpId");
  if (!challenge) throw ERR("CKXK_UV_CONTEXT_MISSING", "beginUvAssertion \u9700\u8981 challenge");
  if (!origin) throw ERR("CKXK_UV_CONTEXT_MISSING", "beginUvAssertion \u9700\u8981 origin");
  assertRpIdForOrigin(rpId, origin);
  const pk = {
    challenge: typeof challenge === "string" ? unb64u(challenge) : challenge,
    rpId,
    userVerification: "required",
    timeout: timeoutMs
  };
  if (credentialId) {
    pk.allowCredentials = [{ type: "public-key", id: typeof credentialId === "string" ? unb64u(credentialId) : credentialId }];
  }
  return { publicKey: pk };
}
function assertRpIdForOrigin(rpId, origin) {
  let host;
  try {
    host = new URL(origin).hostname.toLowerCase();
  } catch {
    throw ERR("CKXK_UV_CONTEXT_MISSING", "origin \u4E0D\u662F\u5408\u6CD5 URL");
  }
  const id = String(rpId).toLowerCase();
  if (host === id || host.endsWith(`.${id}`)) return true;
  throw ERR("CKXK_UV_RP_NOT_SUFFIX", `rpId\u300C${rpId}\u300D\u4E0D\u662F origin host\u300C${host}\u300D\u7684\u53EF\u6CE8\u518C\u57DF\u540E\u7F00\uFF1A\u5E73\u53F0\u8BA4\u8BC1\u5668\u53EA\u80FD\u4E3A\u672C\u57DF\u540D\u51FA\u65AD\u8A00`);
}
async function finishUvRegistration(cred) {
  if (!cred || !cred.response) throw ERR("CKXK_UV_PROOF_MALFORMED", "create() \u6CA1\u6709\u8FD4\u56DE credential");
  const attObj = cred.response.attestationObject;
  if (!attObj) throw ERR("CKXK_UV_PROOF_MALFORMED", '\u7F3A\u5C11 attestationObject\uFF08\u6D4F\u89C8\u5668\u53EF\u80FD\u8981\u7D20 attestation: "none" \u4E4B\u5916\u7684\u7B56\u7565\uFF09');
  const parsed = parseAttestation(new Uint8Array(attObj));
  if (!parsed || parsed.unsupported || !parsed.raw) {
    throw ERR("CKXK_UV_UNSUPPORTED_ALG", `\u8BA4\u8BC1\u5668\u516C\u94A5\u7B97\u6CD5\u4E0D\u53D7\u652F\u6301\uFF1A${parsed?.unsupported ?? "unknown"}`);
  }
  const uvPub = b64u(parsed.raw);
  const uvAlg = parsed.alg;
  const uvFp = await publicKeyFingerprintLocal(parsed.raw);
  return {
    uvPub,
    uvAlg,
    uvFp,
    credentialId: b64u(new Uint8Array(cred.rawId))
  };
}
async function finishUvAssertion(cred, { challenge, origin } = {}) {
  if (!cred || !cred.response) throw ERR("CKXK_UV_PROOF_MALFORMED", "get() \u6CA1\u6709\u8FD4\u56DE credential");
  const { authenticatorData, clientDataJSON, signature } = cred.response;
  if (!authenticatorData || !clientDataJSON || !signature) {
    throw ERR("CKXK_UV_PROOF_MALFORMED", "\u65AD\u8A00\u7F3A\u5C11 authenticatorData / clientDataJSON / signature");
  }
  const ad = new Uint8Array(authenticatorData);
  if (!(ad[32] & UV_FLAG)) throw ERR("CKXK_UV_NOT_PRESENT", "\u8BBE\u5907\u6CA1\u6709\u5B8C\u6210\u7528\u6237\u9A8C\u8BC1\uFF08\u6307\u7EB9/\u9762\u5BB9/\u7CFB\u7EDF\u5BC6\u7801\uFF09");
  const cd = new Uint8Array(clientDataJSON);
  const proof = packUvProof({ response: { authenticatorData: ad, clientDataJSON: cd, signature: new Uint8Array(signature) } });
  if (!proof) throw ERR("CKXK_UV_PROOF_MALFORMED", "\u65E0\u6CD5\u6253\u5305\u65AD\u8A00\uFF08\u5B57\u6BB5\u7F3A\u5931\u6216\u4E0D\u662F ArrayBuffer\uFF09");
  if (challenge || origin) {
    try {
      const cdJson = JSON.parse(new TextDecoder().decode(cd));
      if (challenge && cdJson.challenge !== challenge) throw ERR("CKXK_UV_CHALLENGE_MISMATCH", "\u65AD\u8A00\u7684 challenge \u4E0E\u672C\u6B21\u4E0D\u7B26");
      if (origin && cdJson.origin !== origin) throw ERR("CKXK_UV_ORIGIN_MISMATCH", "\u65AD\u8A00\u7684 origin \u4E0E\u672C\u6B21\u4E0D\u7B26");
    } catch (e) {
      if (e && e.code) throw e;
      throw ERR("CKXK_UV_PROOF_MALFORMED", "clientDataJSON \u4E0D\u662F\u5408\u6CD5 JSON");
    }
  }
  return proof;
}
async function enforceUvProof({ cred, proof, rpId, challenge, origin, requireUv = false }) {
  if (!cred?.uvPub) {
    if (requireUv) return { ok: false, code: "CKXK_UV_NOT_REGISTERED" };
    return { ok: true, uv: false, skipped: "not-registered" };
  }
  if (!proof) return { ok: false, code: "CKXK_UV_NOT_PRESENT" };
  return verifyUvProof({
    uvPub: cred.uvPub,
    uvAlg: cred.uvAlg,
    uvPubFingerprint: cred.uvFp,
    proof,
    rpId,
    challenge,
    origin
  });
}
function encodeBridgeRequest({ op, rpId, challenge, credentialId, origin, prfSalt }) {
  if (!["register", "assert", "caps"].includes(op)) throw ERR("CKXK_UV_BRIDGE_BAD_OP", `\u672A\u77E5\u64CD\u4F5C\uFF1A${op}`);
  return { channel: UV_BRIDGE_CHANNEL, op, rpId, challenge, credentialId, origin, prfSalt };
}
function encodeBridgeResponse(ok, payload) {
  return ok ? { channel: UV_BRIDGE_CHANNEL, ok: true, ...payload } : { channel: UV_BRIDGE_CHANNEL, ok: false, code: payload?.code || "CKXK_UV_FAILED", message: payload?.message || "" };
}
function acceptBridgeMessage(event, expectedOrigin) {
  if (!event || event.origin !== expectedOrigin) return null;
  const d = event.data;
  if (!d || typeof d !== "object" || d.channel !== UV_BRIDGE_CHANNEL) return null;
  return d;
}

// the implementation
var SESSION_TOKEN_SCHEMA = "ckxk-session/1";
var PROOF_VERSION = "ckxk-dpop/1";
var THIS_LAYER_CODES = Object.freeze({
  TOKEN_INVALID: "CKXK_SESSION_INVALID",
  TOKEN_UNVERIFIED: "CKXK_SESSION_UNVERIFIED",
  TOKEN_EXPIRED: "CKXK_SESSION_EXPIRED",
  PROOF_INVALID: "CKXK_DPOP_INVALID",
  PROOF_REPLAY: "CKXK_DPOP_REPLAY",
  PROOF_TS_SKEW: "CKXK_DPOP_TS_SKEW",
  EPOCH_STALE: "CKXK_STALE_EPOCH",
  GENERATION_STALE: "CKXK_STALE_GENERATION",
  AUTH_SEQ_STALE: "CKXK_STALE_AUTH_SEQ",
  AAL_TOO_LOW: "CKXK_AAL_TOO_LOW",
  UNAVAILABLE: "CKXK_SESSION_UNAVAILABLE"
});
var RP_LAYER_CODES = Object.freeze({
  TOKEN_MISSING: "CKXK_SESSION_REQUIRED",
  PRESID_MISMATCH: "CKXK_PRESID_MISMATCH"
});
var SESSION_ERROR = Object.freeze({ ...RP_LAYER_CODES, ...THIS_LAYER_CODES });
var ERROR_LAYER = Object.freeze({
  thisLayer: THIS_LAYER_CODES,
  rpLayer: RP_LAYER_CODES
});
var ACTION_MIN_AAL = Object.freeze(
  Object.assign(/* @__PURE__ */ Object.create(null), {
    session: 0,
    "session.read": 0,
    "vault.read": 0,
    "vault.write": 0,
    "vault.export": 1,
    "credential.enroll": 1,
    "credential.revoke": 1,
    "device.add": 1,
    "device.remove": 1,
    "delegation.issue": 1,
    "source.disconnect": 1,
    payout: 1,
    "backup.export": 1
  })
);
function minAalFor(action) {
  const key = String(action ?? "session");
  return Object.prototype.hasOwnProperty.call(ACTION_MIN_AAL, key) ? ACTION_MIN_AAL[key] : 1;
}
var enc = new TextEncoder();
var b64u2 = (buf) => {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
var unb64u2 = (s) => {
  const t = String(s).replace(/-/g, "+").replace(/_/g, "/");
  const pad = t.length % 4 === 0 ? "" : "=".repeat(4 - t.length % 4);
  const bin = atob(t + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
};
async function sha256Hex(bytes) {
  const buf = bytes instanceof Uint8Array ? bytes : enc.encode(bytes);
  const digest = await crypto.subtle.digest("SHA-256", buf);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function canonicalPath(pathname) {
  let p = String(pathname || "/");
  const q = p.indexOf("?");
  if (q >= 0) p = p.slice(0, q);
  const h = p.indexOf("#");
  if (h >= 0) p = p.slice(0, h);
  if (p.length > 1 && p.endsWith("/")) p = p.replace(/\/+$/, "");
  return p || "/";
}
async function canonicalProofInput({ method, path, body, ts, nonce, token }) {
  const bodyHash = await sha256Hex(body === void 0 || body === null ? "" : body);
  const tokenHash = await sha256Hex(typeof token === "string" ? token : JSON.stringify(token));
  const lines = [
    PROOF_VERSION,
    String(method || "GET").toUpperCase(),
    canonicalPath(path),
    bodyHash,
    String(ts),
    String(nonce),
    tokenHash
  ];
  return lines.join("\n");
}
function serializeToken(token) {
  const clean = {};
  for (const k of TOKEN_FIELDS) if (token[k] !== void 0) clean[k] = token[k];
  const extra = Object.keys(token).filter((k) => !TOKEN_FIELDS.includes(k));
  if (extra.length) throw new Error(`\u4F1A\u8BDD\u4EE4\u724C\u542B\u672A\u767B\u8BB0\u5B57\u6BB5\uFF1A${extra.join(",")}`);
  return JSON.stringify(clean);
}
var TOKEN_FIELDS = Object.freeze(["v", "sid", "credId", "gen", "seq", "epoch", "aal", "presid", "iat", "exp", "jti"]);
function checkTokenShape(token, { now = Date.now() } = {}) {
  if (!token || typeof token !== "object") return SESSION_ERROR.TOKEN_INVALID;
  if (Object.keys(token).some((k) => !TOKEN_FIELDS.includes(k))) return SESSION_ERROR.TOKEN_INVALID;
  if (token.epoch !== void 0 && (!Number.isInteger(token.epoch) || token.epoch < 0)) return SESSION_ERROR.TOKEN_INVALID;
  if (token.seq !== void 0 && (!Number.isInteger(token.seq) || token.seq < 1)) return SESSION_ERROR.TOKEN_INVALID;
  if (token.v !== SESSION_TOKEN_SCHEMA) return SESSION_ERROR.TOKEN_INVALID;
  for (const f2 of ["sid", "credId", "jti"]) if (typeof token[f2] !== "string" || !token[f2]) return SESSION_ERROR.TOKEN_INVALID;
  if (!Number.isInteger(token.gen) || token.gen < 1) return SESSION_ERROR.TOKEN_INVALID;
  if (!Number.isInteger(token.aal) || token.aal < 0 || token.aal > 1) return SESSION_ERROR.TOKEN_INVALID;
  if (!Number.isInteger(token.iat) || !Number.isInteger(token.exp)) return SESSION_ERROR.TOKEN_INVALID;
  if (now > token.exp * 1e3) return SESSION_ERROR.TOKEN_EXPIRED;
  const ttl = token.exp - token.iat;
  if (ttl <= 0 || ttl > 900) return SESSION_ERROR.TOKEN_INVALID;
  return null;
}
async function verifyProof({
  publicKey,
  issuerPublicKey,
  tokenSeal,
  proof,
  request,
  token,
  stores,
  now = Date.now(),
  skewSeconds = 30,
  minAal = 0,
  action = "session"
}) {
  const shape = checkTokenShape(token, { now });
  if (shape) return { ok: false, code: shape };
  const tokenStr = request && request.tokenRaw !== void 0 ? request.tokenRaw : serializeToken(token);
  if (tokenStr !== serializeToken(token)) return { ok: false, code: SESSION_ERROR.TOKEN_INVALID };
  let issued = false;
  if (issuerPublicKey) {
    if (typeof tokenSeal !== "string" || !tokenSeal) return { ok: false, code: SESSION_ERROR.TOKEN_UNVERIFIED };
    try {
      issued = await crypto.subtle.verify({ name: "Ed25519" }, issuerPublicKey, unb64u2(tokenSeal), enc.encode(tokenStr));
    } catch {
      issued = false;
    }
  } else if (typeof (stores && stores.issuedTokenHash) === "function") {
    issued = await stores.issuedTokenHash(await sha256Hex(tokenStr)) === true;
  }
  if (!issued) return { ok: false, code: SESSION_ERROR.TOKEN_UNVERIFIED };
  if (!proof || typeof proof !== "string") return { ok: false, code: SESSION_ERROR.PROOF_INVALID };
  const skew = Math.abs(Math.floor(now / 1e3) - Number(request.ts));
  if (!Number.isFinite(skew) || skew > skewSeconds) return { ok: false, code: SESSION_ERROR.PROOF_TS_SKEW };
  if (typeof (stores && stores.accountEpoch) !== "function") {
    return { ok: false, code: SESSION_ERROR.UNAVAILABLE };
  }
  const epoch = await stores.accountEpoch(token.sid);
  if (!Number.isInteger(epoch)) return { ok: false, code: SESSION_ERROR.EPOCH_STALE };
  if (epoch !== (token.epoch ?? 0)) return { ok: false, code: SESSION_ERROR.EPOCH_STALE };
  if (typeof (stores && stores.credGeneration) !== "function") {
    return { ok: false, code: SESSION_ERROR.UNAVAILABLE };
  }
  const gen = await stores.credGeneration(token.credId);
  if (!Number.isInteger(gen)) return { ok: false, code: SESSION_ERROR.GENERATION_STALE };
  if (gen !== token.gen) return { ok: false, code: SESSION_ERROR.GENERATION_STALE };
  if (token.seq !== void 0) {
    if (typeof stores.acceptAuthSeq !== "function") return { ok: false, code: SESSION_ERROR.AUTH_SEQ_STALE };
    if (await stores.acceptAuthSeq(token.credId, token.seq) !== true) {
      return { ok: false, code: SESSION_ERROR.AUTH_SEQ_STALE };
    }
  }
  const input = await canonicalProofInput({
    method: request.method,
    path: request.path,
    body: request.body,
    ts: request.ts,
    nonce: request.nonce,
    token: tokenStr
  });
  let sigOk = false;
  try {
    sigOk = await crypto.subtle.verify({ name: "Ed25519" }, publicKey, unb64u2(proof), enc.encode(input));
  } catch {
    sigOk = false;
  }
  if (!sigOk) return { ok: false, code: SESSION_ERROR.PROOF_INVALID };
  const seenN = await stores.seenNonce(request.nonce, token.exp);
  if (seenN !== false) {
    return { ok: false, code: seenN === true ? SESSION_ERROR.PROOF_REPLAY : SESSION_ERROR.UNAVAILABLE };
  }
  const seenJ = await stores.seenJti(token.jti, token.exp);
  if (seenJ !== false) {
    return { ok: false, code: seenJ === true ? SESSION_ERROR.PROOF_REPLAY : SESSION_ERROR.UNAVAILABLE };
  }
  const haveAal = Math.min(token.aal, 1);
  const needAal = Math.max(Number(minAal) || 0, minAalFor(action));
  if (!(haveAal >= needAal)) return { ok: false, code: SESSION_ERROR.AAL_TOO_LOW, needAal };
  return { ok: true, aal: haveAal, needAal, action };
}
async function ceremonyChallenge({ sid, txDigest, presid }) {
  const parts = [String(sid), String(txDigest), String(presid)].join("|");
  return sha256Hex(parts);
}
function newPresid() {
  const b = new Uint8Array(32);
  crypto.getRandomValues(b);
  return b64u2(b);
}

// the implementation
var enc2 = new TextEncoder();
var b64u3 = (bytes) => {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
};
var decodeB64u = (text) => {
  try {
    const bin = atob(String(text).replace(/-/g, "+").replace(/_/g, "/"));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
};
var sha2562 = async (bytes) => new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
var TX_FIELDS = Object.freeze(["action", "resource", "amount", "nonce", "note"]);
var TX_LIMITS = Object.freeze({
  action: 64,
  resource: 256,
  amount: 64,
  nonce: 64,
  note: 200
});
var TX_ACTION_RE = /^[a-z][a-z0-9._-]{0,63}$/;
var FORBIDDEN_RE = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\u2028\u2029\ud800-\udfff]/;
var byteLen = (s) => enc2.encode(s).length;
var canonicalByteLen = (value) => byteLen(JSON.stringify(value)) - 2;
function isKnownAction(action) {
  return typeof action === "string" && Object.prototype.hasOwnProperty.call(ACTION_MIN_AAL, action);
}
function canonicalTx(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) return null;
  const out = {};
  let any = false;
  for (const key of TX_FIELDS) {
    const raw = input[key];
    if (raw === void 0 || raw === null) continue;
    if (typeof raw !== "string" && typeof raw !== "number") return null;
    const value = String(raw).trim();
    if (!value) continue;
    if (FORBIDDEN_RE.test(value)) return null;
    if (canonicalByteLen(value) > TX_LIMITS[key]) return null;
    out[key] = value;
    any = true;
  }
  if (!any) return null;
  if (!out.action) return null;
  if (!isKnownAction(out.action)) return null;
  if (!TX_ACTION_RE.test(out.action)) return null;
  return out;
}
async function txDigestOf(tx) {
  const canon = {};
  for (const k of TX_FIELDS) {
    if (tx && tx[k] !== void 0) canon[k] = tx[k];
  }
  return sha2562(enc2.encode(JSON.stringify(canon)));
}
async function challengeFromTx(sid, txDigestBytes) {
  const sidBytes = typeof sid === "string" ? decodeB64u(sid) : sid;
  if (!(sidBytes instanceof Uint8Array) || sidBytes.length !== 32) return null;
  if (!(txDigestBytes instanceof Uint8Array) || txDigestBytes.length !== 32) return null;
  const joined = new Uint8Array(64);
  joined.set(sidBytes, 0);
  joined.set(txDigestBytes, 32);
  return sha2562(joined);
}
var R4_HIGH_VALUE_ACTIONS = Object.freeze([
  "payout",
  "delegation.issue",
  "source.disconnect",
  "device.remove"
]);
var R4_COOLING_MS_DEFAULT = 15 * 60 * 1e3;
var R4_TTL_MS_DEFAULT = 24 * 60 * 60 * 1e3;
var R4_STATES = Object.freeze({
  REQUESTED: "requested",
  APPROVED: "approved",
  EXECUTED: "executed",
  CANCELLED: "cancelled",
  EXPIRED: "expired"
});
var isR4HighValueAction = (action) => typeof action === "string" && R4_HIGH_VALUE_ACTIONS.includes(action);
var err = (code, status = 400, extra = {}) => ({ ok: false, code, status, ...extra });
var cloneTx = (tx) => ({ ...tx });
function createApprovalLedger({
  now = () => Date.now(),
  coolingMs = R4_COOLING_MS_DEFAULT,
  ttlMs = R4_TTL_MS_DEFAULT
} = {}) {
  if (!(coolingMs > 0)) throw new Error("R-4 coolingMs \u5FC5\u987B > 0\uFF08\u4E0D\u63D0\u4F9B\u514D\u51B7\u9759\u6377\u5F84\uFF09");
  if (!(ttlMs > 0)) throw new Error("R-4 ttlMs \u5FC5\u987B > 0");
  const records = /* @__PURE__ */ new Map();
  const newId = () => b64u3(crypto.getRandomValues(new Uint8Array(16)));
  const newToken = () => b64u3(crypto.getRandomValues(new Uint8Array(32)));
  const expire = (rec) => {
    if (rec && (rec.state === R4_STATES.REQUESTED || rec.state === R4_STATES.APPROVED)) {
      if (now() > rec.expiresAt) rec.state = R4_STATES.EXPIRED;
    }
    return rec;
  };
  const view = (rec, { secret = false } = {}) => {
    if (!rec) return null;
    const out = {
      id: rec.id,
      accountId: rec.accountId,
      tx: cloneTx(rec.tx),
      txDigest: rec.txDigest,
      state: rec.state,
      createdAt: rec.createdAt,
      readyAt: rec.readyAt,
      expiresAt: rec.expiresAt,
      approvedAt: rec.approvedAt,
      approvedBy: rec.approvedBy,
      executedAt: rec.executedAt,
      executedBy: rec.executedBy,
      cancelledAt: rec.cancelledAt
    };
    if (secret) out.cancelToken = rec.cancelToken;
    return out;
  };
  const find = ({ id, accountId }) => {
    const rec = records.get(String(id || ""));
    if (!rec || accountId !== void 0 && rec.accountId !== String(accountId)) {
      return { ok: false, code: "CKXK_APPROVAL_UNKNOWN", status: 404 };
    }
    expire(rec);
    return { ok: true, rec };
  };
  async function request({ tx, accountId = "demo" } = {}) {
    const canon = canonicalTx(tx);
    if (!canon) return err("CKXK_BAD_TX", 400);
    if (!isR4HighValueAction(canon.action)) return err("CKXK_BAD_TX", 400);
    const digest = await txDigestOf(canon);
    const t = now();
    const rec = {
      id: newId(),
      accountId: String(accountId),
      tx: canon,
      txDigest: b64u3(digest),
      state: R4_STATES.REQUESTED,
      createdAt: t,
      readyAt: t + coolingMs,
      expiresAt: t + ttlMs,
      approvedAt: null,
      approvedBy: null,
      executedAt: null,
      executedBy: null,
      cancelledAt: null,
      cancelToken: newToken()
    };
    records.set(rec.id, rec);
    return { ok: true, approval: view(rec, { secret: true }), cancelToken: rec.cancelToken };
  }
  function get({ id, accountId } = {}) {
    const f2 = find({ id, accountId });
    if (!f2.ok) return f2;
    return { ok: true, approval: view(f2.rec) };
  }
  function list({ accountId, includeTerminal = false } = {}) {
    const out = [];
    for (const rec of records.values()) {
      if (accountId !== void 0 && rec.accountId !== String(accountId)) continue;
      expire(rec);
      if (!includeTerminal && (rec.state === R4_STATES.EXECUTED || rec.state === R4_STATES.CANCELLED || rec.state === R4_STATES.EXPIRED)) continue;
      out.push(view(rec));
    }
    out.sort((a, b) => a.createdAt - b.createdAt);
    return out;
  }
  function prepareApprove({ id, accountId } = {}) {
    const f2 = find({ id, accountId });
    if (!f2.ok) return f2;
    if (f2.rec.state === R4_STATES.EXPIRED) return err("CKXK_APPROVAL_EXPIRED", 410);
    if (f2.rec.state !== R4_STATES.REQUESTED) return err("CKXK_APPROVAL_STATE", 409, { state: f2.rec.state });
    return { ok: true, approval: view(f2.rec) };
  }
  function approve({ id, accountId, credId } = {}) {
    const p = prepareApprove({ id, accountId });
    if (!p.ok) return p;
    const rec = records.get(String(id));
    rec.state = R4_STATES.APPROVED;
    rec.approvedAt = now();
    rec.approvedBy = String(credId || "");
    return { ok: true, approval: view(rec) };
  }
  function prepareExecute({ id, accountId } = {}) {
    const f2 = find({ id, accountId });
    if (!f2.ok) return f2;
    if (f2.rec.state === R4_STATES.EXPIRED) return err("CKXK_APPROVAL_EXPIRED", 410);
    if (f2.rec.state === R4_STATES.CANCELLED) return err("CKXK_APPROVAL_STATE", 409, { state: f2.rec.state });
    if (f2.rec.state === R4_STATES.EXECUTED) return err("CKXK_APPROVAL_STATE", 409, { state: f2.rec.state });
    if (f2.rec.state !== R4_STATES.APPROVED) return err("CKXK_APPROVAL_STATE", 409, { state: f2.rec.state });
    if (now() < f2.rec.readyAt) {
      return err("CKXK_APPROVAL_COOLING", 409, { readyAt: f2.rec.readyAt, remainingMs: f2.rec.readyAt - now() });
    }
    return { ok: true, approval: view(f2.rec) };
  }
  function execute({ id, accountId, credId } = {}) {
    const p = prepareExecute({ id, accountId });
    if (!p.ok) return p;
    const rec = records.get(String(id));
    rec.state = R4_STATES.EXECUTED;
    rec.executedAt = now();
    rec.executedBy = String(credId || "");
    return { ok: true, approval: view(rec) };
  }
  function cancel({ id, accountId, token } = {}) {
    const f2 = find({ id, accountId });
    if (!f2.ok) return f2;
    if (f2.rec.state === R4_STATES.EXPIRED) return err("CKXK_APPROVAL_EXPIRED", 410);
    if (f2.rec.state !== R4_STATES.REQUESTED && f2.rec.state !== R4_STATES.APPROVED) {
      return err("CKXK_APPROVAL_STATE", 409, { state: f2.rec.state });
    }
    if (typeof token !== "string" || token !== f2.rec.cancelToken) {
      return err("CKXK_INVALID_CHALLENGE", 400);
    }
    f2.rec.state = R4_STATES.CANCELLED;
    f2.rec.cancelledAt = now();
    return { ok: true, approval: view(f2.rec) };
  }
  const stats = () => ({ total: records.size });
  return {
    request,
    get,
    list,
    prepareApprove,
    approve,
    prepareExecute,
    execute,
    cancel,
    coolingMs,
    ttlMs,
    stats
  };
}

// src/index.js
var PROTO_VER = 4;
var MAGIC = "CKXK1";
var ENVELOPE_MAGIC = "CKXKE1";
var KIND = Object.freeze({ enroll: 1, login: 2, revoke: 3 });
var enc3 = new TextEncoder();
function f(bytes) {
  if (bytes.length > 4294967295) throw new CkxkError("CKXK_FIELD_TOO_LONG");
  const out = new Uint8Array(4 + bytes.length);
  new DataView(out.buffer).setUint32(0, bytes.length, false);
  out.set(bytes, 4);
  return out;
}
var U64_MAX = 0xffffffffffffffffn;
function fU64(n) {
  let big;
  try {
    big = typeof n === "bigint" ? n : BigInt(n);
  } catch {
    throw new CkxkError("CKXK_BAD_GENERATION");
  }
  if (typeof n === "number" && !Number.isInteger(n)) throw new CkxkError("CKXK_BAD_GENERATION");
  if (big < 0n || big > U64_MAX) throw new CkxkError("CKXK_BAD_GENERATION");
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, big, false);
  return f(b);
}
function concat2(parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}
function buildM({ kind, rpId, origin, credId, challenge, generation }) {
  assertKind(kind);
  if (typeof rpId !== "string" || rpId.length === 0) throw new CkxkError("CKXK_BAD_RPID");
  assertOrigin(origin, rpId);
  assertBytes(credId, 16, "CKXK_BAD_CREDID");
  assertBytes(challenge, 32, "CKXK_BAD_CHALLENGE");
  return concat2([
    enc3.encode(MAGIC),
    new Uint8Array([0]),
    new Uint8Array([PROTO_VER]),
    new Uint8Array([kind]),
    f(enc3.encode(rpId)),
    f(enc3.encode(origin)),
    f(credId),
    f(challenge),
    fU64(generation)
  ]);
}
function parseM(m) {
  let off = 0;
  const take = (n) => {
    if (off + n > m.length) throw new CkxkError("CKXK_M_TRUNCATED");
    const s = m.subarray(off, off + n);
    off += n;
    return s;
  };
  const magic = new TextDecoder().decode(take(5));
  if (magic !== MAGIC) throw new CkxkError("CKXK_M_BAD_MAGIC");
  const domain = take(1)[0];
  if (domain !== 0) throw new CkxkError("CKXK_M_BAD_DOMAIN");
  const ver = take(1)[0];
  if (ver !== PROTO_VER) throw new CkxkError("CKXK_M_BAD_VERSION");
  const kind = take(1)[0];
  assertKind(kind);
  const readField = () => {
    const lenBuf = take(4);
    const len = new DataView(lenBuf.buffer, lenBuf.byteOffset, 4).getUint32(0, false);
    return take(len);
  };
  const rpId = new TextDecoder().decode(readField());
  const origin = new TextDecoder().decode(readField());
  const credId = readField();
  const challenge = readField();
  const genField = readField();
  if (genField.length !== 8) throw new CkxkError("CKXK_M_BAD_GENERATION");
  const generation = new DataView(genField.buffer, genField.byteOffset, 8).getBigUint64(0, false);
  if (off !== m.length) throw new CkxkError("CKXK_M_TRAILING_BYTES");
  assertBytes(credId, 16, "CKXK_BAD_CREDID");
  assertBytes(challenge, 32, "CKXK_BAD_CHALLENGE");
  if (!isAscii(rpId) || !isAscii(origin)) throw new CkxkError("CKXK_M_NON_ASCII");
  assertOrigin(origin, rpId);
  return { kind, rpId, origin, credId, challenge, generation, ver };
}
function buildEnvelope({ kind, origin, challenge, sid }) {
  assertKind(kind);
  assertOrigin(origin);
  assertBytes(challenge, 32, "CKXK_BAD_CHALLENGE");
  const sidBytes = sid ?? new Uint8Array(0);
  if (!(sidBytes instanceof Uint8Array)) throw new CkxkError("CKXK_BAD_SID");
  if (kind === KIND.enroll && sidBytes.length !== 32) throw new CkxkError("CKXK_BAD_SID");
  if (kind !== KIND.enroll && sidBytes.length !== 0) throw new CkxkError("CKXK_BAD_SID");
  return concat2([
    enc3.encode(ENVELOPE_MAGIC),
    new Uint8Array([0]),
    new Uint8Array([PROTO_VER]),
    new Uint8Array([kind]),
    f(enc3.encode(origin)),
    f(challenge),
    f(sidBytes)
  ]);
}
var HOST_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
var isAscii = (s) => /^[\x20-\x7e]*$/.test(s);
var ORIGIN_RE = /^https:\/\/([^/?#@:]+)(?::(\d{1,5}))?$/;
function assertOrigin(origin, rpId) {
  if (typeof origin !== "string") throw new CkxkError("CKXK_BAD_ORIGIN");
  if (!isAscii(origin)) throw new CkxkError("CKXK_BAD_ORIGIN");
  if (origin !== origin.toLowerCase()) throw new CkxkError("CKXK_BAD_ORIGIN");
  const m = ORIGIN_RE.exec(origin);
  if (!m) throw new CkxkError("CKXK_BAD_ORIGIN");
  const [, host, portStr = "443"] = m;
  if (portStr.length > 1 && portStr.startsWith("0")) throw new CkxkError("CKXK_BAD_ORIGIN");
  const port = Number(portStr);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new CkxkError("CKXK_BAD_ORIGIN");
  if (/^\[/.test(host) || /\d+\.\d+\.\d+\.\d+/.test(host) || host.includes(":")) throw new CkxkError("CKXK_BAD_ORIGIN");
  if (!HOST_RE.test(host)) throw new CkxkError("CKXK_BAD_ORIGIN");
  if (host.split(".").some((l) => l.startsWith("xn--"))) throw new CkxkError("CKXK_IDN_UNSUPPORTED");
  if (rpId !== void 0 && rpId !== host) throw new CkxkError("CKXK_ORIGIN_RPID_MISMATCH");
  return { host, port };
}
function assertKind(kind) {
  if (kind !== KIND.enroll && kind !== KIND.login && kind !== KIND.revoke) throw new CkxkError("CKXK_BAD_KIND");
}
function assertBytes(v, len, code) {
  if (!(v instanceof Uint8Array) || v.length !== len) throw new CkxkError(code);
}
var CkxkError = class extends Error {
  constructor(code, detail) {
    super(detail ? `${code}: ${detail}` : code);
    this.name = "CkxkError";
    this.code = code;
  }
};
var subtle = () => {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new CkxkError("CKXK_NO_WEBCRYPTO");
  return s;
};
async function importPublicKey(raw32) {
  assertBytes(raw32, 32, "CKXK_BAD_PUBLIC_KEY");
  return subtle().importKey("raw", raw32, { name: "Ed25519" }, true, ["verify"]);
}
async function importPrivateKeyPkcs8(pkcs8) {
  return subtle().importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"]);
}
async function signM(privateKey, m) {
  return new Uint8Array(await subtle().sign({ name: "Ed25519" }, privateKey, m));
}
async function verifyM(publicKey, m, signature) {
  try {
    return await subtle().verify({ name: "Ed25519" }, publicKey, signature, m);
  } catch {
    return false;
  }
}
async function signEnrollment({ privateKey, credId, rpId, origin, nonce, generation = 1 }) {
  const m = buildM({ kind: KIND.enroll, rpId, origin, credId, challenge: nonce, generation });
  return { m, signature: await signM(privateKey, m) };
}
async function signLogin({ privateKey, credId, rpId, origin, challenge, generation = 1 }) {
  const m = buildM({ kind: KIND.login, rpId, origin, credId, challenge, generation });
  return { m, signature: await signM(privateKey, m) };
}
async function signRevoke({ privateKey, credId, rpId, origin, challenge, generation }) {
  const m = buildM({ kind: KIND.revoke, rpId, origin, credId, challenge, generation });
  return { m, signature: await signM(privateKey, m) };
}
async function signEnvelope(privateKey, fields) {
  const e = buildEnvelope(fields);
  return { envelope: e, e, signature: await signM(privateKey, e) };
}
async function verifyEnvelope(publicKeyRaw, fields, signature) {
  let e;
  try {
    e = buildEnvelope(fields);
  } catch (err2) {
    return { ok: false, code: err2.code ?? "CKXK_ENVELOPE_INVALID" };
  }
  const key = await importPublicKey(publicKeyRaw);
  const ok = await verifyM(key, e, signature);
  return ok ? { ok: true } : { ok: false, code: "CKXK_ENVELOPE_INVALID" };
}
var B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function base32(bytes) {
  let bits = 0, value = 0, out = "";
  for (const b of bytes) {
    value = value << 8 | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[value >>> bits - 5 & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[value << 5 - bits & 31];
  return out;
}
async function publicKeyFingerprint(raw32) {
  assertBytes(raw32, 32, "CKXK_BAD_PUBLIC_KEY");
  const digest = new Uint8Array(await subtle().digest("SHA-256", raw32));
  const b32 = base32(digest).slice(0, 8);
  return `${b32.slice(0, 4)}-${b32.slice(4)}`;
}
async function verifyAssertion({
  publicKeyRaw,
  credId,
  rpId,
  origin,
  challenge,
  generation,
  signature,
  expectKind = KIND.login
}) {
  let m;
  try {
    m = buildM({ kind: expectKind, rpId, origin, credId, challenge, generation });
  } catch (e) {
    return { ok: false, code: e.code ?? "CKXK_M_INVALID" };
  }
  const key = await importPublicKey(publicKeyRaw);
  const ok = await verifyM(key, m, signature);
  return ok ? { ok: true } : { ok: false, code: "CKXK_ASSERTION_INVALID" };
}
async function verifyEnrollment({ publicKeyRaw, credId, rpId, origin, nonce, generation = 1, signature }) {
  return verifyAssertion({ publicKeyRaw, credId, rpId, origin, challenge: nonce, generation, signature, expectKind: KIND.enroll });
}
var src_default = {
  PROTO_VER,
  MAGIC,
  ENVELOPE_MAGIC,
  KIND,
  buildM,
  parseM,
  assertOrigin,
  buildEnvelope,
  importPublicKey,
  importPrivateKeyPkcs8,
  signM,
  verifyM,
  signEnrollment,
  signLogin,
  signRevoke,
  signEnvelope,
  verifyEnvelope,
  verifyAssertion,
  verifyEnrollment,
  base32,
  publicKeyFingerprint,
  CkxkError
};
export {
  ACTION_MIN_AAL,
  AT_FLAG,
  CborError,
  CkxkError,
  ED_FLAG,
  ENVELOPE_MAGIC,
  ERROR_LAYER,
  KIND,
  MAGIC,
  PROOF_VERSION,
  PROTO_VER,
  R4_COOLING_MS_DEFAULT,
  R4_HIGH_VALUE_ACTIONS,
  R4_STATES,
  R4_TTL_MS_DEFAULT,
  SESSION_ERROR,
  SESSION_TOKEN_SCHEMA,
  TOKEN_FIELDS,
  TX_FIELDS,
  TX_LIMITS,
  UV_BRIDGE_CAPS,
  UV_BRIDGE_CHANNEL,
  UV_BRIDGE_VERSION,
  UV_FLAG,
  acceptBridgeMessage,
  assertOrigin,
  assertRpIdForOrigin,
  base32,
  beginUvAssertion,
  beginUvRegistration,
  buildEnvelope,
  buildM,
  canonicalPath,
  canonicalProofInput,
  canonicalTx,
  ceremonyChallenge,
  challengeFromTx,
  checkTokenShape,
  coseToRaw,
  createApprovalLedger,
  unb64u2 as decodeBase64url,
  src_default as default,
  derToRaw,
  b64u2 as encodeBase64url,
  encodeBridgeRequest,
  encodeBridgeResponse,
  enforceUvProof,
  finishUvAssertion,
  finishUvRegistration,
  importPrivateKeyPkcs8,
  importPublicKey,
  isR4HighValueAction,
  minAalFor,
  newPresid,
  packUvProof,
  parseAttestation,
  parseAuthData,
  parseM,
  publicKeyFingerprint,
  publicKeyFingerprintLocal,
  serializeToken,
  sha256Hex,
  signEnrollment,
  signEnvelope,
  signLogin,
  signM,
  signRevoke,
  txDigestOf,
  verifyAssertion,
  verifyEnrollment,
  verifyEnvelope,
  verifyM,
  verifyProof,
  verifyUvProof
};
