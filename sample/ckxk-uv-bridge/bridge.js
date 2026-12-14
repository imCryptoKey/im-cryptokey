/**
 * bridge.js —— 桥页的全部浏览器侧逻辑（示例数据）。
 *
 * 它做的事很少：拿服务端的挑战、问系统要一次平台认证器操作、把结果原样交给服务端。
 * 真正的信任判断全在服务端（server.mjs 里调 verifyUvProof）。
 *
 * 生产里你会把它做成：
 *   - 你域名下的一个页面（rpId = 你的域名），或
 *   - 一个 iframe 嵌在你的登录页里（postMessage 用 uvvbridge 的通道名，校验 event.origin）
 * 见 src/uvbridge.js。
 */

const $ = (id) => document.getElementById(id);
const out = (o) => { $('log').textContent = JSON.stringify(o, null, 2); };

let state = { sid: null, challenge: null, rpId: null, origin: null, credentialId: null };

async function api(path, body) {
  const res = await fetch(path, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body || {}),
  });
  const json = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
  return json;
}

async function newChallenge() {
  const c = await api('/api/challenge');
  state = { ...state, sid: c.sid, challenge: c.challenge, rpId: c.rpId, origin: c.origin };
  $('o-rp').textContent = c.rpId;
  $('o-org').textContent = c.origin;
  $('rpid').textContent = c.rpId;
  return c;
}

$('bind').addEventListener('click', async () => {
  $('bind').disabled = true;
  try {
    const { challenge, rpId } = await newChallenge();
    const cred = await navigator.credentials.create({
      publicKey: {
        challenge: Uint8Array.from(atob(challenge.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0)),
        rp: { id: rpId, name: 'CKX-K sandbox' },
        user: { id: crypto.getRandomValues(new Uint8Array(16)), name: 'sandbox-user', displayName: 'Sandbox user' },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
        authenticatorSelection: {
          authenticatorAttachment: 'platform',
          userVerification: 'required',
          residentKey: 'discouraged',
          requireResidentKey: false,
        },
        timeout: 60000,
        attestation: 'none',
      },
    });
    const credentialId = btoa(String.fromCharCode(...new Uint8Array(cred.rawId))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const attestationObject = btoa(String.fromCharCode(...new Uint8Array(cred.response.attestationObject)))
      .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const r = await api('/api/bind', { credentialId, attestationObject });
    state.credentialId = credentialId;
    $('o-alg').textContent = r.uvAlg;
    $('o-fp').textContent = r.uvFp;
    $('o-cid').textContent = credentialId;
    $('login').disabled = false;
    out({ step: 'bind', ...r });
  } catch (e) {
    out({ step: 'bind', error: String(e && e.message || e) });
  } finally {
    $('bind').disabled = false;
  }
});

$('login').addEventListener('click', async () => {
  $('login').disabled = true;
  try {
    const { sid, challenge, rpId, origin } = await newChallenge();
    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge: Uint8Array.from(atob(challenge.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0)),
        rpId,
        userVerification: 'required',
        timeout: 60000,
        allowCredentials: [{
          type: 'public-key',
          id: Uint8Array.from(atob(state.credentialId.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0)),
        }],
      },
    });
    const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const uvProof = {
      authData: b64u(assertion.response.authenticatorData),
      clientDataJSON: b64u(assertion.response.clientDataJSON),
      signature: b64u(assertion.response.signature),
    };
    const r = await api('/api/login', { sid, credentialId: state.credentialId, uvProof });
    out({ step: 'login', challenge, origin, server: r });
  } catch (e) {
    out({ step: 'login', error: String(e && e.message || e) });
  } finally {
    $('login').disabled = false;
  }
});
