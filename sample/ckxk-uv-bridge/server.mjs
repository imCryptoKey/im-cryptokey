#!/usr/bin/env node
/**
 * server.mjs —— 在你自己的域名/端口上跑一个**真实的 RP**，验证「服务端可验证的在场证明」。
 *
 * 这不是说明书，是可以当场跑的东西：
 *
 *   node examples/ckxk-uv-bridge/server.mjs
 *   # 打开 http://localhost:8788
 *   # ① 点「登记这台设备」→ 系统指纹/面容/密码
 *   # ② 点「用强档登录」→ 又一次指纹
 *   # ③ 终端会打印这次验证的服务端日志（rpId / authData 前 32 字节 / origin / UV 位 / 验签结果）
 *
 * rpId 是 `localhost`，**不是** cryptokey.im —— 目的就是证明「强档不要求 cryptokey.im」。
 * 换成你的域名、部署到你的服务器，同一份代码即为你自己的 RP。
 *
 * 零依赖（Node ≥ 20）。生产里请把内存 Map 换成你的表，把 Ed25519 载荷签名补上（见 README「生产化」）。
 */

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

import { verifyUvProof, parseAttestation, publicKeyFingerprintLocal } from '../../src/uvproof.js';

/* base64url 的编解码本地写死三行：SDK 不导出它（内部工具），示例不该为这点小事拉依赖。 */
const b64u = (b) => Buffer.from(b).toString('base64url');
const unb64u = (s) => new Uint8Array(Buffer.from(String(s).replace(/-/g, '+').replace(/_/g, '/'), 'base64'));

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 8788);
const RP_ID = process.env.RP_ID || 'localhost';
const RP_ORIGIN = process.env.RP_ORIGIN || `http://localhost:${PORT}`;

/** 挑战（一次性）：sid → { challenge, used, createdAt } */
const challenges = new Map();
/** 凭据：credentialId → { uvPub, uvAlg, uvFp, createdAt } */
const credentials = new Map();

const CHAL_TTL_MS = 5 * 60 * 1000;
const json = (res, code, body) => {
  const buf = Buffer.from(JSON.stringify(body));
  res.writeHead(code, { 'content-type': 'application/json', 'content-length': buf.length, 'cache-control': 'no-store' });
  res.end(buf);
};
const readBody = (req) => new Promise((resolve, reject) => {
  let n = 0;
  const chunks = [];
  req.on('data', (c) => { n += c.length; if (n > 256 * 1024) { reject(new Error('too large')); req.destroy(); return; } chunks.push(c); });
  req.on('end', () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); } catch (e) { reject(e); } });
  req.on('error', reject);
});

const hex = (u8) => Buffer.from(u8).toString('hex');

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, RP_ORIGIN);
  const p = url.pathname;

  try {
    if (p === '/' || p === '/index.html') {
      const buf = fs.readFileSync(path.join(HERE, 'index.html'));
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
      return res.end(buf);
    }
    if (p === '/bridge.js') {
      const buf = fs.readFileSync(path.join(HERE, 'bridge.js'));
      res.writeHead(200, { 'content-type': 'application/javascript; charset=utf-8', 'cache-control': 'no-store' });
      return res.end(buf);
    }
    /* 让页面直接 import 我们发布的 SDK（同一份字节；也可以换成 npm 包） */
    if (p === '/sdk/ckxk.esm.js') {
      /* 三个位置：主仓构建产物 / 公仓 sdk/ / 同目录 sdk.mjs（平铺下载） */
      const cands = [
        path.join(HERE, '..', '..', 'dist', 'ckx', 'key', 'sdk', 'ckxk.esm.js'),
        path.join(HERE, '..', '..', 'sdk', 'ckxk.esm.js'),
        path.join(HERE, 'sdk.mjs'),
      ];
      const sd = cands.find((x) => fs.existsSync(x));
      if (!sd) return json(res, 503, { error: `SDK not found; run \`npm run build\` (tried: ${cands.map((x) => path.relative(HERE, x)).join(', ')})` });
      const buf = fs.readFileSync(sd);
      res.writeHead(200, { 'content-type': 'application/javascript; charset=utf-8' });
      return res.end(buf);
    }

    /* ① 下发挑战（一次性）。真实系统里这一步在「用户点了这个站点登录」之后。 */
    if (p === '/api/challenge' && req.method === 'POST') {
      const sid = b64u(crypto.randomBytes(32));
      const challenge = b64u(crypto.randomBytes(32));
      challenges.set(sid, { challenge, used: false, createdAt: Date.now() });
      return json(res, 200, { sid, challenge, rpId: RP_ID, origin: RP_ORIGIN });
    }

    /* ② 登记：把浏览器给的 attestationObject 解析出平台公钥，落库 */
    if (p === '/api/bind' && req.method === 'POST') {
      const body = await readBody(req);
      if (!body.attestationObject) return json(res, 400, { error: 'attestationObject required' });
      const parsed = parseAttestation(new Uint8Array(unb64u(body.attestationObject)));
      if (!parsed || parsed.unsupported || !parsed.raw) {
        return json(res, 400, { error: `unsupported authenticator key: ${parsed?.unsupported ?? 'unknown'}` });
      }
      const uvFp = await publicKeyFingerprintLocal(parsed.raw);
      const rec = { uvPub: b64u(parsed.raw), uvAlg: parsed.alg, uvFp, createdAt: new Date().toISOString() };
      credentials.set(body.credentialId, rec);
      log('bind', { credentialId: body.credentialId, uvAlg: rec.uvAlg, uvFp: rec.uvFp, rpId: RP_ID, origin: RP_ORIGIN });
      return json(res, 200, { ok: true, uvAlg: rec.uvAlg, uvFp: rec.uvFp });
    }

    /* ③ 登录：**先原子消费挑战，再验证明**（顺序不能反） */
    if (p === '/api/login' && req.method === 'POST') {
      const body = await readBody(req);
      const rec0 = challenges.get(String(body.sid));
      if (!rec0) return json(res, 401, { error: 'CKXK_INVALID_CHALLENGE' });
      if (rec0.used) return json(res, 401, { error: 'CKXK_INVALID_CHALLENGE' });
      if (Date.now() - rec0.createdAt > CHAL_TTL_MS) return json(res, 401, { error: 'CKXK_INVALID_CHALLENGE' });
      rec0.used = true;                                   // 一次性：失败也烧掉，不给第二次机会

      const cred = credentials.get(String(body.credentialId));
      if (!cred) return json(res, 401, { error: 'CKXK_UNKNOWN_CREDENTIAL' });
      if (!cred.uvPub) return json(res, 401, { error: 'CKXK_UV_NOT_REGISTERED' });
      if (!body.uvProof) return json(res, 401, { error: 'CKXK_UV_NOT_PRESENT' });

      const r = await verifyUvProof({
        uvPub: cred.uvPub,
        uvAlg: cred.uvAlg,
        uvPubFingerprint: cred.uvFp,
        proof: body.uvProof,
        rpId: RP_ID,
        challenge: rec0.challenge,                        // 逐字节：与下发的那个完全相等
        origin: RP_ORIGIN,
      });

      /* 服务端日志：这就是外部核查者要看的那几条（rpId / authData[0..32] / origin / UV 位）。 */
      log(r.ok ? 'login-uv-ok' : 'login-uv-fail', {
        credentialId: body.credentialId,
        rpId: RP_ID,
        origin: RP_ORIGIN,
        uvBit: r.ok ? 1 : 0,
        code: r.code ?? null,
        rpIdHashInAuthData: body.uvProof?.authData ? hex(unb64u(body.uvProof.authData).slice(0, 32)) : null,
        expectedRpIdHash: crypto.createHash('sha256').update(RP_ID).digest('hex'),
        signCount: r.signCount ?? null,
      });
      /* 对外只回一个错误码（细分原因只在日志里），否则就是账号枚举/预言机 */
      return r.ok ? json(res, 200, { ok: true, uv: true }) : json(res, 401, { error: 'CKXK_ASSERTION_INVALID' });
    }

    return json(res, 404, { error: 'not found' });
  } catch (e) {
    return json(res, 500, { error: String(e && e.message || e) });
  }
});

function log(event, fields) {
  /* 一行 JSON：便于外部核查者把终端输出原样贴进报告 */
  console.log(JSON.stringify({ t: new Date().toISOString(), event, ...fields }));
}

server.listen(PORT, () => {
  log('listening', { url: RP_ORIGIN, rpId: RP_ID, note: 'rpId 是你的域名，不是 cryptokey.im' });
});
