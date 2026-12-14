/**
 * server.mjs —— 并存 demo：**主登录（密码）一行不动**，旁边加一条 im-CryptoKey 通路。
 *
 *   node server.mjs                 # https://localhost:8787（自签证书，浏览器接受一次）
 *   node server.mjs --insecure-local # http://127.0.0.1:8787（仅本地看 UI；真机 im-CryptoKey 会拒）
 *
 * 路由（全部零依赖）：
 *   GET  /                      demo 页（一个「用 im-CryptoKey 登录」按钮）
 *   POST /api/password          ① 主登录（假实现：任何密码都过 —— 换成你现有的登录）
 *   GET  /api/ckxk/challenge   ② 出挑战（带 envSig）
 *   POST /api/ckxk/verify      ③ 验回执 → 发会话
 *   GET  /api/ckxk/bind        ④ 已登录后，出「绑定第二把钥匙」载荷
 *   POST /api/ckxk/bind        ⑤ 提交绑定
 *   GET  /api/state            调试：成员表 / 挑战数 / 指纹
 *
 * 会话用 HttpOnly Cookie（`sid` 只放服务端 Map；本示例不落库）。
 */

import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import { publicKeyFingerprint } from '../../src/index.js';
import { createCoexist, loadRpPrivateKey } from './coexist.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const INSECURE_LOCAL = process.argv.includes('--insecure-local');
const PORT = Number(process.env.PORT) || 8787;
const RP_ID = process.env.RP_ID || 'localhost';
const ORIGIN = process.env.RPORIGIN || (INSECURE_LOCAL ? `http://127.0.0.1:${PORT}` : `https://${RP_ID}:${PORT}`);
const b64u = (b) => Buffer.from(b).toString('base64url');

/* 演示用：进程内生成 RP 私钥（生产从 env `CKX_RP_SEED` 读，见 the implementation） */
const rp = await createCoexist({
  rpId: RP_ID,
  origin: ORIGIN,
  rpPrivateKey: await loadRpPrivateKey(b64u(randomBytes(32))),
  log: (r) => console.log(`  [ckxk] ${r}`),
});

const sessions = new Map(); // sessionId → userId（生产：Redis/DB + TTL）

const send = (res, code, body, headers = {}) => {
  res.writeHead(code, { 'content-type': 'application/json; charset=utf-8', ...headers });
  res.end(JSON.stringify(body));
};
const readBody = (req) => new Promise((resolve, reject) => {
  let raw = '';
  req.on('data', (c) => { raw += c; if (raw.length > 1e6) req.destroy(new Error('too large')); });
  req.on('end', () => { try { resolve(raw ? JSON.parse(raw) : {}); } catch (e) { reject(e); } });
  req.on('error', reject);
});
const cookieUser = (req) => {
  const m = /(?:^|;\s*)ckxk_session=([^;]+)/.exec(req.headers.cookie || '');
  return m ? sessions.get(m[1]) : null;
};

const handler = async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const p = url.pathname;

  if (req.method === 'GET' && (p === '/' || p === '/index.html')) {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    return void res.end(fs.readFileSync(path.join(here, 'index.html')));
  }

  /* ① 主登录：你的现有实现（这里任何密码都过，只为演示「并存」） */
  if (req.method === 'POST' && p === '/api/password') {
    const { userId = 'u-alice' } = await readBody(req);
    const sid = b64u(randomBytes(24));
    sessions.set(sid, userId);
    return send(res, 200, { ok: true, userId, mode: 'password' }, { 'set-cookie': `ckxk_session=${sid}; HttpOnly; SameSite=Lax; Path=/` });
  }

  /* ② 出挑战：**必须已登录**（并存场景：用户先登录，再加第二把钥匙） */
  if (req.method === 'GET' && p === '/api/ckxk/challenge') {
    const userId = cookieUser(req);
    if (!userId) return send(res, 401, { ok: false, code: 'NOT_SIGNED_IN' });
    const r = await rp.challenge(userId, { credId: url.searchParams.get('credId') || undefined });
    return send(res, r.ok ? 200 : 409, r);
  }

  /* ③ 验回执：sid 一次性消费（先占位再验）→ 发会话 */
  if (req.method === 'POST' && p === '/api/ckxk/verify') {
    const body = await readBody(req);
    const r = await rp.verify(body);
    if (!r.ok) return send(res, 401, r);
    const sid = b64u(randomBytes(24));
    sessions.set(sid, r.userId);
    return send(res, 200, { ok: true, userId: r.userId, mode: 'ckxk' }, { 'set-cookie': `ckxk_session=${sid}; HttpOnly; SameSite=Lax; Path=/` });
  }

  /* ④ 出「绑定第二把钥匙」载荷（已登录才允许） */
  if (req.method === 'GET' && p === '/api/ckxk/bind') {
    const userId = cookieUser(req);
    if (!userId) return send(res, 401, { ok: false, code: 'NOT_SIGNED_IN' });
    const r = await rp.bind(userId, { pub: url.searchParams.get('pub'), credId: url.searchParams.get('credId') });
    return send(res, r.ok ? 200 : 409, r);
  }

  /* ⑤ 提交绑定 */
  if (req.method === 'POST' && p === '/api/ckxk/bind') {
    const r = await rp.submitBind(await readBody(req));
    return send(res, r.ok ? 200 : 401, r);
  }

  if (req.method === 'GET' && p === '/api/state') {
    const userId = cookieUser(req);
    return send(res, 200, {
      rpId: RP_ID, origin: ORIGIN, signedIn: Boolean(userId),
      fingerprint: await (async () => {
        const c = rp._creds.get([...rp._creds.keys()][0]);
        return c ? publicKeyFingerprint(Buffer.from(c.pub, 'base64url')) : null;
      })(),
      credentials: [...rp._creds.values()].map((c) => ({ credId: c.credId, userId: c.userId, status: c.status })),
    });
  }

  send(res, 404, { ok: false, code: 'NOT_FOUND' });
};

function ensureCert() {
  const dir = path.join(here, '.cert');
  const keyPath = path.join(dir, 'key.pem');
  const crtPath = path.join(dir, 'crt.pem');
  if (fs.existsSync(keyPath) && fs.existsSync(crtPath)) return { keyPath, crtPath };
  try {
    fs.mkdirSync(dir, { recursive: true });
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '7',
      '-subj', `/CN=${RP_ID}`, '-addext', `subjectAltName=DNS:${RP_ID}`, '-keyout', keyPath, '-out', crtPath]);
    return { keyPath, crtPath };
  } catch { return null; }
}

const server = INSECURE_LOCAL
  ? http.createServer(handler)
  : (() => {
    const cert = ensureCert();
    if (!cert) {
      console.error('❌ 生成自签证书失败（需要 openssl）。或加 --insecure-local 只看 UI。');
      process.exit(2);
    }
    return https.createServer({ key: fs.readFileSync(cert.keyPath), cert: fs.readFileSync(cert.crtPath) }, handler);
  })();

server.listen(PORT, () => {
  console.log(`ckxk-coexist  ${ORIGIN}`);
  console.log('  ① 主登录（密码）→ ② 出挑战 → ③ 验回执 → ④ 绑第二把钥匙');
  console.log(`  打开 ${ORIGIN}/ （自签证书首次需接受一次）`);
  console.log('  示例用内存表，重启即清空；生产请换成数据库 + 原子认领。');
});
