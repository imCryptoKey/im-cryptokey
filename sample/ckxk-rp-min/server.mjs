/**
 * server.mjs —— 零依赖 Node 20 示例服务（默认开箱即跑）
 *
 *   node server.mjs                   # https://app.localhost:8787（自签证书，首次自动生成到系统临时目录）
 *   node server.mjs --insecure-local  # http://app.localhost:8787（显式跳过 origin 校验，仅本地演示）
 *   PORT=9000 RPD=app.example.com RPORIGIN=https://app.example.com node server.mjs
 *
 * 为什么默认是 https + `app.localhost` 而不是 `http://localhost`：
 *   CKX-K 的 origin 规范式强制 https、且 host 必须是带点的 DNS 名（IP 字面量与单标签一律拒）。
 *   裸 `localhost` / `http://` 连本示例自己的 `assertOrigin` 都过不去——照抄它联调必然撞墙，
 *   所以默认值本身就是合规的：`app.localhost` 有合法的两段 host（浏览器解析到 127.0.0.1），
 *   配上自签证书就是 `https://app.localhost:8787`，真机 im-CryptoKey 也能直接扫。
 *   浏览器首次会提示「证书不受信任」——接受一次即可（自签证书只用于本机）。
 *   `--insecure-local` 是**逃生口**：只给「连 openssl 都没有」的机器做纯本地演示，
 *   它会让载荷里的 origin 变成 `http://...`（不合规，真机 im-CryptoKey 会拒）。绝不可上线。
 */

import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createRp } from './rp.mjs';
import { assertOrigin } from './ckxk.esm.js';
import { createSessions, SESSION_COOKIE } from './middleware.mjs';
import { createApprovalGate } from './approval.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 8787);
/* 默认只绑回环。起因：审计指出「demo 模式 = 无证明签 AAL=1」，而 `listen(PORT)` 默认绑 0.0.0.0 ——
   同一局域网里任何人都能拿到一份可签发 enroll/revoke 载荷的会话。`app.localhost` 本来就解析到 127.0.0.1，
   所以限制回环对「本机演示 + 真机扫码」没有任何损失；要放开必须显式 `HOST=0.0.0.0`。 */
const HOST = process.env.HOST || '127.0.0.1';
const RP_ID = process.env.RPD || 'app.localhost';
const INSECURE_LOCAL = process.argv.includes('--insecure-local');
const SCHEME = INSECURE_LOCAL ? 'http' : 'https';
const ORIGIN = process.env.RPORIGIN || `${SCHEME}://${RP_ID}${PORT === 443 ? '' : `:${PORT}`}`;
const LABEL = process.env.RPLABEL || 'ckxk-rp-min（示例）';

/* 启动即自检：示例自己必须符合它教你的那条规则（不合法就当场报错，别等联调才发现） */
if (INSECURE_LOCAL) {
  console.warn('⚠️  --insecure-local：跳过 origin 校验，载荷里的 origin 不是合规的 https 规范式。');
  console.warn('⚠️  只能本机演示；真机 im-CryptoKey 会拒这种 origin，上线前务必用真实 https 域名。');
} else {
  try {
    assertOrigin(ORIGIN, RP_ID);
  } catch (e) {
    console.error(`❌ origin 不合规：${ORIGIN}（${e.code || e.message}）`);
    console.error('   要求：https://<小写 ASCII 域名>[:端口]，本机演示用 https://app.localhost:8787。');
    process.exit(2);
  }
}

/** 自签证书：存在就复用，不存在就用 openssl 生成一次（零 npm 依赖）。 */
function ensureCert() {
  // 放系统临时目录：不污染示例目录，也不进 zip
  const dir = path.join(os.tmpdir(), 'ckxk-rp-min-dev-cert');
  const keyPath = path.join(dir, 'dev.key.pem');
  const crtPath = path.join(dir, 'dev.crt.pem');
  if (fs.existsSync(keyPath) && fs.existsSync(crtPath)) return { keyPath, crtPath };
  fs.mkdirSync(dir, { recursive: true });
  const base = ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '365',
    '-keyout', keyPath, '-out', crtPath, '-subj', '/CN=app.localhost'];
  const san = ['-addext', 'subjectAltName=DNS:app.localhost,DNS:localhost,IP:127.0.0.1'];
  let r = spawnSync('openssl', [...base, ...san], { stdio: 'pipe' });
  if (r.status !== 0) r = spawnSync('openssl', base, { stdio: 'pipe' }); // 老 openssl 不支持 -addext
  if (r.status !== 0 || !fs.existsSync(keyPath) || !fs.existsSync(crtPath)) return null;
  return { keyPath, crtPath };
}

const rp = await createRp({
  rpId: RP_ID, origin: ORIGIN, label: LABEL,
  // 细分失败原因只进服务端日志（响应体永远只有 CKXK_ASSERTION_INVALID）
  log: (reason) => console.warn(`[ckxk-rp-min][internal] ${reason}`),
});

/* R-4 v1（第三方 RP 能力）：高价值操作冷静期 + 两次 im-CryptoKey 交易签名。
   默认 15 分钟冷静期；官网不调用本层，这是示例 RP 自己启用的能力。 */
const approvalGate = createApprovalGate({ rp });

const json = (res, body, status = 200) => {
  const text = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'content-length': Buffer.byteLength(text),
  });
  res.end(text);
};

/* ------------------------------------------------------------------ 会话层（R-1）
 *
 * 以前这里是一枚 `ckxk_demo_session=1` 的裸 cookie —— 谁拿到它就能签 enroll / revoke 载荷。
 * 现在换成本仓库发布的中间件（`middleware.mjs`）：令牌由 RP 用**自己的** Ed25519 钥封条，
 * 每次请求一次性（`jti`），并且逐请求要求一份**持有证明**。
 *
 * 但浏览器控制台里**没有私钥**（私钥在 im-CryptoKey 里），签不出持有证明。所以这个示例默认跑在
 * `demo` 模式：封条照样验，证明跳过，并在每个响应上写 `x-ckxk-session-bound: no` + 启动时告警。
 * 想验证真正的绑定路径：
 *
 *     CKXK_REQUIRE_PROOF=1 node server.mjs      # 此时控制台的 enroll/revoke 会 401（这是**正确**行为）
 *
 * 生产接入请照 `middleware.mjs` 顶部的注释把 `demoUnbound` 去掉 —— 它旁边那句「别静默」就是为此写的。
 */
const REQUIRE_PROOF = process.env.CKXK_REQUIRE_PROOF === '1';

/* RP 的会话签名钥：进程内生成（重启后旧 cookie 全失效 —— 示例够用；生产请持久化并轮换）。 */
const sessionKeys = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);

/* 内存 stores：契约见 middleware.mjs / session.js。
   生产请换 KV/D1，并注意两件事：① `seenNonce`/`seenJti` 要能真去重；② `accountEpoch` 必须**显式返回 0**
   给新账号，返回 undefined = 全部拒绝（fail-closed，故意的）。 */
const sessionStores = (() => {
  /* `Map<值, 过期秒>`：示例也要有回收，否则一个长跑的进程会把「用过的 nonce」攒成内存泄漏。 */
  const nonces = new Map();
  const jtis = new Map();
  const seqs = new Map();
  const prune = (m, expSec) => {
    if (m.size < 2000) return;
    const cutoff = Math.floor(Date.now() / 1000);
    for (const [k, exp] of m) if (exp <= cutoff) m.delete(k);
  };
  const seen = (m, key, expSec) => {
    prune(m, expSec);
    if (m.has(key)) return true;
    m.set(key, expSec);
    return false;
  };
  return {
    accountEpoch: async () => rp.accountEpoch(),
    credGeneration: async (credId) => {
      const m = rp.memberList().find((x) => x.credId === credId && x.status === 'active');
      return m ? m.generation : undefined; /* undefined = 已撤销 → GENERATION_STALE */
    },
    acceptAuthSeq: async (credId, seq) => {
      const last = seqs.get(credId) || 0;
      if (!(seq > last)) return false;
      seqs.set(credId, seq);
      return true;
    },
    seenNonce: async (n, exp) => seen(nonces, n, exp),
    seenJti: async (j, exp) => seen(jtis, j, exp),
  };
})();

const sessions = createSessions({
  issuerPrivateKey: sessionKeys.privateKey,
  issuerPublicKey: sessionKeys.publicKey,
  stores: sessionStores,
  resolvePublicKey: (credId) => rp.memberPublicKey(credId),
  demoUnbound: !REQUIRE_PROOF,
  secure: !INSECURE_LOCAL,
  log: (m) => console.warn(`[ckxk-rp-min][session] ${m}`),
});

/**
 * 需要「已登录」的动作：口令换成**动作等级 + 持有证明**。
 * `credential.enroll` / `credential.revoke` 在等级表里都是 1 级（高价值），所以还额外要求 aal=1。
 */
async function requireSession(req, res, action) {
  /* `req.body` 必须是**原始字符串**（见 readRaw 的注释）：调用方在解析 JSON 之前就把它放好了。 */
  const out = await sessions.require(req, { action, proof: req.headers['x-ckxk-proof'] });
  if (!out.ok) { sessions.reject(res, out); return null; }
  /* 轮换（`set-cookie`）必须真的回给客户端，否则下一次请求会撞 `jti` 一次性 —— 这是「一次一令牌」
     语义下最容易漏的一步：验过了、也算对了，但客户端手里还是旧票。 */
  for (const [k, v] of Object.entries(out.headers || {})) res.setHeader(k, v);
  return out;
}

/**
 * 读**原始**正文（读一次）。
 *
 * 为什么必须留着原始字符串：持有证明签的是 `sha256(body)` 的字节，不是「解析后再序列化」的结果。
 * 先 `JSON.parse` 再拿对象去拼签名输入，等于给空 body 签名（两者 JSON 文本不同），
 * 于是「证明绑定了这次请求的正文」这句话就不成立 —— 审计当场抓到的一条，这里按字节传下去。
 */
const readRaw = (req) => new Promise((resolve) => {
  let raw = '';
  req.on('data', (c) => { raw += c; if (raw.length > 64 * 1024) req.destroy(); });
  req.on('end', () => resolve(raw));
});
const parseJson = (raw) => { try { return JSON.parse(raw || '{}'); } catch { return null; } };

const page = () => fs.readFileSync(path.join(here, 'index.html'));

const handler = async (req, res) => {
  const url = new URL(req.url, `${SCHEME}://${RP_ID}:${PORT}`);
  const { pathname } = url;

  try {
    if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
      const buf = page();
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'content-length': buf.length });
      return res.end(buf);
    }

    // 公开发现（你的 RP 身份；pub 是公开信息）
    if (req.method === 'GET' && pathname === '/api/rp') {
      return json(res, {
        rpId: RP_ID, origin: ORIGIN, alg: 'ed25519', algs: ['ed25519'],
        pub: (await rp.pairPayload()).pub, fingerprint: await rp.fingerprint(),
      });
    }

    if (req.method === 'GET' && pathname === '/api/state') return json(res, rp.state());

    // 建立会话（生产环境 = 用户用密码 / 2FA / 平台认证器真正登录之后，由**服务端**签发）
    if (req.method === 'POST' && pathname === '/api/session') {
      const first = rp.memberList().find((m) => m.status === 'active');
      const issued = await sessions.issue({
        sid: 'demo-account',
        /* 演示登录取「最近加的那把」；真机上这里必须是**这次仪式验过的那一把** */
        credId: first ? first.credId : 'no-credential',
        gen: first ? first.generation : 1,
        epoch: rp.accountEpoch(),
        aal: 1,
        presid: '',
      });
      const body = JSON.stringify({
        ok: true,
        note: REQUIRE_PROOF
          ? 'session issued：接下来每个请求都要带持有证明（x-ckxk-proof）'
          : 'demo session：令牌已封条，但本模式不要求持有证明（x-ckxk-session-bound: no）',
        bound: REQUIRE_PROOF,
      });
      res.writeHead(200, {
        'content-type': 'application/json; charset=utf-8',
        'set-cookie': issued.cookie,
        'cache-control': 'no-store',
        'content-length': Buffer.byteLength(body),
        'x-ckxk-session-bound': REQUIRE_PROOF ? 'yes' : 'no',
      });
      return res.end(body);
    }

    // 出载荷：{action:'pair'|'enroll'|'login'|'revoke'}
    if (req.method === 'POST' && pathname === '/api/payload') {
      const raw = await readRaw(req);
      req.body = raw; /* 验签要用**同一份字节**，所以先落在这里，再解析成对象 */
      const body = parseJson(raw);
      if (!body) return json(res, { ok: false, code: 'BAD_JSON' }, 400);
      const action = String(body.action || '');

      if (action === 'pair') return json(res, { ok: true, payload: await rp.pairPayload() });

      if (action === 'enroll') {
        // 注册必须发生在**已强认证的会话**内：会话层不过就不给载荷
        const sEnroll = await requireSession(req, res, 'credential.enroll');
        if (!sEnroll) return undefined;
        // body.replaces：换「本机这把」时点名要撤的旧 credId；省略 = 加一台新设备
        const p = await rp.enrollPayload(body.replaces ? { replaces: String(body.replaces) } : {});
        if (!p.ok) return json(res, p, p.code === 'CKXK_TOO_MANY_CREDS' ? 409 : 404);
        return json(res, { ok: true, payload: p });
      }

      if (action === 'login') {
        // body.credId 可选：不给就按「最近加的那把」出载荷（仅默认行为，不是授权）
        const p = await rp.loginPayload(body.credId ? { credId: String(body.credId) } : {});
        return json(res, p.ok ? { ok: true, payload: p.payload } : p, p.ok ? 200 : 403);
      }

      if (action === 'revoke') {
        const sRevoke = await requireSession(req, res, 'credential.revoke');
        if (!sRevoke) return undefined;
        const p = await rp.revokePayload({ credId: body.credId });
        return json(res, p.ok ? { ok: true, payload: p.payload } : p, p.ok ? 200 : 404);
      }

      return json(res, { ok: false, code: 'BAD_ACTION' }, 400);
    }

    // ------------------------------------------------------------ R-4：高价值操作待批单
    // 请求体是原始 JSON；先落 `req.body` 再交给会话层（持有证明签的是原始字节）。
    if (req.method === 'POST' && pathname === '/api/approval/request') {
      const raw = await readRaw(req);
      req.body = raw;
      const body = parseJson(raw);
      if (!body) return json(res, { ok: false, code: 'BAD_JSON' }, 400);
      const action = body.tx && typeof body.tx.action === 'string' ? body.tx.action : 'payout';
      const sReq = await requireSession(req, res, action);
      if (!sReq) return undefined;
      const out = await approvalGate.request({ tx: body.tx, accountId: 'demo' });
      return json(res, out, out.ok ? 201 : (out.status || 400));
    }

    if (req.method === 'GET' && pathname === '/api/approval') {
      req.body = '';
      const sReq = await requireSession(req, res, 'session.read');
      if (!sReq) return undefined;
      return json(res, { ok: true, pending: approvalGate.list({ accountId: 'demo' }) });
    }

    if (req.method === 'POST' && pathname === '/api/approval/keyer') {
      const raw = await readRaw(req);
      req.body = raw;
      const body = parseJson(raw);
      if (!body) return json(res, { ok: false, code: 'BAD_JSON' }, 400);
      const sReq = await requireSession(req, res, 'payout');
      if (!sReq) return undefined;
      const out = await approvalGate.beginKeyer({
        id: body.id, phase: body.phase, accountId: 'demo',
      });
      return json(res, out, out.ok ? 200 : (out.status || 400));
    }

    if (req.method === 'POST' && pathname === '/api/approval/submit') {
      const raw = await readRaw(req);
      req.body = raw;
      const body = parseJson(raw);
      if (!body) return json(res, { ok: false, code: 'BAD_JSON' }, 400);
      const sReq = await requireSession(req, res, 'payout');
      if (!sReq) return undefined;
      const resp = body.resp || {
        sid: body.sid, credId: body.credId, sig: body.sig, alg: body.alg, tx: body.tx,
      };
      const out = await approvalGate.submitKeyer({
        id: body.id, phase: body.phase, resp, accountId: 'demo',
      });
      return json(res, out, out.ok ? 200 : (out.status || 400));
    }

    if (req.method === 'POST' && pathname === '/api/approval/cancel') {
      const raw = await readRaw(req);
      req.body = raw;
      const body = parseJson(raw);
      if (!body) return json(res, { ok: false, code: 'BAD_JSON' }, 400);
      const sReq = await requireSession(req, res, 'payout');
      if (!sReq) return undefined;
      const out = approvalGate.cancel({ id: body.id, token: body.token, accountId: 'demo' });
      return json(res, out, out.ok ? 200 : (out.status || 400));
    }

    // 收回传：{resp:{...}}（im-CryptoKey 里复制的整段 JSON）
    if (req.method === 'POST' && ['/api/enroll', '/api/login', '/api/revoke'].includes(pathname)) {
      const raw = await readRaw(req);
      req.body = raw;
      const body = parseJson(raw);
      const resp = body && (body.resp || body);
      if (!resp || typeof resp !== 'object') return json(res, { ok: false, code: 'BAD_JSON' }, 400);

      const map = { '/api/enroll': rp.submitEnroll, '/api/login': rp.submitLogin, '/api/revoke': rp.submitRevoke };
      const out = await map[pathname](resp);
      // 断言失败只有一种对外码（401）：细分原因在服务端日志里，不进响应体
      const status = out.ok ? 200
        : out.code === 'CKXK_RATE_LIMITED' ? 429
          : out.code === 'CKXK_ASSERTION_INVALID' ? 401
            : 400;
      return json(res, out, status);
    }

    return json(res, { ok: false, code: 'NOT_FOUND' }, 404);
  } catch (e) {
    // 红线：不要把 challenge / 签名 / 公钥写进日志（pitfalls §12）
    console.error('[ckxk-rp-min]', e && e.code ? e.code : 'internal');
    return json(res, { ok: false, code: 'INTERNAL' }, 500);
  }
};

let server;
if (INSECURE_LOCAL) {
  server = http.createServer(handler);
} else {
  const cert = ensureCert();
  if (!cert) {
    console.error('❌ 生成自签证书失败（需要 openssl）。两个选择：');
    console.error('   1) 装 openssl（Debian/Ubuntu: apt install openssl；macOS 自带）；');
    console.error('   2) 纯本地看 UI：node server.mjs --insecure-local （origin 不合规，真机 im-CryptoKey 会拒）。');
    process.exit(2);
  }
  server = https.createServer({
    key: fs.readFileSync(cert.keyPath), cert: fs.readFileSync(cert.crtPath),
  }, handler);
}

server.listen(PORT, HOST, async () => {
  console.log(`ckxk-rp-min  ${ORIGIN}  （监听 ${HOST}:${PORT}）`);
  if (!INSECURE_LOCAL) console.log('  ⚠️  自签证书：浏览器首次会提示不受信任，接受一次即可（仅本机）。');
  console.log(`  RP 指纹：${await rp.fingerprint()}   （让用户与 im-CryptoKey 里显示的值核对）`);
  console.log(`  rpId=${RP_ID}  origin=${ORIGIN}（载荷、M、信封三处逐字符相同）`);
  console.log('  注意：示例用内存表，重启即清空；生产请换成数据库 + 原子认领。');
  if (REQUIRE_PROOF) {
    console.log('  会话模式：bound（每个受保护请求都要 x-ckxk-proof；控制台里没有私钥 → enroll/revoke 会 401，属正确行为）');
  } else {
    console.warn('  ⚠️  会话模式：demo（令牌有封条，但**不要求**持有证明，响应头 x-ckxk-session-bound: no）');
    console.warn('  ⚠️  要验证真正的绑定路径：CKXK_REQUIRE_PROOF=1 node server.mjs');
  }
});
