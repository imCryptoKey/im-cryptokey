/**
 * middleware.test.mjs —— R-1 的 RP 中间件层回归（离线、零依赖、无需 im-CryptoKey）
 *
 * 它扮演三种角色：RP（签发会话）、客户端（用成员的私钥签持有证明）、以及一个**手上有私钥的坏人**
 * （试图自造 aal / 改 gen / 换路径 / 重放 nonce）。坏人这一侧是重点：会话绑定方案的价值全在
 * 「持有设备私钥的人能做什么、不能做什么」，所以每条「不能」都要有一条断言。
 *
 *   node middleware.test.mjs      # 期望 ✅ 全部通过
 */

import { generateKeyPairSync, randomBytes } from 'node:crypto';
import {
  canonicalProofInput,
  encodeBase64url,
  serializeToken,
  checkTokenShape,
  SESSION_ERROR,
} from './ckxk.esm.js';
import {
  createSessions,
  cookieFor,
  clearCookie,
  readCookie,
  unpackCookie,
  packCookie,
  statusFor,
  SESSION_COOKIE,
  MAX_TTL_SECONDS,
} from './middleware.mjs';

let pass = 0;
const fails = [];
const check = (name, cond, extra) => {
  if (cond) { pass++; console.log(`  ✅ ${name}`); } else { fails.push(name); console.log(`  ❌ ${name}${extra ? ` — ${extra}` : ''}`); }
};

/* ---------------------------------------------------------------- 夹具 */

/** WebCrypto Ed25519 密钥对（Node 20+ 原生支持）。 */
const webKeyPair = async () => crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
/** 同时给出一份 DER，模拟「从数据库里读出来的成员公钥」。 */
const derPair = () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return {
    privPkcs8: new Uint8Array(privateKey.export({ type: 'pkcs8', format: 'der' })),
    pubRaw: new Uint8Array(publicKey.export({ type: 'spki', format: 'der' }).subarray(-32)),
  };
};

const enc = new TextEncoder();
let clock = Date.UTC(2026, 11, 17, 3, 0, 0);
const now = () => clock;

const rpKeys = await webKeyPair();
const cred = await webKeyPair();

/** 内存 stores：契约见 session.js 顶部注释。 */
const mkStores = () => {
  const state = {
    epochs: new Map([['sid-1', 0]]),
    gens: new Map([['cred-1', 1]]),
    nonces: new Set(),
    jtis: new Set(),
    seqs: new Map(),
  };
  return {
    state,
    accountEpoch: async (sid) => state.epochs.get(sid),
    credGeneration: async (credId) => state.gens.get(credId),
    acceptAuthSeq: async (credId, seq) => {
      const last = state.seqs.get(credId) || 0;
      if (seq <= last) return false;
      state.seqs.set(credId, seq);
      return true;
    },
    seenNonce: async (nonce) => {
      if (state.nonces.has(nonce)) return true;
      state.nonces.add(nonce);
      return false;
    },
    seenJti: async (jti) => {
      if (state.jtis.has(jti)) return true;
      state.jtis.add(jti);
      return false;
    },
  };
};

const mkSessions = (over = {}) => {
  const stores = over.stores || mkStores();
  const sessions = createSessions({
    issuerPrivateKey: rpKeys.privateKey,
    issuerPublicKey: rpKeys.publicKey,
    stores,
    resolvePublicKey: async (credId) => (credId === 'cred-1' && stores.state.gens.has('cred-1') ? cred.publicKey : null),
    now,
    secure: true,
    ...over,
  });
  return { sessions, stores };
};

/** 造一次请求 + 一份合法证明（客户端侧）。 */
const makeRequest = async (cookie, {
  method = 'POST', path = '/api/payout', body = '{"amount":1}', nonce, ts, signWith = cred.privateKey,
} = {}) => {
  const { tokenStr } = unpackCookie(cookie);
  const token = JSON.parse(tokenStr);
  const n = nonce || encodeBase64url(crypto.getRandomValues(new Uint8Array(12)));
  const t = ts === undefined ? Math.floor(clock / 1000) : ts;
  const input = await canonicalProofInput({ method, path, body, ts: t, nonce: n, token: tokenStr });
  const sig = await crypto.subtle.sign({ name: 'Ed25519' }, signWith, enc.encode(input));
  return {
    req: {
      method,
      url: path,
      body,
      headers: { cookie: `${SESSION_COOKIE}=${cookie}`, 'x-ckxk-ts': String(t), 'x-ckxk-nonce': n },
    },
    proof: encodeBase64url(new Uint8Array(sig)),
    nonce: n,
  };
};

/** `set-cookie` → cookie 值（轮换后的那一枚）。 */
const cookieValueOf = (setCookie) => String(setCookie || '').slice(`ckxk_sid=`.length).split(';')[0];
const cookieOfFromSetCookie = (out) => cookieValueOf(out.headers && out.headers['set-cookie']);
const cookieOf = (issued) => cookieValueOf(issued.cookie);

/* ---------------------------------------------------------------- 1. cookie 层 */

console.log('— cookie 作用域 —');
{
  const c = cookieFor('abc', { maxAge: 900 });
  check('HttpOnly 默认开', /(^|; )HttpOnly(;|$)/.test(c));
  check('Secure 默认开', /(^|; )Secure(;|$)/.test(c));
  check('SameSite=Lax 默认', /SameSite=Lax/.test(c));
  check('Path=/ 默认', /Path=\//.test(c));
  check('Max-Age 随 TTL', /Max-Age=900/.test(c));
  check('本机 http 演示可显式关掉 Secure', !/Secure/.test(cookieFor('abc', { secure: false })));
  check('清 cookie = Max-Age=0', /Max-Age=0/.test(clearCookie()));
  check('readCookie 能从多枚里挑出自己那枚', readCookie('a=1; ckxk_sid=xyz; b=2') === 'xyz');
  check('readCookie 无则空串（不抛）', readCookie(undefined) === '');
}

/* ---------------------------------------------------------------- 2. 签发 */

console.log('— 签发与封条 —');
{
  const { sessions } = mkSessions();
  const s = await sessions.issue({ sid: 'sid-1', credId: 'cred-1', gen: 1, epoch: 0, aal: 1, presid: 'p1' });
  const parsed = unpackCookie(cookieOf(s));
  check('令牌可解析回去', !!parsed && parsed.token.credId === 'cred-1');
  check('cookie 里带封条（tokenStr.seal）', !!parsed && parsed.seal.length > 20);
  check('令牌 TTL ≤ 900s', s.token.exp - s.token.iat === MAX_TTL_SECONDS);
  check('jti 是随机的 22 字符 base64url', typeof s.token.jti === 'string' && s.token.jti.length === 22);
  check('令牌形态合法（checkTokenShape 放行）', checkTokenShape(s.token, { now: clock }) === null);
  check('两枚令牌的 jti 不同（真随机，不是常量）', (await sessions.issue({ sid: 'sid-1', credId: 'cred-1', gen: 1, aal: 1 })).token.jti !== s.token.jti);
  /* cookie 值的字符集：RFC 6265 不允许 `"` `,` `;` `\` 与空白 —— 令牌是 JSON，直接塞进去就是「服务端自测全过、
     到浏览器里会话莫名掉」的来源。这里按字节断言只出现 cookie-octet。 */
  const rawCookieValue = cookieOf(s);
  check('cookie 值只含 RFC 6265 允许的字符', /^[A-Za-z0-9._~!$&'()*+\-/:<=>?@[\]^`{|}]+$/.test(rawCookieValue), rawCookieValue.slice(0, 24));
  check('cookie 值不含 JSON 引号/花括号（已 base64url 编码）', !/["{},;\s]/.test(rawCookieValue));
}

/* ---------------------------------------------------------------- 3. 正常路径 */

console.log('— 正常路径 —');
{
  const { sessions } = mkSessions();
  const s = await sessions.issue({ sid: 'sid-1', credId: 'cred-1', gen: 1, epoch: 0, aal: 1, presid: 'p1' });
  const cookie = cookieOf(s);
  const { req, proof } = await makeRequest(cookie);
  const out = await sessions.require(req, { action: 'payout', proof });
  check('合法令牌 + 合法证明 → 通过', out.ok === true, JSON.stringify(out));
  check('响应头声明会话已绑定', out.ok && out.headers['x-ckxk-session-bound'] === 'yes');
  check('等级门：payout 需要 aal 1', out.ok && out.session.aal === 1);
  check('通过时轮换令牌（一次一令牌，jti 一次性）', !!out.headers['set-cookie'] && cookieValueOf(out.headers['set-cookie']) !== cookie);
  const rotated = await (async () => {
    const next = cookieValueOf(out.headers['set-cookie']);
    const r2 = await makeRequest(next, { method: 'GET', path: '/api/state', body: '' });
    return sessions.require({ ...r2.req, url: '/api/state', body: '' }, { action: 'vault.read', proof: r2.proof });
  })();
  check('轮换后的令牌可继续用（会话不中断）', rotated.ok === true, JSON.stringify(rotated));
  check('轮换保留 sid / gens / exp（只换 iat 与 jti）', rotated.ok && rotated.session.sid === 'sid-1' && rotated.session.exp === s.token.exp);

  const s2 = await sessions.issue({ sid: 'sid-1', credId: 'cred-1', gen: 1, epoch: 0, aal: 0, presid: 'p3' });
  const c2 = cookieOf(s2);
  const r2 = await makeRequest(c2, { method: 'GET', path: '/api/state', body: '' });
  const readOut = await sessions.require({ ...r2.req, url: '/api/state', body: '' }, { action: 'vault.read', proof: r2.proof });
  check('读类动作 aal=0 即可（等级表默认值生效）', readOut.ok === true, JSON.stringify(readOut));
}

/* ---------------------------------------------------------------- 4. 坏人侧 */

console.log('— 坏人侧（持有设备私钥也不能做的事）—');
{
  const { sessions } = mkSessions();
  const s = await sessions.issue({ sid: 'sid-1', credId: 'cred-1', gen: 1, epoch: 0, aal: 1, presid: 'p1' });
  const cookie = cookieOf(s);
  const { req, proof } = await makeRequest(cookie);

  /* ① 改令牌里的 aal（自造提权）：封条覆盖 tokenStr ⇒ 立刻碎 */
  const { token, seal } = unpackCookie(cookie);
  const forgedToken = serializeToken({ ...token, aal: 1, gen: 99 });
  const forgedCookie = packCookie(forgedToken, seal);
  const forgedReq = { ...req, headers: { ...req.headers, cookie: `${SESSION_COOKIE}=${forgedCookie}` } };
  const forged = await sessions.require(forgedReq, { action: 'payout', proof: (await makeRequest(forgedCookie)).proof });
  check('自造 gen/aal 的令牌被拒（封条覆盖 tokenStr）', forged.ok === false && forged.code === SESSION_ERROR.TOKEN_UNVERIFIED, JSON.stringify(forged));

  /* ② 换封条 */
  const badSeal = packCookie(token && serializeToken(token), encodeBase64url(randomBytes(64)));
  const badSealOut = await sessions.require(
    { ...req, headers: { ...req.headers, cookie: `${SESSION_COOKIE}=${badSeal}` } },
    { action: 'payout', proof },
  );
  check('伪造的封条被拒', badSealOut.ok === false && badSealOut.code === SESSION_ERROR.TOKEN_UNVERIFIED);

  /* ③ 换一把 RP 钥（攻击者自建的「RP」）→ 也过不去 */
  const evilRp = await webKeyPair();
  const evilSessions = createSessions({
    issuerPrivateKey: evilRp.privateKey,
    issuerPublicKey: evilRp.publicKey,
    stores: mkStores(),
    resolvePublicKey: async () => cred.publicKey,
    now,
  });
  const evilToken = await evilSessions.issue({ sid: 'sid-1', credId: 'cred-1', gen: 1, aal: 1 });
  const evilCookie = cookieOf(evilToken);
  const evilOut = await sessions.require(
    { ...req, headers: { ...req.headers, cookie: `${SESSION_COOKIE}=${evilCookie}` } },
    { action: 'payout', proof: (await makeRequest(evilCookie)).proof },
  );
  check('别处签发的令牌在本 RP 无效', evilOut.ok === false && evilOut.code === SESSION_ERROR.TOKEN_UNVERIFIED);

  /* ④ 路径/方法/body 换一处，证明立刻失效 */
  const other = await makeRequest(cookie, { path: '/api/revoke' });
  const wrongPath = await sessions.require({ ...other.req, url: '/api/payout', headers: { ...other.req.headers } }, { action: 'payout', proof: other.proof });
  check('证明签的是 A 路径、用在 B 路径 → 拒绝', wrongPath.ok === false);

  const wrongMethod = await makeRequest(cookie, { method: 'GET' });
  const mOut = await sessions.require({ ...wrongMethod.req, method: 'POST' }, { action: 'payout', proof: wrongMethod.proof });
  check('证明签的是 GET、用在 POST → 拒绝', mOut.ok === false);

  const bodyReq = await makeRequest(cookie, { body: '{"amount":1}' });
  const bOut = await sessions.require({ ...bodyReq.req, body: '{"amount":999}' }, { action: 'payout', proof: bodyReq.proof });
  check('改了 body（金额）→ 拒绝', bOut.ok === false);

  /* ⑤ 时间窗 */
  const staleProof = await makeRequest(cookie, { ts: Math.floor(clock / 1000) - 600 });
  const tOut = await sessions.require(staleProof.req, { action: 'payout', proof: staleProof.proof });
  check('ts 超窗（-600s）→ PROOF_TS_SKEW', tOut.ok === false && tOut.code === SESSION_ERROR.PROOF_TS_SKEW);

  /* ⑥ nonce 重放：同一份请求连发两次 */
  const once = await makeRequest(cookie);
  const first = await sessions.require(once.req, { action: 'payout', proof: once.proof });
  const second = await sessions.require(once.req, { action: 'payout', proof: once.proof });
  check('首发放行', first.ok === true, JSON.stringify(first));
  check('同一 nonce 第二次 → PROOF_REPLAY', second.ok === false && second.code === SESSION_ERROR.PROOF_REPLAY);

  /* ⑦ 令牌（jti）重放：换 nonce 但同一枚令牌，第二次仍被拒 */
  const again = await makeRequest(cookie);
  const jOut = await sessions.require(again.req, { action: 'vault.read', proof: again.proof });
  check('同一令牌第二次使用 → PROOF_REPLAY（jti 记账）', jOut.ok === false && jOut.code === SESSION_ERROR.PROOF_REPLAY, JSON.stringify(jOut));
}

/* ---------------------------------------------------------------- 5. 撤销 / 过期 */

console.log('— 撤销与过期 —');
{
  /* epoch：改密码 / 其它设备退出 */
  const { sessions, stores } = mkSessions();
  const s = await sessions.issue({ sid: 'sid-1', credId: 'cred-1', gen: 1, epoch: 0, aal: 1 });
  const cookie = cookieOf(s);
  stores.state.epochs.set('sid-1', 1);
  const { req, proof } = await makeRequest(cookie);
  const eOut = await sessions.require(req, { action: 'vault.read', proof });
  check('账号 epoch 变了 → EPOCH_STALE', eOut.ok === false && eOut.code === SESSION_ERROR.EPOCH_STALE);

  /* epoch 读不到（KV miss / adapter 返回字符串）→ fail-closed */
  const s2 = mkSessions();
  const t2 = await s2.sessions.issue({ sid: 'sid-2', credId: 'cred-1', gen: 1, aal: 1 });
  const c2 = cookieOf(t2);
  const r2 = await makeRequest(c2);
  const xOut = await s2.sessions.require(r2.req, { action: 'vault.read', proof: r2.proof });
  check('epoch 读不到 → 拒绝（不 fail-open）', xOut.ok === false && xOut.code === SESSION_ERROR.EPOCH_STALE);

  /* gen：换钥 / 撤销这把 */
  const s3 = mkSessions();
  const t3 = await s3.sessions.issue({ sid: 'sid-1', credId: 'cred-1', gen: 1, aal: 1 });
  const c3 = cookieOf(t3);
  s3.stores.state.gens.set('cred-1', 2);
  const r3 = await makeRequest(c3);
  const gOut = await s3.sessions.require(r3.req, { action: 'vault.read', proof: r3.proof });
  check('钥世代变了 → GENERATION_STALE', gOut.ok === false && gOut.code === SESSION_ERROR.GENERATION_STALE);

  /* 成员表里没有这把钥 */
  const s4 = mkSessions();
  const t4 = await s4.sessions.issue({ sid: 'sid-1', credId: 'cred-1', gen: 1, aal: 1 });
  const c4 = cookieOf(t4);
  s4.stores.state.gens.delete('cred-1');
  const r4 = await makeRequest(c4);
  const nOut = await s4.sessions.require(r4.req, { action: 'vault.read', proof: r4.proof });
  check('已撤销的 credId（成员表查不到）→ GENERATION_STALE', nOut.ok === false && nOut.code === SESSION_ERROR.GENERATION_STALE);

  /* 过期 */
  const s5 = mkSessions();
  const t5 = await s5.sessions.issue({ sid: 'sid-1', credId: 'cred-1', gen: 1, aal: 1 });
  const c5 = cookieOf(t5);
  clock += (MAX_TTL_SECONDS + 5) * 1000;
  const p5 = await makeRequest(c5);
  const expOut = await s5.sessions.require(p5.req, { action: 'vault.read', proof: p5.proof });
  clock -= (MAX_TTL_SECONDS + 5) * 1000;
  check('过期令牌 → TOKEN_EXPIRED', expOut.ok === false && expOut.code === SESSION_ERROR.TOKEN_EXPIRED);
}

/* ---------------------------------------------------------------- 6. 等级门与缺件 */

console.log('— 等级门与缺件 —');
{
  const { sessions } = mkSessions();
  const low = await sessions.issue({ sid: 'sid-1', credId: 'cred-1', gen: 1, aal: 0 });
  const cookie = low.cookie.slice(`ckxk_sid=`.length).split(';')[0];
  const { req, proof } = await makeRequest(cookie, { path: '/api/payout' });
  const aOut = await sessions.require(req, { action: 'payout', proof });
  check('aal=0 做高价值动作 → AAL_TOO_LOW（403）', aOut.ok === false && aOut.code === SESSION_ERROR.AAL_TOO_LOW && aOut.status === 403);
  check('被拒时也轮换令牌（不让用户点错一次就掉线）', !!aOut.headers && !!aOut.headers['set-cookie']);
  let cookieNow = cookieValueOf(aOut.headers && aOut.headers['set-cookie']);

  const okRead = await makeRequest(cookieNow, { method: 'GET', path: '/api/state', body: '' });
  const rOut = await sessions.require({ ...okRead.req, url: '/api/state', method: 'GET', body: '' }, { action: 'vault.read', proof: okRead.proof });
  check('aal=0 做读动作 → 通过', rOut.ok === true, JSON.stringify(rOut));
  cookieNow = cookieValueOf(rOut.headers['set-cookie']);

  const unknown = await makeRequest(cookieNow, { path: '/api/whatever' });
  const uOut = await sessions.require({ ...unknown.req, url: '/api/whatever' }, { action: 'no.such.action', proof: unknown.proof });
  check('未知动作按 1 级（fail-closed）', uOut.ok === false && uOut.code === SESSION_ERROR.AAL_TOO_LOW);

  /* 轮换策略：只有「证明验过了、只是等级不够」才补票；坏证明/重放/过期一律不补（偷来的 cookie 不能靠发假证明续命） */
  const s6 = await sessions.issue({ sid: 'sid-1', credId: 'cred-1', gen: 1, aal: 1 });
  const c6 = cookieOf(s6);
  const badProofOut = await sessions.require(
    { method: 'POST', url: '/api/payout', headers: { cookie: `${SESSION_COOKIE}=${c6}`, 'x-ckxk-ts': String(Math.floor(clock / 1000)), 'x-ckxk-nonce': 'n-bad' }, body: '' },
    { action: 'payout', proof: 'AAAA' },
  );
  check('坏证明不换票（不给新 jti）', badProofOut.ok === false && !badProofOut.headers);

  const s7 = await sessions.issue({ sid: 'sid-1', credId: 'cred-1', gen: 1, aal: 1, seq: 7 });
  const c7 = cookieOf(s7);
  const r7 = await makeRequest(c7, { method: 'GET', path: '/api/state', body: '' });
  const rot = await sessions.require({ ...r7.req, url: '/api/state', method: 'GET', body: '' }, { action: 'vault.read', proof: r7.proof });
  check('轮换不沿用 seq（严格递增适配器不会卡住下一次）', rot.ok === true && unpackCookie(cookieOfFromSetCookie(rot)).token.seq === undefined);

  const noCookie = await sessions.require({ method: 'POST', url: '/api/payout', headers: {} }, { action: 'payout' });
  check('没有 cookie → TOKEN_MISSING（401）', noCookie.ok === false && noCookie.code === SESSION_ERROR.TOKEN_MISSING && noCookie.status === 401);

  const junk = await sessions.require({ method: 'POST', url: '/x', headers: { cookie: `${SESSION_COOKIE}=not-a-token` } }, { action: 'session' });
  check('垃圾 cookie → TOKEN_INVALID（不抛异常）', junk.ok === false && junk.code === SESSION_ERROR.TOKEN_INVALID);

  const noProof = await sessions.require({ ...req, headers: { ...req.headers } }, { action: 'vault.read' });
  check('有 cookie 无证明头 → PROOF_INVALID', noProof.ok === false && noProof.code === SESSION_ERROR.PROOF_INVALID);

  /* 存储故障 ≠ 撤销：读成员表抛异常必须是 503，不能假装「这把钥已失效」 */
  const { sessions: s8, stores: st8 } = mkSessions();
  const t8 = await s8.issue({ sid: 'sid-1', credId: 'cred-1', gen: 1, aal: 1 });
  const c8 = cookieOf(t8);
  const r8 = await makeRequest(c8, { method: 'GET', path: '/api/state', body: '' });
  const broken = createSessions({
    issuerPrivateKey: rpKeys.privateKey,
    issuerPublicKey: rpKeys.publicKey,
    stores: st8,
    resolvePublicKey: () => { throw new Error('db down'); },
    now,
  });
  const dOut = await broken.require({ ...r8.req, url: '/api/state', method: 'GET', body: '' }, { action: 'vault.read', proof: r8.proof });
  check('成员表读取抛异常 → 503（不是 401「已撤销」）', dOut.ok === false && dOut.status === 503, JSON.stringify(dOut));

  /* 去重适配器返回 undefined（漏了 return）必须 fail-closed，而不是「永不去重」 */
  const leaky = mkSessions();
  leaky.stores.seenNonce = async () => undefined;
  const t9 = await leaky.sessions.issue({ sid: 'sid-1', credId: 'cred-1', gen: 1, aal: 1 });
  const c9 = cookieOf(t9);
  const r9 = await makeRequest(c9, { method: 'GET', path: '/api/state', body: '' });
  const lOut = await leaky.sessions.require({ ...r9.req, url: '/api/state', method: 'GET', body: '' }, { action: 'vault.read', proof: r9.proof });
  check('seenNonce 返回 undefined（适配器漏 return）→ 503，不当成未见', lOut.ok === false && lOut.status === 503, JSON.stringify(lOut));

  check('statusFor 未知码回落 401（不 200）', statusFor('SOMETHING_NEW') === 401);
  check('statusFor 503 = UNAVAILABLE', statusFor(SESSION_ERROR.UNAVAILABLE) === 503);
  /* v1.10.1：HTTP 状态与错误码表（`CKXK-K-会话与仪式绑定.md` §5）对齐 —— 重放/世代前进是 409，
     仪式绑定不一致是 400。以前这里全部 401，参考实现与文档两张皮。 */
  check('statusFor 重放 / epoch / 世代 / 序号 = 409',
    statusFor(SESSION_ERROR.PROOF_REPLAY) === 409
    && statusFor(SESSION_ERROR.EPOCH_STALE) === 409
    && statusFor(SESSION_ERROR.GENERATION_STALE) === 409
    && statusFor(SESSION_ERROR.AUTH_SEQ_STALE) === 409);
  check('statusFor 仪式绑定不一致 = 400', statusFor(SESSION_ERROR.PRESID_MISMATCH) === 400);
  check('statusFor 验签失败 / 时间窗 = 401',
    statusFor(SESSION_ERROR.PROOF_INVALID) === 401 && statusFor(SESSION_ERROR.PROOF_TS_SKEW) === 401);
}

/* ---------------------------------------------------------------- 7. 路径规范化 */

console.log('— 路径规范化 —');
{
  const { sessions } = mkSessions();
  const s = await sessions.issue({ sid: 'sid-1', credId: 'cred-1', gen: 1, aal: 1 });
  const cookie = cookieOf(s);
  /* 客户端签的是 `/api/state`；服务端收到的是 `/api/state/?x=1` —— 规范化后必须相等 */
  const { req, proof } = await makeRequest(cookie, { method: 'GET', path: '/api/state', body: '' });
  const out = await sessions.require({ ...req, url: '/api/state/?x=1', method: 'GET', body: '' }, { action: 'vault.read', proof });
  check('query 与尾斜杠不参与签名（`/api/state/` ≡ `/api/state`）', out.ok === true, JSON.stringify(out));
}

/* ---------------------------------------------------------------- 8. 演示模式（示例控制台） */

console.log('— 演示模式（无证明，但绝不静默）—');
{
  const { sessions } = mkSessions({ demoUnbound: true });
  const s = await sessions.issue({ sid: 'sid-1', credId: 'cred-1', gen: 1, aal: 1 });
  const cookie = cookieOf(s);
  const out = await sessions.require(
    { method: 'POST', url: '/api/payload', headers: { cookie: `${SESSION_COOKIE}=${cookie}` } },
    { action: 'credential.enroll' },
  );
  check('演示模式放行（没有证明）', out.ok === true);
  check('响应头如实声明「未绑定」', out.ok && out.headers['x-ckxk-session-bound'] === 'no');
  check('演示模式仍拒绝自造令牌', (await sessions.require(
    { method: 'POST', url: '/api/payload', headers: { cookie: `${SESSION_COOKIE}=${packCookie(serializeToken({ ...s.token, aal: 1, gen: 3 }), s.seal)}` } },
    { action: 'credential.enroll' },
  )).ok === false);
}

/* ---------------------------------------------------------------- 9. reject() 的响应形态 */

console.log('— 失败响应形态 —');
{
  const { sessions } = mkSessions();
  const written = { status: 0, headers: null, body: '' };
  const res = {
    writeHead(status, headers) { written.status = status; written.headers = headers; },
    end(body) { written.body = body; },
  };
  sessions.reject(res, { ok: false, code: SESSION_ERROR.TOKEN_MISSING, status: 401 });
  check('401 带 www-authenticate', written.status === 401 && /CKXK/.test(written.headers['www-authenticate'] || ''));
  check('响应体只有稳定码（不含内部原因）', written.body === JSON.stringify({ ok: false, code: SESSION_ERROR.TOKEN_MISSING }));
  check('no-store（不给缓存）', written.headers['cache-control'] === 'no-store');
}

console.log(fails.length ? `\n❌ ${pass} PASS / ${fails.length} FAIL` : `\n✅ 全部通过：${pass} 项`);
process.exit(fails.length ? 1 : 0);
