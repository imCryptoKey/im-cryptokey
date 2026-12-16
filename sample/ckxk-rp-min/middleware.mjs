/**
 * middleware.mjs —— CKX-K 的 **RP 中间件层**（R-1 的最后一块：HTTP 层 / cookie 作用域 / 错误码映射）
 *
 * 为什么需要这一层：`session.js` 只回答「这份证明成不成立」。但在真实的 Web 服务里，还有四件
 * 与密码学无关、却能单独毁掉整套方案的事：
 *
 *   1. **令牌放哪里**（cookie 的作用域 / SameSite / HttpOnly / Secure / TTL）；
 *   2. **哪条路由要哪种等级**（`vault.read` 与 `payout` 不该是同一道门）；
 *   3. **失败怎么表达**（内部原因写日志，对外只有稳定的机器码 + 正确的 HTTP 状态）；
 *   4. **路径怎么规范化**（`/api/x?y=1` 与 `/api/x/` 必须签成同一个字节串，否则合法请求会随机失败）。
 *
 * 四项都做错时，方案看起来「有签名」但实际等价于一枚裸 cookie。这份文件把它们写死成默认值，
 * 让接入方只能通过**显式参数**放宽。
 *
 * 设计要点（与 `docs/ckx/CKX-K-会话与仪式绑定.md` §8 对齐）：
 *   - 令牌 = RP 授权的转录：cookie 里是 `tokenStr.seal`，`seal` 是 RP 用**自己的** Ed25519 钥
 *     对 `serializeToken(token)` 的签名。这样验签无需任何共享状态（多实例友好），
 *     而客户端伪造 `gen`/`aal`/`epoch` 会立刻破坏封条（`CKXK_SESSION_UNVERIFIED`）。
 *   - 等级门默认**开**：`minAal = max(调用方传入, ACTION_MIN_AAL[action])`，未知动作按 1。
 *   - 不缓存任何判定结果：每次请求都重新问 `stores`（撤销窗口靠调用方的存储一致性，不靠本层）。
 *   - `demoUnbound: true` 只用于本示例的控制台（浏览器里没有私钥，签不出证明）——
 *     它会在响应头里留下 `x-ckxk-session-bound: no`，绝不静默。
 */

import {
  ACTION_MIN_AAL,
  SESSION_ERROR,
  canonicalPath,
  checkTokenShape,
  encodeBase64url,
  decodeBase64url,
  minAalFor,
  serializeToken,
  verifyProof,
} from './ckxk.esm.js';

const enc = new TextEncoder();

/** Cookie 名。换名等于让所有旧会话立刻失效 —— 这正是需要时该做的事。 */
export const SESSION_COOKIE = 'ckxk_sid';
/** 令牌 TTL 上限（`checkTokenShape` 也硬性拒绝 > 900s）。 */
export const MAX_TTL_SECONDS = 900;

/** 对外错误码 → HTTP 状态。内部原因一律不进响应体（细分原因走 `log`）。
 *  v1.10.1：与 `docs/ckx/CKX-K-会话与仪式绑定.md` §5 错误码表对齐（先前这几项全部写成 401，
 *  与表里 409/400 不一致 —— 参考实现会被整段抄走，状态码也是契约的一部分）。 */
export const STATUS_FOR = Object.freeze({
  [SESSION_ERROR.TOKEN_MISSING]: 401,
  [SESSION_ERROR.TOKEN_INVALID]: 401,
  [SESSION_ERROR.TOKEN_UNVERIFIED]: 401,
  [SESSION_ERROR.TOKEN_EXPIRED]: 401,
  [SESSION_ERROR.PROOF_INVALID]: 401,
  [SESSION_ERROR.PROOF_REPLAY]: 409,
  [SESSION_ERROR.PROOF_TS_SKEW]: 401,
  [SESSION_ERROR.EPOCH_STALE]: 409,
  [SESSION_ERROR.GENERATION_STALE]: 409,
  [SESSION_ERROR.AUTH_SEQ_STALE]: 409,
  [SESSION_ERROR.PRESID_MISMATCH]: 400,
  [SESSION_ERROR.AAL_TOO_LOW]: 403,
  [SESSION_ERROR.UNAVAILABLE]: 503,
});

/** 401 时给浏览器的 WWW-Authenticate 语义（不是 Basic，只是提示「去重新登录」）。 */
const UNAUTHORIZED_HINT = 'CKXK';

export const statusFor = (code) => STATUS_FOR[code] || 401;

/** `Set-Cookie` 值。**默认全开**：HttpOnly + Secure + SameSite=Lax + Path=/ + Max-Age。 */
export function cookieFor(value, { maxAge = MAX_TTL_SECONDS, secure = true, path = '/' } = {}) {
  const parts = [
    `${SESSION_COOKIE}=${value}`,
    `Path=${path}`,
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${Math.max(0, Math.floor(maxAge))}`,
  ];
  if (secure) parts.push('Secure');
  return parts.join('; ');
}

/** 清 cookie（登出 / 撤销后立刻生效）。 */
export const clearCookie = ({ secure = true, path = '/' } = {}) =>
  cookieFor('', { maxAge: 0, secure, path });

/** 从 `Cookie` 头里取我们的那一个（同名取第一个，其余忽略）。 */
export function readCookie(header, name = SESSION_COOKIE) {
  for (const part of String(header || '').split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    if (part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return '';
}

/**
 * cookie 值 = `base64url(tokenStr) . seal`。
 *
 * 为什么不是直接把 `tokenStr` 塞进 cookie：令牌是 JSON，里面有 `"` `{` `,`，而 RFC 6265 的
 * `cookie-octet` 明确排除 `"` `,` `;` `\` 与空白。各浏览器对这些字符的容忍度并不一致（有的静默改写、
 * 有的整枚丢弃），于是「服务端自己测全过、到用户浏览器里会话莫名掉」—— 这类问题最难查，因为它不报错。
 * base64url 只留 `[A-Za-z0-9_-]`，两侧的字符集都被 RFC 明确允许。
 */
export const packCookie = (tokenStr, seal) => `${encodeBase64url(enc.encode(tokenStr))}.${seal}`;
export function unpackCookie(value) {
  const raw = String(value || '');
  const i = raw.lastIndexOf('.');
  if (i <= 0) return null;
  const tokenPart = raw.slice(0, i);
  const seal = raw.slice(i + 1);
  if (!tokenPart || !seal) return null;
  try {
    const tokenStr = new TextDecoder().decode(decodeBase64url(tokenPart));
    return { token: JSON.parse(tokenStr), tokenStr, seal };
  } catch {
    return null;
  }
}

/**
 * 建立会话层。
 *
 * @param {object}   opts
 * @param {CryptoKey} opts.issuerPrivateKey  RP 的 Ed25519 私钥（签 tokenStr）
 * @param {CryptoKey} opts.issuerPublicKey   对应公钥（验封条）
 * @param {object}   opts.stores             见 `session.js` 的 stores 契约
 * @param {(credId:string)=>Promise<CryptoKey|null>} opts.resolvePublicKey
 *                                           按 credId 取这把钥的公钥（撤销后返回 null）
 * @param {(m:string)=>void} [opts.log]      内部原因（**不要**把挑战/签名/公钥写进去）
 * @param {() => number} [opts.now]
 * @param {boolean}  [opts.demoUnbound]      true = 允许无证明的演示会话（只在示例控制台用）
 * @param {boolean}  [opts.secure]           默认 true；只有本机 http 演示才设 false
 */
export function createSessions({
  issuerPrivateKey,
  issuerPublicKey,
  stores,
  resolvePublicKey,
  log = () => {},
  now = () => Date.now(),
  demoUnbound = false,
  secure = true,
  rotate = true,
  ttlSeconds = MAX_TTL_SECONDS,
} = {}) {
  if (!issuerPrivateKey || !issuerPublicKey) throw new Error('createSessions 需要 RP 的 Ed25519 密钥对');
  if (!stores || typeof stores !== 'object') throw new Error('createSessions 需要 stores');
  if (typeof resolvePublicKey !== 'function') throw new Error('createSessions 需要 resolvePublicKey(credId)');
  const ttl = Math.min(Math.max(1, Math.floor(ttlSeconds)), MAX_TTL_SECONDS);

  /* 演示会话的记账（仅 demoUnbound 时有内容）。生产路径完全不看它。 */
  const demoSeen = new Set();

  /** 签发：把**RP 的授权**写进令牌，再用 RP 私钥封条。 */
  async function issue({ sid, credId, gen, epoch = 0, aal = 0, seq, presid, exp: expOverride } = {}) {
    const iat = Math.floor(now() / 1000);
    /* 轮换时沿用原令牌的 `exp`：会话总时长由**首次签发**决定，不能靠续期无限延长。 */
    const exp = expOverride === undefined ? iat + ttl : Math.min(expOverride, iat + ttl);
    const token = {
      v: 'ckxk-session/1',
      sid,
      credId,
      gen,
      ...(seq === undefined ? {} : { seq }),
      epoch,
      aal,
      presid: presid || '',
      iat,
      exp,
      jti: encodeBase64url(crypto.getRandomValues(new Uint8Array(16))),
    };
    const tokenStr = serializeToken(token);
    const sealBytes = await crypto.subtle.sign({ name: 'Ed25519' }, issuerPrivateKey, enc.encode(tokenStr));
    const seal = encodeBase64url(new Uint8Array(sealBytes));
    if (demoUnbound) demoSeen.add(token.jti);
    return {
      token,
      tokenStr,
      seal,
      cookie: cookieFor(packCookie(tokenStr, seal), { maxAge: ttl, secure }),
      maxAge: ttl,
    };
  }

  /**
   * 轮换：**令牌的 `jti` 是一次性的**（见 `session.js` ⑥ 与文档 §5）——同一枚令牌不能用于第二个请求，
   * 所以「一次请求 = 一次新令牌」。这看起来反直觉，但它是把会话从「长期 bearer」变成
   * 「每请求一次性票据 + 持有证明」的必然结果：偷到 cookie 的人只能看，不能签。
   * 轮换保留 `sid / credId / gen / epoch / aal / presid / exp`，只换 `iat` 与 `jti`。
   */
  async function rotateCookie(token) {
    if (!rotate) return {};
    const iat = Math.floor(now() / 1000);
    if (token.exp - iat < 1) return {}; /* 剩余不足 1 秒：不再续，让客户端重新登录 */
    /* 不沿用 `seq`：`seq` 是「同一把钥的第几次认证」，而轮换只是把**同一份 RP 授权**换一张票。
       沿用会让锁定「序号严格递增」的适配器在下一个请求上直接拒绝（旧序号已被 consume）。
       不带 `seq` = 这一枚令牌不参与序号门（那一道门的价值在仪式签发时体现）。 */
    const fresh = await issue({
      sid: token.sid, credId: token.credId, gen: token.gen, epoch: token.epoch ?? 0,
      aal: token.aal, presid: token.presid, exp: token.exp,
    });
    return { 'set-cookie': fresh.cookie };
  }

  /**
   * 校验一次请求。
   *
   * @param {object} req   对 `node:http` 的薄适配：`{ method, url|path, headers, body }`
   *                       `body` 必须是**已读好的原始字符串**（与客户端签名时用的那份逐字节相同）
   * @param {object} [opts] `{ action, proof, path, minAal }`
   *                       `proof` = `x-ckxk-proof` 头的值；`path` 可覆盖（默认取 URL 的 pathname）
   * @returns {Promise<{ok:true, session:object, headers:object} | {ok:false, code:string, status:number}>}
   */
  async function require(req, { action = 'session', proof, path, minAal = 0 } = {}) {
    const raw = readCookie(req && req.headers && req.headers.cookie);
    if (!raw) return { ok: false, code: SESSION_ERROR.TOKEN_MISSING, status: statusFor(SESSION_ERROR.TOKEN_MISSING) };

    const parsed = unpackCookie(raw);
    if (!parsed) return { ok: false, code: SESSION_ERROR.TOKEN_INVALID, status: 401 };
    const { token, tokenStr, seal } = parsed;

    const shape = checkTokenShape(token, { now: now() });
    if (shape) return { ok: false, code: shape, status: statusFor(shape) };

    /* 演示模式：只要封条验得过（证明这枚 cookie 是本服务签的），不做持有证明。 */
    if (demoUnbound) {
      let sealed = false;
      try {
        sealed = await crypto.subtle.verify(
          { name: 'Ed25519' }, issuerPublicKey, decodeBase64url(seal), enc.encode(tokenStr),
        );
      } catch {
        sealed = false;
      }
      if (!sealed || !demoSeen.has(token.jti)) {
        return { ok: false, code: SESSION_ERROR.TOKEN_UNVERIFIED, status: 401 };
      }
      const needAal = Math.max(Number(minAal) || 0, minAalFor(action));
      if (!(Math.min(token.aal, 1) >= needAal)) {
        return { ok: false, code: SESSION_ERROR.AAL_TOO_LOW, status: 403, needAal };
      }
      return {
        ok: true,
        session: { ...token, proofVerified: false },
        headers: {
          'x-ckxk-session-bound': 'no',
          ...(await rotateCookie(token)),
        },
      };
    }

    if (!proof) return { ok: false, code: SESSION_ERROR.PROOF_INVALID, status: 401 };

    /* 公钥来自**成员表**而不是令牌：令牌里只有一个 credId。撤销 = 成员表里查不到（或 gen 变了）。 */
    let publicKey;
    try {
      publicKey = await resolvePublicKey(token.credId);
    } catch (e) {
      /* 读成员表**出错**和「这把钥已被撤销」是两件事：前者是 503（等会儿再试），后者是 401（去重新配对）。
         以前一律 `catch(() => null)`，于是数据库抖一下，用户看到的就是「你的钥匙已失效」——错的诊断比错误本身更贵。 */
      log(`resolvePublicKey threw: ${e && e.message}`);
      return { ok: false, code: SESSION_ERROR.UNAVAILABLE, status: 503 };
    }
    if (!publicKey) return { ok: false, code: SESSION_ERROR.GENERATION_STALE, status: statusFor(SESSION_ERROR.GENERATION_STALE) };

    const out = await verifyProof({
      publicKey,
      issuerPublicKey,
      tokenSeal: seal,
      proof: String(proof),
      token,
      request: {
        method: req.method,
        path: path || pathOf(req),
        body: req.body,
        ts: Number(req.headers && (req.headers['x-ckxk-ts'] ?? req.headers['X-CKXK-TS'])),
        nonce: String((req.headers && (req.headers['x-ckxk-nonce'] ?? req.headers['X-CKXK-NONCE'])) || ''),
        tokenRaw: tokenStr,
      },
      stores,
      now: now(),
      minAal,
      action,
    }).catch((e) => ({ ok: false, code: SESSION_ERROR.UNAVAILABLE, error: e }));

    if (!out.ok) {
      if (out.error) log(`verifyProof threw: ${out.error && out.error.message}`);
      /* `jti` 与 `nonce` 在等级门**之前**就被记账（见 session.js ⑥→⑦ 的顺序），所以一次被拒的请求
         会顺手烧掉这枚令牌。为了不让「用户点错一次就得重新登录」，只在**证明本身已经验过、只是等级不够**时
         才补一枚同等级的令牌（`AAL_TOO_LOW` 是唯一能确定这一步的码：它排在验签与记账之后）。
         其余失败 —— 坏证明、重放、时间窗、epoch/gen 过期、存储不可用 —— **一律不换票**：
         一枚被偷的 cookie 不该靠「一直发假证明」把自己续下去。 */
      const rotatable = out.code === SESSION_ERROR.AAL_TOO_LOW;
      return {
        ok: false,
        code: out.code,
        status: statusFor(out.code),
        needAal: out.needAal,
        ...(rotatable ? { headers: await rotateCookie(token) } : {}),
      };
    }
    return {
      ok: true,
      session: { ...token, proofVerified: true },
      headers: { 'x-ckxk-session-bound': 'yes', ...(await rotateCookie(token)) },
    };
  }

  /** 把失败结果写成 HTTP 响应（对外只有稳定码 + 状态；内部原因在此之前的 `log` 里）。 */
  function reject(res, failure, extraHeaders = {}) {
    const body = JSON.stringify({ ok: false, code: failure.code, ...(failure.needAal ? { needAal: failure.needAal } : {}) });
    const setCookie = failure.headers && failure.headers['set-cookie'];
    res.writeHead(failure.status, {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'content-length': Buffer.byteLength(body),
      ...(failure.status === 401 ? { 'www-authenticate': `${UNAUTHORIZED_HINT} realm="session"` } : {}),
      ...(setCookie ? { 'set-cookie': setCookie } : {}),
      ...extraHeaders,
    });
    res.end(body);
  }

  return { issue, require, reject, cookieFor, clearCookie, ttl, actionMinAal: ACTION_MIN_AAL };
}

/** 从 node:http 的 req 里取 pathname（不含 query/hash）。 */
export function pathOf(req) {
  const url = String((req && req.url) || '/');
  return canonicalPath(url.split('?')[0].split('#')[0]);
}
