/**
 * approval.mjs —— R-4 v1 参考实现：高价值操作冷静期 + im-CryptoKey 交易签名门槛
 *
 * 定位：**第三方 RP 能力**（CKX-K 协议 + 参考实现）。CryptoKey.im 官网现有业务不调用本层，
 * 官网也不新增入口；官网的撤销/后台出账走自己的管理员链路，不走这里。
 *
 * 一份待批单要走完的事件：
 *   1. `request({ tx })`          —— 只允许 R4 四个高价值动作；必须已有 active im-CryptoKey；
 *   2. `beginKeyer({ id, phase:'approve' })` + 用户用 im-CryptoKey 签 `login-resp`（tx 冻结）
 *      `submitKeyer(...)`          —— 服务端验签成功 → `approved`（**第一次签名**）
 *   3. 冷静期：`now >= readyAt`（默认 15 分钟；从 request 起算）
 *   4. `beginKeyer({ id, phase:'execute' })` + 同 tx **第二次** im-CryptoKey 签名
 *      `submitKeyer(...)`          —— 验签成功且时间门已过 → `executed`，调用方这时才执行真实动作
 *   5. 任意时刻（执行前）`cancel({ id, token })` —— 一键取消（创建时返回的一次性 cancelToken）
 *
 * 没有 TOTP / 口令 / 邮箱回退；没有「同会话点确认」捷径。
 */

import {
  createApprovalLedger,
  R4_COOLING_MS_DEFAULT,
  R4_TTL_MS_DEFAULT,
  isR4HighValueAction,
} from './ckxk.esm.js';

const err = (code, status = 400, extra = {}) => ({ ok: false, code, status, ...extra });
const STATUS_FOR = Object.freeze({
  CKXK_KEYER_REQUIRED: 403,
  CKXK_APPROVAL_UNKNOWN: 404,
  CKXK_APPROVAL_STATE: 409,
  CKXK_APPROVAL_COOLING: 409,
  CKXK_APPROVAL_EXPIRED: 410,
  CKXK_BAD_TX: 400,
  CKXK_BAD_PAYLOAD: 400,
  CKXK_INVALID_CHALLENGE: 400,
  CKXK_TX_MISMATCH: 400,
  CKXK_ASSERTION_INVALID: 401,
  CKXK_CRED_UNKNOWN: 403,
});
const statusOf = (code, fallback = 400) => STATUS_FOR[code] || fallback;

/**
 * @param {object} opts
 * @param {object} opts.rp        `createRp(...)`（至少 loginPayload/submitLogin/memberList）
 * @param {() => number} [opts.now]
 * @param {number} [opts.coolingMs]  默认 15 分钟；必须 > 0
 * @param {number} [opts.ttlMs]      待批单寿命，默认 24h
 */
export function createApprovalGate({
  rp,
  now = () => Date.now(),
  coolingMs = R4_COOLING_MS_DEFAULT,
  ttlMs = R4_TTL_MS_DEFAULT,
} = {}) {
  if (!rp || typeof rp.loginPayload !== 'function' || typeof rp.submitLogin !== 'function') {
    throw new Error('createApprovalGate 需要 createRp(...) 实例');
  }
  const ledger = createApprovalLedger({ now, coolingMs, ttlMs });
  /** sid → { approvalId, phase, tx, accountId }（挑战与审批单绑定，一次性） */
  const pending = new Map();
  const activeKeyerCount = () => (rp.memberList ? rp.memberList() : []).filter((m) => m.status === 'active').length;
  const hasActiveKeyer = () => activeKeyerCount() > 0;

  /**
   * 创建待批单。仅接受 R-4 四个高价值动作；没有 active im-CryptoKey 直接拒绝（不回退 TOTP）。
   * 返回里含 `cancelToken` 仅这一次（给账号所有者的待批面板/通知用）。
   */
  async function request({ tx, accountId = 'demo' } = {}) {
    if (!hasActiveKeyer()) return err('CKXK_KEYER_REQUIRED', 403);
    if (!tx || typeof tx !== 'object' || !isR4HighValueAction(tx.action)) {
      /* 先过 canonicalTx 再判断动作，错误细分保持与策略层一致 */
      const r = await ledger.request({ tx, accountId });
      return r.ok ? r : { ok: false, code: r.code || 'CKXK_BAD_TX', status: statusOf(r.code, 400) };
    }
    const r = await ledger.request({ tx, accountId });
    if (!r.ok) return { ok: false, code: r.code || 'CKXK_BAD_TX', status: statusOf(r.code, 400) };
    return {
      ok: true,
      id: r.approval.id,
      approval: r.approval,
      cancelToken: r.cancelToken,
    };
  }

  function get({ id, accountId = 'demo' } = {}) {
    return ledger.get({ id, accountId });
  }

  function list({ accountId = 'demo', includeTerminal = false } = {}) {
    return ledger.list({ accountId, includeTerminal });
  }

  /**
   * 开始一次 im-CryptoKey 签名（approve 或 execute）。
   * 返回的 `payload` 交给 im-CryptoKey 签；`tx` 已冻结在载荷与挑战里。
   */
  async function beginKeyer({ id, phase, accountId = 'demo' } = {}) {
    if (phase !== 'approve' && phase !== 'execute') return err('CKXK_APPROVAL_STATE', 409);
    const p = phase === 'approve'
      ? ledger.prepareApprove({ id, accountId })
      : ledger.prepareExecute({ id, accountId });
    if (!p.ok) return { ok: false, code: p.code, status: p.status ?? statusOf(p.code), ...(p.readyAt ? { readyAt: p.readyAt, remainingMs: p.remainingMs } : {}) };

    if (!hasActiveKeyer()) return err('CKXK_KEYER_REQUIRED', 403);
    const out = await rp.loginPayload({ tx: p.approval.tx });
    if (!out.ok) {
      const code = out.code === 'CKXK_CRED_UNKNOWN' ? 'CKXK_KEYER_REQUIRED' : (out.code || 'CKXK_BAD_PAYLOAD');
      return err(code, statusOf(code, 400));
    }
    const sid = String(out.payload.sid);
    pending.set(sid, { approvalId: p.approval.id, phase, tx: p.approval.tx, accountId: String(accountId) });
    return {
      ok: true,
      approvalId: p.approval.id,
      phase,
      payload: out.payload,
    };
  }

  /**
   * 收回 im-CryptoKey 的登录/交易签名（login-resp）并完成对应阶段。
   * 验签失败/交易不匹配/挑战重放都不会改变审批状态。
   */
  async function submitKeyer({ id, phase, resp, accountId = 'demo' } = {}) {
    if (!resp || typeof resp !== 'object') return err('CKXK_BAD_PAYLOAD', 400);
    if (phase !== 'approve' && phase !== 'execute') return err('CKXK_APPROVAL_STATE', 409);
    const sid = String(resp.sid || '');
    const pend = pending.get(sid);
    if (!pend || pend.approvalId !== String(id) || pend.phase !== phase || pend.accountId !== String(accountId)) {
      return err('CKXK_INVALID_CHALLENGE', 400);
    }
    pending.delete(sid); /* 一次性：即便后面验签失败也不给第二次机会 */

    /* A-2：回传的 tx 必须是本次要授权的交易；缺 tx / 改了金额或收款方 → CKXK_TX_MISMATCH。
       挑战本身也绑定同一份 txDigest，所以即使 rp 不比对，签名也对不上另一份交易。 */
    const out = await rp.submitLogin(resp, { tx: resp.tx });
    if (!out.ok) {
      const code = out.code === 'CKXK_CRED_UNKNOWN' ? 'CKXK_KEYER_REQUIRED' : (out.code || 'CKXK_ASSERTION_INVALID');
      return err(code, statusOf(code, 401));
    }

    if (phase === 'approve') {
      const r = ledger.approve({ id, accountId, credId: out.credId });
      if (!r.ok) return { ok: false, code: r.code, status: r.status ?? statusOf(r.code) };
      return {
        ok: true,
        state: r.approval.state,
        approval: r.approval,
        credId: out.credId,
        readyAt: r.approval.readyAt,
      };
    }

    const r = ledger.execute({ id, accountId, credId: out.credId });
    if (!r.ok) return { ok: false, code: r.code, status: r.status ?? statusOf(r.code), ...(r.readyAt ? { readyAt: r.readyAt, remainingMs: r.remainingMs } : {}) };
    return {
      ok: true,
      state: r.approval.state,
      approval: r.approval,
      credId: out.credId,
      executed: true,
    };
  }

  /** 一键取消（执行前任意状态；需要创建时返回的 cancelToken）。 */
  function cancel({ id, token, accountId = 'demo' } = {}) {
    const r = ledger.cancel({ id, accountId, token });
    if (!r.ok) return { ok: false, code: r.code, status: r.status ?? statusOf(r.code), ...(r.state ? { state: r.state } : {}) };
    return { ok: true, state: r.approval.state, approval: r.approval };
  }

  return {
    request, get, list, beginKeyer, submitKeyer, cancel,
    coolingMs: ledger.coolingMs,
    ttlMs: ledger.ttlMs,
  };
}
