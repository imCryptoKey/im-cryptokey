/**
 * approval.test.mjs —— R-4 v1 参考实现自测（冷静期 + 两次 im-CryptoKey 交易签名 + 一键取消）
 *
 * 运行：`node approval.test.mjs`（零依赖，Node >= 20；与 `test.mjs` / `middleware.test.mjs` 同风格）
 *
 * 覆盖：
 *   - 只有 R4 四个高价值动作可建单；未知/非高价值动作 fail-closed
 *   - 没有 active im-CryptoKey → `CKXK_KEYER_REQUIRED`（无 TOTP/口令/邮箱回退）
 *   - 第一次签名（approve）→ 冷静期 15 分钟 → 第二次独立签名（execute）
 *   - 交易绑定：改金额/收款方 → `CKXK_TX_MISMATCH`，且挑战 = SHA-256(sid ‖ txDigest)
 *   - 挑战一次性 / 重放 / 跨单 sid / 取消令牌错误 / 过期 / 撤销中的钥 —— 全部不改变状态
 *   - 取消令牌只出现在创建响应，不出现在 get/list
 */

import { generateKeyPairSync, randomBytes } from 'node:crypto';
import {
  canonicalTx, txDigestOf, challengeFromTx,
  importPrivateKeyPkcs8, signEnrollment, signLogin, signRevoke,
} from './ckxk.esm.js';
import { createRp } from './rp.mjs';
import { createApprovalGate } from './approval.mjs';

const RP_ID = 'app.example.com';
const ORIGIN = 'https://app.example.com';
let pass = 0;
const fails = [];
const check = (name, cond, extra) => {
  if (cond) { pass++; console.log(`  ✅ ${name}`); } else { fails.push(name); console.log(`  ❌ ${name}${extra ? ` — ${extra}` : ''}`); }
};
const hex = (u) => Buffer.from(u).toString('hex');
const b64u = (buf) => Buffer.from(buf).toString('base64url');

const newCred = async () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const priv = await importPrivateKeyPkcs8(new Uint8Array(privateKey.export({ type: 'pkcs8', format: 'der' })));
  const pub = new Uint8Array(publicKey.export({ type: 'spki', format: 'der' }).subarray(-32));
  return { priv, pub, credId: new Uint8Array(randomBytes(16)) };
};

/** 注册一把 active 钥到 rp，返回 {cred, credId} */
const addKey = async (rp) => {
  const cred = await newCred();
  const e = await rp.enrollPayload();
  const { signature } = await signEnrollment({
    privateKey: cred.priv, credId: cred.credId, rpId: RP_ID, origin: ORIGIN,
    nonce: Buffer.from(e.nonce, 'base64url'), generation: e.generation,
  });
  const r = await rp.submitEnroll({
    ckxk: 'enroll-resp', v: 4, kind: 1, alg: 'ed25519', sid: e.sid,
    credId: b64u(cred.credId), pub: b64u(cred.pub), sig: b64u(signature),
  });
  if (!r.ok) throw new Error(`enroll failed: ${r.code}`);
  return { cred, credId: b64u(cred.credId) };
};

/** 对 gate 出的 login payload 用 im-CryptoKey 签 login-resp（可选回传 tx） */
const keyerSign = async (rp, key, credId, payload, tx) => {
  const c = rp.state().credentials.find((x) => x.credId === credId);
  const { signature } = await signLogin({
    privateKey: key.priv, credId: key.credId, rpId: RP_ID, origin: ORIGIN,
    challenge: Buffer.from(payload.challenge, 'base64url'), generation: c ? c.generation : 1,
  });
  return {
    ckxk: 'login-resp', v: 4, sid: payload.sid, credId, sig: b64u(signature), alg: 'ed25519',
    ...(tx === undefined ? {} : { tx }),
  };
};

const TX_PAYOUT = { action: 'payout', resource: 'acct:alice', amount: '12.5', nonce: 'n1' };

console.log('— 初始化 —');
const rp = await createRp({ rpId: RP_ID, origin: ORIGIN, label: 'r4-test' });
const emptyRp = await createRp({ rpId: RP_ID, origin: ORIGIN, label: 'r4-empty' });
const k1 = await addKey(rp);
let now = 1_700_000_000_000;
const gate = createApprovalGate({ rp, now: () => now });

check('默认冷静期 = 15 分钟', gate.coolingMs === 15 * 60 * 1000);
check('默认待批单寿命 = 24h', gate.ttlMs === 24 * 60 * 60 * 1000);

console.log('— 无 active im-CryptoKey：直接拒绝（无 TOTP/口令/邮箱回退）—');
{
  const emptyGate = createApprovalGate({ rp: emptyRp, now: () => now });
  const r = await emptyGate.request({ tx: TX_PAYOUT });
  check('无 active 钥 → CKXK_KEYER_REQUIRED（403）', r.ok === false && r.code === 'CKXK_KEYER_REQUIRED' && r.status === 403, JSON.stringify(r));
  check('无 active 钥 → 不产生待批单', emptyGate.list().length === 0);

  let threw = false;
  try { createApprovalGate({}); } catch { threw = true; }
  check('缺 rp 实例 → 构造即拒', threw);
  threw = false;
  try { createApprovalGate({ rp, coolingMs: 0 }); } catch { threw = true; }
  check('coolingMs=0 → 构造即拒（不提供免冷静捷径）', threw);
}

console.log('— 只接受 R4 高价值动作 —');
{
  for (const tx of [
    { action: 'vault.read', resource: 'v1' },
    { action: 'session', resource: 'web' },
    { action: 'PAYOUT', amount: '1' },
    { action: 'p\u0430yout', amount: '1' },
    { action: 'not.real', amount: '1' },
    { action: 'payout', resource: 'r', note: 'a\u202eb' },
    { action: 'payout', resource: 'r', amount: true },
  ]) {
    const r = await gate.request({ tx });
    check(`拒绝非高价值/非法交易（${String(tx.action).slice(0, 10)} / ${JSON.stringify(tx.note || tx.amount || '')}）`,
      r.ok === false && r.code === 'CKXK_BAD_TX' && r.status === 400, JSON.stringify(r));
  }
  check('非法请求不落任何待批单', gate.list({ includeTerminal: true }).length === 0);
}

console.log('— 四个高价值动作均可建单（requested）—');
{
  const actions = ['payout', 'delegation.issue', 'source.disconnect', 'device.remove'];
  for (const action of actions) {
    const tx = { action, resource: `r:${action}`, nonce: `n-${action}` };
    const r = await gate.request({ tx });
    check(`${action} 建单成功且状态 requested`, r.ok === true && r.approval.state === 'requested' && r.approval.tx.action === action, JSON.stringify(r));
  }
  const list = gate.list();
  check('默认列表不含终结单（4 张 pending）', list.length === 4 && list.every((x) => x.state === 'requested'));
  check('列表不泄漏 cancelToken', list.every((x) => !('cancelToken' in x)));
  const one = gate.get({ id: list[0].id });
  check('get 不泄漏 cancelToken', one.ok === true && !('cancelToken' in one.approval));
  const missing = gate.get({ id: 'no-such-id' });
  check('未知 id → CKXK_APPROVAL_UNKNOWN（404）', missing.ok === false && missing.code === 'CKXK_APPROVAL_UNKNOWN' && missing.status === 404);
}

console.log('— 第一次签名（approve）+ 交易绑定 —');
const req = await gate.request({ tx: TX_PAYOUT });
check('request 返回一次性 cancelToken（仅此一次）', req.ok === true && typeof req.cancelToken === 'string' && req.cancelToken.length >= 40);
check('request 返回的 txDigest = SHA-256(canonical(tx))', req.approval.txDigest === b64u(await txDigestOf(canonicalTx(TX_PAYOUT))));
check('request 冻结的 tx 键序 = canonical', JSON.stringify(req.approval.tx) === JSON.stringify(canonicalTx(TX_PAYOUT)));
const id = req.approval.id;

let challengeApproved = null;
{
  const b = await gate.beginKeyer({ id, phase: 'approve' });
  check('beginKeyer(approve) 出 im-CryptoKey 登录载荷（含 tx）', b.ok === true && b.phase === 'approve' && b.payload.tx && b.payload.tx.action === 'payout', JSON.stringify(b).slice(0, 200));
  const digest = await txDigestOf(canonicalTx(TX_PAYOUT));
  const want = await challengeFromTx(b.payload.sid, digest);
  check('approve 挑战 = SHA-256(sid ‖ tdDigest)', b.payload.challenge === b64u(want));
  challengeApproved = b.payload;

  const goodResp = await keyerSign(rp, k1.cred, k1.credId, b.payload, TX_PAYOUT);
  const tampered = { ...goodResp, tx: { ...TX_PAYOUT, amount: '999' } };
  const bad = await gate.submitKeyer({ id, phase: 'approve', resp: tampered });
  check('改金额的回传 → CKXK_TX_MISMATCH（不通过）', bad.ok === false && bad.code === 'CKXK_TX_MISMATCH' && bad.status === 400, JSON.stringify(bad));
  check('交易不匹配不改变状态（仍 requested）', gate.get({ id }).approval.state === 'requested');

  const replay = await gate.submitKeyer({ id, phase: 'approve', resp: goodResp });
  check('同一挑战重放（即便签名原本正确）→ CKXK_INVALID_CHALLENGE', replay.ok === false && replay.code === 'CKXK_INVALID_CHALLENGE', JSON.stringify(replay));

  const b2 = await gate.beginKeyer({ id, phase: 'approve' });
  const resp2 = await keyerSign(rp, k1.cred, k1.credId, b2.payload, TX_PAYOUT);
  const ok = await gate.submitKeyer({ id, phase: 'approve', resp: resp2 });
  check('第一次 im-CryptoKey 签名通过 → approved', ok.ok === true && ok.state === 'approved' && ok.credId === k1.credId && ok.executed !== true, JSON.stringify(ok));
  check('approve 记录签名者与时间', ok.approval.approvedBy === k1.credId && ok.approval.approvedAt === now && ok.approval.state === 'approved');
  check('挑战 sid 每次不同（一次性）', b2.payload.sid !== b.payload.sid);
}

console.log('— 冷静期未到：不能执行（即便已批准）—');
let readyAt = gate.get({ id }).approval.readyAt;
check('readyAt = createdAt + 15min', readyAt === req.approval.createdAt + 15 * 60 * 1000);
{
  const tooEarly = await gate.beginKeyer({ id, phase: 'execute' });
  check('冷静期内请求执行签名 → CKXK_APPROVAL_COOLING（409）', tooEarly.ok === false && tooEarly.code === 'CKXK_APPROVAL_COOLING' && tooEarly.status === 409, JSON.stringify(tooEarly));
  check('错误带 remainingMs 且 >0', tooEarly.remainingMs > 0 && tooEarly.readyAt === readyAt);
  check('冷静期内没有出任何载荷', tooEarly.payload === undefined);
  now = readyAt - 1;
  const stillEarly = await gate.beginKeyer({ id, phase: 'execute' });
  check('readyAt 前 1ms 仍拒', stillEarly.ok === false && stillEarly.code === 'CKXK_APPROVAL_COOLING');
  check('仍为 approved 且未执行', gate.get({ id }).approval.state === 'approved' && gate.get({ id }).approval.executedAt === null);
}

console.log('— 冷静期满：第二次独立 im-CryptoKey 签名才能执行 —');
{
  now = readyAt;
  const b = await gate.beginKeyer({ id, phase: 'execute' });
  check('readyAt 整点放行执行签名', b.ok === true && b.phase === 'execute' && b.payload.tx && b.payload.tx.amount === '12.5', JSON.stringify(b).slice(0, 180));
  check('执行挑战绑定同一 txDigest', b.payload.challenge === b64u(await challengeFromTx(b.payload.sid, await txDigestOf(canonicalTx(TX_PAYOUT)))));
  check('执行挑战 sid 与批准挑战不同', b.payload.sid !== challengeApproved.sid);

  const respGood = await keyerSign(rp, k1.cred, k1.credId, b.payload, TX_PAYOUT);
  const tampered = { ...respGood, tx: { ...TX_PAYOUT, resource: 'acct:attacker' } };
  const bad = await gate.submitKeyer({ id, phase: 'execute', resp: tampered });
  check('执行阶段改收款方 → CKXK_TX_MISMATCH', bad.ok === false && bad.code === 'CKXK_TX_MISMATCH');
  check('失败后仍未执行（state approved）', gate.get({ id }).approval.state === 'approved');

  const b2 = await gate.beginKeyer({ id, phase: 'execute' });
  const resp2 = await keyerSign(rp, k1.cred, k1.credId, b2.payload, TX_PAYOUT);
  const executed = await gate.submitKeyer({ id, phase: 'execute', resp: resp2 });
  check('第二次签名通过 → executed', executed.ok === true && executed.state === 'executed' && executed.executed === true && executed.credId === k1.credId, JSON.stringify(executed));
  check('执行记录签名者与时间', executed.approval.executedBy === k1.credId && executed.approval.executedAt === now);
  check('执行后重放同一回传 → CKXK_INVALID_CHALLENGE', (await gate.submitKeyer({ id, phase: 'execute', resp: resp2 })).code === 'CKXK_INVALID_CHALLENGE');
  const after = await gate.beginKeyer({ id, phase: 'execute' });
  check('执行后再次请求执行 → CKXK_APPROVAL_STATE（409）', after.ok === false && after.code === 'CKXK_APPROVAL_STATE' && after.status === 409);
  const cancelAfter = gate.cancel({ id, token: req.cancelToken });
  check('执行后不可取消 → CKXK_APPROVAL_STATE', cancelAfter.ok === false && cancelAfter.code === 'CKXK_APPROVAL_STATE');
}

console.log('— 一键取消（执行前）—');
{
  const tx = { action: 'source.disconnect', resource: 'bank:42' };
  const r = await gate.request({ tx });
  const wrong = gate.cancel({ id: r.approval.id, token: 'not-the-token' });
  check('取消令牌错误 → CKXK_INVALID_CHALLENGE（400）', wrong.ok === false && wrong.code === 'CKXK_INVALID_CHALLENGE' && wrong.status === 400, JSON.stringify(wrong));
  check('取消失败不改变状态', gate.get({ id: r.approval.id }).approval.state === 'requested');
  const ok = gate.cancel({ id: r.approval.id, token: r.cancelToken });
  check('正确 cancelToken → cancelled', ok.ok === true && ok.state === 'cancelled' && ok.approval.cancelledAt === now, JSON.stringify(ok));
  const b = await gate.beginKeyer({ id: r.approval.id, phase: 'approve' });
  check('已取消单不能再批 → CKXK_APPROVAL_STATE', b.ok === false && b.code === 'CKXK_APPROVAL_STATE');
  const e = await gate.beginKeyer({ id: r.approval.id, phase: 'execute' });
  check('已取消单不能执行 → CKXK_APPROVAL_STATE', e.ok === false && e.code === 'CKXK_APPROVAL_STATE');
  const c2 = gate.cancel({ id: r.approval.id, token: r.cancelToken });
  check('重复取消 → CKXK_APPROVAL_STATE', c2.ok === false && c2.code === 'CKXK_APPROVAL_STATE');
  check('默认列表不含 cancelled；includeTerminal 含',
    !gate.list().some((x) => x.id === r.approval.id)
    && gate.list({ includeTerminal: true }).some((x) => x.id === r.approval.id && x.state === 'cancelled'));
}

console.log('— 跨单挑战/阶段错配 —');
{
  const r1 = await gate.request({ tx: { action: 'device.remove', resource: 'phone' } });
  const r2 = await gate.request({ tx: { action: 'delegation.issue', resource: 'agent:s' } });
  const b1 = await gate.beginKeyer({ id: r1.approval.id, phase: 'approve' });
  const resp = await keyerSign(rp, k1.cred, k1.credId, b1.payload, { action: 'device.remove', resource: 'phone' });
  const wrongId = await gate.submitKeyer({ id: r2.approval.id, phase: 'approve', resp });
  check('拿 A 单的签名提交到 B 单 → CKXK_INVALID_CHALLENGE', wrongId.ok === false && wrongId.code === 'CKXK_INVALID_CHALLENGE', JSON.stringify(wrongId));
  check('B 单状态不变', gate.get({ id: r2.approval.id }).approval.state === 'requested');
  const wrongPhase = await gate.submitKeyer({ id: r1.approval.id, phase: 'execute', resp });
  check('approve 回传当 execute 提交 → CKXK_INVALID_CHALLENGE', wrongPhase.ok === false && wrongPhase.code === 'CKXK_INVALID_CHALLENGE');
  const badResp = await gate.submitKeyer({ id: r1.approval.id, phase: 'approve', resp: { sid: 'nope' } });
  check('未知 sid → CKXK_INVALID_CHALLENGE', badResp.ok === false && badResp.code === 'CKXK_INVALID_CHALLENGE');
  void resp;
}

console.log('— 过期（TTL）—');
{
  let t = 2_000_000_000_000;
  const shortGate = createApprovalGate({ rp, now: () => t, coolingMs: 1000, ttlMs: 5000 });
  const r = await shortGate.request({ tx: TX_PAYOUT });
  t += 5001;
  const b = await shortGate.beginKeyer({ id: r.approval.id, phase: 'approve' });
  check('过期后不能再批 → CKXK_APPROVAL_EXPIRED（410）', b.ok === false && b.code === 'CKXK_APPROVAL_EXPIRED' && b.status === 410, JSON.stringify(b));
  const c = shortGate.cancel({ id: r.approval.id, token: r.cancelToken });
  check('过期后取消 → CKXK_APPROVAL_EXPIRED', c.ok === false && c.code === 'CKXK_APPROVAL_EXPIRED');
  check('过期后列表默认不含、includeTerminal 标 expired',
    shortGate.list().every((x) => x.id !== r.approval.id)
    && shortGate.list({ includeTerminal: true }).some((x) => x.id === r.approval.id && x.state === 'expired'));
}

console.log('— 钥被撤销后：在途挑战失败 + 不能再出载荷 —');
{
  const rp2 = await createRp({ rpId: RP_ID, origin: ORIGIN, label: 'r4-revoke' });
  const k2 = await addKey(rp2);
  let t = 1_000_000;
  const g2 = createApprovalGate({ rp: rp2, now: () => t, coolingMs: 1000 });
  const r = await g2.request({ tx: TX_PAYOUT });
  check('撤销前建单成功', r.ok === true);
  const b = await g2.beginKeyer({ id: r.approval.id, phase: 'approve' });
  const resp = await keyerSign(rp2, k2.cred, k2.credId, b.payload, TX_PAYOUT);
  const rv = await rp2.revokePayload({ credId: k2.credId });
  const { signature } = await signRevoke({
    privateKey: k2.cred.priv, credId: k2.cred.credId, rpId: RP_ID, origin: ORIGIN,
    challenge: Buffer.from(rv.payload.challenge, 'base64url'), generation: rv.payload.generation,
  });
  const revoked = await rp2.submitRevoke({ sid: rv.payload.sid, credId: k2.credId, sig: b64u(signature) });
  check('撤掉最后一把钥（activeCount=0）', revoked.ok === true && revoked.activeCount === 0);
  const submit = await g2.submitKeyer({ id: r.approval.id, phase: 'approve', resp });
  check('撤销后提交在途签名 → 失败（统一断言码）', submit.ok === false && submit.code === 'CKXK_ASSERTION_INVALID', JSON.stringify(submit));
  check('状态仍 requested（未批准）', g2.get({ id: r.approval.id }).approval.state === 'requested');
  const again = await g2.beginKeyer({ id: r.approval.id, phase: 'approve' });
  check('无 active 钥后再要载荷 → CKXK_KEYER_REQUIRED', again.ok === false && again.code === 'CKXK_KEYER_REQUIRED');
  const reqNew = await g2.request({ tx: TX_PAYOUT });
  check('无 active 钥不能新建高价值单 → CKXK_KEYER_REQUIRED', reqNew.ok === false && reqNew.code === 'CKXK_KEYER_REQUIRED');
  t += 1;
  // 保持 t 被引用（避免 linter 抱怨未使用）
  void t;
}

console.log('— 多把 active 钥：默认取最新那把，签名者记入 approvedBy —');
{
  const k2 = await addKey(rp);
  const r = await gate.request({ tx: TX_PAYOUT });
  const b = await gate.beginKeyer({ id: r.approval.id, phase: 'approve' });
  const resp = await keyerSign(rp, k2.cred, k2.credId, b.payload, TX_PAYOUT);
  const ok = await gate.submitKeyer({ id: r.approval.id, phase: 'approve', resp });
  check('多钥时 approve 用 active 钥签名并通过', ok.ok === true && ok.state === 'approved');
  check('approvedBy = 实际签名的那把 credId', ok.approval.approvedBy === k2.credId, JSON.stringify(ok.approval));
}

console.log(fails.length ? `\n❌ ${pass} PASS / ${fails.length} FAIL` : `\n✅ 全部通过：${pass} 项`);
process.exit(fails.length ? 1 : 0);
