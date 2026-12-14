#!/usr/bin/env node
/**
 * verify-ckx-vectors.mjs —— 任何人 3 分钟自证：不需要信我们，只需要跑这个。
 *
 * 只依赖 Node 内置模块（`node:crypto` 验 Ed25519，`node:fs` 读向量），
 * 参考实现来自本仓 `src/index.js`（公仓里是 `src/index.js`）。
 *
 * 覆盖：
 *   1. 冻结正例：M 逐字节重算 == 冻结 mHex，且 Ed25519 验签通过（7 条）
 *   2. 负例（--negative / 默认都跑）：
 *      a. 变异后仍能构造 M → 旧签名必须验不过（origin/rpId 换站、端口、credId、challenge、代次、签名首字节、跨 kind）
 *      b. 违反 origin/rpId 约束 → 参考实现必须**拒构造**（尾点、http、大写 scheme、路径、IP、userinfo、rpId 不等）
 *   3. 自检：正例签名拿去验负例的 M 也必须失败（防止「验什么都是 true」的假实现）
 *
 * 用法：
 *   node tools/verify-vectors.mjs              # 正例 + 负例
 *   node tools/verify-vectors.mjs --negative   # 只跑负例
 *   node tools/verify-vectors.mjs --positive   # 只跑正例
 *   node tools/verify-vectors.mjs --json       # 机器可读（给 CI / 审计脚本用）
 *   node tools/verify-vectors.mjs --dir <目录> # 指定向量目录（默认从脚本位置推断）
 *
 * 退出码：0 全绿 · 1 有失败 · 2 用法/缺文件
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
const flag = (n) => argv.includes(n);
const arg = (n, d = null) => {
  const i = argv.indexOf(n);
  return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[i + 1] : d;
};

const AS_JSON = flag('--json');
const ONLY_NEG = flag('--negative');
const ONLY_POS = flag('--positive');
if (ONLY_NEG && ONLY_POS) {
  console.error('--negative 与 --positive 不能同时用');
  process.exit(2);
}

/* ------------------------------------------------------------------ 参考实现 */

/** 主仓：<root>/src/index.js；公仓：<root>/src/index.js。两个都试。 */
async function loadReference(dir) {
  const candidates = [
    /* 主仓 */
    path.resolve(dir, '../../src/index.js'),
    /* 公仓 */
    path.resolve(dir, '../src/index.js'),
    /* 平铺下载（只下一个目录：verify-ckx-vectors.mjs + ckxk.esm.js + 两个向量文件） */
    path.resolve(dir, 'ckxk.esm.js'),
    path.resolve(dir, 'sdk.mjs'),
    path.resolve(dir, '../../src/index.js'),
    /* 本站静态目录：/ckx/key/tools/ → SDK 在 /ckx/key/sdk/ */
    path.resolve(dir, '../sdk/ckxk.esm.js'),
    path.resolve(dir, '../sdk/sdk.mjs'),
  ];
  for (const p of candidates) {
    if (fs.existsSync(p)) return { mod: await import(new URL(`file://${p}`).href), path: p };
  }
  console.error(`找不到参考实现（试过 ${candidates.length} 个路径）`);
  process.exit(2);
}

/** 向量目录：--dir 优先，否则主仓 docs/ckx/test-vectors、公仓 test-vectors。 */
function loadVectorsDir(dir) {
  const explicit = arg('--dir');
  const candidates = explicit ? [explicit] : [
    /* 平铺下载：向量与脚本在同一目录 */
    dir,
    path.resolve(dir, 'vectors'),
    /* 本站静态目录：/ckx/key/tools/ → 向量在 /ckx/key/vectors/ */
    path.resolve(dir, '../vectors'),
    /* 主仓 / 公仓 */
    path.resolve(dir, '../../docs/ckx/test-vectors'),
    path.resolve(dir, '../test-vectors'),
    path.resolve(dir, '../../test-vectors'),
  ];
  for (const d of candidates) {
    const pos = path.join(d, 'ckxk-v1.json');
    if (fs.existsSync(pos)) return d;
  }
  console.error(`找不到冻结向量（试过：${candidates.join(' , ')}）`);
  process.exit(2);
}

const readJson = (p) => JSON.parse(fs.readFileSync(p, 'utf8'));
const hex = (u8) => Buffer.from(u8).toString('hex');
const unhex = (h) => new Uint8Array(Buffer.from(String(h), 'hex'));
const b64uToBytes = (s) => new Uint8Array(Buffer.from(String(s).replace(/-/g, '+').replace(/_/g, '/'), 'base64'));

/* ------------------------------------------------------------------ 结果收集 */

const rows = [];
const record = (ok, id, detail = '') => rows.push({ ok, id, detail });
const fail = (id, detail) => record(false, id, detail);
const ok = (id, detail) => record(true, id, detail);

/* ------------------------------------------------------------------ 主流程 */

const { mod: ref, path: refPath } = await loadReference(here);
const vdir = loadVectorsDir(here);
const posDoc = readJson(path.join(vdir, 'ckxk-v1.json'));
const negPath = path.join(vdir, 'ckxk-v1-negative.json');
const negDoc = fs.existsSync(negPath) ? readJson(negPath) : null;

/* 公钥：向量里本来就带（seed 只用来签名，验签只需要公钥），因此不需要信任任何私钥材料 */
const pubRaw = unhex(posDoc.testKey.publicKeyHex);
const pubKey = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(pubRaw).toString('base64url') }, format: 'jwk' });
const verify = (sig, msg) => {
  try {
    return crypto.verify(null, Buffer.from(msg), pubKey, Buffer.from(sig));
  } catch {
    return false;
  }
};

const inputOf = (v) => ({
  kind: v.input.kind,
  rpId: v.input.rpId,
  origin: v.input.origin,
  credId: unhex(v.input.credIdHex),
  challenge: unhex(v.input.challengeHex),
  generation: v.generationIsBigInt ? BigInt(v.input.generation) : Number(v.input.generation),
});

/* ---- 1. 正例：M 逐字节 + 验签 */
if (!ONLY_NEG) {
  for (const v of posDoc.vectors) {
    const m = ref.buildM(inputOf(v));
    if (hex(m) !== String(v.mHex).toLowerCase()) {
      fail(`positive/${v.id}`, `M 与冻结字节不一致（重算 ${m.length}B，冻结 ${v.mBytes}B）`);
      continue;
    }
    const sig = b64uToBytes(v.signatureBase64url);
    if (!verify(sig, m)) {
      fail(`positive/${v.id}`, '冻结签名验不过 —— 协议或向量之一已被改动');
      continue;
    }
    ok(`positive/${v.id}`, `${m.length}B`);
  }
}

/* ---- 2. 负例 */
if (!ONLY_POS && negDoc) {
  for (const c of negDoc.cases || []) {
    if (c.expect === 'construction_rejected') {
      let code = 'NO_ERROR';
      try {
        ref.buildM(specToInput(c.mutatedInput));
      } catch (e) {
        code = (e && e.code) || String(e && e.message) || 'THROW';
      }
      if (code === c.errorCode) ok(`negative/${c.id}`, `拒构造 ${code}`);
      else fail(`negative/${c.id}`, `期望拒构造 ${c.errorCode}，实际 ${code}`);
      continue;
    }

    /* expect=signature_mismatch：重算 M 必须等于冻结的 mutatedMHex，且给定的签名必须验不过 */
    const baseVec = posDoc.vectors.find((v) => v.id === c.baseVector);
    if (!baseVec) { fail(`negative/${c.id}`, `baseVector 不存在：${c.baseVector}`); continue; }
    const mutated = specToInput(c.mutatedInput);
    let m;
    try {
      m = ref.buildM(mutated);
    } catch (e) {
      fail(`negative/${c.id}`, `变异后 M 构造失败（${(e && e.code) || e}）`);
      continue;
    }
    if (hex(m) !== String(c.mutatedMHex).toLowerCase()) {
      fail(`negative/${c.id}`, '变异后 M 与冻结字节不一致');
      continue;
    }
    if (verify(unhex(c.signatureHex), m)) {
      fail(`negative/${c.id}`, '签名竟然验过了 —— 这是伪造/重放可成功的致命缺陷');
      continue;
    }
    /* 反向自检：只变异签名的用例没有「原始 M 可验」这一步 */
    const pureSigTamper = hex(specToInput(c.mutatedInput).credId) === String(baseVec.input.credIdHex).toLowerCase()
      && hex(specToInput(c.mutatedInput).challenge) === String(baseVec.input.challengeHex).toLowerCase()
      && String(specToInput(c.mutatedInput).generation) === String(baseVec.input.generation)
      && specToInput(c.mutatedInput).rpId === baseVec.input.rpId
      && specToInput(c.mutatedInput).origin === baseVec.input.origin
      && Number(specToInput(c.mutatedInput).kind) === Number(baseVec.input.kind);
    if (!pureSigTamper) {
      const origM = ref.buildM(inputOf(baseVec));
      if (!verify(unhex(c.signatureHex), origM)) {
        fail(`negative/${c.id}`, '签名对原始 M 也验不过（负例无意义：签名本身坏了）');
        continue;
      }
    }
    ok(`negative/${c.id}`, `${m.length}B`);
  }
}

/* ---- 3. 覆盖度自检 */
if (!ONLY_POS) {
  const want = ['origin-and-rpid-altered', 'origin-port-altered', 'generation-plus-one', 'cross-purpose-enroll-sig-on-login-m'];
  const have = new Set((negDoc && negDoc.cases || []).map((c) => c.id));
  const missing = want.filter((w) => !have.has(w));
  if (missing.length) fail('coverage', `缺少关键负例：${missing.join(', ')}`);
  else ok('coverage', `关键负例齐全（${want.length}）`);
}

/** 把向量里的完整变异输入还原成 buildM 入参（逐字段，不做任何猜测） */
function specToInput(spec) {
  if (!spec) throw new Error('负例缺少 mutatedInput —— 向量文件已过期，请重新生成');
  const gen = String(spec.generation);
  return {
    kind: Number(spec.kind),
    rpId: spec.rpId,
    origin: spec.origin,
    credId: unhex(spec.credIdHex),
    challenge: unhex(spec.challengeHex),
    generation: gen.length > 15 ? BigInt(gen) : Number(gen),
  };
}

/* ------------------------------------------------------------------ 输出 */

const passed = rows.filter((r) => r.ok).length;
const failed = rows.filter((r) => !r.ok);

if (AS_JSON) {
  console.log(JSON.stringify({
    ok: failed.length === 0,
    reference: refPath,
    vectors: vdir,
    positive: posDoc.vectors.length,
    negative: (negDoc && negDoc.cases || []).length,
    passed,
    failed: failed.length,
    failures: failed,
    rows,
  }, null, 2));
} else {
  console.log(`参考实现：${refPath}`);
  console.log(`冻结向量：${vdir}`);
  for (const r of rows) console.log(`  ${r.ok ? 'PASS' : 'FAIL'}  ${r.id}${r.detail ? '  — ' + r.detail : ''}`);
  console.log(`\nTOTAL: ${passed} passed, ${failed.length} failed`);
}
process.exit(failed.length === 0 ? 0 : 1);
