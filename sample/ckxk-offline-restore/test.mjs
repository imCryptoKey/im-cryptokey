#!/usr/bin/env node
/**
 * test.mjs —— 「退出计划」的可执行证明：**用第三方实现**打开我们导出的备份。
 *
 * 三类断言：
 *   1. 互操作：`fixture-v2.json` 是 `the implementation`（我们的真实现）密封的容器，
 *      `restore.mjs`（只用 node:crypto）必须打开它并得到逐字节相同的明文，manifest.sha384 校验通过。
 *      —— 这不是「我们两边都改一下就好了」，测试向量由产品代码产出、由第三方代码消费。
 *   2. 失败必须明确：错口令 / 篡改 tag / 篡改迭代次数 / 谎报平台档 / 截断 —— 每一种都给出错误码，不静默降级。
 *   3. 独立性：`restore.mjs` 只 import `node:` 内置模块，不引用仓库文件，不做网络调用。
 *
 * 零依赖、零网络、零 esbuild：`node examples/ckxk-offline-restore/test.mjs`。
 */

import assert from 'node:assert';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { openBackup, verifyVault } from './restore.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const fixture = JSON.parse(fs.readFileSync(path.join(HERE, 'fixture-v2.json'), 'utf8'));
const container = new Uint8Array(Buffer.from(fixture.containerB64, 'base64'));
const expectedPlain = Buffer.from(fixture.plaintextB64, 'base64').toString('utf8');
const PASS = fixture.passphrase;

let passed = 0;
let failed = 0;
const eq = (label, got, want) => {
  try { assert.deepStrictEqual(got, want); passed += 1; console.log(`PASS  ${label}`); }
  catch { failed += 1; console.log(`FAIL  ${label} — got=${String(JSON.stringify(got)).slice(0, 100)} want=${String(JSON.stringify(want)).slice(0, 100)}`); }
};
const throwsCode = (label, code, fn) => {
  try { fn(); failed += 1; console.log(`FAIL  ${label} — did not throw`); }
  catch (e) {
    if (code === undefined || e.code === code) { passed += 1; console.log(`PASS  ${label}${code ? ` (${code})` : ''}`); }
    else { failed += 1; console.log(`FAIL  ${label} — threw ${e.code || e.message}, wanted ${code}`); }
  }
};

/* ------------------------------------------------------------------ 1. 互操作 */

{
  const opened = openBackup(container, PASS);
  eq('第三方实现打开我们导出的容器，明文逐字节一致', opened === expectedPlain, true);
  const { doc, items, totps } = verifyVault(opened);
  eq('条目数', items.length, 2);
  eq('TOTP 条目数', totps.length, 1);
  eq('manifest.count', doc.manifest.count, 2);
  eq('取回的第一条 seed = 32 × 0x22', items[0].seed, Buffer.alloc(32, 0x22).toString('base64url'));
  eq('取回的第一条 origin', items[0].origin, 'https://aiplayer.im');
  eq('取回的 TOTP secret', totps[0].secret, 'JBSWY3DPEHPK3PXP');
  eq('容器版本字节 = 2（口令档）', container[4], 2);
  /* v1.6.97（审计 M-4）：期望值以前取自 fixture 自身（`fixture.iters`），把 fixture 改成 700000
     这条仍 PASS。现在写死字面量 —— 它守的是「下限 600000 没有被降级」。 */
  eq('迭代次数 = 600000（字面量，未降级）', Buffer.from(container.subarray(5, 9)).readUInt32LE(0), 600000);

  /*
   * v1.6.97（审计 M-4）：fixture 必须是**产品能导入的真 vault**，不是「只有信封合法」的假货。
   * 产品侧 `parseVault` 的跨方向互操作断言在 `the implementation`（仓库内，能 import safe.js）；
   * 这里用零依赖的方式守同一件事：pub/seed 必须是 32 字节、group 引用必须存在。
   */
  const b64uLen = (v) => Buffer.from(v, 'base64url').length;
  eq('fixture 的 pub 是 32 字节', items.map((i) => b64uLen(i.pub)), [32, 32]);
  eq('fixture 的 seed 是 32 字节', items.map((i) => b64uLen(i.seed)), [32, 32]);
  eq('fixture 的 groupId 指向存在的分组', items[0].groupId, doc.groups[0].id);
  eq('fixture 的 TOTP id 合法', /^[A-Za-z0-9-]{6,40}$/.test(totps[0].id), true);
}

/* ------------------------------------------------------------------ 2. 失败必须明确 */

throwsCode('错误口令 ⇒ 认证失败', undefined, () => openBackup(container, 'wrong passphrase'));
{
  const t = Uint8Array.from(container);
  t[t.length - 1] ^= 0x01;
  throwsCode('篡改 tag 一个 bit ⇒ 认证失败', undefined, () => openBackup(t, PASS));
}
{
  const t = Uint8Array.from(container);
  t[40] ^= 0x01;
  throwsCode('篡改密文一个 bit ⇒ 认证失败', undefined, () => openBackup(t, PASS));
}
{
  const t = Uint8Array.from(container);
  new DataView(t.buffer).setUint32(5, 1000, true);
  throwsCode('迭代次数被改小（降级攻击）⇒ 拒绝且不进入 KDF', 'CKXK_BACKUP_WEAK_KDF', () => openBackup(t, PASS));
}
{
  const t = Uint8Array.from(container);
  new DataView(t.buffer).setUint32(5, 2000001, true);
  throwsCode('迭代次数超上限 ⇒ 拒绝', 'CKXK_BACKUP_WEAK_KDF', () => openBackup(t, PASS));
}
{
  const t = Uint8Array.from(container);
  t[4] = 3;
  throwsCode('谎报平台锚定档 ⇒ 明确说「第三方开不了，这是设计」', 'CKXK_BACKUP_PLATFORM_TIER', () => openBackup(t, PASS));
}
throwsCode('截断的容器 ⇒ 明确失败', 'CKXK_BACKUP_TRUNCATED', () => openBackup(new Uint8Array(crypto.randomBytes(8)), PASS));
throwsCode('不是 SAFE 容器 ⇒ 版本错误', 'CKXK_BACKUP_VERSION', () => openBackup(new Uint8Array(200), PASS));
throwsCode('明文 manifest 被改 ⇒ 完整性失败', 'CKXK_BACKUP_INTEGRITY', () => {
  const bad = JSON.parse(expectedPlain);
  bad.items[0].seed = 'dGFtcGVyZWQ';
  return verifyVault(JSON.stringify(bad));
});
throwsCode('manifest.count 被改 ⇒ 完整性失败', 'CKXK_BACKUP_INTEGRITY', () => {
  const bad = JSON.parse(expectedPlain);
  bad.manifest.count = 5;
  return verifyVault(JSON.stringify(bad));
});

/* ------------------------------------------------------------------ 3. 独立性 */

{
  const src = fs.readFileSync(path.join(HERE, 'restore.mjs'), 'utf8');
  const imports = [...src.matchAll(/^\s*import\s[^;]*?from\s+'([^']+)'/gm)].map((m) => m[1]);
  eq('restore.mjs 只 import Node 内置模块', imports.every((m) => m.startsWith('node:')), true);
  eq('restore.mjs 不引用仓库内任何文件', /from\s+'\.\.?\//.test(src), false);
  const noUrls = src.replace(/https:\/\/[a-z.]+\/[a-z-]+/g, ''); // 注释里的 URL 不算网络调用
  eq('restore.mjs 不做任何网络调用', /fetch\(|XMLHttpRequest/.test(noUrls), false);
  eq('restore.mjs 只用 node:crypto / fs / path / url', imports.sort().join(','), 'node:crypto,node:fs,node:path,node:url');
}

console.log(`\nTOTAL: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
