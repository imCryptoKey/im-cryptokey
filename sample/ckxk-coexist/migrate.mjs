#!/usr/bin/env node
/**
 * migrate.mjs —— **一页迁移**：把「现有账号」变成「已有第二把钥匙的账号」，不停机、不改主登录。
 *
 *   node migrate.mjs users.json                 # 盘点 + 生成邀请清单
 *   node migrate.mjs users.json --sql           # 顺带打印建表 SQL
 *   node migrate.mjs users.json --csv invites.csv  # 顺带导出「按批次通知」名单
 *   node migrate.mjs users.json --out report.json
 *
 * users.json 只需两列（其它列原样忽略）：
 *   [{ "id": "u-alice", "email": "alice@example.com", "hasCkxk": false }, ...]
 *
 * 它**不**碰你的密码/凭据表，也不生成任何密钥：绑定是「用户登录后点一次」的动作
 * （enroll 载荷必须现签，RP 私钥只在你的服务端）。所以迁移 = 盘点 + 分批通知 + 建表。
 */

import fs from 'node:fs';
import path from 'node:path';

const args = process.argv.slice(2);
const input = args.find((a) => !a.startsWith('--')) || 'users.json';
const wantSql = args.includes('--sql');
const outIdx = args.indexOf('--out');
const outFile = outIdx >= 0 ? args[outIdx + 1] : null;
const csvIdx = args.indexOf('--csv');
const csvFile = csvIdx >= 0 ? args[csvIdx + 1] : null;

if (!fs.existsSync(input)) {
  console.error(`❌ 找不到 ${input}\n   示例：echo '[{"id":"u-alice","email":"a@example.com","hasCkxk":false}]' > users.json`);
  process.exit(2);
}

const users = JSON.parse(fs.readFileSync(input, 'utf8'));
if (!Array.isArray(users)) { console.error('❌ users.json 必须是数组'); process.exit(2); }

const missing = users.filter((u) => !u.hasCkxk);
const report = {
  generatedAt: new Date().toISOString(),
  total: users.length,
  withSecondKey: users.length - missing.length,
  coverage: users.length ? Number((((users.length - missing.length) / users.length) * 100).toFixed(1)) : 0,
  needsSecondKey: missing.map((u) => ({
    id: u.id,
    email: u.email, // 只用于发通知；报告本身就是 PII，别提交仓库
    // 邀请链接 = 你站点上「登录后 → 安全 → 绑定第二把钥匙」的深链（示例）
    inviteUrl: `https://${process.env.RP_ID || 'app.example.com'}/settings/security?bind=ckxk`,
  })),
};

const SQL = `-- 一对多成员表（**不要** UNIQUE(user_id) WHERE status='active'，否则第二台设备一绑就踢掉第一台）
CREATE TABLE IF NOT EXISTS credential (
  cred_id     TEXT PRIMARY KEY,          -- b64u 16B
  user_id     TEXT NOT NULL,
  pub         TEXT NOT NULL,             -- b64u 32B
  generation  INTEGER NOT NULL DEFAULT 1,
  status      TEXT NOT NULL DEFAULT 'active',  -- active | revoked
  created_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS credential_user_active ON credential(user_id) WHERE status = 'active';

-- 一次性挑战（认领必须原子：DELETE ... RETURNING 或 唯一约束 + 回读）
CREATE TABLE IF NOT EXISTS ckxk_challenge (
  sid         TEXT PRIMARY KEY,          -- b64u 32B
  user_id     TEXT NOT NULL,
  cred_id     TEXT NOT NULL,
  challenge   TEXT NOT NULL,             -- b64u 32B
  kind        TEXT NOT NULL,             -- login | enroll
  created_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`;

console.log(`📋 ${users.length} 个账号，已有第二把钥匙 ${report.withSecondKey} 个（覆盖率 ${report.coverage}%）`);
console.log(`   待绑定 ${missing.length} 个${missing.length ? `（前 3 个：${missing.slice(0, 3).map((u) => u.id).join(', ')}）` : ''}`);
if (wantSql) console.log(`\n${SQL}`);
if (outFile) {
  fs.mkdirSync(path.dirname(path.resolve(outFile)), { recursive: true });
  fs.writeFileSync(outFile, `${JSON.stringify(report, null, 2)}\n`);
  console.log(`\n✅ 报告已写入 ${outFile}（含邮箱，勿提交仓库）`);
}
if (csvFile) {
  // 给运营/客服直接用：Excel 打开就是一列待通知对象（分批发送，别一次群发）
  const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const rows = [['id', 'email', 'inviteUrl', 'batch']];
  missing.forEach((u, i) => rows.push([u.id, u.email, report.needsSecondKey.find((x) => x.id === u.id)?.inviteUrl, Math.floor(i / 50) + 1]));
  fs.mkdirSync(path.dirname(path.resolve(csvFile)), { recursive: true });
  fs.writeFileSync(csvFile, `${rows.map((r) => r.map(esc).join(',')).join('\n')}\n`);
  console.log(`✅ 通知名单已写入 ${csvFile}（${missing.length} 行，batch 列每 50 人一批）`);
}
if (!outFile && !csvFile) console.log('\n（加 --sql 看建表语句；加 --out report.json / --csv invites.csv 落盘）');
