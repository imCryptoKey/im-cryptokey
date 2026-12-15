#!/usr/bin/env node
/**
 * restore.mjs —— **不用任何 im-CryptoKey 代码**打开一份加密备份（退出计划的可执行证明）。
 *
 * 只用 Node 内置 `node:crypto`：PBKDF2-SHA256 + AES-256-GCM + SHA-384。
 * 不 import 我们的 SDK、不连任何服务器、不需要我们的站点存在。
 *
 * 支持的容器：`SAFE` **v2（口令档）** —— 也就是「设置 → 导出备份」默认产出的那种。
 *   SAFE(4) | ver=2(1) | iters(u32LE) | salt(16) | iv(12) | AES-256-GCM 密文‖tag(16)
 *   key = PBKDF2-SHA256(UTF-8 口令, salt, iters, 32 字节)
 *   AAD = 无（v2 没有头部认证；v3 才有）
 *
 * v3（平台锚定档：anchor=1 platform / anchor=2 both）**故意不支持**：
 * 它的密钥材料来自设备认证器的 PRF 输出（绑定在某个 rpId 下），任何第三方都无法伪造那把钥匙。
 * 这正是我们说的「platform 档不可导出」的另一面 —— 想要可离线迁移，就选口令档或双因子档。
 * 这一段不是限制，是那份保证成立的原因。
 *
 * 用法：
 *   node restore.mjs backup.safe            # 打印摘要（条目数 / 每条的 rpId / origin / 指纹）
 *   node restore.mjs backup.safe --json     # 输出完整明文 JSON（含密钥种子，注意终端历史）
 *   node restore.mjs backup.safe --verify   # 只认证容器（GCM tag）并核对 manifest，不输出内容
 *   echo "$PASS" | node restore.mjs backup.safe --passphrase-stdin
 *
 * 口令读取的诚实口径：交互模式下 `node:readline` **会回显**（它没有掩码能力），请用
 * `--passphrase-stdin` 管道输入；即便那样，口令若来自环境变量，`ps eww` / `/proc/<pid>/environ` 仍可见。
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const MAGIC = 'SAFE';
const VER_PASSPHRASE = 2;
const VER_ANCHORED = 3;
const SALT_LEN = 16;
const IV_LEN = 12;
const TAG_LEN = 16;
const HEADER_LEN = 4 + 1 + 4 + SALT_LEN + IV_LEN; // 37
const MIN_ITERS = 600000;
const MAX_ITERS = 2000000;

const fail = (code, msg) => Object.assign(new Error(msg), { code });

/** 打开口令档容器，返回明文 UTF-8 字符串。任何不合规都抛错（不猜、不降级）。 */
export function openBackup(bytes, passphrase) {
  if (!(bytes instanceof Uint8Array)) throw fail('CKXK_BACKUP_TRUNCATED', 'not a byte string');
  if (bytes.length < HEADER_LEN + TAG_LEN) throw fail('CKXK_BACKUP_TRUNCATED', 'shorter than header + tag');
  const magic = Buffer.from(bytes.subarray(0, 4)).toString('latin1');
  if (magic !== MAGIC) throw fail('CKXK_BACKUP_VERSION', 'not a SAFE container');
  const ver = bytes[4];
  if (ver === VER_ANCHORED) {
    throw fail(
      'CKXK_BACKUP_PLATFORM_TIER',
      'this is a platform-anchored container (v3): its key comes from a device authenticator under a specific rpId, '
      + 'so it cannot be opened by any third party — by design. Export a passphrase-tier or both-tier backup instead.',
    );
  }
  if (ver !== VER_PASSPHRASE) throw fail('CKXK_BACKUP_VERSION', `unsupported container version ${ver}`);

  const iters = Buffer.from(bytes.subarray(5, 9)).readUInt32LE(0);
  /* 拒绝弱 KDF：一个被改小的 iters 就是一次降级攻击，宁可不打开也不静默接受 */
  if (iters < MIN_ITERS || iters > MAX_ITERS) throw fail('CKXK_BACKUP_WEAK_KDF', `iters=${iters} outside ${MIN_ITERS}–${MAX_ITERS}`);
  if (typeof passphrase !== 'string' || passphrase.length < 8) throw fail('CKXK_BACKUP_WEAK_KDF', 'passphrase too short');

  const salt = bytes.subarray(9, 9 + SALT_LEN);
  const iv = bytes.subarray(9 + SALT_LEN, HEADER_LEN);
  const ct = bytes.subarray(HEADER_LEN);

  const key = crypto.pbkdf2Sync(Buffer.from(passphrase, 'utf8'), Buffer.from(salt), iters, 32, 'sha256');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(iv));
  /* GCM 的 tag 是密文的最后 16 字节（WebCrypto 与我们这里的约定一致） */
  decipher.setAuthTag(Buffer.from(ct.subarray(ct.length - TAG_LEN)));
  const plain = Buffer.concat([decipher.update(Buffer.from(ct.subarray(0, ct.length - TAG_LEN))), decipher.final()]);
  return plain.toString('utf8');
}

/**
 * 校验明文里的 manifest（条目数与 sha384），返回解析后的对象。
 *
 * **诚实边界**：`manifest.sha384` 不是 MAC —— 它和明文放在一起，任何拿到明文的人都能重算。
 * 它只能证明「条目没有被截断/重排」，防篡改完全靠 GCM tag（而 tag 需要口令）。
 * 别把它说成「签名」或「防篡改」：那种说法会在口令泄漏时给出错误的安全感。
 */
export function verifyVault(plainText) {
  const doc = JSON.parse(plainText);
  if (!doc || doc.ckxk !== '1') throw fail('CKXK_BACKUP_INTEGRITY', 'not a vault (ckxk != "1")');
  const items = Array.isArray(doc.items) ? doc.items : [];
  const totps = Array.isArray(doc.totps) ? doc.totps : [];
  const mf = doc.manifest || {};
  const sha384 = (t) => crypto.createHash('sha384').update(t, 'utf8').digest('base64url');
  if (mf.count !== items.length) throw fail('CKXK_BACKUP_INTEGRITY', 'manifest.count mismatch');
  if (sha384(JSON.stringify(items)) !== mf.sha384) throw fail('CKXK_BACKUP_INTEGRITY', 'manifest.sha384 mismatch');
  if (mf.totpSha384 !== undefined && sha384(JSON.stringify(totps)) !== mf.totpSha384) {
    throw fail('CKXK_BACKUP_INTEGRITY', 'manifest.totpSha384 mismatch');
  }
  return { doc, items, totps };
}

/* ------------------------------------------------------------------ CLI */

/**
 * 从 stdin 读一行口令。
 *
 * **诚实说明**：`node:readline` 没有掩码输入能力，这里的输入**会回显**到终端。
 * 所以：
 *   - 推荐 `--passphrase-stdin`：`printf '%s' "$PASS" | node restore.mjs backup.safe --passphrase-stdin`
 *     （一次读到底、不回显、不进 shell 历史 —— 但 `$PASS` 若来自环境变量，`ps eww` / `/proc/<pid>/environ` 仍可见）；
 *   - 交互模式只适合「屏幕上没有旁人、也没有录屏」的场合，别把它当安全输入。
 */
const readStdinLine = async () => {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString('utf8').replace(/\r?\n$/, '');
};

/** 主模块判定：按真实路径比较，而不是 `endsWith('restore.mjs')`（改名/被同名文件 import 时不误跑）。 */
const isMain = (() => {
  try {
    return Boolean(process.argv[1]) && fileURLToPath(import.meta.url) === path.resolve(process.argv[1]);
  } catch { return false; }
})();
if (isMain) {
  const file = process.argv[2];
  if (!file) {
    console.error('usage: node restore.mjs <backup.safe> [--json|--verify] [--passphrase-stdin]');
    process.exit(2);
  }
  const bytes = new Uint8Array(fs.readFileSync(path.resolve(file)));
  const mode = process.argv.includes('--json') ? 'json' : process.argv.includes('--verify') ? 'verify' : 'summary';
  const useStdin = process.argv.includes('--passphrase-stdin');
  const pass = process.env.CKXK_BACKUP_PASSPHRASE
    ?? (await (async () => {
      if (useStdin) return readStdinLine();
      if (!process.stdin.isTTY) return readStdinLine();
      process.stderr.write('Unlock passphrase (echoed — use --passphrase-stdin to avoid it): ');
      return readStdinLine();
    })());
  try {
    const plain = openBackup(bytes, pass);
    const { items, totps } = verifyVault(plain);
    if (mode === 'json') { process.stdout.write(plain); process.exit(0); }
    if (mode === 'verify') { console.log(`OK  ${items.length} item(s), ${totps.length} TOTP entr(ies), container authenticated; manifest consistent`); process.exit(0); }
    console.log(`container   SAFE v2 (passphrase tier), ${bytes.length} bytes`);
    console.log(`items       ${items.length}`);
    console.log(`TOTP        ${totps.length}`);
    for (const it of items) {
      const fp = typeof it.fp === 'string' ? it.fp.slice(0, 8) : '????????';
      console.log(`  · ${it.rpId || '?'}  ${it.origin || '?'}  fp=${fp}…  generation=${it.generation ?? '?'}`);
    }
    console.log('\ncontainer authenticated (GCM tag) and manifest consistent. Use --json to export every secret (handle the output like a password).');
  } catch (e) {
    console.error(`FAILED  ${e.code || ''} ${e.message}`);
    process.exit(1);
  }
}
