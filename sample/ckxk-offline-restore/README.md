# Offline restore — open an encrypted backup without any of our code

This directory exists to answer one question with a program instead of a promise:

> If we disappear tomorrow, can you still read the backup you made today?

`restore.mjs` opens a `SAFE` v2 (passphrase-tier) backup using **only `node:crypto`** — no SDK, no import from this
repository, no network call. It is 150 lines because the format is small enough to be 150 lines.

```
node examples/ckxk-offline-restore/test.mjs     # 23 assertions, offline, no dependencies
```

| Assertion group | What it proves |
| --- | --- |
| interop | `fixture-v2.json` was sealed by the **product** code (`the implementation`), and this third-party reader returns the identical plaintext and a verified `manifest.sha384` |
| refusals | wrong passphrase, one flipped ciphertext bit, one flipped tag bit, `iters` pushed below the floor, a claimed platform tier, a truncated file — each one fails with a named code, never silently |
| independence | `restore.mjs` imports only `node:` built-ins, references no repository file, performs no network call (asserted from its own source) |

## The container

```
SAFE (4) │ version = 2 (1) │ iters (u32 LE) │ salt (16) │ iv (12) │ AES-256-GCM ciphertext ‖ tag (16)
key = PBKDF2-SHA256(UTF-8 passphrase, salt, iters, 32 bytes)      600000 ≤ iters ≤ 2000000
AAD = none (v2 has no authenticated header; v3 does)
```

Plaintext is a JSON document:

```
{ ckxk: "1", generation, createdAt, updatedAt,
  items:  [{ rpId, origin, credId, pub, seed, fp, generation, createdAt, … }],
  rps:    [{ rpId, origin, pub, fp, label, pairedAt, … }],
  totps:  [{ id, label, issuer, secret, digits, period, algorithm, createdAt }],
  groups: [{ id, name }],
  manifest: { count, sha384, totpCount, totpSha384 } }
```

`manifest.sha384` is SHA-384 over `JSON.stringify(items)` (and `totpSha384` over `JSON.stringify(totps)`), base64url.
Key order inside those arrays is preserved by the serialiser, so re-stringifying a parsed document reproduces the same
bytes — that is why an outside reader can verify the manifest.

## What this deliberately cannot open

`SAFE` v3 (`anchor = 1 platform`, `anchor = 2 both`) derives the data key from a **platform-authenticator PRF output**
under a specific RP ID. No third party holds that value, and neither do we — that is the entire point of the platform
tier. This reader refuses it by name (`CKXK_BACKUP_PLATFORM_TIER`) with an explanation rather than a stack trace.

Practical consequence, stated plainly: **portability and platform anchoring are a trade-off you choose per vault.**

| Tier | Recoverable without us or your device | Recoverable if the file is stolen |
| --- | --- | --- |
| `passphrase` | yes — this reader, or any PBKDF2 + AES-GCM implementation | only by guessing the passphrase (600k–2M PBKDF2 iterations) |
| `platform` | no — needs the device's authenticator | no useful plaintext without that device |
| `both` | needs the device **and** the passphrase | needs both |

## Using it on a real backup

```
node restore.mjs my-backup.safe --verify     # integrity only: counts + manifest, no secrets printed
node restore.mjs my-backup.safe              # summary: items, origins, key fingerprints
node restore.mjs my-backup.safe --json       # full plaintext, secrets included — treat the output like a password
```

The passphrase is read from stdin unless `CKXK_BACKUP_PASSPHRASE` is set, so it does not land in shell history.
`--json` writes `seed` values (32-byte Ed25519 seeds, base64url) — that is exactly what you need to rebuild a key
somewhere else, and exactly what you must not paste into a chat window.

## Why this is here

A backup whose only reader is the vendor is not a backup; it is a hostage with a friendly name. The reader is part of
the deliverable, and it is in the same repository as the writer so both can be diffed.
