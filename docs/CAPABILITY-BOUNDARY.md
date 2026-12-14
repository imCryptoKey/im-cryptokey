# Capability boundary & integration cost (v1.6.92)

> One page for the integrating engineer: **what we can do, what we cannot do, how much code you write, and how you verify it yourself.**
> No third-party product comparisons here — if you need a side-by-side, build it from the claim table in `SECURITY-FACTS.md`.
> Every number is reproducible. If a command here disagrees with production, production wins — and please tell us.

---

## 0. One sentence

im-CryptoKey is a login key that is **portable, recoverable, optionally non-exportable, self-hostable, and auditable**.
It is **not** a replacement for a browser-native credential; the two solve different problems. We recommend **coexistence**, with the integration cost pushed to **under one day** (§4).

---

## 1. Capability matrix (v1.6.92, all shipped)

| Capability | Status | How / evidence |
|---|---|---|
| Signature binds the site origin | ✅ default | `M = "CKXK1"‖0x00‖ver‖kind‖f(rpId)‖f(origin)‖f(credId)‖f(challenge)‖u64BE(gen)`; a single changed character fails verification |
| Payload provenance (RP private-key signature) | ✅ default | enroll / login / revoke payloads all require `envSig`; the keyer verifies it **before rendering** (`app.js` `beginEnroll`/`beginLogin`/`beginRevoke`) |
| Per-signature user presence (UV) | ✅ on by default | platform assertion `authData[32]&0x04` + rpIdHash + credId; falls back to the unlock passphrase; "click only" is off by default and requires a second confirmation |
| One-shot challenge + generation fence | ✅ | atomic claim (read+delete), `RP_CHAL_TTL_SEC=600` paired with `MAX_AGE`, 5 attempts / 15 min lock, byte-identical enumeration guard |
| Portable (new machine / new browser) | ✅ | encrypted backup (passphrase-anchored); export → import |
| Recoverable (lost device) | ✅ | 10 one-time recovery codes (SHA-256 only) + two-step atomic recovery + per-key revocation |
| **Non-exportable (platform-anchored)** | ✅ **new in v1.6.92** | `DEK = HKDF-SHA256(PRF(platform secure enclave), salt, 'ckxk-anchor-v1')`: a stolen vault file yields no plaintext |
| Two-factor anchoring | ✅ new in v1.6.92 | `DEK = HKDF(PRF ‖ PBKDF2(passphrase))`: lose the platform, keep the passphrase |
| Self-hostable keyer | ✅ | single-file `ckxk-keyer.html` (runs from `file://`) + `packages/ckxk` reference + `docs/BUILD-A-CLIENT.md` |
| Auditable | ✅ | 5 handlers / 8 routes / 1–2 tables, all in your repo and your database |
| Hardware anchoring (USBKey) | ✅ product form | non-exportable + removal invalidates + strict matching |
| **Browser-enforced origin** | ❌ structurally impossible | see §3.1 |
| **Server-verifiable presence proof** | ❌ structurally impossible | see §3.2 |

---

## 2. Three anchoring tiers (new in v1.6.92)

One container, three protection modes, migratable at any time (migration = unlock → re-seal; a failed migration keeps the original bytes):

| Tier | Header field | KEK source | Use |
|---|---|---|---|
| Passphrase | no `anchor` | `PBKDF2-SHA256(passphrase, salt, 600k–2M)` | default; **portable** (any backup opens anywhere) |
| Platform | `anchor:'platform'` | `HKDF-SHA256(PRF(prfSalt), salt, 'ckxk-anchor-v1')` | **non-exportable** (platform secure enclave); losing the device means losing the vault without a backup |
| Two-factor | `anchor:'both'` | `HKDF-SHA256(PRF(prfSalt) ‖ PBKDF2(passphrase), salt, 'ckxk-anchor-both-v1')` | balance: both required |

**Fixed vectors (independently recomputable)**: `salt = 00..0f`, `prf = 00..1f`, passphrase `correct horse battery staple`, `iters = 600000`

| Tier | DEK (hex) |
|---|---|
| Passphrase | `ef177144eec9420cbc1093d2a8b344a92bc506d0d4ec9c028dd19f8324d8c1e6` |
| Platform | `877cf44227efc1cd94013d6c09b89eeb882c5a113f74e4c46e9b033393d6859e` |
| Two-factor | `9e8f797121ff1f965408627c008423e3d44c310876a5b6329b43e0657aa259cf` |

(Changing `info` to `ckxk-anchor-v2` yields a different DEK — that is the verifiable form of "the derivation is bound to its purpose"; it is asserted in the unit tests.)

**Honest boundary of platform anchoring**: it protects against a stolen vault file / offline brute force. It does **not** protect against the DEK living in page memory while unlocked, nor against a user being tricked into approving a fingerprint prompt. No pure-web design can.

---

## 3. Structural boundaries (written down so you do not have to discover them)

### 3.1 Who enforces the origin

- **Browser-native credentials**: RP ID validation is performed by the browser; a phishing page cannot start a ceremony for your domain.
- **Us**: the origin is inside the signed bytes, and the payload must be signed by your RP private key (`envSig`) — an attacker **cannot forge** a payload with the correct origin (that needs your RP private key, which lives in your Pages secret store).
  The only remaining attack is **relaying a genuine payload**: the user scans the real code and hands back the assertion. In that case the user sees the **real origin** (large domain text + stable colour fingerprint + a system prompt for every signature), so the defence is "check the domain + check the fingerprint".
- **Conclusion**: we do not claim browser enforcement. What we do claim is "forged payloads are impossible + relaying requires the user's active cooperation + every signature has a presence gate". That is stronger than a 6-digit code (domain, fingerprint, one-shot challenge) and weaker than browser enforcement — that is a positioning statement, not marketing.

### 3.2 Can presence be verified by the server

- The signature on a UV assertion can only be verified by the platform authenticator (the public key lives in the device keychain). The **server does not have it**.
- We provide "client-side gate + one-shot binding + audit record". We do **not** provide "server-verifiable presence".
- Any "generic client + server challenge" design cannot have this. We write it down instead of faking it with a step-up counter.

### 3.3 Availability and dependencies

- The keyer is **fully self-hostable** (single-file HTML that runs from `file://`; or `packages/ckxk` bundled into your own client). You depend on the **protocol**, not on the `cryptokey.im` runtime; there is no availability dependency on our domain.
- Your RP-side SLA is your own (the code is in your repo, the tables are in your database).
- If you use our hosted public-key discovery endpoint (`GET /api/keylogin/rp`), that is only "fetch a public key"; you can also pin the public key in your config.

---

## 4. Integration cost (coexistence, < 1 day)

| Form | Change surface | Days |
|---|---|---|
| **A. Second key** (primary login untouched) | 3 API forwards + 1 "Sign in with im-CryptoKey" button + 1 `credential` table; reuse `sample/ckxk-rp-min` | **0.5** |
| **B. Device-recovery channel** | same as A plus a "bind a second key" entry (admin or self-service) | **0.5** |
| **C. Encrypt private items** (CKX free tier, login untouched) | one `packages/ckx` call on the client + export | **same day** |

**Not included** (that is your existing debt; any migration pays it): deleting your current auth code, rewriting your tests, changing your copy, migrating your tables.

Minimal runnable sample (zero dependencies, Node ≥ 20): `sample/ckxk-rp-min.zip` (unzip and run),
or the coexistence sample at `sample/ckxk-coexist/` (19 assertions, `node test.mjs`).

**Coexistence does not touch your primary login**: two independent paths, each issuing its own challenge, verifying its own assertion, and issuing its own session. If one breaks, the other keeps working.

---

## 5. Verify us (3 minutes + 90 seconds)

```bash
# 1. Protocol byte layer: 22 assertions (7 positive + 14 negative + 1 coverage)
BASE=https://cryptokey.im/ckx/key
mkdir ckxk-verify && cd ckxk-verify
curl -sO $BASE/tools/verify-ckx-vectors.mjs
curl -sO $BASE/sdk/ckxk.esm.js
curl -sO $BASE/vectors/ckxk-v1-negative.json
curl -sO $BASE/vectors/ckxk-v1.json
node verify-ckx-vectors.mjs          # expect: 22 passed

# 2. Coexistence contract: 19 assertions (challenge / one-shot / replay / wrong sig / bind / add-device)
cd sample/ckxk-coexist && node test.mjs
```

Our own gates (every release, any red and we do not ship):
`/key` real-browser **86** · anchoring unit **62** · single-file keyer **128** · local RP end-to-end **61** ·
groups **28** · recovery drill **36** · 13/14 locale key sets identical.

---

## 6. How we suggest you use it (from your V1 position)

1. **Do not touch your primary login.** V1's bottleneck is not the auth method; replacing it only buys 18–24 days of work with zero user-visible change.
2. **Coexist** (form A or B, 0.5–1 day): you immediately gain a "new machine / lost device" lifeline; if the primary login breaks, it is still there. That is an availability gain, not a security bet.
3. **Encrypt private items** (form C, same day): zero hosting, login untouched, and the free tier starts producing value.
4. **When you actually need "cross-platform portable + recoverable + no platform account"**, consider promoting im-CryptoKey to primary — that is when the platform anchoring in §2 (non-exportable) earns its keep in a security review.

---

## 7. Related

- Claims → mechanisms → code locations → how to verify: `SECURITY-FACTS.md`
- Machine-readable ledger: `../security-facts.json`
- Coexistence sample: `../sample/ckxk-coexist/`
- Three-tier anchoring details: `https://cryptokey.im/ckx/key/platform-anchoring.md`
- Integration guide: `zh/rp.md` · pitfalls: `zh/pitfalls.md`

*Every command and number here is reproducible. If any of them disagrees with production, production is right — and please tell us.*
