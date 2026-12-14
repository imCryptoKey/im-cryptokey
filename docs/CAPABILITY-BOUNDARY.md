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
| **Server-verifiable presence proof** | ✅ **new in v1.6.93** | the platform authenticator's public key is registered at pairing time (`uvPub`); every login carries an assertion over *this* challenge, and the RP verifies UV bit + rpIdHash + challenge + origin + signature **server-side**. See `PRESENCE-PROOF.md` |
| **Browser-enforced origin** | ❌ structurally impossible | see §3.1 |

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

### 3.2 Can presence be verified by the server (yes, since v1.6.93)

**Our earlier statement here was wrong.** We used to write "the signature on a UV assertion can only be verified by the
platform authenticator; the server does not have that public key". In fact the public key is inside the
`attestationObject` the authenticator returns at registration — **register it with the RP and the server has it**.

How it works now (`src/uvproof.js`, zero dependencies, runs in browsers / Node / Workers):

1. **At pairing**: the keyer parses `attestationObject` → `credentialPublicKey` (COSE) → sends `uvPub` / `uvAlg`;
   the RP stores it on the credential record (ES256 or Ed25519).
2. **At every login**: the keyer asks the platform authenticator for one assertion over **this challenge** and returns
   `uvProof = {authData, clientDataJSON, signature}`.
3. **Server-side**, five checks, all mandatory:
   `authData[0..32]==SHA-256(rpId)`, `authData[32]&0x04`, `clientDataJSON.challenge==thisChallenge`,
   `clientDataJSON.origin==allowedOrigin`, and the signature over `authData ‖ SHA-256(clientDataJSON)`
   verified with the **public key registered at pairing**.
4. **No silent downgrade**: a credential with a registered platform key must carry the proof; if it cannot, the login is
   refused (`CKXK_UV_REQUIRED`, detailed reason only in logs).

**What is still impossible (honest boundary)**: proving "the person in front of the screen is a human body".
No platform proves that either — they also verify the UV bit the authenticator reports. Do not market this as a
stronger-than-everyone presence proof; it upgrades "client self-report" to "server-verifiable".

**Why it is not inside the signed bytes `M`**: `uvProof` is bound to this one-shot challenge and is checked in the same
step that consumes the challenge, so it cannot be replayed across challenges and cannot be swapped to another key (the
public key was registered at pairing). No change to `M`'s byte layout is needed, so frozen vectors and shipped clients
stay valid.

### 3.2b Where presence proof can run (the rpId constraint)

One browser rule decides this, so we state it instead of leaving it to be discovered during integration:

> Authenticators bind each assertion to `SHA-256(rpId)`, and browsers refuse to create or use a credential whose `rpId`
> is not the current page's host or a registrable-domain suffix of it.

Consequence: a keyer served from `cryptokey.im` can produce assertions **for `cryptokey.im` only**. If your RP is at
`app.example.com`, those assertions will not validate at your server — correctly. No protocol change removes this.

What this requires is narrower than "self-host everything": **one platform-authenticator operation must occur under your
domain.** Login key, encrypted backup, recovery codes and migration are unaffected and keep working wherever the keyer is
served from.

| Shape | Who serves the UV step | Strong mode | Supply-chain single point |
|---|---|---|---|
| Self-host the keyer (single HTML file, `file://` works) | you | yes | none — you pin the hash |
| Hosted keyer + a bridge page in your domain | you (one page) | yes | login-key half only |
| `<rp>.cryptokey.im` subdomain | us | yes | yes — not recommended |

Runnable reference: `sample/ckxk-uv-bridge/` (also `ckxk-uv-bridge.zip` on the site). `node server.mjs` starts a real RP
with `rpId = localhost` — deliberately not us — and `node test.mjs` runs 34 assertions with no browser, including replay
refusal, key-substitution refusal, `UV=0` refusal, and the server log fields (`rpId`, `rpIdHashInAuthData`,
`expectedRpIdHash`) an external reviewer asks for.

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

## 6. Three paths, and "when should we be your primary login"

One thing first: **coexistence is the lowest-friction starting point, not the ceiling of this product.**
We have no reason to ask anyone to abandon a login that is already shipped and in use — that is someone else's
existing estate, not our battlefield. The three paths below each stand on their own; pick by your current bottleneck,
you do not have to decide the destination today.

### 6.1 Path A · Second key (0.5 days)

Primary login untouched; add a parallel path beside it. The gain is **a way back in after a new machine or a lost
device** — and it stays up when the primary login is down. That is an availability gain, not a security bet, and it
is the **minimum** bar for any identity scheme, not a ceiling.

### 6.2 Path B · Cover the users who currently cannot sign in (0.5 days, same code as A)

Platform authenticators have a coverage gap: desktop environments without one, old devices, non-mainstream systems —
those users **cannot get in at all** under the primary login. If their feedback contains "can't sign in", "lost it when
I changed computers", or "my phone is gone", that is not a security requirement, it is a **user-coverage gap**. The same
endpoints from Path A close it: issue one pairing, and those users have a path that does not depend on a platform account.

### 6.3 Path C · Encrypt private items (same day, login untouched)

One `packages/ckx` call plus export on the client. Zero hosting, no login change, and the free tier starts producing value.

### 6.4 When to consider promoting im-CryptoKey to primary

Not "when you trust us" — when you need **all four** of the following (any one missing and it is not worth it):

| Condition | Why only this design satisfies all of them |
|---|---|
| Users need **cross-platform portability** (new machine, new OS, new browser) | Backup container + recovery codes; platform-bound designs break at the platform boundary |
| Users need **recoverability** (a lost device must not be a dead end) | 10 one-time recovery codes + two-step atomic recovery + per-key revocation |
| Users **will not accept an identity root held by a platform account** (a compromised phone-vendor/cloud account must not mean total loss) | Keys on the device, public keys in your own database; the platform account is not the root |
| A security review requires **non-exportability** | `platform` tier in §2: DEK from the platform secure enclave's PRF; a stolen vault file yields no plaintext |

**One distinction that must be stated clearly about the fourth condition**: the `platform` tier borrows the platform
authenticator's **PRF hardware capability** — it uses the secure enclave as a key vault. It does **not** hand the identity
root to a platform account system. These are routinely conflated, but the outcomes are opposite:

- Identity root synced by a platform account: change platform → you cannot get in; platform account compromised → total
  loss; platform will not let you export → you cannot leave.
- Identity root that merely borrows PRF hardware: change platform → restore from a passphrase-anchored backup; platform
  account compromised → irrelevant to login (public keys live in your database); platform will not let you export →
  you already have a passphrase-anchored backup.

So "non-exportable" is an **optional upgrade**, not "must be built on a platform account". The three tiers migrate at any
time: portability → passphrase tier, hardware binding → platform tier, both → `both` tier.
**Treating "replace the platform login ⇒ you must depend on the platform" makes an option into a foundation.**

### 6.5 Three things we say up front

1. **We cannot enforce the origin in the browser** (structural). What we do: forged payloads are impossible (RP private-key
   signature) + relaying requires the user's active cooperation (real origin in large text + colour fingerprint + a presence
   gate on every signature). Any "generic client + server challenge" design cannot get browser-level enforcement; we write
   that down instead of routing around it.
2. **Server-verifiable presence was a real gap, and we closed it in v1.6.93.** The old sentence ("the server cannot have
   that public key") was wrong: the key is in the attestation the authenticator returns, so we register it at pairing and
   verify every login's assertion server-side. What remains impossible is proving "a human body is in front of the screen" —
   no platform proves that either.
3. **We do not do brand comparisons**, and we do not prove ourselves by disparaging others. Every claim above can be
   re-run with the commands in `SECURITY-FACTS.md`.

---

## 7. Related

- Claims → mechanisms → code locations → how to verify: `SECURITY-FACTS.md`
- Machine-readable ledger: `../security-facts.json`
- Coexistence sample: `../sample/ckxk-coexist/`
- Three-tier anchoring details: `https://cryptokey.im/ckx/key/platform-anchoring.md`
- Integration guide: `zh/rp.md` · pitfalls: `zh/pitfalls.md`

*Every command and number here is reproducible. If any of them disagrees with production, production is right — and please tell us.*
