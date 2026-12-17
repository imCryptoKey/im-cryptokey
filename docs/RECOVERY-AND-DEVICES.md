# Recovery and devices

Two questions every operator asks before turning passwords off:

1. **"The user lost the key. What now?"** — recovery codes, §1.
2. **"The user has a phone and a laptop. Do they fight?"** — member list, §2.

Then §3 gives the five sequences (enroll → login → replace → revoke → recover) as they appear on the wire.
Field names here are the ones you will see in the payload JSON; nothing is invented.

Related: [`docs/AUTH-MODES.md`](AUTH-MODES.md) (states and transitions when both key and TOTP are live),
[`SECURITY-FACTS.md`](SECURITY-FACTS.md) rows 7–8 (how to verify the claims in this page).

> **Scope:** this page covers **server-side account recovery**. The im-CryptoKey app's **local vault** is a
> separate layer: it has no password-recovery channel, its protection tiers are `passphrase`, `platform`,
> `both`, and `device` (only the first three can export an encrypted backup; `device` cannot), and a user
> who loses every unlock factor without a backup must clear the local vault and register a new key. See
> [`docs/ckx/CKX-K-平台锚定.md`](https://cryptokey.im/ckx/key/platform-anchoring.md) and the `/key` in-app
> safety guide for the full state-by-state wording.

## 1. Recovery codes

**Model.** At enrollment the account receives **10** recovery codes, each a high-entropy string shown to the
user exactly once. The server keeps **only `SHA-256` digests** — no plaintext, no reversible form.

| Property | Behaviour |
| --- | --- |
| Count | `RECOVERY_COUNT = 10` per account |
| Storage | `hashes[]` only (`SHA-256`), plus `createdAt`, `updatedAt`, `usedCount`, `acknowledgedAt` |
| One-time | Consumption is an **atomic remove-if-present** of that digest from `hashes[]`. Two simultaneous submissions of the same code: exactly one wins, the other gets the generic refusal |
| Comparison | Constant-time compare, and the loop **scans every entry** before answering, so response timing does not reveal the code's position |
| Refusal | Every miss — unknown nickname, wrong code, already used, wrong account mode — returns the **same** body (`not_allowed`, `403`). Recovery is not an account-existence oracle |
| Rate limit | Per IP and per nickname, 10 attempts/hour each, before any store read |
| `rotate` | Issues a **fresh set of 10** and invalidates the previous set immediately. This is the only answer to "I never wrote them down" |
| `ack` | Records `acknowledgedAt`: the user has confirmed they stored the codes. Use it to nag only the people who actually skipped the step |
| Scope | Existing key-only accounts (`auth_mode: 'keyer'`), including accounts created before v1.13.0; new registrations are TOTP-only and never create key-only accounts. TOTP accounts must **not** have two competing recovery authorities — they use the account-recovery path instead |

**Design rule worth copying:** a recovery code is not a password and not a second factor. It is a bearer
token that authorises *adding a new key*. It never authorises reading anything, and it is spent on first use.

**What a code does, in order** (`begin` → `complete`):

1. `begin {nickname, code}` — rate limit → look up the account → constant-time scan → **atomically remove**
   that digest → mint an enrollment payload bound to that account.
2. `complete {sid, credId, pub, sig}` — verify the challenge signature with the **new** public key →
   activate the new credential → **revoke the old credential immediately** → mint a session (auto-login).

Both steps are needed: a code that was used but never completed leaves the account unchanged (the code is
gone — that is the price of atomic consumption), and a completed `begin` cannot be replayed because the
challenge is claimed once (`sid`).

## 2. Devices

**Model.** The account holds a **member list**. Each member is one credential: `credId`, public key,
`generation`, `addedAt`, `lastUsedAt`, `label` if the user named it. Every request is authorised by
membership, never by "the single active credential pointer" alone.

| Property | Behaviour |
| --- | --- |
| Cap | `maxKeys: 10` per account. The 11th enrollment is refused with `CKXK_TOO_MANY_CREDS` (`409`) — and that error is safe to show, it is not an existence oracle |
| Add | A second device enrolls a *new* `credId` with its own `generation: 1`. Adding never kills the first device |
| Replace | An exchange intent: `replaces: '<old credId>'` revokes exactly that one and activates the new one. Never implicit |
| Revoke one | Scoped to one `credId`; the account pointer is cleared **only if** it still points at the revoked key (otherwise a concurrent rotation gets wiped) |
| Revoke another device | Requires a session **plus** a 6-digit code from the authenticator app. A stolen session alone must not be able to kick devices. Accounts with no TOTP seed get `CKXK_NO_TOTP` and use recovery codes instead |
| Generation fencing | Replace and revoke bump the account generation, so any challenge minted before the change fails with `CKXK_STALE_GENERATION` — an old key cannot complete an in-flight login |
| Visibility | `list` returns `{keys[], activeCount, maxKeys}` with `addedAt` / `lastUsedAt` per key. Enough for "is that me?" without storing long-lived IP addresses |
| Self-healing | If a credential record is missing or revoked, `list` prunes it from the member list (best effort, never fails the read) |

**Why not a single "active credential"?** Because users add a laptop after a phone. A single pointer makes
the second enrollment silently break the first, which is the most common real-world complaint we hit before
v1.6.69. Membership + per-key revoke + generation fencing costs about 40 lines and removes that class of bug.

## 3. Sequences

Notation: `C` = client (im-CryptoKey app), `RP` = your server. All payloads are JSON with base64url fields;
timings are the defaults we ship.

### 3.1 Enroll (first key, or add a device)

```
C  ── POST /ckxk/payload {action:'enroll'} ─────────────▶ RP   (session required)
                                                          mint: sid(32B), nonce(32B), generation
                                                          sign CKXKE1 envelope over origin+challenge+sid
   ◀──────────── payload {rpId, origin, sid, challenge, envSig, algs}
C  verify envelope → verify origin == own location.origin
C  generate keypair, credId(16B); request platform UV (or passphrase)
C  sign M(kind=enroll, rpId, origin, credId, challenge=nonce, generation)
C  ── POST /ckxk/enroll {sid, credId, pub, sig, replaces?} ▶ RP
                                                          verify sig against submitted pub
                                                          add member (cap 10), set generation
                                                          if replaces: revoke that credId, bump account gen
   ◀──────────── {ok, credId, generation, activeCount}
```

First key = no `replaces`. New device = no `replaces` either (both keys stay alive). Exchange = `replaces`.

### 3.2 Login

```
C  ── POST /ckxk/payload {action:'login', nickname, credId?} ▶ RP   (NO session — by design)
                                                          per-nickname rate limit → account → member?
                                                          not a member / not active / locked → same generic 403
                                                          mint sid + challenge, precompute M, store record
                                                          (maxAgeSec = 600, TTL = 600)
   ◀──────────── payload {sid, challenge, envSig, expiresInSec}
C  sign M(kind=login, ... generation = that key's generation)
C  ── POST /ckxk/login {sid, credId, sig} ──────────────────▶ RP
                                                          rate limit → isLocked → claim+delete sid
                                                          purpose/credId → cred state → cred generation
                                                          → verify sig → re-read state → account generation
                                                          → mint session
   ◀──────────── {ok, session…}  |  401 CXKX_ASSERTION_INVALID
```

Failure modes you will actually see: `CKXK_INVALID_CHALLENGE` (already redeemed or expired),
`CKXK_STALE_GENERATION` (key replaced after the payload was minted), `CKXK_CRED_REVOKED` (key unlinked),
`CKXK_RATE_LIMITED` (lockout: 5 failures / 15 min, per credential).

### 3.3 Replace a key (rotation)

```
C  ── POST /ckxk/payload {action:'enroll'} ────────────────▶ RP   generation = old key's generation + 1
C  ── POST /ckxk/enroll {sid, credId(new), pub, sig, replaces:'<old credId>'} ▶ RP
                                                          activate new, revoke old (status='revoked')
                                                          account generation += 1
                                                          in-flight challenges signed by the old key → stale
```

Rule: the payload's `generation` must be **the credential's** generation `+ 1`. Mixing account-level and
credential-level generations is the #1 rotation bug — see `docs/PITFALLS.md` row 10.

### 3.4 Revoke one device

```
C  ── POST /ckxk/payload {action:'revoke'} ────────────────▶ RP   (session required)
   ◀──────────── payload {sid, challenge, envSig, generation}
C  sign M(kind=revoke, …)
C  ── POST /ckxk/revoke {sid, credId, sig, confirmCode?} ──▶ RP
                                                          target == own key? no confirmCode needed
                                                          target == another device? 6-digit TOTP code required
                                                          settle, then read back and confirm the write
   ◀──────────── {ok, activeCount}
```

Revoking the *last* key on an account leaves it keyless. Decide this in your product: we refuse to hide the
consequence, and the UI must say "you will need a recovery code" before it happens.

### 3.5 Recover (lost all keys)

```
C  ── POST /ckxk/recover {action:'begin', nickname, code} ──▶ RP
                                                          rate limit (IP + nickname)
                                                          account must be auth_mode='keyer'
                                                          constant-time scan, atomic removal of the digest
   ◀──────────── {ok, action:'enroll', payload…}   |  403 not_allowed
C  generate new keypair, sign the enrollment challenge
C  ── POST /ckxk/recover {action:'complete', sid, credId, pub, sig} ▶ RP
                                                          verify sig → activate new key
                                                          revoke the old key immediately
                                                          mint session (auto-login)
   ◀──────────── {ok, session…, recoveryRemaining}
```

Housekeeping endpoints on the same handler: `{action:'rotate-recovery'}` (fresh set of 10, old set dead) and
`{action:'ack-recovery'}` (user confirmed they stored them). Call `rotate` whenever the remaining count is
low; call `ack` once, then stop nagging.

## 4. Operator checklist

- [ ] Show the 10 codes once, force a copy/download, and set `acknowledgedAt` when the user confirms.
- [ ] Warn at `recoveryRemaining <= 3` and offer `rotate`.
- [ ] Keep a second sign-in method alive during the first weeks (see `docs/AUTH-MODES.md`).
- [ ] Make "unlink this device" visible, and require a code when the target is not the current device.
- [ ] Log revocations and recoveries into your audit trail — they are the two events support will ask about.
- [ ] Never allow "delete account" or "change email" from a session that was created less than a minute ago.
