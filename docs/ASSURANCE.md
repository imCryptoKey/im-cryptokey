# Assurance level, transaction binding, and revocation bound

Three questions this page answers, each followed by a command **you** run:

1. **How do I know this particular login is strong enough?** — and can it get weaker over time without me noticing?
2. **Can a signature be bound to exactly one operation**, not just to "someone logged in"?
3. **When does a revocation actually take effect** — for a challenge that is already in flight?

All of it runs offline with Node >= 20 and no dependencies:

```
curl -O https://cryptokey.im/ckx/key/suite/ckxk-verification-suite.zip
unzip ckxk-verification-suite.zip && cd ckxk-verification-suite
node run-all.mjs          # 8 suites, see the totals printed by the runner
```

Individual suites used below are inside that bundle as `tools/ckx/<name>.mjs`.

---

## 1. Assurance level (`aal`)

### 1.1 Values

| `aal` | Meaning | Who writes it |
| --- | --- | --- |
| `0` | unlock passphrase only | the server, from **this request's** verifiable evidence |
| `1` | this signature carried a platform-authenticator user-verification assertion | the server; never self-reported by the client |
| `2` | hardware authenticator + attestation chain | **reserved, never written** — we do not claim what we have not built |

### 1.2 Authorisation reads this request, not the enrolment record

A stored `aal` label is history. Using it to authorise a later request means a user can enrol strong, switch the
per-signature verification off, and still pass a high-value gate with no presence proof — a downgrade in the **time**
dimension.

The reference implementation therefore derives the level per request:

```js
export function aalOfRequest(cred, uvVerified) {
  return cred && uvVerified ? 1 : 0;      // this request only; the stored label is never consulted
}
```

`cred.aal` survives as `aalCapability` — "what did this device enrol as" — and appears only in UI and audit output.
The audit record carries both, on success and on refusal:

```
detail.uvVerified      true | false     this request
detail.aal             0 | 1            level actually used for the decision
detail.aalCapability   0 | 1 | 2        historical enrolment
detail.mode            strong | weak
```

A refused high-value attempt records `CKXK_AAL_TOO_LOW` **with** `uvVerified: false` and `aalCapability: 1`, i.e.
"this device could have produced proof; this request did not".

### 1.3 Action matrix

| Action | Minimum `aal` | Why |
| --- | --- | --- |
| `vault.read`, `vault.write`, `session` | 0 | reading your own vault |
| `vault.export`, `backup.export` | 1 | export is exfiltration risk |
| `credential.enroll`, `credential.revoke` | 1 | moves the security boundary |
| `device.add`, `device.remove` | 1 | same |
| `delegation.issue` | 1 | grants someone else access |
| `source.disconnect` | 1 | cuts an inbound path |
| `payout` | 1 | moves money |

Short of the threshold: `403 CKXK_AAL_TOO_LOW`. There is no "continue with the passphrase tier" branch, and level 2 is
never written.

### 1.4 A relying party can force verification per challenge

Independently of the action table, an RP can pin the requirement when minting a challenge:

```js
POST /api/keylogin/rp   { action: 'login', nickname, requireUv: true, tx?: { ... } }
```

The challenge record freezes `requireUv`, and `verify` refuses:

- credential without an enrolled platform authenticator → `401 CKXK_UV_NOT_ENROLLED` (refused, not downgraded),
- credential with one but no proof this time → `401`, even when the action's own threshold is `0`,
- proof present → `200`, and the frozen requirement is still visible on the record afterwards.

Verification: `node the implementation` → 31 passed, including a forged historical `aal: 1` field
being ignored and a UV bit of 0 being refused.

---

## 2. Transaction binding

### 2.1 Folded into the challenge, not into the signed structure

The signed structure `M` is frozen: `MAGIC | ver | kind | rpId | origin | credId | challenge | generation`. Adding a
field would invalidate every published test vector, so the transaction is folded into the challenge instead:

```
txDigest  = SHA-256(canonicalTx(tx))
challenge = SHA-256(sid ‖ txDigest)        // still 32 bytes
```

Changing `amount` changes `txDigest`, changes `challenge`, invalidates the signature — with no wire-format change.

### 2.2 Canonicalisation (byte-level, refusals included)

**The specification is a generated artefact, not prose**: <https://cryptokey.im/ckx/key/canonical-tx.json>
(`schema: ckxk-canonical-tx/1`, produced from the implementation by `the implementation`).
When prose and that file disagree, the file wins and the prose is a defect.

```
serialization  JSON.stringify(object)     no whitespace, no indentation, UTF-8
key order      action, resource, amount, nonce, note      (implementation constant TX_FIELDS)
absent fields  omitted entirely (undefined / null / empty after trimming)
limits         action 64 · resource 256 · amount 64 · nonce 64 · note 200    unit = UTF-8 bytes
normalisation  trim; numbers are stringified; keys outside the list are dropped
reject         never silently cleaned: over-limit, control characters U+0000–U+001F / U+007F, missing action,
               non-object / array / boolean, value that is not string|number ⇒ canonicalTx() returns null
digest         txDigest  = SHA-256(UTF-8 bytes of canonical)
fold           challenge = SHA-256(sid ‖ txDigest)
```

Ten byte-level vectors with canonical bytes and digests are in that file, plus a worked `challenge` fold:
`node the implementation` currently asserts 85 of them and fails if either the artefact or the frozen
vectors drift away from the implementation (or if any document reverts to a separator-joined description). Diff your
implementation field by field; a mismatch can only come from field order, serialisation form, or byte limits.

Also asserted: key-order independence, boundary values accepted exactly at the limits, a transaction present only in
the challenge rejected (`CKXK_TX_MISMATCH`), and a transaction stuffed into a request whose challenge has none rejected
as well.

---

## 3. Revocation bound

| Event | Counter advanced | In-flight challenge becomes |
| --- | --- | --- |
| any successful authentication | `cred.authSeq + 1` | `409 CKXK_STALE_AUTH_SEQ` |
| revoking any device | `acct.epoch + 1` (and `generation + 1`) | `409 CKXK_STALE_EPOCH` / `CKXK_STALE_GENERATION` |

The `epoch` check is what protects the **still-active** device when a *different* device is revoked: the revoked
credential's own status check would never fire on this device.

### 3.1 Same region: zero window, proven rather than described

`node the implementation` → 9 passed:

- 200 rounds: mint an in-flight challenge, revoke another device via session + 6-digit code, the challenge must be
  rejected — 200/200.
- 20 rounds advancing **only** `epoch` (not `generation`) — `epoch` alone is sufficient.
- A counting KV stub proves `verify` reads the account record on every attempt (at least two reads), so there is no
  in-process cache: the second the record changes, the next request sees it.

### 3.2 Cross region: measured, and not claimed as a bound

Sampled against production KV over the public internet (30 samples):

| Metric | Measured |
| --- | --- |
| PUT → GET p50 / p95 / p99 | 820 ms / 1806 ms / 3841 ms |
| read immediately after write saw a stale value | 29 / 30 |
| DELETE → 404 observed after | 23.8 s (a single observation, not a promise) |
| DELETE visible within 6 s | no |

Published as `https://cryptokey.im/ckx/key/revocation-window.json` (`schema: ckxk-revocation-window/2`), regenerated
with `node the implementation --live --write`. In that file `measurements.putGetVisibility` and
`measurements.deleteVisibility` answer **two different questions** — a write becoming visible versus a delete becoming
visible — so they must not be read side by side as one "3.8 second bound". Every number there is a sample, not a
promise; the only promise is the same-region one, and it is structural rather than timing-based.

The honest reading: a read right after a write is usually served from an edge that has not seen the write yet.
Therefore we claim **zero window in the same region** and **no bound at all across regions** — no "revoked within X
seconds" claim, and no claim of linearisability.

### 3.3 The same physics governs replay records (`nonce` / `jti`)

The per-request proof (R-1) burns a `nonce` and a token `jti` by writing them to the caller's `stores`; the reference
store is Cloudflare KV. `verifyProof` keeps no in-process cache and no in-process denylist — a fresh `stores` instance
would accept the same nonce again, so deduplication is entirely the store's job (`test-nonce-window.mjs`, 200 rounds:
first use accepted, the same nonce and the same `jti` each rejected with `CKXK_DPOP_REPLAY` 200/200).

Same methodology as revocation: logic window 0 in-region (the store is read on every request), and the cross-region
window **measured and published**, not asserted (`https://cryptokey.im/ckx/key/nonce-window.json`,
`schema: ckxk-nonce-window/1`): PUT → GET p50 1143 ms / p95 3038 ms / p99 7221 ms, a stale read in 29 of 30 samples.
No upper bound is claimed across regions; an integrator who wants linearisable single-use records supplies a
single-writer store with the same interface (D1 or a Durable Object).

---

## 4. Presence proof: one more refusal worth knowing

The presence proof binds `type`, `challenge` and `origin` of `clientDataJSON`. `origin` is the origin of the document
that produced the assertion — so a page framing the genuine bridge gets a matching `origin`. Only `clientData.topOrigin`
(WebAuthn L3) exposes the parent, so:

```
topOrigin present, RP did not opt in        → 403 CKXK_UV_TOP_ORIGIN_FORBIDDEN
topOrigin present, RP opted in with a value → must match exactly, else 403 CKXK_UV_TOP_ORIGIN_MISMATCH
no topOrigin (top-level document)           → verified
```

Embedding is an explicit written decision by the RP, never a default. This closes **framing**; it does not close a
full-page mirror or reverse proxy, and browsers that omit `topOrigin` do not thereby gain a stronger guarantee.

---

## 5. What is deliberately not claimed

- No `aal 2` (no attestation chain verification).
- No claim to prove "a human body was present": it proves a platform authenticator returned a user-verification bit
  over this challenge on this device.
- No claim that revocation is a zero-window distributed-consistent operation across regions.
- No claim to stop a phishing page from relaying a genuine payload; we only guarantee the payload came from the real RP
  key, never that the user was looking at the real domain.
- While a vault is **unlocked**, its data key is in page memory, so an attacker already executing in that page does not
  need an export function. Platform anchoring (see `docs/PLATFORM-ANCHORING.md`) raises the cost of offline file theft;
  it does not immunise an unlocked tab.


---

## 6. High-value operations: cooling + two im-CryptoKey signatures (R-4 v1, third-party RP capability)

This is an **optional capability for third-party RPs** (protocol docs + SDK/reference implementation + tests). CryptoKey.im
itself does not call it and adds no site entry or workflow for it.

- **Gate**: the operator must have an **already bound, active im-CryptoKey**. There is **no TOTP, passphrase or email
  fallback**; ordinary site accounts have no email field, and v1 sends no email.
- **Eligible actions (only four)**: `payout`, `delegation.issue`, `source.disconnect`, `device.remove`. Any other action is
  refused fail-closed with `CKXK_BAD_TX`.
- **Flow**:
  1. `request` freezes `canonicalTx` and `txDigest` and returns a one-time `cancelToken` (absent from later `get`/`list`).
  2. `approve` = the **first independent signature** from the active im-CryptoKey over `challenge = SHA-256(sid ‖ txDigest)`.
  3. **Cooling period**: default **15 minutes**, configurable per RP but `coolingMs <= 0` is rejected at construction
     (there is no "skip cooling" switch).
  4. `execute` = a **second independent signature with a fresh sid/challenge** over the same `txDigest`, accepted only after
     cooling; the RP performs the real side effect only after the state reaches `executed`.
  5. `cancel` uses the creation-time `cancelToken` before execution and is refused afterwards.
- **TTL**: 24 hours (`CKXK_APPROVAL_EXPIRED`, 410).
- **States**: `requested / approved / executed / cancelled / expired` (published as the `approval` machine in
  `state-machine.json`: 5 machines, 26 transitions, 123 error codes in total).
- **Transaction binding**: a different `tx` at submit time → `CKXK_TX_MISMATCH` (400) with no state change. `txDigest` is
  base64url on the wire.
- **Errors**: `CKXK_KEYER_REQUIRED` 403, `CKXK_APPROVAL_UNKNOWN` 404, `CKXK_APPROVAL_STATE` / `CKXK_APPROVAL_COOLING` 409
  (`readyAt`, `remainingMs`), `CKXK_APPROVAL_EXPIRED` 410, `CKXK_BAD_TX` / `CKXK_TX_MISMATCH` / `CKXK_INVALID_CHALLENGE`
  400, `CKXK_ASSERTION_INVALID` 401.

**Boundary**: the reference ledger is in-memory and does not perform the side effect; the RP owns the real action and its
clock. This widens the distance between a stolen session / tricked click and an actual high-value action; it is not a claim
that the key is hardware-isolated or that XSS during an unlocked page lifetime cannot call the keyer.

Reference implementation: `examples/ckxk-rp-min/approval.mjs` (wrapping the SDK's `createApprovalLedger`) and
`approval.test.mjs` — **71 offline checks**, shipped inside `ckxk-rp-min.zip`:

```bash
node examples/ckxk-rp-min/approval.test.mjs
```
