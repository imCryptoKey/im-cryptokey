# Coexistence in under a day

> **One sentence**: leave your primary login exactly as it is; add a parallel im-CryptoKey path beside it.
> After the user binds a second key once, they gain a "new machine / lost device" lifeline.

Zero dependencies (Node ≥ 20). `node test.mjs` green means the protocol contract holds.

Runnable sample: [`sample/ckxk-coexist/`](../sample/ckxk-coexist/) (19 assertions).

---

## The 20 lines that matter

```js
// 1. Issue a challenge: the payload is signed by the RP private key (envSig makes forged payloads impossible)
async function challenge(userId) {
  const cred = activeOf(userId).at(-1);
  const sid = randomBytes(32), chal = randomBytes(32);
  const { signature: envSig } = await signEnvelope(rpKey, { kind: KIND.login, origin, challenge: chal, sid: new Uint8Array(0) });
  challenges.set(b64u(sid), { userId, credId: cred.credId, challenge: chal, createdAt: Date.now(), used: false });
  return { ckxk: 'login', v: 4, rpId, origin, algs: ['ed25519'], sid: b64u(sid), challenge: b64u(chal), envSig: b64u(envSig) };
}

// 2. Verify the assertion: claim the challenge first, then verify (a failed verify still burns it)
async function verify({ sid, credId, sig }) {
  const rec = challenges.get(String(sid));
  if (!rec || rec.used) return { ok: false, code: 'CKXK_INVALID_CHALLENGE' };
  rec.used = true;
  if (Date.now() - rec.createdAt > CHAL_TTL_MS) return { ok: false, code: 'CKXK_INVALID_CHALLENGE' };
  const cred = creds.get(rec.credId);
  const r = await verifyAssertion({ publicKeyRaw: unb64u(cred.pub), credId: unb64u(cred.credId), rpId, origin,
    challenge: rec.challenge, generation: cred.generation, signature: unb64u(sig), expectKind: KIND.login });
  return r.ok ? { ok: true, userId: rec.userId } : { ok: false, code: 'CKXK_ASSERTION_INVALID' };
}

// 3. Bind a second key: only while the user is signed in (the enroll payload is signed too)
async function bind(userId, { pub, credId }) {
  const sid = randomBytes(32), nonce = randomBytes(32);
  const { signature: envSig } = await signEnvelope(rpKey, { kind: KIND.enroll, origin, challenge: nonce, sid });
  challenges.set(b64u(sid), { userId, nonce, pub, credId, kind: 'enroll', createdAt: Date.now(), used: false });
  return { ckxk: 'enroll', v: 4, rpId, origin, sid: b64u(sid), nonce: b64u(nonce), envSig: b64u(envSig) };
}
```

That is the whole integration surface: **3 endpoints + 1 button + 1 table**. Everything else is scaffolding.

---

## Run it

```bash
cd sample/ckxk-coexist
node test.mjs      # 28 passed (protocol contract + presence proof, in-memory)
node server.mjs    # https://localhost:8787 (self-signed; accept once)
```

- `test.mjs`: challenge → verify (one-shot / replay / wrong signature / expired) → bind second key → **adding a device does not kick the old one**.
- `server.mjs`: browser demo (`GET /api/state` shows the member table).
- `migrate.mjs`: inventory + invite list + DDL.

---

## Three coexistence forms (pick by your V1 stage)

| Form | Change surface | Days |
|---|---|---|
| **A. Second key** (primary login untouched) | 3 API forwards + 1 button + 1 `credential` table | **0.5** |
| **B. Device-recovery channel** | A plus a "bind a second key" entry | **0.5** |
| **C. Encrypt private items** (CKX free tier, login untouched) | one `packages/ckx` call + export | **same day** |

**Zero regression risk**: two independent paths, each issuing its own challenge, verifying its own assertion, and issuing its own session. If one breaks, the other keeps working.
**Rollback**: delete the 3 endpoints and the button. Your primary login was never modified.

---

## Optional but recommended: make "a human was present" server-verifiable

By default UV is a client-side gate (the keyer verifies the UV bit, then throws the assertion away). Since v1.6.93 there is
a second path:

1. **At pairing**: pass the browser's `attestationObject` to `bind(userId, { pub, credId, attestation })` — the sample parses
   the platform authenticator's public key and stores it on the credential (`uvPub` / `uvAlg` / `uvFp`).
2. **At every login**: the client adds `uvProof = {authData, clientDataJSON, signature}` (signature covers `authData ‖ SHA-256(clientDataJSON)`).
3. **Server-side**: `verify({ ..., uvProof })` checks five things with the registered key — rpIdHash / UV bit / challenge /
   origin / signature. Failure is `CKXK_UV_REQUIRED` (detailed reason only in your logs).

```js
const c = rp.challenge(userId, { requireUv: true });   // demand it
const v = rp.verify({ sid, credId, sig, uvProof });    // missing or wrong → refused
```

**What it still cannot prove**: that "a human body is in front of the screen". No platform can prove that — they verify the
same UV bit the authenticator reports. It upgrades "the client says it verified" to "the server can verify". See
`docs/PRESENCE-PROOF.md`.

## Three things you must get right

1. **Claiming a challenge is atomic**: `DELETE ... RETURNING` or a unique constraint + read-back — **not** "select then update". The sample simulates this with a `used` flag (safe inside a single-threaded Node process).
2. **The member table is one-to-many**: `credential(user_id, cred_id, generation, status)`, unique on `cred_id`.
   **Do not** use `UNIQUE(user_id) WHERE status='active'` — that is exactly what makes "binding a second device kicks the first".
3. **Return a single error code** (`CKXK_ASSERTION_INVALID`) and log the detailed reason server-side — otherwise you have an account-enumeration oracle.

---

## Migration (`migrate.mjs`)

```bash
echo '[{"id":"u-alice","email":"a@example.com","hasCkxk":false}]' > users.json
node migrate.mjs users.json --sql --out report.json
```

- **Does not touch your password table** and generates no keys (enroll payloads must be signed live; the RP private key lives only on your server).
- Outputs: coverage, the list of users to invite (with deep links), and DDL.
- Notify in batches; no maintenance window needed.

---

## Related

- Capability matrix & structural boundaries: [`CAPABILITY-BOUNDARY.md`](./CAPABILITY-BOUNDARY.md)
- Claims → mechanisms → how to verify: [`SECURITY-FACTS.md`](./SECURITY-FACTS.md)
- Three-tier anchoring (non-exportable): [https://cryptokey.im/ckx/key/platform-anchoring.md](https://cryptokey.im/ckx/key/platform-anchoring.md)
- Full RP reference implementation (enroll / login / rotate / revoke): [`sample/ckxk-rp-min/`](../sample/ckxk-rp-min/)
