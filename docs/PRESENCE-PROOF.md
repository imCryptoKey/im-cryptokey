# Server-verifiable presence proof (v1.6.94)

This document answers one question that earlier versions got wrong:

> **Before v1.6.93 we wrote**: "the signature on a presence assertion can only be verified by the platform authenticator;
> the server does not have that public key." **That was wrong.** The public key is inside the `attestationObject` the
> authenticator returns at registration. Register it with your RP and the server has it.

Everything below can be re-run locally with `node tools/test-uv-proof.mjs` (23 assertions, no browser, no network).

---

## 1. What the RP can now verify, and where

```
pairing time (once)
  keyer  ──attestationObject──▶  parseAuthData()  ──▶  {alg:'ES256'|'Ed25519', raw: <65B|32B>}
                                   │
                                   └─▶ send uvPub (base64url) + uvAlg  ──▶  RP stores it on the credential row

every login
  keyer  ──uvProof {authData, clientDataJSON, signature}──▶  verifyUvProof({uvPub, uvAlg, rpId, challenge, origin})
                                                                 │
      ┌──────────────────────────────────────────────────────────┴──────────────────────────┐
      │ 1. authData[0..32]  == SHA-256(rpId)                    (binds the assertion to you) │
      │ 2. authData[32] & 0x04                                  (the authenticator reports UV)│
      │ 3. clientDataJSON.challenge == the challenge we issued   (binds it to this attempt) │
      │ 4. clientDataJSON.origin   == allowed origin             (binds it to your origin)   │
      │ 5. signature over authData ‖ SHA-256(clientDataJSON)     (binds it to that key)      │
      └─────────────────────────────────────────────────────────────────────────────────────┘
```

Step 5 uses the **public key registered at pairing**, so a stolen laptop that cannot do the fingerprint cannot produce
a passing proof. Steps 1–4 mean a proof harvested from another site, another origin, or another challenge fails.

## 2. The five checks, and what each one kills

| Check | Kills |
|---|---|
| `authData[0..32] == SHA-256(rpId)` | a proof minted for some other relying party |
| `authData[32] & 0x04` | "the client says it verified" with no user verification |
| `challenge` match | replay of a proof captured earlier |
| `origin` match | a proof minted on a phishing origin that shares the rpId |
| signature with registered key | key substitution after registration |

Error codes (`CKXK_UV_NOT_PRESENT`, `CKXK_UV_CHALLENGE_MISMATCH`, `CKXK_UV_ORIGIN_MISMATCH`, `CKXK_UV_RP_MISMATCH`,
`CKXK_UV_BAD_SIGNATURE`, `CKXK_UV_KEY_SUBSTITUTED`, `CKXK_UV_NOT_REGISTERED`, ...) are for your **logs**.
Return one generic code to the client — do not build an oracle.

## 3. Enrolment payload

```json
{
  "ckxk": "enroll-resp", "v": 4, "kind": 1, "alg": "ed25519",
  "sid": "...", "credId": "...", "pub": "...", "sig": "...",
  "uvPub": "BL8_gzVVdJEjcw7GqCH4j81Rv12DBbHTO7wm94I6NRDe-ZI8P3c2ZG9M0ov3eTddfnzWh_pMm2QkvMUke9pzuAo",
  "uvAlg": "ES256"
}
```

Login payload adds:

```json
{ "ckxk": "login-resp", ..., "uvProof": { "authData": "...", "clientDataJSON": "...", "signature": "..." } }
```

Both fields are **optional on the wire and mandatory in effect** once a platform key is registered: if the credential row
has `uvPub`, a login without a passing `uvProof` is refused.

## 4. Enforce it (10 lines)

```js
import { verifyUvProof } from './src/uvproof.js';

// after you have already consumed the challenge (one-shot) and verified the Ed25519 signature
if (cred.uvPub) {
  const uv = await verifyUvProof({
    uvPub: cred.uvPub, uvAlg: cred.uvAlg, uvPubFingerprint: cred.uvFp,
    proof: body.uvProof,
    rpId: 'app.example.com',
    challenge: chal.nonce,      // the exact base64url challenge you issued
    origin: 'https://app.example.com',
  });
  if (!uv.ok) { log(uv.code); return unauthorized(); }   // do not reveal uv.code
}
```

**Order matters**: consume the challenge *before* verifying, and treat a failed attempt as burning the challenge.
The proof is bound to the challenge, so the challenge itself is what prevents replay — not the proof.

## 4.5 Where this can run — and the one thing it requires

Presence proof inherits a browser constraint we cannot code around, so it belongs in the document rather than in a
footnote:

> An authenticator binds every assertion to `SHA-256(rpId)`, and browsers refuse to create or use a credential whose
> `rpId` is not the current page's host or a registrable-domain suffix of it.

Therefore a keyer served from `cryptokey.im` can only produce assertions for `cryptokey.im`. If your RP lives at
`app.example.com`, those assertions will fail your check — correctly. No protocol change removes this; it is the
protection, not a defect.

What follows is narrower than "you must self-host": **one platform-authenticator operation has to happen under your
domain.** Everything else — login key, encrypted backup, recovery codes, migration — keeps working wherever the keyer is
served from.

| Shape | Who serves the UV step | Strong mode | Supply-chain single point |
|---|---|---|---|
| Self-host the keyer (single HTML file) | you | yes | none — you pin the hash |
| Hosted keyer + a bridge page in your domain | you (one page) | yes | login-key half only |
| `<rp>.cryptokey.im` subdomain | us | yes | yes — we do not recommend it |

The middle row is the one worth knowing: a bridge is a page, not a product. A runnable reference implementation ships in
this repository under `sample/ckxk-uv-bridge/` (and as `ckxk-uv-bridge.zip` on the site):

```
node sample/ckxk-uv-bridge/server.mjs    # ~180 lines, zero deps; rpId = localhost, not us
# ① enroll this device ② sign in, strong mode ③ read the server log
node sample/ckxk-uv-bridge/test.mjs      # 34 assertions, no browser needed
```

The contract test asserts, among others: a cross-registrable-domain `rpId` is refused before the browser does
(`CKXK_UV_RP_NOT_SUFFIX`); `UV=0` is refused locally *and* by the server; a challenge is single-use (replay → 401); an
assertion signed by a different key than the enrolled one is refused; and the server log carries `rpId`,
`rpIdHashInAuthData`, `expectedRpIdHash` — the three fields an external reviewer asks for.

## 5. What is still impossible (do not over-claim)

- **"A human body is in front of the screen"** — unprovable by anyone. Platform vendors verify the same UV bit the
  authenticator reports. We are at parity, not above.
- **Browser-enforced origin** — still structurally impossible (see `CAPABILITY-BOUNDARY.md` §3.1).
- **Silent downgrade** — we refuse instead. A credential with a registered platform key that cannot produce a proof is
  rejected (`CKXK_UV_REQUIRED`), never quietly accepted.

## 6. Why `uvProof` is not inside the signed bytes `M`

`M` is frozen (vectors published, clients shipped). `uvProof` is bound to the one-shot challenge and is checked in the
same step that consumes it, so it cannot be replayed across challenges and cannot be swapped to another key. Adding it to
`M` would break every frozen vector and every deployed client for **zero** additional security. If you need the binding
inside your own signed envelope, hash `SHA-256(uvProof.signature)` into your own assertion — that is your layer, not the
protocol's.

## 7. Re-run it

```
node tools/test-uv-proof.mjs                  # 23 assertions: 2 positive algorithms + 14 negative + semantics
node the implementation          # 11 assertions: wiring in the reference RP, incl. zero-regression
node sample/ckxk-coexist/test.mjs           # 28 assertions: the coexist glue, incl. 6 presence-proof cases
node examples/ckxk-uv-bridge/test.mjs         # 34 assertions: bridge + real HTTP RP (rpId != cryptokey.im)
```

The tests play the role of the platform authenticator (real Ed25519 / ES256 keys, real `authData`, real signatures).
Nothing in them is mocked at the crypto layer, which is the point: the server-side verifier is what is under test.
