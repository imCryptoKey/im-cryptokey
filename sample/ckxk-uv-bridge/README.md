# uv-bridge — server-verifiable presence proof in *your* domain

A runnable RP that proves one thing: **a server can verify that the device which signed up is the device signing in, and that a human unlocked it — without trusting any page-side claim.**

It exists because of a real constraint, and we would rather write the constraint down than pretend it away.

## The constraint

Platform authenticators (the secure element in a phone/laptop) bind every assertion to one identifier: `SHA-256(rpId)` sits in the first 32 bytes of `authData`, and browsers refuse to create or use a credential whose `rpId` is not the current page's host or an registrable-domain suffix of it.

So a keyer served from `cryptokey.im` can only ever produce assertions for `cryptokey.im`. If your RP lives at `app.example.com`, those assertions fail your check — correctly. No amount of protocol work removes this; it is browser policy, and it is the point.

The consequence is narrow: **one platform-authenticator operation has to happen under your domain.** Everything else — the login key, the encrypted backup, the recovery codes — keeps working from wherever the keyer is served.

## What this directory shows

```
server.mjs    ~180 lines, zero deps: issues a challenge, stores the platform public key, verifies the proof
index.html    two buttons (enroll, sign in)
bridge.js     the entire browser side: navigator.credentials.create/get, hand the bytes to the server
test.mjs      34 contract assertions, no browser needed
```

Run it:

```bash
node examples/ckxk-uv-bridge/server.mjs
# open http://localhost:8788
#  ① "enroll this device"  → one fingerprint / face / system-password prompt
#  ② "sign in, strong mode" → one more
#  ③ watch the terminal: rpId, authData[0..32], expected rpIdHash, UV bit, verdict
```

`rpId` is `localhost`, **not** `cryptokey.im`. That is the whole demonstration: strong mode does not require us.

To run the contract test (no fingerprint needed — it plays the authenticator with real Ed25519/ES256 keys):

```bash
node examples/ckxk-uv-bridge/test.mjs
```

It asserts, among others:

- a cross-registrable-domain `rpId` is rejected before the browser does, with a readable code (`CKXK_UV_RP_NOT_SUFFIX`);
- `UV=0` asserts are rejected locally *and* by the server;
- a challenge is single-use: replaying the same `sid` returns 401;
- an assertion signed by a different key than the one enrolled is rejected (the server verifies against the stored public key, not against anything the page says);
- the server log contains `rpId`, `rpIdHashInAuthData`, `expectedRpIdHash` — the fields an external reviewer asks for.

## Wiring it into your own login flow

Browser (under your domain):

```js
import { beginUvRegistration, finishUvRegistration, beginUvAssertion, finishUvAssertion } from '@cryptokey/ckxk';

const reg = await finishUvRegistration(
  await navigator.credentials.create(beginUvRegistration({ rpId: location.hostname, userName: 'alice' })),
);
await post('/bind', reg);       // store uvPub / uvAlg / uvFp with the account

const proof = await finishUvAssertion(
  await navigator.credentials.get(beginUvAssertion({ rpId: location.hostname, origin: location.origin, challenge, credentialId })),
  { challenge, origin: location.origin },
);
await post('/login', { ...loginPayload, uvProof: proof });
```

Server:

```js
import { verifyUvProof } from '@cryptokey/ckxk';

const r = await verifyUvProof({
  uvPub: cred.uvPub, uvAlg: cred.uvAlg, uvPubFingerprint: cred.uvFp,
  proof, rpId: 'app.example.com', challenge: chal.nonce, origin: 'https://app.example.com',
});
```

Wire it the same way our own RP does (`the implementation`): consume the challenge first, then verify, and if the assertion fails you get one opaque error — the reasons stay in your audit log, so you do not hand out an oracle.

## Three deployment shapes

| Shape | Who serves the UV step | Strong mode | Supply-chain single point |
|---|---|---|---|
| Self-host the keyer (single HTML file) | you | yes | none — you pin the hash |
| Hosted keyer + this bridge | you (one page) | yes | login-key half only |
| `<rp>.cryptokey.im` subdomain | us | yes | yes — we do not recommend it |

The middle row is the one worth knowing: hosting a bridge is a page, not a product.

## Honest limits

- **This does not prove a human body.** It proves the enrolled authenticator signed *this* challenge, reported `UV`, and that the server checked it against the key it stored at enrollment. Whether `UV` corresponds to a person rather than an OS unlock policy is the platform's claim; we do not pretend to see through it.
- **`attestation: 'none'`.** We do not ask for hardware attestation, so we cannot tell "a real iPhone secure element" from "a software authenticator that lies". Attestation would narrow that, at the cost of a certificate chain and a vendor allowlist we are not going to maintain.
- **Browser-side steps are not covered by `test.mjs`.** It plays the authenticator itself. The real `navigator.credentials` path needs one human interaction — which is why `server.mjs` serves a page instead of promising a headless demo.

## Production hardening checklist

- replace the in-memory `Map`s with your database, and make challenge consumption atomic (`UPDATE ... WHERE used = 0`);
- keep the Ed25519 login-key check *and* the UV check — they answer different questions (who holds the key / who unlocked the device);
- never return the internal `code` to the client (`CKXK_ASSERTION_INVALID` only);
- log `uv_fail` with the code, and alert on any nonzero rate: a spike means either a broken platform or someone replaying stolen assertions.
