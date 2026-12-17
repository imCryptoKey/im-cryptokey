# CryptoKey.im · im-CryptoKey — third-party integration kit (CKX-K)

Passwordless **key login** for websites: the user's private key never leaves their device (the *im-CryptoKey*),
your server only stores an Ed25519 **public** key. This repository holds the parts you need to integrate:
the SDK, the wire-format docs, frozen test vectors, a self-test tool and a minimal reference server.

> **Name.** The product is **im-CryptoKey** — exactly this spelling, no other name. It is not "Keyer"
> and not "CKX Keyer". `CKX-K` is the protocol family, `ckxk.*` the SDK prefix, and artifact paths such as
> `ckxk-keyer.html` or this repository's former slug are historical identifiers, not product names.

- Canonical docs (bilingual, always current): **https://cryptokey.im/ckx/key/**
- The im-CryptoKey app itself: **https://cryptokey.im/key/**
- Sibling repo (a *different product*): **https://github.com/imCryptoKey/ckx** — the CKX exchange format for encrypted/stego payloads

> ⚠️ This is **not** CKX. `ckxk` = im-CryptoKey (login). `ckx` = exchange format (payloads).
> If you are looking for "how do I read a CryptoKey-encrypted file", you are in the wrong repository.

## Verify us in 3 minutes

No account, no network, no trust. Clone this repository and run, in order:

```bash
# 1. reproduce the frozen vectors byte-for-byte (offline)
node tools/ckxk-selftest.mjs --vectors

# 2. re-sign and verify against our own published artifacts, using the published SDK
node tools/verify-vectors.mjs

# 3. feed it tampered input — every case must be rejected
node tools/verify-vectors.mjs --negative
```

Exit code 0 means: the bytes we publish are the bytes our SDK produces, and the edges we claim to reject are
rejected. Anything you cannot reproduce from this repository, we do not claim.

Then read, in this order — each page is written so you can check it, not so you believe it:

| Page | Answers |
| --- | --- |
| [`docs/PRESENCE-PROOF.md`](docs/PRESENCE-PROOF.md) | **v1.6.93**: the server can verify a human was present. Public key registered at pairing, assertion verified server-side over *this* challenge. 23 re-runnable assertions |
| [`docs/CHANGELOG.md`](docs/CHANGELOG.md) | Corrections with the reporter credited: what was wrong, who was affected, how it cannot drift back |
| [`docs/SECURITY-FACTS.md`](docs/SECURITY-FACTS.md) | One row per security claim: mechanism, where in code, how *you* verify it, and what we do **not** claim. Machine-readable twin: [`docs/security-facts.json`](docs/security-facts.json) |
| [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) | Adversary tiers (malicious page, MITM, malicious extension, unlocked device, storage read, RP key) — blocked / partial / not blocked, with residual risk spelled out |
| [`docs/INTEGRATION-COST.md`](docs/INTEGRATION-COST.md) | What you must build vs. what we already ship, per handler, plus which parts of a migration are your own debt regardless of vendor |
| [`docs/RECOVERY-AND-DEVICES.md`](docs/RECOVERY-AND-DEVICES.md) | 10 one-time recovery codes, 10 devices per account, per-device revoke, generation fencing — with the enroll / login / replace / revoke / recover sequences |

Two things to know before you read them: a **realtime relay** (a user talked into handing a challenge and its
response to an attacker) is not preventable by any protocol, and a pure-web client holds key material in
memory while unlocked. Both are stated plainly rather than framed as non-issues.

## What this is / is not

| It is | It is not |
| --- | --- |
| A challenge–response login protocol (Ed25519, per-origin keys) | A standards-conformance claim: it is our own protocol, with no attestation and no FIDO certification |
| A server-side integration contract: 5 endpoints, JSON envelopes | A user database, session store, or account system |
| Auditable: frozen byte format, test vectors, self-test CLI | A hosted service with an SLA (free tier is best-effort) |

## Layout

```
sdk/ckxk.esm.js  zero-dependency ESM SDK (22 exports)
sdk/ckxk.d.ts   TypeScript types
sdk/MANIFEST.json  sha256/sha384 of every published file
docs/QUICKSTART.md  English quick start (start here) — server side
docs/BUILD-A-CLIENT.md build your own im-CryptoKey client / authenticator — client side
docs/AUTH-MODES.md  dual sign-in (TOTP + key login): states, transitions, recovery — account side
docs/PITFALLS.md  symptoms → cause → fix, from real integrations
docs/SECURITY-FACTS.md  security claims ledger: mechanism / code / reproduce / limits
docs/security-facts.json machine-readable ledger (schema ckxk-security-facts/1)
docs/THREAT-MODEL.md  adversary tiers and residual risk
docs/INTEGRATION-COST.md what you build vs. what we ship, and whose debt migration is
docs/CAPABILITY-BOUNDARY.md  capability matrix + the one remaining structural boundary (browser-enforced origin)
docs/PRESENCE-PROOF.md  server-verifiable presence proof: what the RP can verify, the five checks, what is still impossible
docs/COEXIST.md  coexistence in under a day: 3 endpoints + 1 button + 1 table
docs/RECOVERY-AND-DEVICES.md recovery codes, device list, revoke, rotation sequences
tools/verify-vectors.mjs  re-sign + verify published vectors; --negative for the reject cases
test-vectors/ckxk-v1-negative.json inputs that must be rejected
docs/zh/spec.md  protocol v0.4 (v0.5 negotiation bits in §3.4) — Chinese original
docs/zh/rp.md   full RP integration guide — Chinese original
docs/zh/payloads.md QR / F1 envelope wire format — Chinese original
test-vectors/   frozen vectors (byte-exact)
tools/ckxk-selftest.mjs --vectors (local, offline) | --probe <url>
sample/ckxk-rp-min/ minimal zero-dependency Node RP you can run locally
sample/ckxk-coexist/ coexistence sample: primary login untouched, parallel im-CryptoKey path
```

Both `BUILD-A-CLIENT.md` (client) and `AUTH-MODES.md` (account) are written to be **replicated without
our private source**: if a platform follows them, it ends up with an im-CryptoKey-compatible client and a
sane dual-method account model, not a dependency on us.

Chinese originals are kept for reference; **the site is the canonical, bilingual source**. If you only
read English, `docs/QUICKSTART.md` + `docs/PITFALLS.md` + `docs/zh/spec.md` cover the whole surface.

## Endpoints your server implements

| Method & path | Purpose |
| --- | --- |
| `GET /ckxk/rp` | Discovery: `{rpId, origin, pub, kid, alg, algs}` |
| `POST /ckxk/payload` `{action:'pair'}` | Hand a pairing payload to im-CryptoKey (may be anonymous) |
| `POST /ckxk/enroll` | Receive `enroll-resp`, verify signature, store the public key |
| `POST /ckxk/login` | Receive `login-resp`, consume the challenge, mint your own session |
| `POST /ckxk/revoke` | Receive `revoke-resp`, mark the credential revoked |

The reference implementation lives at `https://cryptokey.im/api/keylogin/{rp,enroll,verify,revoke}`.

## Five-minute path

1. `curl https://cryptokey.im/ckx/key/rp.md` (or `docs/QUICKSTART.md`) and read §2–§5.
2. Copy the envelope shapes from `test-vectors/` — do not invent field names.
3. Run the sample: `cd sample/ckxk-rp-min && node server.mjs`, open the printed URL.
4. Verify your own endpoints: `node tools/ckxk-selftest.mjs --probe https://your.site/api/keylogin`.
5. Wire it into your login flow; keep password/email login as a fallback path.

## Local vault protection (im-CryptoKey app)

The app's local vault has four protection tiers, documented in
[`docs/ckx/CKX-K-平台锚定.md`](https://cryptokey.im/ckx/key/platform-anchoring.md) (Chinese original; the
site publishes the canonical bilingual version):

| Tier | Unlock requires | Encrypted export | Boundary |
| --- | --- | --- | --- |
| `passphrase` | unlock password (PBKDF2-SHA256 600k) | yes | if the container is copied, only password strength remains |
| `platform` | platform authenticator (WebAuthn PRF, non-exportable) | yes | new device / cleared platform credential without a backup = vault lost |
| `both` | platform authenticator **and** unlock password | yes | lose either one = vault lost |
| `device` | non-exportable Ed25519 CryptoKey in this browser's IndexedDB | **no** | bound to this browser; device found unlocked with this browser open uses it with an explicit click (`aal 0`) |

There is **no password-recovery channel** for the local vault. Losing all unlock factors without a backup
means the local data cannot be recovered; the site account is not lost and can enroll a new key with a
second enrolled device or a one-time recovery code. While unlocked, malicious scripts/extensions in the
page can call the key under every tier; none protects against a compromised live page. This is why the
app exposes a per-state safety guide on `/key` (lock screen and Settings, all 13 UI languages) and why
the vault's backup wording says "non-exportable mode only".

The server-side account recovery model (10 one-time codes, device list, per-device revoke) is a separate
layer and is documented in [`docs/RECOVERY-AND-DEVICES.md`](docs/RECOVERY-AND-DEVICES.md).

## Security notes

- The private key is generated and used **only** inside im-CryptoKey. Your server must never receive it.
- Key scoping is per `origin`; a payload minted for `https://a.example` must be rejected by `https://b.example`.
- One account, **many devices**: keep a member list (`acct.creds[]`) and authorize every request by
  membership, not by a single `activeCredId` pointer. Adding a key on a second device must not silently
  kill the first one (that is what users hit when they enroll on a phone and later on a laptop).
- Two enrollment intents, both explicit: **add** (a new `credId`, its own `generation: 1`) and **replace**
  (`replaces: '<old credId>'`, which revokes exactly that one). Never revoke implicitly.
- Cap the member list (our RP uses 10) and revoke one credential at a time. Revoking "some other device"
  needs a code from the authenticator app — a stolen session must not be able to kick devices.
- Never add a "this account already has a key" error code — it is an account-existence oracle.
  Rejected enrollments must return the **same** generic error as invalid assertions.

## License & commercial boundary

Apache-2.0 (see `LICENSE`, `NOTICE`). The SDK and docs here are free to use, including commercially.
The paid products (USBKey hardware token, signed-tier CKX capability bits, white-label, SLA) are
separate and are **not** included in this repository — no build artifact here bypasses them.

Security reports: `SECURITY.md`. Do not open a public issue for a vulnerability.
