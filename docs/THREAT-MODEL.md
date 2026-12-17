# Threat model

Scope: the im-CryptoKey (CKX-K) key-login protocol, our reference RP, and the browser client.
Out of scope: your application logic, your session store, your users' judgement, our billing and admin
surfaces.

The point of this document is to be **short and unflattering**. If a row says "not blocked", it is not
blocked — no amount of configuration changes that.

Companion documents: [`SECURITY-FACTS.md`](SECURITY-FACTS.md) (per-claim mechanism + how to reproduce it),
[`RECOVERY-AND-DEVICES.md`](RECOVERY-AND-DEVICES.md) (what happens when a key is lost),
[`INTEGRATION-COST.md`](INTEGRATION-COST.md) (what you build vs. what we ship).

## Assets

| Asset | Where it lives | If it leaks |
| --- | --- | --- |
| User private key | Only inside the client (device memory / non-exportable store) | Full impersonation of that user on that origin, until revoked |
| Unlock passphrase | Derived in the client; wrapped locally by a PRF-derived key | Same as above |
| Recovery codes | Only `SHA-256` digests server-side; plaintext shown once to the user | Account takeover through recovery |
| Session token | Your storage (our RP: hashed record + cookie) | Session hijack for its TTL — not key impersonation |
| Credential public key + member list | Server storage | Nothing directly; it is an enumeration and correlation map |
| RP long-term seed (F1 envelope only) | Pages secret store (from v1.6.91); public key in storage | Forgery of `file://` air-gap payloads (tier A7) |

## Adversary tiers

Legend: **Blocked** = the protocol refuses the attack even if the attacker is fully capable in that tier.
**Partial** = some sub-cases are blocked, with a named residual. **Not blocked** = by design, out of reach
of a browser-only system; we say so instead of implying otherwise.

### A1 — Malicious web page on another origin

- **Goal:** get a session for a user who is signed in elsewhere, or make the client sign bytes for the wrong site.
- **Blocked: yes.**
- **How:** the origin is inside the signed bytes (`M`), and it is not text the page can choose — before
  signing, the client compares the payload's `origin`/`rpId` with its own `location.origin`. Keys are
  per-origin, so a credential for `https://a.example` is not offered to `https://b.example`. A payload from
  a cross-origin frame is not signed.
- **Residual:** a lookalike domain (`a.examp1e.com`) is a *different* origin, and the protocol will happily
  do business with it — with a different key. Nothing here prevents a user from enrolling on a phishing
  site; only the browser UI showing the real hostname does.
- IDN: `xn--` labels are rejected (`CKXK_IDN_UNSUPPORTED`). Homograph protection is therefore "refuse",
  not "clever".

### A2 — Network attacker / MITM

- **Goal:** forge a login, replay one, or substitute a payload.
- **Blocked: yes**, for integrity.
- **How:** the challenge and the `M` bytes are minted server-side and signed by the user's key; a MITM
  cannot produce a valid signature for bytes it did not receive from the RP, cannot swap the `origin`
  (it is signed), and cannot replay (one-time claim + ≤600 s TTL + generation fencing). Transport must be
  HTTPS; `http://` origins are rejected outright, so a downgrade lands on a refused origin rather than a
  silent one.
- **Residual:** metadata (which nickname logs in, when, how often) is visible to anyone on the path.
  TLS termination, certificate validation, and HSTS belong to the deployment, not to this protocol.

### A3 — Malicious browser extension with page access

- **Goal:** read the vault or sign on the user's behalf.
- **Not blocked — partial mitigation only.**
- **Why we cannot block it:** anything with script access in the origin can call the same functions the UI
  calls, read the same DOM, and observe the same memory. A web page cannot build a boundary against code
  running inside itself.
- **What we do:** (a) the vault auto-locks after 10 idle minutes, so the unlocked window is bounded;
  (b) from v1.6.91 every signature requires an in-page presence check by default: the `platform`/`both`
  tiers require a fresh platform user-verification assertion (UV bit checked in `authenticatorData`, not
  just requested), and `passphrase`/`both` require the unlock passphrase — a silent background call cannot
  sign without a prompt the user sees; the `device` tier (v1.11.0, non-exportable IndexedDB key) has no
  passphrase or platform credential, so its check is an explicit click (`aal 0`) and it is not accepted by
  site-side actions that require `aal >= 1`; (c) "click only" signing is an explicit opt-out, off by
  default (fixed for the `device` tier).
- **Residual:** an extension can still (1) wait for the user to approve a prompt, (2) read plaintext after
  the vault is unlocked, (3) rewrite what the UI displays. Only a hardware boundary or a native app changes
  this. Our recommendation: treat browser-extension compromise as endpoint compromise.

### A4 — Attacker with the unlocked device

- **Goal:** log in as the user, or extract the key.
- **Not blocked.**
- **How:** the vault is open; the attacker is the user as far as the protocol is concerned. In-memory key
  material is readable by anything with the same privileges.
- **Residual:** bounded by idle auto-lock (10 min) and by the fact that keys are per-origin, so a stolen
  unlocked session does not transfer to other origins without their payloads. Explicit "lock" and
  "revoke from another device" exist; neither helps if the attacker holds the device.

### A5 — Realtime relay ("please read me the code") — **the honest gap**

- **Goal:** a human operator on the phone convinces the user to relay a genuine challenge and paste back the
  genuine response.
- **Not blocked. Ever.**
- **Attack in one paragraph:** the attacker starts a login on the real site for the victim's nickname, gets a
  real payload, and talks the victim into signing it in their own im-CryptoKey and reading the result back.
  The signature is valid, the origin is right, the device is the user's. No cryptographic check can tell a
  coerced human from a consenting one.
- **What shrinks the window (and only that):** the payload TTL (≤600 s, one-time claim), generation fencing
  (any revoke or replace in between invalidates it), the session device list with per-device revoke, and the
  fact that the client displays the requesting origin before signing.
- **Residual:** within the TTL, a relayed login succeeds. If your threat model includes social engineering,
  treat a key login exactly like a one-time code read aloud: correct-by-protocol, wrong-by-human. Add
  step-up for high-value actions; never allow "change password / add device / transfer funds" from a
  fresh key-login session alone.

### A6 — Attacker reads server storage

- **Goal:** impersonate users.
- **Blocked (for login), partial (for everything else).**
- **How:** only public keys are stored. A signature verifies against the stored public key, and no stored
  value lets anyone produce a new one. Recovery codes are `SHA-256` digests only, single-use, and rotation
  invalidates the set.
- **Residual:** the attacker reads nicknames, member lists, credential ids, timestamps — a correlation map.
  Session tokens are opaque identifiers stored on the account record, so reading storage yields *live*
  sessions for their remaining TTL: session lifetime and binding are yours to get right. A write-capable
  attacker can revoke keys or add a member — availability and enrolment integrity, not key forgery.
  Long-lived per-credential IP addresses are deliberately not stored (only short-TTL counters), so that map
  is weaker than it could be.

### A7 — Attacker holds the RP long-term private key

- **Goal:** forge logins, or phish the air-gapped client.
- **Blocked for logins; partial for `file://`.**
- **How:** the RP key signs **only** the `CKXKE1` envelope that tells the single-file (`file://`) client
  "this payload really came from this RP". Login assertions are verified against the *user's* public key, so
  the RP key cannot mint a login. Online flows do not use the envelope as a trust anchor at all: the browser
  origin is bound into `M`.
- **Residual:** with the RP key, an attacker can mint credible air-gap payloads and phish a user of the
  offline client. From v1.6.91 the seed lives only in the Pages secret store (public key in storage, clients
  pin `kid` and warn on change), so a storage read no longer yields it. Rotation is possible; clients that
  pinned the old `kid` will warn loudly.

### A8 — Availability attacker

- **Goal:** deny login.
- **Partial.**
- **How:** per-IP, per-nickname, and per-credential limits; a locked credential is unlocked by time
  (15 min), not by an operator. Counters live in short-TTL records, so they do not grow without bound.
- **Residual:** the free tier is best-effort and quota-bounded; a distributed flood, or exhausting the
  storage write quota, degrades everyone. Availability is not part of any SLA on the free tier. Put your own
  limiter in front and keep a non-key login path alive.

## What this model deliberately does not cover

- **Platform and OS compromise** (rooted device, malicious kernel, compromised authenticator). The user
  verification prompt is only as trustworthy as the platform that renders it.
- **Browser or supply-chain compromise** of the served bundle. We ship SRI hashes and a per-file
  `MANIFEST.json` so you can detect a change; detecting it is not preventing it.
- **Your application's own authorization bugs.** A verified session is not an authorization decision.
- **Legal / regulatory requirements** (eIDAS, KYC, data-residency). A login protocol is one input to those,
  not a compliance answer.
- **User coercion, insider access to a user's device, and physical theft** beyond the idle lock.

## Design invariants we rely on

1. Identity is a signature over server-minted bytes; nothing the client says about itself is trusted.
2. `origin` is inside those bytes; there is no "skip the origin check" branch (`file://` uses the envelope
   instead of being exempt from binding).
3. A challenge is claimed exactly once, before any expensive work, and its lifetime is written down.
4. Generation counters fence old keys and old in-flight challenges.
5. Errors that could be an existence oracle are collapsed into one body; assertion failures are one status.
6. The anonymous payload endpoint never reveals whether a nickname exists, and never mints while locked.

If you find a case where one of these six does not hold, that is a vulnerability report — see `SECURITY.md`.

## Threat A9 — the keyer you load is not the keyer we wrote

Every tier above assumes the client code is honest. This one does not: somebody who can write to our
release path (our account, our build host, our CDN, or the key that signs the artifact) serves a keyer that
signs whatever they choose, with the user's vault already open in front of it.

The impact depends entirely on **who served the bytes**, so it is answered per deployment form instead of as
one number. "Zero" below means zero exposure to a compromise of *our* distribution — not zero risk.

| Deployment form | Impact if the distributed keyer is tampered | Zero? | Who carries it |
| --- | --- | --- | --- |
| **Self-hosted, pinned** — you vendor `ckxk-keyer.html` (or bundle `src/index.js`) and update it deliberately | None from our side: users run the bytes you pinned. The residual is your own update step and the integrity of your own origin | **Yes**, for our distribution — not for yours | **You**: pin the hash, and verify the detached signature against a key you obtained off-line |
| **Self-hosted, auto-updated from us** — the page pulls "latest" at load time, or you re-sync unattended | Identical to the hosted row below. The pin was nominal | **No** — the pin is the only thing that made it zero | **You**, at the moment you chose auto-update |
| **Hosted by us** — users open the keyer served from `cryptokey.im` | The tampered page runs in the user's browser beside an unlocked vault: it can read decrypted items and sign assertions for **any origin whose key is in that vault**, not only ours. Bounded by the idle auto-lock and by the per-signature user-verification prompt — which a tampered page can mislabel, because it owns the UI | **No** | **We** detect it after the fact (hashes, signature); **each RP** must revoke and rotate; **the user cannot tell** |
| **Subdomain of ours** — your RP at `<rp>.cryptokey.im` | Same as hosted: bytes on a name we own are ours to serve. And the origin string legitimately contains our brand, so "check the host name" stops discriminating (next section) | **No** | Neither side can prove honesty to the user: we own the name, you own the application |

So, to the direct question: **the impact on a self-hosted integrator is zero if you pin, and equal to the
hosted row if you auto-update.** There is no third case, and we would rather write that down than sell the
hosted form as equivalent.

### What we actually do, and what each control does not cover

| Control | Covered | Not covered |
| --- | --- | --- |
| `sdk/MANIFEST.json` — per-file `sha256` and `sha384`; page manifests also carry `sourceDigest` and `releasePublicKey` | You can tell that a file changed, and diff it against a copy you already trust | Detecting is not preventing; a hash fetched from the same server as the file proves nothing |
| Detached Ed25519 signature over the single-file artifact — `ckxk-keyer.html.sig`, plus `signature`, `htmlSha256`, `htmlSha384` in the artifact `MANIFEST.json` | Whoever holds the release public key can prove the artifact was signed by it | Only if that key reached you **off this site**. A signature checked against a key you also downloaded is theatre |
| Subresource integrity on every script and stylesheet our pages load (`sha384` + `crossorigin`), re-checked against the real bytes before each deploy | A swapped asset inside an already-trusted page fails loudly and does not execute | It cannot cover the HTML that carries the digests, and it never covers artifacts you fetch separately |
| Content security policy — `frame-ancestors 'none'` and `X-Frame-Options: DENY` on our pages; inside the keyer artifact `connect-src 'none'` plus a runtime gate that throws on `fetch` / `XHR` / `WebSocket` / `sendBeacon` | The keyer cannot quietly exfiltrate to a third party and cannot be framed into a phishing page | A tampered bundle ships its own policy: CSP is enforced by whoever serves the bytes |
| One release path — a single script that builds, re-checks SRI against real bytes, scans tracked files for key material, **refuses to deploy an unsigned artifact**, runs the offline protocol and API suites, then deploys. CI cannot deploy: it builds deliberately unsigned artifacts and asserts that they do not claim to be signed | There is no path from a green CI run to production, and an unsigned build cannot ship | It runs on one machine, under one operator |

### What is not there

- **No two-person release control.** One operator holding the signing key and the deployment credentials can
  ship a tampered build that passes every gate — the gates check consistency, not intent. We will not call
  that "dual control".
- **No transparency log, no reproducible-build attestation.** A release signed by our key looks exactly like a
  release we made, and nobody but us can rebuild the artifact byte-for-byte and compare. If you need that
  property, host your own copy — a single file is the whole point of it.
- **No key pinning in the hosted flow.** An integrator who pins the SDK hash in their own build gets the first
  row; an end user who types the domain gets TLS and our word.
- **Revocation is not federated.** We can tell integrators that a release was bad. We cannot revoke an
  assertion a tampered page already minted. Each RP's own revoke path is the only brake, which is why
  `RECOVERY-AND-DEVICES.md` treats revoke as a first-class flow rather than an afterthought.

## Deployment forms: cookies, certificates, and the phishing surface

Asked with the subdomain form in mind, so answered as ownership facts rather than assurances.

| Surface | Who owns it | Consequence |
| --- | --- | --- |
| Origin isolation | The browser, per **host**: `a.cryptokey.im` and `b.cryptokey.im` are different origins with different keys | Per-origin keys behave as designed — one RP's key is never offered to another origin, including under our apex |
| Cookies | You set them; the scope is your choice. With `Domain=cryptokey.im` the cookie is **shared with every subdomain of the apex**, including pages we serve | Parent-domain cookies are not isolation. Use host-only cookies (`__Host-` prefix, no `Domain` attribute), one per RP, or you have imported our blast radius |
| Certificates | Ours: the TLS certificate for `*.cryptokey.im`, and the account behind it, are under our control | Your transport security inherits our account. Bringing your own certificate does not change that you are on a name we own — the subdomain is a brand loan, not a security boundary |
| HSTS | Ours: `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload` on the apex | Every subdomain must be HTTPS-only; plaintext on your subdomain becomes unreachable, and you cannot relax it while staying under the apex |
| Phishing surface | Split. The host name carries our brand, so "the URL says cryptokey.im" stops being evidence of anything | Lookalikes (`cryptokey.im.<your-domain>`, `cryptokey-login.im`) are far more convincing against a branded subdomain than against your own domain. Origin binding still rejects them — the user is the weak link, not the check |
| Reputation | Shared | A bad deployment on one subdomain spends trust the whole apex borrows: you inherit our incidents, and we inherit yours |

Our recommendation in one line: **host on your own domain and vendor the keyer.** The subdomain form is fine
for a demo and the worst of the three for a login root — it takes the blast radius of the hosted form without
giving you the control of the self-hosted one.
