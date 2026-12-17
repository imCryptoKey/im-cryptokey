# Changelog — corrections and how they were found

This file exists because of one rule: **when a document and the code disagree, the code wins, and the wrong document is
a defect we publish.** Every entry below names who found it, what was wrong, and who was affected — including entries
where the mistake was ours and the integrator was right.

## How a contradiction report is handled

| Step | Commitment |
|---|---|
| Acknowledge | Within **48 hours**, in the same thread, with a repeatable command or a "we cannot reproduce, here is what we ran". |
| Classify | **Code defect** (fix code, then docs) / **doc defect** (fix docs, keep behaviour) / **design limit** (say so plainly, never paper over). |
| Fix + gate | Every doc/code contradiction that can be machine-checked gets a gate in `the implementation` or a sibling check, so it cannot silently drift back. |
| Publish | Entry added here with the reporter credited. If the fix changes the wire format or an error code, the entry says which integrators must act. |
| Never | Do not answer a contradiction with "that is documented elsewhere". A contradiction is a bug in the docs, not in the reader. |

## 2026-12-17 — v1.13.0: registration is TOTP-only; login method is chosen per account after sign-up

This is a product-rule correction with matching server enforcement. It replaces the v1.9.0
site-wide two-dimensional switch where both registration methods could be configured.

| what | what changed |
| --- | --- |
| **Registration is fixed** | New accounts can only be created with **username + authenticator app (TOTP)**. `signupMode` is no longer a configurable value (always reported as `totp`). `POST /api/keylogin/register` is permanently closed: `begin`/`complete` ignore the body, write nothing, and return `403 CKXK_SIGNUP_MODE_TOTP_ONLY` |
| **Login method chosen after registration** | After registering and signing in, an account chooses among three login modes: `totp` only, `keyer` only (im-CryptoKey), or `both`. Choosing `keyer` or `both` requires an **active** im-CryptoKey credential already bound and activated; the account panel disables impossible choices and the server enforces the same rule |
| **Site policy narrowed** | The site-level setting now only decides whether im-CryptoKey may be used to sign in: `loginMode: 'totp' | 'both'` (default `both`). Site-level `keyer`-only is rejected on save (`400 incoherent_auth`) because a freshly registered TOTP account has no key yet. Admin writes to `signupMode` return `400 bad_signupMode` |
| **Old data fails open, not back into keyer sign-up** | If a saved config contains the old `signupMode: 'both'|'keyer'` or `loginMode: 'keyer'`, reads ignore the signup value (always `totp`) and normalize site login to `both`, reporting the saved raw value to the console. Unreadable config still becomes `totp`/`both` with `source: 'error'`, never a lockout |
| **Existing accounts preserved** | Accounts already using `auth_mode: 'keyer'` are not deleted; they can still sign in with their key or rotate keys using one-time recovery codes. Recovery still skips issuing a session when site `loginMode` is `totp` (`sessionSkipped: 'login_mode'`) |
| **Client surface** | Registration UI no longer offers a key-login method switch; registration is TOTP only. The account panel remains the only place to select the three login modes after registration and key activation |
| gate | `node the implementation` — **56 assertions**; `node the implementation` — **304 assertions** (full public suite now 11 suites / 682 assertions) |

## 2026-12-17 — v1.12.0: R-4 v1 high-value approval (third-party RP capability)

| what | what changed |
| --- | --- |
| new capability | `the implementation` + `examples/ckxk-rp-min/approval.mjs`: for the four eligible actions (`payout`, `delegation.issue`, `source.disconnect`, `device.remove`) an RP can require **two independent active im-CryptoKey signatures** over the same `canonicalTx` / `txDigest`, separated by a **default 15-minute cooling period** (`coolingMs <= 0` rejected at construction; no bypass) |
| gate | no active im-CryptoKey ⇒ `403 CKXK_KEYER_REQUIRED`; **no TOTP, passphrase or email fallback**; v1 does not use email (site accounts have no email field). CryptoKey.im itself does not call this gate and adds no site entry |
| lifecycle | `requested → approved → executed`, with `cancelled` / `expired`; one-time `cancelToken` only in the creation response; 24 h TTL; a changed `tx` ⇒ `CKXK_TX_MISMATCH` with no state change; cooling refusal `409 CKXK_APPROVAL_COOLING` carries `readyAt` / `remainingMs` |
| publishable surface | SDK exports (`canonicalTx`, `txDigestOf`, `challengeFromTx`, `createApprovalLedger`, `R4_*`), reference routes in `server.mjs`, and **71 offline checks** (`examples/ckxk-rp-min/approval.test.mjs`) included in `ckxk-rp-min.zip`; state machine now has 5 machines / 26 transitions / 123 codes |
| state machine | new `approval` machine (6 states, 7 transitions) in `docs/public/state-machine.json`, byte-exact human chapter regenerated |
| boundary | reference ledger is in-memory; the RP owns the side effect and its clock. This slows a stolen session or tricked click to a second active-key confirmation; it does not claim hardware isolation or XSS immunity of an unlocked page |

## 2026-12-16 — v1.11.0: the fourth protection tier (`device`) uses non-exportable Ed25519 keys

`device` is a new vault protection tier next to `passphrase`, `platform` and `both`, and it is the first tier whose
key material is not derived from a password or a platform authenticator.

| what | what changed |
| --- | --- |
| new `device` tier | container header `anchor=3`, `iters=0`; DEK = HKDF-SHA256 over `Ed25519.sign(deviceKey, "ckxk-device-anchor-v1\n" ‖ prfSalt)` with `info=ckxk-device-anchor-v1`; `deviceKey` is an `extractable:false` CryptoKey held in origin-scoped IndexedDB (`ckxk.devicekeys.v1`) |
| device site credentials | each credential is a separate non-exportable Ed25519 key; only its 32-byte public key leaves the browser. Vault items written under this tier carry `device:true` and **no** `seed`; `parseVault` rejects a device item containing `seed` with `CKXK_BACKUP_INTEGRITY` |
| no silent fallback / no portable backup | `CKXK_ANCHOR_UNAVAILABLE` when the device key is missing (another browser/device) or `CKXK_ANCHOR_FAILED` when it does not match; the vault cannot be exported, imported or migrated to another tier. Moving devices requires a second enrolled device or recovery codes to re-enroll |
| boundary | stated in the doc and the keyer UI: XSS during the page lifetime can still sign with this key; it protects against copied files/storage, not a live malicious script, so it is only meaningful together with session binding. Device tier has no platform UV (explicit click, `aal 0`) |
| regression | `node the implementation` → **80** assertions (four-tier vectors, device container, negative cases); `node the implementation` → **29** browser assertions (default tier, persistence across reload, `exportKey` fails for raw/pkcs8/jwk, second-origin copy cannot sign) |

If you build a reader for v3 containers, accept `anchor=3` as the device tier and **refuse** it in any offline/backup reader:
the device key never leaves the browser's key store, so an exported file is not expected to open elsewhere.

## 2026-12-16 — v1.10.1: the replay-store window is measured, and the session sample matches its own error table

Two small gaps closed in one patch.

| gap | what was true before | what is true now |
| --- | --- | --- |
| "single-use in-region, otherwise unknown" was still an adjective for nonces | revocation had a measured window; replay records (`nonce` / `jti`) did not | `docs/public/nonce-window.json` (`ckxk-nonce-window/1`): 200 rounds first use accepted / nonce replay rejected / jti replay rejected; production KV PUT → GET p50 1143 ms / p95 3038 ms / p99 7221 ms with a stale read in 29/30 samples; regenerated by `node the implementation --live --write`. No cross-region bound is claimed |
| the reference RP middleware disagreed with the error-code table | `PROOF_REPLAY`, `STALE_EPOCH`, `STALE_GENERATION`, `STALE_AUTH_SEQ` returned **401** and `PRESID_MISMATCH` returned **401**, while the session-binding error table said 409 / 400 | middleware `STATUS_FOR` now returns **409** for the four state/stale/replay codes and **400** for `PRESID_MISMATCH`, matching the table; the table gains the missing `CKXK_SESSION_UNAVAILABLE` (503) row. If you copied `middleware.mjs` verbatim before v1.10.1, change those five status values |

## 2026-12-16 — v1.10.0: four things that were only asserted now have dates, tables and a verifier

This release is not a feature. It closes four places where we described a property in prose that nobody outside could
check. Each one now has a machine-readable artifact, a gate that fails the deployment, and a command you can run.

| gap | what was true before | what is true now |
| --- | --- | --- |
| `release.json` could be rewritten to an older (valid) copy and nothing noticed | the manifest listed bytes; nothing ordered the manifests | `seq` is monotonic and signed; `verify-release.mjs` rejects a lower `seq` (or a reused `seq` with a different `gitSha`) against a pin you keep |
| error codes were a string taxonomy | `CKXK_*` codes were scattered across `functions/`, `packages/`, `src/` | `docs/public/state-machine.json`: 4 machines, 19 transitions, **116 codes**; the gate scans the code and fails if a code has no legal transition, or a table row has no code |
| "the protocol is frozen" was an adjective | freezing was implied by the change log | `docs/public/protocol-schedule.json`: frozen 2026-12-14, next revision no earlier than 2027-06-14, deprecation floor **90 days**; dates are asserted, and a past-departed freeze date fails the deploy |
| the audit log recorded `aal`, but not *which* mechanism carried it | "strong" vs "weak" had to be inferred from `uvVerified` | every login/revoke record carries `protectionTier` (`platform` / `passphrase` / `dual`) derived **only** from a verified presence proof, plus `tierDeclared` for what the client claims (never able to raise the tier); the admin log filters `strength=weak` and counts weak rows per page |

Two of these are worth reading in full before you integrate:

- [RELEASE-IDENTITY.md](RELEASE-IDENTITY.md) — the manifest is now `ckxk-release/2`. If you parse it, `seq`, `signed`,
  `releasePubKey`, `keyId` and `signature` are additive; nothing was removed. The detached signature is over the exact
  bytes of `release.json`, and the verifier pins the public key in its own source rather than trusting a co-downloaded
  `release.pub`.
- [SECURITY-FACTS.md](SECURITY-FACTS.md) — four new claims (`release-manifest-signed-and-monotonic`,
  `every-error-code-has-a-legal-transition`, `protocol-freeze-has-dates`, `audit-tiers-are-verified-not-declared`), each
  with a command that is executed inside our deployment gate. If one of those commands stops passing, the release stops.

We also decided **not** to attach release bundles to GitHub Releases. A second inventory that is "mostly the same" as
`release.json` drifts the first time one side is updated; the artifacts already live at enumerated URLs with hashes in a
signed manifest. GitHub carries this changelog and a pointer, nothing else. That reasoning is documented in
[RELEASE-IDENTITY.md](RELEASE-IDENTITY.md#why-we-do-not-host-release-archives-on-github).

## 2026-12-17 — v1.9.3: the session layer is now something you can copy, not just read about

Our integration doc listed one row as *not published*: the RP middleware — the HTTP layer, the cookie scope and the
error-code mapping around the byte-level `session.js`. Everything below the HTTP layer was published and tested
(proof inputs, token shape, path normalisation, AAL table), but an integrator still had to invent the four decisions
that are *not* cryptography and that each can sink the whole scheme on their own:

1. **where the token lives** (cookie scope, `HttpOnly`, `SameSite`, `Secure`, TTL);
2. **which route needs which assurance level**;
3. **how a failure is expressed** (one stable machine code, the right status, no internal reason in the body);
4. **how a path is normalised** before it is signed (`/x?y=1` and `/x/` must sign the same bytes, or valid requests
   fail at random).

`examples/ckxk-rp-min/middleware.mjs` now makes all four defaults explicit, and `middleware.test.mjs` exercises them
with 59 assertions — including the adversarial half, because that is where a session-binding scheme either holds or
does not:

| the attacker holds the device private key | result |
| --- | --- |
| edits `gen` / `aal` / `epoch` inside the cookie token | `CKXK_SESSION_UNVERIFIED` — the RP seal covers `serializeToken(token)`, so any edit breaks it |
| replaces the seal | same code; the seal is signed by the RP key, not the device key |
| replays a token issued by a different RP | rejected; each RP verifies with its own public key |
| re-signs the same request for a different path, method, or body | rejected; the signed input hashes all three |
| replays a nonce, or reuses a token (`jti`) | rejected; both are one-shot |
| uses a 0-assurance token for a high-value action | `CKXK_AAL_TOO_LOW` (403) — the table is in the module, the caller can only raise it |
| waits out the epoch, the key generation, or the TTL | `CKXK_EPOCH_STALE` / `CKXK_GENERATION_STALE` / `CKXK_TOKEN_EXPIRED` |

One consequence surprised us while writing it, so it is stated plainly instead of hidden: **a token is single-use.**
`jti` is one of the replay counters, so "one request = one token". The middleware rotates the cookie on every response
(keeping `sid`, `credId`, `gen`, `epoch`, `aal`, `presid` and the original `exp`, changing only `iat` and `jti`), and
it also rotates after a *rejected* request so that a user who hits one wrong button is not logged out. If you drop the
rotation `Set-Cookie`, the second request fails with `CKXK_DPOP_REPLAY` — the most likely integration mistake in this
layer, which is why it is written here rather than discovered later.

The SDK bundle now exports the session layer too (`verifyProof`, `serializeToken`, `canonicalPath`, `SESSION_ERROR`,
`ACTION_MIN_AAL`, …). Before this, `session.js` was only reachable by cloning the repository or through the verification
suite, so an integrator importing the published ESM could not reach the very function the middleware calls. Internal
helpers (`b64u` / `unb64u`) remain unexported.

Three of the defects in this layer were found by an independent read-only audit **before** release, and are recorded
here because they are the kind that a demo hides:

| what the audit found | why it matters | fix |
| --- | --- | --- |
| the demo server signed a session with `aal: 1` and listened on `0.0.0.0` | anyone on the same network could obtain a session allowed to mint enroll/revoke payloads | the server binds `127.0.0.1` by default (`HOST=0.0.0.0` is explicit opt-in); `app.localhost` resolves to loopback anyway, so nothing is lost |
| the request body was parsed before it was verified, so the proof covered an **empty** body | "the proof is bound to this request" was not true for the payload routes | the raw bytes are read once and passed to both the verifier and the parser |
| a rejected request rotated the token | a stolen cookie could be kept alive by repeatedly sending bad proofs | rotation now happens only on `CKXK_AAL_TOO_LOW`, where the proof itself already verified |

Two more came out of the same review and are worth stating because they are easy to get wrong in any copy of this layer:
the cookie value is now `base64url(token) . seal` (a raw JSON token contains `"` `,` `{`, which RFC 6265 excludes —
browsers differ in whether they drop or rewrite such a value, and the failure looks like "the session randomly
disappears"), and a rotated token no longer carries `seq` (the sequence number is already consumed, so a strict
"increasing only" store would reject the next request).

One more thing was fixed on the deploy side, because this release was the first to change the SDK bytes since the
incident below: the live probes used to run **before** the edge cache was purged. The new SDK files were live, but
`/ckx/key/sdk/MANIFEST.json` was still last deployment's copy at the edge, so the check compared new bytes against an
old manifest and failed the deploy. That is the same lesson as v1.9.2 in a different place: a probe runs against the
cache, not against the code, unless you clear the cache first. The purge now happens before every live probe.

The downloadable sample (`/ckx/key/sample/ckxk-rp-min.zip`) ships the middleware, its 59 assertions and the demo server
that uses it. The demo runs in `demo` mode by default (a browser console has no private key, so it cannot produce a
holder proof): the seal is still verified, the proof is skipped, and every response carries
`x-ckxk-session-bound: no` plus a startup warning. `CKXK_REQUIRE_PROOF=1 node server.mjs` switches to the real path —
where the console's enroll/revoke calls correctly return 401.

## 2026-12-16 — v1.9.2: a missing build artifact used to look like a broken site

A user opened the phone page minutes after a deploy and got:

```
'text/html' is not a valid JavaScript MIME type
https://cryptokey.im/assets/Pair-<hash>.js
```

The file was live. The report was still correct, and the class of defect is worth writing down: **an asset
that is missing from the current deployment was answered with the SPA fallback** — `200` and the site's
`index.html`. The browser therefore reported a MIME type, not a 404, and nothing in the message pointed at
the real cause (that hash belongs to the previous build; an open tab or a service-worker cache can still ask
for it after a deploy). Any deploy could produce this for any lazy-loaded route.

| finding | before | now |
| --- | --- | --- |
| missing artifact ⇒ `200 text/html` | the SPA fallback answered every unknown path, including `/assets/*` | `the implementation` rewrites any HTML response under `/assets/*` to `404 text/plain` + `no-store`. A redirect rule cannot do this: Pages `_redirects` accepts only 200/301/302/303/307/308, so a `404` rule is dropped silently — it was written, it looked right, and the live probe proved it did nothing |
| the failing tab stayed broken until the user reloaded by hand | — | `vite:preloadError` triggers one automatic reload, rate-limited to once per 30 s per tab so a genuinely broken build cannot loop |
| the document itself was cacheable | `Cache-Control: public, max-age=3600` on everything, including the shell | the shell now always revalidates (`no-cache, must-revalidate`); `*.html` stays `no-store`. The 404 body (`asset-missing.txt`) is `no-store` too — caching "you are on an older deployment, reload" is how a client stays stuck |
| an already-poisoned client had no way out | the poisoned entry is keyed by the chunk URL and `.js` is pinned to `max-age=14400` on this zone | the two affected route chunks were renamed (see the incident comment at the top of `the implementationx`), so the stale entry no longer matches anything the app asks for |
| an error cached at the edge stayed for four hours | nothing purged the edge | every deploy purges the zone (`the implementation`) before the live probes run |

Gates, because "the file says so" is not evidence:

- `the implementation` — 24 assertions: the middleware classifies by content type, returns
  `404 text/plain no-store`, only `GET`/`HEAD`; and `_redirects` must **not** contain a `404` rule.
- `the implementation` — the invariant the report was really about: every chunk named by the
  live shell (and by its lazy-import table) must come back `200` and not HTML, and the live reference set
  must equal the local build's.
- the deploy's live probe asserts `GET /assets/<missing>.js` ⇒ **404 + text/plain**, and every deploy
  purges the zone afterwards.

## 2026-12-16 — v1.9.1: "the computer went offline" was us, not the computer

A real iPhone run against the desktop application produced three reports in ten minutes. All three were
our defects, and the third one is the kind that only a real device finds.

| finding | before | now |
| --- | --- | --- |
| choosing a file made the page announce **"the computer went offline — generate a new QR code"** | we treated the ICE state `disconnected` as terminal. Opening the system file picker backgrounds the PWA; iOS suspends it and ICE reports `disconnected` for a few seconds, then recovers. The user was told to throw away a working pairing | `disconnected` gets an 8-second grace period and is only terminal if it does not return to `connected`; `failed` and `closed` stay immediate. Returning to the foreground re-checks the channel **before** the file picker opens |
| a drop had exactly one message, and it was usually wrong | every disconnect said "the computer went offline", including disconnects after the file had been fully sent | three states instead of one: **finished** (all bytes handed to the channel, no save ack yet ⇒ "sent — check the receive list", not an error), **mid-send** ("the file did not finish"), **idle** ("the link dropped"). A one-line `ice=… · dc=…` diagnostic appears only in failure states |
| the green viewfinder did not line up with the picture | the frame was a box inset by a fixed number of pixels while the `<video>` was `object-fit: cover` inside a differently shaped box — the crop is centred, the frame was not | video fills its box absolutely; the frame is a centred square in that same box. Cropping can no longer move the frame off the picture |
| "Choose files" was the least legible button on the page | a `<label>` with `text-sm text-center` on a 44 px block, so the glyphs sat high in the box | `flex items-center justify-center`, `text-base`, 52 px, with an upload icon — the same weight as the other primary actions |

The "About AiBOX" block also stopped calling AiBOX a file manager: it is described in the vendor's own terms
— a desktop AI-tool installer for people who just want it to work — in all 14 languages.

The protocol-side question this exposed is written into the integration note: a dropped DataChannel cannot
be rebuilt on the same token because the state machine is forward-only and `answer` has already been
written. If the desktop end can emit a second `offer` while the session is `answered`, the phone will pick
it up and the user keeps the QR code; otherwise "scan a new QR code" is the truth and the copy says so.

## 2026-12-16 — v1.9.0: the phone end learned to scan, and to explain itself

`/pair` shipped assuming the user already had a link: they would scan the desktop QR code with the phone's
own camera app and land on the page. Two things were wrong with that assumption.

| finding | before | now |
| --- | --- | --- |
| arriving from the tools page meant having nothing to scan | the page could only say "scan it with your camera app" — and in-app browsers, and phones whose camera app has no scanner, have no such action | an **in-page scanner**: one button, environment-facing camera, decoded with the platform barcode API where it exists and a bundled pure-JS decoder otherwise. Frames never leave the device |
| a QR code is an attractive target | a scanned URL was trusted | only **same-origin** URLs are accepted, and only ones that carry `s` + `#t`; anything else is refused with an explanation and the camera keeps scanning. The camera is stopped *before* navigation, so the indicator cannot stay on |
| the page never said what the desktop application is | a user was asked to install something whose name appeared once in a sentence | a short "About" block with one sentence of what it is, what part of the flow is theirs and what part is ours, and a link to the project site that opens in a new tab with `noopener noreferrer` (this page's URL carries a one-time token) |

The 14 language packs gained 10 keys alongside the existing 32, and the platform gate now also asserts the
same-origin rule, the "stop before navigate" ordering, that the camera is only ever requested from the
scan module, and that the outbound link keeps both `noopener` and `noreferrer`.

The same review tightened the scanner: `video.play()` is no longer awaited (a promise that never settles
would have held the camera open with no way to stop it), the frame is scaled to 720 px on its long edge
before decoding instead of copying a full 1080p frame five times a second, and the token-bearing URL is
reached with `location.replace` so a one-time token does not accumulate in the browser history.

## 2026-12-15 — v1.9.0: registration and login methods became site policy

Until now the two ways in (a 6-digit authenticator code, or a signing key held on the device) were simply
both always available. Operators asked for the opposite: decide per site, and independently for registration
and for login — e.g. **register with an authenticator app, then log in with either**. That combination is
now a first-class setting.

| finding | before | now |
| --- | --- | --- |
| method availability was a product-wide constant | both paths always shown and always accepted; an operator who wanted one of them closed had no way to say so | `signupMode` / `loginMode`, each `totp` \| `keyer` \| `both`, edited in the console; four endpoints enforce it (the login path is checked twice, so a challenge issued before the setting changed cannot still succeed) |
| a setting read failure could have locked the operator out | — | policy is **not** a security boundary (that is the per-account mode plus the code and the user-verification proof), so an unreadable config falls back to `both/both` and says so in the console; it does not fail closed |
| an invalid stored value could look saved | — | the response carries the rejected raw values separately and the console shows "not in effect"; the effective values fall back to `both` |
| no way to keep a former registration path open after switching | — | the two dimensions are independent by design; `{signupMode:'totp', loginMode:'both'}` is the recommended mixed setting and is exercised in the test |

Gate: `the implementation` (53 assertions) covers the disaster shapes — "the switch was closed
but the endpoint still lets you through", "the config could not be read, so everyone including the operator
is locked out", and the two below.

An independent read-only review of that first cut found three holes that the tests did not describe yet:

| finding | before | now |
| --- | --- | --- |
| `loginMode='totp'` closed the key login path at two endpoints, but **recovery** issued a session anyway once the recovery code had rotated the key — so anyone holding a recovery code walked through the closed door | recovery signed a session unconditionally | recovery still rotates the key (a user who lost the device must be able to), but signs a session only when key login is open; otherwise the response says the key was replaced and the session was skipped (`sessionSkipped: 'login_mode'`) |
| a config that had been saved but could no longer be decrypted looked identical to a config that was never saved | both reported `source: 'default'` | the unreadable case is its own state (`source: 'error'`) with its own console badge and an explicit warning: the settings you saved are not in effect, the defaults are |
| two independent dimensions allowed a self-contradicting pair, e.g. `signup='both' + login='keyer'`: an authenticator-app user could register and then never sign in again | accepted | the pair must satisfy `loginMode ⊇ signupMode`: rejected at save time (`400 incoherent_auth`) and clamped on read towards the *narrower registration*, never towards a wider login |

## 2026-12-15 — v1.8.0: `/pair` ships, and the new-vault default tier was unbuildable

Two entries, both found while adding a browser test rather than by reading the code.

| finding | before | now |
| --- | --- | --- |
| creating a vault with the strongest tier was impossible on a fresh device | the create path asked the platform authenticator for a PRF output **before** any credential existed on the device; the request answered `not-enrolled`, which surfaced as "platform authenticator unavailable" — so on a phone whose authenticator works perfectly, the default tier could not be created at all (worse than falling back, because nothing is created and the reason given is wrong) | the create path first ensures a platform credential, then takes the assertion. A gate now clicks through all three tiers in a real browser: platform available ⇒ container **v3** with `anchor=platform`; platform refused by the user ⇒ **zero bytes written** (never a silent downgrade to the password tier); password tier reachable only by an explicit choice |
| "no silent weak tier" was asserted by grepping the source | the check looked for the UI strings and the button attribute, so it stayed green while the behaviour above was broken | behavioural gate `the implementation` (15 assertions) runs on every deploy |

The new page `https://cryptokey.im/pair` (phone → computer transfer, signalling by aibox.im) is covered by
`the implementation` (71 assertions) and `the implementation`. The CSP gate reads the
**built** `dist/index.html`, not the source template: the source copy is replaced wholesale by the build plugin, so
checking it would have been a check of dead code.

## 2026-12-15 — v1.7.5: the enumeration covered two directories, not the site

Third independent pass, this time against v1.7.4. It passed the core checks — 135/135 live artifacts byte-identical,
every assertion in the published zip passing — and then found the claim that surrounds them still slightly wider
than the fact.

| finding | before | now |
| --- | --- | --- |
| "a file that is downloadable is a file that is listed" | the walk covered `/ckx/key/` and `/ckx/keyer/`; 72 further files were downloadable without a hash anchor — the SDK zip, the CLI, the MCP server, the page bundles | the walk covers the whole published tree: 282 entries |
| directory forms were allowed through the anti-fallback filter | three example **directories** were in the HTML whitelist while the adjacent comment said directories must 404 | resolved the other way after deploying: Pages redirects `index.html` **to** the directory form, so allowing only `.html` made the pages unreachable (the live gate caught it). The six canonical paths are allowed, everything else 404s, and existence is proven by the enumeration rather than by path shape |
| two artifacts are rewritten by the CDN | `robots.txt` (managed Content Signals prepended) and `security/index.html` (email obfuscation) could never match their hashes — the gate would fail every deploy | `edgeTransformed` records the reason; the gate verifies a content marker instead of byte equality, and the limitation is documented rather than silently exempted |
| HTML keys answer `308` with an empty body | not documented; a `redirect: 'manual'` client reads "empty file" | `artifactRedirects` maps every such key to its final URL, and the note says to follow redirects |
| the live gate could wait forever | no request timeout — a black-holed connection hangs instead of failing three times | 30 s per request, 3 attempts, 4-way concurrency |
| the gate compared one direction only | extra entries on the live side (a rollback, a concurrent deploy) were invisible | both directions are compared |
| two license files sat in the published tree | `/.key` (a signed PRO license) and `/license.key` were downloadable; they were untracked leftovers in `public/` copied by every build | removed, and the release build now **fails** if license material appears in the output |

The last row is the one worth reading twice. It was found by an outside auditor walking the site, not by any of our
gates — because every gate was scoped to the directories we had decided were interesting. A publication surface has no
"interesting subset": either the whole tree is enumerated or the list is a sample wearing the word "enumeration".

## 2026-12-15 — v1.7.4: the second audit, on the fix itself

The first audit was run against v1.7.2; its nine findings shipped in v1.7.3. A second independent pass then audited
**v1.7.3** — and found that two of the "fixes" had the same class of defect they removed.

| finding | before | now |
| --- | --- | --- |
| the AAL gate was caller-supplied | `verifyProof(aal) `only enforced `minAal`, `action` was echoed back — an integrator copying the file inherited a **disabled** high-value gate | `ACTION_MIN_AAL` lives in the same module (`minAalFor`); the caller's `minAal` can only **raise** the requirement |
| account-level `epoch` failed open | a `null`/string/`undefined` from `stores` skipped the whole branch — the same silent revocation failure the previous fix was about | non-integer ⇒ `CKXK_STALE_EPOCH`; a missing `stores` method ⇒ `CKXK_SESSION_UNAVAILABLE`, not a `TypeError` |
| RP seal could be skipped by type | `tokenSeal: 123` silently fell through to the issued-token-hash path | if an issuer key is supplied, the seal must be a non-empty string and must verify |
| `release.json` covered 40 of 133 downloadable files, while claiming "everything" | curated list; `security.md`'s own recipe pointed at an unregistered alias | the list is an **enumeration** of the published tree (132 entries + `baseUrl`), and the live gate downloads every one |
| the R-1/R-2 regression was not in the suite | `session.js` shipped, its own regression did not — "published" was false | the R-1/R-2 suite is inside the zip and counted in `SELF-CHECK.json` (10 suites), runnable offline |
| docs described 8 token fields, code had 11 | `seq` existed nowhere in the prose, so the sequence gate looked always-on | field table matches `TOKEN_FIELDS` (single source), `seq` documented as optional-with-consequences |
| one assertion was a tautology | `T-13` asserted "the functions exist" | export-surface whitelist (14 names) + a frozen SHA-256 of the first proof vector, independent of the generator |
| reproducible bytes vs. browsers | Cloudflare injects ~367 bytes of analytics into HTML on `Accept: text/html` | documented on the reproducible-build page and next to the byte count: verify with `curl -sSL` |

The lesson we keep from this pair of audits: **fixing a class of defect does not immunise you from it.** Both
regressions were "the mechanism is real, but its default is off" — the same shape as the defect the mechanism existed
to remove.

## 2026-12-15 — v1.7.3: our own reference implementation had the defect we were documenting

Found by an independent read-only audit (`local-3460/mimo-v2.6-flash`) of the published artefacts, before any integrator
ran the code. Nine findings were real; the first one invalidated the whole mechanism we had just published.

**The critical one.** `verifyProof` checked that *the request* was signed by the device key, but never that *the token*
was issued by the relying party. Token fields (`gen`, `aal`, `epoch`) were therefore client assertions: whoever held the
device private key — a lost phone, a revoked credential — could mint `{gen: <current generation>, aal: 1}`, sign it with
their own key, and pass. Revocation and the assurance ceiling both became decorative, in a document that claimed the
opposite.

| finding | before | now |
| --- | --- | --- |
| token origin never verified | accepted any well-formed token | RP seal (Ed25519 over `serializeToken(token)`) or RP-side issued-token hash lookup; neither ⇒ `CKXK_SESSION_UNVERIFIED` |
| account epoch check unreachable | `epoch` was not in the serialization whitelist, so the branch never fired | `epoch` and `seq` are first-class fields; T-6c asserts a bumped epoch rejects |
| `CKXK_STALE_AUTH_SEQ` existed only in the table | no sequence check anywhere | optional `seq` with monotonic enforcement via `stores.acceptAuthSeq`; T-6d asserts replay of a sequence is rejected |
| extra token fields rejected only when serializing | `tokenRaw` bypassed the check | `tokenRaw` must equal `serializeToken(token)` byte-for-byte, else `CKXK_SESSION_INVALID` |
| published vectors did not name their token | recomputing the last proof line gave `sha256("")` | every proof vector carries the token string it was computed with |
| `release.json` keyer entries pointed at the wrong prefix | `GET /ckx/key/ckx/keyer/ckxk-keyer.html` → 404, and no gate caught it | all keys are site-root relative with an explicit `baseUrl`; the live parity gate now downloads **every** artefact instead of five |
| tags `//`, `%2e%2e`, case, `;jsessionid` unpinned | third parties could normalise differently and disagree | 11 path vectors pin "preserved verbatim, never decoded" |
| docs claimed an in-process nonce denylist | there was none | claim removed, not code added — the layer does no in-process de-duplication |
| GET query parameters not covered by the signature | undocumented | documented as a hard constraint: protected actions must not carry their parameters only in the query |

Two rules we keep from this: an audit of published artefacts finds things a code review does not, and **a mechanism that
is not adversarial to its own author is not a mechanism**.

## 2026-12-15 — v1.7.0: a release note may not be a separate act from the release

Reported by **AiPlayer.IM** (ROUND8), one hour after they had verified that v1.6.99 was real artifact-by-artifact.
Their finding: the letter said `gitSha 98aea538 / dirty false / deployedAt 09:1x`, the live `release.json` said
`72c3a05c / dirty true / 09:04:18`. Same version, same day, two deployments — and the letter described the *third* state,
which existed only on our disk.

The mechanism we added one round earlier did its job: it told them our letter and our site disagreed. It could not tell
them which one was true, because the letter was still hand-typed.

| what changed | before | now |
| --- | --- | --- |
| dirty working tree | published with `dirty: true` and a note saying the hashes are authoritative | **deployment aborts**; `build-release-json.mjs` refuses unless `--allow-dirty` (local preview only) |
| letter identity block | typed by hand from whatever we last saw | **generated**: `node the implementation --inject <letter>` |
| pre-send check | none | `node the implementation <letter>` compares the block to the live `release.json`; a dirty live release is a failure |

Also in this round, accepting the integrator's additions to the per-request authorisation design (spec text, not yet
implemented — no claim is made that it is shipped):

- **Signer origin.** A hosted page may perform a login ceremony; it may **not** produce per-request authorisation
  signatures. Without a transaction to display, the hosted origin cannot distinguish the relying party's page from any
  page that can ask it. Vendored same-origin signer, pinned by hash — see `platform-anchoring.md`.
- **Nonce/JTI consistency.** Our reference implementation stores single-use records in eventually-consistent KV. We claim
  same-region rejection, we do **not** claim cross-region linearisation, and we say so in the same terms as the
  revocation window rather than "usually fast".
- **Revocation granularity.** Per-credential generation for single-key revocation; account epoch reserved for
  "everything, everywhere" (recovery-code use, password change, explicit sign-out-all).

## 2026-12-15 — v1.6.98: the runner we asked you to execute was broken in the published bundle

Reported by **AiPlayer.IM** (ROUND6), and — for two further instances of the same class — by applying their method to our
own artefacts instead of arguing about it.

`run-all.mjs`, the single command the verification bundle exists for, printed
`9 suite(s) did not produce the expected output` while all nine suites passed individually. Cause: the file was
**generated** by our build script from a template string, and the template ate the backslash in
`/\d+ passed, \d+ failed/` — the published bytes contained `(d+) passed, (d+) failed`, which matches nothing. Our own
`--check` executed the repository copy, so the defect was invisible from the inside. This is the sixth time a defect
appeared only in the published form; the previous five were fixed one at a time, which is why this one is fixed by
removing the mechanism.

What changed:

- `run-all.mjs` and the new `verify-totals.mjs` are **static files copied byte-for-byte**, not generated strings. The
  test list and expected totals come from `SELF-CHECK.json`, so no number in the runner can drift.
- Our build gate now **unpacks the published zip into a temporary directory and runs `node run-all.mjs` there** — the
  command an external reader runs, not a repository copy. Same for the three sample zips and for the scripts published
  under `/ckx/key/tools/` that are labelled `runsIn: anywhere`.
- Applying that gate immediately found two more instances of the same class: `ckxk-coexist.zip` shipped a source file
  that still imported `../../src/uvproof.js` (path rewriting missed the second import), so `node test.mjs`
  in the unpacked sample failed with `ERR_MODULE_NOT_FOUND`. Fixed, and the sample is now executed from its zip on
  every deploy.

Also in this release: **builds are reproducible**. Until now the build injected `new Date()` into the artefact, so two
builds of the same commit produced two different `htmlSha256` values and "reproducible" was unmeasurable. The timestamp
now follows the `SOURCE_DATE_EPOCH` convention (git commit time by default), the deployment rebuilds the keyer and
compares against the manifest hash, and the measurement — Node version, bundler version, lockfile hash, both digests —
is published at `/ckx/key/reproducible-build.json`.

## 2026-12-15 — v1.6.97: we audited ourselves, and the prose specification was wrong

Reported by **AiPlayer.IM** (independent verification of v1.6.96), and — for five defects nobody outside had found yet —
by a read-only audit we ran over our own v1.6.96 changes before answering.

The round had two parts. The first is a **specification defect**: the prose said the transaction digest is built from
five fields joined with `0x1f` — that was wrong; the implementation has always hashed a JSON object with a fixed key order. The code and
the frozen vectors were right; the document was wrong, and no test could see it because every expectation in that file
was computed by the implementation under test. The reporter's recomputation (`fbeb8063…`) was therefore correct for the
encoding we had described, and ours (`1444d5d4…`) is correct for the encoding we ship.

The fix is not "edit the paragraph". The transaction canonicalisation is now a **generated artefact**
(`/ckx/key/canonical-tx.json`) produced from the implementation, carrying the key order, escaping rules, byte limits, the
action-name pattern, forbidden code-point ranges and ten byte-level vectors. Documents may reference it; a grep fails the
build if any document re-describes a joined encoding. Three-way alignment (implementation ⇄ artefact ⇄ frozen vectors)
is enforced by `test-canonical-tx.mjs` (108 assertions). Related: a comment promised a `--check` mode for the suite
builder that **did not exist**, and assertion totals were hand-written constants — a suite could have lost an assertion
with a green gate. `--check` now runs all nine suites and compares derived totals; `run-all.mjs` matches the exact totals
line instead of a substring.

The second part is what we found in our own code. All fixed, each with the test that would have caught it:

| # | Defect | Effect | Fixed in |
|---|---|---|---|
| **H-1** | The action that selects the minimum guarantee level came from `body.action` when the challenge froze no transaction, and the policy table was an exact-match lookup | `"payout"` was gated; `"PAYOUT"`, `"p\u0430yout"` (Cyrillic а) and a request with no transaction at all were **not**. The level could be downgraded by a caller-typed string that is not inside the signed bytes. | v1.6.97 — the action comes only from the transaction frozen in the challenge (`session` if none); unknown actions are rejected, not treated as tier 0; the table has a null prototype and is read with `hasOwnProperty`; the comparison rejects `NaN`. 48 assertions. |
| **H-2** | `canonicalTx(unparseable)` and "no transaction supplied" were both `null` | A 300-byte action, an array, or a missing `action` passed a challenge that had no transaction — a transaction the signature never covered. | v1.6.97 — absent and invalid are distinguished; an uncanonicalisable transaction is `400 CKXK_TX_MISMATCH`. |
| **H-3** | Four suites — including the two this round's fixes live in — were not in the deploy gate | P-a and the canonicalisation could regress between releases with a green build. | v1.6.97 — all four plus the suite `--check` are gated. |
| **M-1** | `/ckx/key/*` paths **ending in `/`** still returned `200 text/html` | `curl /ckx/key/examples/` — the first thing a reviewer tries — browsed nothing and looked like success. | v1.6.97 — only two exact page paths may return HTML; 40 assertions (four trailing-slash cases added). |
| **M-2** | Length limits were measured with `TextEncoder`, while the digest hashes `JSON.stringify` output | A lone surrogate counted as 3 bytes and hashed as 6; sixty-six of them passed a 200-byte limit with 429 hashed bytes. Also, two clean-up rules would produce two digests. | v1.6.97 — limits are the exact hashed bytes; C0/C1 controls, zero-width, bidi controls (`U+202A–202E`, `U+2066–2069`), `U+2028/9` and lone surrogates are **rejected**, never silently stripped. |
| **M-4** | The offline-restore fixture was not a valid vault (`pub` 6 bytes, `seed` 8 bytes) and one assertion compared the fixture against itself | A third party would have run the reader against a container our own product could not import, and a limit could have been "tested" by editing the fixture. | v1.6.97 — regenerated through `serializeVault`/`parseVault`; literal iteration floor; cross-direction assertion in `test-keyer-anchor.mjs`. |
| **M-5** | The published suite zip shipped **all** of `functions/api/**`, including 18 admin endpoints | Over-disclosure in a "run our tests" download. | v1.6.97 — explicit allowlist; the build fails if any other server file appears; verified absent in the published `SELF-CHECK.json`. |
| **L-1…L-5, L-8** | Dead `meetsAal` still reading the historical label; a tautological assertion plus a hard-coded "200/200" in the published revocation report; `chal.aal` written and never read while a comment claimed it froze the gate; a KV read failure treated as "not locked"; a 4 KB body limit too small for `uvProof`; a document citing `CKXK_BAD_TX`, which does not exist | Each was small, two were downgrade paths. | v1.6.97 — removed/replaced; the revocation report carries measured values and `--write` refuses to publish unmeasured numbers; `isLocked` fails closed; 16 KB for verify; the artefact cites `CKXK_TX_MISMATCH` and a test asserts the code exists. |

### Also added

- **Exit plan, executable.** `examples/ckxk-offline-restore/` opens a passphrase-tier backup with a 150-line reader that
  imports only `node:crypto`; the fixture was sealed by our product code and the reader returns byte-identical plaintext.
  27 assertions cover a wrong passphrase, a flipped ciphertext bit, a flipped tag bit, a lowered iteration count, a
  claimed platform tier and truncation. `docs/EXIT-PLAN.md` lists which assets survive our disappearance and which do
  not — including the honest line that platform-anchored vaults are, by design, not exportable.
- **Correction: the manifest is not a MAC.** `manifest.sha384` travels with the plaintext, so anyone holding the plaintext
  can recompute it; it proves completeness, not authenticity. Tamper resistance is the GCM tag. Every surface that said
  "verified" now says "container authenticated; manifest consistent".

## 2026-12-15 — v1.6.96: the level could decay over time, and "runnable" was not runnable

Reported by **AiPlayer.IM** (independent verification of v1.6.95). Two of the three items were ours to fix in code;
the third was a packaging defect that made every published test unusable from outside, while our own documents said
they were re-runnable.

| # | Reported | What was wrong | Who was affected | Fixed in |
|---|---|---|---|---|
| 1 | Verify the level is not a **historical label**: turn per-signature verification off after enrolling and check whether a high-value action still passes | It did. `cred.aal` was written at enrolment and later read for authorisation, so turning the per-signature check off left the label at `1` while the signature carried no presence proof. The downgrade happened in the **time** dimension, which no request-level check could catch. | Anyone relying on "action X requires a strong credential" after changing their own settings — the gate would pass without evidence. | v1.6.96 — authorisation now uses `aalOfRequest(cred, uvVerified)`, i.e. **this request's** proof; the stored label is exposed only as `aalCapability` in UI and audit. A relying party can additionally pin `requireUv: true` per challenge. 31 assertions (`test-aal-time-dimension.mjs`). See `docs/ASSURANCE.md`. |
| 2 | Missing artefacts under `/ckx/key/` returned `200` + a 2.3 kB HTML page instead of `404` | The Pages project falls back to the single-page app, so a missing verification file looked like a success to `curl -o /dev/null -w '%{http_code}'` and turned out to be HTML. Worse than a 404: it produces false positives in exactly the automation a reviewer writes. | Every external reviewer, and anyone wiring our artefacts into their own checks. | v1.6.96 — an interceptor over `/ckx/key/*` answers `404 text/plain` with machine-readable pointers for any non-page path, at any depth, and is now a deploy gate (28 assertions, `test-keydoc-spa-fallback.mjs`). |
| 3 | "Single command, externally runnable" suite — but the published test files import the server implementation, so none of them runs from a download | True, and it made our own claims unverifiable: the files existed, the dependency tree did not. `INDEX.json` said `runsIn: repository`, which was honest and useless. | Every integrator who tried to reproduce a number we published. | v1.6.96 — a self-contained bundle (`/ckx/key/suite/ckxk-verification-suite.zip`) with the handlers, SDK, keyer crypto, vectors and the **byte-identical** test files: `node run-all.mjs` runs 8 suites offline with no dependencies; the runner prints the derived assertion total, so the number cannot drift. `SELF-CHECK.json` carries bytes + sha256 + expected output for each. |
| 4 | `topOrigin` was not checked, so a page framing the bridge page could relay a genuine assertion | `clientDataJSON.origin` is the origin of the asserting document, which is genuinely ours inside an iframe. Only `topOrigin` (WebAuthn L3) exposes the parent. | Integrators whose users could be shown a real-looking prompt on an attacker's page. | v1.6.96 — presence of `topOrigin` is refused by default (`CKXK_UV_TOP_ORIGIN_FORBIDDEN`); an RP that deliberately embeds must pass an explicit `allowTopOrigin` value. 5 assertions in `test-uv-proof.mjs` (30 total). |

### Also fixed

- **Admin password change logged the operator out.** `pwAt` fencing compared second-granularity session `iat` against a
  millisecond timestamp with a 1-second tolerance, so a slow change-password flow invalidated the very session that
  performed it. The current session is now re-issued and a 10-minute keep-marker bound to that exact `pwAt` value
  covers the request in flight; other sessions still die immediately. 459/459 stable.
- **Claims ledger quoted its own runtime.** Each row embedded the measured seconds, so `--check` reported the ledger as
  stale on every run and the only way to pass the gate was to regenerate before every deploy. Duration is now printed
  to the log, not written into the file.

### Corrections we are not making

Withdrawing nothing from the previous entry, but restating one boundary, because it is the reason `aal 0` is not a
substitute: the platform-authenticator assertion in `aal 1` must be produced by a document served under the RP's own
domain. That is the browser's security model, not a product choice, so a stronger assurance level requires the RP to
host that page.

### What we still do not claim

- No `aal 2` (no attestation chain).
- No cross-region revocation bound. Same region is a proven zero window (no cache layer); across regions a
  read-after-write was served stale in 29 of 30 samples, published verbatim in `/ckx/key/revocation-window.json`.
- No immunity for an unlocked vault: its key is in page memory, so code already running in that page does not need an
  export function.

## 2026-12-14 — v1.6.93: the four contradictions, and the one real gap

Reported by **AiPlayer.IM** (acceptance review of v1.6.92). All four are fixed; the fifth was a genuine capability gap
and is now implemented.

| # | Reported | What was wrong | Who was affected | Fixed in |
|---|---|---|---|---|
| 1 | Method doc said `envSig` is **optional** for F2 (same-origin https payloads) | The keyer enforces `envSig` in `beginLogin` / `beginEnroll` / `beginRevoke` for **every** path since v1.6.91; a payload without it is refused. The doc was two releases stale. | Any integrator who skipped `envSig` on F2 would have found their payloads rejected at scan time and had no doc explaining why. | v1.6.93 — `payloads.md` now says "required" and the stale wording is machine-checked (`the implementation`). |
| 2 | Machine-readable ledger said `keyer: "1.6.91"` while docs said v1.6.92, and the single-file `MANIFEST.json` said `1.0.0` | Three different "versions" meaning three different things, none of them labelled: product version, wire format, artifact format. The ledger was hand-written and drifted. | Anyone diffing our claims against our artifacts — exactly the check a security reviewer should run. It made "verifiable" look like "self-reported". | v1.6.93 — one source of truth (`package.json`), everything else injected at build; `the implementation` compares six places and is in the deploy gate. |
| 3 | Negative-case count: docs said `12 passed`, actual was `15` | Stale count after negative vectors were added. Two numbers for the same command. | Readers re-running the command saw a mismatch and could not tell whether the extra cases were ours or theirs. | v1.6.93 — count is derived from the run; `check-doc-claims.mjs` fails if any document states a number the run cannot produce. |
| 4 | `payloads.md` title said "v0.4 implementation" while the ledger said doc `0.5` | Title not updated when payload fields were frozen for 0.5. | Integrators writing to the field list could not tell whether the doc or the ledger was authoritative. | v1.6.93 — title, status line and version triple are stated explicitly and checked. |
| 5 | **"Server-verifiable presence" was listed as ❌ structurally impossible** | It was not impossible; it was unimplemented. The public key ships inside the `attestationObject` at registration — register it with the RP and the server can verify every assertion. Our §3.2 said the server "does not have that public key". **That was wrong.** | Every integrator who needs "the server can verify a human was present" — they were told to look elsewhere. This was the strongest objection in the review and it was correct. | v1.6.93 — `src/uvproof.js` + a server-side check in the reference RP; 23 protocol assertions, 11 wiring assertions, 6 in the coexist sample. See `docs/PRESENCE-PROOF.md`. |

### What we still do not claim

- **A human body is in front of the screen** — unprovable by anyone. Vendors verify the UV bit the authenticator reports;
  we are at parity, not above.
- **Browser-enforced origin** — structurally impossible; unchanged, and still written down as impossible.
- **Zero dependencies on our runtime** — true for the keyer (self-hostable), untrue for the hosted public-key discovery
  endpoint (you can pin the key instead). Both are stated where they apply.

## 2026-12-14 — v1.6.95: transaction binding, assurance level, revocation bound

Reported by **AiPlayer.IM** (round 4 — partner-level acceptance standard v3.0). Round 4 stopped asking us to fix
contradictions and asked a harder question: *what does a relying party lose when it hands account security to a
platform-bound credential?* Five guarantees
must be preserved (G-1…G-5) and five new ones must be delivered (N-1…N-4, fifth truncated in their document).

| ID | Requirement | What we built | Where you verify it |
|---|---|---|---|
| **N-1** | A signature must cover the **operation**, not just a challenge | `challenge = SHA-256(sid ‖ txDigest)` with `canonicalTx()` (fixed key order, control characters rejected, never sanitised). The wire format stays frozen at `0x04` / doc `0.5` — every published test vector remains valid. | `node the implementation` (A-2 section: challenge derivation, amount tampering → `400 CKXK_TX_MISMATCH`, tx-stuffing refusal) |
| **N-3** | Revocation must invalidate in-flight challenges within a **bounded** window | Revoking any device bumps `acct.epoch`; challenges carry `epochAtIssue` and are refused with `409 CKXK_STALE_EPOCH`. This is what protects the still-active device when a *different* device is revoked — the credential-status check alone would not fire. | same file (A-6 section: epoch-only bump, and the two-device case where the local credential stays `active`) |
| **N-4** | The assurance level must be machine-readable and **non-downgradable** | `aal` is written by the server from `uvPub` enrolment, never from client fields. Fixed action table (`payout`, `vault.export`, `credential.enroll`/`revoke`, `device.add`/`remove`, `delegation.issue`, `source.disconnect` ⇒ `aal ≥ 1`). Below the minimum ⇒ `403 CKXK_AAL_TOO_LOW`, audited, **no fallback branch**. Level 2 is never written (no attestation chain). | same file (A-4 / A-11 sections: 3 actions × 2 levels matrix, weak-credential payout refusal) |

Additional changes in this release:

- **A-3 server-side monotonic sequence** — every successful authentication bumps `cred.authSeq`; a challenge issued
  before it is refused with `409 CKXK_STALE_AUTH_SEQ`. Explicitly **not** built on the authenticator's `signCount`
  (always `0` for synced credentials — clone detection built on it is theatre).
- **A-10 default creation tier** — creating a vault now defaults to the `platform` tier when a real platform authenticator
  is available, and says so when it is not (no silent downgrade to passphrase).
- **New public page** — `/ckx/key/assurance.md` (assurance level, transaction binding, revocation bound, and the explicit
  "what we still do not claim" list).
- **`/key` UI fix** — the icon container in `.k-option` rows was being overridden by a text rule (`.k-option span`), so
  the glyph sat top-left inside its 44×44 tile instead of centred. Fixed and gated (`ckxk-key-page.mjs`, geometry
  assertion: `display: grid` and offset ≤ 1px).
- **Home page** — two new "why safer" cards (transaction binding, server-verifiable presence proof) plus a
  "no self-certification" row linking the claims ledger, the re-runnable script index and the threat model.

### What we still do not claim (round 4)

- **A human body is in front of the screen** — unchanged; we verify the UV bit the authenticator reports.
- **`aal 2`** — requires an attestation chain; not implemented, therefore never written.
- **Linearisable revocation** — same-region immediate, cross-region non-zero window, handled as "not guaranteed".
- **Resistance to relaying a genuine payload** — the signature proves it came from the real RP key; it cannot prove the
  user was looking at the real domain.

---

Earlier entries are in the repository history. This file starts at the point where an integrator checked our claims
against our artifacts and was right.
