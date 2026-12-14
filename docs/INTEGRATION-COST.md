# Integration cost

This page exists because "how long does this take" is usually answered with a number that quietly includes
work you would have to do for *any* passwordless migration. So: two tables and one honest section.

- **Table 1** is server work, per handler, with what you can copy instead of design.
- **Table 2** is the route surface — what is required, what is recommended, what is optional.
- **"Your own debt"** is the work that is *not* this protocol's cost. It does not disappear if you pick a
  different vendor, so it must not be counted against im-CryptoKey.

Effort figures are what we actually spent on the reference RP (one engineer, our codebase, TypeScript-free
`worker`-style functions, no framework), excluding UI and test authoring. Treat them as an order of
magnitude, not a quote. Whole server side: **~1–2 days**. Your migration, tests and UI are yours.

## Table 1 — what you must build, and what already exists

| What you must build | What we already ship (link) | Realistic effort (our side) |
| --- | --- | --- |
| **Payload minting** — one endpoint, four actions: `pair`, `enroll`, `login`, `revoke`. Mints `sid` (32 B), `challenge` (32 B), pre-computes `M`, signs the `CKXKE1` envelope, stores the challenge record with `maxAgeSec` | [`docs/QUICKSTART.md`](QUICKSTART.md) §3 (envelope shapes), [`docs/zh/payloads.md`](zh/payloads.md) (wire format), [`docs/zh/rp.md`](zh/rp.md) §4 | ~4–6 h. The subtle part is not the bytes, it is the branch table: `pair` is anonymous, `login` is anonymous, `enroll`/`revoke` require a session |
| **`enroll` handler** — receive `enroll-resp`, verify the signature against the *submitted* key, store `pub`, add the credential to the member list, bump `generation`, enforce the device cap | [`docs/QUICKSTART.md`](QUICKSTART.md) §4, working RP in [`sample/ckxk-rp-min/`](../sample/ckxk-rp-min/) | ~3–5 h, mostly state-machine care: does a re-enroll add a member, or replace one? We keep both explicit |
| **`verify` (login) handler** — rate limit → claim the challenge exactly once → check purpose and `credId` → credential state → generation → verify signature → re-read state → mint *your own* session | [`docs/PITFALLS.md`](PITFALLS.md) rows 3, 9, 10 (the three ways this goes wrong), [`SECURITY-FACTS.md`](SECURITY-FACTS.md) rows 2–4 | ~3–4 h. Cheapest handler to write and the most expensive one to write correctly |
| **`revoke` handler** — mark one credential revoked, clear the account pointer only if it still points at it, bump the account generation so in-flight challenges die | [`docs/PITFALLS.md`](PITFALLS.md) rows 11–12 | ~2–3 h |
| **`GET rp` discovery** *(recommended)* — return `{rpId, origin, pub, kid, alg}`, no secrets, no session | [`docs/QUICKSTART.md`](QUICKSTART.md) §2, [`SECURITY-FACTS.md`](SECURITY-FACTS.md) row 10 | ~1 h. Also your debugging tool: if `kid` is missing, clients cannot pin you |
| **`list` devices** *(recommended)* — member list with `credId`, `addedAt`, `lastUsedAt`, `maxKeys` | [`docs/AUTH-MODES.md`](AUTH-MODES.md), [`RECOVERY-AND-DEVICES.md`](RECOVERY-AND-DEVICES.md) | ~1–2 h. Without it, "which device is this?" support tickets start on day two |
| **Recovery** *(optional, needed if key is the primary factor)* — 10 one-time codes, `begin`/`complete`, `rotate`, `ack` | [`RECOVERY-AND-DEVICES.md`](RECOVERY-AND-DEVICES.md) (endpoints + sequence), [`docs/AUTH-MODES.md`](AUTH-MODES.md) | ~3–4 h. Do not skip it if you disable passwords: without codes, a lost key means a lost account |
| Client side | Nothing to build. The published SDK is [`sdk/ckxk.esm.js`](../sdk/ckxk.esm.js) (zero dependencies, 22 exports) and the app is user-installed | ~0 h to *offer* it; you still write the two buttons and the QR/paste fallback |

Total server side for the required four: **~12–18 h**. Adding discovery, devices and recovery stays inside
**~1–2 days**, including the parts that are boring (storage layout, error bodies, audit lines).

## Table 2 — the route surface

| Method & path | Purpose | Required? | Talks to | Notes |
| --- | --- | --- | --- | --- |
| `POST /ckxk/payload` `{action:'pair'}` | Hand a pairing payload to im-CryptoKey | yes | client | May be anonymous: the payload carries only public material |
| `POST /ckxk/payload` `{action:'enroll'}` | Mint an enrollment payload | yes | client | Requires a session; binds a 32 B nonce |
| `POST /ckxk/payload` `{action:'login'}` | Mint a login payload | yes | client | **No session by design** — the key holder starts it on their own device |
| `POST /ckxk/payload` `{action:'revoke'}` | Mint a revoke payload | yes | client | Requires a session, and step-up if it targets another device |
| `POST /ckxk/enroll` | Verify `enroll-resp`, store the public key | yes | client → you | This is where the member list grows |
| `POST /ckxk/login` | Verify `login-resp`, consume the challenge, mint your session | yes | client → you | One-time claim; a second submission must fail |
| `POST /ckxk/revoke` | Verify `revoke-resp`, revoke one credential | yes | client → you | Per-credential, never "revoke all" |
| `GET /ckxk/rp` | Discovery: `{rpId, origin, pub, kid, alg}` | recommended | client | Public keys only; clients pin `kid` |
| `GET /ckxk/keys` (list) | Devices on the account | recommended | your UI | Powers the "unlink this device" screen |
| `POST /ckxk/recover` `{action:'begin'}` | Consume one recovery code, get an enrollment payload | optional | client | `SHA-256` digests only, atomic consume |
| `POST /ckxk/recover` `{action:'complete'}` | Verify the new key, activate it, revoke the old one, log in | optional | client | Two steps, one outcome: old key dies |

Eleven routes, **eight** of them in the required-plus-recommended core, carried by **5 handler files** on our
reference RP. Recovery is a separate handler and can ship later — but not much later if you turned passwords off.

## Which parts of a migration are your own debt

Counted against *us*: the protocol, the wire format, the SDK, the reference RP behaviour, the docs, the
vectors, the pitfalls list. Counted against *you* — and identical if you migrated to any other scheme:

1. **Account migration.** You have users in your database already. Whatever you move to, you write the
   import, the "no credential yet" state, the reminder emails, and the support script for "I never set this
   up". We do not touch your user table, and we do not have an importer for it — there is no data for us to
   import into.
2. **Your test suite.** Every test that asserted your old scheme registered a credential must be
   rewritten or deleted. You will
   want new tests for the negative cases (double submission, revoked key, stale generation) — those are the
   ones that catch real bugs, and they are yours to own. We publish vectors so you do not have to invent
   fixtures; we cannot write assertions about your session model.
3. **Front-end UI.** Buttons, QR rendering, paste fallback, "waiting for your key…" states, the device list
   screen, error copy your users can act on. `docs/BUILD-A-CLIENT.md` describes a client, not your client.
4. **Deleting the old path.** Removing the auth code you already have (whatever scheme), its
   dependencies, its feature flags, and its half-finished conditional branches is real work — and it is
   the same work whether you move to us, to another key scheme, or just to a newer version of your
   current library.
5. **The security review of *your* side.** Session lifetime, cookie flags, CSRF, step-up on sensitive
   actions, rate limiting at your edge. Ours stops at "this assertion is valid for this origin"; the rest is
   your application.
6. **Operational glue.** Secrets for your own keys, logging, alerting, the runbook for "user lost their
   key", and user communication when the sign-in screen changes.

Two things people usually miscount as vendor cost, which are not:

- **Holding both methods during the transition.** You need it regardless; we are additive by design (key
  login next to TOTP/password), and `docs/AUTH-MODES.md` describes the states.
- **Being unable to test without real users.** The frozen vectors plus the sample RP let you run the whole
  loop locally, with no account and no network.

## Minimum viable, if you want to stop early

Ship `pair`, `login`, `verify` and `revoke`, keep passwords as the recovery path, and skip devices and
recovery codes for the first release. You lose: multi-device UX, self-service unlinking, and any story for
"lost key" other than your existing password reset. That is a legitimate v1 — just write it down instead of
discovering it in support.

Next: [`SECURITY-FACTS.md`](SECURITY-FACTS.md) to check each row yourself, [`THREAT-MODEL.md`](THREAT-MODEL.md)
for what we do *not* protect against.
