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
