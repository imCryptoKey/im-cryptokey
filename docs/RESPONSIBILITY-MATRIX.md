# Responsibility matrix (C-3)

One page. Who owns what, who answers within what window, and what nobody can promise.

## 1. Ownership

| area | owner | where it lives / who can change it | notes |
| --- | --- | --- | --- |
| Protocol implementation (`functions/api/keylogin/*`) | im-CryptoKey | this repository, deployed by the maintainer only | every change goes through the deploy gate (§3) |
| Single-file keyer (`ckxk-keyer.html`) | im-CryptoKey | rebuilt from `src/ckx/keyer/*`, reproducible (§4) | publish requires a detached Ed25519 signature |
| Canonical transaction spec (`canonical-tx.json`) | im-CryptoKey | **generated from the implementation** (`build-canonical-tx-vectors.mjs`) | no hand-edited spec: drift makes the build fail |
| Frozen test vectors (`docs/ckx/test-vectors/ckxk-v1.json`) | im-CryptoKey | versioned; append-only within a protocol major | previously published vectors are never renumbered |
| Verification suite (11 suites / 682 assertions) | im-CryptoKey | shipped as a zip; identical bytes to CI | a published zip that does not run is treated as a release blocker |
| RP signing seed (`CKX_RP_SEED`) | im-CryptoKey operator | Pages environment, never in the repository | rotation invalidates outstanding challenges only |
| Release signing key (Ed25519) | im-CryptoKey operator | offline, outside the repository | public key distributed out of band (protocol §5) |
| Stored vault blobs, account records | im-CryptoKey operator | Cloudflare KV | content is client-side encrypted; we cannot read it |
| Your users' vaults, credentials, device policy | **integrator** | your infrastructure | we have no access and no recovery path |
| Threat model, risk acceptance for your integration | **integrator** | your documents | our [ASSURANCE.md](ASSURANCE.md) states what our side covers |

## 2. Response windows

These are commitments, not aspirations. Contact is `mailto:contact@cryptokey.im` (see
[`/.well-known/security.txt`](https://cryptokey.im/.well-known/security.txt)).

| event | first response | fix target | who is told |
| --- | --- | --- | --- |
| Report of a vulnerability in our code or our published artifacts | 72 h | 14 days for a critical issue, 30 days for a high one | the reporter first, then integrators with active deployments |
| Broken published artifact (suite, runner, example, spec file) | 72 h | same day: republish with a corrected artifact and a changelog entry | everyone, publicly |
| Gateway/keyer availability degradation | 24 h | best effort | status note in the CHANGELOG |
| Requested protocol clarification | 7 days | 14 days | public docs |
| Coordinated disclosure | 90 days from report, or earlier by mutual agreement | — | reporter and integrators |
| Vector or spec change that breaks compatibility | never silently: new protocol version + migration note | — | integrators before release |

A single-maintainer project cannot promise a 24×7 contract. What it can promise is that **no window is silent**: every
accepted report gets a public changelog entry, including the ones that make us look bad.

## 3. Release gate (what "we shipped it" means here)

A deployment aborts unless all of these pass, in this order, on the exact bytes being shipped:

1. `check-version-consistency` — one source of truth for the version number.
2. `check-competitor-branding`, `check-doc-claims` — claims discipline (no invented numbers).
3. The 9-suite verification bundle — totals re-derived at runtime, not copied.
4. **Publication check** — the suite zip is unpacked into a temp directory and `node run-all.mjs` is executed there,
   i.e. the command an external reader runs, not a repository copy of it.
5. **Reproducible-build check** — the keyer is rebuilt and compared against the manifest `htmlSha256`.
6. `security.txt` / `claims.json` / claims-ledger freshness.

## 4. The two things that are structurally not ours to promise

| item | why |
| --- | --- |
| An upper bound on cross-region revocation propagation | depends on a third-party storage layer. Measured, published, refreshed monthly at `/ckx/key/revocation-window.json` (p50/p95/p99 and stale-read ratio). No new numbers are invented between measurements. |
| That a signature proves a human, or a particular domain | `topOrigin` binding is enforced server-side, but a signature proves *a credential in a browser context we verified*, not a person. A relying party that needs legal-grade identity must add its own step. |

## 5. Joint items (shared, only if both sides show up)

- **C-4 tabletop drill** — one session, two hours, one failure scenario per side. Proposed agenda and dates in
  [`DRILL-PLAN.md`](DRILL-PLAN.md). No date is claimed until both calendars agree.
- **Incident contact exchange** — one reachable technical contact per side, tested once per quarter with a synthetic
  "this is what a report looks like" message.
- **Divergence log** — when our published vectors and your harness disagree, the disagreement is written down with
  both outputs before either side declares victory. This is how the last three rounds got resolved.
