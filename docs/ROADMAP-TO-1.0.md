# Roadmap to 1.0 — what freezes, what moves, and what we refuse to promise

Written because two questions deserve a written answer instead of a sales answer: when does
`wire 0x04 / doc 0.5` become `1.0`, and what happens before then to an integrator who already shipped — do old
clients keep logging in, do the old vectors stay valid, and where does `CKXKE1` go? Every row below is marked
**committed** or **target**. A target is a plan, not an obligation; the day this file reads like a schedule
with dates attached to unfinished work, it has become marketing and should be corrected.

## 1. Four numbers, not one

"1.0" is not a thing we can ship. Four numbers move for four independent reasons, and conflating them is how a
project claims a freeze it never made.

| Number | Value today | Source of truth | What moving it means |
| --- | --- | --- | --- |
| Product release | `1.6.93` | `package.json`, injected everywhere else | A normal software release. No protocol meaning |
| Wire format | `0x04` (`PROTO_VER = 4`) | `src/index.js` | The bytes people sign. **Frozen**; changing it is a new version byte |
| Protocol document | `0.5`, `status: draft` | [`security-facts.json`](security-facts.json) | The prose contract. Draft until the conditions in §2 hold |
| Single-file artifact format | `1.0.0` | the artifact `MANIFEST.json` | The shape of `ckxk-keyer.html`, not the protocol. Already 1.0 |
| SDK package | `0.1.0` | `sdk/MANIFEST.json` | The exported surface. Moves when it stops changing |

## 2. What must be true before each number moves

- **Wire `0x04` → final.** Already true, and frozen in the strict sense: `M` is recomputed byte-for-byte by
  `node tools/verify-vectors.mjs --negative`, so a drifting implementation fails immediately. A `v5` would be a
  new version byte with a new verifier, both live at once — never a reinterpretation. **Committed.**
- **Document `0.5` → `1.0`.** Gated on four things, none of which is a date: the `CKXKE1` envelope chapter
  folded into the body (§6); an error-code registry declared final, with codes only ever added; one external
  integrator completing enroll → login → revoke on their own origin without hitting a document defect — the
  2026-12-14 acceptance review found four doc/code contradictions and one capability wrongly declared
  impossible, which is exactly why 0.5 is still draft; and the missing version negotiation (§4) either solved
  or written down as permanent. **Not committed.** Basis for that order: three of these are cheap and ours to
  do; the fourth is not.
- **Artifact format `1.0.0`.** Already 1.0. It does not follow the document.
- **SDK `0.1.0` → `1.0`.** When the export surface has not changed for a while and does not need to.
  **Not committed**, and it cannot precede the document.

## 3. Targets

| Milestone | Target | Committed? | Why this ordering |
| --- | --- | --- | --- |
| Doc `0.6`: envelope appendix + error registry | rides along with any product release | target | No wire change, so no client coordination is needed; it can ship in a patch release |
| Doc `0.9`: feature-complete "freeze candidate" | after two consecutive doc revisions with no payload-field change | target | Our own criterion, chosen so that freeze follows stability instead of calendar |
| Wire `0x04` restated as final inside the doc | at `0.9` | **committed** | It is already frozen in code; this only writes it down where readers look |
| Doc `1.0` | not scheduled | **not committed** | Gated on §2, which includes an external run we do not control |
| SDK `1.0` | not scheduled | **not committed** | Follows the document |

## 4. The gap we will not paper over: there is no version negotiation

The wire has no client-to-RP version announcement: the keyer returns `credId` and `sig` and nothing else, and
the RP mints the payload before it knows which client will scan it. Plainly:

- an RP cannot ask "is the scanning client new enough?" before minting;
- a payload with an unknown `v` is refused by the client with `CKXK_BAD_VERSION` — fail-closed, and a distinct
  error rather than a silent reinterpretation;
- therefore any future wire change needs the RP to keep minting `v:4` until *its own* users have upgraded, and
  there is no in-band signal for that. So "old keyers keep logging in" describes **us not changing the wire**,
  not a layer we built. A negotiated rollout is yours: keep serving `v:4`, and offer anything newer behind your
  own client-version check.

## 5. Compatibility policy before 1.0

| Change | Allowed before 1.0? | Commitment | How you detect it |
| --- | --- | --- | --- |
| Add an **optional** field to a payload | Yes | Clients read the fields they know and ignore the rest, so a `v:4` payload with extra keys keeps working | Diff the field list in [`zh/payloads.md`](zh/payloads.md); it is the contract |
| Add a **new payload kind** | Yes, if existing kinds keep their bytes | Existing kinds keep their bytes and their `kind` values | An old client refuses an unknown `ckxk` value (`CKXK_BAD_PAYLOAD`) instead of misreading it |
| Change `M`, the signed bytes | **No** | Never in place. It is a new `v`, and old signatures keep verifying under `v4` | `node tools/verify-vectors.mjs --negative` recomputes `M` from independent vectors |
| Rename or repurpose an error code | **No** | Codewords are additive only | The code table in [`zh/spec.md`](zh/spec.md) §9, plus the negative vectors that name the code each case must produce |
| Remove a field, or relax a check | **No** | A relaxation is a security change and is announced as one, never shipped quietly | [`CHANGELOG.md`](CHANGELOG.md): one entry per change, with the reporter credited |
| Edit an existing test vector's expected bytes | **No** | Vector sets are append-only; new cases are added | The artifact `MANIFEST.json` records the vectors digest, so an edit is visible against any earlier copy you kept |
| Change the artifact's single-file layout | Yes, as a new artifact-format version | `cli`/`file://` users are told which artifact they have via `MANIFEST.json` | Compare `MANIFEST.json` `version` before diffing anything else |

Run the checks yourself rather than trusting the table: `node tools/verify-vectors.mjs --negative` recomputes
`M` and must fail every negative case; `node tools/ckxk-selftest.mjs` runs the protocol assertions.

## 6. `CKXKE1`: why it is outside the body, and when it joins

Today the payload chapter describes the envelope's **job** — it must cover version, kind, full origin with
port, the challenge, and (at enrolment) the session id — but not its bytes. The layout lives in
`buildEnvelope` / `signEnvelope` / `verifyEnvelope` in `src/index.js`, unit-tested there. It is deliberately
outside the frozen signing chapter because:

1. it protects the **provenance of a payload**, never a login assertion — an online login does not use it as a
   trust anchor at all, since the origin is already inside `M`;
2. it has exactly one consuming implementation, and freezing a byte layout validated by one implementation is
   how formats inherit that implementation's mistakes;
3. a draft that freezes everything has no room left to correct itself.

**When it joins:** target, the revision that declares `1.0`, as a normative appendix rather than a rewrite of
§3. **Not committed, not dated** — same gate as §2, plus one consumer that did not get its envelope code from
us. Until then the implementation is the specification and the vectors are the contract.

## 7. How to hold us to this

`node tools/verify-vectors.mjs --negative` (frozen bytes, independently recomputed),
`node tools/ckxk-selftest.mjs` (the assertions this build satisfies), [`CHANGELOG.md`](CHANGELOG.md) and
[`SECURITY-FACTS.md`](SECURITY-FACTS.md) (every correction credited, every claim's boundary stated).

Contradict this file with a runnable command and we will fix it and credit you. That offer is the only promise
in it.
