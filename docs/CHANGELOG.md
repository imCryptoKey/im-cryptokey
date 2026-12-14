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

---

Earlier entries are in the repository history. This file starts at the point where an integrator checked our claims
against our artifacts and was right.
