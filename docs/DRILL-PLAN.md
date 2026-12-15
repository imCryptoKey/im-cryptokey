# Joint tabletop drill (C-4)

A tabletop drill is a conversation with a clock on it. No production traffic, no data, no blame. Two hours, one
scenario per side, a written timeline afterwards.

**Status: scheduled only when both calendars agree.** Two candidate slots are proposed below; neither is claimed as
booked.

## Proposed slots

| slot | time (UTC) | local for the integrator (UTC+8) | notes |
| --- | --- | --- | --- |
| A | Tue 2026-12-22 06:00–08:00 | 14:00–16:00 | earliest slot that still leaves a working day afterwards |
| B | Thu 2026-12-24 06:00–08:00 | 14:00–16:00 | same window, one week of buffer for preparing scenarios |
| C | by agreement | — | if neither works, propose a time; the agenda is the part that matters |

## Agenda (120 minutes)

| min | item | owner | output |
| --- | --- | --- | --- |
| 0–10 | Ground rules: no attribution, everything said here is drill material, written record shared afterwards | both | — |
| 10–30 | **Scenario 1 (our side):** a published artifact is broken — the suite zip fails to run for an external reader while CI is green | im-CryptoKey | who notices first, how the report reaches us, what we republish, what we tell integrators |
| 30–50 | **Scenario 2 (integrator side):** a relying party's session is replayed after a credential was revoked in another region | integrator | the propagation window they observed, what their UI says during it, what the fallback is |
| 50–70 | **Scenario 3 (shared):** a user loses their platform authenticator and their only vault is platform-anchored | both | confirm the "restore to a new device" path is the only path, and that support scripts say so |
| 70–90 | **Scenario 4 (shared):** a vulnerability report arrives with a working proof of concept | both | 72 h acknowledgement, 90-day disclosure, who writes the advisory, what integrators need to patch |
| 90–110 | Divergence log review: where our vectors and your harness disagreed in the last 6 rounds, and what rule prevented a repeat | both | one written rule per divergence class |
| 110–120 | Actions: owner + date per action, next drill date | both | a 5-line action list, no longer |

## What counts as a successful drill

- Every scenario ends with a named owner and a date, or an explicit "we cannot do this, here is why".
- At least one uncomfortable finding per side. A drill with no findings means the scenarios were too kind.
- The written record is published in the same channel as the rest of the assurance material, including the findings
  that make either side look bad.

## What this is not

- Not a penetration test. A drill tests coordination and decisions, not exploitability.
- Not a contractual SLA. Response windows are in
  [`RESPONSIBILITY-MATRIX.md`](RESPONSIBILITY-MATRIX.md); a drill does not change them.
- Not a commitment that either side will adopt the other's product. It is a rehearsal for the case where something
  breaks, which happens whether or not anyone switches anything.
