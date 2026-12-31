# Warrant — evidence before hours

A personal agent that ranks your commitments by deadline, prize, effort
and **checked** evidence, then gives today's minutes to the work that is
actually due. Anything that asks you to pay to enter is refused,
whatever the prize.

> **Live demo: https://proofelf-hack-mas-catck.sprites.app/**
>
> **Status (31 Dec 2026): LIVE on a Fly Sprite.** Sprite
> `proofelf-hack-mas` (org `apex-nexora`, 1 CPU / 1 GB, idle timeout
> 10m, public URL, inside the $1 welcome credit, no card). Verified
> logged-out: `GET /` 200 with the labelled seed only, `GET /health`
> `{"ok": true, "audit_valid": true}`, and the GitHub Sprites
> connector called from inside the Sprite returning **LIVE 200**
> (`/api/evidence` claim "uses >=1 Sprites connector, key off Sprite":
> proven, status 200). Tests: **76/76 PASS**
> (`python3 -m unittest discover -s tests`). Code link, share post
> and Hack-mas submission are not done yet — they wait for the
> owner's exact go. `/api/evidence` still reports
> `live_on_sprite: false` by design: the app cannot prove its own
> hosting from inside; the public `sprites.app` URL plus the live
> connector call are the proof, checked together.

## The oracle, in one screen

Seed data is labelled as a demo seed — it is the same seed the live
demo shows visitors. Scores below were re-run locally on 31 Dec 2026
(76/76 tests PASS) and match the live page:

| Commitment | Score | Verdict | Why |
|---|---|---|---|
| Fly.io Hack-mas submission ($2,500, due 1 Jan 2027 14:00 WIB) | 64 | CHECK | Raw 70, **capped at 64** until the evidence page content is verified |
| Same, after owner verifies evidence and the receipt content is relevant | 82 | DO | Verified relevant receipt earns the full 20/20 evidence points |
| Nebius AI Builder Hackathon ($20,000, far deadline) | 54 | CHECK | Status `open`: real prize, no urgency — waits for an owner decision, gets no minutes today |
| $100k memecoin launchpad, $50 deposit required | 5 | SKIP | Paid entry is a hard rule, not a scoring input. Never planned |

## How it decides

- Score 0–100 from urgency, prize, efficiency and evidence.
  Verdicts are plain words with symbols, never colour alone:
  `✓ DO` (≥65), `! CHECK` (40–64), `× SKIP` (<40).
- Evidence points: a well-formed link earns 8/20. The owner can verify
  the page; a stored receipt (HTTP status, title, meta description,
  h1, body keywords, SHA-256, byte count, 7-day expiry) earns 12/20,
  and the full 20 only when the receipt content is actually about the
  commitment. Relevance is judged from title/meta/h1 first — body
  keyword hits are weaker and need breadth, so one repeated word
  cannot buy it. Generic shared words do not count, and an unverified
  or irrelevant receipt caps the total at 64 — a plausible fake link
  cannot buy a DO. The receipt is unsigned state, though: anyone who
  can write the state file can forge a well-formed, fresh, relevant
  receipt and earn the full evidence points. It is not independent
  attestation; the trust boundary is who can write state. Every proof
  packet states this.
- Paid entry or deposit = automatic SKIP 5. Passed deadline = SKIP 0.
  No evidence = capped score.
- Today's plan follows deadline pressure: urgent approved work gets
  the minutes; far-future work is queued, not scheduled today.
- Every commitment carries a proof packet: score breakdown, evidence
  receipt, stated uncertainty, recall, and the approval gate. Recall
  shows what the owner did with similar commitments before (same
  verdict and prize band: approved/skipped/done counts and the last
  call; the item's own decisions are excluded). Approving queues
  work — it never sends, submits or pays. Approved work can be marked
  Done: it leaves the plan, is recorded for recall, and can be
  reopened if it comes back.
- Calendar import: paste `.ics` text and its events become scored
  commitments (start time as deadline, event URL as evidence),
  deduplicated by UID, bounded, with the assumed 1-hour effort stated
  in the record. Today's plan also exports back out as `.ics`.
- Memory persists across restarts (decisions adjust weights); the audit
  log is hash-chained. That is an internal consistency check, not
  tamper-proofing, and the UI says so.
- Visitors see the labelled demo seed only, in a read-only demo:
  mutation forms are hidden, and the only token field on the page is
  the single owner Unlock at the top. Imported or added items, their
  audit events and learned weights stay private. The unlocked owner
  gets the full controls.
- Ugliest Sweater mode knits a deterministic sweater from agent state.

## GitHub connector (the load-bearing part)

Inside a Sprite, `sprite-env connectors find github` discovers the
GitHub Sprites connector; calls go to its gateway with **no
Authorization header**, so the key never enters the Sprite. Warrant
uses it to:

1. Import issues assigned to the owner into the decision queue
   (deduplicated; issues without a milestone get an assumed +7-day
   deadline and 2-hour effort, stated in their evidence record).
2. File today's plan as a GitHub issue on a separate owner action,
   then read it back; repeating it updates the same issue instead of
   duplicating it.
3. Sync decisions back with read-back verification: Skip closes the
   imported issue as not planned, Done closes it as completed, and
   approving reopens it. Each sync writes one marker comment
   (`<!-- warrant:<id> -->`) on the issue and updates that same
   comment in place on re-sync — the decision is visible on the
   issue, never comment spam, and a repeat sync reports
   already-synced instead of writing again.

Outside a Sprite the UI says `unavailable-local` instead of pretending
to be connected. On the live Sprite the discovery and the gateway
call are proven: connector `connected`, status 200, key off Sprite.
Import, publish-plan and decision sync run owner-only from the
unlocked page; visitors see the connector status, not the controls.
Docs: https://docs.fly.io/sprites/concepts/connectors

## Check it yourself

| Endpoint | What it shows |
|---|---|
| `GET /` | Decision queue, today's plan, proof packets |
| `GET /health` | `{"ok": true, "audit_valid": ...}` |
| `GET /api/evidence` | Each claim proven or not, honestly, with evidence |
| `GET /api/brief` / `/api/brief.md` | Machine- and human-readable brief |
| `GET /api/plan.ics` | Today's plan as a calendar file |
| `GET /api/mirror.json` | Static read-only snapshot — explicitly **not** the runtime, and not a substitute for the Sprite demo |

## Run locally

```bash
PROOFELF_LOCAL_DEMO=1 python3 agent.py   # http://127.0.0.1:8080
python3 -m unittest discover -s tests    # 76 tests
```

One file, Python standard library only. No paid model, no paid API, no
JavaScript framework, no webfont. Outside local demo mode, mutations
need the owner token (`PROOFELF_OWNER_TOKEN`, 16+ characters);
`POST /unlock` with the token sets a one-hour session cookie so the
token is never typed on camera. Never set `PROOFELF_LOCAL_DEMO=1` on
the Sprite — it disables the owner token.

## Cost and deadline (Rp0, exactly)

Rp0 means the **$1 Fly welcome credit with no card**. The recurring
$5/month credit requires a card and is not used. Check the dashboard
balance and expiry before deploying: https://fly.io/pricing/

Hack-mas rules: https://fly.io/hackmas/ — the deadline wording
("before midnight PST on Friday, January 1, 2027") is ambiguous between
the start and end of that day, so the safe target is submit before
**1 Jan 2027 15:00 WIB**, aiming for 14:00 WIB.

## Limits, stated plainly

- Deterministic scoring only — no model, no email ingestion, seed
  data is three labelled items. Calendar ingestion is paste-in
  `.ics` only; there is no live calendar sync.
- Evidence verification proves a page existed with that hash and
  relevant content. It does not prove the page's claims are true.
  And because the receipt is unsigned state, anyone who can write the
  state file can forge one — well-formed, fresh and relevant — and
  earn full evidence points. Treat receipts as owner-process records,
  not independent attestation.
- Relevance is judged from the receipt's title, meta description and
  h1, with body keywords as a weaker breadth check. It is a guard,
  not proof.
- Learning is first-decision weight adjustment, nothing more.
- Live since 31 Dec 2026 (URL above), but the seed is still three
  labelled items until the owner imports real assigned issues;
  import count on the live Sprite is not claimed here.
- Publishing is whitelist-only: the public files are listed in
  [PUBLISH.md](PUBLISH.md), and `.gitignore` denies everything else
  by default.

## 60-second silent demo

Shot list and captions: [DEMO-SILENT.md](DEMO-SILENT.md) +
[demo-captions.srt](demo-captions.srt). No owner voice or face.

1. Open the demo. Today's plan is first: urgent work owns the minutes.
2. Hack-mas scores CHECK 64. Verify evidence → DO 82.
3. The $100k deposit trap scores SKIP 5. It never enters the plan.
4. Import assigned GitHub issues; approve one; it joins the plan.
   Sync writes the decision back to GitHub.
5. Show `/api/evidence` and the sweater.

Caption for every cut: "Evidence before hours."

MIT licensed — see [LICENSE](LICENSE).
