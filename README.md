# Second Shift — the night shift for your GitHub

You clock out. Second Shift clocks in. It lives on a Fly Sprite,
sweeps your GitHub through a Sprites connector while you sleep, and
leaves a morning brief: the three things to touch today, with reasons.

> **Live demo: https://proofelf-hack-mas-catck.sprites.app/**
>
> **Code: https://github.com/apexnexora-ship-it/warrant-hackmas**
>
> **Status (31 Dec 2026): LIVE on a Fly Sprite.** Sprite
> `proofelf-hack-mas` (org `apex-nexora`, 1 CPU / 1 GB, idle timeout
> 10m, public URL, inside the $1 welcome credit, no card). Verified
> logged-out: `GET /` 200, `GET /health`
> `{"ok": true, "audit_valid": true}`, and
> `GET /api/shift?user=apexnexora-ship-it` returning a real brief
> swept through the GitHub connector. The owner's morning brief was
> filed as a real issue through the connector and read back:
> https://github.com/apexnexora-ship-it/warrant-hackmas/issues/2
> Tests: **82/82 PASS** (`python3 -m unittest discover -s tests`).
> Share post and Hack-mas submission wait for the owner's exact go.
> `/api/evidence` reports `live_on_sprite: false` by design: the app
> cannot prove its own hosting from inside; the public `sprites.app`
> URL plus the live connector sweep are the proof, checked together.

## Try it with your own username

Open the demo, type any public GitHub username, and Second Shift
sweeps it live — no seed, no signup, nothing stored for visitors.
The brief is different for every person because it is their actual
GitHub: PRs waiting on their review (oldest first), assigned issues
going stale, and the repo they last pushed to with open issues.
Each touch carries its age and a plain reason. A fair-isle sweater
is knitted deterministically from the sweep — same activity, same
sweater.

## How the shift works

- Inside a Sprite, `sprite-env connectors find github` discovers the
  GitHub Sprites connector; calls go to its gateway with **no
  Authorization header**, so the key never enters the Sprite.
  Docs: https://docs.fly.io/sprites/concepts/connectors
- The sweep reads `/users/{u}/repos`, assigned-issue search and
  review-requested PR search. Usernames are regex-validated, results
  cached 300s, errors stated plainly. Outside a Sprite the page says
  so instead of pretending.
- Owner mode files the morning brief as a GitHub issue through the
  connector, idempotently (one issue per day, updated in place),
  then reads it back to verify title and body.
- Deterministic rules, stdlib Python, one file. No model call, no
  paid API, no JavaScript framework. It recommends; only the owner
  approves, sends or pays.
- Visitors are read-only. Owner controls sit behind a token unlock;
  private items never render for visitors.

## Check it yourself

| Endpoint | What it shows |
|---|---|
| `GET /` | The night shift, brief form |
| `GET /?user=<github-username>` | Live morning brief for that user |
| `GET /api/shift?user=<github-username>` | The brief as JSON |
| `GET /health` | `{"ok": true, "audit_valid": ...}` |
| `GET /api/evidence` | Each claim proven or not, honestly |
| `GET /api/brief` | Owner agent brief as JSON |

## Run locally

```bash
PROOFELF_LOCAL_DEMO=1 python3 agent.py   # http://127.0.0.1:8080
python3 -m unittest discover -s tests    # 82 tests
```

Outside a Sprite the connector sweep is unavailable and the page
says so. Never set `PROOFELF_LOCAL_DEMO=1` on the Sprite — it
disables the owner token.

## Cost and deadline (Rp0, exactly)

Rp0 means the **$1 Fly welcome credit with no card**. The recurring
$5/month credit requires a card and is not used.

Hack-mas rules: https://fly.io/hackmas/ — deadline wording ("before
midnight PST on Friday, January 1, 2027") is ambiguous, so the safe
target is submit before **1 Jan 2027 15:00 WIB**, aiming 14:00 WIB.

## Limits, stated plainly

- Deterministic sweep, not AI reasoning. No model is called.
- The brief covers public GitHub data for visitors; owner filing
  uses the owner's connector and repo.
- Audit hash-chain is internal consistency, not tamper-proofing.
- Evidence receipts are unsigned state: anyone who can write the state file
  can forge a receipt; it is not independent attestation.
- Box connector is off; GitHub is the one connector.
- Rp0 is inside the $1 welcome credit, not free forever.

MIT licensed — see [LICENSE](LICENSE).
