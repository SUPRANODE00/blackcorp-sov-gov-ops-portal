# BLACKCORP SOV-GOV OPS PORTAL — Provenance Pipeline

**Erik Ivan Rivera, DBA D3M13N 𖤐 CAPSULECRAFT**

Local-first provenance-chain pipeline: Termux SQLite (`ops_pipeline_v2.db`)
→ JSON export → HTTPS ingest → IONOS PHP/MariaDB. Built from Erik's live
Termux session of 2026-12-16, with every state labelled honestly —
nothing here claims a live ingest that has not happened.

- Portal: https://supranode00.github.io/blackcorp-sov-gov-ops-portal/
- Repository: https://github.com/SUPRANODE00/blackcorp-sov-gov-ops-portal
  (public fork of `commoncrossings/blackcorp-sov-gov-ops-portal`)

This portal/forwarder pack is an **integration into the existing
repository**, not a replacement. The existing root files —
`pipeline_api_v2.py`, `pipeline_api_stdlib.py`, `schema_v2.sql`,
`forensic_manifest.json` / `forensic_manifest.md`, `verify_forensic.py`,
`sync_forensic.sh`, `evidence_staging/`, `proto/`, `.gitignore` — are
referenced, not duplicated or overwritten. `README.md`, `index.html`, and
`health.json` are new; the forwarder lives at `src/provenance_forwarder.py`,
the IONOS pack under `ionos/`, with `docs/runbook.md`, `examples/`, and
`tests/` alongside.

> ⚠️ **For Erik's review:** `ops_pipeline_v2.db` (77 KB) is already
> committed in this public repository. This pack does not delete or modify
> it, but a committed live database can expose whatever rows it contains to
> anyone. Erik should review its contents and decide whether to keep it
> public, scrub it, or remove it from history — that decision and any
> history rewrite are his.

## Status (ground truth, 2026-12-16)

| Item | State |
|---|---|
| Termux database `ops_pipeline_v2.db` | **CACHED** — 9 tables observed in Erik's session |
| Provenance chains | 3 total: 1 FORWARDED (locally marked 2026-12-16T16:17:45Z), 2 PENDING |
| Pending traces | `trace-20261208-03` (seq 2), `tr-inv-vtwin-001` (seq 5) |
| Ingest endpoint `houstonsataniccouncil.com/api/provenance_ingest.php` | **UNAVAILABLE** — HTTP 404 `No input file specified.`, sent=0 failed=2; **not deployed** |
| Hop signatures | **PLACEHOLDER** — sample `c2lnbmF0dXJl` decodes to "signature"; not verified crypto |
| Forwarder | Dry-run by default; `--execute` requires human approval |

## What's inside

- `index.html` — self-contained status portal (no external CDNs): tables,
  schema, chain states, endpoint status, architecture flow, copyable
  Termux commands.
- `src/provenance_forwarder.py` — stdlib-only CLI: `init-db`, `status`,
  `export-unforwarded`, `forward` (dry-run default; marks `forwarded_at`
  only on HTTP 2xx; token only from `YGG_MCP_TOKEN` env, never printed).
- `ionos/` — deploy-ready ingest endpoint (`api/provenance_ingest.php`),
  MariaDB `schema.sql`, and `README-DEPLOY.md` with Erik's exact
  Termux/SFTP/phpMyAdmin steps. **Not deployed** — IONOS deployment is
  Erik's own step; Muse has no IONOS access.
- `examples/` — seed SQL reproducing the 3 observed chains and the
  2-record unforwarded export.
- `docs/runbook.md` — the cleaned-up Termux workflow + 404 troubleshooting.
- `tests/` — unittest suite with a local stub server (no real endpoint
  is ever contacted by tests).
- Existing repo components this builds on (unchanged): `pipeline_api_v2.py`
  / `pipeline_api_stdlib.py` (pipeline API), `schema_v2.sql` (database
  schema), `forensic_manifest.json` / `.md` + `verify_forensic.py` +
  `sync_forensic.sh` (forensic manifest tooling), `evidence_staging/` and
  `proto/`.

## Quick start (Termux)

```sh
cd ~/blackcorp-sov-gov-ops-portal
python3 src/provenance_forwarder.py status
python3 src/provenance_forwarder.py export-unforwarded
python3 src/provenance_forwarder.py forward            # dry-run
# after deploying ionos/ and setting the token in Termux only:
python3 src/provenance_forwarder.py forward --execute
```

## Boundaries

- **No secrets in this repo.** The bearer token and DB credentials live only
  in Termux environment variables and a server config file above the web
  root. Never paste them into chat or git.
- `external_actions_enabled=false` by default; sending requires the
  explicit `--execute` flag after human approval.
- The endpoint is **not deployed** until Erik completes
  `ionos/README-DEPLOY.md`; until then both pending traces stay PENDING.
- Placeholder signatures are labelled as such and are never presented as
  verified cryptography.

## Community & sponsors

Contributions welcome — see `CONTRIBUTING.md`. Sponsors who want to support
D3M13N 𖤐 CAPSULECRAFT development and be recognized here: see `SPONSOR.md`
and open a sponsor-inquiry issue. No payment links or amounts are published
until Erik sets them himself.

## License

MIT — Copyright (c) 2026 Erik Ivan Rivera, DBA D3M13N 𖤐 CAPSULECRAFT.
Cite via `CITATION.cff`.
