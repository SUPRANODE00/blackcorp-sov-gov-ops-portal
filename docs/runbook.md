# Runbook — provenance pipeline (Termux)

Erik Ivan Rivera, DBA D3M13N 𖤐 CAPSULECRAFT. This is Erik's 2026-12-16
Termux workflow, cleaned up. Posture: `external_actions_enabled=false`;
`forward` is dry-run by default and `--execute` needs human approval.
The bearer token comes only from the `YGG_MCP_TOKEN` environment variable
in Termux — never from chat, never committed, never printed.

## Ground truth (2026-12-16)

- Termux dir `~/blackcorp-sov-gov-ops-portal`, SQLite `ops_pipeline_v2.db`.
- Tables: `biometric_residency_policies`, `houston_spatial_barriers`,
  `module_transfers`, `nodes`, `organic_endpoints`, `provenance_chains`,
  `raw_stream_detections`, `residency_audit_events`, `ui_depth_windows`.
- 3 provenance chains total. `trace-20261208-01` (epoch 1, seq 1) marked
  forwarded locally at `2026-12-16T16:17:45Z`. Still unforwarded:
  `trace-20261208-03` (seq 2) and `tr-inv-vtwin-001` (seq 5).
- Ingest endpoint `https://houstonsataniccouncil.com/api/provenance_ingest.php`
  returned **404 `No input file specified.`** for both pending traces
  (sent=0, failed=2). The endpoint is **not deployed**; deploying it on
  IONOS is Erik's step (`ionos/README-DEPLOY.md`).
- The sample hop signature `c2lnbmF0dXJl` is a **placeholder** (it decodes
  to the word "signature"), not verified Ed25519 crypto.

## Workflow

```sh
cd ~/blackcorp-sov-gov-ops-portal

# 1. Status — tables, totals, per-chain FORWARDED/PENDING
python3 src/provenance_forwarder.py status

# 2. Export unforwarded chains (ordered by fencing_epoch, monotonic_seq)
python3 src/provenance_forwarder.py export-unforwarded
#    -> unforwarded_provenance_chains.json

# 3. Dry-run — prints what WOULD be posted, sends nothing
python3 src/provenance_forwarder.py forward

# 4. Execute — only after human approval, token set in Termux only
export YGG_MCP_TOKEN='...'        # never paste this value into chat/git
python3 src/provenance_forwarder.py forward --execute
```

Rules enforced by the forwarder:

- `forwarded_at` is set **only** for traces that received HTTP 2xx.
  404/401/5xx/network errors leave rows unforwarded for the next run.
- Endpoint override: `YGG_PROVENANCE_INGEST_URL` env var (defaults to the
  houstonsataniccouncil.com URL above).
- Exit code 0 on dry-run/full success, 1 if any record failed.
- The token is never echoed in output, summaries, or the export file.

## Troubleshooting

| Symptom | Meaning | Fix |
|---|---|---|
| `HTTP_ERR ... code=404 body=No input file specified.` | Endpoint file not on IONOS yet (the 2026-12-16 state) | Deploy per `ionos/README-DEPLOY.md`, then re-run |
| `code=401` | Token mismatch | `YGG_MCP_TOKEN` in Termux must equal the server config token above the web root |
| `code=503 ingest_not_configured` | Server config missing/unreadable | Create the config above the web root; check `PROVENANCE_INGEST_CONFIG` |
| `URL_ERR` | DNS/TLS/connectivity | Check Termux network; retry — rows stay unforwarded |
| Duplicate POST returns 200 `duplicate` | Already stored (idempotent on `trace_id`) | None — safe; row is marked forwarded locally |

## Fresh database

```sh
python3 src/provenance_forwarder.py --db ops_pipeline_v2.db init-db
sqlite3 ops_pipeline_v2.db < examples/seed_sample.sql   # optional sample
```
