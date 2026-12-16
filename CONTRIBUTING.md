# Contributing

Erik Ivan Rivera, DBA D3M13N 𖤐 CAPSULECRAFT welcomes community
contributions to the BLACKCORP SOV-GOV OPS PORTAL provenance pipeline.

Rules that keep the pipeline honest and safe:

1. **No secrets, ever.** No tokens, passwords, DB credentials, MAC
   addresses, or personal identifiers in code, issues, or PRs. The ingest
   token lives only in Termux env vars and a server config above the web
   root.
2. **Honest state labels.** LIVE only for things verified live; CACHED for
   observed snapshots; SIMULATED/PLACEHOLDER for anything not real
   (including the sample hop signature). The IONOS endpoint is NOT
   DEPLOYED until Erik deploys it — never claim otherwise.
3. **Dry-run by default.** Anything that sends data externally must default
   to no-send and require an explicit human-approved flag, mirroring
   `forward --execute`. `external_actions_enabled=false` is the posture.
4. **Tests must pass** (`python3 -m unittest discover -s tests`) and must
   never contact a real endpoint — use a local stub.
5. Keep the portal self-contained: no external CDNs in `index.html`.

Open a community-contribution issue to propose work, or a sponsor-inquiry
issue to support development (see `SPONSOR.md`).
