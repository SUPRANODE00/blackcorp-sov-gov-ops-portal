# IONOS deploy — provenance ingest endpoint

**Status: NOT DEPLOYED.** On 2026-12-16, POSTs to
`https://houstonsataniccouncil.com/api/provenance_ingest.php` returned
HTTP 404 `No input file specified.` for both pending traces
(`trace-20261208-03`, `tr-inv-vtwin-001`; sent=0, failed=2).
Muse has no IONOS access — every step below is Erik's own
Termux/SFTP/phpMyAdmin work. No secret belongs in this repository or in chat;
the token and DB credentials live only in Termux environment variables and in
a server config file **above the web root**.

## 1. Create the table (phpMyAdmin)

1. Open phpMyAdmin for the houstonsataniccouncil.com MariaDB database.
2. Import `ionos/schema.sql` (creates `provenance_chains`, mirroring the
   Termux SQLite table plus `received_at`).

## 2. Server-only config above the web root

Create `private/provenance_ingest_config.php` **outside** the public web
root (adjust the path in `api/provenance_ingest.php` or set the
`PROVENANCE_INGEST_CONFIG` environment variable to its location):

```php
<?php
return [
    'token'   => 'REPLACE_WITH_A_LONG_RANDOM_TOKEN', // same value as Termux YGG_MCP_TOKEN
    'dsn'     => 'mysql:host=localhost;dbname=YOUR_DB;charset=utf8mb4',
    'db_user' => 'YOUR_DB_USER',
    'db_pass' => 'YOUR_DB_PASSWORD',
];
```

Generate the token on the server or in Termux (e.g. `openssl rand -hex 32`).
Never paste it into chat, git, or this repo.

## 3. Upload the endpoint (SFTP from Termux)

```sh
# In Termux, from your local checkout of this repo:
sftp YOUR_IONOS_USER@YOUR_IONOS_HOST
# then, inside sftp:
mkdir api            # if it does not exist yet, inside the web root
put ionos/api/provenance_ingest.php api/provenance_ingest.php
```

The resulting public URL must be exactly
`https://houstonsataniccouncil.com/api/provenance_ingest.php`.
A plain GET should now return JSON `{"ok":false,"error":"method_not_allowed"}`
(HTTP 405) instead of the 404 — that confirms the file is live.

## 4. Forward the 2 pending traces from Termux

```sh
cd ~/blackcorp-sov-gov-ops-portal
export YGG_MCP_TOKEN='the same token as the server config'   # Termux only
python3 src/provenance_forwarder.py export-unforwarded
python3 src/provenance_forwarder.py forward            # dry-run, sends nothing
python3 src/provenance_forwarder.py forward --execute  # human approval, then POST
```

Expected on success: `OK trace_id=trace-20261208-03 status=201`,
`OK trace_id=tr-inv-vtwin-001 status=201`, `SUMMARY total=2 sent=2 failed=0`,
and both rows get `forwarded_at` set locally (only 2xx responses mark rows;
a 404 leaves them unforwarded, exactly as on 2026-12-16).

## 5. Verify

- phpMyAdmin: `SELECT trace_id, fencing_epoch, monotonic_seq, received_at FROM provenance_chains;`
- Termux: `python3 src/provenance_forwarder.py status` → `unforwarded: 0`.

Re-running `--execute` is safe: the endpoint is idempotent on `trace_id`
(duplicate POST returns 200 `{"status":"duplicate"}`).
