-- Seed reproducing the 3 provenance chains observed in Erik's Termux
-- ops_pipeline_v2.db on 2026-12-16. Erik Ivan Rivera, DBA D3M13N 𖤐 CAPSULECRAFT.
--
-- HONESTY LABELS:
-- * signature_b64 'c2lnbmF0dXJl' decodes to the literal word "signature" —
--   it is a PLACEHOLDER, not a verified Ed25519 signature. Do not treat any
--   chain here as cryptographically verified.
-- * trace-20261208-01 was marked forwarded in Termux at
--   2026-12-16T16:17:45.064184+00:00 by Erik's local UPDATE. That marking is
--   a local bookkeeping state; the remote ingest endpoint was NOT deployed
--   (404 "No input file specified." on 2026-12-16), so no remote receipt is
--   claimed for any chain.
-- * chain_json bodies for trace-20261208-03 and tr-inv-vtwin-001 were not in
--   the transcript; minimal bodies below are reconstructed placeholders in
--   the same shape, marked "reconstructed": true.

CREATE TABLE IF NOT EXISTS provenance_chains (
    trace_id              TEXT PRIMARY KEY,
    origin_master_id      TEXT NOT NULL,
    origin_compartment_id TEXT NOT NULL,
    fencing_epoch         INTEGER NOT NULL,
    monotonic_seq         INTEGER NOT NULL,
    chain_root_digest     TEXT NOT NULL DEFAULT '',
    hop_count             INTEGER NOT NULL DEFAULT 0,
    verified              INTEGER NOT NULL DEFAULT 1,
    chain_json            TEXT NOT NULL,
    recorded_at           TEXT NOT NULL,
    forwarded_at          TEXT
);

INSERT OR REPLACE INTO provenance_chains VALUES (
  'trace-20261208-01', 'master-root-01', 'comp-local-primary', 1, 1,
  'root-digest-sha256', 1, 1,
  '{"trace_id": "trace-20261208-01", "origin_master_id": "master-root-01", "origin_compartment_id": "comp-local-primary", "fencing_epoch": 1, "monotonic_seq": 1, "chain_root_digest": "root-digest-sha256", "hops": [{"hop_index": 0, "actor_id": "zenith-01", "role": "ZENITH_AXIS", "compartment_id": "comp-local-primary", "epoch": 1, "action_scope": "directive.emit", "parent_hop_digest": "", "signature_alg": "Ed25519", "signature_b64": "c2lnbmF0dXJl", "signature_note": "PLACEHOLDER - not verified crypto", "issued_at": "2026-12-08T21:07:00Z"}]}',
  '2026-12-08T21:07:18.126519+00:00',
  '2026-12-16T16:17:45.064184+00:00'
);

INSERT OR REPLACE INTO provenance_chains VALUES (
  'trace-20261208-03', 'master-root-01', 'comp-local-primary', 1, 2,
  '', 1, 1,
  '{"trace_id": "trace-20261208-03", "origin_master_id": "master-root-01", "origin_compartment_id": "comp-local-primary", "fencing_epoch": 1, "monotonic_seq": 2, "reconstructed": true, "hops": []}',
  '2026-12-08T21:20:24.922857+00:00',
  NULL
);

INSERT OR REPLACE INTO provenance_chains VALUES (
  'tr-inv-vtwin-001', 'master-01', 'comp-local-primary', 1, 5,
  '', 1, 1,
  '{"trace_id": "tr-inv-vtwin-001", "origin_master_id": "master-01", "origin_compartment_id": "comp-local-primary", "fencing_epoch": 1, "monotonic_seq": 5, "reconstructed": true, "hops": []}',
  '2026-12-16T15:01:36Z',
  NULL
);
