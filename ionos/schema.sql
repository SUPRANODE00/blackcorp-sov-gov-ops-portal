-- MariaDB schema for the provenance ingest endpoint (IONOS).
-- Erik Ivan Rivera, DBA D3M13N 𖤐 CAPSULECRAFT.
-- STATUS: NOT DEPLOYED as of 2026-12-16. Import via phpMyAdmin as Erik's
-- own step (see README-DEPLOY.md). Mirrors the Termux SQLite table exactly,
-- plus received_at for server-side receipt bookkeeping.

CREATE TABLE IF NOT EXISTS provenance_chains (
    trace_id              VARCHAR(128) NOT NULL,
    origin_master_id      VARCHAR(128) NOT NULL,
    origin_compartment_id VARCHAR(128) NOT NULL,
    fencing_epoch         INT NOT NULL,
    monotonic_seq         BIGINT NOT NULL,
    chain_root_digest     VARCHAR(256) NOT NULL DEFAULT '',
    hop_count             INT NOT NULL DEFAULT 0,
    verified              TINYINT(1) NOT NULL DEFAULT 1,
    chain_json            LONGTEXT NOT NULL,
    recorded_at           VARCHAR(64) NOT NULL,
    forwarded_at          VARCHAR(64) NULL,
    received_at           TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (trace_id),
    KEY idx_epoch_seq (fencing_epoch, monotonic_seq)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
