CREATE TABLE IF NOT EXISTS nodes (
    node_id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    role TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    is_active INTEGER NOT NULL DEFAULT 1,
    rat_mode TEXT NOT NULL DEFAULT 'O-RAN',
    compartment_id TEXT NOT NULL DEFAULT 'comp-local-primary',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS organic_endpoints (
    endpoint_id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL REFERENCES nodes(node_id) ON DELETE CASCADE,
    endpoint_uri TEXT NOT NULL,
    transport TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    attached_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS raw_stream_detections (
    detection_id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL REFERENCES nodes(node_id) ON DELETE CASCADE,
    source_uri TEXT NOT NULL,
    stream_protocol TEXT NOT NULL,
    rat_layer TEXT NOT NULL DEFAULT 'O-RAN-7.2x',
    confidence REAL NOT NULL DEFAULT 1.0,
    active INTEGER NOT NULL DEFAULT 1,
    detected_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS ui_depth_windows (
    window_id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL REFERENCES nodes(node_id) ON DELETE CASCADE,
    base_depth INTEGER NOT NULL DEFAULT 1,
    multiplier_fold INTEGER NOT NULL DEFAULT 2,
    computed_depth INTEGER NOT NULL DEFAULT 2,
    auto_discovered INTEGER NOT NULL DEFAULT 1,
    active INTEGER NOT NULL DEFAULT 1,
    discovered_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS module_transfers (
    transfer_id TEXT PRIMARY KEY,
    phase TEXT NOT NULL,
    snapshot_id TEXT NOT NULL,
    module_id TEXT NOT NULL,
    module_version TEXT NOT NULL,
    source_compartment_id TEXT NOT NULL,
    target_compartment_id TEXT NOT NULL,
    fencing_epoch INTEGER NOT NULL,
    lease_token TEXT NOT NULL,
    sha256_checksum TEXT NOT NULL,
    state_schema_version TEXT NOT NULL DEFAULT 'v1',
    sustain_window_ms INTEGER NOT NULL DEFAULT 1000,
    rollback_triggered INTEGER NOT NULL DEFAULT 0,
    envelope_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS provenance_chains (
    trace_id TEXT PRIMARY KEY,
    origin_master_id TEXT NOT NULL,
    origin_compartment_id TEXT NOT NULL,
    fencing_epoch INTEGER NOT NULL,
    monotonic_seq INTEGER NOT NULL,
    chain_root_digest TEXT NOT NULL DEFAULT '',
    hop_count INTEGER NOT NULL DEFAULT 0,
    verified INTEGER NOT NULL DEFAULT 1,
    chain_json TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS biometric_residency_policies (
    policy_id TEXT PRIMARY KEY,
    policy_version INTEGER NOT NULL,
    owner_compartment_id TEXT NOT NULL,
    default_deny_unlisted_destinations INTEGER NOT NULL DEFAULT 1,
    active INTEGER NOT NULL DEFAULT 1,
    effective_at TEXT NOT NULL,
    policy_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS residency_audit_events (
    event_id TEXT PRIMARY KEY,
    policy_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    asset_kind TEXT NOT NULL,
    source_compartment_id TEXT NOT NULL,
    destination_target TEXT NOT NULL,
    decision TEXT NOT NULL,
    denial_reason TEXT NOT NULL DEFAULT '',
    provenance_trace_id TEXT NOT NULL DEFAULT '',
    evaluated_at TEXT NOT NULL
);

INSERT OR IGNORE INTO nodes (node_id, label, role, status, is_active, rat_mode, compartment_id)
VALUES ('node-oran-01', 'Primary O-RAN & Telemetry Node', 'edge-relay', 'active', 1, 'O-RAN', 'comp-local-primary');

INSERT OR IGNORE INTO ui_depth_windows (window_id, node_id, base_depth, multiplier_fold, computed_depth, auto_discovered, active)
VALUES ('win-default-01', 'node-oran-01', 1, 2, 2, 1, 1);
