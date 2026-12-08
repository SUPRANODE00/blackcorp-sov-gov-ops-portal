import datetime
import fnmatch
import json
import sqlite3
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

REPO_DIR = Path(__file__).resolve().parent
DB_PATH = str(REPO_DIR / "ops_pipeline_v2.db")
VERIFIER_SCRIPT = REPO_DIR / "verify_forensic.py"

app = FastAPI(
    title="BlackCorp Telemetry, O-RAN, Governance & Forensic API",
    version="2.1.0",
)


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db() -> None:
    schema_file = REPO_DIR / "schema_v2.sql"
    if schema_file.exists():
        with get_conn() as conn:
            conn.executescript(schema_file.read_text(encoding="utf-8"))


@app.on_event("startup")
def on_startup() -> None:
    init_db()


class ActivateNodeRequest(BaseModel):
    label: str = "Active Telemetry Node"
    role: str = "edge-node"
    rat_mode: str = "O-RAN"
    compartment_id: str = "comp-local-primary"
    active: bool = True


class OrganicEndpointRequest(BaseModel):
    endpoint_uri: str = Field(..., min_length=3)
    transport: Literal["mqtt", "ws", "grpc", "unix", "udp", "https"] = "ws"
    active: bool = True
    metadata: dict[str, Any] = Field(default_factory=dict)


class StreamDetectionRequest(BaseModel):
    node_id: str
    source_uri: str
    stream_protocol: str = "raw-iq"
    rat_layer: str = "O-RAN-7.2x"
    confidence: float = Field(default=0.95, ge=0.0, le=1.0)
    active: bool = True


class DepthWindowDiscoveryRequest(BaseModel):
    node_id: str
    base_depth: int = Field(default=1, ge=1, le=32)
    multiplier_fold: int = Field(default=2, ge=1, le=64)
    scale_by_active_streams: bool = True


class ModuleStateSnapshotModel(BaseModel):
    snapshot_id: str = Field(..., min_length=1)
    module_id: str = Field(..., min_length=1)
    module_version: str = Field(..., min_length=1)
    source_compartment_id: str = Field(..., min_length=1)
    target_compartment_id: str = Field(..., min_length=1)
    fencing_epoch: int = Field(..., ge=1)
    lease_token: str = Field(..., min_length=16)
    serialized_state_b64: str = Field(..., min_length=1)
    state_schema_version: str = "v1"
    sha256_checksum: str = Field(..., pattern=r"^[a-f0-9]{64}$")
    captured_at: str


class SustainmentCheckModel(BaseModel):
    liveness_ok: bool
    state_checksum_verified: bool
    observed_latency_ms: int = Field(..., ge=0)
    max_allowed_latency_ms: int = Field(..., ge=1)
    oscillator_jitter_ms: float = Field(default=0.0, ge=0.0)
    failure_reason: str = ""


class ModuleTransferEnvelopeModel(BaseModel):
    transfer_id: str = Field(..., min_length=8)
    phase: Literal[
        "QUIESCING",
        "SNAPSHOT_READY",
        "HANDOFF_COMMITTED",
        "SUSTAINING",
        "COMPLETED",
        "ROLLED_BACK",
    ]
    snapshot: ModuleStateSnapshotModel
    sustainment: SustainmentCheckModel
    sustain_window_ms: int = Field(default=1000, ge=100)
    rollback_triggered: bool = False
    updated_at: str


class ProvenanceHopModel(BaseModel):
    hop_index: int = Field(..., ge=0)
    actor_id: str = Field(..., min_length=1)
    role: Literal[
        "ZENITH_AXIS",
        "MASTER",
        "COMPARTMENT_CONTROLLER",
        "INTRINSIC_REGULATOR",
    ]
    compartment_id: str = Field(..., min_length=1)
    epoch: int = Field(..., ge=1)
    action_scope: str = ""
    parent_hop_digest: str = ""
    signature_alg: Literal["Ed25519", "ECDSA-P256"]
    signature_b64: str = Field(..., min_length=1)
    issued_at: str


class ProvenanceChainModel(BaseModel):
    trace_id: str = Field(..., min_length=8)
    origin_master_id: str = Field(..., min_length=1)
    origin_compartment_id: str = Field(..., min_length=1)
    fencing_epoch: int = Field(..., ge=1)
    monotonic_seq: int = Field(..., ge=1)
    chain_root_digest: str = ""
    hops: list[ProvenanceHopModel] = Field(..., min_length=1)


class BiometricResidencyRuleModel(BaseModel):
    rule_id: str = Field(..., min_length=1)
    asset_kind: Literal[
        "RAW_EEG_EMG",
        "GAZE_COORDINATES",
        "VOCAL_BREATH_AUDIO",
        "CALIBRATION_PROFILE",
    ]
    required_scope: Literal[
        "LOCAL_COMPARTMENT_ONLY",
        "LOCAL_DEVICE_TRUSTED",
        "AGGREGATED_OPT_IN",
    ]
    allowed_compartment_ids: list[str] = Field(default_factory=list)
    denied_destination_patterns: list[str] = Field(default_factory=list)
    allow_external_network_egress: bool = False
    require_explicit_user_grant: bool = True


class BiometricResidencyPolicyModel(BaseModel):
    policy_id: str = Field(..., min_length=4)
    policy_version: int = Field(..., ge=1)
    owner_compartment_id: str = Field(..., min_length=1)
    default_deny_unlisted_destinations: Literal[True] = True
    effective_at: str
    rules: list[BiometricResidencyRuleModel] = Field(..., min_length=1)


class ResidencyEnforcementCheckRequest(BaseModel):
    policy_id: str
    asset_kind: Literal[
        "RAW_EEG_EMG",
        "GAZE_COORDINATES",
        "VOCAL_BREATH_AUDIO",
        "CALIBRATION_PROFILE",
    ]
    source_compartment_id: str
    destination_target: str
    is_external_network: bool = False
    has_explicit_user_grant: bool = False
    provenance_trace_id: str = ""


@app.post("/nodes/{node_id}/activate")
def set_node_active_status(node_id: str, payload: ActivateNodeRequest) -> dict[str, Any]:
    now = utc_now()
    status_str = "active" if payload.active else "inactive"
    active_int = 1 if payload.active else 0

    with get_conn() as conn:
        existing = conn.execute("SELECT node_id FROM nodes WHERE node_id = ?", (node_id,)).fetchone()
        if existing:
            conn.execute(
                """
                UPDATE nodes
                SET label = ?, role = ?, rat_mode = ?, compartment_id = ?,
                    status = ?, is_active = ?, updated_at = ?
                WHERE node_id = ?
                """,
                (
                    payload.label,
                    payload.role,
                    payload.rat_mode,
                    payload.compartment_id,
                    status_str,
                    active_int,
                    now,
                    node_id,
                ),
            )
        else:
            conn.execute(
                """
                INSERT INTO nodes (
                    node_id, label, role, status, is_active, rat_mode, compartment_id, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    node_id,
                    payload.label,
                    payload.role,
                    status_str,
                    active_int,
                    payload.rat_mode,
                    payload.compartment_id,
                    now,
                    now,
                ),
            )
        row = dict(conn.execute("SELECT * FROM nodes WHERE node_id = ?", (node_id,)).fetchone())
    return {"ok": True, "node": row}


@app.post("/nodes/{node_id}/endpoints/organic")
def attach_organic_endpoint(node_id: str, payload: OrganicEndpointRequest) -> dict[str, Any]:
    now = utc_now()
    endpoint_id = f"ep-{uuid.uuid4().hex[:10]}"

    with get_conn() as conn:
        node = conn.execute("SELECT * FROM nodes WHERE node_id = ?", (node_id,)).fetchone()
        if not node:
            raise HTTPException(status_code=404, detail=f"Node '{node_id}' not found.")
        if node["is_active"] != 1:
            raise HTTPException(status_code=409, detail=f"Node '{node_id}' is not active.")

        conn.execute(
            """
            INSERT INTO organic_endpoints (
                endpoint_id, node_id, endpoint_uri, transport, active, metadata_json, attached_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                endpoint_id,
                node_id,
                payload.endpoint_uri,
                payload.transport,
                1 if payload.active else 0,
                json.dumps(payload.metadata),
                now,
            ),
        )
        row = dict(conn.execute("SELECT * FROM organic_endpoints WHERE endpoint_id = ?", (endpoint_id,)).fetchone())
    return {"ok": True, "endpoint": row}


@app.post("/streams/detect")
def detect_raw_or_oran_stream(payload: StreamDetectionRequest) -> dict[str, Any]:
    now = utc_now()
    detection_id = f"det-{uuid.uuid4().hex[:10]}"

    with get_conn() as conn:
        node = conn.execute("SELECT node_id FROM nodes WHERE node_id = ?", (payload.node_id,)).fetchone()
        if not node:
            raise HTTPException(status_code=404, detail=f"Node '{payload.node_id}' not found.")

        conn.execute(
            """
            INSERT INTO raw_stream_detections (
                detection_id, node_id, source_uri, stream_protocol, rat_layer, confidence, active, detected_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                detection_id,
                payload.node_id,
                payload.source_uri,
                payload.stream_protocol,
                payload.rat_layer,
                payload.confidence,
                1 if payload.active else 0,
                now,
            ),
        )
        row = dict(
            conn.execute("SELECT * FROM raw_stream_detections WHERE detection_id = ?", (detection_id,)).fetchone()
        )
    return {"ok": True, "detection": row}


@app.post("/ui/depth-window/discover")
def discover_ui_depth_window(payload: DepthWindowDiscoveryRequest) -> dict[str, Any]:
    now = utc_now()
    window_id = f"win-{uuid.uuid4().hex[:10]}"

    with get_conn() as conn:
        node = conn.execute("SELECT node_id FROM nodes WHERE node_id = ?", (payload.node_id,)).fetchone()
        if not node:
            raise HTTPException(status_code=404, detail=f"Node '{payload.node_id}' not found.")

        stream_count = 0
        if payload.scale_by_active_streams:
            stream_count = conn.execute(
                "SELECT COUNT(*) AS cnt FROM raw_stream_detections WHERE node_id = ? AND active = 1",
                (payload.node_id,),
            ).fetchone()["cnt"]

        fold_factor = payload.multiplier_fold * (1 + min(stream_count, 4))
        computed_depth = payload.base_depth * fold_factor

        conn.execute("UPDATE ui_depth_windows SET active = 0 WHERE node_id = ?", (payload.node_id,))
        conn.execute(
            """
            INSERT INTO ui_depth_windows (
                window_id, node_id, base_depth, multiplier_fold, computed_depth, auto_discovered, active, discovered_at
            )
            VALUES (?, ?, ?, ?, ?, 1, 1, ?)
            """,
            (window_id, payload.node_id, payload.base_depth, fold_factor, computed_depth, now),
        )
        row = dict(conn.execute("SELECT * FROM ui_depth_windows WHERE window_id = ?", (window_id,)).fetchone())

    return {
        "ok": True,
        "active_streams_factored": stream_count,
        "ui_depth_window": row,
    }


@app.post("/transfers/module")
def record_module_transfer(envelope: ModuleTransferEnvelopeModel) -> dict[str, Any]:
    now = utc_now()
    snap = envelope.snapshot
    sust = envelope.sustainment

    sustainment_ok = (
        sust.liveness_ok
        and sust.state_checksum_verified
        and sust.observed_latency_ms <= sust.max_allowed_latency_ms
    )
    rollback = envelope.rollback_triggered or not sustainment_ok
    final_phase = "ROLLED_BACK" if rollback else envelope.phase

    payload_dict = envelope.model_dump()
    payload_dict["phase"] = final_phase
    payload_dict["rollback_triggered"] = rollback

    with get_conn() as conn:
        prev = conn.execute(
            "SELECT fencing_epoch FROM module_transfers WHERE module_id = ? ORDER BY fencing_epoch DESC LIMIT 1",
            (snap.module_id,),
        ).fetchone()
        if prev and snap.fencing_epoch < prev["fencing_epoch"]:
            raise HTTPException(
                status_code=409,
                detail=f"Stale fencing_epoch {snap.fencing_epoch} < current {prev['fencing_epoch']}.",
            )

        conn.execute(
            """
            INSERT OR REPLACE INTO module_transfers (
                transfer_id, phase, snapshot_id, module_id, module_version,
                source_compartment_id, target_compartment_id, fencing_epoch,
                lease_token, sha256_checksum, state_schema_version,
                sustain_window_ms, rollback_triggered, envelope_json, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                envelope.transfer_id,
                final_phase,
                snap.snapshot_id,
                snap.module_id,
                snap.module_version,
                snap.source_compartment_id,
                snap.target_compartment_id,
                snap.fencing_epoch,
                snap.lease_token,
                snap.sha256_checksum,
                snap.state_schema_version,
                envelope.sustain_window_ms,
                1 if rollback else 0,
                json.dumps(payload_dict),
                now,
            ),
        )

    return {
        "ok": True,
        "transfer_id": envelope.transfer_id,
        "phase": final_phase,
        "sustainment_ok": sustainment_ok,
        "rollback_triggered": rollback,
    }


@app.post("/provenance/chains")
def submit_provenance_chain(chain: ProvenanceChainModel) -> dict[str, Any]:
    now = utc_now()
    hops_sorted = sorted(chain.hops, key=lambda h: h.hop_index)

    for idx, hop in enumerate(hops_sorted):
        if hop.hop_index != idx:
            raise HTTPException(
                status_code=422,
                detail=f"Non-contiguous hop_index {hop.hop_index} at position {idx}.",
            )
        if hop.epoch > chain.fencing_epoch:
            raise HTTPException(
                status_code=422,
                detail=f"Hop epoch {hop.epoch} exceeds chain fencing_epoch {chain.fencing_epoch}.",
            )

    with get_conn() as conn:
        last = conn.execute(
            """
            SELECT monotonic_seq, fencing_epoch FROM provenance_chains
            WHERE origin_master_id = ?
            ORDER BY monotonic_seq DESC LIMIT 1
            """,
            (chain.origin_master_id,),
        ).fetchone()
        if last and chain.fencing_epoch == last["fencing_epoch"] and chain.monotonic_seq <= last["monotonic_seq"]:
            raise HTTPException(
                status_code=409,
                detail=f"Non-monotonic sequence {chain.monotonic_seq} <= previous {last['monotonic_seq']}.",
            )

        conn.execute(
            """
            INSERT OR REPLACE INTO provenance_chains (
                trace_id, origin_master_id, origin_compartment_id,
                fencing_epoch, monotonic_seq, chain_root_digest,
                hop_count, verified, chain_json, recorded_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
            """,
            (
                chain.trace_id,
                chain.origin_master_id,
                chain.origin_compartment_id,
                chain.fencing_epoch,
                chain.monotonic_seq,
                chain.chain_root_digest,
                len(hops_sorted),
                json.dumps(chain.model_dump()),
                now,
            ),
        )

    return {
        "ok": True,
        "trace_id": chain.trace_id,
        "hop_count": len(hops_sorted),
        "verified": True,
    }


@app.post("/residency/policies")
def upsert_residency_policy(policy: BiometricResidencyPolicyModel) -> dict[str, Any]:
    with get_conn() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO biometric_residency_policies (
                policy_id, policy_version, owner_compartment_id,
                default_deny_unlisted_destinations, active, effective_at, policy_json
            )
            VALUES (?, ?, ?, ?, 1, ?, ?)
            """,
            (
                policy.policy_id,
                policy.policy_version,
                policy.owner_compartment_id,
                1 if policy.default_deny_unlisted_destinations else 0,
                policy.effective_at,
                json.dumps(policy.model_dump()),
            ),
        )
    return {"ok": True, "policy_id": policy.policy_id, "active": True}


@app.post("/residency/enforce")
def enforce_biometric_residency(req: ResidencyEnforcementCheckRequest) -> dict[str, Any]:
    now = utc_now()
    event_id = f"res-{uuid.uuid4().hex[:10]}"

    with get_conn() as conn:
        pol_row = conn.execute(
            "SELECT * FROM biometric_residency_policies WHERE policy_id = ? AND active = 1",
            (req.policy_id,),
        ).fetchone()
        if not pol_row:
            raise HTTPException(status_code=404, detail=f"Active residency policy '{req.policy_id}' not found.")

        policy = json.loads(pol_row["policy_json"])
        matching_rules = [r for r in policy["rules"] if r["asset_kind"] == req.asset_kind]

        decision = "DENY_OUTSOURCING"
        rule_id = "DEFAULT_DENY"
        reason = f"No matching rule for asset_kind={req.asset_kind}; default deny enforced."

        for rule in matching_rules:
            rule_id = rule["rule_id"]
            if any(fnmatch.fnmatch(req.destination_target, pat) for pat in rule.get("denied_destination_patterns", [])):
                decision = "DENY_OUTSOURCING"
                reason = f"Destination '{req.destination_target}' matches denied pattern in rule '{rule_id}'."
                break
            if req.is_external_network and not rule.get("allow_external_network_egress", False):
                decision = "DENY_OUTSOURCING"
                reason = f"External network egress denied by rule '{rule_id}'."
                break
            if rule.get("require_explicit_user_grant", True) and not req.has_explicit_user_grant:
                decision = "QUARANTINE"
                reason = f"Missing explicit user grant for asset_kind={req.asset_kind}; quarantined."
                break
            if (
                rule["required_scope"] == "LOCAL_COMPARTMENT_ONLY"
                and req.destination_target != req.source_compartment_id
            ):
                decision = "DENY_OUTSOURCING"
                reason = "Asset restricted to LOCAL_COMPARTMENT_ONLY."
                break
            if rule.get("allowed_compartment_ids") and req.destination_target not in rule["allowed_compartment_ids"]:
                decision = "DENY_OUTSOURCING"
                reason = f"Destination '{req.destination_target}' not in allowed_compartment_ids."
                break

            decision = "ALLOW"
            reason = ""
            break

        conn.execute(
            """
            INSERT INTO residency_audit_events (
                event_id, policy_id, rule_id, asset_kind, source_compartment_id,
                destination_target, decision, denial_reason, provenance_trace_id, evaluated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                req.policy_id,
                rule_id,
                req.asset_kind,
                req.source_compartment_id,
                req.destination_target,
                decision,
                reason,
                req.provenance_trace_id,
                now,
            ),
        )

    return {
        "ok": True,
        "event_id": event_id,
        "decision": decision,
        "rule_id": rule_id,
        "denial_reason": reason,
    }


def run_forensic_check() -> dict[str, Any]:
    if not VERIFIER_SCRIPT.exists():
        return {"available": False, "passed": False, "detail": "verify_forensic.py missing"}
    proc = subprocess.run(
        [sys.executable, str(VERIFIER_SCRIPT)],
        cwd=str(REPO_DIR),
        capture_output=True,
        text=True,
    )
    return {
        "available": True,
        "passed": proc.returncode == 0,
        "exit_code": proc.returncode,
        "output": (proc.stdout or proc.stderr).strip(),
    }


@app.post("/forensic/verify")
def verify_forensic_endpoint(write_report: bool = True) -> dict[str, Any]:
    if not VERIFIER_SCRIPT.exists():
        raise HTTPException(status_code=404, detail="verify_forensic.py not found in repository.")
    cmd = [sys.executable, str(VERIFIER_SCRIPT)]
    if write_report:
        cmd.append("--report-json")
    proc = subprocess.run(cmd, cwd=str(REPO_DIR), capture_output=True, text=True)
    return {
        "ok": proc.returncode == 0,
        "exit_code": proc.returncode,
        "output": (proc.stdout or proc.stderr).strip(),
    }


@app.get("/troubleshoot/{node_id}")
def troubleshoot_node(node_id: str) -> dict[str, Any]:
    with get_conn() as conn:
        node = conn.execute("SELECT * FROM nodes WHERE node_id = ?", (node_id,)).fetchone()
        if not node:
            raise HTTPException(status_code=404, detail=f"Node '{node_id}' not found.")

        endpoints = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM organic_endpoints WHERE node_id = ? ORDER BY attached_at DESC",
                (node_id,),
            ).fetchall()
        ]
        streams = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM raw_stream_detections WHERE node_id = ? ORDER BY detected_at DESC",
                (node_id,),
            ).fetchall()
        ]
        windows = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM ui_depth_windows WHERE node_id = ? ORDER BY discovered_at DESC",
                (node_id,),
            ).fetchall()
        ]
        rollbacks = [
            dict(r)
            for r in conn.execute(
                "SELECT transfer_id, module_id, phase, rollback_triggered, updated_at FROM module_transfers WHERE rollback_triggered = 1 ORDER BY updated_at DESC",
            ).fetchall()
        ]
        denials = [
            dict(r)
            for r in conn.execute(
                "SELECT event_id, policy_id, asset_kind, destination_target, decision, denial_reason, evaluated_at FROM residency_audit_events WHERE decision != 'ALLOW' ORDER BY evaluated_at DESC LIMIT 20",
            ).fetchall()
        ]

    forensic_status = run_forensic_check()
    diagnostics: list[str] = []
    if node["is_active"] != 1:
        diagnostics.append("Node is not marked active.")
    if not [e for e in endpoints if e["active"] == 1]:
        diagnostics.append("No active organic node-endpoints attached.")
    if not [s for s in streams if s["active"] == 1]:
        diagnostics.append("No active raw or RAT / O-RAN streams detected.")
    if not [w for w in windows if w["active"] == 1]:
        diagnostics.append("No active auto-discovered UI depth window configured.")
    if not forensic_status["passed"]:
        diagnostics.append("Forensic manifest verification failed.")
    if rollbacks:
        diagnostics.append(f"{len(rollbacks)} module transfer rollback(s) recorded.")
    if denials:
        diagnostics.append(f"{len(denials)} recent biometric residency denial/quarantine event(s) recorded.")

    return {
        "node": dict(node),
        "healthy": len(diagnostics) == 0,
        "diagnostics": diagnostics,
        "forensic_integrity": forensic_status,
        "active_endpoints_count": sum(1 for e in endpoints if e["active"] == 1),
        "active_streams_count": sum(1 for s in streams if s["active"] == 1),
        "active_depth_window": next((w for w in windows if w["active"] == 1), None),
        "recent_rollbacks": rollbacks,
        "recent_residency_blocks": denials,
    }
