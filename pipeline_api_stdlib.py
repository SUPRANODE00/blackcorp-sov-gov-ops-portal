import datetime
import fnmatch
import json
import sqlite3
import subprocess
import sys
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

REPO_DIR = Path(__file__).resolve().parent
DB_PATH = str(REPO_DIR / "ops_pipeline_v2.db")
SCHEMA_PATH = REPO_DIR / "schema_v2.sql"
VERIFIER_SCRIPT = REPO_DIR / "verify_forensic.py"


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db() -> None:
    if SCHEMA_PATH.exists():
        with get_conn() as conn:
            conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))


def run_forensic_check(write_report: bool = False) -> dict[str, Any]:
    if not VERIFIER_SCRIPT.exists():
        return {"available": False, "passed": False, "detail": "verify_forensic.py missing"}
    cmd = [sys.executable, str(VERIFIER_SCRIPT)]
    if write_report:
        cmd.append("--report-json")
    proc = subprocess.run(cmd, cwd=str(REPO_DIR), capture_output=True, text=True)
    return {
        "available": True,
        "passed": proc.returncode == 0,
        "exit_code": proc.returncode,
        "output": (proc.stdout or proc.stderr).strip(),
    }


def handle_post(path: str, data: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    parts = [p for p in path.strip("/").split("/") if p]
    now = utc_now()

    if len(parts) == 3 and parts[0] == "nodes" and parts[2] == "activate":
        node_id = parts[1]
        active = bool(data.get("active", True))
        status_str = "active" if active else "inactive"
        active_int = 1 if active else 0
        label = str(data.get("label", "Active Telemetry Node"))
        role = str(data.get("role", "edge-node"))
        rat_mode = str(data.get("rat_mode", "O-RAN"))
        compartment_id = str(data.get("compartment_id", "comp-local-primary"))

        with get_conn() as conn:
            exists = conn.execute("SELECT node_id FROM nodes WHERE node_id = ?", (node_id,)).fetchone()
            if exists:
                conn.execute(
                    """
                    UPDATE nodes
                    SET label = ?, role = ?, rat_mode = ?, compartment_id = ?,
                        status = ?, is_active = ?, updated_at = ?
                    WHERE node_id = ?
                    """,
                    (label, role, rat_mode, compartment_id, status_str, active_int, now, node_id),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO nodes (
                        node_id, label, role, status, is_active, rat_mode, compartment_id, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (node_id, label, role, status_str, active_int, rat_mode, compartment_id, now, now),
                )
            row = dict(conn.execute("SELECT * FROM nodes WHERE node_id = ?", (node_id,)).fetchone())
        return 200, {"ok": True, "node": row}

    if len(parts) == 4 and parts[0] == "nodes" and parts[2] == "endpoints" and parts[3] == "organic":
        node_id = parts[1]
        endpoint_uri = str(data.get("endpoint_uri", "")).strip()
        transport = str(data.get("transport", "ws")).strip()
        active_int = 1 if bool(data.get("active", True)) else 0
        metadata_json = json.dumps(data.get("metadata", {}))
        if not endpoint_uri:
            return 422, {"detail": "endpoint_uri is required"}

        endpoint_id = f"ep-{uuid.uuid4().hex[:10]}"
        with get_conn() as conn:
            node = conn.execute("SELECT * FROM nodes WHERE node_id = ?", (node_id,)).fetchone()
            if not node:
                return 404, {"detail": f"Node '{node_id}' not found."}
            if node["is_active"] != 1:
                return 409, {"detail": f"Node '{node_id}' is not active."}
            conn.execute(
                """
                INSERT INTO organic_endpoints (
                    endpoint_id, node_id, endpoint_uri, transport, active, metadata_json, attached_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (endpoint_id, node_id, endpoint_uri, transport, active_int, metadata_json, now),
            )
            row = dict(conn.execute("SELECT * FROM organic_endpoints WHERE endpoint_id = ?", (endpoint_id,)).fetchone())
        return 200, {"ok": True, "endpoint": row}

    if parts == ["streams", "detect"]:
        node_id = str(data.get("node_id", "")).strip()
        source_uri = str(data.get("source_uri", "")).strip()
        stream_protocol = str(data.get("stream_protocol", "raw-iq")).strip()
        rat_layer = str(data.get("rat_layer", "O-RAN-7.2x")).strip()
        confidence = float(data.get("confidence", 0.95))
        active_int = 1 if bool(data.get("active", True)) else 0
        if not node_id or not source_uri:
            return 422, {"detail": "node_id and source_uri are required"}

        detection_id = f"det-{uuid.uuid4().hex[:10]}"
        with get_conn() as conn:
            node = conn.execute("SELECT node_id FROM nodes WHERE node_id = ?", (node_id,)).fetchone()
            if not node:
                return 404, {"detail": f"Node '{node_id}' not found."}
            conn.execute(
                """
                INSERT INTO raw_stream_detections (
                    detection_id, node_id, source_uri, stream_protocol, rat_layer, confidence, active, detected_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (detection_id, node_id, source_uri, stream_protocol, rat_layer, confidence, active_int, now),
            )
            row = dict(conn.execute("SELECT * FROM raw_stream_detections WHERE detection_id = ?", (detection_id,)).fetchone())
        return 200, {"ok": True, "detection": row}

    if parts == ["ui", "depth-window", "discover"]:
        node_id = str(data.get("node_id", "")).strip()
        base_depth = max(1, int(data.get("base_depth", 1)))
        multiplier_fold = max(1, int(data.get("multiplier_fold", 2)))
        scale_by_streams = bool(data.get("scale_by_active_streams", True))
        if not node_id:
            return 422, {"detail": "node_id is required"}

        window_id = f"win-{uuid.uuid4().hex[:10]}"
        with get_conn() as conn:
            node = conn.execute("SELECT node_id FROM nodes WHERE node_id = ?", (node_id,)).fetchone()
            if not node:
                return 404, {"detail": f"Node '{node_id}' not found."}
            stream_count = 0
            if scale_by_streams:
                stream_count = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM raw_stream_detections WHERE node_id = ? AND active = 1",
                    (node_id,),
                ).fetchone()["cnt"]
            fold_factor = multiplier_fold * (1 + min(stream_count, 4))
            computed_depth = base_depth * fold_factor
            conn.execute("UPDATE ui_depth_windows SET active = 0 WHERE node_id = ?", (node_id,))
            conn.execute(
                """
                INSERT INTO ui_depth_windows (
                    window_id, node_id, base_depth, multiplier_fold, computed_depth, auto_discovered, active, discovered_at
                )
                VALUES (?, ?, ?, ?, ?, 1, 1, ?)
                """,
                (window_id, node_id, base_depth, fold_factor, computed_depth, now),
            )
            row = dict(conn.execute("SELECT * FROM ui_depth_windows WHERE window_id = ?", (window_id,)).fetchone())
        return 200, {"ok": True, "active_streams_factored": stream_count, "ui_depth_window": row}

    if parts == ["transfers", "module"]:
        snap = data.get("snapshot", {})
        sust = data.get("sustainment", {})
        sustainment_ok = (
            bool(sust.get("liveness_ok", False))
            and bool(sust.get("state_checksum_verified", False))
            and int(sust.get("observed_latency_ms", 999999)) <= int(sust.get("max_allowed_latency_ms", 1))
        )
        rollback = bool(data.get("rollback_triggered", False)) or not sustainment_ok
        final_phase = "ROLLED_BACK" if rollback else str(data.get("phase", "SUSTAINING"))
        transfer_id = str(data.get("transfer_id", f"xfer-{uuid.uuid4().hex[:8]}"))
        module_id = str(snap.get("module_id", "unknown-module"))
        fencing_epoch = int(snap.get("fencing_epoch", 1))

        with get_conn() as conn:
            prev = conn.execute(
                "SELECT fencing_epoch FROM module_transfers WHERE module_id = ? ORDER BY fencing_epoch DESC LIMIT 1",
                (module_id,),
            ).fetchone()
            if prev and fencing_epoch < prev["fencing_epoch"]:
                return 409, {"detail": f"Stale fencing_epoch {fencing_epoch} < current {prev['fencing_epoch']}."}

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
                    transfer_id,
                    final_phase,
                    str(snap.get("snapshot_id", "")),
                    module_id,
                    str(snap.get("module_version", "1.0.0")),
                    str(snap.get("source_compartment_id", "")),
                    str(snap.get("target_compartment_id", "")),
                    fencing_epoch,
                    str(snap.get("lease_token", "")),
                    str(snap.get("sha256_checksum", "")),
                    str(snap.get("state_schema_version", "v1")),
                    int(data.get("sustain_window_ms", 1000)),
                    1 if rollback else 0,
                    json.dumps(data),
                    now,
                ),
            )
        return 200, {
            "ok": True,
            "transfer_id": transfer_id,
            "phase": final_phase,
            "sustainment_ok": sustainment_ok,
            "rollback_triggered": rollback,
        }

    if parts == ["provenance", "chains"]:
        trace_id = str(data.get("trace_id", f"trace-{uuid.uuid4().hex[:8]}"))
        origin_master_id = str(data.get("origin_master_id", "master-01"))
        origin_compartment_id = str(data.get("origin_compartment_id", "comp-local-primary"))
        fencing_epoch = int(data.get("fencing_epoch", 1))
        monotonic_seq = int(data.get("monotonic_seq", 1))
        hops = data.get("hops", [])

        with get_conn() as conn:
            last = conn.execute(
                """
                SELECT monotonic_seq, fencing_epoch FROM provenance_chains
                WHERE origin_master_id = ?
                ORDER BY monotonic_seq DESC LIMIT 1
                """,
                (origin_master_id,),
            ).fetchone()
            if last and fencing_epoch == last["fencing_epoch"] and monotonic_seq <= last["monotonic_seq"]:
                return 409, {"detail": f"Non-monotonic sequence {monotonic_seq} <= {last['monotonic_seq']}."}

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
                    trace_id,
                    origin_master_id,
                    origin_compartment_id,
                    fencing_epoch,
                    monotonic_seq,
                    str(data.get("chain_root_digest", "")),
                    len(hops),
                    json.dumps(data),
                    now,
                ),
            )
        return 200, {"ok": True, "trace_id": trace_id, "hop_count": len(hops), "verified": True}

    if parts == ["residency", "policies"]:
        policy_id = str(data.get("policy_id", "")).strip()
        if not policy_id:
            return 422, {"detail": "policy_id is required"}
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
                    policy_id,
                    int(data.get("policy_version", 1)),
                    str(data.get("owner_compartment_id", "comp-local-primary")),
                    1 if bool(data.get("default_deny_unlisted_destinations", True)) else 0,
                    str(data.get("effective_at", now)),
                    json.dumps(data),
                ),
            )
        return 200, {"ok": True, "policy_id": policy_id, "active": True}

    if parts == ["residency", "enforce"]:
        policy_id = str(data.get("policy_id", "")).strip()
        asset_kind = str(data.get("asset_kind", "RAW_EEG_EMG"))
        src_comp = str(data.get("source_compartment_id", ""))
        dest = str(data.get("destination_target", ""))
        is_ext = bool(data.get("is_external_network", False))
        has_grant = bool(data.get("has_explicit_user_grant", False))
        trace_id = str(data.get("provenance_trace_id", ""))
        event_id = f"res-{uuid.uuid4().hex[:10]}"

        with get_conn() as conn:
            pol_row = conn.execute(
                "SELECT * FROM biometric_residency_policies WHERE policy_id = ? AND active = 1",
                (policy_id,),
            ).fetchone()
            if not pol_row:
                return 404, {"detail": f"Active residency policy '{policy_id}' not found."}

            policy = json.loads(pol_row["policy_json"])
            rules = [r for r in policy.get("rules", []) if r.get("asset_kind") == asset_kind]
            decision = "DENY_OUTSOURCING"
            rule_id = "DEFAULT_DENY"
            reason = f"No matching rule for asset_kind={asset_kind}; default deny enforced."

            for rule in rules:
                rule_id = str(rule.get("rule_id", "RULE"))
                if any(fnmatch.fnmatch(dest, pat) for pat in rule.get("denied_destination_patterns", [])):
                    decision = "DENY_OUTSOURCING"
                    reason = f"Destination '{dest}' matches denied pattern in rule '{rule_id}'."
                    break
                if is_ext and not bool(rule.get("allow_external_network_egress", False)):
                    decision = "DENY_OUTSOURCING"
                    reason = f"External network egress denied by rule '{rule_id}'."
                    break
                if bool(rule.get("require_explicit_user_grant", True)) and not has_grant:
                    decision = "QUARANTINE"
                    reason = f"Missing explicit user grant for asset_kind={asset_kind}; quarantined."
                    break
                if rule.get("required_scope") == "LOCAL_COMPARTMENT_ONLY" and dest != src_comp:
                    decision = "DENY_OUTSOURCING"
                    reason = "Asset restricted to LOCAL_COMPARTMENT_ONLY."
                    break
                allowed = rule.get("allowed_compartment_ids", [])
                if allowed and dest not in allowed:
                    decision = "DENY_OUTSOURCING"
                    reason = f"Destination '{dest}' not in allowed_compartment_ids."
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
                (event_id, policy_id, rule_id, asset_kind, src_comp, dest, decision, reason, trace_id, now),
            )
        return 200, {
            "ok": True,
            "event_id": event_id,
            "decision": decision,
            "rule_id": rule_id,
            "denial_reason": reason,
        }

    if parts == ["forensic", "verify"]:
        res = run_forensic_check(write_report=bool(data.get("write_report", True)))
        return 200, {"ok": res["passed"], **res}

    return 404, {"detail": f"Unknown POST endpoint: {path}"}


def handle_get(path: str) -> tuple[int, dict[str, Any]]:
    parts = [p for p in path.strip("/").split("/") if p]
    if parts == ["health"]:
        return 200, {"ok": True, "service": "pipeline_api_stdlib", "db": DB_PATH}

    if len(parts) == 2 and parts[0] == "troubleshoot":
        node_id = parts[1]
        with get_conn() as conn:
            node = conn.execute("SELECT * FROM nodes WHERE node_id = ?", (node_id,)).fetchone()
            if not node:
                return 404, {"detail": f"Node '{node_id}' not found."}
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

        forensic_status = run_forensic_check(write_report=False)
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
            diagnostics.append("Forensic manifest verification failed or verifier not yet present.")
        if rollbacks:
            diagnostics.append(f"{len(rollbacks)} module transfer rollback(s) recorded.")
        if denials:
            diagnostics.append(f"{len(denials)} recent biometric residency denial/quarantine event(s) recorded.")

        return 200, {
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

    return 404, {"detail": f"Unknown GET endpoint: {path}"}


class Handler(BaseHTTPRequestHandler):
    def _send_json(self, code: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        code, payload = handle_get(parsed.path)
        self._send_json(code, payload)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
        try:
            data = json.loads(body) if body.strip() else {}
        except json.JSONDecodeError as exc:
            self._send_json(400, {"detail": f"Invalid JSON: {exc}"})
            return
        parsed = urlparse(self.path)
        code, payload = handle_post(parsed.path, data)
        self._send_json(code, payload)

    def log_message(self, fmt: str, *args: Any) -> None:
        sys.stderr.write(f"[api] {self.address_string()} - {fmt % args}\n")


def main() -> None:
    init_db()
    server = ThreadingHTTPServer(("127.0.0.1", 8080), Handler)
    print("Serving pipeline_api_stdlib on http://127.0.0.1:8080", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
