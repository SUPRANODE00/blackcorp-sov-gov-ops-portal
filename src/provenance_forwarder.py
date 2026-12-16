#!/usr/bin/env python3
"""Provenance chain forwarder — BLACKCORP SOV-GOV OPS PORTAL.

Erik Ivan Rivera, DBA D3M13N 𖤐 CAPSULECRAFT.

Local-first pipeline: Termux SQLite (ops_pipeline_v2.db) -> export JSON ->
HTTPS ingest endpoint (IONOS PHP/MariaDB, NOT YET DEPLOYED as of 2026-12-16;
the endpoint returned HTTP 404 "No input file specified." for both pending
traces, sent=0 failed=2).

Posture: external_actions_enabled=false by default. `forward` is DRY-RUN
unless --execute is passed explicitly (human approval required). A chain is
marked forwarded_at ONLY after an HTTP 2xx response. The bearer token is read
only from the YGG_MCP_TOKEN environment variable, is never printed, logged,
or committed, and must be set in Termux / the server config only — never in
chat or in this repository.

Stdlib only. Python 3.9+.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import sqlite3
import ssl
import sys
import urllib.error
import urllib.request

DEFAULT_DB = "ops_pipeline_v2.db"
DEFAULT_EXPORT = "unforwarded_provenance_chains.json"
DEFAULT_ENDPOINT = "https://houstonsataniccouncil.com/api/provenance_ingest.php"
ATTRIBUTION = "D3M13N 𖤐 CAPSULECRAFT"

# Exact schema observed in Erik's Termux ops_pipeline_v2.db (2026-12-16).
PROVENANCE_SCHEMA_SQL = """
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
"""

# Full table inventory observed in the Termux database (2026-12-16).
KNOWN_TABLES = [
    "biometric_residency_policies",
    "houston_spatial_barriers",
    "module_transfers",
    "nodes",
    "organic_endpoints",
    "provenance_chains",
    "raw_stream_detections",
    "residency_audit_events",
    "ui_depth_windows",
]

COLUMNS = [
    "trace_id", "origin_master_id", "origin_compartment_id", "fencing_epoch",
    "monotonic_seq", "chain_root_digest", "hop_count", "verified",
    "chain_json", "recorded_at", "forwarded_at",
]


def connect(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str) -> None:
    with connect(db_path) as conn:
        conn.execute(PROVENANCE_SCHEMA_SQL)


def status(db_path: str) -> dict:
    conn = connect(db_path)
    try:
        tables = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
        total = conn.execute(
            "SELECT COUNT(*) FROM provenance_chains").fetchone()[0]
        unforwarded = conn.execute(
            "SELECT COUNT(*) FROM provenance_chains "
            "WHERE forwarded_at IS NULL").fetchone()[0]
        rows = conn.execute(
            "SELECT trace_id, origin_master_id, origin_compartment_id, "
            "fencing_epoch, monotonic_seq, hop_count, verified, recorded_at, "
            "forwarded_at FROM provenance_chains "
            "ORDER BY fencing_epoch, monotonic_seq").fetchall()
        return {
            "db": db_path,
            "tables": tables,
            "provenance_chains": {"total": total, "unforwarded": unforwarded},
            "chains": [dict(r) for r in rows],
        }
    finally:
        conn.close()


def export_unforwarded(db_path: str, out_path: str) -> list:
    """Export unforwarded chains as JSON records with parsed chain object."""
    conn = connect(db_path)
    try:
        rows = conn.execute(
            "SELECT trace_id, origin_master_id, origin_compartment_id, "
            "fencing_epoch, monotonic_seq, chain_root_digest, hop_count, "
            "verified, chain_json, recorded_at, forwarded_at "
            "FROM provenance_chains WHERE forwarded_at IS NULL "
            "ORDER BY fencing_epoch ASC, monotonic_seq ASC, recorded_at ASC"
        ).fetchall()
    finally:
        conn.close()

    records = []
    for row in rows:
        item = dict(row)
        raw_chain = item.pop("chain_json", None)
        if isinstance(raw_chain, str) and raw_chain.strip():
            try:
                item["chain"] = json.loads(raw_chain)
            except json.JSONDecodeError:
                item["chain"] = None
                item["chain_json_unparsed"] = raw_chain
        else:
            item["chain"] = None
        item.setdefault("attribution", ATTRIBUTION)
        records.append(item)

    payload = {
        "attribution": ATTRIBUTION,
        "exported_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "source_db": os.path.basename(db_path),
        "records": records,
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
        f.write("\n")
    return records


def mark_forwarded(db_path: str, trace_ids, when_iso: str) -> int:
    conn = connect(db_path)
    try:
        with conn:
            conn.executemany(
                "UPDATE provenance_chains SET forwarded_at = ? "
                "WHERE trace_id = ? AND forwarded_at IS NULL",
                [(when_iso, tid) for tid in trace_ids],
            )
        return conn.execute(
            "SELECT COUNT(*) FROM provenance_chains "
            "WHERE forwarded_at IS NULL").fetchone()[0]
    finally:
        conn.close()


def forward(db_path: str, input_path: str, endpoint_url: str,
            execute: bool = False, timeout_sec: int = 15,
            opener=None, log=print) -> dict:
    """Forward exported records. DRY-RUN unless execute=True.

    Marks forwarded_at in db_path only for records that received HTTP 2xx.
    The token (env YGG_MCP_TOKEN) is never included in any output.
    Returns {"total", "sent", "failed", "sent_trace_ids", "dry_run"}.
    """
    with open(input_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    records = data.get("records", [])

    if not execute:
        for rec in records:
            log(f"DRY-RUN would POST trace_id={rec.get('trace_id', 'unknown')} "
                f"-> {endpoint_url} (no request sent; pass --execute after "
                f"human approval)")
        log(f"SUMMARY total={len(records)} sent=0 failed=0 dry_run=true")
        return {"total": len(records), "sent": 0, "failed": 0,
                "sent_trace_ids": [], "dry_run": True}

    bearer_token = os.environ.get("YGG_MCP_TOKEN", "")
    ctx = ssl.create_default_context()
    open_fn = opener or (lambda req: urllib.request.urlopen(
        req, timeout=timeout_sec, context=ctx))

    sent_ids, failed = [], []
    for rec in records:
        trace_id = rec.get("trace_id", "unknown")
        payload = dict(rec)
        payload.setdefault("attribution", ATTRIBUTION)
        body = json.dumps(payload, separators=(",", ":"),
                          ensure_ascii=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            # Header values must be latin-1 safe; attribution glyph stays
            # in the JSON body, the header carries the ASCII form.
            "X-Attribution": "D3M13N-CAPSULECRAFT",
            "X-Trace-Id": str(trace_id),
        }
        if bearer_token:
            headers["Authorization"] = f"Bearer {bearer_token}"
        req = urllib.request.Request(endpoint_url, data=body,
                                     headers=headers, method="POST")
        try:
            with open_fn(req) as resp:
                status_code = resp.status
                resp_text = resp.read().decode("utf-8", errors="replace")
            if 200 <= status_code < 300:
                sent_ids.append(trace_id)
                log(f"OK trace_id={trace_id} status={status_code} "
                    f"body={resp_text[:120]}")
            else:
                failed.append((trace_id, status_code))
                log(f"FAIL trace_id={trace_id} status={status_code} "
                    f"body={resp_text[:120]}")
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            failed.append((trace_id, exc.code))
            log(f"HTTP_ERR trace_id={trace_id} code={exc.code} "
                f"body={err_body[:120]}")
        except urllib.error.URLError as exc:
            failed.append((trace_id, "URLError"))
            log(f"URL_ERR trace_id={trace_id} reason={exc.reason}")

    if sent_ids:
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        remaining = mark_forwarded(db_path, sent_ids, now_utc)
        log(f"MARKED_FORWARDED={json.dumps(sent_ids)} "
            f"REMAINING_UNFORWARDED={remaining}")

    log(f"SUMMARY total={len(records)} sent={len(sent_ids)} "
        f"failed={len(failed)}")
    if sent_ids:
        log(f"SENT_TRACE_IDS: {json.dumps(sent_ids)}")
    return {"total": len(records), "sent": len(sent_ids),
            "failed": len(failed), "sent_trace_ids": sent_ids,
            "dry_run": False}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Provenance chain forwarder (dry-run by default; "
                    "external_actions_enabled=false).")
    parser.add_argument("--db", default=DEFAULT_DB,
                        help=f"SQLite path (default {DEFAULT_DB})")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init-db", help="Create provenance_chains table if absent")
    sub.add_parser("status", help="Print tables and chain states")

    p_export = sub.add_parser("export-unforwarded",
                              help="Export unforwarded chains to JSON")
    p_export.add_argument("--out", default=DEFAULT_EXPORT)

    p_fwd = sub.add_parser("forward",
                           help="Forward exported records (DRY-RUN default)")
    p_fwd.add_argument("--in", dest="input_path", default=DEFAULT_EXPORT)
    p_fwd.add_argument("--endpoint",
                       default=os.environ.get("YGG_PROVENANCE_INGEST_URL",
                                              DEFAULT_ENDPOINT))
    p_fwd.add_argument("--execute", action="store_true",
                       help="Actually POST (human approval required). "
                            "Without this flag nothing is sent.")
    p_fwd.add_argument("--timeout", type=int, default=15)

    args = parser.parse_args(argv)

    if args.command == "init-db":
        init_db(args.db)
        print(f"INIT_DB ok db={args.db} table=provenance_chains")
        return 0
    if args.command == "status":
        print(json.dumps(status(args.db), indent=2, ensure_ascii=False))
        return 0
    if args.command == "export-unforwarded":
        records = export_unforwarded(args.db, args.out)
        print(f"EXPORTED {len(records)} unforwarded record(s) -> {args.out}")
        for rec in records:
            print(f"UNFORWARDED: {rec['trace_id']} "
                  f"epoch={rec['fencing_epoch']} seq={rec['monotonic_seq']}")
        return 0
    if args.command == "forward":
        result = forward(args.db, args.input_path, args.endpoint,
                         execute=args.execute, timeout_sec=args.timeout)
        # Exit 0 on dry-run or full success; 1 if any record failed.
        return 1 if result["failed"] else 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
