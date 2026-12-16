"""Tests for src/provenance_forwarder.py — stdlib unittest, local stub only.

No real endpoint is contacted; the stub HTTP server runs on 127.0.0.1.
The token used here is a throwaway test value, never a real secret.
"""
import json
import os
import sqlite3
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import provenance_forwarder as pf  # noqa: E402

SEED = Path(__file__).resolve().parents[1] / "examples" / "seed_sample.sql"
TEST_TOKEN = "test-token-not-a-real-secret"


class StubHandler(BaseHTTPRequestHandler):
    responses = {}   # trace_id -> status code
    received = []    # (trace_id, authorization header present)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length) or b"{}")
        trace_id = body.get("trace_id", "unknown")
        StubHandler.received.append(
            (trace_id, bool(self.headers.get("Authorization"))))
        code = StubHandler.responses.get(trace_id, 201)
        payload = json.dumps({"ok": code < 300, "trace_id": trace_id}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


class ForwarderTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "ops_pipeline_v2.db")
        self.export = os.path.join(self.tmp.name, "unforwarded.json")
        pf.init_db(self.db)
        conn = sqlite3.connect(self.db)
        conn.executescript(SEED.read_text(encoding="utf-8"))
        conn.commit()
        conn.close()
        self.logs = []
        StubHandler.responses = {}
        StubHandler.received = []
        os.environ["YGG_MCP_TOKEN"] = TEST_TOKEN

    def tearDown(self):
        os.environ.pop("YGG_MCP_TOKEN", None)
        self.tmp.cleanup()

    def start_stub(self):
        server = HTTPServer(("127.0.0.1", 0), StubHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}/api/provenance_ingest.php"

    def test_schema_exact_columns(self):
        conn = sqlite3.connect(self.db)
        cols = conn.execute("PRAGMA table_info(provenance_chains)").fetchall()
        conn.close()
        self.assertEqual([c[1] for c in cols], pf.COLUMNS)
        self.assertEqual(cols[0][5], 1)          # trace_id is PK
        self.assertEqual(cols[10][3], 0)         # forwarded_at nullable

    def test_status_counts(self):
        st = pf.status(self.db)
        self.assertEqual(st["provenance_chains"],
                         {"total": 3, "unforwarded": 2})

    def test_export_only_unforwarded_ordered(self):
        records = pf.export_unforwarded(self.db, self.export)
        self.assertEqual([r["trace_id"] for r in records],
                         ["trace-20261208-03", "tr-inv-vtwin-001"])
        self.assertEqual([r["monotonic_seq"] for r in records], [2, 5])
        self.assertIsInstance(records[0]["chain"], dict)
        on_disk = json.loads(Path(self.export).read_text(encoding="utf-8"))
        self.assertEqual(len(on_disk["records"]), 2)
        self.assertNotIn(TEST_TOKEN, Path(self.export).read_text())

    def test_dry_run_sends_nothing(self):
        pf.export_unforwarded(self.db, self.export)
        result = pf.forward(self.db, self.export,
                            "http://127.0.0.1:9/unused",
                            execute=False, log=self.logs.append)
        self.assertTrue(result["dry_run"])
        self.assertEqual(result["sent"], 0)
        self.assertEqual(pf.status(self.db)["provenance_chains"]["unforwarded"], 2)
        self.assertTrue(any("DRY-RUN" in line for line in self.logs))

    def test_forward_marks_only_2xx(self):
        StubHandler.responses = {"trace-20261208-03": 201,
                                 "tr-inv-vtwin-001": 500}
        endpoint = self.start_stub()
        pf.export_unforwarded(self.db, self.export)
        result = pf.forward(self.db, self.export, endpoint,
                            execute=True, log=self.logs.append)
        self.assertEqual(result["sent"], 1)
        self.assertEqual(result["failed"], 1)
        self.assertEqual(result["sent_trace_ids"], ["trace-20261208-03"])
        st = pf.status(self.db)
        self.assertEqual(st["provenance_chains"]["unforwarded"], 1)
        by_id = {c["trace_id"]: c for c in st["chains"]}
        self.assertIsNotNone(by_id["trace-20261208-03"]["forwarded_at"])
        self.assertIsNone(by_id["tr-inv-vtwin-001"]["forwarded_at"])
        # Authorization header was sent to the stub...
        self.assertTrue(all(auth for _, auth in StubHandler.received))
        # ...but the token value never appears in any output.
        self.assertNotIn(TEST_TOKEN, "\n".join(self.logs))

    def test_404_leaves_unforwarded(self):
        # Reproduces the 2026-12-16 IONOS state: endpoint not deployed.
        StubHandler.responses = {"trace-20261208-03": 404,
                                 "tr-inv-vtwin-001": 404}
        endpoint = self.start_stub()
        pf.export_unforwarded(self.db, self.export)
        result = pf.forward(self.db, self.export, endpoint,
                            execute=True, log=self.logs.append)
        self.assertEqual((result["sent"], result["failed"]), (0, 2))
        self.assertEqual(pf.status(self.db)["provenance_chains"]["unforwarded"], 2)
        self.assertNotIn(TEST_TOKEN, "\n".join(self.logs))

    def test_cli_dry_run_exit_zero(self):
        pf.export_unforwarded(self.db, self.export)
        code = pf.main(["--db", self.db, "forward", "--in", self.export])
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
