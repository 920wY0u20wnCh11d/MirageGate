#!/usr/bin/env python3
"""Unit tests for scripts/mgctl.py (operator status/inspect/unban CLI)."""
from __future__ import annotations

import http.server
import io
import json
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import mgctl  # noqa: E402


class MgctlTests(unittest.TestCase):
    def setUp(self) -> None:
        self.deleted: list[str] = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _auth(self) -> bool:
                if self.headers.get("Authorization") != "Bearer test-bearer-token":
                    self.send_response(401)
                    self.end_headers()
                    return False
                return True

            def do_GET(self):
                if not self._auth():
                    return
                if self.path == "/metrics":
                    body = (
                        'miragegate_up 1\n'
                        'miragegate_iocs_total{tier="T3"} 2\n'
                        'miragegate_iocs_active{tier="T3"} 2\n'
                        'miragegate_iocs_by_class{client_class="agent_like"} 1\n'
                        'miragegate_ioc_events_stored 25\n'
                        'miragegate_webhook_queue_jobs{status="sent"} 1\n'
                    ).encode()
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path.startswith("/api/v1/iocs?"):
                    body = json.dumps({
                        "count": 1,
                        "iocs": [{"ip": "203.0.113.7", "tier": "T3", "confidence": 80,
                                  "confidence_band": "high", "client_class": "agent_like",
                                  "last_seen": "2026-12-12T10:00:00Z"}],
                    }).encode()
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/api/v1/feeds/edl.txt":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"203.0.113.7\n")
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_DELETE(self):
                if not self._auth():
                    return
                ip = self.path.rsplit("/", 1)[-1]
                outer.deleted.append(ip)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps({"deleted": True, "ip": ip, "valkey_cleared": True}).encode())

            def log_message(self, fmt, *args):
                return

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.srv.server_port}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self._stop)

    def _stop(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()

    def test_status_edl_and_unban(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mgctl.main(["--url", self.url, "--token", "test-bearer-token", "status"])
        self.assertEqual(rc, 0)
        self.assertIn("203.0.113.7", buf.getvalue())
        self.assertIn("agent_like", buf.getvalue())

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mgctl.main(["--url", self.url, "--token", "test-bearer-token", "edl"])
        self.assertEqual(rc, 0)
        self.assertEqual(buf.getvalue().strip(), "203.0.113.7")

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mgctl.main(["--url", self.url, "--token", "test-bearer-token", "unban", "203.0.113.7"])
        self.assertEqual(rc, 0)
        self.assertEqual(self.deleted, ["203.0.113.7"])
        self.assertIn("valkey_cleared=True", buf.getvalue())

    def test_reads_dotenv_connection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = Path(tmp) / ".env"
            env.write_text(
                f"MGMT_BIND_IP=127.0.0.1\nMGMT_PORT={self.srv.server_port}\n"
                "IOC_API_BEARER_TOKEN=test-bearer-token\n",
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = mgctl.main(["--env", str(env), "edl"])
            self.assertEqual(rc, 0)
            self.assertEqual(buf.getvalue().strip(), "203.0.113.7")


if __name__ == "__main__":
    unittest.main()
