#!/usr/bin/env python3
"""Unit tests for scripts/health_watch.py (edge-triggered system status alerts)."""
from __future__ import annotations

import http.server
import json
import sys
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import health_watch as hw  # noqa: E402
import notify_relay as nr  # noqa: E402


class HealthWatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.state = {
            "health_code": 200,
            "dead": 0,
            "stream_err": 0,
            "edge_err": 0,
        }
        self.notifies: list[dict] = []
        self.heartbeats = 0
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/healthz":
                    self.send_response(outer.state["health_code"])
                    self.end_headers()
                    self.wfile.write(b'{"ok":true}')
                elif self.path == "/metrics":
                    body = (
                        f'miragegate_webhook_queue_jobs{{status="dead"}} {outer.state["dead"]}\n'
                        f'miragegate_stream_events_errors_total {outer.state["stream_err"]}\n'
                    ).encode()
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/edge-metrics":
                    body = json.dumps({
                        "telemetry_errors": outer.state["edge_err"],
                        "telemetry_timer_errors": 0,
                    }).encode()
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/heartbeat":
                    outer.heartbeats += 1
                    self.send_response(200)
                    self.end_headers()
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length)
                err = nr.check_signature(
                    "watch-secret", body,
                    self.headers.get("X-MirageGate-Timestamp", ""),
                    self.headers.get("X-MirageGate-Signature-256", ""),
                    300,
                )
                if err:
                    self.send_response(401)
                    self.end_headers()
                    self.wfile.write(err.encode())
                    return
                outer.notifies.append(json.loads(body))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

            def log_message(self, fmt, *args):
                return

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.srv.server_port}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self._stop)

    def _stop(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()

    def test_edge_triggered_down_recovery_and_counter_spikes(self) -> None:
        # 1. Healthy baseline: zero alerts.
        st, alerts, healthy = hw.evaluate_once(
            self.url, "tok", {}, edge_metrics_url=f"{self.url}/edge-metrics"
        )
        self.assertTrue(healthy)
        self.assertEqual(alerts, [])

        # 2. Service goes down -> 1 degraded alert; stays down -> 0 duplicate alerts.
        self.state["health_code"] = 503
        st, alerts, healthy = hw.evaluate_once(
            self.url, "tok", st, edge_metrics_url=f"{self.url}/edge-metrics"
        )
        self.assertFalse(healthy)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["component"], "ioc-engine")
        self.assertEqual(alerts[0]["status"], "degraded")

        st, alerts, healthy = hw.evaluate_once(
            self.url, "tok", st, edge_metrics_url=f"{self.url}/edge-metrics"
        )
        self.assertFalse(healthy)
        self.assertEqual(alerts, [])

        # 3. Recovers -> 1 recovered alert.
        self.state["health_code"] = 200
        st, alerts, healthy = hw.evaluate_once(
            self.url, "tok", st, edge_metrics_url=f"{self.url}/edge-metrics"
        )
        self.assertTrue(healthy)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["status"], "recovered")

        # 4. Dead-letter webhook + edge telemetry errors spike -> 2 alerts.
        self.state["dead"] = 2
        self.state["edge_err"] = 5
        st, alerts, healthy = hw.evaluate_once(
            self.url, "tok", st, edge_metrics_url=f"{self.url}/edge-metrics"
        )
        self.assertFalse(healthy)
        comps = {a["component"] for a in alerts}
        self.assertEqual(comps, {"webhooks", "edge-telemetry"})

    def test_post_status_alert_signed_and_verifiable(self) -> None:
        hw.post_status_alert(
            notify_url=f"{self.url}/hook",
            secret="watch-secret",
            component="ioc-engine",
            status="degraded",
            severity="critical",
            summary="ioc-engine unreachable",
            details={"code": "503"},
        )
        self.assertEqual(len(self.notifies), 1)
        self.assertEqual(self.notifies[0]["event"], "miragegate.system_status")
        self.assertEqual(self.notifies[0]["component"], "ioc-engine")


if __name__ == "__main__":
    unittest.main()
