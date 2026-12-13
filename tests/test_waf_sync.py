#!/usr/bin/env python3
"""Unit tests for scripts/waf_sync.py (downstream WAF/firewall EDL sync)."""
from __future__ import annotations

import http.server
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import waf_sync  # noqa: E402


class _MockServer:
    def __init__(self, handler_fn):
        self.requests: list[tuple[str, str, dict[str, str], bytes]] = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                outer.requests.append((self.command, self.path, hdrs, body))
                status, resp_headers, resp_body = handler_fn(self.command, self.path, hdrs, body)
                self.send_response(status)
                for hk, hv in resp_headers.items():
                    self.send_header(hk, hv)
                self.end_headers()
                self.wfile.write(resp_body)

            def do_GET(self):
                self._handle()

            def do_PUT(self):
                self._handle()

            def do_POST(self):
                self._handle()

            def log_message(self, fmt, *args):
                return

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.srv.server_port}"
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class WafSyncTests(unittest.TestCase):
    def test_config_validation_and_env_refs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "waf.toml"
            cfg_path.write_text(
                '[source]\nurl = "http://127.0.0.1:9090"\ntoken = "env:MG_TOK"\n'
                '[[targets]]\nname = "out"\ntype = "file"\npath = "/tmp/x"\nformat = "nginx_deny"\n',
                encoding="utf-8",
            )
            cfg = waf_sync.load_config(cfg_path, {"MG_TOK": "secret-token"})
            self.assertEqual(cfg["source"]["token"], "secret-token")
            self.assertEqual(cfg["targets"][0]["format"], "nginx_deny")

            with self.assertRaises(waf_sync.ConfigError):
                waf_sync.load_config(cfg_path, {})

    def test_nftables_script_and_identifier_validation(self) -> None:
        script = waf_sync.render_nftables_script(
            {"family": "inet", "table": "filter", "set_v4": "mg_v4", "set_v6": "mg_v6"},
            ["203.0.113.7", "2001:db8::1"],
        )
        self.assertIn("flush set inet filter mg_v4", script)
        self.assertIn("add element inet filter mg_v4 { 203.0.113.7 }", script)
        self.assertIn("add element inet filter mg_v6 { 2001:db8::1 }", script)

        with tempfile.TemporaryDirectory() as tmp:
            bad_path = Path(tmp) / "bad.toml"
            bad_path.write_text(
                '[source]\nurl = "http://127.0.0.1:9090"\ntoken = "tok"\n'
                '[[targets]]\ntype = "nftables"\nfamily = "inet;rm"\ntable = "f"\nset_v4 = "s"\n',
                encoding="utf-8",
            )
            with self.assertRaises(waf_sync.ConfigError):
                waf_sync.load_config(bad_path, {})

    def test_sync_filtering_cloudflare_crowdsec_file_webhook(self) -> None:
        sample_iocs = {
            "count": 4,
            "iocs": [
                {"ip": "203.0.113.7", "tier": "T4", "confidence": 85, "client_class": "agent_like"},
                {"ip": "203.0.113.8", "tier": "T3", "confidence": 40, "client_class": "agent_like"},
                {"ip": "203.0.113.9", "tier": "T3", "confidence": 75, "client_class": "scanner_like"},
                {"ip": "not-an-ip", "tier": "T4", "confidence": 99, "client_class": "agent_like"},
            ],
        }

        def handle(method, path, hdrs, body):
            if path.startswith("/api/v1/iocs"):
                if hdrs.get("authorization") != "Bearer tok-123":
                    return 401, {}, b"unauthorized"
                return 200, {"Content-Type": "application/json"}, json.dumps(sample_iocs).encode()
            if path.startswith("/redirect"):
                return 302, {"Location": "http://127.0.0.1/other"}, b""
            return 200, {"Content-Type": "application/json"}, b'{"ok":true}'

        srv = _MockServer(handle)
        self.addCleanup(srv.close)

        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "deny.conf"
            cfg = {
                "source": {
                    "url": srv.url,
                    "token": "tok-123",
                    "min_tier": "T3",
                    "min_confidence": 50,
                    "client_classes": ["agent_like"],
                    "active_only": True,
                    "timeout_seconds": 3,
                },
                "targets": [
                    {"name": "nginx", "type": "file", "path": str(out_file), "format": "nginx_deny", "enabled": True},
                    {
                        "name": "cf", "type": "cloudflare", "api_base": srv.url,
                        "account_id": "acc1", "list_id": "list1", "api_token": "cf-tok", "enabled": True,
                    },
                    {
                        "name": "cs", "type": "crowdsec", "url": srv.url,
                        "api_key": "cs-key", "duration": "12h", "enabled": True,
                    },
                    {
                        "name": "hook", "type": "webhook", "url": f"{srv.url}/hook",
                        "headers": {"X-Test": "1"}, "enabled": True,
                    },
                ],
            }
            ips, results = waf_sync.sync_once(cfg, set(), dry_run=False)
            self.assertEqual(ips, {"203.0.113.7"})
            self.assertEqual(len(results), 4)
            self.assertEqual(out_file.read_text(encoding="utf-8"), "deny 203.0.113.7;\n")

            # Verify Cloudflare PUT, CrowdSec POST, and webhook POST bodies.
            cf_reqs = [r for r in srv.requests if r[0] == "PUT" and "/rules/lists/list1/items" in r[1]]
            self.assertEqual(len(cf_reqs), 1)
            self.assertEqual(json.loads(cf_reqs[0][3])[0]["ip"], "203.0.113.7")

            cs_reqs = [r for r in srv.requests if r[0] == "POST" and r[1] == "/v1/decisions"]
            self.assertEqual(len(cs_reqs), 1)
            self.assertEqual(json.loads(cs_reqs[0][3])[0]["value"], "203.0.113.7")

            hook_reqs = [r for r in srv.requests if r[0] == "POST" and r[1] == "/hook"]
            self.assertEqual(len(hook_reqs), 1)
            hook_body = json.loads(hook_reqs[0][3])
            self.assertEqual(hook_body["added"], ["203.0.113.7"])
            self.assertEqual(hook_reqs[0][2]["x-test"], "1")

            # Redirects must be refused.
            with self.assertRaises(waf_sync.SyncError):
                waf_sync.http_request("GET", f"{srv.url}/redirect")

    def test_notify_relay_batched_change_error_and_recovery(self) -> None:
        import notify_relay as nr  # noqa: E402

        state = {"fail_target": False, "ips": [{"ip": "203.0.113.7", "tier": "T4", "confidence": 85}]}
        notifies: list[tuple[dict[str, str], dict]] = []

        def handle(method, path, hdrs, body):
            if path.startswith("/api/v1/iocs"):
                return 200, {"Content-Type": "application/json"}, json.dumps({"iocs": state["ips"]}).encode()
            if path == "/notify":
                err = nr.check_signature("shared-hmac-secret", body, hdrs.get("x-miragegate-timestamp", ""), hdrs.get("x-miragegate-signature-256", ""), 300)
                if err:
                    return 401, {}, err.encode()
                notifies.append((hdrs, json.loads(body)))
                return 200, {}, b'{"ok":true}'
            if path == "/waf-hook":
                if state["fail_target"]:
                    return 500, {}, b"boom"
                return 200, {}, b'{"ok":true}'
            return 404, {}, b""

        srv = _MockServer(handle)
        self.addCleanup(srv.close)

        cfg = {
            "source": {"url": srv.url, "token": "tok", "min_tier": "T3", "min_confidence": 0, "active_only": True, "timeout_seconds": 3},
            "notify": {"enabled": True, "url": f"{srv.url}/notify", "secret": "shared-hmac-secret", "on": ["change", "error"], "timeout_seconds": 3},
            "targets": [{"name": "cf-waf", "type": "webhook", "url": f"{srv.url}/waf-hook", "enabled": True}],
        }
        failed: set[str] = set()
        # 1. First cycle adds 1 IP -> 1 batched change notification.
        prev, _ = waf_sync.sync_once(cfg, set(), dry_run=False, failed_targets=failed)
        self.assertEqual(len(notifies), 1)
        self.assertEqual(notifies[0][1]["event"], "miragegate.waf_sync")
        self.assertEqual(notifies[0][1]["status"], "ok")
        self.assertEqual(notifies[0][1]["added"], ["203.0.113.7"])

        # 2. Second cycle with no diff -> zero notifications.
        prev, _ = waf_sync.sync_once(cfg, prev, dry_run=False, failed_targets=failed)
        self.assertEqual(len(notifies), 1)

        # 3. Target fails twice -> only ONE edge-triggered error notification.
        state["fail_target"] = True
        with self.assertRaises(waf_sync.SyncError):
            waf_sync.sync_once(cfg, prev, dry_run=False, failed_targets=failed)
        with self.assertRaises(waf_sync.SyncError):
            waf_sync.sync_once(cfg, prev, dry_run=False, failed_targets=failed)
        self.assertEqual(len(notifies), 2)
        self.assertEqual(notifies[1][1]["status"], "error")

        # 4. Target recovers -> 1 recovered notification.
        state["fail_target"] = False
        waf_sync.sync_once(cfg, prev, dry_run=False, failed_targets=failed)
        self.assertEqual(len(notifies), 3)
        self.assertEqual(notifies[2][1]["status"], "recovered")

    def test_skips_unchanged_targets_and_retries_only_failed_target(self) -> None:
        state = {
            "ips": [{"ip": "203.0.113.7", "tier": "T4", "confidence": 85}],
            "fail_cf": False,
        }

        def handle(method, path, hdrs, body):
            if path.startswith("/api/v1/iocs"):
                return 200, {"Content-Type": "application/json"}, json.dumps({"iocs": state["ips"]}).encode()
            if method == "PUT" and "/rules/lists/list1/items" in path:
                if state["fail_cf"]:
                    return 500, {}, b"cf error"
                return 200, {"Content-Type": "application/json"}, b'{"success":true}'
            if method == "POST" and path == "/hook":
                return 200, {"Content-Type": "application/json"}, b'{"ok":true}'
            return 404, {}, b""

        srv = _MockServer(handle)
        self.addCleanup(srv.close)

        cfg = {
            "source": {"url": srv.url, "token": "tok", "min_tier": "T3", "min_confidence": 0, "active_only": True, "timeout_seconds": 3},
            "targets": [
                {"name": "cf", "type": "cloudflare", "api_base": srv.url, "account_id": "a1", "list_id": "list1", "api_token": "t", "enabled": True},
                {"name": "hook", "type": "webhook", "url": f"{srv.url}/hook", "enabled": True},
            ],
        }
        synced: dict[str, set[str]] = {}
        failed: set[str] = set()

        # Cycle 1: initial sync pushes to both targets.
        prev, res1 = waf_sync.sync_once(cfg, set(), failed_targets=failed, synced_targets=synced)
        self.assertFalse(any(r.get("skipped") for r in res1))
        cf_puts = lambda: [r for r in srv.requests if r[0] == "PUT"]
        hook_posts = lambda: [r for r in srv.requests if r[0] == "POST" and r[1] == "/hook"]
        self.assertEqual(len(cf_puts()), 1)
        self.assertEqual(len(hook_posts()), 1)

        # Cycle 2: no change -> zero outbound requests to Cloudflare or webhook.
        prev, res2 = waf_sync.sync_once(cfg, prev, failed_targets=failed, synced_targets=synced)
        self.assertTrue(all(r.get("skipped") for r in res2))
        self.assertEqual(len(cf_puts()), 1)
        self.assertEqual(len(hook_posts()), 1)

        # Cycle 3: new IP added, Cloudflare fails while webhook succeeds.
        state["ips"].append({"ip": "203.0.113.8", "tier": "T4", "confidence": 90})
        state["fail_cf"] = True
        with self.assertRaises(waf_sync.SyncError):
            waf_sync.sync_once(cfg, prev, failed_targets=failed, synced_targets=synced)
        self.assertEqual(len(cf_puts()), 2)
        self.assertEqual(len(hook_posts()), 2)

        # Cycle 4: Cloudflare recovers -> ONLY Cloudflare is retried; webhook is skipped!
        state["fail_cf"] = False
        prev, res4 = waf_sync.sync_once(cfg, prev, failed_targets=failed, synced_targets=synced)
        by_name = {r["target"]: r for r in res4}
        self.assertFalse(by_name["cf"].get("skipped", False))
        self.assertTrue(by_name["hook"].get("skipped", False))
        self.assertEqual(len(cf_puts()), 3)
        self.assertEqual(len(hook_posts()), 2)

        # Cycle 5: IP unbanned/expired -> both targets sync the removal.
        state["ips"] = []
        prev, res5 = waf_sync.sync_once(cfg, prev, failed_targets=failed, synced_targets=synced)
        self.assertFalse(any(r.get("skipped") for r in res5))
        self.assertEqual(len(cf_puts()), 4)
        self.assertEqual(json.loads(cf_puts()[-1][3]), [])
        self.assertEqual(len(hook_posts()), 3)
        self.assertEqual(json.loads(hook_posts()[-1][3])["removed"], ["203.0.113.7", "203.0.113.8"])

        # State file round-trip persists per-target synced sets for --once runs.
        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "waf-state.json"
            waf_sync.save_state_file(state_file, {"cf": {"203.0.113.7"}}, {"hook"})
            loaded_synced, loaded_failed = waf_sync.load_state_file(state_file)
            self.assertEqual(loaded_synced, {"cf": {"203.0.113.7"}})
            self.assertEqual(loaded_failed, {"hook"})


if __name__ == "__main__":
    unittest.main()
