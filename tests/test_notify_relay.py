#!/usr/bin/env python3
"""Notification relay tests: config, payload rendering and channel adapters.

Every adapter is exercised against a local HTTP sink, so the suite needs no
network access and no real chat credentials. The relay itself is imported as
a module (scripts/notify_relay.py) like tests/test_render_edge_config.py does.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import io
import json
import os
import sys
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import notify_relay as nr  # noqa: E402

SAMPLE = {
    "event": "miragegate.state_transition",
    "ip": "203.0.113.7",
    "tier": "T4",
    "previous_tier": "T3",
    "session_id": "abc123",
    "uri": "/api/v2/debug/tokens/validate?probe=1",
    "signals": "canary,cadence,tooling",
    "score": 9,
    "confidence": 91,
    "confidence_band": "high",
    "request_confidence": 78,
    "rotation_hint": True,
    "timestamp": 1796552891,
}

EVENT = nr.Event.parse(SAMPLE)


class MockEndpoint:
    """Tiny HTTP sink that records requests and can fail a path on demand."""

    def __init__(self) -> None:
        endpoint = self
        self.requests: list[dict] = []
        self.fail_path: str | None = None
        self.status = 200
        self.location: str | None = None

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args) -> None:  # noqa: ANN002
                pass

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length)
                endpoint.requests.append({
                    "path": self.path,
                    "headers": dict(self.headers),
                    "body": raw,
                })
                status = endpoint.status
                if endpoint.fail_path and self.path.startswith(endpoint.fail_path):
                    status = 500
                payload = b'{"ok":true}'
                self.send_response(status)
                if endpoint.location and status in {301, 302, 303, 307, 308}:
                    self.send_header("Location", endpoint.location)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def port(self) -> int:
        return self.server.server_address[1]

    def url(self, path: str = "") -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def post(url: str, raw: bytes, headers: dict[str, str] | None = None) -> tuple[int, dict]:
    request = urllib.request.Request(url, data=raw, method="POST")
    request.add_header("Content-Type", "application/json")
    for key, value in (headers or {}).items():
        request.add_header(key, value)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def sign(secret: str, timestamp: str, raw: bytes) -> str:
    return "sha256=" + hmac.new(
        secret.encode(), timestamp.encode() + b"." + raw, hashlib.sha256
    ).hexdigest()


class EventTests(unittest.TestCase):
    def test_parse_and_render(self) -> None:
        self.assertEqual(EVENT.title(), "MirageGate T3 → T4 escalation")
        self.assertEqual(EVENT.transition(), "T3 → T4")
        self.assertIn("IP: 203.0.113.7", EVENT.plain())
        self.assertIn("203.0.113.7", EVENT.summary())
        self.assertIn("Score: 9", EVENT.plain())
        self.assertEqual(EVENT.iso_time(), "2026-12-06T10:28:11Z")
        self.assertEqual(EVENT.dedup_key(), EVENT.dedup_key())

    def test_control_characters_are_stripped(self) -> None:
        event = nr.Event.parse({**SAMPLE, "uri": "/a\r\nb\x00c", "signals": "x\x1b[31m"})
        self.assertNotIn("\n", event.uri)
        self.assertNotIn("\x00", event.uri)
        self.assertEqual(event.uri, "/abc")
        self.assertEqual(event.signals, "x[31m")

    def test_missing_fields_default_safely(self) -> None:
        event = nr.Event.parse({"ip": "198.51.100.9"})
        self.assertEqual(event.tier, "T1")
        self.assertEqual(event.previous, "T1")
        self.assertEqual(event.title(), "MirageGate T1 event")
        self.assertGreater(event.timestamp, 0)
        self.assertNotIn("Score:", event.plain())

    def test_signal_list_is_joined(self) -> None:
        event = nr.Event.parse({**SAMPLE, "signals": ["canary", "cadence"]})
        self.assertEqual(event.signals, "canary, cadence")

    def test_invalid_payload_rejected(self) -> None:
        with self.assertRaises(ValueError):
            nr.Event.parse(["not", "a", "dict"])


class ConfigTests(unittest.TestCase):
    def write(self, body: str, name: str = "notify.toml") -> Path:
        tmp = Path(self.tmpdir.name) / name
        tmp.write_text(body, encoding="utf-8")
        return tmp

    def setUp(self) -> None:
        import tempfile
        self.tmpdir = tempfile.TemporaryDirectory()

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_toml_config(self) -> None:
        path = self.write("""
[relay]
bind = "0.0.0.0"
port = 9100
secret = "s3cret"
timeout_seconds = 3

[[channels]]
name = "ops"
type = "telegram"
bot_token = "1:abc"
chat_id = "-1"
min_tier = "T3"
""")
        config = nr.load_config(path)
        self.assertEqual(config.bind, "0.0.0.0")
        self.assertEqual(config.port, 9100)
        self.assertEqual(config.secret, "s3cret")
        self.assertEqual(config.timeout, 3.0)
        self.assertEqual(len(config.channels), 1)
        self.assertEqual(config.channels[0].min_tier, "T3")

    def test_env_and_file_refs(self) -> None:
        secret_file = Path(self.tmpdir.name) / "token"
        secret_file.write_text("tok-from-file\n", encoding="utf-8")
        os.environ["RELAY_TEST_TOKEN"] = "tok-from-env"
        self.addCleanup(os.environ.pop, "RELAY_TEST_TOKEN", None)
        path = self.write(f"""
[[channels]]
name = "d"
type = "discord"
url = "file:{secret_file}"
""")
        config = nr.load_config(path)
        self.assertEqual(config.channels[0].config["url"], "tok-from-file")

    def test_missing_env_is_an_error(self) -> None:
        path = self.write("""
[[channels]]
name = "d"
type = "discord"
url = "env:RELAY_DOES_NOT_EXIST"
""")
        with self.assertRaises(nr.ConfigError):
            nr.load_config(path)

    def test_interpolation_inside_a_value(self) -> None:
        os.environ["RELAY_TEST_BEARER"] = "abc123"
        self.addCleanup(os.environ.pop, "RELAY_TEST_BEARER", None)
        self.assertEqual(nr.resolve_ref("Bearer ${RELAY_TEST_BEARER}"), "Bearer abc123")

    def test_unknown_type_and_missing_keys(self) -> None:
        with self.assertRaises(nr.ConfigError):
            nr.build_channel("x", {"type": "myspace"})
        with self.assertRaises(nr.ConfigError):
            nr.build_channel("x", {"type": "telegram", "bot_token": "1"})

    def test_duplicate_names_and_bad_tiers(self) -> None:
        path = self.write("""
[[channels]]
name = "a"
type = "discord"
url = "https://example.invalid/1"

[[channels]]
name = "a"
type = "discord"
url = "https://example.invalid/2"
""")
        with self.assertRaises(nr.ConfigError):
            nr.load_config(path)

        with self.assertRaises(nr.ConfigError):
            nr.build_channel("b", {"type": "discord", "url": "https://x", "min_tier": "T9"})

    def test_disabled_channel_is_skipped(self) -> None:
        path = self.write("""
[[channels]]
name = "off"
type = "discord"
url = "https://example.invalid/1"
enabled = false
""")
        self.assertEqual(len(nr.load_config(path).channels), 0)

    def test_json_config(self) -> None:
        path = self.write(json.dumps({
            "relay": {"port": 9200},
            "channels": [{"name": "g", "type": "generic",
                          "url": "https://example.invalid/hook"}],
        }), "notify.json")
        config = nr.load_config(path)
        self.assertEqual(config.port, 9200)
        self.assertEqual(config.channels[0].kind, "generic")

    def test_bad_format_and_syntax(self) -> None:
        with self.assertRaises(nr.ConfigError):
            nr.load_config(self.write("x", "notify.yaml"))
        with self.assertRaises(nr.ConfigError):
            nr.load_config(self.write("[[channels]\n", "broken.toml"))


class AdapterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sink = MockEndpoint()

    def tearDown(self) -> None:
        self.sink.close()

    def send(self, table: dict, event: nr.Event = EVENT) -> dict:
        channel = nr.build_channel(table.get("name", "test"), table)
        channel.send(event)
        self.assertEqual(len(self.sink.requests), 1)
        return self.sink.requests[0]

    def body(self, request: dict) -> dict:
        return json.loads(request["body"])

    def test_telegram(self) -> None:
        request = self.send({"type": "telegram", "bot_token": "1:abc",
                             "chat_id": "-100", "api_base": self.sink.url()})
        self.assertTrue(request["path"].startswith("/bot1:abc/sendMessage"))
        body = self.body(request)
        self.assertEqual(body["chat_id"], "-100")
        self.assertEqual(body["parse_mode"], "HTML")
        self.assertIn("203.0.113.7", body["text"])
        self.assertIn("<b>", body["text"])

    def test_telegram_escapes_html(self) -> None:
        event = nr.Event.parse({**SAMPLE, "uri": "/x?<script>&y"})
        request = self.send({"type": "telegram", "bot_token": "1:abc", "chat_id": "-1",
                             "api_base": self.sink.url()}, event)
        text = self.body(request)["text"]
        self.assertNotIn("<script>", text)
        self.assertIn("&lt;script&gt;", text)

    def test_discord(self) -> None:
        request = self.send({"type": "discord", "url": self.sink.url("/discord")})
        self.assertEqual(request["path"], "/discord")
        body = self.body(request)
        self.assertIn("MirageGate", body["content"])
        self.assertEqual(body["allowed_mentions"], {"parse": []})
        self.assertEqual(body["embeds"][0]["color"], 0xDC2626)

    def test_slack_blocks_and_escaping(self) -> None:
        event = nr.Event.parse({**SAMPLE, "uri": "/x<&>"})
        request = self.send({"type": "slack", "url": self.sink.url("/slack")}, event)
        body = self.body(request)
        self.assertEqual(body["blocks"][0]["type"], "header")
        self.assertIn("state-transition", json.dumps(body["blocks"]))
        joined = json.dumps(body["blocks"])
        self.assertNotIn("<&>", joined)
        self.assertIn("&lt;&amp;&gt;", joined)

    def test_teams_workflow_and_messagecard(self) -> None:
        workflow = self.send({"type": "teams", "url": self.sink.url("/teams")})
        card = self.body(workflow)["attachments"][0]
        self.assertEqual(card["contentType"], "application/vnd.microsoft.card.adaptive")
        self.assertEqual(card["content"]["type"], "AdaptiveCard")

        self.sink.requests.clear()
        legacy = self.send({"type": "teams", "url": self.sink.url("/teams2"),
                            "style": "messagecard"})
        body = self.body(legacy)
        self.assertEqual(body["@type"], "MessageCard")
        self.assertEqual(body["themeColor"], "DC2626")

    def test_googlechat(self) -> None:
        request = self.send({"type": "googlechat", "url": self.sink.url("/gchat")})
        body = self.body(request)
        self.assertIn("cardsV2", body)
        self.assertIn("203.0.113.7", body["text"])

    def test_mattermost_and_rocketchat(self) -> None:
        for kind in ("mattermost", "rocketchat"):
            self.sink.requests.clear()
            request = self.send({"type": kind, "url": self.sink.url(f"/{kind}")})
            attachment = self.body(request)["attachments"][0]
            self.assertEqual(attachment["color"], "#DC2626")
            self.assertTrue(any(f["title"] == "IP" for f in attachment["fields"]))

    def test_matrix(self) -> None:
        request = self.send({"type": "matrix", "homeserver": self.sink.url(),
                             "access_token": "mtok", "room_id": "!room:example.org"})
        self.assertTrue(request["path"].startswith(
            "/_matrix/client/v3/rooms/%21room%3Aexample.org/send/m.room.message/"))
        self.assertEqual(request["headers"].get("Authorization"), "Bearer mtok")
        self.assertEqual(self.body(request)["msgtype"], "m.text")

    def test_feishu_card_and_signature(self) -> None:
        request = self.send({"type": "feishu", "url": self.sink.url("/feishu"),
                             "secret": "fsecret"})
        body = self.body(request)
        self.assertEqual(body["msg_type"], "interactive")
        self.assertEqual(body["card"]["header"]["template"], "red")
        timestamp = body["timestamp"]
        expected = base64.b64encode(hmac.new(
            f"{timestamp}\nfsecret".encode(), b"", hashlib.sha256).digest()).decode()
        self.assertEqual(body["sign"], expected)

    def test_dingtalk_markdown_and_signature(self) -> None:
        request = self.send({"type": "dingtalk", "url": self.sink.url("/dingtalk?access_token=x"),
                             "secret": "dsecret"})
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(request["path"]).query)
        self.assertEqual(query["access_token"], ["x"])
        timestamp = query["timestamp"][0]
        expected = base64.b64encode(hmac.new(
            b"dsecret", f"{timestamp}\ndsecret".encode(), hashlib.sha256).digest()).decode()
        self.assertEqual(query["sign"][0], expected)
        body = self.body(request)
        self.assertEqual(body["msgtype"], "markdown")
        self.assertIn("**MirageGate", body["markdown"]["text"])

    def test_wecom_markdown_and_text(self) -> None:
        request = self.send({"type": "wecom", "url": self.sink.url("/wecom")})
        body = self.body(request)
        self.assertEqual(body["msgtype"], "markdown")
        self.assertIn("203.0.113.7", body["markdown"]["content"])

        self.sink.requests.clear()
        request = self.send({"type": "wecom", "url": self.sink.url("/wecom"),
                             "msgtype": "text"})
        self.assertEqual(self.body(request)["msgtype"], "text")

    def test_ntfy(self) -> None:
        request = self.send({"type": "ntfy", "url": self.sink.url(), "topic": "miragegate",
                             "token": "ntok"})
        body = self.body(request)
        self.assertEqual(body["topic"], "miragegate")
        self.assertEqual(body["priority"], 5)
        self.assertEqual(request["headers"].get("Authorization"), "Bearer ntok")

    def test_gotify(self) -> None:
        request = self.send({"type": "gotify", "url": self.sink.url(), "token": "gtok"})
        self.assertEqual(request["path"], "/message?token=gtok")
        body = self.body(request)
        self.assertEqual(body["priority"], 10)
        self.assertIn("MirageGate", body["title"])

    def test_pushover_form(self) -> None:
        request = self.send({"type": "pushover", "token": "ptok", "user": "puser",
                             "api_base": self.sink.url("/pushover")})
        form = urllib.parse.parse_qs(request["body"].decode())
        self.assertEqual(form["token"], ["ptok"])
        self.assertEqual(form["user"], ["puser"])
        self.assertEqual(form["priority"], ["1"])

    def test_pagerduty(self) -> None:
        request = self.send({"type": "pagerduty", "routing_key": "rkey",
                             "events_base": self.sink.url("/pd")})
        body = self.body(request)
        self.assertEqual(body["event_action"], "trigger")
        self.assertEqual(body["payload"]["severity"], "critical")
        self.assertEqual(body["dedup_key"], "miragegate-203.0.113.7-T4")

    def test_smtp(self) -> None:
        with mock.patch.object(nr.smtplib, "SMTP") as smtp_class:
            channel = nr.build_channel("mail", {
                "type": "smtp", "host": "smtp.example.invalid", "port": 25,
                "from": "mg@example.invalid", "to": ["soc@example.invalid"],
                "starttls": False,
            })
            channel.send(EVENT)
        message = smtp_class.return_value.send_message.call_args[0][0]
        self.assertIn("T4", message["Subject"])
        self.assertIn("203.0.113.7", message.get_content())

    def test_redirects_are_refused(self) -> None:
        self.sink.status = 302
        self.sink.location = "http://127.0.0.1:9/elsewhere"
        with self.assertRaises(nr.DeliveryError):
            self.send({"type": "discord", "url": self.sink.url("/redirect")})

    def test_smtp_recipient_parsing(self) -> None:
        self.assertEqual(nr._recipients("a@x.test, b@y.test;c@z.test"),
                         ["a@x.test", "b@y.test", "c@z.test"])
        self.assertEqual(nr._recipients(["a@x.test"]), ["a@x.test"])

    def test_generic_with_header_interpolation(self) -> None:
        os.environ["RELAY_TEST_BEARER"] = "abc123"
        self.addCleanup(os.environ.pop, "RELAY_TEST_BEARER", None)
        request = self.send({"type": "generic", "url": self.sink.url("/generic"),
                             "headers": {"Authorization": "Bearer ${RELAY_TEST_BEARER}"}})
        self.assertEqual(request["headers"].get("Authorization"), "Bearer abc123")
        body = self.body(request)
        self.assertEqual(body["source"], "miragegate")
        self.assertEqual(body["tier"], "T4")


class DeliveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sink = MockEndpoint()

    def tearDown(self) -> None:
        self.sink.close()

    def channel(self, name: str, min_tier: str = "T1") -> nr.Channel:
        return nr.build_channel(name, {
            "type": "discord", "url": self.sink.url(f"/{name}"), "min_tier": min_tier,
        })

    def test_min_tier_filter(self) -> None:
        channels = [self.channel("all"), self.channel("critical", "T4")]
        t3 = nr.Event.parse({**SAMPLE, "tier": "T3", "previous_tier": "T2"})
        results = nr.deliver_event(channels, t3)
        self.assertEqual({r.channel: r.status for r in results},
                         {"all": "ok", "critical": "filtered"})
        self.assertEqual([r["path"] for r in self.sink.requests], ["/all"])

    def test_dedup_skips_repeat(self) -> None:
        channel = self.channel("soc")
        dedup = nr.DeliveryLog()
        first = nr.deliver_event([channel], EVENT, dedup)
        second = nr.deliver_event([channel], EVENT, dedup)
        self.assertEqual(first[0].status, "ok")
        self.assertEqual(second[0].status, "skipped")
        self.assertEqual(len(self.sink.requests), 1)

    def test_retry_only_hits_failed_channel(self) -> None:
        ok = self.channel("ok")
        bad = self.channel("bad")
        self.sink.fail_path = "/bad"
        dedup = nr.DeliveryLog()
        first = nr.deliver_event([ok, bad], EVENT, dedup)
        self.assertEqual({r.channel: r.status for r in first},
                         {"ok": "ok", "bad": "error"})

        self.sink.fail_path = None
        second = nr.deliver_event([ok, bad], EVENT, dedup)
        self.assertEqual({r.channel: r.status for r in second},
                         {"ok": "skipped", "bad": "ok"})
        paths = [r["path"] for r in self.sink.requests]
        self.assertEqual(paths.count("/ok"), 1)
        self.assertEqual(paths.count("/bad"), 2)


class ServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sink = MockEndpoint()
        self.tg = nr.build_channel("telegram", {
            "type": "telegram", "bot_token": "1:abc", "chat_id": "-1",
            "api_base": self.sink.url(),
        })
        self.dc = nr.build_channel("discord", {
            "type": "discord", "url": self.sink.url("/discord"),
        })
        self.secret = "s3cret"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.sink.close()

    def start(self, secret: str | None = None) -> None:
        config = nr.RelayConfig(
            bind="127.0.0.1", port=0, secret=self.secret if secret is None else secret,
            channels=(self.tg, self.dc), timeout=5.0,
        )
        self.server = nr.build_server(config)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/hook"

    def test_signed_delivery(self) -> None:
        self.start()
        raw = json.dumps(SAMPLE).encode()
        stamp = str(int(time.time()))
        status, body = post(self.url(), raw, {
            "X-MirageGate-Timestamp": stamp,
            "X-MirageGate-Signature-256": sign(self.secret, stamp, raw),
        })
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])
        self.assertEqual(len(self.sink.requests), 2)

    def test_bad_and_stale_signatures(self) -> None:
        self.start()
        raw = json.dumps(SAMPLE).encode()
        stamp = str(int(time.time()))
        status, _ = post(self.url(), raw, {
            "X-MirageGate-Timestamp": stamp,
            "X-MirageGate-Signature-256": "sha256=deadbeef",
        })
        self.assertEqual(status, 401)

        old = str(int(time.time()) - 3600)
        status, _ = post(self.url(), raw, {
            "X-MirageGate-Timestamp": old,
            "X-MirageGate-Signature-256": sign(self.secret, old, raw),
        })
        self.assertEqual(status, 401)
        self.assertEqual(self.sink.requests, [])

    def test_unsigned_when_secret_empty(self) -> None:
        self.start(secret="")
        status, _ = post(self.url(), json.dumps(SAMPLE).encode())
        self.assertEqual(status, 200)

    def test_502_then_retry_dedup(self) -> None:
        self.start()
        raw = json.dumps(SAMPLE).encode()
        stamp = str(int(time.time()))
        headers = {
            "X-MirageGate-Timestamp": stamp,
            "X-MirageGate-Signature-256": sign(self.secret, stamp, raw),
        }
        self.sink.fail_path = "/discord"
        status, body = post(self.url(), raw, headers)
        self.assertEqual(status, 502)
        self.assertFalse(body["ok"])

        self.sink.fail_path = None
        status, body = post(self.url(), raw, headers)
        self.assertEqual(status, 200)
        paths = [r["path"] for r in self.sink.requests]
        self.assertEqual(sum(path.startswith("/bot") for path in paths), 1)
        self.assertEqual(paths.count("/discord"), 2)

    def test_health_and_unknown_path(self) -> None:
        self.start()
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/healthz") as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(json.loads(response.read())["channels"], 2)
        status, _ = post(f"http://127.0.0.1:{self.port}/nope", b"{}")
        self.assertEqual(status, 404)


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sink = MockEndpoint()

    def tearDown(self) -> None:
        self.sink.close()

    def config_file(self, tmp: Path) -> Path:
        path = tmp / "notify.toml"
        path.write_text(f"""
[[channels]]
name = "telegram"
type = "telegram"
bot_token = "1:abc"
chat_id = "-1"
api_base = "{self.sink.url()}"

[[channels]]
name = "discord"
type = "discord"
url = "{self.sink.url('/discord')}"
""", encoding="utf-8")
        return path

    def test_check_lists_channels(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = self.config_file(Path(tmp))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = nr.main(["--config", str(path), "--check"])
            self.assertEqual(code, 0)
            self.assertIn("telegram", out.getvalue())
            self.assertIn("discord", out.getvalue())

    def test_test_mode_delivers_sample(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = self.config_file(Path(tmp))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = nr.main(["--config", str(path), "--test"])
            self.assertEqual(code, 0)
            self.assertEqual(len(self.sink.requests), 2)
            self.assertIn("all channels accepted", out.getvalue())

    def test_missing_config_is_an_error(self) -> None:
        code = nr.main(["--config", "/nonexistent/notify.toml", "--check"])
        self.assertEqual(code, 2)


class OperationalAlertsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sink = MockEndpoint()
        self.addCleanup(self.sink.close)

    def test_waf_sync_event_parsing_and_formatting(self) -> None:
        ev = nr.Event.parse({
            "event": "miragegate.waf_sync",
            "target": "cloudflare-ip-list",
            "status": "ok",
            "added": ["203.0.113.7", "203.0.113.8"],
            "removed": ["198.51.100.4"],
            "active_count": 14,
            "timestamp": 1796552891,
        })
        self.assertEqual(ev.kind(), "waf_sync")
        self.assertEqual(ev.tier, "T2")
        self.assertIn("cloudflare-ip-list", ev.title())
        self.assertIn("+2 blocked", ev.summary())
        facts = dict(ev.facts())
        self.assertEqual(facts["Target"], "cloudflare-ip-list")
        self.assertIn("203.0.113.7", facts["Added"])
        self.assertEqual(facts["Active total"], "14")

        err_ev = nr.Event.parse({
            "event": "miragegate.waf_sync",
            "target": "cloudflare-ip-list",
            "status": "error",
            "error": "HTTP 403\r\nforged",
            "timestamp": 1796552892,
        })
        self.assertEqual(err_ev.tier, "T4")
        self.assertNotIn("\n", err_ev.error)
        self.assertIn("error", err_ev.title().lower())

    def test_system_status_event_parsing_and_formatting(self) -> None:
        ev = nr.Event.parse({
            "event": "miragegate.system_status",
            "component": "ioc-engine",
            "status": "degraded",
            "severity": "critical",
            "summary": "ioc-engine unreachable",
            "details": {"dead_total": "3"},
            "timestamp": 1796552895,
        })
        self.assertEqual(ev.kind(), "system_status")
        self.assertEqual(ev.tier, "T4")
        self.assertIn("degraded", ev.title())
        facts = dict(ev.facts())
        self.assertEqual(facts["Component"], "ioc-engine")
        self.assertEqual(facts["dead_total"], "3")

        rec = nr.Event.parse({
            "event": "miragegate.system_status",
            "component": "ioc-engine",
            "status": "recovered",
            "summary": "ioc-engine recovered",
            "timestamp": 1796552900,
        })
        self.assertEqual(rec.tier, "T1")

    def test_per_channel_events_routing_and_validation(self) -> None:
        soc = nr.build_channel("soc-only", {
            "type": "generic",
            "url": self.sink.url("/soc"),
            "min_tier": "T3",
            "events": ["state_transition"],
        })
        ops = nr.build_channel("ops-only", {
            "type": "generic",
            "url": self.sink.url("/ops"),
            "min_tier": "T4",
            "events": ["waf_sync", "system_status"],
        })
        waf_ev = nr.Event.parse({
            "event": "miragegate.waf_sync",
            "target": "cf",
            "status": "ok",
            "added": ["203.0.113.7"],
            "active_count": 1,
            "timestamp": 1796552910,
        })
        res = nr.deliver_event((soc, ops), waf_ev)
        by_name = {r.channel: r.status for r in res}
        self.assertEqual(by_name["soc-only"], "filtered")
        # min_tier applies only to state_transition, so ops receives T2 waf_sync.
        self.assertEqual(by_name["ops-only"], "ok")

        sys_ev = nr.Event.parse({
            "event": "miragegate.system_status",
            "component": "tls-cert",
            "status": "degraded",
            "severity": "warning",
            "summary": "expires in 5 days",
            "timestamp": 1796552911,
        })
        res2 = nr.deliver_event((soc, ops), sys_ev)
        by_name2 = {r.channel: r.status for r in res2}
        self.assertEqual(by_name2["soc-only"], "filtered")
        self.assertEqual(by_name2["ops-only"], "ok")

        with self.assertRaises(nr.ConfigError):
            nr.build_channel("bad", {
                "type": "generic",
                "url": self.sink.url("/bad"),
                "events": ["unknown_event"],
            })

    def test_host_field_rendered_and_forwarded_in_generic_and_verbose(self) -> None:
        ev = nr.Event.parse({**SAMPLE, "host": "Decoy.Example.COM"})
        self.assertEqual(ev.host, "decoy.example.com")
        self.assertIn(("Host", "decoy.example.com"), ev.facts())
        self.assertIn("<code>decoy.example.com</code>", nr.render_telegram(ev))
        self.assertIn("`decoy.example.com`", nr.render_markdown(ev))
        self.assertIn("`decoy.example.com`", nr.render_discord_body(ev))

        ch = nr.build_channel("soar", {"type": "generic", "url": self.sink.url("/soar")})
        cfg = nr.RelayConfig(bind="127.0.0.1", port=0, path="/hook", channels=(ch,))
        server = nr.build_server(cfg, verbose=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            raw = json.dumps({**SAMPLE, "host": "decoy.example.com"}).encode("utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                status, body = post(f"http://127.0.0.1:{port}/hook", raw)
            self.assertEqual(status, 200, body)
            self.assertIn("[verbose] received event=miragegate.state_transition", buf.getvalue())
            self.assertIn("host=decoy.example.com", buf.getvalue())
            self.assertIn("[verbose] delivered: soar=ok", buf.getvalue())
            sent = json.loads(self.sink.requests[-1]["body"])
            self.assertEqual(sent["host"], "decoy.example.com")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
