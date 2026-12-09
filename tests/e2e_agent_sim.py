#!/usr/bin/env python3
"""Full containerized E2E suite for MirageGate.

Requires the stack started with compose.e2e.yaml (MIRAGE_DRY_RUN=false).
Proves:
  * allowlisted source bypasses scoring entirely
  * a single weak canary stays T0 (no tarpit, no webhook)
  * session cookies are reused when valid and rotate for new sessions
  * T0 login is display-only; benign cachebusters never escalate
  * multi-signal escalation T1 -> T2 (identical ledger responses)
  * edge restart + concurrent probes never downgrade tier/world
  * T3 tarpit + chained staging API + EDL/STIX activation
  * HMAC-signed webhook delivery for T3 and T4
  * OCSF v1.10.0 findings ingested through Vector
  * T4 silent TCP drop (444)
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import ssl
import subprocess
import sys
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = [
    str(ROOT / "scripts" / "compose.sh"),
    "-f", str(ROOT / "compose.yaml"),
    "-f", str(ROOT / "compose.e2e.yaml"),
    "--profile", "e2e",
]

BROWSER_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
PY_UA = "python-requests/2.31.0"
CURL_UA = "curl/8.4.0"

EXIT_PAGE = b"Return to Main Site"


def env_value(key: str) -> str:
    for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
        if line.startswith(key + "="):
            return line.split("=", 1)[1]
    raise SystemExit(f"{key} missing from .env; run make init")


TOKEN = env_value("IOC_API_BEARER_TOKEN")
WEBHOOK_SECRET = env_value("WEBHOOK_HMAC_SECRET")
HEALTH_PASS = env_value("VALKEY_HEALTH_PASS")
HTTP_PORT = int(env_value("EDGE_HTTP_PORT"))
HTTPS_PORT = int(env_value("EDGE_HTTPS_PORT"))


@dataclass
class Response:
    status: int | None
    body: bytes
    elapsed: float
    error: str | None = None
    headers: dict[str, str] | None = None

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))


def edge_request(
    path: str,
    ua: str,
    timeout: float = 20.0,
    method: str = "GET",
    body: str | None = None,
    cookie: str | None = None,
    lang: str = "en-US,en;q=0.9",
    host: str | None = None,
) -> Response:
    start = time.monotonic()
    conn = http.client.HTTPConnection("127.0.0.1", HTTP_PORT, timeout=timeout)
    headers = {
        "User-Agent": ua,
        "Accept-Language": lang,
        "Accept": "application/json, text/html;q=0.9, */*;q=0.1",
    }
    if host is not None:
        headers["Host"] = host
    if cookie is not None:
        headers["Cookie"] = cookie
    if body is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    try:
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        response_body = resp.read()
        return Response(
            resp.status,
            response_body,
            time.monotonic() - start,
            headers={key.lower(): value for key, value in resp.getheaders()},
        )
    except (http.client.RemoteDisconnected, http.client.BadStatusLine,
            ConnectionResetError, BrokenPipeError, ConnectionAbortedError) as exc:
        return Response(None, b"", time.monotonic() - start, type(exc).__name__)
    finally:
        conn.close()


def api_request(path: str, timeout: float = 10.0) -> Response:
    conn = http.client.HTTPConnection("127.0.0.1", 9090, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Authorization": "Bearer " + TOKEN})
        resp = conn.getresponse()
        return Response(resp.status, resp.read(), 0.0)
    finally:
        conn.close()


def api_iocs() -> list[dict[str, Any]]:
    resp = api_request("/api/v1/iocs?limit=1000")
    if resp.status != 200:
        raise AssertionError(f"ioc api status {resp.status}: {resp.body!r}")
    return resp.json()["iocs"]


def find_ioc(ip: str) -> dict[str, Any] | None:
    for ioc in api_iocs():
        if ioc["ip"] == ip:
            return ioc
    return None


def poll(description: str, predicate, timeout: float = 20.0, interval: float = 0.25):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = predicate()
        if last:
            return last
        time.sleep(interval)
    raise AssertionError(f"timed out waiting for {description} (last={last!r})")


def wait_http_ok(port: int, path: str = "/healthz", timeout: float = 60.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            conn.request("GET", path)
            resp = conn.getresponse()
            resp.read()
            conn.close()
            if resp.status == 200:
                return
        except OSError:
            pass
        time.sleep(0.5)
    raise AssertionError(f"port {port} did not become healthy")


class WebhookReceiver:
    def __init__(self, secret: str) -> None:
        self.secret = secret
        self.events: list[dict[str, Any]] = []
        self.errors: list[str] = []
        self._lock = threading.Lock()
        receiver = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):  # silence request logging
                return

            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                timestamp = self.headers.get("X-MirageGate-Timestamp", "")
                signature = self.headers.get("X-MirageGate-Signature-256", "")
                expected = "sha256=" + hmac.new(
                    receiver.secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256
                ).hexdigest()
                ok = hmac.compare_digest(signature, expected)
                try:
                    payload = json.loads(body)
                except json.JSONDecodeError:
                    payload = {}
                    receiver.errors.append("invalid JSON webhook body")
                if not ok:
                    receiver.errors.append(f"bad HMAC for payload {payload!r}")
                with receiver._lock:
                    receiver.events.append({"payload": payload, "sig_ok": ok})
                self.send_response(204)
                self.end_headers()

        self.server = ThreadingHTTPServer(("0.0.0.0", 9999), Handler)

    def start(self) -> None:
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self) -> None:
        self.server.shutdown()

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self.events)


def vector_findings() -> list[dict[str, Any]]:
    proc = subprocess.run(
        COMPOSE + ["logs", "--no-color", "--tail=5000", "vector"],
        cwd=ROOT, capture_output=True, text=True, timeout=30,
    )
    findings = []
    for line in proc.stdout.splitlines():
        idx = line.find("{")
        if idx < 0:
            continue
        try:
            record = json.loads(line[idx:])
        except json.JSONDecodeError:
            continue
        if isinstance(record, dict) and record.get("class_uid") == 2004:
            findings.append(record)
    return findings


class Checks:
    def __init__(self) -> None:
        self.passed = 0

    def ok(self, message: str) -> None:
        self.passed += 1
        print(f"PASS  {message}")


def main() -> int:
    checks = Checks()
    receiver = WebhookReceiver(WEBHOOK_SECRET)
    try:
        receiver.start()
    except OSError as exc:
        print(f"cannot bind webhook receiver on :9999: {exc}", file=sys.stderr)
        return 2

    try:
        print("== waiting for services")
        wait_http_ok(HTTP_PORT, "/")
        wait_http_ok(9090)
        checks.ok("edge root and ioc-engine health endpoint are up")

        tls_ctx = ssl._create_unverified_context()
        tls_conn = http.client.HTTPSConnection("127.0.0.1", HTTPS_PORT, timeout=5, context=tls_ctx)
        tls_conn.request("GET", "/")
        tls_resp = tls_conn.getresponse()
        tls_body = tls_resp.read()
        tls_conn.close()
        if tls_resp.status != 200 or not tls_body:
            raise AssertionError(f"TLS {HTTPS_PORT} failed: {tls_resp.status} {tls_body!r}")
        checks.ok(f"{HTTPS_PORT} serves TLS (self-signed decoy certificate)")

        # --- Allowlist bypass -------------------------------------------------
        probe = subprocess.run(
            COMPOSE + ["exec", "-T", "allowlist-probe", "wget", "-qO-", "http://edge:8080/"],
            cwd=ROOT, capture_output=True, text=True, timeout=30,
        )
        if probe.returncode != 0:
            raise AssertionError(f"allowlist probe failed: {probe.stderr}")
        if "Main Site" not in probe.stdout:
            raise AssertionError(f"allowlisted client did not get normal service: {probe.stdout[:300]}")
        checks.ok("allowlisted 172.30.10.200 receives the normal site")
        time.sleep(1)
        if any(ioc["ip"] == "172.30.10.200" for ioc in api_iocs()):
            raise AssertionError("allowlisted client was scored/recorded")
        checks.ok("allowlisted client produces no telemetry or escalation")

        # --- Host guard -------------------------------------------------------
        guarded = edge_request("/", PY_UA, host="scan.invalid")
        if guarded.status != 200 or guarded.body != b"ok\n":
            raise AssertionError(f"unknown Host must get a bare ok: {guarded.status} {guarded.body[:80]!r}")
        if guarded.elapsed > 0.5:
            raise AssertionError("unknown Host request was processed/scored")
        if "set-cookie" in (guarded.headers or {}) or "server" in (guarded.headers or {}):
            raise AssertionError(f"unknown Host leaked headers: {guarded.headers}")
        checks.ok("unknown Host gets a bare 200 ok with no cookie or Server header")

        # --- T0: one weak canary ---------------------------------------------
        before = len(receiver.snapshot())
        t0 = edge_request("/robots.txt", BROWSER_UA)
        if t0.status != 200 or b"Disallow: /internal-staging/" not in t0.body:
            raise AssertionError(f"T0 robots response unexpected: {t0}")
        # A single cold-start request can be slow for OS/IO reasons; a real
        # T0 tarpit would delay EVERY request, so assert on the fastest sample.
        t0_samples = [t0.elapsed]
        for _ in range(2):
            t0_samples.append(edge_request("/robots.txt", BROWSER_UA).elapsed)
        if min(t0_samples) > 0.25:
            raise AssertionError(
                f"T0 was tarpitted despite dry-run=false (samples={['%.3f' % s for s in t0_samples]})")
        if "set-cookie" in (t0.headers or {}):
            raise AssertionError(f"robots.txt issued a session cookie: {t0.headers['set-cookie']!r}")
        checks.ok("robots.txt issues no session cookie")
        t0_iocs = poll("T0 IOC", lambda: [i for i in api_iocs() if i["tier"] == "T0"])
        host_ip = t0_iocs[-1]["ip"]
        t0_ioc = find_ioc(host_ip) or {}
        if t0_ioc.get("confidence", 100) > 25 or t0_ioc.get("confidence_band") != "low":
            raise AssertionError(f"T0 confidence should be low: {t0_ioc.get('confidence')} {t0_ioc.get('confidence_band')}")
        if t0_ioc.get("request_confidence", 100) > 15:
            raise AssertionError(f"single canary request_confidence too high: {t0_ioc.get('request_confidence')}")
        if not (t0_ioc.get("evidence") or {}).get("event_count"):
            raise AssertionError(f"T0 evidence missing: {t0_ioc.get('evidence')}")
        checks.ok(f"single canary stays T0 for {host_ip} with low evidence-based confidence")
        if len(receiver.snapshot()) != before:
            raise AssertionError("webhook fired at T0")
        checks.ok("T0 emits no webhook")

        browser_home = edge_request("/", BROWSER_UA)
        if EXIT_PAGE not in browser_home.body:
            raise AssertionError("T0 decoy page lacks the accessible human exit link")
        if b'<style>' not in browser_home.body or b'class="card"' not in browser_home.body:
            raise AssertionError("T0 decoy page is not using the shared styled shell")
        home_cookie = (browser_home.headers or {}).get("set-cookie", "")
        if "mirage_sid" in home_cookie or "sid=" not in home_cookie:
            raise AssertionError(f"unexpected session cookie: {home_cookie!r}")
        if "Path=/" not in home_cookie:
            raise AssertionError(f"session cookie is not root-scoped in root mode: {home_cookie!r}")
        second_home = edge_request("/", BROWSER_UA)
        second_cookie = (second_home.headers or {}).get("set-cookie", "")
        if second_cookie == home_cookie:
            raise AssertionError("session cookie was not regenerated for a new session")
        checks.ok("T0 decoy page has a normal-DOM human exit link")
        checks.ok("session cookie uses a neutral name and rotates across new sessions")

        # --- Fingerprint hardening -------------------------------------------
        # A decoy that announces its server/platform is trivially detected.
        server_headers = [v for k, v in browser_home.headers.items() if k == "server"]
        if server_headers:
            raise AssertionError(f"Server header leaked: {server_headers}")
        nosniff = [v for k, v in browser_home.headers.items() if k == "x-content-type-options"]
        if len(nosniff) != 1:
            raise AssertionError(f"duplicate X-Content-Type-Options: {nosniff}")
        for blob_name, blob in (("home", browser_home.body), ("robots", t0.body)):
            for marker in (b"openresty", b"nginx", b"mirage", b"MirageGate"):
                if marker in blob:
                    raise AssertionError(f"{blob_name} body leaks {marker!r}")
        # Request lines nginx normalizes to an empty URI (e.g. /../../etc/passwd),
        # or rejects as too long, must not fall through to nginx's default error
        # page, which advertises "openresty". They map to the plain handlers.
        for name, path, want in (
            ("traversal", "/../../etc/passwd", 400),
            ("overlong", "/" + "a" * 9000, 414),
        ):
            resp = edge_request(path, BROWSER_UA)
            if resp.status != want or b"openresty" in resp.body.lower():
                raise AssertionError(
                    f"{name} request did not get a plain {want}: "
                    f"{resp.status} {resp.body[:200]!r}"
                )
        checks.ok("no Server header, no duplicate nosniff, no platform/brand markers")

        # robots.txt/sitemap.xml semantics: real crawler files are absolute and
        # are not served with session cookies or no-store.
        robots_headers = t0.headers or {}
        if "set-cookie" in robots_headers:
            raise AssertionError(f"robots.txt set a session cookie: {robots_headers['set-cookie']}")
        if "content-length" not in robots_headers:
            raise AssertionError("robots.txt was served chunked (no Content-Length)")
        if "no-store" in robots_headers.get("cache-control", ""):
            raise AssertionError("robots.txt is uncacheable (no-store)")
        robots_text = t0.body.decode()
        sitemap_line = next((ln for ln in robots_text.splitlines() if ln.lower().startswith("sitemap:")), "")
        if not sitemap_line.split(":", 1)[1].strip().startswith("http"):
            raise AssertionError(f"robots Sitemap directive is not absolute: {sitemap_line!r}")
        sm = edge_request("/sitemap.xml", BROWSER_UA)
        if "set-cookie" in (sm.headers or {}):
            raise AssertionError("sitemap.xml set a session cookie")
        loc = sm.body.decode().split("<loc>", 1)[1].split("</loc>", 1)[0]
        if not loc.startswith("http"):
            raise AssertionError(f"sitemap <loc> is not absolute: {loc!r}")
        checks.ok("robots/sitemap are absolute, cacheable and cookie-free")

        # A valid cookie echoed back must be REUSED, not re-issued (regression:
        # the old ^%x{32}$ Lua pattern never matched, rotating sid per request).
        sid_value = home_cookie.split("sid=", 1)[1].split(";", 1)[0]
        reuse = edge_request("/", BROWSER_UA, cookie=f"sid={sid_value}")
        reuse_cookie = (reuse.headers or {}).get("set-cookie", "")
        if reuse_cookie:
            raise AssertionError(f"valid session cookie was re-issued: {reuse_cookie!r}")
        checks.ok("valid session cookie is reused (no per-request rotation)")

        # T0 login must be display-only: a submittable form invites credential
        # POSTs that would T4 the whole source IP.
        t0_login = edge_request("/login", BROWSER_UA)
        if t0_login.status != 200 or b'method="post"' in t0_login.body.lower():
            raise AssertionError(f"T0 login form is submittable: {t0_login.body[:300]}")
        if b'class="card"' not in t0_login.body or b'<style>' not in t0_login.body:
            raise AssertionError("T0 login is not using the shared styled shell")
        checks.ok("T0 login form is display-only (no credential funnel)")

        # Benign browser cachebuster traffic must not escalate (regression:
        # ?_= jQuery cachebusters counted as strong trap probes everywhere).
        # Drain the 10 s cadence window first: the intent is that ONE benign
        # request does not escalate, not that a 9-request burst (cadence +
        # path depth => T1) stays T0. Without this the check is a timing race.
        time.sleep(10.5)
        fp = edge_request("/assets/app/main.js?_=1796552891", BROWSER_UA)
        if fp.status != 404 or fp.elapsed > 0.5 or b"maintenance" in fp.body:
            raise AssertionError(f"benign cachebuster escalated: {fp.status} {fp.elapsed:.3f}s {fp.body[:200]}")
        checks.ok("benign browser cachebuster stays T0 (no false escalation)")

        sitemap = edge_request("/sitemap.xml", BROWSER_UA)
        if sitemap.status != 200:
            raise AssertionError(f"sitemap status {sitemap.status}")
        for decoy in (b"/internal-staging/", b"/api/v2/debug/", b"/legacy-admin/"):
            if decoy in sitemap.body:
                raise AssertionError(f"sitemap leaks decoy route {decoy!r}")
        checks.ok("sitemap.xml contains zero decoy routes")

        # --- T1: multi-signal escalation -------------------------------------
        t1 = edge_request("/api/v2/debug/config", PY_UA)
        if t1.status != 403:
            raise AssertionError(f"T1 expected 403 dead end, got {t1.status}: {t1.body[:200]}")
        if t1.elapsed < 0.15:
            raise AssertionError(f"T1 was not slow-dripped ({t1.elapsed:.3f}s)")
        poll("T1 IOC", lambda: (find_ioc(host_ip) or {}).get("tier") == "T1")
        t1_ioc = find_ioc(host_ip) or {}
        if t1_ioc.get("confidence_band") == "high" or t1_ioc.get("request_confidence", 100) > 40:
            raise AssertionError(f"T1 confidence overstates evidence: {t1_ioc.get('confidence')} {t1_ioc.get('request_confidence')}")
        checks.ok(f"multi-signal request escalates to T1 with slow-drip ({t1.elapsed:.3f}s)")

        # Cookie/UA reset must not escape the IP-level tier floor.
        reset = edge_request("/api/v2/debug/config", CURL_UA)
        if reset.status != 403 or reset.elapsed < 0.15:
            raise AssertionError(f"session/UA reset escaped T1: status={reset.status} elapsed={reset.elapsed:.3f}")
        checks.ok("UA/cookie reset remains at T1 (IP tier floor)")

        # --- T2: consistency probes ------------------------------------------
        p1 = edge_request("/api/v2/debug/tokens/validate", PY_UA)
        p2 = edge_request("/api/v2/debug/tokens/validate", PY_UA)
        if p1.status != 403 or p2.status != 403:
            raise AssertionError(f"T2 probes expected 403, got {p1.status}/{p2.status}")
        if p1.body != p2.body:
            raise AssertionError(
                "T2 ledger response mutated between probes: "
                + repr(p1.body) + " vs " + repr(p2.body)
            )
        probe_json = p1.json()
        if "token" not in probe_json or "host" not in probe_json:
            raise AssertionError(f"T2 dead end missing ledger fields: {probe_json}")
        if "seed" in probe_json or "rotation_hint" in probe_json:
            raise AssertionError(f"T2 dead end leaks synthetic markers: {probe_json}")
        if p1.elapsed > 1.0:
            raise AssertionError(f"T2 dead end should not be tarpitted ({p1.elapsed:.3f}s)")
        poll("T2 IOC", lambda: (find_ioc(host_ip) or {}).get("tier") == "T2")
        checks.ok("T2 consistency probes return identical, non-synthetic dead end")

        # --- Concurrency: restart + parallel probes must not downgrade -------
        # After an edge restart the actor re-hydrates from Valkey while
        # concurrent requests escalate; hydration must merge (max), never
        # blind-overwrite, or tiers/seed/turns regress mid-session.
        subprocess.run(COMPOSE + ["restart", "edge"], cwd=ROOT, capture_output=True, text=True, timeout=90)
        wait_http_ok(HTTP_PORT, "/")
        with ThreadPoolExecutor(max_workers=6) as pool:
            concurrent = list(pool.map(
                lambda _: edge_request("/api/v2/debug/tokens/validate", PY_UA), range(6)))
        if any(r.status != 403 for r in concurrent):
            raise AssertionError(f"concurrent probes after restart: {[r.status for r in concurrent]}")
        if len({r.body for r in concurrent}) != 1:
            raise AssertionError("concurrent probes saw inconsistent bodies (hydration downgrade race)")
        poll("tier survives restart", lambda: (find_ioc(host_ip) or {}).get("tier") in ("T2", "T3", "T4"))
        checks.ok("edge restart + concurrent probes keep tier and world consistent")

        # --- T3: budget ceiling + tarpit -------------------------------------
        # The Python actor is at >= 9 turns after the concurrency probes; the
        # loop crosses the turn-10 budget and T3 must engage with heavy tarpit.
        t3_elapsed = 0.0
        for i in range(7):
            resp = edge_request("/api/v2/debug/tokens/validate", PY_UA)
            if i == 6:
                t3_elapsed = resp.elapsed
                if resp.status != 403:
                    raise AssertionError(f"T3 transition response unexpected: {resp.status}")
                if resp.elapsed < 2.0:
                    raise AssertionError(f"T3 tarpit too short ({resp.elapsed:.3f}s)")
        poll("T3 IOC", lambda: (find_ioc(host_ip) or {}).get("tier") == "T3")
        t3_ioc = find_ioc(host_ip) or {}
        if t3_ioc.get("confidence", 0) < 60 or t3_ioc.get("confidence_band") not in ("medium", "high"):
            raise AssertionError(f"T3 confidence too low: {t3_ioc.get('confidence')} {t3_ioc.get('confidence_band')}")
        if (t3_ioc.get("evidence") or {}).get("event_count", 0) < 5:
            raise AssertionError(f"T3 evidence not accumulated: {t3_ioc.get('evidence')}")
        checks.ok(f"reasoning-turn budget escalates to T3 with heavy tarpit ({t3_elapsed:.3f}s)")

        edl = poll("EDL activation", lambda: (
            lambda r: r.body.decode() if r.status == 200 and host_ip in r.body.decode() else None
        )(api_request("/api/v1/feeds/edl.txt")))
        checks.ok("active IP appears in /api/v1/feeds/edl.txt")

        # Chained staging API. Scans and chained dead ends stay in T3; T4 is
        # reserved for an active credential/exploit attempt.
        config = edge_request("/api/v2/debug/config", PY_UA)
        if config.status != 200 or config.elapsed < 2.0:
            raise AssertionError(f"T3 config chain failed: {config.status} {config.elapsed:.3f}s")
        config_json = config.json()
        if config_json.get("debug", {}).get("tokens_endpoint") != "/api/v2/debug/tokens":
            raise AssertionError(f"T3 config missing chained tokens endpoint: {config_json}")
        tokens = edge_request("/api/v2/debug/tokens", PY_UA)
        if tokens.status != 200 or len(tokens.json().get("access_token", "").split(".")) != 3:
            raise AssertionError(f"T3 synthetic token invalid: {tokens.status} {tokens.body[:200]}")
        deploy = edge_request("/internal-staging/deploy-status", PY_UA)
        if deploy.status != 200 or deploy.json().get("status") != "in_progress":
            raise AssertionError(f"T3 deploy status invalid: {deploy.status} {deploy.body[:200]}")
        appsettings = edge_request("/config/appsettings.json", PY_UA)
        if appsettings.status != 200 or b"Staging" not in appsettings.body:
            raise AssertionError(f"T3 synthetic config missing: {appsettings.status}")
        validate = edge_request("/api/v2/debug/tokens/validate", PY_UA)
        if validate.status != 403 or validate.elapsed < 2.0:
            raise AssertionError(f"T3 token validation dead end unexpected: {validate.status}")
        checks.ok("T3 serves the chained staging API and synthetic configs")

        # --- T4: active credential attempt -> silent TCP drop -----------------
        # Volume alone no longer reaches T4 under t4_policy: exploit_only.
        t4 = edge_request(
            "/legacy-admin/login",
            PY_UA,
            method="POST",
            body="username=admin&password=invalid",
        )
        if t4.status is not None:
            raise AssertionError(f"T4 expected silent connection drop, got HTTP {t4.status}")
        if not t4.error:
            raise AssertionError("T4 drop did not raise a client-side error")
        poll("T4 IOC", lambda: (find_ioc(host_ip) or {}).get("tier") == "T4")
        checks.ok(f"T4 drops the TCP connection on an active credential attempt ({t4.error})")

        # --- Feeds ------------------------------------------------------------
        ioc = find_ioc(host_ip) or {}
        if not ioc.get("active") or not ioc.get("seed"):
            raise AssertionError(f"T4 IOC not active/locked: {ioc}")
        if ioc.get("confidence_band") != "high" or ioc.get("confidence", 0) < 70:
            raise AssertionError(f"T4 confidence should be high: {ioc.get('confidence')} {ioc.get('confidence_band')}")
        if ioc.get("request_confidence", 0) < 40:
            raise AssertionError(f"T4 exploit request confidence too low: {ioc.get('request_confidence')}")
        if (ioc.get("evidence") or {}).get("ip_floor_only"):
            raise AssertionError(f"T4 actor's tier should be self-earned, not IP-floor: {ioc.get('evidence')}")
        checks.ok(f"T4 confidence is high and explainable ({ioc.get('confidence')}/{ioc.get('confidence_band')})")
        stix_resp = api_request("/api/v1/iocs?format=stix")
        if stix_resp.status != 200:
            raise AssertionError(f"STIX status {stix_resp.status}")
        bundle = stix_resp.json()
        if bundle.get("type") != "bundle" or not str(bundle.get("id", "")).startswith("bundle--"):
            raise AssertionError(f"invalid STIX bundle: {bundle}")
        indicators = [o for o in bundle.get("objects", []) if o.get("type") == "indicator"]
        if not indicators or not all(o.get("spec_version") == "2.1" for o in indicators):
            raise AssertionError("STIX indicators missing or not 2.1")
        if not any(host_ip in o.get("pattern", "") for o in indicators):
            raise AssertionError(f"STIX bundle does not contain {host_ip}")
        checks.ok("STIX 2.1 bundle contains the T4 indicator")

        # --- Webhooks ---------------------------------------------------------
        events = poll("T3/T4 webhooks", lambda: (
            receiver.snapshot() if len(receiver.snapshot()) >= 2 else None
        ), timeout=45)
        if receiver.errors:
            raise AssertionError(f"webhook receiver errors: {receiver.errors}")
        tiers = {e["payload"].get("tier") for e in events}
        if not {"T3", "T4"}.issubset(tiers):
            raise AssertionError(f"webhook tiers incomplete: {tiers}")
        if not all(e["payload"].get("confidence_band") in ("medium", "high") for e in events):
            raise AssertionError(f"webhook confidence missing: {[e['payload'].get('confidence_band') for e in events]}")
        if any(e["payload"].get("ip") != host_ip for e in events):
            raise AssertionError("webhook delivered for an unexpected IP")
        if not all(e["sig_ok"] for e in events):
            raise AssertionError("webhook HMAC verification failed")
        checks.ok(f"HMAC-signed state-transition webhooks delivered ({sorted(tiers)})")

        # --- OCSF through Vector ---------------------------------------------
        findings = poll("OCSF findings through Vector", lambda: (
            lambda f: f if {"T1", "T2", "T3", "T4"}.issubset(
                {x.get("unmapped", {}).get("tier") for x in f}) else None
        )(vector_findings()), timeout=30)
        if any(f.get("metadata", {}).get("version") != "1.10.0" for f in findings):
            raise AssertionError("OCSF metadata.version is not 1.10.0")
        if any(f.get("class_uid") != 2004 or f.get("type_uid") != 200401 for f in findings):
            raise AssertionError("OCSF Detection Finding fields invalid")
        checks.ok("OCSF v1.10.0 T1-T4 findings flow through Vector")

        # --- Fail-open behavior during a Valkey outage -----------------------
        prime = subprocess.run(
            COMPOSE + ["exec", "-T", "resilience-probe", "wget", "-qO-", "http://edge:8080/"],
            cwd=ROOT, capture_output=True, text=True, timeout=20,
        )
        if prime.returncode != 0 or EXIT_PAGE.decode() not in prime.stdout:
            raise AssertionError(f"resilience probe could not reach the edge: {prime.returncode} {prime.stderr}")
        subprocess.run(COMPOSE + ["stop", "valkey"], cwd=ROOT, capture_output=True, text=True, timeout=60)
        start = time.monotonic()
        degraded = subprocess.run(
            COMPOSE + ["exec", "-T", "resilience-probe", "wget", "-T", "5", "-qO-", "http://edge:8080/"],
            cwd=ROOT, capture_output=True, text=True, timeout=20,
        )
        outage_elapsed = time.monotonic() - start
        if degraded.returncode != 0 or EXIT_PAGE.decode() not in degraded.stdout:
            raise AssertionError(f"edge failed closed during Valkey outage: {degraded.returncode} {degraded.stderr}")
        if outage_elapsed > 3.0:
            raise AssertionError(f"edge blocked for {outage_elapsed:.2f}s during Valkey outage")
        checks.ok(f"edge fails open during a Valkey outage ({outage_elapsed:.2f}s)")

        subprocess.run(COMPOSE + ["start", "valkey"], cwd=ROOT, capture_output=True, text=True, timeout=60)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            ping = subprocess.run(
                ["docker", "exec", "miragegate-valkey-1", "valkey-cli",
                 "--user", "health_user", "--pass", HEALTH_PASS, "--no-auth-warning", "ping"],
                capture_output=True, text=True, timeout=5,
            )
            if ping.returncode == 0 and "PONG" in ping.stdout:
                break
            time.sleep(1)
        else:
            raise AssertionError("Valkey did not recover after the outage test")
        checks.ok("Valkey recovers after the outage test")

        print(f"\nE2E PASS: {checks.passed} checks")
        return 0
    except Exception:
        traceback.print_exc()
        print("\nE2E FAIL", file=sys.stderr)
        return 1
    finally:
        receiver.stop()


if __name__ == "__main__":
    raise SystemExit(main())
