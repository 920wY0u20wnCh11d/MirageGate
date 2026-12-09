#!/usr/bin/env python3
"""Full-capability path-prefix E2E (make e2e-base-path).

Proves the base_path feature serves the COMPLETE deception world under a
production path (/staging) with no capability downgrade:
  * edge owns only the prefix; production paths get a plain unscored 404
  * full portal/robots/sitemap/login/chained API under the prefix
  * world links, JSON chain references and robots branches re-anchored
  * sid cookie scoped to the prefix (no production cookie collision)
  * human exit link leads to the production root
  * T0 false-positive regressions, T1->T2->T3->T4 ladder, EDL activation
  * telemetry keeps the FULL request URI for SOC correlation

Requires the stack started with compose.basepath.yaml (dry-run off).
"""
from __future__ import annotations

import http.client
import json
import sys
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BROWSER_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
PY_UA = "python-requests/2.31.0"
BASE = "/staging"


def env_value(key: str) -> str:
    for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
        if line.startswith(key + "="):
            return line.split("=", 1)[1]
    raise SystemExit(f"{key} missing from .env; run make init")


TOKEN = env_value("IOC_API_BEARER_TOKEN")
HTTP_PORT = int(env_value("EDGE_HTTP_PORT"))


def req(path: str, ua: str = BROWSER_UA, method: str = "GET", body: str | None = None,
        cookie: str | None = None, timeout: float = 20.0, host: str | None = None):
    start = time.monotonic()
    conn = http.client.HTTPConnection("127.0.0.1", HTTP_PORT, timeout=timeout)
    headers = {"User-Agent": ua, "Accept-Language": "en-US,en;q=0.9"}
    if host is not None:
        headers["Host"] = host
    if cookie:
        headers["Cookie"] = cookie
    if body is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    try:
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        return {
            "status": resp.status, "body": data, "elapsed": time.monotonic() - start,
            "headers": {k.lower(): v for k, v in resp.getheaders()}, "error": None,
        }
    except (http.client.RemoteDisconnected, http.client.BadStatusLine,
            ConnectionResetError, BrokenPipeError, ConnectionAbortedError) as exc:
        return {"status": None, "body": b"", "elapsed": time.monotonic() - start,
                "headers": {}, "error": type(exc).__name__}
    finally:
        conn.close()


def api(path: str):
    conn = http.client.HTTPConnection("127.0.0.1", 9090, timeout=10)
    try:
        conn.request("GET", path, headers={"Authorization": "Bearer " + TOKEN})
        resp = conn.getresponse()
        return resp.status, json.loads(resp.read())
    finally:
        conn.close()


def api_raw(path: str):
    conn = http.client.HTTPConnection("127.0.0.1", 9090, timeout=10)
    try:
        conn.request("GET", path, headers={"Authorization": "Bearer " + TOKEN})
        resp = conn.getresponse()
        return resp.status, resp.read().decode()
    finally:
        conn.close()


def poll(desc, fn, timeout=20.0):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = fn()
        if last:
            return last
        time.sleep(0.25)
    raise AssertionError(f"timed out waiting for {desc} (last={last!r})")


def find_ioc(ip: str):
    status, body = api("/api/v1/iocs?limit=1000")
    if status != 200:
        raise AssertionError(f"ioc api status {status}")
    for ioc in body["iocs"]:
        if ioc["ip"] == ip:
            return ioc
    return None


class Checks:
    def __init__(self):
        self.passed = 0

    def ok(self, msg):
        self.passed += 1
        print(f"PASS  {msg}")


def main() -> int:
    checks = Checks()
    try:
        # --- prefix ownership -------------------------------------------------
        poll("edge up", lambda: req(BASE + "/")["status"] == 200)
        root = req("/")
        prod = req("/api/v2/debug/config", PY_UA)
        if root["status"] != 404 or prod["status"] != 404:
            raise AssertionError(f"edge must 404 outside the prefix: /={root['status']} prod={prod['status']}")
        if prod["elapsed"] > 0.5:
            raise AssertionError("outside-prefix request was processed/scored")
        checks.ok("edge owns only /staging; production paths get unscored 404")

        # --- host guard -------------------------------------------------------
        guard = req(BASE + "/", ua=PY_UA, host="scan.invalid")
        if guard["status"] != 200 or guard["body"] != b"ok\n":
            raise AssertionError(f"unknown Host must get a bare ok: {guard['status']} {guard['body'][:80]!r}")
        if guard["elapsed"] > 0.5:
            raise AssertionError("unknown Host response was processed/scored")
        if guard["headers"].get("set-cookie") or guard["headers"].get("server"):
            raise AssertionError(f"unknown Host leaked headers: {guard['headers']}")
        if guard["headers"].get("x-frame-options") or guard["headers"].get("content-security-policy"):
            raise AssertionError("unknown Host received decoy hardening headers")

        guard_root = req("/", ua=PY_UA, host="scan.invalid")
        if guard_root["status"] != 200 or guard_root["body"] != b"ok\n":
            raise AssertionError("host guard must run before the base_path 404")
        checks.ok("unknown Host gets a bare 200 ok before scoring and base_path")

        guard_post = req(BASE + "/login", ua=PY_UA, method="POST",
                         body="username=root&password=x", host="scan.invalid")
        if guard_post["status"] != 200 or guard_post["body"] != b"ok\n":
            raise AssertionError(f"unknown Host POST not handled uniformly: {guard_post['status']}")
        checks.ok("unknown Host POST also gets ok (no credential-path leak)")

        port_host = req(BASE + "/", host=f"127.0.0.1:{HTTP_PORT}")
        if port_host["status"] != 200 or b"/staging/login" not in port_host["body"]:
            raise AssertionError(f"allowed Host with a port was not normalized: {port_host['status']}")
        checks.ok("allowed Host with :port is normalized and served")

        portal = req(BASE + "/")
        if portal["status"] != 200 or b"/staging/login" not in portal["body"]:
            raise AssertionError(f"T0 decoy home links not re-anchored: {portal['body'][:300]}")
        if b'href="/">Return to Main Site' not in portal["body"]:
            raise AssertionError("human exit link must lead to the production root")
        checks.ok("T0 decoy home under prefix with re-anchored links and production exit")

        robots = req(BASE + "/robots.txt")
        if robots["status"] != 200 or b"Disallow: /staging/internal-staging/" not in robots["body"]:
            raise AssertionError(f"robots branches not prefixed: {robots['body'][:200]}")
        sm_line = next((ln for ln in robots["body"].decode().splitlines()
                        if ln.lower().startswith("sitemap:")), "")
        if not sm_line.split(":", 1)[1].strip().startswith("http"):
            raise AssertionError(f"robots Sitemap under prefix is not absolute: {sm_line!r}")
        if "set-cookie" in robots["headers"]:
            raise AssertionError("robots.txt under prefix set a session cookie")
        checks.ok("robots lure under prefix: prefixed, absolute sitemap, no cookie")

        sitemap = req(BASE + "/sitemap.xml")
        if sitemap["status"] != 200:
            raise AssertionError(f"sitemap status {sitemap['status']}")
        loc = sitemap["body"].decode().split("<loc>", 1)[1].split("</loc>", 1)[0]
        if not loc.startswith("http") or not loc.rstrip("/").endswith(BASE):
            raise AssertionError(f"sitemap <loc> must be an absolute prefixed URL: {loc!r}")
        if "set-cookie" in sitemap["headers"]:
            raise AssertionError("sitemap.xml under prefix set a session cookie")
        for decoy in (b"/staging/internal-staging/", b"/staging/api/v2/debug/", b"/staging/legacy-admin/"):
            if decoy in sitemap["body"]:
                raise AssertionError(f"sitemap leaks decoy route {decoy!r}")
        checks.ok("sitemap under prefix contains zero decoy routes")

        cookie = portal["headers"].get("set-cookie", "")
        if "Path=/staging" not in cookie or "sid=" not in cookie:
            raise AssertionError(f"cookie not scoped to prefix: {cookie!r}")
        sid = cookie.split("sid=", 1)[1].split(";", 1)[0]
        reuse = req(BASE + "/", cookie=f"sid={sid}")
        if reuse["headers"].get("set-cookie"):
            raise AssertionError("valid prefix cookie was re-issued")
        checks.ok("sid cookie scoped to Path=/staging and reused when valid")

        login = req(BASE + "/login")
        if login["status"] != 200 or b'method="post"' in login["body"].lower():
            raise AssertionError("T0 login must be display-only")
        checks.ok("T0 login under prefix is display-only")

        fp = req(BASE + "/assets/app/main.js?_=1796552891")
        if fp["status"] != 404 or fp["elapsed"] > 0.5 or b"maintenance" in fp["body"]:
            raise AssertionError(f"benign cachebuster escalated: {fp['status']} {fp['elapsed']:.3f}s")
        checks.ok("benign cachebuster under prefix stays T0")

        # --- escalation ladder --------------------------------------------------
        t1 = req(BASE + "/api/v2/debug/config", PY_UA)
        if t1["status"] != 403 or t1["elapsed"] < 0.15:
            raise AssertionError(f"T1 expected 403 + jitter: {t1['status']} {t1['elapsed']:.3f}s")
        host_ip = poll("T1 IOC", lambda: next(
            (i["ip"] for i in api("/api/v1/iocs?limit=1000")[1]["iocs"] if i["tier"] == "T1"), None))
        checks.ok(f"T1 escalation under prefix with slow-drip ({t1['elapsed']:.3f}s)")

        world_portal = req(BASE + "/", PY_UA)
        if world_portal["status"] != 200 or b"/staging/api/v2/debug/config" not in world_portal["body"]:
            raise AssertionError(f"locked world portal links not re-anchored: {world_portal['body'][:300]}")
        if b'href="/">Return to Main Site' not in world_portal["body"]:
            raise AssertionError("world portal exit link must lead to the production root")
        checks.ok("T1 locked world portal fully re-anchored under prefix")

        p1 = req(BASE + "/api/v2/debug/tokens/validate", PY_UA)
        p2 = req(BASE + "/api/v2/debug/tokens/validate", PY_UA)
        if p1["status"] != 403 or p1["body"] != p2["body"] or b'"active":false' not in p1["body"]:
            raise AssertionError(f"T2 dead ends inconsistent: {p1['status']} {p1['body'][:200]}")
        poll("T2 IOC", lambda: (find_ioc(host_ip) or {}).get("tier") == "T2")
        checks.ok("T2 consistency probes byte-identical under prefix")

        t3_elapsed = 0.0
        for i in range(7):
            r = req(BASE + "/api/v2/debug/tokens/validate", PY_UA)
            if i == 6:
                t3_elapsed = r["elapsed"]
                if r["status"] != 403 or r["elapsed"] < 2.0:
                    raise AssertionError(f"T3 expected 403 + heavy tarpit: {r['status']} {r['elapsed']:.3f}s")
        poll("T3 IOC", lambda: (find_ioc(host_ip) or {}).get("tier") == "T3")
        checks.ok(f"T3 turn budget + heavy tarpit under prefix ({t3_elapsed:.3f}s)")

        config = req(BASE + "/api/v2/debug/config", PY_UA)
        if config["status"] != 200:
            raise AssertionError(f"T3 chain config status {config['status']}")
        cj = json.loads(config["body"])
        if cj.get("debug", {}).get("tokens_endpoint") != "/staging/api/v2/debug/tokens":
            raise AssertionError(f"JSON chain reference not re-anchored: {cj}")
        tokens = req(BASE + "/api/v2/debug/tokens", PY_UA)
        if tokens["status"] != 200 or len(json.loads(tokens["body"]).get("access_token", "").split(".")) != 3:
            raise AssertionError("T3 synthetic token chain broken")
        checks.ok("T3 chained API fully re-anchored under prefix (JSON references included)")

        poll("EDL activation", lambda: (
            lambda r: True if r[0] == 200 and host_ip in r[1] else None
        )(api_raw("/api/v1/feeds/edl.txt")))
        checks.ok("active prefix actor appears in EDL")

        t4 = req(BASE + "/legacy-admin/login", PY_UA, method="POST",
                 body="username=admin&password=invalid")
        if t4["status"] is not None or not t4["error"]:
            raise AssertionError(f"T4 expected silent drop, got {t4['status']}")
        ioc = poll("T4 IOC", lambda: (find_ioc(host_ip) or {}).get("tier") == "T4" and find_ioc(host_ip))
        if not ioc.get("active"):
            raise AssertionError(f"T4 IOC not active: {ioc}")
        checks.ok(f"T4 silent drop on credential attempt under prefix ({t4['error']})")

        status, body = api(f"/api/v1/iocs/{host_ip}/events?limit=5")
        if status != 200 or not any(e.get("uri", "").startswith("/staging/") for e in body["events"]):
            raise AssertionError(f"telemetry must keep the FULL prefixed URI: {body}")
        checks.ok("telemetry retains full request URI for production-log correlation")

        print(f"\nBASE-PATH E2E PASS: {checks.passed} checks")
        return 0
    except Exception:
        traceback.print_exc()
        print("\nBASE-PATH E2E FAIL", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())