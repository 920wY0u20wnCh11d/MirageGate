#!/usr/bin/env python3
"""MirageGate edge-triggered system-status watchdog.

Monitors silent-failure signals (ioc-engine /healthz + /metrics dead-letters &
stream errors, optional edge telemetry errors, and TLS certificate expiry) and
POSTs HMAC-signed `miragegate.system_status` alerts to notify-relay ONLY on
state transitions (degraded / recovered). Also supports an optional external
heartbeat URL (dead-man's switch) pinged when all checks are healthy.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(
            req.full_url, code, "redirects are refused by health_watch", headers, fp
        )


def load_dotenv(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
            v = v[1:-1]
        out[k.strip()] = v
    return out


def http_call(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 5.0,
) -> tuple[int, bytes]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"invalid URL: {url!r}")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    with opener.open(req, timeout=timeout) as resp:
        return resp.status, resp.read(1 << 20)


def parse_prometheus(text: str) -> dict[str, int]:
    values: dict[str, int] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2:
            continue
        try:
            values[parts[0]] = int(float(parts[1]))
        except ValueError:
            continue
    return values


def cert_days_remaining(cert_path: Path, now: dt.datetime | None = None) -> float | None:
    if not cert_path.is_file():
        return None
    proc = subprocess.run(
        ["openssl", "x509", "-in", str(cert_path), "-enddate", "-noout"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    line = proc.stdout.strip()
    if not line.startswith("notAfter="):
        return None
    raw = line.split("=", 1)[1].strip()
    # OpenSSL prints e.g. "Dec 12 14:20:00 2027 GMT"
    parsed = dt.datetime.strptime(raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
    ref = now or dt.datetime.now(dt.timezone.utc)
    return (parsed - ref).total_seconds() / 86400.0


def post_status_alert(
    notify_url: str,
    secret: str,
    component: str,
    status: str,
    severity: str,
    summary: str,
    details: dict[str, Any] | None = None,
    error: str = "",
    timeout: float = 4.0,
) -> None:
    payload: dict[str, Any] = {
        "event": "miragegate.system_status",
        "component": component,
        "status": status,
        "severity": severity,
        "summary": summary,
        "timestamp": int(time.time()),
    }
    if error:
        payload["error"] = error
    if details:
        payload["details"] = details
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ts = str(payload["timestamp"])
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "MirageGate-HealthWatch/1.0",
        "X-MirageGate-Event": "system-status",
        "X-MirageGate-Timestamp": ts,
    }
    if secret:
        sig = hmac.new(
            secret.encode("utf-8"),
            ts.encode("utf-8") + b"." + body,
            hashlib.sha256,
        ).hexdigest()
        headers["X-MirageGate-Signature-256"] = f"sha256={sig}"
    http_call("POST", notify_url, headers=headers, body=body, timeout=timeout)


def evaluate_once(
    api_url: str,
    token: str,
    prev_state: dict[str, Any],
    cert_path: Path | None = None,
    cert_warn_days: int = 14,
    edge_metrics_url: str = "",
    timeout: float = 4.0,
) -> tuple[dict[str, Any], list[dict[str, Any]], bool]:
    """Run all checks and return (new_state, alerts_to_send, all_healthy)."""
    state: dict[str, Any] = {
        "components": dict(prev_state.get("components") or {}),
        "counters": dict(prev_state.get("counters") or {}),
    }
    alerts: list[dict[str, Any]] = []
    all_healthy = True

    def transition(component: str, healthy: bool, severity: str, summary: str,
                   details: dict[str, Any] | None = None, error: str = "") -> None:
        nonlocal all_healthy
        prev_status = state["components"].get(component, "ok")
        if not healthy:
            all_healthy = False
            if prev_status != "degraded":
                state["components"][component] = "degraded"
                alerts.append({
                    "component": component,
                    "status": "degraded",
                    "severity": severity,
                    "summary": summary,
                    "details": details or {},
                    "error": error,
                })
        else:
            state["components"][component] = "ok"
            if prev_status == "degraded":
                alerts.append({
                    "component": component,
                    "status": "recovered",
                    "severity": "info",
                    "summary": f"{component} recovered",
                    "details": details or {},
                    "error": "",
                })

    # 1. ioc-engine /healthz
    base = api_url.rstrip("/")
    ioc_ok = False
    try:
        code, _ = http_call("GET", f"{base}/healthz", timeout=timeout)
        ioc_ok = code == 200
        transition(
            "ioc-engine", ioc_ok, "critical",
            "ioc-engine /healthz returned non-200",
            error="" if ioc_ok else f"HTTP {code}",
        )
    except Exception as exc:  # noqa: BLE001
        transition("ioc-engine", False, "critical", "ioc-engine unreachable", error=str(exc))

    # 2. ioc-engine /metrics (dead-letter webhooks & stream errors)
    if ioc_ok and token:
        try:
            code, raw = http_call(
                "GET", f"{base}/metrics",
                headers={"Authorization": f"Bearer {token}"},
                timeout=timeout,
            )
            if code == 200:
                metrics = parse_prometheus(raw.decode("utf-8", errors="replace"))
                dead = metrics.get('miragegate_webhook_queue_jobs{status="dead"}', 0)
                prev_dead = int(state["counters"].get("webhook_dead", dead))
                state["counters"]["webhook_dead"] = dead
                if dead > prev_dead:
                    all_healthy = False
                    alerts.append({
                        "component": "webhooks",
                        "status": "degraded",
                        "severity": "warning",
                        "summary": f"{dead - prev_dead} webhook job(s) dead-lettered",
                        "details": {"dead_total": str(dead)},
                        "error": "",
                    })
                s_err = metrics.get("miragegate_stream_events_errors_total", 0)
                prev_s_err = int(state["counters"].get("stream_errors", s_err))
                state["counters"]["stream_errors"] = s_err
                if s_err > prev_s_err:
                    all_healthy = False
                    alerts.append({
                        "component": "ioc-stream",
                        "status": "degraded",
                        "severity": "warning",
                        "summary": f"{s_err - prev_s_err} Valkey stream processing error(s)",
                        "details": {"stream_errors_total": str(s_err)},
                        "error": "",
                    })
        except Exception as exc:  # noqa: BLE001
            transition("ioc-metrics", False, "warning", "ioc-engine /metrics check failed", error=str(exc))

    # 3. Optional edge metrics (telemetry fail-open blindness)
    if edge_metrics_url:
        try:
            code, raw = http_call("GET", edge_metrics_url, timeout=timeout)
            if code == 200:
                em = json.loads(raw.decode("utf-8"))
                t_err = int(em.get("telemetry_errors") or 0) + int(em.get("telemetry_timer_errors") or 0)
                prev_t = int(state["counters"].get("edge_telemetry_errors", t_err))
                state["counters"]["edge_telemetry_errors"] = t_err
                transition("edge-metrics", True, "info", "edge metrics ok")
                if t_err > prev_t:
                    all_healthy = False
                    alerts.append({
                        "component": "edge-telemetry",
                        "status": "degraded",
                        "severity": "warning",
                        "summary": f"edge Valkey fail-open active (+{t_err - prev_t} telemetry errors)",
                        "details": {"telemetry_errors": str(t_err)},
                        "error": "",
                    })
            else:
                transition("edge-metrics", False, "warning", "edge metrics returned non-200", error=f"HTTP {code}")
        except Exception as exc:  # noqa: BLE001
            transition("edge-metrics", False, "warning", "edge metrics unreachable", error=str(exc))

    # 4. Optional TLS certificate expiry
    if cert_path is not None:
        days = cert_days_remaining(cert_path)
        if days is not None:
            if days <= cert_warn_days:
                sev = "critical" if days <= 3 else "warning"
                transition(
                    "tls-cert", False, sev,
                    f"TLS certificate expires in {days:.1f} day(s)",
                    details={"cert": str(cert_path), "days_remaining": f"{days:.1f}"},
                )
            else:
                transition("tls-cert", True, "info", "TLS certificate valid")

    return state, alerts, all_healthy


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="MirageGate edge-triggered system status watchdog")
    parser.add_argument("--env", default="", help="Path to .env file (default: repo .env)")
    parser.add_argument("--api-url", default="", help="Pull API base URL")
    parser.add_argument("--token", default="", help="Pull API bearer token")
    parser.add_argument("--notify-url", default="", help="notify-relay /hook URL (e.g. http://127.0.0.1:9099/hook)")
    parser.add_argument("--secret", default="", help="WEBHOOK_HMAC_SECRET for signing alerts")
    parser.add_argument("--edge-metrics-url", default="", help="Optional edge /metrics URL")
    parser.add_argument("--cert", default="", help="Path to TLS cert for expiry monitoring")
    parser.add_argument("--cert-warn-days", type=int, default=14, help="Warn when cert expires within N days")
    parser.add_argument("--heartbeat-url", default="", help="Optional external dead-man's-switch URL pinged when healthy")
    parser.add_argument("--state-file", default="/tmp/miragegate-health-state.json", help="State file for edge-triggered transitions")
    parser.add_argument("--once", action="store_true", help="Run one check cycle and exit")
    parser.add_argument("--interval", type=int, default=60, help="Poll interval in seconds (daemon mode)")
    args = parser.parse_args(argv)

    dotenv = load_dotenv(Path(args.env) if args.env else ROOT / ".env")
    host = os.environ.get("MGMT_BIND_IP") or dotenv.get("MGMT_BIND_IP") or "127.0.0.1"
    if host in ("0.0.0.0", "::"):
        host = "127.0.0.1"
    port = os.environ.get("MGMT_PORT") or dotenv.get("MGMT_PORT") or "9090"
    api_url = args.api_url or f"http://{host}:{port}"
    token = args.token or os.environ.get("IOC_API_BEARER_TOKEN") or dotenv.get("IOC_API_BEARER_TOKEN") or ""
    secret = args.secret or os.environ.get("WEBHOOK_HMAC_SECRET") or dotenv.get("WEBHOOK_HMAC_SECRET") or ""
    notify_url = args.notify_url or os.environ.get("MIRAGE_NOTIFY_URL") or ""
    cert_path = Path(args.cert) if args.cert else (ROOT / "certs" / "tls.crt" if (ROOT / "certs" / "tls.crt").is_file() else None)
    state_path = Path(args.state_file)

    prev_state: dict[str, Any] = {}
    if state_path.is_file():
        try:
            prev_state = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            prev_state = {}

    while True:
        new_state, alerts, healthy = evaluate_once(
            api_url=api_url,
            token=token,
            prev_state=prev_state,
            cert_path=cert_path,
            cert_warn_days=args.cert_warn_days,
            edge_metrics_url=args.edge_metrics_url,
        )
        prev_state = new_state
        try:
            state_path.parent.mkdir(parents=True, exist_ok=True)
            state_path.write_text(json.dumps(new_state, indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"WARNING: cannot write state file {state_path}: {exc}", file=sys.stderr)

        for alert in alerts:
            print(json.dumps(alert))
            if notify_url:
                try:
                    post_status_alert(
                        notify_url=notify_url,
                        secret=secret,
                        component=alert["component"],
                        status=alert["status"],
                        severity=alert["severity"],
                        summary=alert["summary"],
                        details=alert.get("details"),
                        error=alert.get("error", ""),
                    )
                except Exception as exc:  # noqa: BLE001
                    print(f"ERROR: notify post failed: {exc}", file=sys.stderr)

        if healthy and args.heartbeat_url:
            try:
                http_call("GET", args.heartbeat_url, timeout=4.0)
            except Exception as exc:  # noqa: BLE001
                print(f"WARNING: heartbeat ping failed: {exc}", file=sys.stderr)

        if args.once:
            return 0 if healthy else 1
        time.sleep(max(10, args.interval))


if __name__ == "__main__":
    raise SystemExit(main())
