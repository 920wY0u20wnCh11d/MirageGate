#!/usr/bin/env python3
"""MirageGate operator CLI: inspect live IoCs, metrics and unban false positives.

Reads MGMT_BIND_IP, MGMT_PORT and IOC_API_BEARER_TOKEN from .env by default
(overridable via --url / --token or environment variables).

Subcommands:
  status                 summary counts by tier/client_class and top active IoCs
  inspect <ip> [--limit] full IoC record and recent request evidence
  unban <ip>             DELETE /api/v1/iocs/<ip> (SQLite + Valkey session reset)
  edl                    print active EDL IPs (one per line)
  metrics                print raw Prometheus /metrics exposition
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def load_dotenv(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        values[key.strip()] = val
    return values


def resolve_connection(args: argparse.Namespace) -> tuple[str, str]:
    env_file = Path(args.env) if args.env else ROOT / ".env"
    dotenv = load_dotenv(env_file)
    host = os.environ.get("MGMT_BIND_IP") or dotenv.get("MGMT_BIND_IP") or "127.0.0.1"
    if host in ("0.0.0.0", "::"):
        host = "127.0.0.1"
    port = os.environ.get("MGMT_PORT") or dotenv.get("MGMT_PORT") or "9090"
    base_url = (args.url or f"http://{host}:{port}").rstrip("/")
    token = args.token or os.environ.get("IOC_API_BEARER_TOKEN") or dotenv.get("IOC_API_BEARER_TOKEN") or ""
    if not token:
        raise SystemExit("ERROR: IOC_API_BEARER_TOKEN not found (pass --token or check .env)")
    return base_url, token


def api_request(base_url: str, token: str, method: str, path: str, timeout: float = 5.0) -> tuple[int, str]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(
        base_url + path,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json, text/plain",
            "User-Agent": "MirageGate-mgctl/1.0",
        },
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return exc.code, body
    except urllib.error.URLError as exc:
        raise SystemExit(f"ERROR: cannot reach {base_url}{path}: {exc.reason}") from exc


def parse_metrics(text: str) -> dict[str, list[tuple[str, int]]]:
    parsed: dict[str, list[tuple[str, int]]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2:
            continue
        metric, raw_val = parts
        try:
            val = int(float(raw_val))
        except ValueError:
            continue
        if "{" in metric and metric.endswith("}"):
            name, labels = metric.split("{", 1)
            parsed.setdefault(name, []).append((labels[:-1], val))
        else:
            parsed.setdefault(metric, []).append(("", val))
    return parsed


def cmd_status(base_url: str, token: str, args: argparse.Namespace) -> int:
    code, m_body = api_request(base_url, token, "GET", "/metrics")
    if code != 200:
        print(f"ERROR: /metrics returned {code}: {m_body}", file=sys.stderr)
        return 1
    metrics = parse_metrics(m_body)
    code_i, i_body = api_request(
        base_url, token, "GET", f"/api/v1/iocs?active=true&limit={args.limit}"
    )
    iocs: list[dict[str, Any]] = []
    if code_i == 200:
        iocs = json.loads(i_body).get("iocs") or []

    if args.json:
        print(json.dumps({"metrics": metrics, "active_iocs": iocs}, indent=2))
        return 0

    print(f"MirageGate API: {base_url}")
    tiers = ", ".join(f"{lbl}={val}" for lbl, val in metrics.get("miragegate_iocs_total", []))
    active = ", ".join(f"{lbl}={val}" for lbl, val in metrics.get("miragegate_iocs_active", []))
    classes = ", ".join(f"{lbl}={val}" for lbl, val in metrics.get("miragegate_iocs_by_class", []))
    queues = ", ".join(f"{lbl}={val}" for lbl, val in metrics.get("miragegate_webhook_queue_jobs", []))
    ev_total = (metrics.get("miragegate_ioc_events_stored") or [("", 0)])[0][1]
    print(f"IoCs total:    {tiers}")
    print(f"IoCs active:   {active}")
    print(f"Client class:  {classes}")
    print(f"Events stored: {ev_total}")
    print(f"Webhooks:      {queues}")
    if iocs:
        print(f"\nTop active IoCs (showing {len(iocs)}):")
        print(f"{'IP':<39} {'TIER':<5} {'CONF':<11} {'CLASS':<14} {'HOST':<28} {'LAST SEEN'}")
        for item in iocs:
            conf = f"{item.get('confidence', 0)} ({item.get('confidence_band', '-')})"
            cls = item.get("client_class") or "unknown"
            host = item.get("host") or "-"
            print(
                f"{item.get('ip', ''):<39} {item.get('tier', ''):<5} "
                f"{conf:<11} {cls:<14} {host:<28} {item.get('last_seen', '')}"
            )
    else:
        print("\nNo active T3/T4 IoCs.")
    return 0


def cmd_inspect(base_url: str, token: str, args: argparse.Namespace) -> int:
    ip_q = urllib.parse.quote(args.ip, safe="")
    code, body = api_request(base_url, token, "GET", f"/api/v1/iocs/{ip_q}")
    if code == 404:
        print(f"IoC not found: {args.ip}", file=sys.stderr)
        return 1
    if code != 200:
        print(f"ERROR: GET /api/v1/iocs/{args.ip} returned {code}: {body}", file=sys.stderr)
        return 1
    ioc = json.loads(body).get("ioc") or {}
    ev_code, ev_body = api_request(
        base_url, token, "GET", f"/api/v1/iocs/{ip_q}/events?limit={args.limit}"
    )
    events = json.loads(ev_body).get("events") if ev_code == 200 else []
    print(json.dumps({"ioc": ioc, "events": events}, indent=2))
    return 0


def cmd_unban(base_url: str, token: str, args: argparse.Namespace) -> int:
    ip_q = urllib.parse.quote(args.ip, safe="")
    code, body = api_request(base_url, token, "DELETE", f"/api/v1/iocs/{ip_q}")
    if code != 200:
        print(f"ERROR: DELETE /api/v1/iocs/{args.ip} returned {code}: {body}", file=sys.stderr)
        return 1
    res = json.loads(body)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(
            f"Unbanned {res.get('ip', args.ip)}: "
            f"sqlite_deleted={res.get('deleted')} valkey_cleared={res.get('valkey_cleared')}"
        )
    return 0


def cmd_edl(base_url: str, token: str, _args: argparse.Namespace) -> int:
    code, body = api_request(base_url, token, "GET", "/api/v1/feeds/edl.txt")
    if code != 200:
        print(f"ERROR: /api/v1/feeds/edl.txt returned {code}: {body}", file=sys.stderr)
        return 1
    sys.stdout.write(body)
    return 0


def cmd_metrics(base_url: str, token: str, _args: argparse.Namespace) -> int:
    code, body = api_request(base_url, token, "GET", "/metrics")
    if code != 200:
        print(f"ERROR: /metrics returned {code}: {body}", file=sys.stderr)
        return 1
    sys.stdout.write(body)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="MirageGate operator CLI")
    p.add_argument("--env", default="", help="Path to .env file (default: repo .env)")
    p.add_argument("--url", default="", help="Pull API base URL (overrides MGMT_BIND_IP/MGMT_PORT)")
    p.add_argument("--token", default="", help="Pull API bearer token")
    sub = p.add_subparsers(dest="cmd", required=True)

    s_status = sub.add_parser("status", help="Show live IoC/metrics summary")
    s_status.add_argument("--limit", type=int, default=20, help="Max active IoCs to display")
    s_status.add_argument("--json", action="store_true", help="Output JSON")
    s_status.set_defaults(func=cmd_status)

    s_inspect = sub.add_parser("inspect", help="Inspect one IP and its recent events")
    s_inspect.add_argument("ip", help="IPv4 or IPv6 address")
    s_inspect.add_argument("--limit", type=int, default=20, help="Max recent events")
    s_inspect.set_defaults(func=cmd_inspect)

    s_unban = sub.add_parser("unban", help="Delete an IP from SQLite and Valkey session state")
    s_unban.add_argument("ip", help="IPv4 or IPv6 address")
    s_unban.add_argument("--json", action="store_true", help="Output JSON")
    s_unban.set_defaults(func=cmd_unban)

    s_edl = sub.add_parser("edl", help="Print active EDL IPs")
    s_edl.set_defaults(func=cmd_edl)

    s_metrics = sub.add_parser("metrics", help="Print Prometheus /metrics")
    s_metrics.set_defaults(func=cmd_metrics)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    base_url, token = resolve_connection(args)
    return args.func(base_url, token, args)


if __name__ == "__main__":
    raise SystemExit(main())
