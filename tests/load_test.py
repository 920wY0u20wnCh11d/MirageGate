#!/usr/bin/env python3
"""Sustained concurrent load test for the edge (make loadtest).

The 40-probe benchmark measures idle overhead; this exercises the request path
under continuous concurrency: shared-dict contention, telemetry timers and
the fail-open Valkey path.

Probes run from disposable containers with FRESH source IPs on ingress_net,
so results are independent of any prior deception state (an IP-floor from an
earlier E2E run would otherwise tarpit/drop the probes). Two generators:

  * benign: browser UA on short non-decoy paths — cadence alone must never
    escalate, so these stay T0 with no tarpit even with dry-run off.
  * lure: python UA on decoy API paths — escalates to T1 (<= 800 ms jitter).

Requires the live stack (make up / up-e2e) and the pinned python image.
"""
from __future__ import annotations

import argparse
import json
import random
import statistics
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PYTHON_IMAGE = "python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7"
NETWORK = "miragegate_ingress_net"

WORKER = r'''
import http.client, json, random, sys, threading, time
from concurrent.futures import ThreadPoolExecutor

mode, host, port, host_header, duration, concurrency = (
    sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], float(sys.argv[5]), int(sys.argv[6]))
BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
PY = "python-requests/2.31.0"
stop = time.monotonic() + duration
lock = threading.Lock()
samples, errors, statuses = [], [], {}
count = 0

def worker():
    global count
    rng = random.Random(threading.get_ident())
    while time.monotonic() < stop:
        if mode == "lure":
            path = rng.choice(["/api/v2/debug/config", "/api/v2/debug/tokens", "/internal-staging/deploy-status"])
            ua = PY
        else:
            path = rng.choice(["/", "/home"])
            ua = BROWSER
        start = time.monotonic()
        conn = http.client.HTTPConnection(host, port, timeout=10)
        try:
            conn.request("GET", path, headers={
                "User-Agent": ua,
                "Accept-Language": "en-US",
                "Host": host_header,
            })
            resp = conn.getresponse()
            resp.read()
            elapsed = time.monotonic() - start
            with lock:
                count += 1
                statuses[resp.status] = statuses.get(resp.status, 0) + 1
                samples.append(elapsed)
                if resp.status >= 500:
                    errors.append("5xx: %d %s" % (resp.status, path))
        except OSError as exc:
            with lock:
                errors.append("%s: %s" % (type(exc).__name__, exc))
        finally:
            conn.close()

with ThreadPoolExecutor(max_workers=concurrency) as pool:
    for _ in range(concurrency):
        pool.submit(worker)
print(json.dumps({"mode": mode, "count": count, "samples": samples,
                  "errors": errors, "statuses": statuses}))
'''


def fresh_ip() -> str:
    return f"172.30.10.{random.randint(128, 250)}"


def env_value(key: str) -> str:
    for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
        if line.startswith(key + "="):
            return line.split("=", 1)[1]
    raise SystemExit(f"{key} missing from .env; run make init")


def p95(samples: list[float]) -> float:
    if not samples:
        return 0.0
    ordered = sorted(samples)
    return ordered[min(len(ordered) - 1, int(len(ordered) * 0.95))]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--duration", type=float, default=15.0)
    parser.add_argument("--concurrency", type=int, default=16)
    args = parser.parse_args()

    print(f"load: 2 generators x {args.concurrency} workers x {args.duration:.0f}s (fresh source IPs)")
    port = env_value("EDGE_HTTP_PORT")
    allowed = next((line.split("=", 1)[1] for line in (ROOT / ".env").read_text(
        encoding="utf-8").splitlines() if line.startswith("ALLOWED_HOSTS=")), "")
    host_header = next((part.strip() for part in allowed.split(",") if part.strip()), "")
    if not host_header:
        host_header = env_value("TLS_HOSTNAME")
    procs = {}
    for mode in ("benign", "lure"):
        procs[mode] = subprocess.Popen(
            ["docker", "run", "--rm", "--network", NETWORK, "--ip", fresh_ip(),
             PYTHON_IMAGE, "python", "-c", WORKER,
             mode, "edge", port, host_header, str(args.duration), str(args.concurrency)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
    results = {}
    for mode, proc in procs.items():
        out, err = proc.communicate(timeout=args.duration + 120)
        if proc.returncode != 0:
            print(f"{mode} generator failed: {err[-500:]}", file=sys.stderr)
            return 1
        results[mode] = json.loads(out)

    ok = True
    total = 0
    for mode, res in results.items():
        samples = res["samples"]
        total += res["count"]
        print(f"{mode}: {res['count']} reqs ({res['count'] / args.duration:.0f} req/s) "
              f"p50={statistics.median(samples) * 1000:.1f}ms p95={p95(samples) * 1000:.1f}ms "
              f"statuses={res['statuses']}")
        if res["errors"]:
            print(f"  ERRORS ({len(res['errors'])}): {res['errors'][:5]}", file=sys.stderr)
            ok = False
    print(f"total: {total} requests ({total / args.duration:.0f} req/s)")
    # Benign traffic must stay T0 (no tarpit) even at high cadence; lure
    # traffic may slow-drip at T1 (<= 800 ms jitter) when dry-run is off.
    if p95(results["benign"]["samples"]) > 0.25:
        print("FAIL: benign T0 p95 above 250ms (unexpected tarpit or contention)", file=sys.stderr)
        ok = False
    if p95(results["lure"]["samples"]) > 1.5:
        print("FAIL: lure p95 above 1.5s (T1 jitter budget is 800ms)", file=sys.stderr)
        ok = False
    print("LOADTEST PASS" if ok else "LOADTEST FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())