#!/usr/bin/env python3
"""Measure defender-side memory/latency overhead and the attacker time cost.

Runs against a live stack (base or E2E). It does not require dry-run=false, but
the deception-turn section will tarpit/drop only when the stack was started
with MIRAGE_DRY_RUN=false.
"""
from __future__ import annotations

import http.client
import json
import re
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = [str(ROOT / "scripts" / "compose.sh"), "-f", str(ROOT / "compose.yaml")]
SERVICES = ["edge", "valkey", "ioc-engine", "vector"]
PY_UA = "python-requests/2.31.0"


def compose(*args: str, timeout: float = 60) -> subprocess.CompletedProcess:
    return subprocess.run(COMPOSE + list(args), cwd=ROOT, capture_output=True, text=True, timeout=timeout)


def container_ids() -> dict[str, str]:
    ids = {}
    for service in SERVICES:
        proc = compose("ps", "-q", service)
        value = proc.stdout.strip().splitlines()
        if not value:
            raise SystemExit(f"service {service} is not running; start the stack with make up")
        ids[service] = value[0]
    return ids


UNIT_BYTES = {"B": 1, "KiB": 1024, "MiB": 1024**2, "GiB": 1024**3}


def parse_mem(text: str) -> int:
    match = re.match(r"([0-9.]+)\s*([KMG]?i?B)", text.strip())
    if not match:
        return 0
    value = float(match.group(1))
    unit = match.group(2)
    if unit == "kB":
        unit = "KiB"
    return int(value * UNIT_BYTES.get(unit, 1))


def stats(ids: dict[str, str]) -> list[dict]:
    proc = subprocess.run(
        ["docker", "stats", "--no-stream", "--format", "{{json .}}", *ids.values()],
        capture_output=True, text=True, timeout=60,
    )
    if proc.returncode != 0:
        raise SystemExit(f"docker stats failed: {proc.stderr}")
    rows = []
    by_id = {value: key for key, value in ids.items()}
    for line in proc.stdout.splitlines():
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        name = record.get("Name", "?")
        service = by_id.get(record.get("ID", ""), name)
        rows.append({
            "service": service,
            "name": name,
            "mem_bytes": parse_mem(record.get("MemUsage", "0B / 0B").split("/")[0]),
            "mem": record.get("MemUsage", "?"),
            "cpu": record.get("CPUPerc", "?"),
        })
    return rows


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round((pct / 100) * (len(ordered) - 1)))))
    return ordered[index]


def latency(host: str, port: int, path: str, count: int = 40, ua: str = "MirageGate-Bench/1.0") -> tuple[list[float], int]:
    values = []
    last_status = 0
    for _ in range(count):
        start = time.monotonic()
        conn = http.client.HTTPConnection(host, port, timeout=10)
        try:
            conn.request("GET", path, headers={"User-Agent": ua})
            resp = conn.getresponse()
            resp.read()
            last_status = resp.status
            values.append((time.monotonic() - start) * 1000)
        except (ConnectionError, OSError):
            values.append((time.monotonic() - start) * 1000)
            last_status = 0
        finally:
            conn.close()
    return values, last_status


def agent_turns(count: int = 12) -> tuple[list[float], list[int]]:
    times, statuses = [], []
    for _ in range(count):
        start = time.monotonic()
        conn = http.client.HTTPConnection("127.0.0.1", 8080, timeout=15)
        try:
            conn.request("GET", "/api/v2/debug/tokens/validate", headers={"User-Agent": PY_UA})
            resp = conn.getresponse()
            resp.read()
            statuses.append(resp.status)
        except (ConnectionError, OSError):
            statuses.append(0)
        finally:
            conn.close()
        times.append((time.monotonic() - start) * 1000)
    return times, statuses


def main() -> int:
    ids = container_ids()
    rows = stats(ids)
    total_mem = sum(row["mem_bytes"] for row in rows)
    total_mem_mib = total_mem / 1024**2

    edge_values, edge_status = latency("127.0.0.1", 8080, "/healthz")
    api_values, api_status = latency("127.0.0.1", 9090, "/healthz")

    print("Live container footprint")
    print(f"{'service':<12} {'memory':>18} {'cpu':>8}")
    for row in rows:
        print(f"{row['service']:<12} {row['mem']:>18} {row['cpu']:>8}")
    print(f"{'TOTAL':<12} {total_mem_mib:>16.1f} MiB")
    print()
    print(f"edge /healthz     p50={statistics.median(edge_values):.2f}ms p95={percentile(edge_values, 95):.2f}ms status={edge_status}")
    print(f"api  /healthz     p50={statistics.median(api_values):.2f}ms p95={percentile(api_values, 95):.2f}ms status={api_status}")

    turn_times, turn_status = agent_turns()
    print()
    print(f"simulated agent turns: {len(turn_times)} requests, "
          f"total={sum(turn_times)/1000:.1f}s, mean={statistics.mean(turn_times):.0f}ms, "
          f"statuses={sorted(set(turn_status))}")
    print(f"defender memory ceiling target: 300 MiB; observed: {total_mem_mib:.1f} MiB")

    ok = True
    if total_mem_mib > 300:
        print("FAIL total live memory exceeds 300 MiB", file=sys.stderr)
        ok = False
    if edge_status != 200 or percentile(edge_values, 95) > 100:
        print("FAIL edge health p95 exceeds 100ms", file=sys.stderr)
        ok = False
    if api_status != 200 or percentile(api_values, 95) > 100:
        print("FAIL api health p95 exceeds 100ms", file=sys.stderr)
        ok = False

    print()
    print("BENCHMARK PASS" if ok else "BENCHMARK FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
