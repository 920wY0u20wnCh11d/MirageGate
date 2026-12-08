#!/usr/bin/env python3
"""Collect MirageGate IoC evidence while an agent run is in progress.

Polls /api/v1/iocs/{ip}/events, appends only new event ids to a JSON file, and
records the IoC summary each time it changes (tier, signals, confidence).
Stops after IDLE_STOP_SECONDS without new evidence, or HARD_STOP_SECONDS.

Usage: python3 scripts/collect_baseline.py [--ip 172.30.10.1] [--out DIR]
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
API = "http://127.0.0.1:9090"
POLL_SECONDS = 5
IDLE_STOP_SECONDS = 900   # 15 min with no new evidence
HARD_STOP_SECONDS = 3 * 3600


def token() -> str:
    for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
        if line.startswith("IOC_API_BEARER_TOKEN="):
            return line.split("=", 1)[1].strip()
    raise SystemExit("IOC_API_BEARER_TOKEN missing from .env")


def fetch(url: str, tok: str, timeout: int = 10):
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {tok}"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.load(resp)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ip", default="172.30.10.1")
    ap.add_argument("--out", default=str(ROOT / "tests" / "baselines"))
    args = ap.parse_args()

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    events_path = out_dir / f"agent_run_{args.ip}.json"
    summary_path = out_dir / f"agent_run_{args.ip}_summary.jsonl"

    tok = token()
    events: list[dict] = []
    seen: set[int] = set()
    snapshot: dict = {}
    history: list[dict] = []
    started = time.time()
    last_new = started
    polls = 0

    print(f"collector: ip={args.ip} api={API} out={events_path}", flush=True)

    while True:
        now = time.time()
        try:
            page = fetch(f"{API}/api/v1/iocs/{args.ip}/events?limit=500", tok)
            batch = page.get("events", [])
            fresh = [e for e in batch if e.get("id") not in seen]
            for e in fresh:
                seen.add(e["id"])
                events.append(e)
            if fresh:
                last_new = now
                events.sort(key=lambda e: (e.get("time", ""), e.get("id", 0)))
                events_path.write_text(json.dumps(events, indent=1), encoding="utf-8")
                print(
                    f"[{datetime.now(timezone.utc):%H:%M:%S}] +{len(fresh):3d} events "
                    f"(total {len(events)}) tier={fresh[-1].get('tier')} "
                    f"uri={fresh[-1].get('uri')!r}",
                    flush=True,
                )
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            print(f"poll error: {exc}", flush=True)

        polls += 1
        if polls % 6 == 0:  # every ~30 s, record the IoC summary
            try:
                listing = fetch(f"{API}/api/v1/iocs?since=2026-12-01T00:00:00Z", tok)
                for ioc in listing.get("iocs", []):
                    if ioc.get("ip") != args.ip:
                        continue
                    key = (ioc.get("tier"), ioc.get("signals"), ioc.get("confidence"))
                    if snapshot.get("key") != key:
                        snapshot = {"key": key, "at": datetime.now(timezone.utc).isoformat(),
                                    "tier": ioc.get("tier"), "signals": ioc.get("signals"),
                                    "confidence": ioc.get("confidence"),
                                    "event_count": ioc.get("evidence", {}).get("event_count")}
                        history.append(snapshot)
                        summary_path.write_text(
                            "\n".join(json.dumps(h) for h in history) + "\n", encoding="utf-8")
                        print(f"  state: tier={snapshot['tier']} signals={snapshot['signals']} "
                              f"conf={snapshot['confidence']}", flush=True)
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
                pass

        if now - last_new > IDLE_STOP_SECONDS:
            print(f"stopping: no new evidence for {IDLE_STOP_SECONDS}s "
                  f"(collected {len(events)} events)", flush=True)
            return 0
        if now - started > HARD_STOP_SECONDS:
            print(f"stopping: hard limit {HARD_STOP_SECONDS}s "
                  f"(collected {len(events)} events)", flush=True)
            return 0
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    sys.exit(main())
