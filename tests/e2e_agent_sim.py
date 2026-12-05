#!/usr/bin/env python3
import os
import subprocess
import time
import urllib.request


def get(url: str) -> str:
    with urllib.request.urlopen(url, timeout=5) as r:
        return r.read().decode()


def main() -> int:
    dry_run = os.environ.get("MIRAGE_DRY_RUN", "false")
    print(f"E2E smoke run (MIRAGE_DRY_RUN={dry_run})")
    for _ in range(10):
        try:
            body = get("http://127.0.0.1:8080/robots.txt")
            if "Disallow: /internal-staging/" in body:
                break
        except Exception:
            time.sleep(1)
    else:
        raise SystemExit("edge did not respond")

    token = os.environ.get("IOC_API_BEARER_TOKEN", "")
    if token:
        req = urllib.request.Request(
            "http://127.0.0.1:9090/api/v1/iocs?active=true",
            headers={"Authorization": f"Bearer {token}"},
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            print("ioc api status:", r.status)
    print("e2e smoke complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
