#!/usr/bin/env python3
import time
import urllib.error
import urllib.request


def hit(url: str, n: int) -> tuple[float, int, int]:
    start = time.time()
    ok = 0
    failed = 0
    for _ in range(n):
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                _ = r.read()
                ok += 1
        except urllib.error.HTTPError as e:
            if 100 <= e.code < 500:
                ok += 1
            else:
                failed += 1
        except Exception:
            failed += 1
    return time.time() - start, ok, failed


def main() -> int:
    n = 20
    elapsed, ok, failed = hit("http://127.0.0.1:8080/robots.txt", n)
    print(
        {
            "requests": n,
            "ok": ok,
            "failed": failed,
            "seconds": round(elapsed, 3),
            "rps": round(ok / max(elapsed, 0.001), 2),
        }
    )
    if ok == 0:
        raise SystemExit("no successful responses; edge service may be unavailable")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
