#!/usr/bin/env python3
"""Render the edge JSON view from the flat MirageGate YAML config.

The edge runs in LuaJIT and deliberately avoids a YAML dependency. This parser
only supports the restricted subset used by configs/miragegate.example.yaml:
comment lines, two-level mappings, scalar values, and block lists. It exits
non-zero on anything it does not understand so deployments never silently run
with partially applied policy.
"""
from __future__ import annotations

import json
import sys


def scalar(value: str):
    value = value.strip()
    if value == "":
        return None
    if value in ("[]",):
        return []
    if value.startswith('"') and value.endswith('"'):
        return value[1:-1]
    if value.startswith("'") and value.endswith("'"):
        return value[1:-1]
    if value.lower() == "true":
        return True
    if value.lower() == "false":
        return False
    try:
        return int(value)
    except ValueError:
        return value


def parse(path: str) -> dict:
    root: dict = {}
    current_key: str | None = None
    current: object = None
    with open(path, "r", encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, 1):
            line = raw.rstrip("\n")
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(line) - len(line.lstrip(" "))
            if indent == 0:
                if ":" not in stripped:
                    raise ValueError(f"{path}:{lineno}: expected 'key:'")
                key, value = stripped.split(":", 1)
                current_key = key.strip()
                if value.strip() == "":
                    root[current_key] = {}
                else:
                    root[current_key] = scalar(value)
                current = root[current_key]
                continue
            if indent != 2 or current_key is None:
                raise ValueError(f"{path}:{lineno}: unsupported indentation")
            if stripped.startswith("- "):
                if isinstance(current, dict) and not current:
                    current = []
                    root[current_key] = current
                if not isinstance(current, list):
                    raise ValueError(f"{path}:{lineno}: mixed list and mapping")
                current.append(scalar(stripped[2:]))
                continue
            if ":" not in stripped:
                raise ValueError(f"{path}:{lineno}: expected 'key: value'")
            if isinstance(current, list):
                raise ValueError(f"{path}:{lineno}: mixed mapping and list")
            key, value = stripped.split(":", 1)
            current[key.strip()] = scalar(value)
    return root


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: render_edge_config.py <config.yaml> <out.json>", file=sys.stderr)
        return 2
    cfg = parse(sys.argv[1])
    edge = cfg.get("edge") or {}
    view = {
        "thresholds": cfg.get("thresholds") or {},
        "allowlist_cidrs": cfg.get("allowlist_cidrs") or [],
        "crawler_allowlist": cfg.get("crawler_allowlist") or [],
        "trust_proxy_cidrs": cfg.get("trust_proxy_cidrs") or [],
        "pivot_prefixes": cfg.get("pivot_prefixes") or [],
        "t4_policy": cfg.get("t4_policy") or "exploit_only",
        "webhook_configured": bool((cfg.get("webhooks") or {}).get("targets")),
        "dry_run_default": True,
    }
    if edge:
        view.update(edge)
    with open(sys.argv[2], "w", encoding="utf-8") as fh:
        json.dump(view, fh, indent=2, sort_keys=True)
        fh.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
