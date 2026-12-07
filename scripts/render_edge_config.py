#!/usr/bin/env python3
"""Render the edge JSON view from the MirageGate YAML config.

The edge runs in LuaJIT without a YAML parser. This renderer MUST interpret
the file exactly like the Go engine's yaml.v3 parser: two parsers disagreeing
means the two halves of the system silently enforce different policies.

It therefore uses PyYAML whenever available. The dependency-free fallback
only supports the restricted subset used by configs/miragegate.example.yaml
and exits non-zero on anything it cannot interpret exactly (inline comments,
floats, nested structures, ...) instead of guessing.
"""
from __future__ import annotations

import json
import re
import sys


class SubsetError(ValueError):
    pass


def _subset_scalar(value: str):
    value = value.strip()
    if value == "":
        return None
    if value == "[]":
        return []
    if value.startswith('"') and value.endswith('"') and len(value) >= 2:
        return value[1:-1]
    if value.startswith("'") and value.endswith("'") and len(value) >= 2:
        return value[1:-1]
    if "#" in value:
        raise SubsetError(
            f"inline comment or '#' in scalar {value!r}: install PyYAML for exact YAML semantics"
        )
    if value.lower() in ("true", "false"):
        return value.lower() == "true"
    if re.fullmatch(r"-?\d+", value):
        return int(value)
    if re.fullmatch(r"-?\d*\.\d+", value):
        raise SubsetError(f"float scalar {value!r} is not supported by the fallback parser")
    return value


def _subset_parse(path: str) -> dict:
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
                    raise SubsetError(f"{path}:{lineno}: expected 'key:'")
                key, value = stripped.split(":", 1)
                current_key = key.strip()
                if value.strip() == "":
                    root[current_key] = {}
                else:
                    root[current_key] = _subset_scalar(value)
                current = root[current_key]
                continue
            if indent != 2 or current_key is None:
                raise SubsetError(f"{path}:{lineno}: unsupported indentation")
            if stripped.startswith("- "):
                if isinstance(current, dict) and not current:
                    current = []
                    root[current_key] = current
                if not isinstance(current, list):
                    raise SubsetError(f"{path}:{lineno}: mixed list and mapping")
                current.append(_subset_scalar(stripped[2:]))
                continue
            if ":" not in stripped:
                raise SubsetError(f"{path}:{lineno}: expected 'key: value'")
            if isinstance(current, list):
                raise SubsetError(f"{path}:{lineno}: mixed mapping and list")
            key, value = stripped.split(":", 1)
            current[key.strip()] = _subset_scalar(value)
    return root


def parse(path: str) -> dict:
    try:
        import yaml  # type: ignore
    except ImportError:
        return _subset_parse(path)
    with open(path, "r", encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh)
    if cfg is None:
        return {}
    if not isinstance(cfg, dict):
        raise ValueError(f"{path}: top-level YAML mapping required")
    return cfg


def _validate_types(cfg: dict) -> None:
    """Mirror the Go config loader's field types so both halves agree."""
    thresholds = cfg.get("thresholds") or {}
    if not isinstance(thresholds, dict):
        raise ValueError("thresholds must be a mapping")
    for key, value in thresholds.items():
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"thresholds.{key} must be an integer (got {value!r})")
    for key in ("allowlist_cidrs", "crawler_allowlist", "trust_proxy_cidrs", "pivot_prefixes"):
        value = cfg.get(key)
        if value is None:
            continue
        if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
            raise ValueError(f"{key} must be a list of strings")
    policy = cfg.get("t4_policy")
    if policy is not None and policy not in ("exploit_only", "volume"):
        raise ValueError(f"t4_policy must be exploit_only or volume (got {policy!r})")
    exit_url = cfg.get("exit_url")
    if exit_url is not None and not isinstance(exit_url, str):
        raise ValueError("exit_url must be a string")
    base_path = cfg.get("base_path") or "/"
    if not isinstance(base_path, str):
        raise ValueError("base_path must be a string")
    base_path = base_path.rstrip("/") or "/"
    if base_path != "/":
        if (len(base_path) > 64 or ".." in base_path
                or not re.fullmatch(r"/[A-Za-z0-9._~-]+(/[A-Za-z0-9._~-]+)*", base_path)):
            raise ValueError(f"base_path must be / or a clean URL path prefix like /staging (got {base_path!r})")
    cfg["base_path"] = base_path


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: render_edge_config.py <config.yaml> <out.json>", file=sys.stderr)
        return 2
    cfg = parse(sys.argv[1])
    _validate_types(cfg)
    edge = cfg.get("edge") or {}
    view = {
        "thresholds": cfg.get("thresholds") or {},
        "allowlist_cidrs": cfg.get("allowlist_cidrs") or [],
        "crawler_allowlist": cfg.get("crawler_allowlist") or [],
        "trust_proxy_cidrs": cfg.get("trust_proxy_cidrs") or [],
        "pivot_prefixes": cfg.get("pivot_prefixes") or [],
        "t4_policy": cfg.get("t4_policy") or "exploit_only",
        "exit_url": cfg.get("exit_url") or "/",
        "base_path": cfg.get("base_path") or "/",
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