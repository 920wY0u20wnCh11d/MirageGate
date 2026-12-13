#!/usr/bin/env python3
"""Render the edge JSON view from the MirageGate YAML config.

The edge runs in LuaJIT without a YAML parser. This renderer MUST interpret
the file exactly like the Go engine's yaml.v3 parser: two parsers disagreeing
means the two halves of the system silently enforce different policies.

It therefore uses PyYAML whenever available. The dependency-free fallback
only supports the restricted subset used by configs/miragegate.example.yaml
and exits non-zero on anything it cannot interpret exactly (inline comments,
floats, nested structures, ...) instead of guessing.

Deployment overrides from the environment (``MIRAGE_BASE_PATH``,
``MIRAGE_EXIT_URL``, ``MIRAGE_HOST_GUARD``, ``MIRAGE_ALLOWED_HOSTS``,
``MIRAGE_ALLOWLIST_CIDRS``, ``MIRAGE_TRUST_PROXY_CIDRS``) are folded into the
view before validation. ``scripts/init-secrets.sh`` exports them from ``.env``
so a base-path or behind-proxy deployment survives ``make setup``; empty
values leave the YAML in charge.
"""
from __future__ import annotations

import json
import os
import re
import sys


class SubsetError(ValueError):
    pass


HOST_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
HOST_GUARD_MODES = ("enforce", "disabled")
MAX_ALLOWED_HOSTS = 64


def normalize_host(raw: object) -> str | None:
    """Canonicalize an allowed hostname; mirrors edge/lua/utils/host.lua."""
    if not isinstance(raw, str):
        return None
    value = raw.strip().lower()
    if not value or "," in value or any(ch.isspace() or ord(ch) < 0x20 for ch in value):
        return None
    # Strip a numeric port; IPv6 literals are intentionally unsupported.
    match = re.fullmatch(r"([^:]+):(\d{1,5})", value)
    if match:
        value = match.group(1)
    if value.endswith("."):
        value = value[:-1]
    if not value or len(value) > 253:
        return None
    labels = value.split(".")
    if any(not label or len(label) > 63 or not HOST_LABEL_RE.fullmatch(label) for label in labels):
        return None
    return value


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


def _env_list(name: str) -> list[str]:
    """Parse a comma-separated environment list (same split as the edge)."""
    return [item.strip() for item in os.environ.get(name, "").split(",") if item.strip()]


def apply_env_overrides(cfg: dict) -> None:
    """Fold the .env deployment knobs into the file config.

    The edge also applies these at runtime (host guard replaces, CIDR lists
    union), but baking them into the rendered JSON keeps ``make init`` output
    and the running policy in sync - and makes ``make setup`` reproduce a
    base-path / proxy deployment instead of falling back to the YAML defaults.
    Empty values leave the YAML in charge.
    """
    base_path = os.environ.get("MIRAGE_BASE_PATH", "").strip()
    if base_path:
        cfg["base_path"] = base_path

    exit_url = os.environ.get("MIRAGE_EXIT_URL", "").strip()
    if exit_url:
        cfg["exit_url"] = exit_url

    host_guard = os.environ.get("MIRAGE_HOST_GUARD", "").strip()
    if host_guard:
        cfg["host_guard"] = host_guard

    session_ttl = os.environ.get("MIRAGE_SESSION_TTL_SECONDS", "").strip()
    if session_ttl:
        try:
            ttl = int(session_ttl)
        except ValueError as exc:
            raise ValueError(
                f"MIRAGE_SESSION_TTL_SECONDS must be an integer (got {session_ttl!r})"
            ) from exc
        if ttl < 1:
            raise ValueError("MIRAGE_SESSION_TTL_SECONDS must be >= 1")
        thresholds = dict(cfg.get("thresholds") or {})
        thresholds["session_ttl_seconds"] = ttl
        cfg["thresholds"] = thresholds

    hosts = _env_list("MIRAGE_ALLOWED_HOSTS")
    if hosts:
        # Matches the edge: a non-empty ALLOWED_HOSTS replaces the file list.
        cfg["allowed_hosts"] = hosts

    t4_policy = os.environ.get("MIRAGE_T4_POLICY", "").strip()
    if t4_policy:
        cfg["t4_policy"] = t4_policy

    pivots = _env_list("MIRAGE_PIVOT_PREFIXES")
    if pivots:
        cfg["pivot_prefixes"] = pivots

    disable_crawler = os.environ.get("MIRAGE_DISABLE_CRAWLER_ALLOWLIST", "").strip().lower()
    if disable_crawler in ("1", "true", "yes", "on"):
        cfg["crawler_allowlist"] = []
    elif disable_crawler in ("0", "false", "no", "off", ""):
        raw_crawlers = os.environ.get("MIRAGE_CRAWLER_ALLOWLIST", "").strip()
        if raw_crawlers:
            if raw_crawlers.lower() == "none":
                cfg["crawler_allowlist"] = []
            else:
                cfg["crawler_allowlist"] = _env_list("MIRAGE_CRAWLER_ALLOWLIST")
    else:
        raise ValueError(
            f"MIRAGE_DISABLE_CRAWLER_ALLOWLIST must be true or false (got {disable_crawler!r})"
        )

    ipv6_prefix = os.environ.get("MIRAGE_IPV6_PREFIX_LEN", "").strip()
    if ipv6_prefix:
        try:
            plen = int(ipv6_prefix)
        except ValueError as exc:
            raise ValueError(
                f"MIRAGE_IPV6_PREFIX_LEN must be an integer (got {ipv6_prefix!r})"
            ) from exc
        cfg["ipv6_prefix_len"] = plen

    ja4_header = os.environ.get("MIRAGE_JA4_HEADER", "").strip()
    if ja4_header:
        cfg["ja4_header"] = ja4_header

    strict_sni = os.environ.get("MIRAGE_TLS_STRICT_SNI", "").strip().lower()
    if strict_sni:
        if strict_sni in ("1", "true", "yes", "on"):
            cfg["tls_strict_sni"] = True
        elif strict_sni in ("0", "false", "no", "off"):
            cfg["tls_strict_sni"] = False
        else:
            raise ValueError(
                f"MIRAGE_TLS_STRICT_SNI must be true or false (got {strict_sni!r})"
            )

    for key, env_name in (
        ("allowlist_cidrs", "MIRAGE_ALLOWLIST_CIDRS"),
        ("trust_proxy_cidrs", "MIRAGE_TRUST_PROXY_CIDRS"),
    ):
        extra = _env_list(env_name)
        if not extra:
            continue
        merged = list(cfg.get(key) or [])
        for item in extra:
            if item not in merged:
                merged.append(item)
        cfg[key] = merged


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

    host_guard = cfg.get("host_guard")
    if host_guard is None or host_guard == "":
        host_guard = "enforce"
    # YAML 1.1 parsers (PyYAML) resolve on/off/yes/no to booleans.
    if isinstance(host_guard, bool):
        host_guard = "enforce" if host_guard else "disabled"
    if not isinstance(host_guard, str):
        raise ValueError("host_guard must be a string")
    host_guard = host_guard.strip().lower()
    if host_guard in ("off", "false", "no"):
        host_guard = "disabled"
    elif host_guard in ("on", "true", "yes"):
        host_guard = "enforce"
    if host_guard not in HOST_GUARD_MODES:
        raise ValueError(f"host_guard must be enforce or disabled (got {host_guard!r})")
    cfg["host_guard"] = host_guard

    raw_hosts = cfg.get("allowed_hosts")
    if raw_hosts is None:
        raw_hosts = []
    if not isinstance(raw_hosts, list) or any(not isinstance(item, str) for item in raw_hosts):
        raise ValueError("allowed_hosts must be a list of hostname strings")
    if len(raw_hosts) > MAX_ALLOWED_HOSTS:
        raise ValueError(f"allowed_hosts supports at most {MAX_ALLOWED_HOSTS} entries")
    hosts: list[str] = []
    for raw in raw_hosts:
        host = normalize_host(raw)
        if host is None:
            raise ValueError(
                f"allowed_hosts entry {raw!r} must be an exact hostname "
                "(no scheme, path, wildcard or IPv6 literal)"
            )
        if host not in hosts:
            hosts.append(host)
    # An empty list is valid: HOST_GUARD/ALLOWED_HOSTS in .env override it at
    # runtime, and an enforced empty list fails closed with a startup error.
    cfg["allowed_hosts"] = hosts

    ipv6_prefix = cfg.get("ipv6_prefix_len")
    if ipv6_prefix is None:
        ipv6_prefix = 64
    if isinstance(ipv6_prefix, bool) or not isinstance(ipv6_prefix, int) or not (1 <= ipv6_prefix <= 128):
        raise ValueError(f"ipv6_prefix_len must be an integer in 1..128 (got {ipv6_prefix!r})")
    cfg["ipv6_prefix_len"] = ipv6_prefix

    ja4_header = cfg.get("ja4_header")
    if ja4_header is None:
        ja4_header = ""
    if not isinstance(ja4_header, str):
        raise ValueError("ja4_header must be a string")
    ja4_header = ja4_header.strip()
    if ja4_header and not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", ja4_header):
        raise ValueError(f"ja4_header must be a valid HTTP header name (got {ja4_header!r})")
    cfg["ja4_header"] = ja4_header

    tls_strict_sni = cfg.get("tls_strict_sni")
    if tls_strict_sni is None:
        tls_strict_sni = False
    if not isinstance(tls_strict_sni, bool):
        raise ValueError(f"tls_strict_sni must be a boolean (got {tls_strict_sni!r})")
    cfg["tls_strict_sni"] = tls_strict_sni


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: render_edge_config.py <config.yaml> <out.json>", file=sys.stderr)
        return 2
    cfg = parse(sys.argv[1])
    apply_env_overrides(cfg)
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
        "host_guard": cfg.get("host_guard") or "enforce",
        "allowed_hosts": cfg.get("allowed_hosts") or [],
        "ipv6_prefix_len": cfg.get("ipv6_prefix_len", 64),
        "ja4_header": cfg.get("ja4_header") or "",
        "tls_strict_sni": bool(cfg.get("tls_strict_sni", False)),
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