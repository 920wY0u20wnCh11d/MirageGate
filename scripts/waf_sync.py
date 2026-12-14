#!/usr/bin/env python3
"""MirageGate downstream WAF / firewall EDL sync connector.

Polls MirageGate's authenticated Pull API (/api/v1/iocs or /api/v1/feeds/edl.txt),
filters by min_tier / min_confidence / client_classes, validates every IP via
stdlib ipaddress, and pushes active attacker IPs to downstream enforcement
targets:

  cloudflare  Cloudflare Account Custom IP List (Rules Lists API v4)
  crowdsec    CrowdSec LAPI decisions endpoint (/v1/decisions)
  nftables    Atomic nftables set update (or dry-run script output)
  file        Atomic write (plain, csv, or nginx_deny format)
  webhook     Generic JSON POST ({active, added, removed, count, synced_at})

All outbound HTTP disables proxies and refuses redirects. Secrets support
env:NAME, file:/path and ${NAME} expansion just like scripts/notify_relay.py.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

TIER_RANK = {"T0": 0, "T1": 1, "T2": 2, "T3": 3, "T4": 4}
ENV_INTERP_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


class ConfigError(ValueError):
    pass


class SyncError(RuntimeError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(
            req.full_url, code, "redirects are refused by waf_sync", headers, fp
        )


def resolve_ref(value: Any, environ: dict[str, str] | None = None) -> Any:
    env = os.environ if environ is None else environ
    if isinstance(value, dict):
        return {k: resolve_ref(v, env) for k, v in value.items()}
    if isinstance(value, list):
        return [resolve_ref(item, env) for item in value]
    if not isinstance(value, str):
        return value
    if value.startswith("env:"):
        name = value[4:].strip()
        val = env.get(name, "")
        if not val:
            raise ConfigError(f"environment variable {name!r} is unset or empty")
        return val
    if value.startswith("file:"):
        fpath = Path(value[5:].strip())
        try:
            return fpath.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ConfigError(f"cannot read secret file {fpath}: {exc}") from exc

    def _sub(match: re.Match[str]) -> str:
        name = match.group(1)
        val = env.get(name, "")
        if not val:
            raise ConfigError(f"environment variable {name!r} is unset or empty")
        return val

    return ENV_INTERP_RE.sub(_sub, value)


def load_config(path: Path, environ: dict[str, str] | None = None) -> dict[str, Any]:
    raw_text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        data = json.loads(raw_text)
    else:
        if tomllib is None:
            raise ConfigError("Python 3.11+ is required for TOML configs (or use JSON)")
        data = tomllib.loads(raw_text)
    if not isinstance(data, dict):
        raise ConfigError("config root must be an object/table")
    cfg = resolve_ref(data, environ)
    source = cfg.get("source")
    if not isinstance(source, dict) or not source.get("url") or not source.get("token"):
        raise ConfigError("[source] must set url and token")
    min_tier = str(source.get("min_tier") or "T3").upper()
    if min_tier not in TIER_RANK:
        raise ConfigError(f"source.min_tier must be T0..T4 (got {min_tier!r})")
    source["min_tier"] = min_tier
    source["min_confidence"] = int(source.get("min_confidence") or 0)
    source["active_only"] = bool(source.get("active_only", True))
    source["timeout_seconds"] = float(source.get("timeout_seconds") or 5.0)
    targets = cfg.get("targets")
    if not isinstance(targets, list) or not targets:
        raise ConfigError("at least one [[targets]] entry is required")
    for idx, tgt in enumerate(targets):
        if not isinstance(tgt, dict):
            raise ConfigError(f"targets[{idx}] must be a table")
        ttype = str(tgt.get("type") or "").strip().lower()
        if ttype not in ("cloudflare", "crowdsec", "nftables", "file", "webhook"):
            raise ConfigError(f"targets[{idx}].type unsupported: {ttype!r}")
        tgt["type"] = ttype
        tgt["name"] = str(tgt.get("name") or f"{ttype}-{idx}")
        tgt["enabled"] = bool(tgt.get("enabled", True))
        if ttype == "cloudflare":
            for req_key in ("account_id", "list_id", "api_token"):
                if not tgt.get(req_key):
                    raise ConfigError(f"cloudflare target {tgt['name']!r} missing {req_key}")
        elif ttype == "crowdsec":
            for req_key in ("url", "api_key"):
                if not tgt.get(req_key):
                    raise ConfigError(f"crowdsec target {tgt['name']!r} missing {req_key}")
        elif ttype == "nftables":
            for req_key in ("family", "table", "set_v4"):
                val = str(tgt.get(req_key) or "")
                if not SAFE_IDENT_RE.fullmatch(val):
                    raise ConfigError(f"nftables target {tgt['name']!r} invalid {req_key}: {val!r}")
            if tgt.get("set_v6") and not SAFE_IDENT_RE.fullmatch(str(tgt["set_v6"])):
                raise ConfigError(f"nftables target {tgt['name']!r} invalid set_v6")
        elif ttype == "file":
            if not tgt.get("path"):
                raise ConfigError(f"file target {tgt['name']!r} missing path")
            fmt = str(tgt.get("format") or "plain").lower()
            if fmt not in ("plain", "csv", "nginx_deny"):
                raise ConfigError(f"file target {tgt['name']!r} unsupported format {fmt!r}")
            tgt["format"] = fmt
        elif ttype == "webhook":
            if not tgt.get("url"):
                raise ConfigError(f"webhook target {tgt['name']!r} missing url")

    notify = cfg.get("notify")
    if notify is not None:
        if not isinstance(notify, dict):
            raise ConfigError("[notify] must be a table")
        if notify.get("enabled", True) and notify.get("url"):
            raw_on = notify.get("on")
            if raw_on is None:
                on_list = ["error"]
            elif isinstance(raw_on, list):
                on_list = [str(item).strip().lower() for item in raw_on if str(item).strip()]
            else:
                raise ConfigError("[notify].on must be a list of 'change' and/or 'error'")
            invalid = [item for item in on_list if item not in ("change", "error")]
            if invalid:
                raise ConfigError(f"[notify].on invalid values: {', '.join(invalid)}")
            notify["on"] = on_list or ["error"]
            notify["enabled"] = True
            notify["timeout_seconds"] = float(notify.get("timeout_seconds") or 4.0)
        else:
            notify["enabled"] = False
    return cfg


def post_notify(notify_cfg: dict[str, Any] | None, payload: dict[str, Any]) -> bool:
    """Send an optional HMAC-signed miragegate.waf_sync alert to notify-relay."""
    if not notify_cfg or not notify_cfg.get("enabled") or not notify_cfg.get("url"):
        return False
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ts = str(int(payload.get("timestamp") or time.time()))
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "MirageGate-WafSync/1.0",
        "X-MirageGate-Event": "waf-sync",
        "X-MirageGate-Timestamp": ts,
    }
    secret = str(notify_cfg.get("secret") or "")
    if secret:
        sig = hmac.new(
            secret.encode("utf-8"),
            ts.encode("utf-8") + b"." + body,
            hashlib.sha256,
        ).hexdigest()
        headers["X-MirageGate-Signature-256"] = f"sha256={sig}"
    http_request(
        "POST",
        str(notify_cfg["url"]),
        headers=headers,
        body=body,
        timeout=float(notify_cfg.get("timeout_seconds") or 4.0),
    )
    return True


def http_request(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 8.0,
) -> tuple[int, bytes]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise SyncError(f"invalid HTTP URL: {url!r}")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read(2 << 20)
    except urllib.error.HTTPError as exc:
        err_body = exc.read(4096).decode("utf-8", errors="replace")
        raise SyncError(f"{method} {url} -> HTTP {exc.code}: {err_body}") from exc
    except urllib.error.URLError as exc:
        raise SyncError(f"{method} {url} failed: {exc.reason}") from exc


def fetch_active_ips(source: dict[str, Any]) -> list[str]:
    base = str(source["url"]).rstrip("/")
    params = {
        "min_tier": source["min_tier"],
        "limit": str(int(source.get("limit") or 1000)),
    }
    if source.get("active_only", True):
        params["active"] = "true"
    query = urllib.parse.urlencode(params)
    _, raw = http_request(
        "GET",
        f"{base}/api/v1/iocs?{query}",
        headers={
            "Authorization": f"Bearer {source['token']}",
            "Accept": "application/json",
            "User-Agent": "MirageGate-WafSync/1.0",
        },
        timeout=float(source.get("timeout_seconds") or 5.0),
    )
    payload = json.loads(raw.decode("utf-8"))
    min_conf = int(source.get("min_confidence") or 0)
    allowed_classes = set(source.get("client_classes") or [])
    valid: list[str] = []
    seen: set[str] = set()
    for item in payload.get("iocs") or []:
        if int(item.get("confidence") or 0) < min_conf:
            continue
        if allowed_classes and (item.get("client_class") or "unknown") not in allowed_classes:
            continue
        raw_ip = str(item.get("ip") or "").strip()
        try:
            canonical = str(ipaddress.ip_address(raw_ip))
        except ValueError:
            continue
        if canonical not in seen:
            seen.add(canonical)
            valid.append(canonical)
    return sorted(valid)


def render_file_content(ips: list[str], fmt: str) -> str:
    if fmt == "csv":
        return "ip\n" + "".join(f"{ip}\n" for ip in ips)
    if fmt == "nginx_deny":
        return "".join(f"deny {ip};\n" for ip in ips)
    return "".join(f"{ip}\n" for ip in ips)


def render_nftables_script(target: dict[str, Any], ips: list[str]) -> str:
    family = target["family"]
    table = target["table"]
    set_v4 = target["set_v4"]
    set_v6 = target.get("set_v6")
    v4 = [ip for ip in ips if ipaddress.ip_address(ip).version == 4]
    v6 = [ip for ip in ips if ipaddress.ip_address(ip).version == 6]
    lines = [f"flush set {family} {table} {set_v4}"]
    if v4:
        lines.append(f"add element {family} {table} {set_v4} {{ {', '.join(v4)} }}")
    if set_v6:
        lines.append(f"flush set {family} {table} {set_v6}")
        if v6:
            lines.append(f"add element {family} {table} {set_v6} {{ {', '.join(v6)} }}")
    return "\n".join(lines) + "\n"


def sync_target(
    target: dict[str, Any],
    ips: list[str],
    prev_ips: set[str],
    dry_run: bool = False,
) -> dict[str, Any]:
    ttype = target["type"]
    cur = set(ips)
    added = sorted(cur - prev_ips)
    removed = sorted(prev_ips - cur)
    timeout = float(target.get("timeout_seconds") or 8.0)

    if ttype == "file":
        content = render_file_content(ips, target["format"])
        if not dry_run:
            dest = Path(target["path"])
            dest.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(dir=str(dest.parent), prefix=".wafsync-")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(content)
                os.replace(tmp_name, dest)
            except Exception:
                if os.path.exists(tmp_name):
                    os.unlink(tmp_name)
                raise
        return {"target": target["name"], "type": ttype, "count": len(ips), "dry_run": dry_run}

    if ttype == "cloudflare":
        api_base = str(target.get("api_base") or "https://api.cloudflare.com/client/v4").rstrip("/")
        url = f"{api_base}/accounts/{target['account_id']}/rules/lists/{target['list_id']}/items"
        comment = str(target.get("comment") or "MirageGate deception IoC")
        body = json.dumps([{"ip": ip, "comment": comment} for ip in ips]).encode("utf-8")
        if not dry_run:
            http_request(
                "PUT",
                url,
                headers={
                    "Authorization": f"Bearer {target['api_token']}",
                    "Content-Type": "application/json",
                },
                body=body,
                timeout=timeout,
            )
        return {"target": target["name"], "type": ttype, "count": len(ips), "dry_run": dry_run}

    if ttype == "crowdsec":
        base = str(target["url"]).rstrip("/")
        duration = str(target.get("duration") or "24h")
        scenario = str(target.get("scenario") or "miragegate/deception")
        decisions = [
            {
                "duration": duration,
                "origin": "miragegate",
                "scenario": scenario,
                "scope": "Ip",
                "type": "ban",
                "value": ip,
            }
            for ip in added
        ]
        if decisions and not dry_run:
            http_request(
                "POST",
                f"{base}/v1/decisions",
                headers={
                    "X-Api-Key": str(target["api_key"]),
                    "Content-Type": "application/json",
                },
                body=json.dumps(decisions).encode("utf-8"),
                timeout=timeout,
            )
        return {
            "target": target["name"],
            "type": ttype,
            "pushed": len(decisions),
            "count": len(ips),
            "dry_run": dry_run,
        }

    if ttype == "nftables":
        script = render_nftables_script(target, ips)
        if not dry_run:
            proc = subprocess.run(
                [str(target.get("nft_bin") or "nft"), "-f", "-"],
                input=script,
                text=True,
                capture_output=True,
                check=False,
            )
            if proc.returncode != 0:
                raise SyncError(f"nftables failed: {proc.stderr.strip()}")
        return {"target": target["name"], "type": ttype, "count": len(ips), "dry_run": dry_run}

    if ttype == "webhook":
        payload = {
            "active": ips,
            "added": added,
            "removed": removed,
            "count": len(ips),
            "synced_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        headers = {"Content-Type": "application/json", "User-Agent": "MirageGate-WafSync/1.0"}
        for k, v in (target.get("headers") or {}).items():
            headers[str(k)] = str(v)
        if not dry_run:
            http_request(
                "POST",
                str(target["url"]),
                headers=headers,
                body=json.dumps(payload).encode("utf-8"),
                timeout=timeout,
            )
        return {
            "target": target["name"],
            "type": ttype,
            "added": len(added),
            "removed": len(removed),
            "count": len(ips),
            "dry_run": dry_run,
        }

    raise ConfigError(f"unsupported target type: {ttype}")


def load_state_file(path: Path) -> tuple[dict[str, set[str]], set[str]]:
    if not path.exists():
        return {}, set()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}, set()
    if not isinstance(raw, dict):
        return {}, set()
    synced: dict[str, set[str]] = {}
    raw_targets = raw.get("targets")
    if isinstance(raw_targets, dict):
        for name, ips in raw_targets.items():
            if isinstance(name, str) and isinstance(ips, list):
                synced[name] = {str(ip) for ip in ips if isinstance(ip, str)}
    failed: set[str] = set()
    raw_failed = raw.get("failed_targets")
    if isinstance(raw_failed, list):
        failed = {str(name) for name in raw_failed if isinstance(name, str)}
    return synced, failed


def save_state_file(
    path: Path,
    synced_targets: dict[str, set[str]],
    failed_targets: set[str],
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "targets": {name: sorted(ips) for name, ips in sorted(synced_targets.items())},
        "failed_targets": sorted(failed_targets),
        "updated_at": int(time.time()),
    }
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".wafsync-state-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def sync_once(
    cfg: dict[str, Any],
    prev_ips: set[str],
    dry_run: bool = False,
    failed_targets: set[str] | None = None,
    synced_targets: dict[str, set[str]] | None = None,
    force: bool = False,
) -> tuple[set[str], list[dict[str, Any]]]:
    notify_cfg = cfg.get("notify")
    notify_on = set((notify_cfg or {}).get("on") or [])
    if failed_targets is None:
        failed_targets = set()

    try:
        ips = fetch_active_ips(cfg["source"])
    except SyncError as exc:
        if "error" in notify_on and "source" not in failed_targets and not dry_run:
            failed_targets.add("source")
            try:
                post_notify(notify_cfg, {
                    "event": "miragegate.waf_sync",
                    "target": "pull-api",
                    "status": "error",
                    "error": str(exc),
                    "timestamp": int(time.time()),
                })
            except SyncError:
                pass
        raise

    if "source" in failed_targets:
        failed_targets.discard("source")
        if "error" in notify_on and not dry_run:
            try:
                post_notify(notify_cfg, {
                    "event": "miragegate.waf_sync",
                    "target": "pull-api",
                    "status": "recovered",
                    "active_count": len(ips),
                    "timestamp": int(time.time()),
                })
            except SyncError:
                pass

    cur = set(ips)
    results = []
    first_err: SyncError | None = None
    for target in cfg["targets"]:
        if not target.get("enabled", True):
            continue
        tname = target["name"]
        has_synced = synced_targets is not None and tname in synced_targets
        target_prev = synced_targets[tname] if has_synced else prev_ips
        added = sorted(cur - target_prev)
        removed = sorted(target_prev - cur)

        if has_synced and not force and not added and not removed and tname not in failed_targets:
            results.append({
                "target": tname,
                "type": target["type"],
                "count": len(ips),
                "skipped": True,
                "dry_run": dry_run,
            })
            continue

        try:
            res = sync_target(target, ips, target_prev, dry_run=dry_run)
            results.append(res)
            if synced_targets is not None and not dry_run:
                synced_targets[tname] = set(cur)
            if tname in failed_targets:
                failed_targets.discard(tname)
                if "error" in notify_on and not dry_run:
                    try:
                        post_notify(notify_cfg, {
                            "event": "miragegate.waf_sync",
                            "target": tname,
                            "status": "recovered",
                            "active_count": len(ips),
                            "timestamp": int(time.time()),
                        })
                    except SyncError:
                        pass
            if "change" in notify_on and (added or removed) and not dry_run:
                try:
                    post_notify(notify_cfg, {
                        "event": "miragegate.waf_sync",
                        "target": tname,
                        "status": "ok",
                        "added": added[:20],
                        "added_count": len(added),
                        "removed": removed[:20],
                        "removed_count": len(removed),
                        "active_count": len(ips),
                        "timestamp": int(time.time()),
                    })
                except SyncError:
                    pass
        except SyncError as exc:
            first_err = first_err or exc
            results.append({"target": tname, "type": target["type"], "error": str(exc)})
            if "error" in notify_on and tname not in failed_targets and not dry_run:
                failed_targets.add(tname)
                try:
                    post_notify(notify_cfg, {
                        "event": "miragegate.waf_sync",
                        "target": tname,
                        "status": "error",
                        "error": str(exc),
                        "timestamp": int(time.time()),
                    })
                except SyncError:
                    pass
    if first_err is not None:
        raise first_err
    return cur, results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="MirageGate WAF/firewall EDL sync")
    parser.add_argument("--config", required=True, help="Path to waf-sync TOML/JSON config")
    parser.add_argument("--check", action="store_true", help="Validate config and exit")
    parser.add_argument("--once", action="store_true", help="Run a single sync cycle and exit")
    parser.add_argument("--dry-run", action="store_true", help="Fetch and compute updates without writing/pushing")
    parser.add_argument("--force", action="store_true", help="Push to targets even if the active IP set is unchanged")
    parser.add_argument(
        "--state-file",
        default=None,
        help="Optional JSON file persisting per-target synced IP sets across --once runs",
    )
    parser.add_argument("--interval", type=int, default=60, help="Poll interval in seconds (daemon mode)")
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable verbose poll/sync logs (also via MIRAGE_VERBOSE=true)",
    )
    args = parser.parse_args(argv)
    verbose = bool(
        args.verbose or os.environ.get("MIRAGE_VERBOSE", "").strip().lower() in {"true", "1", "yes", "on"}
    )

    try:
        cfg = load_config(Path(args.config))
    except (OSError, ConfigError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.check:
        enabled = [f"{t['name']} ({t['type']})" for t in cfg["targets"] if t.get("enabled", True)]
        print(f"OK: {len(enabled)} enabled target(s): {', '.join(enabled)}")
        return 0

    state_path = Path(args.state_file) if args.state_file else None
    synced_targets, failed_targets = load_state_file(state_path) if state_path else ({}, set())
    prev: set[str] = set()
    while True:
        try:
            prev, results = sync_once(
                cfg,
                prev,
                dry_run=args.dry_run,
                failed_targets=failed_targets,
                synced_targets=synced_targets,
                force=args.force,
            )
            if state_path and not args.dry_run:
                save_state_file(state_path, synced_targets, failed_targets)
            if verbose:
                print(
                    f"[verbose] waf-sync cycle active={len(prev)} targets={len(results)} dry_run={args.dry_run}",
                    file=sys.stderr,
                )
            print(json.dumps({"ok": True, "results": results}))
        except SyncError as exc:
            if state_path and not args.dry_run:
                save_state_file(state_path, synced_targets, failed_targets)
            print(f"ERROR: {exc}", file=sys.stderr)
            if args.once:
                return 1
        if args.once:
            return 0
        time.sleep(max(5, args.interval))


if __name__ == "__main__":
    raise SystemExit(main())
