#!/usr/bin/env python3
"""MirageGate notification relay: one signed webhook in, many chat channels out.

MirageGate's sender (ioc-engine/internal/webhook/sender.go) POSTs one fixed
JSON payload to each target in ``webhooks.targets``. Chat providers need
different bodies, so this relay receives that payload and fans it out to the
channels configured in a TOML/JSON file. The edge payload and HMAC contract
stay unchanged.

Supported channel types
-----------------------
telegram, discord, slack, teams, googlechat, mattermost, rocketchat, matrix,
feishu (Lark), dingtalk, wecom (WeCom group robot), ntfy, gotify, pushover,
pagerduty, smtp, generic (any HTTP endpoint).

Quick start
-----------
1. Copy ``configs/notify.example.toml`` to ``configs/notify.toml`` and edit it.
2. Run the relay on the host (or any host reachable from ``siem_egress``)::

       python3 scripts/notify_relay.py --config configs/notify.toml

3. In ``configs/miragegate.yaml`` add the relay as the webhook target and run
   ``make recreate``::

       webhooks:
         targets:
           - http://172.30.40.1:9099/hook  # host gateway from siem_egress
         allow_private_targets: true       # only because the relay is private

Useful flags
------------
``--check``  validate the config, resolve ``env:``/``file:`` refs, list channels
``--test``   send one sample T4 event to every channel and report results
``--bind``/``--port``/``--path`` override the ``[relay]`` section

Config
------
``[relay]``: bind, port, path, secret, max_skew_seconds, timeout_seconds.
Every ``[[channels]]`` entry needs ``name`` and ``type``; ``min_tier`` (default
T1) suppresses lower tiers for that channel. Any string value may be
``env:NAME`` or ``file:/path`` so secrets stay out of the file.

Endpoints
---------
``POST /hook`` (configurable path): 200 when every configured channel
succeeded, 502 when any failed so MirageGate's persisted queue retries. A
short-lived dedup log means a retry only re-sends to channels that failed.
``GET /healthz``: liveness plus channel count.

Security
--------
- Set ``secret`` to ``WEBHOOK_HMAC_SECRET`` to verify
  ``X-MirageGate-Signature-256`` (HMAC-SHA256 over ``<timestamp>.<body>``) and
  reject posts older than ``max_skew_seconds``.
- Outbound HTTP never uses a proxy and never follows redirects.
- Untrusted payload fields are stripped of control characters, length-capped,
  escaped per channel, and Discord mentions are disabled.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import html
import json
import os
import re
import smtplib
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import wait as futures_wait
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

try:  # Python 3.11+
    import tomllib
except ImportError:  # pragma: no cover - documented requirement
    tomllib = None  # type: ignore[assignment]

VERSION = "2.0"
MAX_BODY = 64 << 10
MAX_SKEW_SECONDS = 300
HTTP_TIMEOUT = 8.0
DEDUP_TTL_SECONDS = 2 * 60 * 60
DEDUP_MAX_ENTRIES = 20000

TIER_RANK = {"T1": 1, "T2": 2, "T3": 3, "T4": 4}
TIER_COLOR = {"T1": "#6B7280", "T2": "#D97706", "T3": "#EA580C", "T4": "#DC2626"}
TIER_FEISHU = {"T1": "grey", "T2": "yellow", "T3": "orange", "T4": "red"}
TIER_SEVERITY = {"T1": "info", "T2": "warning", "T3": "error", "T4": "critical"}
TIER_NTFY_PRIORITY = {"T1": 3, "T2": 4, "T3": 4, "T4": 5}
TIER_NTFY_TAG = {"T1": "information_source", "T2": "warning",
                 "T3": "rotating_light", "T4": "rotating_light"}
TIER_GOTIFY_PRIORITY = {"T1": 3, "T2": 5, "T3": 8, "T4": 10}

EVENT_KINDS = ("state_transition", "waf_sync", "system_status")
EVENT_ALIASES = {
    "state_transition": "state_transition",
    "miragegate.state_transition": "state_transition",
    "waf_sync": "waf_sync",
    "miragegate.waf_sync": "waf_sync",
    "system_status": "system_status",
    "miragegate.system_status": "system_status",
}


class ConfigError(ValueError):
    """Invalid relay or channel configuration."""


class DeliveryError(RuntimeError):
    """A channel rejected or could not receive the notification."""


def log(message: str) -> None:
    sys.stderr.write(f"{formatdate(usegmt=True)} notify-relay: {message}\n")
    sys.stderr.flush()


def env_bool(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"true", "1", "yes", "on"}


def tier_rank(tier: str) -> int:
    return TIER_RANK.get(tier.upper(), 1)


def scrub(value: Any, limit: int = 300) -> str:
    """Remove control characters and cap length before quoting untrusted data."""
    if value is None:
        return ""
    text = "".join(ch for ch in str(value) if ch >= " " and ch != "\x7f")
    return text.strip()[:limit]


def code_span(value: str) -> str:
    return "`" + value.replace("`", "'") + "`"


def slack_escape(value: str) -> str:
    return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def html_escape(value: str) -> str:
    return html.escape(value, quote=False)


def _coerce_int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _scrub_list(value: Any, item_limit: int = 64, max_items: int = 20) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        return ()
    out: list[str] = []
    for item in value[:max_items]:
        cleaned = scrub(item, item_limit)
        if cleaned:
            out.append(cleaned)
    return tuple(out)


def _format_ip_sample(items: tuple[str, ...], total: int | None = None, limit: int = 5) -> str:
    shown = list(items[:limit])
    count = total if total is not None else len(items)
    if not shown:
        return str(count)
    extra = count - len(shown)
    suffix = f" (+{extra} more)" if extra > 0 else ""
    return f"{count} ({', '.join(shown)}{suffix})"


@dataclass(frozen=True)
class Event:
    """Normalized view of a MirageGate webhook, WAF sync, or system-status alert."""

    event: str
    ip: str
    tier: str
    previous: str
    score: int | None
    confidence: int | None
    band: str
    uri: str
    signals: str
    session: str
    timestamp: int
    rotation_hint: bool
    host: str = ""
    client_class: str = ""
    class_confidence: int | None = None
    # Operational event fields (miragegate.waf_sync / miragegate.system_status).
    status: str = ""
    component: str = ""
    message: str = ""
    error: str = ""
    added: tuple[str, ...] = ()
    removed: tuple[str, ...] = ()
    added_count: int | None = None
    removed_count: int | None = None
    active_count: int | None = None
    details: tuple[tuple[str, str], ...] = ()

    def kind(self) -> str:
        return EVENT_ALIASES.get(self.event.lower(), "state_transition")

    @classmethod
    def parse(cls, data: dict[str, Any]) -> "Event":
        if not isinstance(data, dict):
            raise ValueError("payload is not a JSON object")

        event_name = scrub(data.get("event"), 64) or "miragegate.state_transition"
        kind = EVENT_ALIASES.get(event_name.lower(), "state_transition")
        ts = _coerce_int(data.get("timestamp")) or int(time.time())

        if kind == "waf_sync":
            status = scrub(data.get("status"), 24).lower() or "ok"
            target = scrub(data.get("target") or data.get("component"), 64) or "waf"
            added = _scrub_list(data.get("added"), 64, 20)
            removed = _scrub_list(data.get("removed"), 64, 20)
            added_count = _coerce_int(data.get("added_count"))
            if added_count is None:
                added_count = len(data.get("added") or ()) if isinstance(data.get("added"), list) else len(added)
            removed_count = _coerce_int(data.get("removed_count"))
            if removed_count is None:
                removed_count = len(data.get("removed") or ()) if isinstance(data.get("removed"), list) else len(removed)
            active_count = _coerce_int(data.get("active_count"))
            if active_count is None:
                active_count = _coerce_int(data.get("count"))
            err = scrub(data.get("error"), 240)
            msg = scrub(data.get("summary") or data.get("message"), 240)
            if status == "error":
                tier = "T4"
            elif status == "recovered":
                tier = "T1"
            else:
                tier = "T2"
            return cls(
                event="miragegate.waf_sync",
                ip=added[0] if added else "",
                tier=tier,
                previous=tier,
                score=None,
                confidence=None,
                band="",
                uri="",
                signals="",
                session="",
                timestamp=ts,
                rotation_hint=False,
                status=status,
                component=target,
                message=msg,
                error=err,
                added=added,
                removed=removed,
                added_count=added_count,
                removed_count=removed_count,
                active_count=active_count,
            )

        if kind == "system_status":
            status = scrub(data.get("status"), 24).lower() or "degraded"
            component = scrub(data.get("component") or data.get("service"), 64) or "system"
            severity = scrub(data.get("severity"), 16).lower()
            msg = scrub(data.get("summary") or data.get("message"), 240)
            err = scrub(data.get("error"), 240)
            raw_details = data.get("details")
            details: list[tuple[str, str]] = []
            if isinstance(raw_details, dict):
                for k, v in list(raw_details.items())[:8]:
                    ck = scrub(k, 48)
                    cv = scrub(v, 160)
                    if ck and cv:
                        details.append((ck, cv))
            elif isinstance(raw_details, str) and raw_details.strip():
                details.append(("Details", scrub(raw_details, 200)))
            if severity == "critical":
                tier = "T4"
            elif severity == "warning":
                tier = "T3"
            elif severity == "info" or status in {"ok", "recovered", "startup"}:
                tier = "T1"
            elif status in {"down", "critical", "error"}:
                tier = "T4"
            else:
                tier = "T3"
            return cls(
                event="miragegate.system_status",
                ip="",
                tier=tier,
                previous=tier,
                score=None,
                confidence=None,
                band="",
                uri="",
                signals="",
                session="",
                timestamp=ts,
                rotation_hint=False,
                status=status,
                component=component,
                message=msg,
                error=err,
                details=tuple(details),
            )

        tier = scrub(data.get("tier"), 8).upper() or "T1"
        previous = scrub(data.get("previous_tier"), 8).upper() or tier

        signals = data.get("signals")
        if isinstance(signals, (list, tuple)):
            signals = ", ".join(scrub(item, 64) for item in signals)
        else:
            signals = scrub(signals, 300)

        return cls(
            event=event_name,
            ip=scrub(data.get("ip"), 64),
            tier=tier,
            previous=previous,
            score=_coerce_int(data.get("score")),
            confidence=_coerce_int(data.get("confidence")),
            band=scrub(data.get("confidence_band"), 16),
            uri=scrub(data.get("uri"), 300),
            signals=signals,
            session=scrub(data.get("session_id"), 64),
            timestamp=ts,
            rotation_hint=bool(data.get("rotation_hint")),
            host=scrub(data.get("host"), 253).lower(),
            client_class=scrub(data.get("client_class"), 24),
            class_confidence=_coerce_int(data.get("class_confidence")),
        )

    def transition(self) -> str:
        return f"{self.previous} → {self.tier}" if self.previous != self.tier else self.tier

    def title(self) -> str:
        kind = self.kind()
        if kind == "waf_sync":
            if self.status == "error":
                return f"MirageGate WAF sync error ({self.component})"
            if self.status == "recovered":
                return f"MirageGate WAF sync recovered ({self.component})"
            return f"MirageGate WAF sync update ({self.component})"
        if kind == "system_status":
            return f"MirageGate system {self.status}: {self.component}"
        ev_kind = "escalation" if tier_rank(self.tier) > tier_rank(self.previous) else "event"
        return f"MirageGate {self.transition()} {ev_kind}"

    def summary(self, limit: int = 240) -> str:
        kind = self.kind()
        if kind == "waf_sync":
            if self.status == "error":
                tail = self.error or self.message or "sync failed"
            else:
                parts = []
                if self.added_count:
                    parts.append(f"+{self.added_count} blocked")
                if self.removed_count:
                    parts.append(f"-{self.removed_count} expired")
                if self.active_count is not None:
                    parts.append(f"{self.active_count} active")
                tail = ", ".join(parts) or self.message or self.status
            return scrub(f"{self.title()}: {tail}", limit)
        if kind == "system_status":
            tail = self.message or self.error or self.status
            return scrub(f"{self.title()}: {tail}", limit)
        tail = " ".join(part for part in (
            self.ip,
            f"score {self.score}" if self.score is not None else "",
        ) if part)
        return scrub(f"{self.title()}: {tail}" if tail else self.title(), limit)

    def iso_time(self) -> str:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.timestamp))

    def facts(self) -> list[tuple[str, str]]:
        kind = self.kind()
        if kind == "waf_sync":
            out: list[tuple[str, str]] = [
                ("Target", self.component),
                ("Status", self.status),
            ]
            if self.added_count:
                out.append(("Added", _format_ip_sample(self.added, self.added_count)))
            if self.removed_count:
                out.append(("Removed", _format_ip_sample(self.removed, self.removed_count)))
            if self.active_count is not None:
                out.append(("Active total", str(self.active_count)))
            if self.message:
                out.append(("Summary", self.message))
            if self.error:
                out.append(("Error", self.error))
            out.append(("Time", self.iso_time()))
            return out

        if kind == "system_status":
            out = [
                ("Component", self.component),
                ("Status", self.status),
            ]
            if self.message:
                out.append(("Summary", self.message))
            if self.error:
                out.append(("Error", self.error))
            for k, v in self.details:
                out.append((k, v))
            out.append(("Time", self.iso_time()))
            return out

        out = []
        if self.ip:
            out.append(("IP", self.ip))
        if self.host:
            out.append(("Host", self.host))
        out.append(("Transition", self.transition()))
        if self.score is not None:
            out.append(("Score", str(self.score)))
        if self.confidence is not None:
            suffix = f" ({self.band})" if self.band else ""
            out.append(("Confidence", f"{self.confidence}{suffix}"))
        if self.client_class and self.client_class != "unknown":
            cls_suffix = f" ({self.class_confidence}%)" if self.class_confidence else ""
            out.append(("Client class", f"{self.client_class}{cls_suffix}"))
        if self.uri:
            out.append(("URI", self.uri))
        if self.signals:
            out.append(("Signals", self.signals[:200]))
        if self.session:
            out.append(("Session", self.session))
        out.append(("Time", self.iso_time()))
        if self.rotation_hint:
            out.append(("Action", "rotate exposed credentials"))
        return out

    def plain(self) -> str:
        lines = [self.title()]
        lines.extend(f"{label}: {value}" for label, value in self.facts())
        return "\n".join(lines)

    def dedup_key(self) -> str:
        kind = self.kind()
        if kind in {"waf_sync", "system_status"}:
            return "|".join((self.event, self.component, self.status, str(self.timestamp)))
        return "|".join((self.event, self.ip, self.tier, self.previous,
                         str(self.timestamp)))


# ---------------------------------------------------------------------------
# Rendering


def render_telegram(event: Event) -> str:
    lines = [f"<b>{html_escape(event.title())}</b>"]
    for label, value in event.facts():
        escaped = html_escape(value)
        if label in {"IP", "Host", "URI", "Session"}:
            escaped = f"<code>{escaped}</code>"
        lines.append(f"<b>{label}:</b> {escaped}")
    return "\n".join(lines)


def render_markdown(event: Event, bold: str = "**") -> str:
    lines = [f"{bold}{event.title()}{bold}"]
    for label, value in event.facts():
        if label in {"IP", "Host", "URI", "Session", "Signals"}:
            value = code_span(value)
        lines.append(f"{bold}{label}:{bold} {value}")
    return "\n".join(lines)


def render_discord_body(event: Event) -> str:
    lines = []
    for label, value in event.facts():
        if label in {"IP", "Host", "URI", "Session", "Signals"}:
            value = code_span(value)
        lines.append(f"**{label}:** {value}")
    return "\n".join(lines)


def render_slack_fields(event: Event) -> list[dict[str, Any]]:
    fields = []
    for label, value in event.facts():
        fields.append({"type": "mrkdwn", "text": f"*{label}*\n{slack_escape(value)}"})
    return fields


# ---------------------------------------------------------------------------
# Outbound HTTP


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects: a channel URL must not bounce delivery elsewhere."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


def _open(request: urllib.request.Request, timeout: float = HTTP_TIMEOUT) -> None:
    # No proxy (matches the edge sender's policy) and no redirects.
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            response.read(64 << 10)
            if not 200 <= response.status < 300:
                raise DeliveryError(f"HTTP {response.status}")
    except urllib.error.HTTPError as exc:
        snippet = exc.read(300).decode("utf-8", "replace")
        raise DeliveryError(f"HTTP {exc.code}: {snippet}") from None
    except urllib.error.URLError as exc:
        raise DeliveryError(f"connection failed: {exc.reason}") from None
    except TimeoutError:
        raise DeliveryError("request timed out") from None


def post_json(url: str, body: dict[str, Any],
              headers: dict[str, str] | None = None) -> None:
    request = urllib.request.Request(
        url, data=json.dumps(body).encode("utf-8"), method="POST")
    request.add_header("Content-Type", "application/json")
    request.add_header("User-Agent", f"MirageGate-NotifyRelay/{VERSION}")
    for key, value in (headers or {}).items():
        request.add_header(str(key), str(value))
    _open(request)


def post_form(url: str, body: dict[str, Any]) -> None:
    request = urllib.request.Request(
        url, data=urllib.parse.urlencode(body).encode("utf-8"), method="POST")
    request.add_header("Content-Type", "application/x-www-form-urlencoded")
    request.add_header("User-Agent", f"MirageGate-NotifyRelay/{VERSION}")
    _open(request)


# ---------------------------------------------------------------------------
# Channel adapters


def send_telegram(cfg: dict[str, Any], event: Event) -> None:
    api = str(cfg.get("api_base") or "https://api.telegram.org").rstrip("/")
    body: dict[str, Any] = {
        "chat_id": str(cfg["chat_id"]),
        "text": render_telegram(event)[:4096],
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }
    if cfg.get("thread_id"):
        body["message_thread_id"] = int(cfg["thread_id"])
    post_json(f"{api}/bot{cfg['bot_token']}/sendMessage", body)


def send_discord(cfg: dict[str, Any], event: Event) -> None:
    embed = {
        "title": event.title()[:256],
        "color": int(TIER_COLOR.get(event.tier, TIER_COLOR["T1"]).lstrip("#"), 16),
        "description": render_discord_body(event)[:4000],
        "footer": {"text": "MirageGate"},
        "timestamp": event.iso_time(),
    }
    post_json(str(cfg["url"]), {
        "content": event.summary(2000),
        "username": str(cfg.get("username") or "MirageGate"),
        # Attacker-controlled fields must never be able to ping @everyone.
        "allowed_mentions": {"parse": []},
        "embeds": [embed],
    })


def send_slack(cfg: dict[str, Any], event: Event) -> None:
    post_json(str(cfg["url"]), {
        "text": event.summary(3000),
        "blocks": [
            {"type": "header",
             "text": {"type": "plain_text", "text": event.title()[:150]}},
            {"type": "section", "fields": render_slack_fields(event)[:10]},
            {"type": "context",
             "elements": [{"type": "mrkdwn",
                           "text": "MirageGate · state-transition webhook"}]},
        ],
    })


def _teams_adaptive_card(event: Event) -> dict[str, Any]:
    return {
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "contentUrl": None,
            "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type": "AdaptiveCard",
                "version": "1.4",
                "body": [
                    {"type": "TextBlock", "text": event.title(), "weight": "Bolder",
                     "size": "Medium", "color": "Attention", "wrap": True},
                    {"type": "FactSet",
                     "facts": [{"title": k, "value": v} for k, v in event.facts()]},
                    {"type": "TextBlock", "text": "MirageGate state-transition webhook",
                     "isSubtle": True, "wrap": True, "spacing": "Small"},
                ],
            },
        }],
    }


def _teams_message_card(event: Event) -> dict[str, Any]:
    return {
        "@type": "MessageCard",
        "@context": "https://schema.org/extensions",
        "themeColor": TIER_COLOR.get(event.tier, TIER_COLOR["T1"]).lstrip("#"),
        "summary": event.summary(),
        "sections": [{
            "activityTitle": event.title(),
            "facts": [{"name": k, "value": v} for k, v in event.facts()],
            "text": event.plain(),
        }],
    }


def send_teams(cfg: dict[str, Any], event: Event) -> None:
    style = str(cfg.get("style") or "workflow").lower()
    if style in {"messagecard", "connector", "legacy"}:
        body = _teams_message_card(event)
    else:
        body = _teams_adaptive_card(event)
    post_json(str(cfg["url"]), body)


def send_googlechat(cfg: dict[str, Any], event: Event) -> None:
    text = event.plain()
    post_json(str(cfg["url"]), {
        "text": text,
        "cardsV2": [{
            "cardId": "miragegate",
            "card": {
                "header": {"title": event.title(), "subtitle": event.summary()},
                "sections": [{"widgets": [{"textParagraph": {"text": text}}]}],
            },
        }],
    })


def send_slack_like(cfg: dict[str, Any], event: Event) -> None:
    """Mattermost and Rocket.Chat both accept Slack-style attachments."""
    post_json(str(cfg["url"]), {
        "text": event.summary(),
        "username": str(cfg.get("username") or "MirageGate"),
        "attachments": [{
            "fallback": event.plain(),
            "color": TIER_COLOR.get(event.tier, TIER_COLOR["T1"]),
            "title": event.title(),
            "fields": [{"title": k, "value": v, "short": True}
                       for k, v in event.facts()],
        }],
    })


def send_matrix(cfg: dict[str, Any], event: Event) -> None:
    homeserver = str(cfg["homeserver"]).rstrip("/")
    room = urllib.parse.quote(str(cfg["room_id"]), safe="")
    # Deterministic transaction ID makes retries idempotent on the server side.
    txn = hashlib.sha256(event.dedup_key().encode("utf-8")).hexdigest()[:32]
    post_json(
        f"{homeserver}/_matrix/client/v3/rooms/{room}/send/m.room.message/{txn}",
        {"msgtype": "m.text", "body": event.plain()},
        {"Authorization": f"Bearer {cfg['access_token']}"},
    )


def send_feishu(cfg: dict[str, Any], event: Event) -> None:
    body: dict[str, Any] = {
        "msg_type": "interactive",
        "card": {
            "config": {"wide_screen_mode": True},
            "header": {
                "template": TIER_FEISHU.get(event.tier, "grey"),
                "title": {"tag": "plain_text", "content": event.title()},
            },
            "elements": [{
                "tag": "div",
                "text": {"tag": "lark_md", "content": render_markdown(event)},
            }],
        },
    }
    if cfg.get("secret"):
        timestamp = str(int(time.time()))
        string_to_sign = f"{timestamp}\n{cfg['secret']}"
        sign = base64.b64encode(
            hmac.new(string_to_sign.encode("utf-8"), b"", hashlib.sha256).digest()
        ).decode("ascii")
        body["timestamp"] = timestamp
        body["sign"] = sign
    post_json(str(cfg["url"]), body)


def send_dingtalk(cfg: dict[str, Any], event: Event) -> None:
    url = str(cfg["url"])
    if cfg.get("secret"):
        timestamp = str(int(time.time() * 1000))
        string_to_sign = f"{timestamp}\n{cfg['secret']}"
        digest = hmac.new(str(cfg["secret"]).encode("utf-8"),
                          string_to_sign.encode("utf-8"), hashlib.sha256).digest()
        sign = urllib.parse.quote_plus(base64.b64encode(digest).decode("ascii"))
        separator = "&" if "?" in url else "?"
        url = f"{url}{separator}timestamp={timestamp}&sign={sign}"
    post_json(url, {
        "msgtype": "markdown",
        "markdown": {"title": event.title(), "text": render_markdown(event)},
    })


def send_wecom(cfg: dict[str, Any], event: Event) -> None:
    if str(cfg.get("msgtype") or "markdown").lower() == "text":
        body = {"msgtype": "text", "text": {"content": event.plain()[:2048]}}
    else:
        body = {"msgtype": "markdown",
                "markdown": {"content": render_markdown(event)[:4096]}}
    post_json(str(cfg["url"]), body)


def send_ntfy(cfg: dict[str, Any], event: Event) -> None:
    headers = {}
    if cfg.get("token"):
        headers["Authorization"] = f"Bearer {cfg['token']}"
    priority = _coerce_int(cfg.get("priority")) or TIER_NTFY_PRIORITY.get(event.tier, 3)
    post_json(str(cfg["url"]).rstrip("/") + "/", {
        "topic": str(cfg["topic"]),
        "title": event.title(),
        "message": event.plain(),
        "priority": priority,
        "tags": [TIER_NTFY_TAG.get(event.tier, "warning")],
    }, headers)


def send_gotify(cfg: dict[str, Any], event: Event) -> None:
    token = urllib.parse.quote(str(cfg["token"]), safe="")
    priority = _coerce_int(cfg.get("priority")) or TIER_GOTIFY_PRIORITY.get(event.tier, 5)
    post_json(f"{str(cfg['url']).rstrip('/')}/message?token={token}", {
        "title": event.title(),
        "message": event.plain(),
        "priority": priority,
    })


def send_pushover(cfg: dict[str, Any], event: Event) -> None:
    post_form(str(cfg.get("api_base") or "https://api.pushover.net/1/messages.json"), {
        "token": str(cfg["token"]),
        "user": str(cfg["user"]),
        "title": event.title()[:250],
        "message": event.plain()[:1024],
        "priority": 1 if event.tier == "T4" else 0,
    })


def send_pagerduty(cfg: dict[str, Any], event: Event) -> None:
    post_json(str(cfg.get("events_base") or "https://events.pagerduty.com/v2/enqueue"), {
        "routing_key": str(cfg["routing_key"]),
        "event_action": "trigger",
        "dedup_key": f"miragegate-{event.ip}-{event.tier}"[:255],
        "payload": {
            "summary": event.summary(1024),
            "source": event.ip or "miragegate",
            "severity": TIER_SEVERITY.get(event.tier, "warning"),
            "timestamp": event.iso_time(),
            "custom_details": {
                "event": event.event,
                "previous_tier": event.previous,
                "ip": event.ip,
                "score": event.score,
                "confidence": event.confidence,
                "confidence_band": event.band,
                "uri": event.uri,
                "signals": event.signals,
                "session_id": event.session,
                "rotation_hint": event.rotation_hint,
            },
        },
    })


def _recipients(value: Any) -> list[str]:
    if isinstance(value, str):
        return [part.strip() for part in re.split(r"[,;]", value) if part.strip()]
    if isinstance(value, (list, tuple)):
        return [str(item).strip() for item in value if str(item).strip()]
    raise ConfigError("smtp 'to' must be a list or comma-separated string")


def send_smtp(cfg: dict[str, Any], event: Event) -> None:
    message = EmailMessage()
    message["Subject"] = event.summary(250)
    message["From"] = str(cfg["from"])
    message["To"] = ", ".join(_recipients(cfg["to"]))
    message["Date"] = formatdate(localtime=False)
    message.set_content(event.plain())

    host = str(cfg["host"])
    port = int(cfg.get("port") or 587)
    context = ssl.create_default_context()
    implicit_tls = str(cfg.get("tls") or "").lower() in {"ssl", "implicit", "smtps"}
    try:
        if implicit_tls:
            smtp = smtplib.SMTP_SSL(host, port, timeout=HTTP_TIMEOUT, context=context)
        else:
            smtp = smtplib.SMTP(host, port, timeout=HTTP_TIMEOUT)
        with smtp:
            if not implicit_tls:
                smtp.ehlo()
                if cfg.get("starttls", True):
                    smtp.starttls(context=context)
                    smtp.ehlo()
            if cfg.get("username"):
                smtp.login(str(cfg["username"]), str(cfg.get("password") or ""))
            smtp.send_message(message)
    except (smtplib.SMTPException, OSError) as exc:
        raise DeliveryError(f"smtp failed: {exc}") from None


def send_generic(cfg: dict[str, Any], event: Event) -> None:
    body = {
        "source": "miragegate",
        "event": event.event,
        "ip": event.ip,
        "tier": event.tier,
        "previous_tier": event.previous,
        "score": event.score,
        "confidence": event.confidence,
        "confidence_band": event.band,
        "client_class": event.client_class,
        "class_confidence": event.class_confidence,
        "host": event.host,
        "uri": event.uri,
        "signals": event.signals,
        "session_id": event.session,
        "rotation_hint": event.rotation_hint,
        "status": event.status,
        "component": event.component,
        "added": list(event.added),
        "removed": list(event.removed),
        "active_count": event.active_count,
        "error": event.error,
        "timestamp": event.timestamp,
        "title": event.title(),
        "text": event.plain(),
    }
    post_json(str(cfg["url"]), body, cfg.get("headers") or {})


Adapter = Callable[[dict[str, Any], Event], None]

# type -> (required config keys, adapter)
ADAPTERS: dict[str, tuple[tuple[str, ...], Adapter]] = {
    "telegram": (("bot_token", "chat_id"), send_telegram),
    "discord": (("url",), send_discord),
    "slack": (("url",), send_slack),
    "teams": (("url",), send_teams),
    "googlechat": (("url",), send_googlechat),
    "mattermost": (("url",), send_slack_like),
    "rocketchat": (("url",), send_slack_like),
    "matrix": (("homeserver", "access_token", "room_id"), send_matrix),
    "feishu": (("url",), send_feishu),
    "dingtalk": (("url",), send_dingtalk),
    "wecom": (("url",), send_wecom),
    "ntfy": (("url", "topic"), send_ntfy),
    "gotify": (("url", "token"), send_gotify),
    "pushover": (("token", "user"), send_pushover),
    "pagerduty": (("routing_key",), send_pagerduty),
    "smtp": (("host", "from", "to"), send_smtp),
    "generic": (("url",), send_generic),
}

TYPE_ALIASES = {
    "lark": "feishu",
    "dingding": "dingtalk",
    "wechatwork": "wecom",
    "workwechat": "wecom",
    "google_chat": "googlechat",
    "google-chat": "googlechat",
    "rocket.chat": "rocketchat",
    "team": "teams",
    "teams_connector": "teams",
    "webhook": "generic",
    "http": "generic",
    "json": "generic",
}


# ---------------------------------------------------------------------------
# Configuration


ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def resolve_ref(value: Any) -> Any:
    """Expand ``env:NAME``, ``file:/path`` and ``${NAME}`` references."""
    if isinstance(value, dict):
        return {key: resolve_ref(item) for key, item in value.items()}
    if isinstance(value, list):
        return [resolve_ref(item) for item in value]
    if not isinstance(value, str):
        return value
    if value.startswith("env:"):
        name = value[4:].strip()
        if not name:
            raise ConfigError("empty env: reference")
        if name not in os.environ:
            raise ConfigError(f"environment variable {name} is not set")
        return os.environ[name]
    if value.startswith("file:"):
        path = value[5:].strip()
        try:
            return Path(path).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ConfigError(f"cannot read {path}: {exc}") from None

    def expand(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in os.environ:
            raise ConfigError(f"environment variable {name} is not set")
        return os.environ[name]

    return ENV_PATTERN.sub(expand, value)


@dataclass(frozen=True)
class Channel:
    name: str
    kind: str
    min_tier: str
    config: dict[str, Any]
    adapter: Adapter
    events: tuple[str, ...] = EVENT_KINDS

    def send(self, event: Event) -> None:
        self.adapter(self.config, event)


def parse_events(raw: Any, channel_name: str) -> tuple[str, ...]:
    if raw is None or raw == "":
        return EVENT_KINDS
    if isinstance(raw, str):
        items = [part.strip() for part in raw.split(",") if part.strip()]
    elif isinstance(raw, (list, tuple)):
        items = [str(part).strip() for part in raw if str(part).strip()]
    else:
        raise ConfigError(f"channel {channel_name!r} events must be a list of strings")
    if not items:
        return EVENT_KINDS
    out: list[str] = []
    for item in items:
        low = item.lower()
        if low in {"all", "*"}:
            return EVENT_KINDS
        canonical = EVENT_ALIASES.get(low)
        if not canonical:
            valid = ", ".join((*EVENT_KINDS, "all"))
            raise ConfigError(
                f"channel {channel_name!r} has unknown event {item!r} (valid: {valid})"
            )
        if canonical not in out:
            out.append(canonical)
    return tuple(out)


@dataclass
class RelayConfig:
    bind: str = "127.0.0.1"
    port: int = 9099
    path: str = "/hook"
    secret: str = ""
    max_skew: int = MAX_SKEW_SECONDS
    timeout: float = 4.0
    channels: tuple[Channel, ...] = field(default_factory=tuple)


def build_channel(name: str, table: dict[str, Any]) -> Channel:
    if not isinstance(table, dict):
        raise ConfigError(f"channel {name!r} must be a table")

    resolved = resolve_ref(dict(table))
    if resolved.get("enabled") is False:
        raise ConfigError(f"channel {name!r} is disabled")

    kind = str(resolved.get("type") or "").strip().lower()
    kind = TYPE_ALIASES.get(kind, kind)
    if kind not in ADAPTERS:
        known = ", ".join(sorted(ADAPTERS))
        raise ConfigError(f"channel {name!r} has unknown type {kind!r} (known: {known})")

    required, adapter = ADAPTERS[kind]
    missing = [key for key in required if str(resolved.get(key) or "").strip() == ""]
    if missing:
        raise ConfigError(
            f"channel {name!r} ({kind}) is missing: {', '.join(missing)}")

    min_tier = str(resolved.get("min_tier") or "T1").upper()
    if min_tier not in TIER_RANK:
        raise ConfigError(
            f"channel {name!r} has invalid min_tier {min_tier!r} (T1..T4)")

    events = parse_events(resolved.get("events"), name)
    return Channel(name=name, kind=kind, min_tier=min_tier,
                   config=resolved, adapter=adapter, events=events)


def load_config(path: str | Path) -> RelayConfig:
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read config {source}: {exc}") from None

    suffix = source.suffix.lower()
    try:
        if suffix == ".toml":
            if tomllib is None:
                raise ConfigError("TOML config needs Python 3.11+ (or use JSON)")
            data = tomllib.loads(text)
        elif suffix == ".json":
            data = json.loads(text)
        else:
            raise ConfigError(f"unsupported config format {suffix!r} (.toml or .json)")
    except (ValueError, TypeError) as exc:
        raise ConfigError(f"cannot parse {source}: {exc}") from None

    if not isinstance(data, dict):
        raise ConfigError("config root must be a table/object")

    relay = data.get("relay") or data.get("server") or {}
    if not isinstance(relay, dict):
        raise ConfigError("[relay] must be a table")

    entries = data.get("channels") or data.get("channel") or []
    if isinstance(entries, dict):  # JSON: {"channels": {"name": {...}}}
        entries = [dict(table, name=name) for name, table in entries.items()]
    if not isinstance(entries, list):
        raise ConfigError("channels must be an array of tables")

    channels: list[Channel] = []
    seen: set[str] = set()
    for index, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            raise ConfigError(f"channel #{index} must be a table")
        resolved = resolve_ref(dict(entry))
        if resolved.get("enabled") is False:
            continue
        name = str(resolved.get("name") or resolved.get("type") or f"channel-{index}")
        if name in seen:
            raise ConfigError(f"duplicate channel name {name!r}")
        seen.add(name)
        channels.append(build_channel(name, resolved))

    secret = resolve_ref(relay.get("secret") or "")
    if secret is not None:
        secret = str(secret)

    try:
        port = int(relay.get("port") or 9099)
        max_skew = int(relay.get("max_skew_seconds") or MAX_SKEW_SECONDS)
        timeout = float(relay.get("timeout_seconds") or 4.0)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"[relay] has a non-numeric value: {exc}") from None
    if not 1 <= port <= 65535:
        raise ConfigError(f"[relay].port out of range: {port}")
    if timeout <= 0:
        raise ConfigError("[relay].timeout_seconds must be positive")

    return RelayConfig(
        bind=str(relay.get("bind") or "127.0.0.1"),
        port=port,
        path=str(relay.get("path") or "/hook"),
        secret=str(secret or ""),
        max_skew=max_skew,
        timeout=timeout,
        channels=tuple(channels),
    )


def config_from_env() -> RelayConfig:
    """Backwards-compatible env-only mode (Telegram/Discord)."""
    channels: list[Channel] = []
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "")
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "")
    if token and chat_id:
        channels.append(build_channel("telegram", {
            "type": "telegram",
            "bot_token": token,
            "chat_id": chat_id,
            "api_base": os.environ.get("TELEGRAM_API_BASE", "https://api.telegram.org"),
        }))
    elif token or chat_id:
        raise ConfigError("TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID must both be set")

    discord_url = os.environ.get("DISCORD_WEBHOOK_URL", "")
    if discord_url:
        channels.append(build_channel("discord", {
            "type": "discord", "url": discord_url,
        }))

    return RelayConfig(
        secret=os.environ.get("RELAY_HMAC_SECRET", ""),
        channels=tuple(channels),
    )


def find_config(explicit: str | None) -> Path | None:
    if explicit:
        return Path(explicit)
    env_path = os.environ.get("NOTIFY_CONFIG", "")
    if env_path:
        return Path(env_path)
    for candidate in (Path("notify.toml"), Path("configs/notify.toml")):
        if candidate.is_file():
            return candidate
    return None


# ---------------------------------------------------------------------------
# Delivery


class DeliveryLog:
    """Remember delivered (channel, event) pairs so queue retries don't re-spam."""

    def __init__(self, ttl: int = DEDUP_TTL_SECONDS,
                 max_entries: int = DEDUP_MAX_ENTRIES) -> None:
        self._ttl = ttl
        self._max = max_entries
        self._seen: dict[str, float] = {}

    def contains(self, key: str) -> bool:
        expiry = self._seen.get(key)
        if expiry is None:
            return False
        if expiry < time.time():
            self._seen.pop(key, None)
            return False
        return True

    def add(self, key: str) -> None:
        if len(self._seen) >= self._max:
            now = time.time()
            self._seen = {k: v for k, v in self._seen.items() if v >= now}
            if len(self._seen) >= self._max:
                self._seen.clear()
        self._seen[key] = time.time() + self._ttl


@dataclass(frozen=True)
class DeliveryResult:
    channel: str
    status: str  # ok | skipped | filtered | error | timeout
    error: str = ""


_EXECUTOR: ThreadPoolExecutor | None = None


def _get_executor() -> ThreadPoolExecutor:
    global _EXECUTOR
    if _EXECUTOR is None:
        _EXECUTOR = ThreadPoolExecutor(max_workers=16, thread_name_prefix="notify")
    return _EXECUTOR


def _send_one(channel: Channel, event: Event, key: str,
              dedup: DeliveryLog) -> tuple[str, str]:
    try:
        channel.send(event)
        dedup.add(key)
        return "ok", ""
    except Exception as exc:  # noqa: BLE001 - reported per channel
        return "error", f"{type(exc).__name__}: {exc}"


def deliver_event(channels: tuple[Channel, ...] | list[Channel], event: Event,
                  dedup: DeliveryLog | None = None,
                  timeout: float = 4.0) -> list[DeliveryResult]:
    dedup = dedup or DeliveryLog()
    results: list[DeliveryResult] = []
    pending: dict[Any, Channel] = {}

    for channel in channels:
        if event.kind() not in channel.events:
            results.append(DeliveryResult(channel.name, "filtered"))
            continue
        if event.kind() == "state_transition" and tier_rank(event.tier) < tier_rank(channel.min_tier):
            results.append(DeliveryResult(channel.name, "filtered"))
            continue
        key = f"{channel.name}|{event.dedup_key()}"
        if dedup.contains(key):
            results.append(DeliveryResult(channel.name, "skipped"))
            continue
        future = _get_executor().submit(_send_one, channel, event, key, dedup)
        pending[future] = channel

    if pending:
        done, not_done = futures_wait(list(pending), timeout=timeout)
        for future in done:
            status, error = future.result()
            results.append(DeliveryResult(pending[future].name, status, error))
        for future in not_done:
            results.append(DeliveryResult(
                pending[future].name, "timeout", "still running after timeout"))

    return results


def failed(results: list[DeliveryResult]) -> list[DeliveryResult]:
    return [r for r in results if r.status in {"error", "timeout"}]


# ---------------------------------------------------------------------------
# Ingress


def check_signature(secret: str, raw: bytes, timestamp: str, header: str,
                    max_skew: int) -> str | None:
    if not timestamp or not header:
        return "missing signature headers"
    try:
        sent = int(timestamp)
    except ValueError:
        return "invalid timestamp"
    if abs(time.time() - sent) > max_skew:
        return "stale timestamp"
    expected = hmac.new(secret.encode("utf-8"),
                        timestamp.encode("utf-8") + b"." + raw,
                        hashlib.sha256).hexdigest()
    received = header.removeprefix("sha256=")
    if not hmac.compare_digest(expected, received):
        return "signature mismatch"
    return None


class RelayHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = f"MirageGateNotifyRelay/{VERSION}"

    channels: tuple[Channel, ...] = ()
    secret: str = ""
    hook_path: str = "/hook"
    max_skew: int = MAX_SKEW_SECONDS
    timeout: float = 4.0
    dedup: DeliveryLog = DeliveryLog()
    verbose: bool = False

    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
        log(f"{self.address_string()} {fmt % args}")

    def _respond(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path.split("?", 1)[0] in ("/healthz", "/"):
            self._respond(200, {"ok": True, "channels": len(self.channels)})
        else:
            self._respond(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path.split("?", 1)[0] != self.hook_path:
            self._respond(404, {"error": "not found"})
            return

        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._respond(400, {"error": "invalid content-length"})
            return
        if length <= 0 or length > MAX_BODY:
            self._respond(413 if length > MAX_BODY else 400,
                          {"error": "missing or oversized body"})
            return

        raw = self.rfile.read(length)

        if self.secret:
            error = check_signature(
                self.secret, raw,
                self.headers.get("X-MirageGate-Timestamp", ""),
                self.headers.get("X-MirageGate-Signature-256", ""),
                self.max_skew,
            )
            if error:
                self._respond(401, {"error": error})
                return

        try:
            event = Event.parse(json.loads(raw))
        except (ValueError, UnicodeDecodeError) as exc:
            self._respond(400, {"error": f"invalid payload: {exc}"})
            return

        if self.verbose:
            log(f"[verbose] received event={event.event} ip={event.ip or '-'} "
                f"host={event.host or '-'} tier={event.transition()} uri={event.uri or '-'}")

        results = deliver_event(self.channels, event, self.dedup, self.timeout)
        errors = failed(results)
        payload = {
            "ok": not errors,
            "channels": {r.channel: r.status for r in results},
        }
        if errors:
            payload["errors"] = [f"{r.channel}: {r.error}" for r in errors]
            log("delivery failed: " + "; ".join(payload["errors"]))
            self._respond(502, payload)
            return
        if self.verbose:
            summary = ", ".join(f"{r.channel}={r.status}" for r in results)
            log(f"[verbose] delivered: {summary or 'no-op'}")
        self._respond(200, payload)


# ---------------------------------------------------------------------------
# CLI


SAMPLE_EVENT = {
    "event": "miragegate.state_transition",
    "ip": "203.0.113.7",
    "host": "decoy.example.com",
    "tier": "T4",
    "previous_tier": "T3",
    "session_id": "sample-session",
    "uri": "/api/v2/debug/tokens/validate?probe=1",
    "signals": "canary,cadence,tooling,trap_probe",
    "score": 9,
    "confidence": 91,
    "confidence_band": "high",
    "request_confidence": 78,
    "rotation_hint": True,
}


def print_channels(config: RelayConfig) -> None:
    if not config.channels:
        print("no channels configured")
        return
    width = max(len(channel.name) for channel in config.channels)
    for channel in config.channels:
        print(f"{channel.name:<{width}}  {channel.kind:<10}  min_tier={channel.min_tier}")
    print(f"\n{len(config.channels)} channel(s) valid. "
          f"listen={config.bind}:{config.port}{config.path} "
          f"hmac={'on' if config.secret else 'off'}")


def run_self_test(config: RelayConfig) -> int:
    event = Event.parse(SAMPLE_EVENT)
    print(f"sending sample {event.tier} event to {len(config.channels)} channel(s)...")
    results = deliver_event(config.channels, event, DeliveryLog(), max(config.timeout, 8.0))
    for result in results:
        detail = f" ({result.error})" if result.error else ""
        print(f"  {result.channel:<20} {result.status}{detail}")
    bad = failed(results)
    if bad:
        print(f"\n{len(bad)} channel(s) failed", file=sys.stderr)
        return 1
    print("\nall channels accepted the sample event")
    return 0


def build_server(config: RelayConfig, verbose: bool = False) -> ThreadingHTTPServer:
    RelayHandler.channels = config.channels
    RelayHandler.secret = config.secret
    RelayHandler.hook_path = config.path
    RelayHandler.max_skew = config.max_skew
    RelayHandler.timeout = config.timeout
    RelayHandler.dedup = DeliveryLog()
    RelayHandler.verbose = verbose
    server = ThreadingHTTPServer((config.bind, config.port), RelayHandler)
    server.daemon_threads = True
    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fan MirageGate webhooks out to chat channels.")
    parser.add_argument("--config", help="TOML or JSON config (default: "
                        "NOTIFY_CONFIG, ./notify.toml, ./configs/notify.toml)")
    parser.add_argument("--bind", help="override [relay].bind")
    parser.add_argument("--port", type=int, help="override [relay].port")
    parser.add_argument("--path", help="override [relay].path")
    parser.add_argument("--check", action="store_true",
                        help="validate config and list channels, then exit")
    parser.add_argument("--test", action="store_true",
                        help="send one sample event to every channel, then exit")
    parser.add_argument("--verbose", action="store_true",
                        help="enable verbose event/delivery logs (also via MIRAGE_VERBOSE=true)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    args = parser.parse_args(argv)
    verbose = bool(args.verbose or env_bool("MIRAGE_VERBOSE"))

    config_path = find_config(args.config)
    try:
        config = load_config(config_path) if config_path else config_from_env()
    except ConfigError as exc:
        log(f"config error: {exc}")
        return 2

    if args.bind:
        config.bind = args.bind
    if args.port:
        config.port = args.port
    if args.path:
        config.path = args.path

    if config_path:
        log(f"loaded {config_path}")

    if args.check:
        print_channels(config)
        return 0 if config.channels else 2

    if not config.channels:
        log("no channels configured: use --config (see configs/notify.example.toml) "
            "or TELEGRAM_*/DISCORD_WEBHOOK_URL")
        return 2

    if args.test:
        return run_self_test(config)

    try:
        server = build_server(config, verbose=verbose)
    except OSError as exc:
        log(f"cannot listen on {config.bind}:{config.port}: {exc}")
        return 1

    log(f"listening on {config.bind}:{config.port}{config.path} -> "
        + ", ".join(f"{c.name}({c.kind},>={c.min_tier})" for c in config.channels)
        + (" [hmac on]" if config.secret else " [hmac off]")
        + (" [verbose]" if verbose else ""))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log("shutting down")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
