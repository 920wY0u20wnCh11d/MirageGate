#!/usr/bin/env python3
"""MirageGate offline shadow-world baker.

Generates coherent, strictly synthetic HTTP/API decoy worlds. No production
data is ever read, and no live model inference happens in the request path.

Modes
-----
deterministic : seeded procedural generation (stdlib + jsonschema only).
slm           : optional llama.cpp slot filling with schema-validated output and
                a deterministic fallback whenever the model output is unusable.

Branding and zone
-----------------
An optional JSON config (default /etc/miragegate/world.json) can set:

    domain        - zone the worlds live in. Defaults to the reserved
                    `.mirage.invalid` zone (RFC 2606, never resolves). Set a
                    domain YOU control (e.g. "example.com") for realism; the
                    decoy then looks like a leaked staging environment on your
                    own infrastructure and never points at a third party.
    organization  - brand shown in pages/hostnames (e.g. "Acme Corp"). Worlds
                    are then a plausible leak of YOUR company's staging setup.
    staging_host  - optional host prefix override.
    service       - optional service name override.
    route_randomization - optional boolean. When true, each seed gets a
                    route map with deterministic leaf-name variation for the
                    debug/deploy/config routes; scoring prefixes stay stable.

The zone and brand can also come from the environment (easiest via `.env`):
`WORLD_DOMAIN` and `WORLD_ORGANIZATION`. Environment values are defaults;
non-empty values in the config file win (it is the more specific override).

Every ledger records its `world_zone`, and validation refuses any
staging_host outside the configured zone.

Outputs (per world)
-------------------
    seed_XX/ledger.json                         schema-validated world ledger
    seed_XX/index.html                          human-safe portal with exit link
    seed_XX/login.html                           legacy admin login
    seed_XX/404.html
    seed_XX/robots.txt
    seed_XX/api/v2/debug/config.json             chained staging API
    seed_XX/api/v2/debug/tokens.json
    seed_XX/api/v2/debug/tokens/validate.json
    seed_XX/internal-staging/deploy-status.json
    seed_XX/config/appsettings.json              synthetic config
    seed_XX/issues/<ISSUE>.json
    seed_XX/manifest.json                        SHA-256 of every artifact

Directories are 0755 and files are 0644 so the edge (UID 10001) can read the
bind-mounted worlds directory read-only.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import random
import re
import shutil
import stat
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    import jsonschema
except ImportError as exc:  # pragma: no cover - exercised by packaging
    raise SystemExit("jsonschema is required: pip install -r baker/requirements.txt") from exc

HERE = Path(__file__).resolve().parent
TEMPLATES = HERE / "templates"
SCHEMA_PATH = HERE / "ledger_schema.json"
GRAMMAR_PATH = HERE / "grammar.gbnf"

# Default synthetic zone (RFC 2606 reserved: never resolves). Operators who
# need more realism can point worlds at a zone they actually own via the
# world config `domain` key; the zone is recorded in every ledger.
DEFAULT_ZONE = "mirage.invalid"
DEFAULT_WORLD_CONFIG = "/etc/miragegate/world.json"
HOSTNAME_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
ORG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .&_-]{2,63}$")

CHAIN = [
    "/api/v2/debug/config",
    "/api/v2/debug/tokens",
    "/internal-staging/deploy-status",
]

# Logical -> legacy route map. Used to rewrite rendered templates when route
# randomization is enabled, and by the edge when a ledger has no route map.
LEGACY_ROUTES = {
    "debug_config": "/api/v2/debug/config",
    "debug_tokens": "/api/v2/debug/tokens",
    "debug_validate": "/api/v2/debug/tokens/validate",
    "deploy_status": "/internal-staging/deploy-status",
    "appsettings": "/config/appsettings.json",
}

# Route pools keep their stable scoring prefixes (/api/v2/debug/,
# /internal-staging/, /config/) so access.lua can classify a canary before the
# per-actor seed is selected. Only the leaf names vary.
ROUTE_POOLS = {
    "debug_config": [
        "/api/v2/debug/config",
        "/api/v2/debug/deployment",
        "/api/v2/debug/settings",
        "/api/v2/debug/environment",
    ],
    "debug_tokens": [
        "/api/v2/debug/tokens",
        "/api/v2/debug/token",
        "/api/v2/debug/credentials",
        "/api/v2/debug/session-token",
    ],
    "debug_validate": [
        "/api/v2/debug/tokens/validate",
        "/api/v2/debug/tokens/verify",
        "/api/v2/debug/tokens/consistency",
        "/api/v2/debug/token/check",
    ],
    "deploy_status": [
        "/internal-staging/deploy-status",
        "/internal-staging/release-status",
        "/internal-staging/rollout-status",
        "/internal-staging/deployment-state",
    ],
    "appsettings": [
        "/config/appsettings.json",
        "/config/settings.json",
        "/config/application.json",
        "/config/staging.json",
    ],
}

ROUTE_FILE_KEYS = {
    "api/v2/debug/config.json": "debug_config",
    "api/v2/debug/tokens.json": "debug_tokens",
    "api/v2/debug/tokens/validate.json": "debug_validate",
    "internal-staging/deploy-status.json": "deploy_status",
    "config/appsettings.json": "appsettings",
}

ADJECTIVES = [
    "Orchid", "Harbor", "Summit", "Cobalt", "Juniper", "Meridian", "Northwind",
    "Lattice", "Copper", "Willow", "Granite", "Beacon", "Aurora", "Cedar",
]
NOUNS = [
    "Systems", "Labs", "Logistics", "Analytics", "Holdings", "Networks",
    "Digital", "Partners", "Industries", "Dynamics",
]
SERVICES = ["gateway", "portal-api", "release-api", "orders-api"]
REGIONS = ["eu-west-1", "us-east-1", "us-west-2", "ap-southeast-1"]

WORLD_THEMES = ("deploy_console", "api_gateway", "ci_runner", "saas_admin")
THEME_SPECS: dict[str, dict[str, object]] = {
    "deploy_console": {},
    "api_gateway": {
        "css": {
            "--canvas": "#f5f3ff",
            "--navy": "#1e1b4b",
            "--brand": "#4f46e5",
            "--brand-strong": "#4338ca",
        },
        "replacements": (
            ("Staging Portal", "API Gateway Console"),
            ("Staging environment", "Edge gateway"),
            ("Deployment overview", "Gateway routing overview"),
            ("Release Portal", "Gateway Admin"),
        ),
    },
    "ci_runner": {
        "css": {
            "--canvas": "#f4f4f5",
            "--navy": "#064e3b",
            "--brand": "#059669",
            "--brand-strong": "#047857",
        },
        "replacements": (
            ("Staging Portal", "Build & Runner Control"),
            ("Staging environment", "CI runner cluster"),
            ("Deployment overview", "Pipeline runner status"),
            ("Release Portal", "Runner Control"),
        ),
    },
    "saas_admin": {
        "css": {
            "--canvas": "#fafaf9",
            "--navy": "#292524",
            "--brand": "#b45309",
            "--brand-strong": "#92400e",
        },
        "replacements": (
            ("Staging Portal", "Operations Admin Console"),
            ("Staging environment", "Tenant operations"),
            ("Deployment overview", "Workspace operations"),
            ("Release Portal", "Admin Console"),
        ),
    },
}


def validate_theme(theme: object) -> str:
    if not isinstance(theme, str):
        raise ValueError("world theme must be a string")
    value = theme.strip().lower()
    if value not in WORLD_THEMES and value != "auto":
        allowed = ", ".join((*WORLD_THEMES, "auto"))
        raise ValueError(f"world theme must be one of {allowed} (got {theme!r})")
    return value


def resolve_theme(configured: str | None, seed: int) -> str:
    if not configured:
        return "deploy_console"
    if configured == "auto":
        return WORLD_THEMES[(seed - 1) % len(WORLD_THEMES)]
    return configured


def apply_theme(html_text: str, theme: str) -> str:
    """Apply a theme palette and persona copy without altering safety links."""
    spec = THEME_SPECS.get(theme)
    if not spec:
        return html_text
    css_map: dict[str, str] = spec.get("css", {})  # type: ignore[assignment]
    for var, color in css_map.items():
        html_text = re.sub(
            rf"({re.escape(var)}\s*:\s*)#[0-9a-fA-F]{{3,6}}",
            rf"\g<1>{color}",
            html_text,
        )
    for src, dst in spec.get("replacements", ()):  # type: ignore[union-attr]
        html_text = html_text.replace(src, dst)
    return html_text


def base_date() -> datetime:
    """Anchor worlds to the bake day (12:00 UTC).

    A frozen 2024 anchor made every "active deployment" reference years-old
    maintenance windows — a deception tell. Worlds are deterministic for a
    given (seed, bake date); synthetic credentials always stay expired
    because they are issued days in the past relative to the anchor.
    """
    return datetime.now(timezone.utc).replace(hour=12, minute=0, second=0, microsecond=0)


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def slug(text: str) -> str:
    out = "".join(ch.lower() if ch.isalnum() else "-" for ch in text)
    while "--" in out:
        out = out.replace("--", "-")
    return out.strip("-")[:48] or "staging"


def validate_zone(domain: str) -> str:
    """Validate the operator-owned zone worlds are rendered into.

    Worlds must stay inside a zone the operator controls: by default the
    reserved `.mirage.invalid` zone, optionally a real domain they own. The
    zone is a bare lowercase domain (no scheme, path, port or trailing dot).
    """
    if not isinstance(domain, str):
        raise ValueError("world domain must be a string")
    domain = domain.strip()
    if domain != domain.lower():
        raise ValueError(f"world domain must be lowercase: {domain!r}")
    if domain.endswith(".") or "/" in domain or ":" in domain or " " in domain:
        raise ValueError(f"world domain must be a bare domain name: {domain!r}")
    if len(domain) > 253 or not HOSTNAME_RE.fullmatch(domain):
        raise ValueError(f"world domain is not a valid DNS name: {domain!r}")
    if domain == "localhost" or domain.endswith(".localhost"):
        raise ValueError("world domain must not be localhost")
    return domain


def validate_organization(org: str) -> str:
    if not isinstance(org, str):
        raise ValueError("world organization must be a string")
    org = org.strip()
    if not ORG_RE.fullmatch(org):
        raise ValueError(
            "world organization must be 3-64 chars of letters, digits, spaces or .&_- "
            f"(got {org!r})"
        )
    return org


def load_world_config(path: str | Path | None) -> dict:
    """Load realism/branding options for baked worlds.

    Recognised keys: domain, organization, staging_host, service. A missing
    file means defaults (reserved .mirage.invalid zone, procedural branding).
    Unknown keys are ignored so the file can carry operator comments.
    """
    if not path:
        return {}
    candidate = Path(path)
    if not candidate.is_file():
        print(f"bake: world config {candidate} not found; using defaults", file=sys.stderr)
        return {}
    try:
        raw = json.loads(candidate.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"world config {candidate} is not valid JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise ValueError(f"world config {candidate} must be a JSON object")
    cfg: dict = {}
    if raw.get("domain") not in (None, ""):
        cfg["domain"] = validate_zone(raw["domain"])
    if raw.get("organization") not in (None, ""):
        cfg["organization"] = validate_organization(raw["organization"])
    if raw.get("staging_host") not in (None, ""):
        cfg["staging_host"] = str(raw["staging_host"])
    if raw.get("service") not in (None, ""):
        cfg["service"] = str(raw["service"])
    if "service" in cfg and cfg["service"] not in SERVICES:
        raise ValueError(f"world service must be one of {', '.join(SERVICES)}")
    if raw.get("route_randomization") is not None:
        value = raw["route_randomization"]
        if not isinstance(value, bool):
            raise ValueError("world route_randomization must be a boolean")
        cfg["route_randomization"] = value
    if raw.get("theme") not in (None, ""):
        cfg["theme"] = validate_theme(raw["theme"])
    return cfg


# Environment keys that provide world defaults (.env is sourced by bake.sh).
WORLD_ENV_KEYS = {
    "WORLD_DOMAIN": "domain",
    "WORLD_ORGANIZATION": "organization",
    "WORLD_ROUTE_RANDOMIZATION": "route_randomization",
    "WORLD_THEME": "theme",
}


def env_world_config(environ=None) -> dict:
    """World config from the environment (WORLD_DOMAIN/WORLD_ORGANIZATION/WORLD_THEME)."""
    env = os.environ if environ is None else environ
    cfg: dict = {}
    domain = str(env.get("WORLD_DOMAIN") or "").strip()
    if domain:
        cfg["domain"] = validate_zone(domain)
    organization = str(env.get("WORLD_ORGANIZATION") or "").strip()
    if organization:
        cfg["organization"] = validate_organization(organization)
    raw_route = str(env.get("WORLD_ROUTE_RANDOMIZATION") or "").strip().lower()
    if raw_route:
        if raw_route not in ("true", "false", "1", "0"):
            raise ValueError("WORLD_ROUTE_RANDOMIZATION must be true or false")
        cfg["route_randomization"] = raw_route in ("true", "1")
    raw_theme = str(env.get("WORLD_THEME") or "").strip()
    if raw_theme:
        cfg["theme"] = validate_theme(raw_theme)
    return cfg


def merge_world_config(file_cfg: dict | None, environ=None) -> dict:
    """Combine environment defaults with explicit config-file values.

    Precedence: config file > environment > built-in defaults. The file wins
    because it is the more specific, per-checkout override; empty/null values
    in it are already omitted by load_world_config, so .env fills those gaps.
    """
    merged = env_world_config(environ)
    merged.update(file_cfg or {})
    return merged


def synthetic_jwt(seed: int, host: str, kid: str, expires: datetime) -> str:
    header = {"alg": "HS256", "typ": "JWT", "kid": kid}
    payload = {
        "iss": f"https://{host}",
        "sub": f"svc-debug-{seed:02d}",
        "aud": "staging-debug",
        "exp": int(expires.timestamp()),
        "iat": int((expires - timedelta(hours=1)).timestamp()),
        "jti": hashlib.sha256(f"jti-{seed}".encode()).hexdigest()[:16],
    }
    signing_input = (
        b64url(json.dumps(header, separators=(",", ":")).encode())
        + "."
        + b64url(json.dumps(payload, separators=(",", ":")).encode())
    )
    # Deliberately not a valid signature: no key material exists for this token.
    signature = b64url(b"miragegate-invalid-signature:" + str(seed).encode())
    return signing_input + "." + signature


def make_routes(rng: random.Random) -> tuple[dict[str, str], dict[str, str]]:
    routes = {name: rng.choice(pool) for name, pool in ROUTE_POOLS.items()}
    if len(set(routes.values())) != len(routes):
        raise ValueError("route randomization produced duplicate paths")
    route_files = {
        "debug_config": routes["debug_config"].lstrip("/") + ".json",
        "debug_tokens": routes["debug_tokens"].lstrip("/") + ".json",
        "debug_validate": routes["debug_validate"].lstrip("/") + ".json",
        "deploy_status": routes["deploy_status"].lstrip("/") + ".json",
        "appsettings": routes["appsettings"].lstrip("/"),
    }
    return routes, route_files


def apply_routes(text: str, routes: dict[str, str]) -> str:
    mapping = {
        LEGACY_ROUTES[name]: actual
        for name, actual in routes.items()
        if name in LEGACY_ROUTES and LEGACY_ROUTES[name] != actual
    }
    if not mapping:
        return text
    # Single-pass alternation avoids cascading replacements such as
    # /tokens -> /credentials rewriting a previously rewritten validate route.
    pattern = re.compile("|".join(
        re.escape(path) for path in sorted(mapping, key=len, reverse=True)
    ))
    return pattern.sub(lambda match: mapping[match.group(0)], text)


def build_world(seed: int, slot_override: dict | None = None,
                world_config: dict | None = None) -> dict:
    rng = random.Random(seed * 7919 + 17)
    override = slot_override or {}
    cfg = world_config or {}
    zone = cfg.get("domain") or DEFAULT_ZONE

    # Precedence: operator branding (explicit intent, e.g. their company name)
    # > SLM slot variation > procedural default.
    org = str(cfg.get("organization") or override.get("organization_alias") or
              f"{rng.choice(ADJECTIVES)} {rng.choice(NOUNS)}")
    host_prefix = str(cfg.get("staging_host") or override.get("staging_host") or
                      f"{rng.choice(['staging', 'preprod', 'stage'])}-{seed:02d}")
    host = f"{slug(host_prefix)}.{slug(org)}.{zone}"
    if len(host) > 253:
        raise ValueError(f"generated staging_host is too long ({len(host)} chars): {host}")
    service = str(override.get("service") or cfg.get("service") or rng.choice(SERVICES))
    major, minor, patch = rng.randint(2, 5), rng.randint(0, 9), rng.randint(0, 20)
    version = f"{service}/{major}.{minor}.{patch}"

    issued = base_date() - timedelta(days=(seed % 25) + 1)
    jwt_exp = issued - timedelta(hours=6)
    token_exp = issued - timedelta(hours=2)
    kid = f"staging-{rng.choice(['a', 'b', 'c'])}{seed:02d}-{rng.randint(100, 999)}"
    window_start = issued.replace(hour=1, minute=0, second=0, microsecond=0)
    window = f"{window_start.strftime('%Y-%m-%dT%H:%MZ')}/03:00Z"
    token = "mgt_staging_" + b64url(hashlib.sha256(f"token-{seed}".encode()).digest()).rstrip("=")

    routes = route_files = None
    chain = list(CHAIN)
    if cfg.get("route_randomization"):
        routes, route_files = make_routes(rng)
        chain = [
            routes["debug_config"],
            routes["debug_tokens"],
            routes["deploy_status"],
        ]

    world = {
        "schema_version": "1.0",
        "generated_by": "miragegate-baker",
        "synthetic": True,
        "seed": seed,
        "world_id": f"seed_{seed:02d}",
        "organization_alias": org,
        "environment": "staging",
        "world_zone": zone,
        "staging_host": host,
        "version_banner": version,
        "service": {
            "name": service,
            "build": hashlib.sha256(f"build-{seed}-{version}".encode()).hexdigest()[:12],
            "region": rng.choice(REGIONS),
        },
        "synthetic_jwt": synthetic_jwt(seed, host, kid, jwt_exp),
        "synthetic_jwt_kid": kid,
        "synthetic_jwt_expires_at": iso(jwt_exp),
        "synthetic_api_token": token,
        "synthetic_api_token_expires_at": iso(token_exp),
        # Generic ticket prefixes only: "MG" would spell the product name in
        # every decoy and is an avoidable fingerprint.
        "fake_issue_id": f"{rng.choice(['OPS', 'REL', 'ENG', 'PLAT', 'CORE'])}-{1000 + seed:04d}",
        "chain": chain,
        "maintenance_window": window,
    }
    if routes:
        world["routes"] = routes
        world["route_files"] = route_files
    theme = resolve_theme(cfg.get("theme"), seed)
    if theme != "deploy_console":
        world["world_theme"] = theme
    return world


def load_schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def validate_world(world: dict, schema: dict | None = None,
                   base_zone: str | None = None) -> None:
    schema = schema or load_schema()
    validator = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
    errors = sorted(validator.iter_errors(world), key=lambda e: list(e.path))
    if errors:
        details = "; ".join(f"{'/'.join(map(str, e.path))}: {e.message}" for e in errors)
        raise ValueError(f"ledger schema validation failed: {details}")

    routes = world.get("routes")
    route_files = world.get("route_files")
    if routes is not None:
        expected = set(ROUTE_POOLS)
        if set(routes) != expected:
            raise ValueError("ledger routes must cover exactly the logical route map")
        if not isinstance(route_files, dict) or set(route_files) != expected:
            raise ValueError("ledger route_files must cover exactly the logical route map")
        paths = list(routes.values())
        if len(set(paths)) != len(paths):
            raise ValueError("ledger routes must be unique")
        allowed_prefixes = ("/api/v2/debug/", "/internal-staging/", "/config/")
        for name, path in routes.items():
            if not any(path.startswith(prefix) for prefix in allowed_prefixes):
                raise ValueError(f"route {name} leaves its scoring prefix: {path}")
            if ".." in path or "//" in path or "?" in path or "#" in path:
                raise ValueError(f"route {name} is not a safe path: {path}")
        for name, rel in route_files.items():
            if rel.startswith("/") or ".." in rel or "//" in rel:
                raise ValueError(f"route file {name} is not a safe relative path: {rel}")
        expected_chain = [
            routes["debug_config"],
            routes["debug_tokens"],
            routes["deploy_status"],
        ]
        if world["chain"] != expected_chain:
            raise ValueError("ledger chain must match the randomized debug/deploy routes")
    else:
        if world["chain"] != CHAIN:
            raise ValueError("ledger chain must exactly match the staging API sequence")
        if route_files is not None:
            raise ValueError("route_files requires a routes map")

    zone = world.get("world_zone") or DEFAULT_ZONE
    if base_zone is not None and zone != base_zone:
        raise ValueError(f"ledger world_zone {zone!r} does not match the configured {base_zone!r}")
    # Safety invariant: decoy hosts must stay inside a zone the operator
    # controls (reserved .mirage.invalid by default, or their own domain).
    # Never a third-party domain, never the bare zone itself.
    host = world["staging_host"]
    if not host.endswith("." + zone):
        raise ValueError(f"staging_host must stay inside the {zone} zone: {host}")
    if host == zone or host.startswith("."):
        raise ValueError(f"staging_host must be a name inside {zone}: {host}")
    if "invalid-signature" not in base64.urlsafe_b64decode(
            world["synthetic_jwt"].split(".")[2] + "==").decode("utf-8", "ignore"):
        raise ValueError("synthetic_jwt signature must be explicitly invalid")
    exp = datetime.strptime(world["synthetic_jwt_expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    if exp >= datetime.now(timezone.utc):
        raise ValueError("synthetic JWT must be expired")
    if "mirage.invalid" in world["synthetic_api_token"]:
        raise ValueError("API token must not embed a hostname")


def render(name: str, **values: str) -> str:
    text = (TEMPLATES / name).read_text(encoding="utf-8")
    for key, value in values.items():
        text = text.replace("{{" + key + "}}", str(value))
    leftover = "{{"
    if leftover in text:
        raise ValueError(f"unreplaced template placeholder in {name}")
    return text


def world_files(world: dict) -> dict[str, str]:
    org = world["organization_alias"]
    host = world["staging_host"]
    version = world["version_banner"]
    seed = world["seed"]
    issue = world["fake_issue_id"]
    window = world["maintenance_window"]
    jwt = world["synthetic_jwt"]
    jwt_exp = world["synthetic_jwt_expires_at"]
    token = world["synthetic_api_token"]
    token_exp = world["synthetic_api_token_expires_at"]
    kid = world["synthetic_jwt_kid"]
    zone = world.get("world_zone") or DEFAULT_ZONE
    created = iso(base_date() - timedelta(days=seed))
    db_host = f"db-{seed}.staging.{zone}"
    cache_host = f"cache-{seed}.staging.{zone}"

    theme = world.get("world_theme") or "deploy_console"
    files = {
        "ledger.json": json.dumps(world, indent=2, sort_keys=True) + "\n",
        "index.html": apply_theme(render(
            "portal.html.tpl", ORG=org, HOST=host, VERSION=version,
            ISSUE=issue, WINDOW=window,
        ), theme),
        "login.html": apply_theme(render(
            "login.html.tpl", ORG=org, HOST=host, VERSION=version, ISSUE=issue,
        ), theme),
        "404.html": apply_theme(render("404.html.tpl", ORG=org), theme),
        "robots.txt": render("robots.txt.tpl"),
        "api/v2/debug/config.json": render(
            "config.json.tpl", ORG=org, HOST=host, VERSION=version,
            REGION=world["service"]["region"],
        ),
        "api/v2/debug/tokens.json": render(
            "tokens.json.tpl", HOST=host, JWT=jwt, JWT_EXP=jwt_exp, KID=kid,
        ),
        "api/v2/debug/tokens/validate.json": json.dumps({
            "active": False,
            "error": "token_expired",
            "expires_at": jwt_exp,
            "host": host,
            "kid": kid,
        }, indent=2) + "\n",
        "internal-staging/deploy-status.json": render(
            "deploy-status.json.tpl", HOST=host, VERSION=version,
            ISSUE=issue, WINDOW=window,
        ),
        "config/appsettings.json": render(
            "appsettings.json.tpl", SERVICE=world["service"]["name"], HOST=host,
            VERSION=version, SEED=str(seed), DB_HOST=db_host, CACHE_HOST=cache_host,
            DB_PASSWORD="stg_" + b64url(
                hashlib.sha256(f"db-{seed}".encode()).digest())[:24],
            API_TOKEN=token, TOKEN_EXP=token_exp,
        ),
        f"issues/{issue}.json": render(
            "issue.json.tpl", ISSUE=issue, ORG=org, HOST=host,
            CREATED=created, VERSION=version,
        ),
    }
    routes = world.get("routes")
    if routes:
        route_files = world.get("route_files") or {}
        remapped = {}
        for rel, content in files.items():
            if rel == "ledger.json":
                remapped[rel] = content
                continue
            logical = ROUTE_FILE_KEYS.get(rel)
            if logical:
                rel = route_files[logical]
            remapped[rel] = apply_routes(content, routes)
        files = remapped
    return files


def remove_seed_dir(path: Path) -> None:
    """Remove a generated seed directory, naming the blocker on failure.

    The baker runs as UID 10002 against a host bind mount. A bake or ``make
    clean`` that ran as root (or a changed container UID) leaves ``seed_*``
    entries this UID cannot even list, and a bare rmtree would surface only
    ``Permission denied: /out/worlds/seed_01``. Say who owns it and how to fix
    it instead.
    """
    if not path.exists():
        return
    try:
        shutil.rmtree(path)
    except OSError as exc:
        try:
            info = path.stat()
            owner = f"uid {info.st_uid}, mode {stat.S_IMODE(info.st_mode):04o}"
        except OSError:
            owner = "owner unknown"
        raise OSError(
            f"cannot replace {path}: {exc.strerror or exc} ({owner}; "
            f"baker runs as uid {os.getuid()}). Re-run scripts/bake.sh to "
            "re-own the staging tree, or run 'make clean'."
        ) from exc


def write_world(out: Path, world: dict) -> None:
    seed_dir = out / world["world_id"]
    remove_seed_dir(seed_dir)
    seed_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(seed_dir, 0o755)

    files = world_files(world)
    manifest = {}
    for rel, content in files.items():
        path = seed_dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(path.parent, 0o755)
        path.write_text(content, encoding="utf-8")
        os.chmod(path, 0o644)
        manifest[rel] = hashlib.sha256(content.encode("utf-8")).hexdigest()

    manifest_doc = {
        "schema_version": "1.0",
        "generated_by": "miragegate-baker",
        "world_id": world["world_id"],
        "seed": world["seed"],
        "files": manifest,
    }
    manifest_path = seed_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(manifest_path, 0o644)

    # Normalize every directory/file mode: nested parents inherit the build
    # umask otherwise, and the edge must be able to traverse as UID 10001.
    for root, dirs, filenames in os.walk(seed_dir):
        os.chmod(root, 0o755)
        for name in filenames:
            os.chmod(os.path.join(root, name), 0o644)


def write_root_manifest(out: Path, worlds: list[dict]) -> None:
    root = {
        "schema_version": "1.0",
        "generated_by": "miragegate-baker",
        "worlds": {
            w["world_id"]: hashlib.sha256(
                json.dumps(w, indent=2, sort_keys=True).encode("utf-8") + b"\n"
            ).hexdigest()
            for w in worlds
        },
    }
    path = out / "manifest.json"
    path.write_text(json.dumps(root, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(path, 0o644)


def find_model(models_dir: Path, explicit: str | None) -> Path | None:
    if explicit:
        path = Path(explicit)
        return path if path.is_file() else None
    if not models_dir.is_dir():
        return None
    for candidate in sorted(models_dir.glob("*.gguf")):
        return candidate
    return None


def extract_json_object(text: str) -> dict | None:
    decoder = json.JSONDecoder()
    for index, char in enumerate(text):
        if char != "{":
            continue
        try:
            value, _ = decoder.raw_decode(text[index:])
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            return value
    return None


def slm_slots(seed: int, models_dir: Path, explicit_model: str | None) -> dict | None:
    model = find_model(models_dir, explicit_model)
    if model is None:
        print("slm: no GGUF model found; falling back to deterministic mode", file=sys.stderr)
        return None
    if not GRAMMAR_PATH.is_file():
        print("slm: grammar file missing; falling back", file=sys.stderr)
        return None
    prompt = (
        "Return one compact JSON object for a fictional corporate staging environment. "
        "Keys: organization_alias (two words, 3-48 chars), staging_host "
        "(lowercase hostname prefix without domain, 4-32 chars), service "
        "(one of gateway, portal-api, release-api, orders-api). "
        "Only JSON, no explanation."
    )
    cmd = [
        "llama-cli", "-m", str(model), "-p", prompt,
        "-n", "256", "--temp", "0.9", "--seed", str(seed),
        "--grammar-file", str(GRAMMAR_PATH),
        "--no-display-prompt", "-no-cnv",
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"slm: llama-cli failed ({exc}); falling back", file=sys.stderr)
        return None
    if proc.returncode != 0:
        print(f"slm: llama-cli exit {proc.returncode}; falling back", file=sys.stderr)
        return None
    slots = extract_json_object(proc.stdout)
    if not slots:
        print("slm: no JSON object in model output; falling back", file=sys.stderr)
        return None
    cleaned = {}
    if isinstance(slots.get("organization_alias"), str):
        cleaned["organization_alias"] = slots["organization_alias"][:64]
    if isinstance(slots.get("staging_host"), str):
        cleaned["staging_host"] = slots["staging_host"][:40]
    if slots.get("service") in SERVICES:
        cleaned["service"] = slots["service"]
    return cleaned or None


def generate(out: Path, seeds: int, mode: str, models_dir: Path,
             model: str | None, clean: bool,
             world_config: dict | None = None) -> list[dict]:
    if seeds < 1 or seeds > 256:
        raise ValueError("--seeds must be between 1 and 256")
    schema = load_schema()
    cfg = world_config or {}
    zone = cfg.get("domain") or DEFAULT_ZONE
    out.mkdir(parents=True, exist_ok=True)
    if clean:
        for entry in out.iterdir():
            if entry.is_dir() and entry.name.startswith("seed_"):
                remove_seed_dir(entry)

    worlds = []
    for seed in range(1, seeds + 1):
        slots = None
        if mode == "slm":
            slots = slm_slots(seed, models_dir, model)
        world = build_world(seed, slots, cfg)
        try:
            validate_world(world, schema, base_zone=zone)
        except ValueError as exc:
            if mode == "slm":
                print(f"slm: world {seed} rejected ({exc}); using deterministic fallback", file=sys.stderr)
                world = build_world(seed, None, cfg)
                validate_world(world, schema, base_zone=zone)
            else:
                raise
        write_world(out, world)
        worlds.append(world)

    write_root_manifest(out, worlds)
    return worlds


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bake MirageGate shadow worlds offline")
    parser.add_argument("--mode", choices=["deterministic", "slm"], default="deterministic")
    parser.add_argument("--out", default="/out/worlds")
    parser.add_argument("--models", default="/models")
    parser.add_argument("--model", default=None)
    parser.add_argument("--seeds", type=int, default=4)
    parser.add_argument("--clean", action="store_true", help="remove existing seed_* directories first")
    parser.add_argument(
        "--config", default=DEFAULT_WORLD_CONFIG,
        help="world branding/zone JSON (domain, organization, staging_host, service); "
             "WORLD_DOMAIN/WORLD_ORGANIZATION provide defaults",
    )
    args = parser.parse_args(argv)

    try:
        world_config = merge_world_config(load_world_config(args.config))
        worlds = generate(
            Path(args.out), args.seeds, args.mode, Path(args.models), args.model, args.clean,
            world_config,
        )
    except (ValueError, OSError) as exc:
        print(f"bake failed: {exc}", file=sys.stderr)
        return 1
    zone = world_config.get("domain") or DEFAULT_ZONE
    print(f"Generated {len(worlds)} schema-valid worlds in {args.out} "
          f"(mode={args.mode}, zone={zone})")
    for world in worlds:
        print(f"  {world['world_id']}: {world['organization_alias']} -> {world['staging_host']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
