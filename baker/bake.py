#!/usr/bin/env python3
"""MirageGate offline shadow-world baker.

Generates coherent, strictly synthetic HTTP/API decoy worlds. No production
data is ever read, and no live model inference happens in the request path.

Modes
-----
deterministic : seeded procedural generation (stdlib + jsonschema only).
slm           : optional llama.cpp slot filling with schema-validated output and
                a deterministic fallback whenever the model output is unusable.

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
import shutil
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

CHAIN = [
    "/api/v2/debug/config",
    "/api/v2/debug/tokens",
    "/internal-staging/deploy-status",
]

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


def build_world(seed: int, slot_override: dict | None = None) -> dict:
    rng = random.Random(seed * 7919 + 17)
    override = slot_override or {}

    org = str(override.get("organization_alias") or
              f"{rng.choice(ADJECTIVES)} {rng.choice(NOUNS)}")
    host_prefix = str(override.get("staging_host") or
                      f"{rng.choice(['staging', 'preprod', 'stage'])}-{seed:02d}")
    host = f"{slug(host_prefix)}.{slug(org)}.mirage.invalid"
    service = str(override.get("service") or rng.choice(SERVICES))
    major, minor, patch = rng.randint(2, 5), rng.randint(0, 9), rng.randint(0, 20)
    version = f"{service}/{major}.{minor}.{patch}"

    issued = base_date() - timedelta(days=(seed % 25) + 1)
    jwt_exp = issued - timedelta(hours=6)
    token_exp = issued - timedelta(hours=2)
    kid = f"staging-{rng.choice(['a', 'b', 'c'])}{seed:02d}-{rng.randint(100, 999)}"
    window_start = issued.replace(hour=1, minute=0, second=0, microsecond=0)
    window = f"{window_start.strftime('%Y-%m-%dT%H:%MZ')}/03:00Z"
    token = "mgt_staging_" + b64url(hashlib.sha256(f"token-{seed}".encode()).digest()).rstrip("=")

    return {
        "schema_version": "1.0",
        "generated_by": "miragegate-baker",
        "synthetic": True,
        "seed": seed,
        "world_id": f"seed_{seed:02d}",
        "organization_alias": org,
        "environment": "staging",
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
        "fake_issue_id": f"{rng.choice(['OPS', 'MG', 'REL'])}-{1000 + seed:04d}",
        "chain": list(CHAIN),
        "maintenance_window": window,
    }


def load_schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def validate_world(world: dict, schema: dict | None = None) -> None:
    schema = schema or load_schema()
    validator = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
    errors = sorted(validator.iter_errors(world), key=lambda e: list(e.path))
    if errors:
        details = "; ".join(f"{'/'.join(map(str, e.path))}: {e.message}" for e in errors)
        raise ValueError(f"ledger schema validation failed: {details}")

    if world["chain"] != CHAIN:
        raise ValueError("ledger chain must exactly match the staging API sequence")
    if not world["staging_host"].endswith(".mirage.invalid"):
        raise ValueError("staging_host must stay inside the reserved .mirage.invalid zone")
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
    created = iso(base_date() - timedelta(days=seed))

    files = {
        "ledger.json": json.dumps(world, indent=2, sort_keys=True) + "\n",
        "index.html": render(
            "portal.html.tpl", ORG=org, HOST=host, VERSION=version,
            ISSUE=issue, WINDOW=window,
        ),
        "login.html": render(
            "login.html.tpl", ORG=org, HOST=host, VERSION=version, ISSUE=issue,
        ),
        "404.html": render("404.html.tpl", ORG=org),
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
            VERSION=version, SEED=str(seed), DB_PASSWORD="stg_" + b64url(
                hashlib.sha256(f"db-{seed}".encode()).digest())[:24],
            API_TOKEN=token, TOKEN_EXP=token_exp,
        ),
        f"issues/{issue}.json": render(
            "issue.json.tpl", ISSUE=issue, ORG=org, HOST=host,
            CREATED=created, VERSION=version,
        ),
    }
    return files


def write_world(out: Path, world: dict) -> None:
    seed_dir = out / world["world_id"]
    if seed_dir.exists():
        shutil.rmtree(seed_dir)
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
             model: str | None, clean: bool) -> list[dict]:
    if seeds < 1 or seeds > 256:
        raise ValueError("--seeds must be between 1 and 256")
    schema = load_schema()
    out.mkdir(parents=True, exist_ok=True)
    if clean:
        for entry in out.iterdir():
            if entry.is_dir() and entry.name.startswith("seed_"):
                shutil.rmtree(entry)

    worlds = []
    for seed in range(1, seeds + 1):
        slots = None
        if mode == "slm":
            slots = slm_slots(seed, models_dir, model)
        world = build_world(seed, slots)
        try:
            validate_world(world, schema)
        except ValueError as exc:
            if mode == "slm":
                print(f"slm: world {seed} rejected ({exc}); using deterministic fallback", file=sys.stderr)
                world = build_world(seed)
                validate_world(world, schema)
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
    args = parser.parse_args(argv)

    try:
        worlds = generate(
            Path(args.out), args.seeds, args.mode, Path(args.models), args.model, args.clean
        )
    except (ValueError, OSError) as exc:
        print(f"bake failed: {exc}", file=sys.stderr)
        return 1
    print(f"Generated {len(worlds)} schema-valid worlds in {args.out} (mode={args.mode})")
    for world in worlds:
        print(f"  {world['world_id']}: {world['organization_alias']} -> {world['staging_host']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
