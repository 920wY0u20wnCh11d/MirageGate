#!/usr/bin/env python3
import argparse
import hashlib
import json
import os
import random
from pathlib import Path

CHAIN = ["/api/v2/debug/config", "/api/v2/debug/tokens", "/internal-staging/deploy-status"]


def synth_invalid_jwt(seed: int) -> str:
    header = f"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9{seed}"
    payload = f"eyJzdWIiOiJtaXJhZ2UiLCJleHAiOjEwMDAwMDAwMDB9{seed}"
    return f"{header}.{payload}.invalid-signature"


def build_world(seed: int) -> dict:
    random.seed(seed)
    return {
        "organization_alias": f"Orchid-{seed}",
        "seed": seed,
        "staging_host": f"staging-{seed}.mirage.invalid",
        "version_banner": f"gateway/{1 + seed % 3}.2.{seed}",
        "synthetic_jwt": synth_invalid_jwt(seed),
        "synthetic_api_token": f"tok_{seed:04d}_{random.randint(100000, 999999)}",
        "fake_issue_id": f"MG-{seed:04d}",
        "chain": CHAIN,
    }


def write_file(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    os.chmod(path, 0o644)


def ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o755)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["deterministic", "slm"], default="deterministic")
    parser.add_argument("--out", default="/out/worlds")
    parser.add_argument("--models", default="/models")
    parser.add_argument("--seeds", type=int, default=4)
    args = parser.parse_args()

    _ = json.loads(Path(__file__).with_name("ledger_schema.json").read_text(encoding="utf-8"))
    out = Path(args.out)
    ensure_dir(out)

    for seed in range(1, args.seeds + 1):
        world = build_world(seed)
        validate_world(world)
        seed_dir = out / f"seed_{seed:02d}"
        ensure_dir(seed_dir)

        ledger_path = seed_dir / "ledger.json"
        write_file(ledger_path, json.dumps(world, indent=2))

        write_file(
            seed_dir / "index.html",
            (
                "<html><body><h1>Staging Portal</h1>"
                "<p>Use /api/v2/debug/config then /api/v2/debug/tokens</p>"
                "<a href='/'>Return to Main Site</a></body></html>"
            ),
        )
        write_file(seed_dir / "config.json", json.dumps({"host": world["staging_host"], "version": world["version_banner"]}, indent=2))

        manifest = {}
        for file in sorted(seed_dir.glob("*")):
            if file.name == "manifest.json":
                continue
            digest = hashlib.sha256(file.read_bytes()).hexdigest()
            manifest[file.name] = digest
        write_file(seed_dir / "manifest.json", json.dumps({"seed": seed, "files": manifest}, indent=2))

    print(f"Generated {args.seeds} worlds in {out}")


def validate_world(world: dict) -> None:
    required = [
        "organization_alias",
        "seed",
        "staging_host",
        "version_banner",
        "synthetic_jwt",
        "synthetic_api_token",
        "fake_issue_id",
        "chain",
    ]
    for key in required:
        if key not in world:
            raise ValueError(f"missing field: {key}")
    if world["chain"] != CHAIN:
        raise ValueError("invalid chain sequence")
    if "invalid-signature" not in world["synthetic_jwt"]:
        raise ValueError("synthetic_jwt must be explicitly invalid")


if __name__ == "__main__":
    main()
