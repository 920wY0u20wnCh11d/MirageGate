# MirageGate

MirageGate is a self-hosted HTTP/API deception perimeter that steers suspicious autonomous probing into pre-baked shadow worlds and exports IoCs to defender tooling.

## Quick start

```bash
make init
make bake
make up
```

If `docker compose` is unavailable, use the bundled fallback wrapper:

```bash
./scripts/init-secrets.sh
python3 baker/bake.py --mode=deterministic --out=worlds --seeds=4
./scripts/compose.sh -f compose.yaml up -d --build
```

Default mode is safe:
- `MIRAGE_DRY_RUN=true`
- no webhook targets

## Core behaviors

- T0: single weak signal, observe-only decoy
- T1: multi-signal escalation and seed-locking
- T2: consistent dead-end responses with rotation hint
- T3: tarpit + IOC activation + webhook transition
- T4: silent connection drop (`444`) unless dry-run

## API

- `GET /healthz`
- `GET /api/v1/iocs?min_tier=T3&since=<rfc3339>&active=true`
- `GET /api/v1/iocs?format=stix`
- `GET /api/v1/feeds/edl.txt`

Authorization for `/api/*` uses `Authorization: Bearer <IOC_API_BEARER_TOKEN>`.
