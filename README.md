# MirageGate

A self-hosted **deception perimeter**: suspicious recon is routed into
deterministic, pre-baked shadow worlds that burn an attacker's (or an
autonomous agent's) reasoning turns and API budget, then export sanitized IoCs
through EDL, STIX 2.1, OCSF and HMAC webhooks.

Apache-2.0 · Docker Compose · OpenResty + Valkey + Go + Vector · no live LLM.

- **Human-safe, passive defence** — visible exit links, no exploit payloads,
  no prompt-injection content, no counter-attack.
- **Deterministic economics** — worlds are baked offline; the live stack never
  calls a model and never mutates a locked world.
- **Honest defaults** — dry-run on, empty webhook targets, a minimal
  loopback/example allowlist, loopback-only management API.

**English** | [繁體中文](README.zh-TW.md) | [简体中文](README.zh-CN.md)

## At a glance

| | |
| :--- | :--- |
| Live containers | edge (OpenResty/Lua), Valkey, ioc-engine (Go), Vector (+ optional `notify-relay`) |
| Ingress | `:8080` HTTP, `:8443` TLS + HTTP/2; IPv4/IPv6 |
| Management | Pull API on `127.0.0.1:9090` (bearer token) |
| Footprint | 135.9 MiB total RSS in the reference run |
| Baked worlds | 4 by default (`worlds/seed_XX`, schema-validated, SHA-256 manifest) |
| Tiers | T1 jitter, T2 byte-identical dead ends, T3 tarpit + chained staging API, T4 drop on active exploit/pivot |
| Detection | multi-signal scoring, actor identity, IP tier floor, monotonic tiers, evidence-based confidence, client-class attribution |

## Quickstart

Requirements: Docker Engine 24+ / Compose v2, Python 3.10+ for host-side tests,
OpenSSL, free ports 8080/8443/9090.

```sh
make setup          # init + bake + up; prints the decoy URL and DNS step
make info           # URLs, dry-run state, fingerprint warnings
```

`make setup` resets containers and volumes. For day-2 changes use
`make init && make recreate` (keeps data volumes) and `make down` (keeps data;
`make down-v` deletes it).

Then point a DNS record at the DMZ host and verify:

```sh
curl -k https://<decoy-host>/robots.txt     # decoy branches
curl -k https://<decoy-host>/sitemap.xml    # zero decoy routes
```

**Start in dry-run.** Set `MIRAGE_DRY_RUN=false` only after routing, the real
client IP and the allowlist are verified. MirageGate is not an inline proxy:
give it a decoy hostname (or a production subpath via `base_path`) and keep
production behind its own boundary.

## How it works

```
untrusted traffic -> edge (scoring, locked world, tarpit/drop)
                     |  Valkey stream (best-effort, bounded, fail-open)
                     v
                     ioc-engine (SQLite, Pull API, EDL/STIX, webhooks, OCSF)
                     v
                     Vector (validated OCSF to your SIEM)
```

T0 observes; T1 requires ≥ 2 independent signals, locks one world and adds
jitter; T2 returns byte-identical dead ends; T3 tarpits and exposes a chained
staging API; T4 silently drops active exploitation/credential attempts.
Signals, transition conditions and the response matrix are in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md); policy rationale in
[docs/DECISIONS.md](docs/DECISIONS.md).

Worlds are strictly synthetic: credentials are invalid, hosts are confined to
a zone you control (default RFC 2606 `.mirage.invalid`; set `WORLD_DOMAIN` /
`WORLD_ORGANIZATION` in `.env` or override in `configs/world.json` for realism).

Optional `WORLD_ROUTE_RANDOMIZATION=true` varies the leaf names of debug/deploy
paths per seed while keeping the scoring prefixes stable; the edge resolves the
locked seed’s route map with legacy fallback. See
[docs/ROUTE_RANDOMIZATION.md](docs/ROUTE_RANDOMIZATION.md).

## Configuration

- `.env` — bind addresses, ports, TLS hostname, generated secrets, dry-run,
  deployment mode (`DEPLOY_MODE`/`BASE_PATH`/`EXIT_URL`), host guard
  (`HOST_GUARD`/`ALLOWED_HOSTS`), allowlist/trusted-proxy CIDRs, IoC/session
  retention (`MIRAGE_IOC_TTL_HOURS`/`MIRAGE_SESSION_TTL_SECONDS`/
  `MIRAGE_EDL_MAX_ENTRIES`/`MIRAGE_IP_COOLDOWN_MINUTES`), baked-world
  zone/brand (`WORLD_DOMAIN`/`WORLD_ORGANIZATION`) and optional per-seed route
  randomization (`WORLD_ROUTE_RANDOMIZATION`); see [.env.example](.env.example).
- `configs/miragegate.yaml` — tier thresholds, T4 policy, tarpit timings,
  allowlists, proxy trust, webhook targets, feed limits.
- `configs/world.json` — per-checkout world zone/branding override and optional
  `route_randomization` for the offline baker.
- `configs/vector.yaml` — SIEM sink(s); one disk-buffered sink per destination.
- `configs/notify.toml` (optional) — multi-channel chat/on-call relay
  (`scripts/notify_relay.py` or `compose.notify.yaml` via `make notify-up`;
  see [configs/notify.example.toml](configs/notify.example.toml)).

Full reference, deployment modes (dedicated host, production path prefix,
behind WAF/CDN), reverse proxy, world realism and troubleshooting:
[docs/OPERATIONS.md](docs/OPERATIONS.md).

## Safety defaults

- `MIRAGE_DRY_RUN=true`: score and emit telemetry, never tarpit or drop.
- `HOST_GUARD=enforce`: only `ALLOWED_HOSTS` receive the decoy; every other
  `Host` gets a bare `ok` (no cookie, world, scoring or telemetry).
- Webhook targets empty; API token required; management API loopback-only.
- The default allowlist contains only loopback/example ranges; add authorized
  scanners, never the proxy address.
- Non-root UIDs, read-only rootfs, `cap_drop: ALL`, no-new-privileges,
  segmented internal networks, loopback-only API.
- No server/platform fingerprint (no `Server` header, signature-free error
  pages, cookie-free crawler files, no synthetic tarpit markers).

## Tests

```sh
make test              # Go -race/vet, Python, Lua syntax + unit, Vector, OpenResty
make e2e               # 30 container checks (T0–T4, feeds, webhooks, fail-open, fingerprints)
make e2e-base-path     # 18 checks for full-capability base_path mode
make verify-isolation  # 25 runtime boundary/ACL checks
make benchmark         # memory/latency ceilings
make loadtest          # sustained concurrency
```

Details and reference numbers: [docs/TESTING.md](docs/TESTING.md).
⚠️ `make e2e`/`make e2e-base-path` reset named volumes (back up first if you
care about IoC history).

## Documentation

| Document | Contents |
| :--- | :--- |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | deploy, proxy, base_path, config, API, webhooks, SIEM, ops, troubleshooting |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | topology, edge pipeline, tiers/signals, worlds, events, failure modes |
| [docs/DECISIONS.md](docs/DECISIONS.md) | policy decisions and rationale |
| [docs/TESTING.md](docs/TESTING.md) | suites, what they prove, reference evidence |
| [docs/ROUTE_RANDOMIZATION.md](docs/ROUTE_RANDOMIZATION.md) | optional per-seed route leaf randomization and edge route map ([中文](docs/ROUTE_RANDOMIZATION.zh-CN.md) · [繁中](docs/ROUTE_RANDOMIZATION.zh-TW.md)) |
| [docs/HISTORY.md](docs/HISTORY.md) | blueprint, pre-build critique, implementation review |
| [SECURITY.md](SECURITY.md) | threat model, hardening, fingerprint hygiene, limitations |
| [CHANGELOG.md](CHANGELOG.md) | release notes |
| [siem-rules/](siem-rules/README.md) | Sigma rules and correlation queries ([中文](siem-rules/README.zh-CN.md) · [繁中](siem-rules/README.zh-TW.md)) |

Every guide above except `CHANGELOG.md` has a Simplified and Traditional Chinese edition:
[README.zh-CN.md](README.zh-CN.md) · [README.zh-TW.md](README.zh-TW.md), and
`docs/*.zh-CN.md` / `docs/*.zh-TW.md` (for example
[docs/OPERATIONS.zh-CN.md](docs/OPERATIONS.zh-CN.md),
[docs/OPERATIONS.zh-TW.md](docs/OPERATIONS.zh-TW.md),
[SECURITY.zh-CN.md](SECURITY.zh-CN.md), [SECURITY.zh-TW.md](SECURITY.zh-TW.md)).

## Limitations

- Crawler allowlisting is User-Agent based and spoofable.
- The default TLS certificate is self-signed and the default world zone is
  `.mirage.invalid`; both are fingerprints — set `TLS_HOSTNAME` and
  `WORLD_DOMAIN` (or `configs/world.json`; see
  [docs/OPERATIONS.md](docs/OPERATIONS.md)).
- Host egress isolation requires root and must be re-applied after Docker
  restarts.
- IP-level attribution can merge NAT peers; review before auto-blocking.
- The host guard is concealment, not authentication: a known hostname can
  still be sent. DNS, certificate transparency and differential responses can
  reveal a listed name.
- Not a WAF: it drops at its own edge at T4 and exports feeds, but does not
  modify your production defences.

## License

Apache License 2.0. See [LICENSE](LICENSE).