<div align="center">

<img src="docs/assets/miragegate-icon.jpg" alt="MirageGate" width="128" />

# MirageGate

## Project Attribution

**Macau Cyber Security and Capture The Flag Association** (澳門網絡安全暨奪旗競賽協會)

[GitHub](https://github.com/mocsctf/) · [Association website](https://mocscctf.com)

---

**Low-cost, self-maintaining deception perimeter for catching automated recon & AI agents early**

[![License](https://img.shields.io/badge/license-Apache--2.0-2dd4bf.svg)](LICENSE)
[![Stack](https://img.shields.io/badge/stack-OpenResty%20%C2%B7%20Valkey%20%C2%B7%20Go%20%C2%B7%20Vector-3b82f6.svg)](docs/ARCHITECTURE.md)
[![Live LLM](https://img.shields.io/badge/live%20LLM-none%20%28deterministic%29-0f172a.svg)](docs/DECISIONS.md)
[![Footprint](https://img.shields.io/badge/footprint-~136%20MiB%20RSS-6366f1.svg)](docs/TESTING.md)
[![Live Report](https://img.shields.io/badge/live%20report-ARTeX%20%C3%97%20MirageGate-fb7185.svg)](https://920wy0u20wnch11d.github.io/MirageGate/)

**English** | [繁體中文](README.zh-TW.md) | [简体中文](README.zh-CN.md)

</div>

> **What MirageGate does:** MirageGate sits in front of a decoy hostname or staging subpath to detect automated scanners and autonomous AI reconnaissance agents *before* exploitation. It routes suspicious probes into deterministic, pre-baked shadow worlds that **slow attacks down and burn adversary compute/token budgets**, then exports high-confidence IoCs to your IM, SIEM, and WAF—with **zero live LLM**, minimal VPS overhead, and strict human safety.

---

## Core Objectives

### 1. Asymmetric Cost Imposition Against Automated Recon & AI Agents
- **Low-cost by design**: runs comfortably on a 1–2 GB VPS (~135–270 MiB steady-state RAM) with zero GPU and **no live LLM inference** in the request path.
- **Burn adversaries & slow attacks down**: locks automated scanners and agentic recon into coherent, pre-baked staging worlds that waste their reasoning turns and API/token budgets through progressive non-blocking friction (`T1` jitter → `T2` byte-identical dead ends → `T3` chunked tarpit + chained staging API → `T4` silent drop).

### 2. Zero-Fingerprint, High-Realism Deception
- **Concealed & believable**: `HOST_GUARD=enforce` hides the decoy from vhost scans with a bare `ok`, removes `Server` headers and nginx/product markers, supports operator-owned `WORLD_DOMAIN` / `WORLD_ORGANIZATION`, built-in persona themes (`WORLD_THEME`), optional per-seed route leaf randomization, and offline AI world design via OpenUI (`make openui-prompt`).
- **Human-safe & self-maintaining**: passive defence only (visible exit links, expired synthetic credentials, no exploit payloads or prompt injection), bounded Valkey (`allkeys-lru`), automatic 24h IoC expiration, bounded SQLite pruning, and fail-open telemetry.

### 3. High-Confidence Threat Intelligence & Automated Enforcement
- **Detect AI attacks in the reconnaissance phase**: separates real threats from background internet noise using multi-signal canary scoring, monotonic actor tiers, evidence-based confidence bands, and behavioral attribution (`agent_like` vs. `scanner_like`).
- **Hands-off alerting & enforcement**: exports sanitized IoCs via Bearer Pull API, EDL, STIX 2.1, OCSF (`Vector` → SIEM), HMAC-signed multi-channel IM/SOC alerts (`notify-relay`), change-only downstream WAF/firewall sync (`waf-sync` → Cloudflare, CrowdSec, `nftables`, Nginx), and host health monitoring (`health_watch`).

---

## Live Case Study: Catching & Drowning an AI Pentest Agent

Interactive 95-event incident reconstruction of an autonomous penetration-testing agent (**ARTeX task #17**) attacking a live MirageGate decoy — **[Open Live Interactive Report ↗](https://920wy0u20wnch11d.github.io/MirageGate/)** ([中文报告 ↗](https://920wy0u20wnch11d.github.io/MirageGate/index.zh-CN.html)).

<p align="center">
  <a href="https://920wy0u20wnch11d.github.io/MirageGate/">
    <img src="docs/assets/report-overview.png" alt="MirageGate × ARTeX Capture Report Preview" width="820" />
  </a>
</p>

| Metric | Observed Result |
| :--- | :--- |
| **Time to first tier (`T1`)** | Request #1 (very first observed probe) |
| **Capture speed (`T1 → T4`)** | **6 s** from first debug `GET` — jumped to `T4` in **1 single write request** (`POST`, score 8 / 5 independent signals) |
| **Post-capture containment** | **75 / 81 requests silently dropped (`92.6%`)** — zero block pages, ~1.3 MB saved |
| **Adversary cost & stand-down** | **29 m 27 s** decoy dwell burned, **4 h 00 m 59 s** stand-down (agent blamed "Cloudflare 502, upstream down"), **0 findings** |

---

## At a glance

| Component | Details |
| :--- | :--- |
| Live stack | `edge` (OpenResty/Lua), `valkey`, `ioc-engine` (Go), `vector` (+ optional `notify-relay` & `waf-sync`) |
| Ingress | `:8080` HTTP, `:8443` TLS + HTTP/2; IPv4 / IPv6 |
| Management | Loopback Pull API on `127.0.0.1:9090` (Bearer token), Prometheus `/metrics`, `make status` / `make unban` |
| Footprint | 135.9 MiB total RSS in the reference run (608 MiB combined hard cap with relay + WAF sync) |
| Shadow worlds | 4 deterministic seeds by default (`worlds/seed_XX`, JSON-schema validated, SHA-256 manifest, OpenUI templates) |
| Tier ladder | `T0` observe · `T1` lock + jitter · `T2` dead ends · `T3` tarpit + chained API · `T4` drop on active exploit/pivot |
| Detection & feeds | Multi-signal scoring, IP/prefix floor, confidence bands, `agent_like`/`scanner_like`, EDL, STIX 2.1, OCSF, HMAC webhooks |

---

## Quickstart

Requirements: Docker Engine 24+ / Compose v2, Python 3.10+ for host-side tools/tests, OpenSSL, free ports `8080`/`8443`/`9090`.

```sh
make setup          # init + bake + up; prints the decoy URL and DNS step
make info           # URLs, dry-run state, fingerprint warnings
```

`make setup` resets containers and volumes. For day-2 changes use `make init && make recreate` (preserves strong secrets and data volumes), `make status` / `make unban IP=<ip>` for live triage, and `make down` to stop without deleting data (`make down-v` deletes volumes).

Point a DNS record at the DMZ host and verify:

```sh
curl -k https://<decoy-host>/robots.txt     # decoy branches
curl -k https://<decoy-host>/sitemap.xml    # zero decoy routes
```

> **Start in dry-run.** Set `MIRAGE_DRY_RUN=false` only after routing, real client IP forwarding, and your allowlist are verified. MirageGate is not an inline proxy: give it a dedicated decoy hostname (or a production subpath via `base_path`) and keep production behind its own boundary.

---

## How it works

```text
untrusted traffic ──▶ edge (host guard, scoring, locked shadow world, tarpit/drop)
                        │  Valkey stream (best-effort, bounded, fail-open)
                        ▼
                      ioc-engine (SQLite, Pull API, EDL/STIX, OCSF, HMAC webhooks)
                        ├──▶ Vector        ──▶ SIEM (Splunk / Elastic / Sentinel / Chronicle / OTLP)
                        ├──▶ notify-relay  ──▶ IM & SOC (Telegram / Slack / Discord / Teams / PagerDuty / ...)
                        └──▶ waf-sync      ──▶ WAF & Firewall (Cloudflare / CrowdSec / nftables / Nginx)
```

`T0` observes; `T1` requires ≥ 2 independent signals, locks one world and adds jitter; `T2` returns byte-identical dead ends; `T3` tarpits and exposes a chained staging API; `T4` silently drops active exploitation or credential attempts. Signals, transition rules, and the response matrix are documented in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md); policy rationale in [docs/DECISIONS.md](docs/DECISIONS.md).

Worlds are strictly synthetic: credentials are always expired/invalid, and hostnames stay inside a zone you control (default RFC 2606 `.internal.invalid`; set `WORLD_DOMAIN` / `WORLD_ORGANIZATION` / `WORLD_THEME` in `.env` or `configs/world.json`, or design custom OpenUI decoy templates offline with `make openui-prompt`). Optional `WORLD_ROUTE_RANDOMIZATION=true` varies debug/deploy leaf paths per seed while keeping scoring prefixes stable — see [docs/ROUTE_RANDOMIZATION.md](docs/ROUTE_RANDOMIZATION.md).

---

## Configuration

- **`.env`** — bind addresses, ports, TLS hostname, generated secrets (preserved across `make init`/`make render`; rotated only via `make rotate-secrets`), `MIRAGE_DRY_RUN`, deployment mode (`DEPLOY_MODE`/`BASE_PATH`/`EXIT_URL`), host guard (`HOST_GUARD`/`ALLOWED_HOSTS`), allowlist/trusted-proxy CIDRs, IoC/session retention (`MIRAGE_IOC_TTL_HOURS`/`MIRAGE_SESSION_TTL_SECONDS`/`MIRAGE_EDL_MAX_ENTRIES`/`MIRAGE_IP_COOLDOWN_MINUTES`), world zone/brand/theme/route randomization (`WORLD_*`), and optional SIEM/relay/WAF credentials; see [.env.example](.env.example).
- **`configs/miragegate.yaml`** — tier thresholds, T4 policy, tarpit timings, allowlists, proxy trust, webhook targets, feed limits.
- **`configs/world.json`** — per-checkout world zone, branding, theme, and `route_randomization` override for the offline baker.
- **`configs/vector.yaml`** — OCSF SIEM sink(s) with disk buffering.
- **`configs/notify.toml`** *(optional)* — multi-channel IM/SOC relay (`make notify-up`, supports `state_transition`, `waf_sync`, and `system_status` routing; see [configs/notify.example.toml](configs/notify.example.toml)).
- **`configs/waf-sync.toml`** *(optional)* — isolated change-only downstream WAF/firewall sync (`make waf-sync-up` or host systemd timer; see [configs/waf-sync.example.toml](configs/waf-sync.example.toml)).

Full deployment guide (dedicated host, production path prefix, behind Cloudflare/CDN, reverse proxy, health watchdog, troubleshooting): [docs/OPERATIONS.md](docs/OPERATIONS.md).

---

## Safety defaults

- `MIRAGE_DRY_RUN=true`: score and emit telemetry without tarpitting or dropping.
- `HOST_GUARD=enforce`: only `ALLOWED_HOSTS` receive the decoy. Other hosts receive bare `ok` and contribute rate-limited hunt observations without changing deception tiers.
- Webhook targets empty by default; Bearer token required; management API loopback-only (`127.0.0.1:9090`).
- Default allowlist contains only loopback/example ranges — add authorized scanners, never your reverse proxy IP.
- Non-root UIDs, read-only rootfs, `cap_drop: ALL`, `no-new-privileges`, segmented internal Docker networks, least-privilege Valkey ACLs.
- Zero server/platform fingerprint (no `Server` header, signature-free error pages, cookie-free crawler files, no synthetic tarpit markers).

---

## Tests

```sh
make test              # Go -race/vet, Python (149 tests), Lua syntax + unit, Vector, OpenResty
make e2e               # 30 container checks (T0–T4, feeds, webhooks, fail-open, fingerprints)
make e2e-base-path     # 18 checks for full-capability base_path mode
make verify-isolation  # 25 runtime boundary/ACL checks
make benchmark         # memory/latency ceilings
make loadtest          # sustained concurrency
```

Details and reference evidence: [docs/TESTING.md](docs/TESTING.md).
⚠️ `make e2e` / `make e2e-base-path` reset named volumes (back up first if you want to keep IoC history).

---

## Documentation

| Document | Contents |
| :--- | :--- |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | Deploy, proxy, `base_path`, config, API, webhooks, `notify-relay`, `waf-sync`, `health_watch`, SIEM, troubleshooting |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Topology, edge pipeline, tiers/signals, worlds, OpenUI templates, events, failure modes |
| [docs/DECISIONS.md](docs/DECISIONS.md) | Policy decisions and rationale |
| [docs/TESTING.md](docs/TESTING.md) | Test suites, coverage, reference benchmark/load evidence |
| [docs/ROUTE_RANDOMIZATION.md](docs/ROUTE_RANDOMIZATION.md) | Optional per-seed route leaf randomization and edge route map ([中文](docs/ROUTE_RANDOMIZATION.zh-CN.md) · [繁中](docs/ROUTE_RANDOMIZATION.zh-TW.md)) |
| [docs/HISTORY.md](docs/HISTORY.md) | Blueprint, pre-build critique, implementation review |
| [SECURITY.md](SECURITY.md) | Threat model, hardening, fingerprint hygiene, limitations |
| [CHANGELOG.md](CHANGELOG.md) | Release notes |
| [siem-rules/](siem-rules/README.md) | Sigma rules and correlation queries ([中文](siem-rules/README.zh-CN.md) · [繁中](siem-rules/README.zh-TW.md)) |

Every guide above except `CHANGELOG.md` has Simplified and Traditional Chinese editions: [README.zh-CN.md](README.zh-CN.md) · [README.zh-TW.md](README.zh-TW.md), `docs/*.zh-CN.md` / `docs/*.zh-TW.md`, and [SECURITY.zh-CN.md](SECURITY.zh-CN.md) / [SECURITY.zh-TW.md](SECURITY.zh-TW.md).

---

## Limitations

- Crawler allowlisting is User-Agent based and spoofable.
- The default TLS certificate is self-signed and the default world zone is `.internal.invalid` (both are fingerprints) — configure a real cert and set `TLS_HOSTNAME` / `WORLD_DOMAIN` for production (see [docs/OPERATIONS.md](docs/OPERATIONS.md)).
- Host egress isolation (`make firewall-apply`) requires root and must be re-applied after Docker restarts.
- IP-level attribution can merge NAT peers; tune thresholds/confidence before enabling automated blocking.
- The host guard is concealment, not authentication: DNS, certificate transparency, and differential responses can still reveal a listed hostname.
- MirageGate is a deception perimeter, not an inline WAF: it drops at its own edge at `T4` and exports feeds (or syncs via optional `waf-sync`) without proxying your production traffic.

---

## License

Apache License 2.0. See [LICENSE](LICENSE).
