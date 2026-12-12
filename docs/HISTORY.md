# History & Archive

> English · [简体中文](HISTORY.zh-CN.md) · [繁體中文](HISTORY.zh-TW.md)

MirageGate was built from a written blueprint, reviewed before coding, and
later audited. Those documents are preserved here unchanged for auditability;
they are **historical**, not current documentation.

| Document | What it is |
| :--- | :--- |
| [archive/design-blueprint.md](archive/design-blueprint.md) | Original design + master build prompt (v2). Superseded by [ARCHITECTURE.md](ARCHITECTURE.md). |
| [archive/pre-build-critique.md](archive/pre-build-critique.md) | Pre-implementation review that identified blocking gaps. Every item was addressed; see [DECISIONS.md](DECISIONS.md). |
| [archive/review-2026-12-07.md](archive/review-2026-12-07.md) | Post-implementation code review: reproduced defects, fixes and verification. All findings were fixed; see the CHANGELOG. |

## Timeline

1. **Blueprint** — design and multi-container specification (`design-blueprint.md`).
2. **Critique** — implementation blockers and security gaps identified
   (`pre-build-critique.md`), resolved in the first implementation.
3. **v1.0.0** — four-container stack, baker, IoC engine, E2E/isolation suites.
4. **2026-12-07 review** — four reproduced defects (cookie validator, hydration
   race, config drift, unbounded fail-open) plus lifecycle/feed/ops gaps fixed.
5. **2026-12-07 additions** — full-capability production path prefix
   (`base_path`), operator-owned world zone/branding, deception-fingerprint
   audit, Lua unit tests, load test, docs consolidation.
6. **2026-12-08 additions** — evidence-based confidence (`heuristic_v1`),
   optional per-seed route leaf randomization with an edge route map, and
   explainable client-class attribution (`agent_like` / `scanner_like` /
   `unknown`) calibrated on recorded baseline runs.
7. **2026-12-09–10 hardening & ops** — edge host guard (`HOST_GUARD` /
   `ALLOWED_HOSTS`), headless anonymous image pulls (`make pull`) and
   low-memory sequential builds, Cloudflare and generic WAF/CDN real-IP and
   cache-bypass guidance, `.env`-driven deployment modes (`DEPLOY_MODE`,
   `BASE_PATH`, `EXIT_URL`), and automated multilingual docs-parity checks.
8. **2026-12-11–12 integrations & retention** — optional multi-channel
   notification relay (`scripts/notify_relay.py` + `compose.notify.yaml`) and
   `.env`-configurable IoC/EDL/session retention (`MIRAGE_IOC_TTL_HOURS`,
   `MIRAGE_SESSION_TTL_SECONDS`, `MIRAGE_EDL_MAX_ENTRIES`,
   `MIRAGE_IP_COOLDOWN_MINUTES`).

Per-change detail lives in the [CHANGELOG](../CHANGELOG.md); policy rationale
in [DECISIONS.md](DECISIONS.md).