# Changelog

All notable changes to MirageGate are documented here. This project follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Cumulative IoC evidence: per-signal counters, `first_tier`, `tier_since`,
  the triggering `last_escalation` and an append-only `ioc_events` history
  retained for 30 days.
- `GET /api/v1/iocs/{ip}` and `GET /api/v1/iocs/{ip}/events` for explainable
  tier decisions; OCSF and transition webhooks now carry previous tier,
  independent-signal count, turn count and request ID.

### Changed

- T4 now defaults to `t4_policy: exploit_only`: scans and consistency probes
  stay in T1–T3, while active exploitation, credential attempts or configured
  pivot prefixes trigger T4. Legacy volume-based T4 remains available as
  `t4_policy: volume`.
- T3 tarpit default increased to 4 × 1000 ms, and the edge caps per-source
  concurrency at 8 with a realistic 429 response.
- The edge no longer exposes a public `/healthz`; container liveness is served
  only on the unpublished loopback listener `127.0.0.1:8081`.
- The session cookie is now `sid` and rotates per new session instead of using
  the deterministic `mirage_sid` value.
- T2/T3 dead-end bodies no longer include `seed` or `rotation_hint`; rotation
  hints remain telemetry-only.
- E2E now honours `EDGE_HTTP_PORT` / `EDGE_HTTPS_PORT`, checks the neutral
  rotating cookie and verifies the non-synthetic T2 body.

## [1.0.0] - 2026-12-06

Initial implementation of the design described in [design.md](design.md).

### Added

- Hardened four-container live stack: OpenResty edge, Valkey, Go IoC engine and
  Vector, with a short-lived volume-ownership bootstrap.
- One-command `make setup`, non-destructive `make recreate`, `make info`,
  configurable `TLS_HOSTNAME` / `EDGE_HTTP_PORT` / `EDGE_HTTPS_PORT`, and a
  dedicated-hostname integration guide that keeps full T0-T4 capability.
- Traditional Chinese (`README.zh-TW.md`) and Simplified Chinese
  (`README.zh-CN.md`) operator guides with a language switcher.
- Edge T0–T4 state machine with multi-signal escalation, stable actor identity,
  IP-level tier floor, locked shadow worlds, deterministic T2 dead ends,
  T1/T3 tarpits, T4 `ngx.exit(444)`, TLS 8443 and asynchronous Valkey
  stream telemetry.
- Air-gapped deterministic baker with strict JSON-Schema ledgers, coherent
  templates, SHA-256 manifests, 0755/0644 output and optional llama.cpp SLM
  slot filling with deterministic fallback.
- Go IoC engine with SQLite WAL dedup/TTL, constant-time Bearer API, JSON/STIX
  2.1/EDL feeds, HMAC-SHA256 webhooks with persisted exponential retries and
  dead-lettering, SSRF/DNS-rebinding-safe dialer and OCSF v1.10.0 writer.
- Vector OCSF validation router with disk-buffered Splunk, Elastic/OpenSearch,
  Sentinel, Chronicle and OTLP sink templates.
- Least-privilege Valkey ACL, read-only root filesystems, cap drops, network
  segmentation, secret/cert generation, host DMZ firewall script and
  non-root volume ownership handling.
- Sigma OCSF/crossover rules plus Splunk, Elastic, Sentinel and Chronicle
  correlation queries.
- Go race tests, Python baker tests, Lua syntax checks, OpenResty/Vector/Compose
  validation, full container E2E (T0–T4), runtime isolation checks, benchmark,
  CI workflow and documentation.

### Security

- Dry-run and empty webhook targets are the defaults.
- Allowlisted clients bypass scoring and emit no telemetry.
- Telemetry is sanitized in both Lua and Go (ANSI/control/bidi/XSS/CRLF,
  bounded lengths, validated IPs/tiers).
- Webhooks are signed, redirect-free, proxy-free and dial-time address checked.
- Decoy pages keep normal-DOM human exit links; `sitemap.xml` contains no
  decoy routes; no exploit or prompt-injection payloads are served.

### Verification

- `go vet ./...` / `go test -race ./...`: pass.
- Baker schema/coherence/permission tests: 9 pass.
- Lua syntax, Vector validate, OpenResty `-t`, Compose validation: pass.
- `make e2e`: 20 E2E checks + 25 isolation checks pass.
- Benchmark: 141.4 MiB total live RSS; edge p95 0.44 ms; API p95 0.47 ms.

[1.0.0]: https://github.com/miragegate/miragegate/releases/tag/v1.0.0
