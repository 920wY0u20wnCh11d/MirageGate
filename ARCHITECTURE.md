# Architecture

Live stack:

- **edge** (OpenResty): scoring and deceptive content delivery
- **valkey**: session and event stream storage
- **ioc-engine** (Go): stream consumer, dedup/TTL store, API, webhooks, OCSF writer
- **vector**: OCSF router

Offline stack:

- **baker**: generates deterministic shadow worlds under `worlds/seed_XX`.

Network boundaries:

- `ingress_net`: only `edge`
- `edge_net` (`internal`): `edge <-> valkey`
- `ioc_net` (`internal`): `valkey <-> ioc-engine`
- `siem_egress`: `ioc-engine <-> vector`
