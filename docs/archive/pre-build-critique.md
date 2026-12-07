> **Archived historical document.** Kept unchanged for auditability; relative links and numbers may be stale.
> Current docs: [../ARCHITECTURE.md](../ARCHITECTURE.md), [../OPERATIONS.md](../OPERATIONS.md), [../DECISIONS.md](../DECISIONS.md), [../TESTING.md](../TESTING.md).

> **Implementation status (2026-12-06):** every blocking item, security gap
> and operability concern below has been resolved in the code and documented
> with exact policies in [docs/DECISIONS.md](../DECISIONS.md). Verification
> evidence is in [docs/VERIFICATION.md](../TESTING.md).

# Critique

The blueprint is ambitious and largely coherent, but it is not implementation-ready. The following issues should be resolved before coding.

## Blocking contradictions

1. **No functional seed-state transition model**
   - T0–T4 are described, but no exact signal weights, thresholds, cooldowns, session TTL, or T3 turn budget are defined.
   - “At least 2 independent signals” is not enough to prevent self-reinforcing escalation or false positives.
   - Define separate signal types, confidence scores, independent-session/IP rules, and the exact transition table for T0→T4.

2. **Port 8443 has no TLS design**
   - Nothing specifies certificates, rotation, bind behavior, or whether it serves TLS.
   - Either define mounted certificates and TLS configuration or remove `8443`.

3. **Missing critical Compose mounts**
   - Valkey needs `configs/valkey.conf` and generated `configs/valkey.acl`.
   - IoC Engine needs `/etc/miragegate/config.yaml`.
   - Vector needs `/etc/vector/vector.yaml`.
   - Edge needs a `/var/run/openresty` tmpfs in addition to `/tmp`.
   - These omissions would prevent startup even if every application file were correct.

4. **`read_only` and bakery ownership are underspecified**
   - Baker output ownership is not guaranteed by UID alone on a bind mount.
   - The host needs a bootstrapping or ownership strategy; otherwise edge may not read generated worlds.
   - Edge may also need `/var/run/openresty` and `/var/cache/nginx` writable tmpfs locations beyond `/tmp/nginx_*`.

5. **No fail-safe behavior for infrastructure outages**
   - A Valkey outage could make edge unusable or insecure.
   - Specify fail-open versus fail-closed behavior, bounded Redis timeouts, local cache behavior, and whether allowlisted traffic continues to receive normal service.

6. **The firewall isolation rule is unsafe as written**
   - `DOCKER-USER` rules must explicitly permit edge→Valkey and needed control-plane traffic while denying other egress.
   - “Block all NEW outbound connections from edge” will otherwise require careful subnet/source-port semantics and could break Docker DNS or Valkey communication.
   - Add container/subnet allow rules and test the host firewall after Compose starts.

## Security gaps

1. **Trap-aware detection is not adequately defined**
   - Consistency probes, JWT checks, HEAD/OPTIONS probes, and chained API knowledge can overlap with normal automation.
   - They need normalization, false-positive budgets, and a rule for repeated probes not mutating ledger state.

2. **Session reset handling is ambiguous**
   - IP reset, cookie reset, and agent reuse are not tied to a deterministic session identity.
   - A cookie is insufficient when scripts use fresh sessions. A stable actor key is needed while still respecting privacy.

3. **SSRF protection is incomplete**
   - The dialer must also reject IPv6 loopback, link-local, ULA, DNS redirects, HTTP redirects, proxies, and alternate address families.
   - Public DNS rebinding remains a concern unless the resolved address is pinned for the connection.

4. **Webhook retries need stronger limits**
   - “Max 5 retries” is not enough unless the retry interval, queue age, payload size, and dead-letter cleanup are specified.
   - Store only sanitized, bounded fields and prevent queue amplification.

5. **OCSF, STIX, and EDL outputs lack schema details**
   - STIX bundle structure, indicator relationships, and deduplication semantics need exact definitions.
   - OCSF emission must handle required fields beyond `class_uid`, and findings need stable identity across sessions.

6. **Allowlist trust is underdefined**
   - If clients may supply `X-Forwarded-For`, edge must know exactly which proxies are trusted.
   - With direct published ports, the safest default is to ignore forwarding headers unless configured by a trusted proxy.

## Consistency and operability concerns

1. **The ACL and secret workflow is incomplete**
   - Compose must pass every generated Valkey and IoC secret.
   - It should fail startup if passwords are absent or ACL rendering is stale.
   - No ACL verification belongs in `make init` only; it also needs runtime startup checks.

2. **The total RAM estimate is optimistic**
   - Four live containers plus Go, OpenResty, Valkey, and Vector disk buffering may exceed 300 MB under load.
   - Define the benchmark workload and acceptable latency before claiming the aggregate ceiling.

3. **The pinned image versions are unverified**
   - `golang:1.27`, Valkey `9.2.1`, Vector `0.63.0`, and OpenResty `1.31-alpine` should not be presented as verified until digest checks, architecture builds, and smoke tests confirm availability.

4. **No identity or IP reset policy**
   - Persistent actors should be blackholed using stable actor keys, not only source IPs.
   - Otherwise NAT users, rotating agents, and privacy constraints are not addressed.

5. **The E2E path is too high-level**
   - “Escalates T1→T2→T3→T4” requires a deterministic sequence with seeded signals.
   - Otherwise tests will become timing-dependent and cannot prove two-signal escalation or world consistency.

## Required additions before implementation

- A formal tier transition table.
- A formal session and actor identity model.
- Exact Compose mounts and startup dependencies.
- TLS certificate decision.
- Redis outage and allowlist fail-safe policy.
- SSRF threat model, including IPv6 and redirects.
- OCSF and STIX field examples.
- Baker host-ownership strategy.
- An isolation test that verifies Docker network reachability, not merely documentation.

The current master prompt is useful as a structural specification, but I would not implement it unchanged. It should be revised to resolve these gaps first.

**Task completed:**

Reviewed the MirageGate blueprint and identified blocking contradictions, security gaps, implementation omissions, and verification requirements before implementation.