# SIEM Integration

> English · [简体中文](README.zh-CN.md) · [繁體中文](README.zh-TW.md)

MirageGate emits OCSF v1.10.0 `Detection Finding` NDJSON and exposes an
authenticated EDL and STIX 2.1 bundle. The rules in this directory are starters;
the crossover rule assumes your SIEM can enrich production WAF/auth events with
the MirageGate actor tier.

## 1. Ship the OCSF findings

Enable one disk-buffered sink in `configs/vector.yaml` (Splunk HEC,
Elastic/OpenSearch, Azure Sentinel, Chronicle or OTLP). Vector validates
`class_uid == 2004` and adds `ingested_at` / `event_source`.

`finding_info.confidence_id` is derived from the evidence-based confidence
band (Low/Medium/High), not from the tier alone; the numeric `confidence`,
`confidence_band`, `request_confidence` and `confidence_factors` are in
`unmapped`, so correlation rules can triage by evidence strength (e.g.
auto-block high-confidence T3/T4, queue low/medium for review).

### Cross-request hunt alerts

Filter on `unmapped.event_kind == "hunt_alert"` for advisory findings. The
`unmapped.hunt` object contains the rule, sources and evidence for a 10-minute
event-time window. Rules cover repeated trap probes, tool-assisted sensitive
writes, probing across hosts, and mixed methods on a shared API route followed
by requests to sibling routes. The last rule requires four or more sources
and at least three different write methods.

Host Guard emits up to 64 `host_guard_rejection` observations per second without
raw paths, query values or credentials. In-memory correlation windows reset on
engine restart. See `miragegate_host_guard_events_total` and
`miragegate_hunt_alerts_total` in `/metrics`. Hunt alerts stay in OCSF. Edge
tiers, webhooks and enforcement feeds retain their tier-based behavior.

## 2. Publish the EDL to the SIEM

Poll the Pull API with the bearer token:

```sh
curl -fsS -H "Authorization: Bearer $IOC_API_BEARER_TOKEN" \
  http://127.0.0.1:9090/api/v1/feeds/edl.txt > miragegate_edl.txt
```

Ship it as a lookup/watchlist named `miragegate_edl` with one column
`ip`. `/api/v1/feeds/edl.txt` exports active T3/T4 IPs only; if you also want
T2 actors in the crossover set, poll `/api/v1/iocs?min_tier=T2&active=true`
and extract `.iocs[].ip`.

## 3. Correlation examples

### Splunk

```spl
index=prod (sourcetype=waf OR sourcetype=auth)
    [ | inputlookup miragegate_edl.csv
      | fields ip
      | rename ip AS src_ip
      | format ]
| stats count min(_time) as first_seen max(_time) as last_seen by src_ip, index, sourcetype
| where count > 0
```

### Elastic / OpenSearch EQL

```eql
sequence by source.ip with maxspan=5m
  [ any where event.dataset == "miragegate.finding" and miragegate.tier in ("T2","T3","T4") ]
  [ any where event.dataset in ("waf","auth") ]
```

### Microsoft Sentinel (KQL)

```kusto
let mirage = _GetWatchlist('MirageGateEDL')
    | project ip = tostring(column_ifexists('ip', ''));
CommonSecurityLog
| where DeviceEventCategory in ("waf", "auth")
| where SourceIP in (mirage)
| project TimeGenerated, SourceIP, RequestURL, DeviceAction
```

### Google Chronicle (UDM)

Join `principal.ip` from WAF/AUTH findings against the EDL reference
list, then alert when `miragegate.tier` is T2+ for the same principal
within 5 minutes.

## 4. Response playbook

1. Confirm the actor IP is not an authorized scanner or NAT peer (the
   `ip_floor_only` evidence flag marks tiers inherited from a shared address).
2. Check the Pull API/STIX record for tier, confidence band, `client_class`
   (`agent_like` vs. `scanner_like`), seed and session signals.
3. Keep the IP in the EDL and block at the WAF/edge.
4. Rotate the shadow-world pool if the actor demonstrated T2 awareness
   (rotation hint).
5. Preserve OCSF findings and webhook payloads for the incident record; do not
   store raw untrusted fields without the sanitization already applied.
