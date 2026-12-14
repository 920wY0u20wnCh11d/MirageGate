# SIEM 集成

> 简体中文版 · [English](README.md) · [繁體中文](README.zh-TW.md)

MirageGate 输出 OCSF v1.10.0 `Detection Finding` NDJSON，并提供需认证的 EDL
与 STIX 2.1 bundle。本目录中的规则是起点；交叉规则假设你的 SIEM 能用
MirageGate 行为者层级来富化生产 WAF/认证事件。

## 1. 输送 OCSF 发现

在 `configs/vector.yaml` 中启用一个磁盘缓冲 sink（Splunk HEC、
Elastic/OpenSearch、Azure Sentinel、Chronicle 或 OTLP）。Vector 校验
`class_uid == 2004` 并添加 `ingested_at` / `event_source`。

`finding_info.confidence_id` 由基于证据的置信度带（Low/Medium/High）派生，
而非仅按层级；数值 `confidence`、`confidence_band`、`request_confidence`
与 `confidence_factors` 位于 `unmapped`，因此关联规则可按证据强度分级
（例如自动封锁高置信度 T3/T4，低/中置信度进入人工复核）。

### 跨请求狩猎告警

使用 `unmapped.event_kind == "hunt_alert"` 筛选待复核的告警。
`unmapped.hunt` 包含规则、来源、证据和 10 分钟事件时间窗。规则涵盖重复
诱捕探测、伴随工具特征的敏感路径写入、跨主机探测，以及多个来源以不同
方法请求同一 API 路径后继续探测同级路径。最后一条要求至少 4 个来源和
3 种写入方法。

Host Guard 每秒最多输出 64 条 `host_guard_rejection` 观测，不包含原始路径、
查询值或凭据。IoC 引擎重启后会重建内存关联窗口。在 `/metrics` 查看
`miragegate_host_guard_events_total` 和 `miragegate_hunt_alerts_total`。
告警留在 OCSF，既有 Webhook 和封锁列表仍由诱捕层级驱动。

## 2. 向 SIEM 发布 EDL

用 bearer 令牌轮询 Pull API：

```sh
curl -fsS -H "Authorization: Bearer $IOC_API_BEARER_TOKEN" \
  http://127.0.0.1:9090/api/v1/feeds/edl.txt > miragegate_edl.txt
```

把它作为名为 `miragegate_edl`、单列 `ip` 的 lookup/watchlist 输送。
`/api/v1/feeds/edl.txt` 仅导出活跃 T3/T4 IP；若希望同时把 T2 行为者纳入交叉
集合，请轮询 `/api/v1/iocs?min_tier=T2&active=true` 并提取 `.iocs[].ip`。

## 3. 关联示例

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

### Microsoft Sentinel（KQL）

```kusto
let mirage = _GetWatchlist('MirageGateEDL')
    | project ip = tostring(column_ifexists('ip', ''));
CommonSecurityLog
| where DeviceEventCategory in ("waf", "auth")
| where SourceIP in (mirage)
| project TimeGenerated, SourceIP, RequestURL, DeviceAction
```

### Google Chronicle（UDM）

把 WAF/AUTH 发现中的 `principal.ip` 与 EDL 参考列表关联，然后在同一 principal
于 5 分钟内出现 `miragegate.tier` 为 T2+ 时告警。

## 4. 响应剧本

1. 确认行为者 IP 不是授权扫描器或 NAT 对端（`ip_floor_only` 证据标志表示
   层级继承自共享地址）。
2. 检查 Pull API/STIX 记录中的层级、置信度带、`client_class`（`agent_like`
   或 `scanner_like`）、种子与会话信号。
3. 把该 IP 保留在 EDL 中并在 WAF/edge 封锁。
4. 若行为者表现出 T2 感知（轮换提示），轮换影子世界池。
5. 为事件记录保留 OCSF 发现与 webhook 载荷；不要存储未经已应用清洗的原始
   不可信字段。
