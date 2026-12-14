# SIEM 整合

> 繁體中文版 · [English](README.md) · [简体中文](README.zh-CN.md)

MirageGate 輸出 OCSF v1.10.0 `Detection Finding` NDJSON，並提供需驗證的 EDL
與 STIX 2.1 bundle。本目錄中的規則是起點；交叉規則假設你的 SIEM 能用
MirageGate 行為者層級來富化生產 WAF/驗證事件。

## 1. 輸送 OCSF 發現

在 `configs/vector.yaml` 中啟用一個磁碟緩衝 sink（Splunk HEC、
Elastic/OpenSearch、Azure Sentinel、Chronicle 或 OTLP）。Vector 驗證
`class_uid == 2004` 並加入 `ingested_at` / `event_source`。

`finding_info.confidence_id` 由基於證據的信賴度帶（Low/Medium/High）衍生，
而非僅按層級；數值 `confidence`、`confidence_band`、`request_confidence`
與 `confidence_factors` 位於 `unmapped`，因此關聯規則可按證據強度分級
（例如自動封鎖高信賴度 T3/T4，低/中信賴度進入人工複核）。

### 跨請求狩獵告警

以 `unmapped.event_kind == "hunt_alert"` 找到待複核的告警，並從
`unmapped.hunt` 讀取規則、來源、證據數量和 10 分鐘事件時間窗。規則涵蓋
重複誘捕探測、搭配工具特徵的敏感路徑寫入、跨主機探測，以及多個來源以不同
寫入方法命中同一 API 路徑後再探測鄰近路徑。跨來源規則要求至少 4 個來源和
3 種寫入方法。

Host Guard 拒絕會以 `host_guard_rejection` 加入觀測串流，每秒最多 64 筆，
不傳送原始路徑、查詢值或憑證。關聯視窗在 IoC 引擎重新啟動後重建。
在 `/metrics` 查看 `miragegate_host_guard_events_total` 和
`miragegate_hunt_alerts_total`。這類告警留在 OCSF，既有 T3／T4 處置、
Webhook 與封鎖清單仍由誘捕層級驅動。

## 2. 向 SIEM 發布 EDL

用 bearer 權杖輪詢 Pull API：

```sh
curl -fsS -H "Authorization: Bearer $IOC_API_BEARER_TOKEN" \
  http://127.0.0.1:9090/api/v1/feeds/edl.txt > miragegate_edl.txt
```

將它作為名為 `miragegate_edl`、單欄 `ip` 的 lookup/watchlist 輸送。
`/api/v1/feeds/edl.txt` 僅匯出作用中 T3/T4 IP；若希望同時把 T2 行為者納入交叉
集合，請輪詢 `/api/v1/iocs?min_tier=T2&active=true` 並擷取 `.iocs[].ip`。

## 3. 關聯範例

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

將 WAF/AUTH 發現中的 `principal.ip` 與 EDL 參考清單關聯，然後在同一
principal 於 5 分鐘內出現 `miragegate.tier` 為 T2+ 時告警。

## 4. 回應劇本

1. 確認行為者 IP 不是授權掃描器或 NAT 對端（`ip_floor_only` 證據旗標表示
   層級繼承自共享位址）。
2. 檢查 Pull API/STIX 記錄中的層級、信賴度帶、`client_class`（`agent_like`
   或 `scanner_like`）、種子與工作階段訊號。
3. 將該 IP 保留在 EDL 中並在 WAF/edge 封鎖。
4. 若行為者表現出 T2 感知（輪換提示），輪換影子世界池。
5. 為事件記錄保留 OCSF 發現與 webhook 載荷；不要儲存未經已套用清洗的原始
   不可信欄位。
