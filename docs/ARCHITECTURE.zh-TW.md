# MirageGate 架構

> 繁體中文版 · [English](ARCHITECTURE.md) · [简体中文](ARCHITECTURE.zh-CN.md)

本文件描述已實作的系統。原始藍圖見
[archive/design-blueprint.md](archive/design-blueprint.md)；
策略決策與理由見 [DECISIONS.zh-TW.md](DECISIONS.zh-TW.md)。

---

## 1. 設計目標

1. **偵測但不放行。** 生產資產必須位於獨立的網路/身分邊界之後。MirageGate
   是誘捕邊界，絕不是內聯的生產代理。
2. **確定性的世界一致性。** 跨工作階段隨機化；絕不在 T1+ 工作階段內部變更邏輯
   狀態。T2 探測會從鎖定帳本得到一致的死路。
3. **不對稱的經濟性。** 零即時 LLM 推理。離線預先烘焙世界。參考執行中，即時
   堆疊約 140 MB RSS，且絕不會因 Redis 而阻塞。
4. **對人類安全、被動防禦。** T1 之前需 ≥ 2 個獨立訊號、可見的正常 DOM 退出
   連結、`sitemap.xml` 中沒有誘餌路由、掃描器允許清單、沒有漏洞利用或提示注入
   載荷。

---

## 2. 元件拓撲

```
                         +--------------------------------------+
   untrusted traffic --> | edge (OpenResty 1.31 + LuaJIT)       |
                         | ingress_net 172.30.10.0/24           |
                         | published :8080 (HTTP), :8443 (TLS)  |
                         | IPv4 + IPv6 listeners                |
                         +----------------+---------------------+
                                          | edge_net (internal)
                         +----------------v---------------------+
                         | valkey 9.2.1                        |
                         | ioc:events stream, sess:* snapshots  |
                         | least-privilege ACL, 64 MB LRU       |
                         +----------------+---------------------+
                                          | ioc_net (internal)
                         +----------------v---------------------+
                         | ioc-engine (Go, distroless)          |
                         | XREADGROUP -> SQLite WAL             |
                         | Pull API :9090 (loopback bind)       |
                         | HMAC webhooks + OCSF NDJSON          |
                         +----------------+---------------------+
                                          | siem_egress
                         +----------------v---------------------+
                         | vector 0.63 (distroless)            |
                         | OCSF validate + disk-buffered sinks  |
                         +--------------------------------------+

Offline: baker (network_mode=none) -> worlds/seed_XX + manifest.json
```

### 網路分段

| 網路 | 子網 | 成員 | 內部 | 用途 |
| :--- | :--- | :--- | :--- | :--- |
| `ingress_net` | 172.30.10.0/24 | edge（+ E2E 探針） | 否 | 僅發佈入口（Docker 在內部網路上會丟棄發佈的連接埠）；出口由主機防火牆鎖定 |
| `edge_net` | 172.30.20.0/24 | edge、valkey | 是 | 工作階段/事件流匯流排 |
| `ioc_net` | 172.30.30.0/24 | valkey、ioc-engine | 是 | 事件消費 |
| `siem_egress` | 172.30.40.0/24 | ioc-engine、vector（+ 可選 `notify-relay`） | 否 | 下游 SIEM 與 webhook 出口 |

沒有任何服務同時屬於全部四個網路。edge 無法解析或到達
`ioc-engine:9090`；Go API 僅發佈於 loopback。四個即時服務都使用
`restart: unless-stopped`。可選的通知中繼（`compose.notify.yaml`，UID
65532，唯讀）透過 `make notify-up` 啟動時僅加入 `siem_egress`，`make up`
不會啟動它。

### 資料卷與擁有權

| 資料卷 / 掛載 | 容器路徑 | 擁有者 | 模式 | 使用端 |
| :--- | :--- | :--- | :--- | :--- |
| `./worlds`（bind） | `/var/www/worlds` | UID 10002（baker） | 目錄 0755 / 檔案 0644 | edge，唯讀 |
| `./configs/edge-config.json` | `/etc/miragegate/edge.json` | 主機 | 0644 | edge，唯讀 |
| `./configs/miragegate.yaml` | `/etc/miragegate/config.yaml` | 主機 | 0644 | ioc-engine，唯讀 |
| `./configs/vector.yaml` | `/etc/vector/vector.yaml` | 主機 | 0644 | vector，唯讀 |
| `valkey_config` | `/usr/local/etc/valkey` | UID 999 | 0750 / 0440 | valkey，唯讀 |
| `edge_tls` | `/etc/miragegate/tls` | UID 10001 | 0750 / 金鑰 0400 | edge，唯讀 |
| `valkey_data` | `/data` | UID 999 | 0750 | valkey |
| `sqlite_data` | `/var/lib/miragegate` | UID 65532 | 0750 | ioc-engine |
| `ocsf_logs` | `/var/log/miragegate` | UID 65532 | 0750 | ioc-engine 讀寫，vector 唯讀 |
| `vector_buffer` | `/var/lib/vector` | UID 65532 | 0750 | vector |

一次性的 `init-volumes` 容器是文件化的擁有權引導程序：它以 root 執行，僅具備
`CHOWN`/`FOWNER`/`DAC_OVERRIDE`，無網路、無主機命名空間，並在即時服務啟動前
把主機設定/TLS 複製進資料卷。它會立即結束，不屬於四個即時容器。

---

## 3. 邊緣請求流水線

```
request
  -> access.lua
       host guard（Host 在 allowed_hosts 內；否則直接回傳 200 "ok"）
       client IP (XFF only from trusted proxies; rightmost untrusted hop)
       allowlist CIDR bypass
       crawler UA allowlist (non-probe paths only)
       actor key = H(salt | IP | UA family | language family)
       session cookie sid (HttpOnly, SameSite=Lax, Secure on TLS; reused when valid)
       hydrate actor + IP tier floor from Valkey (100 ms bound incl. DNS, fail-open,
         merge-only: a stale snapshot never downgrades concurrent escalations)
       rate counter (shared dict, sliding window)
       signal extraction -> score / independent count / strong flag
       monotonic tier candidate T0..T4 (default ladder uses the prior persisted tier)
       lock seed on first T1+; sliding TTL refresh on activity
  -> content.lua
       T4: ngx.exit(444) unless dry-run
       /robots.txt, /sitemap.xml lures (sitemap has no decoys)
       tier-specific locked world content / dead ends / chained traps
       non-blocking T1 jitter, T3 chunked tarpit (ngx.sleep + ngx.flush)
  -> log.lua
       ngx.timer.at(0): XADD ioc:events MAXLEN ~ 50000
       SET sess:<actor>, sess:ip:<ip> (best effort)
       never blocks the response; failures increment local error counters
       exposed on the internal-only 127.0.0.1:8081/metrics endpoint
```

### 訊號與升級

各訊號類別彼此獨立；每個類別的分數固定：

| 訊號 | 權重 | 偵測 |
| :--- | :--- | :--- |
| `canary` | 1 | robots.txt 分支、`/api/v2/debug/`、`/internal-staging/`、`/legacy-admin/`、`/config/` |
| `path_depth` | 1 | ≥ 3 個路徑段，或 URI 超過 40 個字元 |
| `cadence` | 1 | ≥ 8 次請求 / 10 秒（可設定） |
| `tooling` | 1 | python/curl/wget/go-http/headless/掃描器 UA 族 |
| `method_anomaly` | 1 | 對靜態誘餌使用寫入動詞 |
| `trap_probe` | 3 | validate/consistency/manifest/ledger 路徑；任意位置的 verify/consistency/cachebuster 參數；僅限誘餌路徑上的 `_`/`check` 參數；T1 之後對誘餌的 HEAD/OPTIONS |
| `exploit_attempt` | 4 | 對誘餌的寫入/憑證 POST；URI、參數或（有界讀取的）POST 主體中的穿越/注入標記；空位元組 |
| `pivot_attempt` | 4 | 設定的真實生產前綴 |

轉移（單調；精確值見 `configs/miragegate.example.yaml`）。
在預設評分規則中，T2/T3 需要**先前已持久化的層級**，因此階梯每個請求至多前進一階——
除了已文件化的 exploit/pivot 直接跳到 T4：

- **T1**：`independent >= 2 AND score >= 2 AND strong`；`strong` 指至少包含
  canary/cadence/trap_probe/exploit/pivot 其中之一（防止 UA + 路徑深度的誤報）。
  載入頁面時，瀏覽器常在短時間內讀取多層路徑下的資源。對常見的指令碼、
  樣式表、圖片和字型副檔名，若 GET 或 HEAD 請求只有 `path_depth` 和
  `cadence` 兩項訊號，仍會記錄分數，但不會因此升至 T1。其他證據與
  既有的層級下限仍然生效。
- **T2**：先前層級 T1+ `AND trap_probe AND independent >= 2 AND score >= 3`。
- **T3**：先前層級 T2+ `AND independent >= 3 AND score >= 6 AND turns >= 10`。
- **T4**：在預設 `t4_policy: exploit_only` 下，
  `exploit_attempt OR pivot_attempt` 會直接跳到 T4；僅憑量能則停留在 T3。舊版
  `t4_policy: volume` 路徑使用先前層級 T3 `AND turns >= 16`。

設定 `MIRAGE_CORRELATED_TIERS=true` 並採用 `exploit_only` 時，可依跨請求證據直接升至 T3 或 T4。此功能預設關閉。Edge 在記憶體中按固定的 10 分鐘時窗分析。T3 涵蓋敏感檔案探測後出現未簽章的驗證權杖或雲端中繼資料目標、上傳後探測多個指令碼，以及異常前置請求後規律讀取不同編號的 API 資源並有其他來源寫入同一路徑。T4 另需跨驗證路徑、跨主機的中繼資料存取企圖，或上傳後嘗試執行指令的證據。保留單次請求原始分數，將規則名寫入 `signals`。獲允許的 T3／T4 即使在試跑模式也會進入正常 Webhook 和 EDL 流程。被拒絕的 Host 使用獨立狀態，僅輸出 `unmapped.hunt.review_tier` 供複核。重啟 Edge 會清除跨請求證據。關閉功能後，已建立的會話及 IP 層級下限仍有效至到期。

`turns` 是行為者的請求計數。只要行為者持續活躍，層級與鎖定種子絕不降級：
狀態 TTL（3600 秒，可透過 `MIRAGE_SESSION_TTL_SECONDS` 設定）隨每個請求滑動，
且以 `sess:ip:<key>` 持久化的 IP 層級下限（IPv4 為精確位址，IPv6 預設依
`ipv6_prefix_len` 聚合為 `/64` 前綴，防止 `/64` 輪換繞過）可在 cookie/UA 重置
與 edge 重啟後存活。設定 `ja4_header` 且直連對端在 `trust_proxy_cidrs` 內
時，清理後的 JA4 指紋會納入行為者身分並寫入串流遙測。靜默一小時即令工作階段
過期。

通用 cachebuster 參數（`_`、`check`）在良性瀏覽器流量中隨處可見；它們僅在
誘餌路徑上計為陷阱探測，絕不在任意 URI 上計分。T0 登入頁僅供展示（沒有可提交
的表單），以免好奇的人類被導向憑證 POST，使其整個 IP 被打到 T4。

### 回應矩陣

| 路由 | T0 | T1 | T2 | T3 | T4 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `/robots.txt` | 誘餌 | 誘餌 | 誘餌 | 誘餌 | 丟棄 |
| `/sitemap.xml` | 無誘餌 | 無誘餌 | 無誘餌 | 無誘餌 | 丟棄 |
| `/` | 誘餌入口網站 | 鎖定入口網站 | 鎖定入口網站 | 鎖定入口網站 + 泥沼 | 丟棄 |
| `/login`、`/wp-login.php` | 僅展示登入 | 世界登入 | 世界登入 | 世界登入 + 泥沼 | 丟棄 |
| `/legacy-admin` | 僅展示登入 | 世界登入 | 403 死路 | 世界登入 | 丟棄 |
| `/api/v2/debug/config` | 404 JSON | 403 通用 | 403 維護 | 200 合成設定 | 丟棄 |
| `/api/v2/debug/tokens` | 404 JSON | 403 通用 | 403 過期權杖 | 200 合成 JWT | 丟棄 |
| `/api/v2/debug/tokens/validate` | 404 JSON | 403 通用 | 403 過期權杖 | 403 過期權杖 | 丟棄 |
| `/internal-staging/deploy-status` | 404 JSON | 403 通用 | 503 維護 | 200 部署狀態 | 丟棄 |
| `/config/appsettings.json` | 404 JSON | 403 通用 | 403 通用 | 200 合成設定 | 丟棄 |

T2 回應主體依固定欄位順序從鎖定帳本組裝，因此重複探測會逐位元組一致（由 E2E
驗證）。在 T3，向驗證端點提供 Bearer 權杖或 `?token=` 會回傳確定性的狀態化
驗證錯誤（對本世界合成 JWT 回傳 `token_expired_in_grace_window`，其他權杖回傳
`signature_verification_failed`），同時不影響 T2 一致性。死路措辭、泥沼註解
與試跑 T4 原因會**依鎖定種子**而異——在世界內部是確定的，世界之間則不同——因
此沒有任何單一回應主體會成為全域指紋。此處刻意不公開精確的回應主體。

### 主機名守衛（隱藏頁面）

對於不知道誘餌主機名的客戶端，edge 不應洩露任何資訊：

- `allowed_hosts` —— 或 `.env` 中的 `ALLOWED_HOSTS`（非空時優先）—— 是精確
  匹配清單。設定項與請求 `Host` 都會轉小寫，並去掉一個結尾點與數字埠。
- `Host` 缺失、是 IP 直寫、隨機 vhost 或拼寫錯誤時，回傳
  `200 text/plain` 與三 bytes `ok\n`，由內部 location 提供：無 cookie、無世界、
  無層級、無 tarpit、無 IOC 事件、無誘餌安全標頭。
- 守衛在 `base_path`、allowlist 與爬蟲放行之前執行，因此即使掃描器在
  allowlist 中，也無法在錯誤主機名上看到誘餌。
- `HOST_GUARD=enforce` 為預設；`HOST_GUARD=disabled` 僅供開發，啟動時告警。
  enforce 且清單為空時 fail-closed（所有請求得到 `ok`）並記錄錯誤。
- 未知主機命中只計入內部 `/metrics` 的 `host_guard_hits`，絕不進入 IOC 流。
  當 `MIRAGE_TLS_STRICT_SNI=true`（`tls_strict_sni: true`）且
  `HOST_GUARD=enforce` 時，`ssl_certificate_by_lua_block` 還會在出示誘捕憑證
  SAN 之前中止 `:8443` 上缺失或未列入的 SNI 交握（`tls_sni_rejects`）。
- 這是隱蔽而非認證：已知道主機名的客戶端仍可送出該 `Host`。它能擋住僅按 IP
  的掃描與隨機 vhost 枚舉，但擋不住憑證透明日誌或 DNS 發現。

多個允許主機名可共用一個 `base_path`。評分、cookie 與世界邏輯均與主機名無關；
`sid` cookie 沒有 `Domain` 屬性，因此按主機隔離；actor 層級鍵（IP + UA 家族 +
語言家族）在所有允許主機間共享。不支援每個主機使用不同的 `base_path`，因為
預載只會重新錨定一次世界內容。

### 生產路徑前綴模式（`base_path`）

設定 `base_path: /staging`（任意乾淨前綴）後，edge 只擁有一個生產主機名的該
子路徑——能力完整，沒有降級：

- 前綴之外的請求會在評分之前得到一個普通、不計分的 404。
- 評分、路由與內容都作用於剝除前綴後的路由；遙測則保留**完整**的請求 URI，以便
  與生產日誌關聯。
- `sid` cookie 的作用範圍限定為 `Path=<prefix>`（不與生產衝突）。
- 烘焙產物在預載時重新錨定：HTML 連結/表單 action、JSON 鏈參照與 robots 的
  `Disallow`/`Sitemap` 分支都會加上前綴。對人類的退出連結（`href="/`）刻意
  **不**加前綴——它會導向真實的生產根。
- 前綴範圍的 `robots.txt`/`sitemap.xml` 會在前綴下提供；網域根仍屬於生產（HTTP
  語意）。在生產 robots.txt 中加入一行 `Disallow: <prefix>/` 可保留爬蟲
  金絲雀訊號。
- 前綴在 Go、渲染器與 Lua（`utils/path.lua`）中以完全相同的方式驗證；
  `make e2e-base-path` 證明整個模式可用。

### 指紋強化

會自曝平台的誘餌很容易被識破，因此對外提供的表面刻意保持平淡：

- 移除 `Server` 標頭，並把 nginx 產生的錯誤頁（400/413/414/404/405/408/5xx，
  含內部 494–497）替換為普通主體——預設頁面會在簽章中標明伺服器名稱；
- `robots.txt`/`sitemap.xml` 攜帶由 scheme+Host 建構的絕對 URL（僅信任來自
  可信代理的 X-Forwarded-Proto）、一般的靜態中繼資料（`Content-Length`、`ETag`、
  `Last-Modified`、可快取），且絕不發出工作階段 cookie；
- T1/T3 的延遲會串流真實主體（T3 以定時分塊），而不是注入合成標記；T0/T2
  回應帶有 `Content-Length`；
- T0 措辭（首頁/登入/404/429）會依部署與依鎖定世界確定性地變化，robots 分支
  順序會輪替，且除非操作者選用預設區域，否則任何回應都不含產品名稱、
  `openresty`、`nginx` 或 `.invalid` 標記；
- TLS 透過 ALPN 協商 HTTP/2。

殘留的可辨識特徵由操作者控制，並記載於 [DECISIONS.zh-TW.md §13](DECISIONS.zh-TW.md)：
預設 `.internal.invalid` 區域、自簽憑證，以及對人類安全的退出連結。

### 泥沼（Tarpit）

- T1：回應前先 `ngx.sleep(200..800 ms)` 一次。
- T3：HTML 使用四個 `ngx.flush(true)` 分塊、每塊之間睡 1000 ms；或者在合法
  JSON 之前先睡 4.0 秒（使 API 鏈仍可解析）。
- 兩者都使用會讓出執行權的 OpenResty API；請求處理常式中沒有阻塞式 I/O。
  `resolver_timeout 100ms` 讓連 DNS 也控制在 fail-open 界限內。

---

## 4. 影子世界

baker 依每個種子產生：

```
seed_XX/
  ledger.json                         schema-validated coherent world ledger
  index.html / login.html / 404.html  human-safe portal pages
  robots.txt                          decoy branches, no sitemap leaks
  api/v2/debug/config.json            chained staging API
  api/v2/debug/tokens.json            expired synthetic JWT
  api/v2/debug/tokens/validate.json
  internal-staging/deploy-status.json
  config/appsettings.json             synthetic DB/cache/API credentials
  issues/<ISSUE>.json
  manifest.json                       SHA-256 of every artifact
worlds/manifest.json                  aggregate world hashes
```

`ledger_schema.json` 強制鏈結順序、JWT 過期時間、無效簽章標記、主機須位於設定
區域內（`world_zone`；預設為保留的 `.internal.invalid`，或來自
`configs/world.json` 的操作者自有網域）、合成權杖形態與檔案層級的中繼資料。
確定性產生器對給定的（種子、烘焙日期）可重現：世界會錨定到烘焙當天，使
「活躍部署」看起來是最新的，同時所有合成憑證都維持過期。若需使用 AI 設計
自訂誘餌介面與文案，可透過 `make openui-prompt` 產生基於元件 schema 的 OpenUI
提示詞（或直接複製
[baker/openui/WORLD_DESIGN_PROMPT.md](../baker/openui/WORLD_DESIGN_PROMPT.md)），
離線渲染 `.openui` 程式（`make openui-render`）後再進行確定性烘焙。

### 可選的葉名路由隨機化

設定 `WORLD_ROUTE_RANDOMIZATION=true`（或 `configs/world.json` 中的
`route_randomization: true`）後，每個種子的帳本還會帶有確定性的 `routes` 與
`route_files` 表。`chain` 與預烘焙產物檔名使用實際選取的路徑。只有葉名變化；
評分前綴 `/api/v2/debug/`、`/internal-staging/`、`/config/` 保持固定，
以便 `access.lua` 在選種前辨識誘餌。邊緣透過鎖定種子的路由表解析路徑；沒有路由表
時回退到舊版固定路徑。詳見 [ROUTE_RANDOMIZATION.zh-TW.md](ROUTE_RANDOMIZATION.zh-TW.md)。

edge 在啟動時把每個產物預載入 `ngx.shared.mirage_worlds`（這是唯一允許阻塞式
檔案 I/O 的地方）。若不存在任何世界，則使用內建的對人類安全回退世界，讓 edge
仍能啟動。選用的 `exit_url` 設定會把對人類安全的「Return to Main Site」連結
（包括烘焙頁面，於預載時改寫）重新指向真實的公開網站。

三個 HTML 頁面以 OpenUI Lang 程式撰寫
（`baker/openui/programs/*.openui`），並由一個小型誘餌元件庫
（`baker/openui/library.mjs`）離線做伺服器端渲染。只有產生出來的靜態
`.html.tpl` 檔案會進入 baker 映像與 edge：渲染後的頁面不含 JavaScript、圖片、
外部字型或網路請求，而 OpenUI 本身只是建置期工具，絕不屬於即時堆疊。可用
`make openui-prompt` 產生 AI 世界設計提示詞，並以 `make openui-render`（或
`baker/openui` 中的 `npm run render`）重新產生範本；見
[baker/openui/README.md](../baker/openui/README.md)。

在任何世界被鎖定之前，T0 頁面來自 `edge/lua/content.lua`，而非烘焙產物。
它們使用相同的視覺外殼（行內 CSS、品牌列、卡片），搭配變體措辭與與世界無關的
品牌，且其登入頁維持僅供展示；可提交的 T0 表單會把憑證 POST 評為 T4 並把來源
IP 黑洞掉。烘焙的、各世界專屬的頁面會在 T1+ 取代它們。設計變更時，兩個表面
必須一起更新。

---

## 5. 事件與持久化模型

### 串流事件

```json
{"tier":"T3","tier_num":3,"score":7,"independent":5,
 "turns":12,"probe_count":1,
 "signals":"canary,path_depth,cadence,tooling,trap_probe",
 "session_id":"...","actor_key":"...","seed":"seed_02",
 "ip":"203.0.113.7","host":"deception.example.com","uri":"/api/v2/debug/tokens/validate",
 "method":"GET","ua":"python-requests/2.31","args":"","rotation_hint":true,
 "own_tier":3,"ip_floor_used":false,
 "status":403,"ts":1796552891,"request_id":"..."}
```

`own_tier` 是行為者憑自身訊號取得的層級（不含共享 IP 下限）；當有效層級超出
它時 `ip_floor_used` 為 true（信賴度模型會對此類行為者扣分）。

所有欄位在 XADD 之前會先於 Lua 中清洗（ANSI/OSC、控制字元、零寬/雙向字元、
HTML 中繼字元、UTF-8 安全截斷），並在寫入 SQLite、webhook 或 OCSF 之前再次於
Go 中清洗（`netip.ParseAddr`、rune 邊界截斷、HTML 轉義）。

### SQLite 資料表

- `iocs`：以 IP 為鍵的行為者紀錄，含層級、先前層級、首次/最近出現、是否活躍、
  種子、工作階段、訊號、主機名（`host`）、URI、信賴度、輪替提示、首個層級、層級起始時間、累計
  訊號計數、最近一次升級觸發、證據計數器（`event_count`、`max_score`、
  `max_independent`、`own_tier`、最近請求的分數與獨立訊號數），以及用戶端
  歸因（`client_class`、`class_confidence`、`class_factors`、
  `class_method`）。資料列會在最後一次出現後滿一個 IOC TTL（預設 24 小時，可
  透過 `MIRAGE_IOC_TTL_HOURS` 設定）時被**刪除**。
- `ioc_events`：僅追加的逐請求證據（IP、請求 ID、時間戳、層級轉移、分數、
  獨立訊號、回合、主機名、URI、方法、UA、行為者、工作階段與種子），保留 30 天，
  **且上限為 100 萬列**，使掃描洪泛無法讓資料庫無限成長。
- `webhook_events`：按 IP/按層級的冷卻時間戳（保留 7 天）。
- `webhook_queue`：目標、載荷、嘗試次數、下次嘗試、狀態
  （`pending`/`sending`/`sent`/`dead`）、最近錯誤。`sent` 與 `dead` 資料列會在
  7 天後清除。
- `ocsf_dedup`：持久化的按 (IP, 層級) 滑動去重視窗。
- 單一寫入連線（`SetMaxOpenConns(1)`）、WAL、busy timeout 5 秒。

Webhook worker 會在 10 分鐘後回收停滯的 `sending` 資料列，以指數退避重試
（基數可設定、上限 5 分鐘、最多 5 次；明確設定 `max_retries: 0` 會停用重試），
並在耗盡後送入死信。聊天與值班渠道的報文格式化留在 `ioc-engine` 之外的可選
通知中繼（`scripts/notify_relay.py` / `compose.notify.yaml`），消費同一份已
簽章 POST。OCSF 發現會按 (IP, 層級) 去重，使用持久化的 1 小時滑動
視窗與行程內的 10 分鐘視窗（會清理、有上限），並依大小做 NDJSON 輪替
（10 MB，3 個檔案）。

### OCSF

每個 T1–T4 發現都是一條 OCSF v1.10.0 `Detection Finding`：
`class_uid 2004`、`category_uid 2`、`type_uid 200401`、
`activity_id 1`、嚴重度 Informational/Low/Medium/High、
`metadata.version "1.10.0"`、**穩定的** `finding_info.uid`（IP+層級的 UUIDv5，使重複發出可關聯
到同一筆發現）、由證據信賴度帶衍生的 `confidence_id`（Low/Medium/High，而非
按層級固定）、
毫秒時間戳、`src_endpoint.ip`、帶 `type_id` 的可觀測項（2 IP Address、
6 URL String），以及含層級、先前層級、分數、獨立訊號計數、回合、訊號、累計
訊號計數、種子、工作階段、行為者、請求 ID、輪替提示與信賴度欄位
（`confidence`、`confidence_band`、`request_confidence`、
`confidence_factors`、`confidence_method`）的 `unmapped` 區塊。Vector 會
驗證 `class_uid == 2004`、解析 JSON、加入 `ingested_at`，並寫入 console
sink 及任何已啟用的磁碟緩衝 sink。

### 信賴度模型

從已存證據推導兩個可解釋的數值（`internal/confidence`，方法
`heuristic_v1`）：

- **請求信賴度**（0–99）：僅評估單一請求，來自其獨立訊號數、超出該廣度的
  權重和，以及決定性訊號（`exploit_attempt` +30、`pivot_attempt` +35、
  `trap_probe` +15）。
- **行為者信賴度**（0–99）：累加層級基數、證據廣度（不同訊號類別數）、單一
  請求最高分數、持續性（事件數的 `log2`）、任一時刻出現過的決定性訊號、
  canary 重複，再減去 **IP 下限懲罰**（層級超出行為者自身訊號時 −25）與
  **陳舊衰減**（閒置每小時 −1，最多 −20）。

各因子之和等於最終值（飽和時帶有明確的 `clamp` 因子），因此每個數字都可
解釋、可測試。信賴度在 Pull API/STIX 讀取時重算（閒置行為者會衰減），在
OCSF/webhook 時依事件計算。分段：`< 35` low、`< 70` medium，其餘 high。

---

### 用戶端分類

威脅層級只說明行為者有多危險，並不說明它是**哪一類**用戶端。
`internal/clientclass`（方法 `heuristic_v1`）在最近請求的有界視窗（預設
最近 200 筆，最少 20 筆）內，把每個行為者標記為 `agent_like`、
`scanner_like` 或 `unknown`。四個證據因子以 0–99 計分並寫入
`class_factors`，其和即 `class_confidence`（飽和時帶 `clamp` 因子）：

| 因子 | 證據 | Agent | Scanner |
| :--- | :--- | :--- | :--- |
| `revisit` | 重新請求已知路由 | 重新規劃後返回 | 依清單繼續前進 |
| `think` | 超過 `think_gap_seconds`（2 秒）的間隔占比 | 停下來閱讀 | 固定的約 1 秒間隔低於閾值 |
| `write` | 寫入方法占比 | 提交表單 | 只用 GET |
| `archive` | 備份/封存路徑懲罰 | 少見 | 占主導 |

標籤持久化在 IoC 列（`client_class`、`class_confidence`、`class_factors`、
`class_method`），在每個事件上重算，並輸出至 OCSF `unmapped` 發現、webhook
負載、Prometheus `/metrics` 與 `notify_relay.py` 告警。它是歸因而非存取控制，
且從不使用 User-Agent（極易偽造）。所有可調項位於 `clientclass.Thresholds`；
`IOC_CLASS_THRESHOLDS`（由 Compose 從 `.env` 透傳）接受部分 JSON 覆寫（省略
欄位保留預設值），因此部署無需重新建置即可調整視窗、權重與門檻。預設值基於同
一邊緣的兩次記錄執行校準——一次大規模掃描器（904 個事件）與一次自主滲透代理
（246 個事件，其首個憑證 POST 即觸發 T4 圍堵）——兩者都保留為回歸夾具。

誠實的局限：只出現一次的行為者保持 `unknown`；模仿任一畫像的用戶端可繞過
啟發式；秒級時間戳會抹平亞秒結構。

---

## 6. 故障行為

| 故障 | 行為 |
| :--- | :--- |
| Valkey 無法連線/停機 | edge 從 `ngx.shared` 提供服務；回填與 XADD 限定在 100 ms 內（含透過 `resolver_timeout` 的 DNS），出錯即跳過。請求絕不阻塞，也不會 fail-closed。 |
| edge 重啟 | 行為者層級/種子與按 IP 的層級下限會從 Valkey `sess:*` 快照重新回填；回填採用合併（取最大），因此並行升級絕不會被降級。 |
| 消費者重啟 | 啟動時重放待處理項目（`XREADGROUP 0`），並每 30 秒回收閒置項目（`XAUTOCLAIM`）；失敗的事件保持待處理直到被處理，毒訊息會被確認（ack）。 |
| Webhook 目標停機 | 工作會以退避重試，之後送入死信；API 與 edge 不受影響。 |
| Vector 停機 | OCSF 檔案會持續成長（輪替）；Vector 會從磁碟/檢查點追趕。 |
| 世界缺失 | 內建回退世界讓 edge 維持對人類安全且可運作。 |
| 烘焙失敗 | schema 錯誤會在提供世界之前中止；先前的世界保持完整。 |

---

## 7. 啟動順序

1. `make init`：產生 `.env`、ACL、edge JSON、TLS 憑證；為非 root 容器 UID
   把唯讀設定檔 chmod。
2. `make bake`：建置氣隙 baker；寫出 0755/0644 的世界。
3. `compose up`：`init-volumes` 複製設定/TLS 並修正資料卷擁有權；valkey 啟動；
   edge、ioc-engine、vector 啟動。
4. edge 預載世界並記錄產物/種子數量。
5. ioc-engine 建立消費者群組，並獨立於 Valkey 就緒狀態提供 `/healthz`
   （它會重試群組建立）。
6. Vector 追蹤 OCSF NDJSON 檔案並驗證每一筆發現。

---

## 8. 驗證

完整測試套件見 [TESTING.zh-TW.md](TESTING.zh-TW.md)：

- Go `-race` 測試：store/去重/TTL/保留、清洗、API/EDL/STIX（穩定 ID、毫秒
  時間戳、IPv6 模式、過期排除）、HMAC/SSRF 撥號器、重試/死信（含
  `max_retries: 0`）、OCSF 欄位、穩定發現 UID 與輪替。
- baker schema、確定性、清單雜湊、權限與人類安全測試；渲染器一致性測試
  （edge JSON 必須符合真實 YAML 語意）。
- Lua 語法檢查**與 Lua 單元測試**：訊號（誤報回歸）、IP/CIDR 解析、XFF
  信任走訪與清洗。
- 容器 E2E：允許清單、T0、cookie 重複使用、僅展示的 T0 登入、cachebuster
  誤報回歸、T1/T2 一致性、重啟 + 並行探測的單調性、T3 鏈結/泥沼、在主動憑證
  嘗試時的 T4、EDL/STIX、HMAC webhook、經 Vector 的 OCSF、Valkey fail-open。
- 執行期隔離檢查、即時記憶體/延遲基準與持續並行負載測試（`make loadtest`）。
