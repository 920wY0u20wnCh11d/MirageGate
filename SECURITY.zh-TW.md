# MirageGate 安全

> 繁體中文版 · [English](SECURITY.md) · [简体中文](SECURITY.zh-CN.md)

MirageGate 是一個**敵對 DMZ 誘捕邊界**。把主機、Docker socket 與每個產生的
世界都視為不可信。它絕不與正式流量內聯部署，正式資產必須留在獨立的網路/身分
邊界之後。

---

## 1. 威脅模型

| 對手 | 能力 | 緩解措施 |
| :--- | :--- | :--- |
| 自主偵察/利用代理 | 高並行 HTTP、工作階段/IP 輪換、工具感知探測、LLM 推理 | 多訊號評分、確定性鎖定世界、泥沼預算消耗、IP 層級下限、T4 丟棄 |
| 人類好奇/爬蟲 | 偶發造訪誘餌 | T0 僅觀察、人類退出連結、爬蟲 UA 允許清單、掃描器 CIDR 允許清單 |
| 已進入 edge 容器的攻擊者 | 任意請求欄位、標頭、URI、Cookie | 請求路徑中無 shell、唯讀根檔案系統、非 root UID、無能力、已清理的遙測 |
| 已進入 DMZ 主機的攻擊者 | 主機完全淪陷 | 主機密鑰的機密性明確不在範圍內；分段與防火牆仍限制正式環境的可達性 |
| 惡意 SIEM/下游 AI | 顯示已記錄的欄位 | HTML 中繼字元轉義、控制/ANSI 清除、CRLF 清除、有界長度 |
| 經 Webhook 設定的 SSRF | 試圖觸達中繼資料/私有服務 | 唯讀目標檔案、scheme 允許清單、撥號期 IP 檢查、禁止重新導向、禁止代理 |

### 範圍外/假設

- 主機核心、Docker 守護行程與 SIEM 接收方受信任。
- 除非操作者自行安裝憑證，TLS 終止使用自簽誘捕憑證。
- IP 層級歸屬是近似的；NAT 與共用出口可能合併行為者。實作使用 IP 層級下限
  抵抗簡單重置，代價是可能對 NAT 對端過度升級。

---

## 2. 不可妥協的安全不變量

1. **絕不指向真實基礎設施。** 誘捕主機留在操作者控制的區域內：預設是保留的
   `.internal.invalid` 區域，或經 `.env` 的 `WORLD_DOMAIN`（或
   `configs/world.json`）指定的自有網域。第三方網域在烘焙時被拒絕，每個合成
   憑證都明確無效。
2. **絕不僅憑單一微弱訊號升級。** T1 需要 ≥ 2 個獨立訊號，且至少一個強訊號
   （canary/cadence/trap probe）。
3. **絕不變動 T2 帳本。** T2 回應主體依固定欄位順序從鎖定帳本建構；重複探測
   逐位元組一致，且不含種子或輪換標記。
4. **絕不讓重置逃逸。** 層級與種子以加鹽的行為者雜湊為鍵，外加持久化在 Valkey
   的 IP 下限；新的 Cookie 或 UA 族不會重置它們。
5. **無即時 LLM。** 請求路徑絕不呼叫模型。
6. **對人類安全的輸出。** 所有 HTML 誘餌頁面都含正常 DOM 退出連結；無純圖片
   陷阱；`sitemap.xml` 不含誘捕路由。
7. **僅被動防禦。** 誘餌內容不提供利用酬載、主動反制利用、憑證竊取或提示注入
   指令。

---

## 3. 容器強化

每個即時服務：

- 固定非 root UID：edge 10001、valkey 999、ioc-engine 65532、vector 65532；
- `read_only: true`，僅掛載狹窄的 `noexec,nosuid,nodev` tmpfs；
- `cap_drop: [ALL]` 與 `no-new-privileges:true`；
- 明確的 `mem_limit` 與 `pids_limit`；
- JSON 日誌輪換（10 MB × 3）；
- 無主機 PID/網路/使用者命名空間，不掛載 Docker socket；
- 發布連接埠僅限 edge 8080/8443 與 loopback 綁定的 API 9090。

短命的 `init-volumes` 輔助程式以 root 執行，僅具備
`CHOWN`/`FOWNER`/`DAC_OVERRIDE`、無網路、唯讀根檔案系統，隨後結束。它存在的
原因是具名資料卷首次建立時屬 root，而即時 UID 固定；它絕不執行應用程式碼。

網路分段：edge ↔ valkey 在內部 `edge_net`；valkey ↔ ioc-engine 在內部
`ioc_net`；ioc-engine ↔ vector 在 `siem_egress`。edge 沒有到 Pull API 或 SIEM
網路的路由。執行期套件按名稱與按 IP 驗證這一點。

可選的 `notify-relay` overlay（`compose.notify.yaml`，僅透過 `make notify-up`
啟動）遵循相同的容器強化基線：UID 65532、唯讀根檔案系統、`cap_drop: [ALL]`、
`no-new-privileges`、64 MiB 記憶體 / 32 pids 上限，且僅接入 `siem_egress`。
Compose 僅從 `.env` 逐項傳遞管道憑證，絕不傳入 Pull API Bearer Token 或
Valkey 密碼。

---

## 4. 密鑰與 TLS

- `make init` / `make render` 僅初始化缺失或佔位的 48 字元十六進位密鑰，並原子性
  改寫 `.env`、`configs/valkey.acl`、`configs/edge-config.json` 與
  `certs/tls.{crt,key}`，**不會輪換既有強密鑰**。需要明確輪換 Valkey、API 與
  HMAC 密鑰時請執行 `make rotate-secrets`（`./scripts/init-secrets.sh --rotate`；
  工作階段鹽預設保留，除非附加 `--rotate-salt` 或刪除 `MIRAGE_SESSION_SALT`）。
- `.env` 與 `configs/valkey.acl` 在主機上為 0600。
- ACL 與 TLS 密鑰由 `init-volumes` 複製進具名資料卷，擁有者/模式分別為
  999:999 0440 與 10001:10001 0400。主機密鑰無需對容器 UID 可讀。
- 若 `IOC_API_BEARER_TOKEN`、`WEBHOOK_HMAC_SECRET` 或 `IOC_VALKEY_PASS`
  缺失/過短/為預留位置，ioc-engine 拒絕啟動。
- 輪換密鑰：執行 `make init` 然後 `make recreate`（保留資料卷）。對執行中的
  堆疊執行 `make init` 會使用戶端失效，直到 recreate。
- 8443 憑證是自簽且明確作為誘捕用途。正式部署時請替換它，並保持私鑰 0600。

---

## 5. Valkey 最小權限

- 預設使用者停用；每個用戶端都需驗證。
- `edge_user`：僅 `sess:*` / `ioc:events` 鍵，`get/set/incr/expire/xadd`。
- `ioc_user`：`ioc:events` 消費者群組命令（含用於待處理項目復原的
  `xautoclaim`/`xclaim`/`xpending`），以及僅用於已驗證維運解封
  （`DELETE /api/v1/iocs/{ip}`）的 `~sess:* +del`（無讀寫/設定權限）。
- `health_user`：`PING` 加上唯讀 `INFO`，用於驅逐/記憶體監控。
- `FLUSHALL`、`FLUSHDB`、`DEBUG`、`MODULE`、`EVAL`、`SCRIPT`、`CONFIG`、
  `SHUTDOWN`、`SLAVEOF`/`REPLICAOF` 均被重新命名移除；ACL 檔案不支援註解，
  因此範本在轉譯時被過濾。
- Valkey 不發布任何主機連接埠。記憶體上限 64 MB，`allkeys-lru` 與 AOF
  `everysec`。

隔離套件證明 `edge_user` 無法 `FLUSHALL` 或 `CONFIG`，且未經驗證的存取會被拒絕。

---

## 6. SSRF 與 Webhook 安全

目標僅從 `/etc/miragegate/config.yaml` 讀取（絕不來自 API）。載入時：

- scheme 必須為 `http`/`https`；
- URL 中無 userinfo；
- 除非命中 `allowed_private_hosts`（針對受信任本機中繼的限定 `host[:port]`
  例外）或全域 `allow_private_targets`（測試逃生口），否則拒絕字面私有/
  loopback/link-local/中繼資料位址。

撥號期，自訂 `net.Dialer` 的 `Control` 鉤子會重新解析位址，並拒絕 loopback、
RFC1918/ULA、link-local、CGNAT、中繼資料、多播、未指定、文件與保留範圍。這
可挫敗 DNS 重新綁定。HTTP 重新導向被拒絕；代理被停用；回應主體以 64 KB 上限
排空；酬載上限 64 KB。

請求以 `sha256=<hex HMAC-SHA256(timestamp + "." + body)>` 與 Unix 時間戳記標頭
簽署。接收方應拒絕過期的時間戳記。

投遞持久化在 SQLite：依 IP + 層級冷卻、指數退避、最多 5 次重試、死信狀態。
失效的接收方絕不阻塞請求路徑或 API。

E2E 套件使用 `allow_private_targets: true` 的僅測試用設定與本機 mock 接收器。
正式設定出廠時目標為空。對接本機通知中繼（`http://notify-relay:9099/hook` 或
`http://172.30.40.1:9099/hook`）時，請優先使用 `allowed_private_hosts`
（`MIRAGE_WEBHOOK_ALLOWED_PRIVATE_HOSTS=notify-relay:9099`）而非全域
`allow_private_targets: true`，使其他目標繼續受撥號期 SSRF 防護。在
`configs/notify.toml` 中設定 `secret = "env:WEBHOOK_HMAC_SECRET"` 驗證簽章；
中繼自身亦執行出站強化（停用代理、拒絕重新導向、去除控制字元與依管道跳脫）。

---

## 7. 遙測清理

不可信欄位（IP、URI、User-Agent、標頭、參數、工作階段 ID）會：

- 長度受限（IP 64、URI 512、UA 256、參數 512、工作階段 64）；
- 清除 ANSI/OSC 轉義、C0 控制字元、DEL、零寬與雙向字元；
- 清除 HTML 中繼字元，或在儲存/顯示前轉義；
- 正規化（摺疊空白、UTF-8 邊界截斷）；
- 以 `netip.ParseAddr`（Go）與嚴格解析器（Lua）驗證 IP；
- 依 T0–T4 驗證層級；
- 在 XADD/SQLite/OCSF/Webhook 之前進行 JSON 編碼。

這可防止日誌注入、SIEM 儀表板中的儲存型 XSS、CRLF 標頭/日誌偽造，以及下游
AI SOC 管線中樸素的間接提示注入酬載。它不能取代在你的 SOC 中把日誌資料視為
資料處理的原則。

---

## 8. 允許清單與信任邊界

- `allowlist_cidrs`（檔案）與 `MIRAGE_ALLOWLIST_CIDRS`（環境變數）取聯集。
  被允許的用戶端完全繞過評分，且不產生遙測。
- 在 `base_path`（正式路徑前綴）模式下，edge 僅擁有該前綴：其他路徑取得
  一般的不計分 404，`sid` Cookie 限定於 `Path=<prefix>`，絕不與正式 Cookie
  衝突。遙測保留完整請求 URI，以與正式日誌關聯。
- `trust_proxy_cidrs` 預設為空；除非直連對端在此清單中，否則忽略
  `X-Forwarded-For`。受信任時，鏈從右向左走訪並跳過受信任的跳點；最右側的
  不可信項目是用戶端，這對覆寫式與附加式代理都安全。不要在沒有前置受信任代理
  的情況下，對直接發布的連接埠啟用它。
- `crawler_allowlist` 中的已知爬蟲 User-Agent 在非探測路徑上繞過評分，以避免
  泥沼拖慢合法爬蟲。**這可被偽造。** 若攻擊者的規避佔上風，請移除這些項目；
  對已驗證的爬蟲 IP 改用網路層允許清單。

---

## 9. 主機 DMZ 強化

在專用 DMZ VM/VLAN 上執行。堆疊啟動後套用出口鎖：

```sh
sudo ./scripts/harden-dmz-firewall.sh apply
sudo ./scripts/harden-dmz-firewall.sh check
```

掛鉤在 `DOCKER-USER` 上的 `MIRAGEGATE` 鏈：

- 以真實 edge_net 來源範圍允許 edge → valkey，並從**兩個** edge 來源範圍
  （ingress 與 edge_net）丟棄其他 `NEW` 出口，使綁定內部介面位址無法繞過鎖；
- 不開放通用 DNS：Docker 內嵌 DNS 是容器本地的，絕不經過 DOCKER-USER
  （對任意目標的 `:53` ACCEPT 會成為外洩通道）；
- 拒絕 SIEM 出口到 RFC1918、loopback、CGNAT、link-local（中繼資料）與多播，
  並為地端 SIEM 提供明確的 `MIRAGE_SIEM_ALLOW_CIDRS` 例外清單；
- 僅對實際的 MirageGate IPv6 子網安裝 IPv6 規則，並限定到這些來源；
- Docker 守護行程重新啟動後重新套用（見
  `deploy/miragegate-firewall.service`）。

`ingress_net` 必須維持非內部（Docker 會丟棄內部網路上的發布連接埠），因此在
任何對外網際網路的主機上都要套用出口鎖。

另外：

- 不要在 DMZ 主機上共置正式服務；
- 把 `EDGE_BIND_IP` 限定到 DMZ 介面，而非 `0.0.0.0`；
- 保持 `MGMT_BIND_IP=127.0.0.1` 或使用專用管理 VLAN；
- 監控 `ocsf_logs` 資料卷與 SIEM sink 健康狀態；
- 定期輪換密鑰，並在任何疑似主機淪陷後立即輪換。

---

## 10. 指紋衛生

誘捕不得透過協定細節自我識別：

- 無 `Server` 標頭、無 nginx 簽章錯誤頁、單一安全標頭；
- robots/sitemap 為絕對 URL、可快取、無 Cookie；
- 對外回應主體中無產品/品牌/平台標記（預設區域除外）；
- 回應形態與措辭依部署與依鎖定世界而變化；
- TLS 上啟用 HTTP/2。

其餘可識別特徵是有意為之或由操作者控制：預設的 `.internal.invalid` 區域
（設定 `configs/world.json` 或 `WORLD_DOMAIN`）、自簽憑證（安裝相符的
憑證），以及對人類安全的退出連結。`make info` 對前兩者發出警告。

## 11. 已知限制

- **主機名守衛是隱蔽而非認證。** 它讓僅按 IP 的掃描與隨機 vhost 枚舉只看見
  裸 `ok`，但 `Host` 由用戶端控制：知道清單內主機名的攻擊者仍可存取誘餌。
  DNS、憑證透明日誌、被動 DNS 以及回應差異（3 bytes `ok` 對比誘餌 HTML）都能
  確認猜測的主機名。若這很重要，請使用高熵名稱、明確 DNS 記錄，並為未知 SNI
  準備中性憑證。
- **守衛依賴前置代理。** 如果 WAF 或 nginx 把 `Host` 改寫成固定源站名，edge
  不是拒絕所有請求，就是接受所有請求。必須在整條鏈路上保留原始主機名。
- 預設使用自簽誘捕 TLS。
- 可選的路由隨機化只改變路由葉名；頁面版面、CSS 與評分前綴在不同種子間仍相同。
- 基於 UA 的爬蟲允許清單可被偽造。
- IP 下限可能合併 NAT 對端，對共用出口過度升級。
- 主機防火牆規則需要 root，且不會由 Compose 自動套用。
- Vector 記憶體限制很緊；高流量 sink 需調校。
- MirageGate 不是內聯 WAF，本身不阻擋正式路徑攻擊；請與正式 WAF/驗證控制
  及提供的交叉 Sigma 規則一起使用。

---

## 12. 漏洞回報

請勿為漏洞提交公開 issue。向維護者傳送私密回報，附上重現步驟、受影響的
版本/提交與影響。在揭露前留出修復時間。本專案遵循 Apache-2.0 授權，且不提供
任何擔保。
