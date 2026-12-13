# 測試與驗證

> 繁體中文版 · [English](TESTING.md) · [简体中文](TESTING.zh-CN.md)

如何驗證 MirageGate 部署，以及每個套件證明了什麼。這些是 CI 執行的套件；
參考主機上的證據在文末。

> **警告：** `make e2e` 與 `make e2e-base-path` 會重設容器**與具名資料卷**
> （IoC/OCSF 資料會被刪除）。若在意歷史，請先備份 `sqlite_data` 與
> `ocsf_logs`，或在臨時主機上執行。

## 1. 快速矩陣

| 命令 | 需求 | 證明 |
| :--- | :--- | :--- |
| `make test-go` | Go 1.26+ | store/去重/TTL/保留、清理、API/STIX、OCSF、信賴度、用戶端分類、HMAC/SSRF 撥號器、重試 |
| `make test-python` | Python 3.10+ | baker schema/一致性/權限、世界區域 + 品牌、OpenUI 範本、渲染器、env 初始化、通知中繼、文件一致性 |
| `make test-lua` / `make test-lua-unit` | Docker 或 `luacheck`/`resty` | Lua 語法；訊號、IP/CIDR/XFF、清理、措辭變體 |
| `make test-vector` | Docker | `configs/vector.yaml` 驗證通過 |
| `make test-edge` | Docker | 以真實設定與憑證執行 OpenResty `-t` |
| `make e2e` | Docker、堆疊 | 30 項容器檢查（T0–T4、feed、Webhook、OCSF、fail-open、指紋） |
| `make e2e-base-path` | Docker、堆疊 | 18 項完整能力 `base_path` + 主機名守衛模式檢查 |
| `make verify-isolation` | 執行中的堆疊 | 25 項執行期邊界/ACL 檢查 |
| `make benchmark` | 執行中的堆疊 | 記憶體上限、edge/API 延遲、代理回合成本 |
| `make loadtest` | 執行中的堆疊 | 持續並行、無 5xx/連線錯誤 |
| `make validate` | Docker、Go、Python | compose 設定 + 上述靜態套件 |

`make test` 執行 Go、Python、Lua（語法 + 單元）、Vector 與 OpenResty 檢查。

## 2. 各套件涵蓋內容

### Go（`go vet`、`gofmt -l`、`go test -race ./...`）

- SQLite store：IOC upsert 語意、層級過濾、TTL 刪除、證據保留/上限、Webhook
  佇列生命週期、去重視窗。
- 清理：ANSI/控制/雙向字元清除、HTML 轉義、rune 安全截斷、嚴格 IP/層級驗證。
- API：驗證（恆定時間）、Prometheus `/metrics`、`DELETE /api/v1/iocs/{ip}`
  解封與 Valkey 工作階段清理、EDL、STIX（穩定 ID、毫秒時間戳記、IPv6 模式、
  過期排除）、IoC 詳細資料/事件。
- 消費者：證據累積、單調層級、Webhook 規劃。
- OCSF：必要欄位、穩定發現 UID、依層級的信心度、可觀測項、輪換、有界去重映射。
- Webhook：HMAC 簽章/驗證、拒絕重新導向、撥號期 SSRF 檢查（含 DNS 解析到
  loopback 及限定範圍的 `allowed_private_hosts`）、重試/退避/死信、
  `max_retries: 0`。
- 設定：預設值、驗證、重試/`base_path` 邊界情況、主機名守衛模式與允許主機名
  正規化/拒絕，以及 `.env` 保留期覆寫（`MIRAGE_IOC_TTL_HOURS`、
  `MIRAGE_EDL_MAX_ENTRIES`、`MIRAGE_IP_COOLDOWN_MINUTES`）。
- 信賴度：分段閾值、證據廣度/深度/持續性、IP 下限懲罰、陳舊衰減、請求評分、
  飽和裁剪，以及「各因子之和等於最終值」的不變量。
- 用戶端分類：行為分類（`agent_like`/`scanner_like`/`unknown`）、因子求和
  不變量、`IOC_CLASS_THRESHOLDS` 部分 JSON 覆寫、SQLite 持久化/遷移，以及
  錄製掃描器與代理執行的回歸夾具。

### Python

- Baker：每個帳本通過 `ledger_schema.json` 驗證；鏈、主機區域、過期 JWT/無效
  簽章、manifest 雜湊、權限、人類退出連結、誘餌內容不自報、確定性輸出。
- 世界區域/品牌：主機限制在設定的區域內、品牌出現在頁面/主機名、無效區域/組織
  的拒絕、缺失/損壞的設定、操作者設定覆寫程序化預設。
- 路由隨機化：確定性路由表、唯一路徑、schema/鏈結驗證、產物/連結/JSON 改寫、
  舊版回退、預設關閉與環境/設定優先序。
- 渲染器：edge JSON 符合真實 YAML 語意（內嵌註解），拒絕無效的
  `base_path`/`t4_policy`/閾值類型，合併 `.env` 覆寫（部署模式、CIDR、
  `MIRAGE_SESSION_TTL_SECONDS`），並正規化/驗證 `allowed_hosts` 與
  `host_guard` 模式（含 YAML 布林拼寫）。
- 環境初始化（`test_config_env.py`）：`init-secrets.sh` 從 `.env` 到
  `configs/edge-config.json` 的端到端渲染、`DEPLOY_MODE` 驗證/警告，以及
  升級時保留 YAML 後備。
- 通知中繼（`test_notify_relay.py`）：TOML/JSON 設定、`env:`/`file:`/
  `${VAR}` 參照、17 種管道的 `min_tier` 與跳脫、HMAC/時間戳記驗證、重試安全
  去重，以及拒絕重新導向/代理。
- 映像拉取與 OpenUI 範本（`test_pull_images.py`、
  `test_docker_auth_fallback.py`、`test_openui_baker_templates.py`）：
  依摘要固定的映像發現、無頭憑證輔助程式回退、渲染後 HTML 範本的佔位符與
  安全不變量，以及 OpenUI AI 世界設計提示詞契約與同步檢查。
- 文件一致性（`test_docs_parity.py`）：英文、簡體中文與繁體中文文件的標題、
  表格、程式碼區塊、相對連結、語系切換欄與在地化連結檢查。
- 維運 CLI、WAF 同步與健康看門狗（`test_mgctl.py`、`test_waf_sync.py`、
  `test_health_watch.py`）：本機 HTTP mock 下的 status/edl/unban CLI；
  Cloudflare、CrowdSec、nftables、原子檔案與 webhook 同步及批次 `waf_sync`
  通知；邊緣觸發 `system_status` 看門狗告警與 `notify_relay.py` 依管道
  `events` 路由。

### Lua

語法（`lint-lua.sh`）加上單元測試（`scripts/test-lua.sh`），涵蓋安全關鍵的純
模組：訊號擷取/誤報（cachebuster、主體中的利用）、與 Go 一致的 IP/CIDR 解析、
最右側不可信 XFF 的走訪、清理、確定性措辭變體、路徑前綴的正規化/剝離，以及
Host 正規化/允許清單比對（大小寫、連接埠、結尾點、缺失/重複/無效 Host、
punycode）。

### 容器 E2E（`make e2e`）

主機名守衛（未知 Host 得到裸 `ok`，無 cookie/標頭）；允許清單繞過與無遙測；T0 單一 canary（無泥沼/Webhook）；Cookie 簽發/重複使用；
T0 僅顯示的登入；cachebuster 誤報回歸；T1 升級與 IP 下限重置抵抗；T2 逐位元組
一致的死路；重新啟動 + 並行探測保持層級/世界；T3 鏈 + 泥沼；憑證嘗試時 T4 靜默
丟棄；EDL/STIX 啟用；HMAC Webhook；經 Vector 的 OCSF；Valkey fail-open；以及
指紋不變量（無 `Server` 標頭、無 nginx/產品標記、無 Cookie 的絕對可快取
robots/sitemap、無合成泥沼註解）；以及基於證據的信賴度帶（T0 low、T1
非 high、T3 medium/high 且證據已累計、T4 high 且層級為自身取得、webhook
載荷攜帶信賴度）。

### 基礎路徑 E2E（`make e2e-base-path`，`base_path: /staging`）

前綴檢查前的主機名守衛（未知 Host 回傳 `ok`、含 POST、允許的 `Host:port`
正規化）；前綴擁有權與前綴外的不計分 404；重新錨定的入口/鏈/robots/sitemap；前綴限定的
Cookie 重複使用；正式退出連結；前綴下的 T0–T4 階梯；完整 URI 遙測保留。

### 隔離（`make verify-isolation`）

唯讀根檔案系統（4 個服務）、`cap_drop: ALL` + no-new-privileges、網路分段
（edge 無法按名稱/IP 觸達 IoC/SIEM 網路或 API）、唯讀 worlds/OCSF 掛載、
Valkey ACL 最小權限拒絕、未經驗證的存取遭拒、API 僅 loopback、Valkey 無發布
連接埠。

## 3. 效能與負載

`make benchmark` 在總即時 RSS 超過 300 MiB 或健康檢查 p95 超過 100 ms 時失敗。
`make loadtest` 在良性 T0 p95 超過 250 ms、誘餌 p95 超過 1.5 s，或出現任何
5xx/連線錯誤時失敗。兩者都從一次性的全新 IP 容器進行探測，使先前的誘捕狀態
（IP 層級下限）無法扭曲結果。

## 4. 參考證據（2026-12-07）

主機：Kali Linux，核心 6.10.9，x86_64，8 vCPU / 16 GB，Docker 26.1.5。

| 檢查 | 結果 |
| :--- | :--- |
| Go `vet`/`gofmt`/`test -race` | PASS（所有套件） |
| Python unittest | PASS — 53 項測試 |
| Lua 語法 + 單元 | PASS — 100 項斷言 |
| `make test-edge`、Vector validate、compose config | PASS |
| `make e2e` | PASS — **29/29**（主機名守衛檢查在本次執行後加入） |
| `make verify-isolation` | PASS — **25/25** |
| `make e2e-base-path` | PASS — **15/15**（主機名守衛檢查在本次執行後加入） |
| `make benchmark` | PASS — 總計 **135.9 MiB**；edge `/` p50 1.6 ms / p95 3.4 ms；API p95 1.7 ms |
| `make loadtest` | PASS — 18 075 次請求 / 15 秒（約 1 200 請求/秒），零 5xx/連線錯誤 |
| 指紋探測 | 無 `Server` 標頭、無 nginx/產品標記、絕對可快取且無 Cookie 的 robots/sitemap、TLS 上 `h2` |

主機名守衛檢查及後續測試套件在參考執行之後加入：重新執行 `make test-python`
會執行 148 項測試（涵蓋通知中繼、env 驅動設定、映像拉取、OpenUI 範本與文件
一致性），`make e2e` / `make e2e-base-path` 將分別報告 30 與 18 項檢查。

歷史驗證執行、建置前評審與完整實作複審保存在 [HISTORY.zh-TW.md](HISTORY.zh-TW.md) 中，
以便稽核。
