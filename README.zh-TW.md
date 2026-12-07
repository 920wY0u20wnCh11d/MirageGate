# MirageGate

**面向自主 AI 滲透測試代理的自適應 HTTP/API 誘捕邊界**

MirageGate 是一套採用 Apache-2.0 授權、可自行託管的閉環式誘捕系統。它會把可疑的偵察流量導向確定性、預先烘焙的影子世界，利用多步驟陷阱與泥沼式延遲消耗攻擊代理的推理回合與 API 預算，將持續活動的來源黑洞化，並把清理後的指標（IoC）、STIX 2.1 與 OCSF 告警匯出到既有的 SIEM 與封鎖自動化流程。

請求路徑中沒有即時 LLM 推論。誘捕世界在氣隙容器中離線產生，因此正式環境的即時堆疊很小、只使用 CPU，且具備抵禦防禦方 DoS 的能力。

[English](README.md) | **繁體中文** | [简体中文](README.zh-CN.md)

## 目錄

- [為什麼需要 MirageGate](#為什麼需要-miragegate)
- [核心特性](#核心特性)
- [安全預設](#安全預設)
- [它是什麼、不是什麼](#它是什麼不是什麼)
- [快速開始](#快速開始)
- [運作方式](#運作方式)
- [整合](#整合)
- [專案結構](#專案結構)
- [設定](#設定)
- [Pull API](#pull-api)
- [維運](#維運)
- [SIEM 與可觀測性](#siem-與可觀測性)
- [測試](#測試)
- [效能](#效能)
- [疑難排解](#疑難排解)
- [常見問題](#常見問題)
- [上線檢查清單](#上線檢查清單)
- [資料生命週期](#資料生命週期)
- [安全性](#安全性)
- [限制](#限制)
- [文件](#文件)
- [授權](#授權)

---

## 為什麼需要 MirageGate

自主代理的行為不同於人類訪客或一般機器人。它們會列舉未公開的路由、檢查回應一致性、換掉 Cookie 重試，並輪替工具鏈。傳統的「人類 vs. 機器人」分類方式在這場競賽中容易失效，或產生大量誤判。

MirageGate 改為改變攻擊成本：

1. **低成本偵測。** 依多個獨立訊號評分，而不是只看單一誘餌。
2. **確定性互動。** 把工作階段鎖定在一個預先烘焙的世界；跨工作階段隨機化，同一工作階段內絕不變動邏輯狀態。
3. **消耗預算。** 用慢速滴流與串接的假 staging API 消耗推理回合與 token；防禦方不需要即時推論。
4. **圍堵。** 持續追蹤來源，先泥沼式延遲，T4 時直接中斷連線。
5. **匯出。** 產生清理後的 JSON、STIX 2.1、EDL 與 OCSF，交給既有工具使用。

設計取捨很明確：MirageGate 是**誘捕邊界**，不是正式環境的內嵌反向代理。請給它專用網域，或只把誘捕分支導向它。

---

## 核心特性

- **T0–T4 閉環**：觀察 → 互動 → 評分 → 回應 → 調適。
- **至少兩個獨立訊號**才升級；具備 IP 層級下限，可抵抗 Cookie/UA 重設與邊緣重啟。
- **確定性世界**：通過 schema 驗證、氣隙產生、SHA-256 清單；請求路徑不含即時模型。
- **對人類安全**：可存取的人工退出連結、沒有純圖片陷阱、`sitemap.xml` 不含誘捕路由、沒有漏洞利用或提示注入內容。
- **非阻塞泥沼延遲**：使用會讓出執行權的 OpenResty API；T1 為 200–800 ms 抖動，T3 為分塊慢速滴流，T4 為 `444`。
- **非同步遙測**：`ngx.timer.at(0)` → Valkey Stream；Valkey 中斷不會拖垮邊緣。
- **防禦方工具鏈**：SQLite WAL 去重/TTL、Pull API、STIX 2.1、EDL、具重試與死信的 HMAC Webhook、OCSF v1.10.0 與 Vector SIEM 路由器。
- **預設強化**：非 root、唯讀根檔案系統、能力丟棄、分段內部網路、最小權限 Valkey ACL、SSRF 安全 Webhook。
- **極小資源占用**：四個即時容器，參考量測約 141 MiB（見 [docs/VERIFICATION.md](docs/VERIFICATION.md)）。
- **一鍵安裝**：`make setup`，加上一筆 DNS 記錄，即為完整能力部署。

---

## 安全預設

全新檢出預設無害：

- `MIRAGE_DRY_RUN=true`：正常評分與遙測，但邊緣不延遲、不中斷連線。
- Webhook 目標為空：資料不會離開主機。
- 允許清單中的 CIDR 直接繞過評分，且不產生遙測。
- 誘捕頁面一定有一般 DOM 的 **Return to Main Site** 連結。
- `sitemap.xml` 不含任何誘捕路由。
- 不提供主動反制、漏洞利用載荷或間接提示注入內容。

驗證允許清單與主機隔離後，才啟用真正的 圍堵：

```sh
# 在 .env 中
MIRAGE_DRY_RUN=false
# 套用設定
make recreate
```

---

## 它是什麼、不是什麼

| 它是 | 它不是 |
| :--- | :--- |
| 部署在敵意 DMZ 的被動誘捕邊界 | 正式環境的內嵌 WAF/IPS |
| 確定性、離線烘焙的影子世界堆疊 | 即時 LLM 蜜罐或模型推論服務 |
| 清理後 IoC、EDL、STIX、OCSF 的來源 | 本身就會修改防火牆/WAF 的自動封鎖器 |
| 對人類安全、非破壞性 | 會主動利用或反擊攻擊者的系統 |
| 小型、可稽核、可自行託管 | 具有隱藏推論成本的託管 SaaS |

正式資產必須位於獨立的網路與身分信任邊界之後。即使 MirageGate 被重設或完全攻陷，也不應暴露正式環境。

---

## 快速開始

### 前置需求

| 需求 | 說明 |
| :--- | :--- |
| Docker Engine 24+ 與 Compose v2 | `scripts/compose.sh` 會優先使用 `docker compose` |
| Linux 主機 | 參考環境為 amd64；映像支援多架構 |
| Python 3.10+ | 主機端 baker 測試與設定渲染 |
| OpenSSL | 產生密鑰與憑證 |
| 約 1 GB 可用記憶體 | 四個即時容器與建置快取 |
| 可用連接埠 | 預設 8080/8443（邊緣）、9090（僅 loopback API） |

主機端 baker 測試與設定轉譯器另需 `jsonschema` 和 `PyYAML`
（`pip install -r baker/requirements.txt`）；容器化 baker 會自行安裝。沒有 PyYAML 時轉譯器回退到嚴格子集解析器，遇到無法精確解釋的輸入會直接失敗。首次拉取映像可能超過 60 秒，之後會很快。

### 一鍵安裝

```sh
make setup
```

`make setup` 會重設容器與資料卷、產生密鑰、烘焙四個影子世界、以試跑模式啟動堆疊、等待邊緣就緒，並印出誘捕網址與 DNS 步驟：

```text
MirageGate setup complete.

  Decoy URL      : https://miragegate.invalid:8443
  Local HTTPS    : https://127.0.0.1:8443   (curl -k)
  Local HTTP     : http://127.0.0.1:8080
  Management API : http://127.0.0.1:9090/healthz
  Edge bind      : 0.0.0.0
  Dry-run        : true  (scoring/telemetry only; no tarpit or 444)
```

手動等效流程：

```sh
make init      # 密鑰、Valkey ACL、渲染後邊緣設定、自簽 TLS 憑證
make bake      # 氣隙 baker -> worlds/seed_01..04
make up        # 四個強化即時容器（dry-run=true）
make info      # 顯示實際網址與下一個整合步驟
```

### 健康檢查

```sh
curl -s http://127.0.0.1:8080/               # 邊緣誘捕根路徑
curl -s http://127.0.0.1:9090/healthz        # ioc-engine（loopback）
curl -sk https://127.0.0.1:8443/             # TLS 誘捕根路徑
docker compose exec -T edge wget -qO- http://127.0.0.1:8081/healthz  # 邊緣內部健康檢查
```

若設定 `EDGE_HTTP_PORT` 或 `EDGE_HTTPS_PORT`，請替換連接埠；`make info` 會顯示實際網址。邊緣健康檢查僅在容器內 `127.0.0.1:8081` 提供，不對外發布；管理 API 的 `/healthz` 則綁定在回環位址。

### 完整驗證

```sh
make e2e
```

這會重設資料卷、啟動非試跑模式的 E2E 堆疊，執行 26 項行為檢查與 25 項隔離檢查，並讓堆疊繼續運行。結束後可用 `make setup` 回到安全的試跑預設。

---

## 運作方式

```text
                    ingress_net (172.30.10.0/24，發佈 8080/8443)
                                     |
                                +---------+
   自主代理      ------------>  |  edge   |  OpenResty + LuaJIT，UID 10001
                                +---------+
                                     | edge_net（內部 172.30.20.0/24）
                                +---------+
                                | valkey  |  sess:* 快照、ioc:events 串流
                                +---------+
                                     | ioc_net（內部 172.30.30.0/24）
                                +-------------+
                                | ioc-engine  |  Go、SQLite WAL、API、Webhook
                                +-------------+
                                     | siem_egress（172.30.40.0/24）
                                +---------+
                                | vector  |  OCSF 驗證 + 磁碟緩衝輸出
                                +---------+
                                     |
                           Splunk / Elastic / Sentinel / Chronicle / OTLP

離線：baker（network_mode=none，UID 10002）-> worlds/seed_XX（0755/0644）
```

### T0–T4 層級

升級在工作階段內**單調遞增**，需要**至少兩個獨立訊號**，並以穩定的行為者身分與 IP 層級下限為鍵。精確數值見 [docs/DECISIONS.md](docs/DECISIONS.md) 與 `configs/miragegate.example.yaml`。

| 層級 | 觸發條件 | 邊緣行為 | 遙測／自動化 |
| :--- | :--- | :--- | :--- |
| **T0** | 單一弱誘餌 | 正常誘捕頁面、可存取退出連結 | 僅串流事件；不延遲、不送 Webhook |
| **T1** | ≥ 2 個獨立訊號 + 強訊號 | 鎖定一個預烘焙世界；200–800 ms 抖動 | OCSF Informational |
| **T2** | 先前 T1+ 的一致性探測／陷阱感知 | 鎖定帳本；確定性死路（403、過期 JWT、維護訊息） | OCSF Low；SQLite IoC；輪替提示 |
| **T3** | 先前 T2+ 且回合預算（≥ 10）＋分數／訊號 | 重度泥沼延遲 + 串接假 staging API；掃描停留於此 | OCSF Medium；HMAC Webhook；EDL 啟用 |
| **T4** | **主動利用、憑證嘗試或設定的樞轉路徑** | 透過 `ngx.exit(444)` 無聲中斷 TCP | OCSF High；升級 Webhook；IoC 啟用 |

預設 `t4_policy: exploit_only` 會把列舉留在 T1–T3；單純 200 路徑掃描不會單獨觸發 T4。只有舊版 `t4_policy: volume` 才使用 `turns >= t4_min_turns`。

### 訊號

| 訊號 | 權重 | 範例 |
| :--- | ---: | :--- |
| 誘餌（canary） | 1 | `/robots.txt` 分支、`/api/v2/debug/`、`/internal-staging/`、`/legacy-admin/` |
| 路徑深度 | 1 | ≥ 3 段，或 URI 長度 > 40 |
| 節奏（cadence） | 1 | 10 秒內 ≥ 8 次請求（可設定） |
| 工具特徵 | 1 | python/curl/wget/go-http/headless/掃描器 UA |
| 方法異常 | 1 | 對靜態誘餌使用寫入方法 |
| 陷阱探測 | 3 | `validate`／一致性路徑、`verify`/`cachebuster` 參數、僅誘餌路徑上的 `_`/`check` 參數、T1+ 的 HEAD/OPTIONS |
| 主動利用 | 4 | 誘餌上的寫入／憑證 POST、路徑穿越、注入標記、空位元組（URI、參數或 POST 主體） |
| 樞轉嘗試 | 4 | 設定的真實生產前綴 |

**強訊號**（誘餌、節奏、陷阱探測、主動利用、樞轉）可避免只憑工具特徵與路徑深度就升級。主動利用與樞轉是預設原則下唯一可直接跳到 T4 的訊號。通用 cachebuster 參數（`?_=`、`?check=`）只在誘餌路徑上計分，一般瀏覽器流量不會因此升級；T0 登入頁僅為展示（無可提交表單），避免好奇的人類被引向會導致整個 IP 被 T4 的憑證 POST。

### 影子世界

baker 會產生一致的帳本、入口頁面、合成 JWT/API token、串接 staging JSON 與設定。每個世界都通過 schema 驗證並附 SHA-256 清單。邊緣在啟動時把產物預載到共享記憶體；請求處理程序不讀取檔案系統。

頁面所見的主機名取自 bake 時的「世界區域與品牌」設定 `configs/world.json`（`make init` 會從 `configs/world.example.json` 建立，可編輯）：

| 鍵 | 預設 | 作用 |
| :--- | :--- | :--- |
| `domain` | 未設定 → `.mirage.invalid` | 世界所在的區域。設為**你擁有**的網域（如 `example.com`）可提升真實感，主機名變為 `<prefix>.<org-slug>.<domain>`；絕不要指向他人網域。 |
| `organization` | 程序化產生 | 頁面與主機名中的品牌（如 `Acme Corp`），可模擬「你自己」的 staging 洩漏。 |
| `staging_host` / `service` | 程序化產生 | 可選的主機前綴／服務名覆寫。 |

`.mirage.invalid` 是 RFC 2606 保留區域，永遠無法解析：攻擊者轉向「洩漏主機」會落空，也不會誤傷真實基礎設施——但對成熟的代理而言是明顯的蜜罐特徵。改用你自己擁有的網域既能更可信、也依然安全；區域會記錄在每個帳本（`world_zone`）中，bake 時拒絕區域外的主機名。

### 故障行為

- **Valkey 中斷：** 邊緣以共享記憶體繼續服務；hydration/XADD 有界且 fail-open。
- **邊緣重啟：** 行為者層級／種子與 IP 下限會從 Valkey 還原。
- **世界缺失：** 內建、對人類安全的備援世界可讓邊緣繼續運作。
- **Webhook 中斷：** 持久化重試，之後進入死信；不影響 API/邊緣。
- **Vector 中斷：** OCSF 持續在磁碟輪替；Vector 之後追上。

---

## 整合

建議且不降級能力的方式，是使用**專用誘捕網域**：

```sh
TLS_HOSTNAME=deception.example.com \
EDGE_BIND_IP=10.30.0.20 \
EDGE_HTTPS_PORT=443 \
make setup
```

接著建立一筆 DNS 記錄：

```text
deception.example.com.  A  10.30.0.20
```

MirageGate 對該網域擁有 `/`，因此完整世界、`robots.txt`、`sitemap.xml`、T0–T4 與 T4 中斷都能運作。也可以把既有 Nginx/Traefik/Cloudflare 虛擬主機指向它；詳見 [docs/INTEGRATION.md](docs/INTEGRATION.md) 與 [deploy/nginx-miragegate.conf.example](deploy/nginx-miragegate.conf.example)。記得覆寫 `X-Forwarded-For`，並只在 `trust_proxy_cidrs` 中信任代理位址。

透過 `base_path` 把 MirageGate 掛在正式主機的路徑前綴下是**完整能力**：設定如 `base_path: /staging`，只把該前綴路由到邊緣，完整世界（入口、誘餌、串接 API、泥沼、T4 中斷）都在其下運行，`sid` Cookie 限定於前綴，退出連結指向真實正式環境根目錄。唯一的物理限制是網域根部的 `robots.txt`/`sitemap.xml` 仍屬正式環境——在正式 robots.txt 加入 `Disallow: /staging/` 即可保留爬蟲誘餌。詳見 [docs/INTEGRATION.md](docs/INTEGRATION.md)。

---

## 專案結構

```text
compose.yaml              四個即時容器 + 資料卷初始化
compose.e2e.yaml          僅供 E2E 的覆寫（關閉試跑、模擬 Webhook）
compose.baker.yaml        氣隙 deterministic/slm baker profiles
configs/                  唯讀執行設定、Valkey 設定/ACL、Vector
edge/                     OpenResty 設定、Dockerfile、Lua 模組
ioc-engine/               Go 服務、SQLite、API、Webhook、OCSF
baker/                    世界產生器、JSON schema、範本
deploy/                   Nginx 整合範例（專用誘捕網域）
siem-rules/               Sigma 規則 + SIEM 關聯查詢
scripts/                  init、setup/info、bake、compose、防火牆、隔離、lint
tests/                    Go/Python 單元測試、完整 E2E、基準測試
worlds/                   產生的世界（gitignored）
certs/                    產生的 TLS 憑證（gitignored）
docs/                     整合、設計決策、驗證報告
```

---

## 設定

### 環境變數（`.env`）

由 `make init` 產生；範例見 [.env.example](.env.example)。

| 變數 | 預設 | 用途 |
| :--- | :--- | :--- |
| `EDGE_BIND_IP` | `0.0.0.0` | 邊緣發佈位址；正式環境請限制在 DMZ 介面 |
| `EDGE_HTTP_PORT` | `8080` | 主機連接埠 → 邊緣 8080 |
| `EDGE_HTTPS_PORT` | `8443` | 主機連接埠 → 邊緣 8443（直連時可設 443） |
| `TLS_HOSTNAME` | `miragegate.invalid` | 憑證主機名與安裝摘要 |
| `MGMT_BIND_IP` | `127.0.0.1` | Pull API 綁定位址 |
| `VALKEY_PASS` / `VALKEY_HEALTH_PASS` / `IOC_VALKEY_PASS` | 自動產生 | ACL 密碼 |
| `IOC_API_BEARER_TOKEN` | 自動產生 | Pull API Bearer token（常數時間比對） |
| `WEBHOOK_HMAC_SECRET` | 自動產生 | Webhook HMAC-SHA256 簽章密鑰 |
| `MIRAGE_DRY_RUN` | `true` | `true` = 只評分/觀察；不延遲、不 444 |
| `MIRAGE_ALLOWLIST_CIDRS` | loopback/範例 | 與設定檔允許清單聯集 |
| `MIRAGE_SESSION_SALT` | 自動產生 | 穩定且保護隱私的行為者鍵值鹽 |
| `MIRAGE_TRUST_PROXY_CIDRS` | 空 | 只有這些對端可提供 `X-Forwarded-For` |
| `MIRAGE_WORLDS` | `4` | `make bake` 產生的世界數量 |

### 執行策略（`configs/miragegate.example.yaml`）

首次 `make init` 會複製為 `configs/miragegate.yaml`。主要設定：

| 區段 | 內容 |
| :--- | :--- |
| `thresholds` | T1/T2/T3/T4 分數、獨立訊號下限、回合預算、工作階段 TTL、節奏窗、T1/T3 延遲、Webhook 冷卻 |
| `t4_policy` | `exploit_only`（預設）或舊版 `volume` |
| `pivot_prefixes` | 應觸發 T4 的真實生產路徑前綴 |
| `exit_url` | 人類安全退出連結的目標（`/` = 誘捕根；可設真實站點） |
| `base_path` | `/` = 專用網域；乾淨前綴（如 `/staging`）= 正式路徑下的完整世界 |
| `allowlist_cidrs` | 繞過評分與遙測的用戶端 |
| `crawler_allowlist` | 非探測路徑可豁免的 UA token（可被偽造，見限制） |
| `trust_proxy_cidrs` | 可提供 `X-Forwarded-For` 的對端 |
| `webhooks` | 唯讀目標、逾時、最大重試、退避基數、私有目標測試旗標 |
| `feeds` | IoC TTL 與 EDL 筆數上限 |
| `api` | Pull API 監聽位址 |

baker 的世界品牌／區域在 `configs/world.json`（與執行期策略分離，僅烘焙進產物，請求時從不讀取）。

邊緣讀取渲染後的 JSON（`configs/edge-config.json`），因為 LuaJIT 沒有 YAML 解析器。轉譯器使用 PyYAML 與 Go 設定載入器保持完全一致（無依賴的回退解析器遇到嚴格子集之外的輸入會直接失敗），兩半系統絕不會默默執行不同策略。Webhook 目標**只**從這個唯讀檔案載入，無法透過 API 修改。

---

## Pull API

所有 `/api/*` 都需要 `Authorization: Bearer <IOC_API_BEARER_TOKEN>`；比對採用 SHA-256 摘要的常數時間比較。管理 API 的 `/healthz` 僅在回環綁定位址上公開；邊緣沒有公開的健康端點。

| 端點 | 說明 |
| :--- | :--- |
| `GET /healthz` | 管理 API 存活檢查（回環） |
| `GET /api/v1/iocs` | JSON IoC，可篩選 |
| `GET /api/v1/iocs?format=stix` | STIX 2.1 bundle |
| `GET /api/v1/iocs/{ip}` | 單一 IoC 與累積證據 |
| `GET /api/v1/iocs/{ip}/events?limit=100` | 唯讀請求證據，最新在前 |
| `GET /api/v1/feeds/edl.txt` | 啟用中的 IP，每行一筆 |

`/api/v1/iocs` 查詢參數：

| 參數 | 值 | 預設 |
| :--- | :--- | :--- |
| `min_tier` | T0–T4 | 全部 |
| `since` | RFC3339 | 24 小時前 |
| `active` | `true`/`false` | false |
| `format` | `json`/`stix` | JSON |
| `limit` | 1–1000 | 500 |

```sh
TOKEN=$(grep '^IOC_API_BEARER_TOKEN=' .env | cut -d= -f2-)

# 自某個 RFC3339 時間起、啟用中的高層級行為者
curl -s -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:9090/api/v1/iocs?min_tier=T3&since=2026-01-01T00:00:00Z&active=true'

# STIX 2.1 bundle
curl -s -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:9090/api/v1/iocs?format=stix'

# 純文字 EDL，每行一個 IP
curl -s -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:9090/api/v1/feeds/edl.txt'
```

JSON 範例：

```json
{"count": 1, "iocs": [
  {"ip": "203.0.113.7", "tier": "T3", "previous_tier": "T2",
   "first_seen": "2026-12-06T10:00:00Z", "last_seen": "2026-12-06T10:03:00Z",
   "active": true, "seed": "seed_02", "confidence": 75,
   "rotation_hint": true}
]}
```

`signals` 是最後一次請求的訊號；`signal_counts` 是累積次數；`last_escalation` 記錄升級觸發的請求；事件證據保留 30 天。

### Webhook

只在狀態轉換時 POST（首次 T3、T4 升級），具每 IP／每層級冷卻、有界指數退避（最多 5 次重試）、SQLite 持久化與死信狀態。

```json
{"event": "miragegate.state_transition", "ip": "203.0.113.7",
 "tier": "T3", "previous_tier": "T2", "session_id": "...",
 "seed": "seed_02", "uri": "/api/v2/debug/tokens/validate",
 "signals": "canary,cadence,tooling,trap_probe", "score": 7,
 "rotation_hint": true, "timestamp": 1796552891}
```

標頭：

```text
X-MirageGate-Timestamp: <unix-seconds>
X-MirageGate-Signature-256: sha256=<hex hmac of timestamp + "." + body>
```

請以常數時間比較驗證，並拒絕過期時間戳：

```python
import hashlib, hmac
expected = "sha256=" + hmac.new(
    secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256
).hexdigest()
ok = hmac.compare_digest(expected, received_signature)
```

### OCSF 與 STIX

OCSF 告警為 `Detection Finding`，`class_uid 2004` / `type_uid 200401`，`metadata.version "1.10.0"`；嚴重度 T1→Informational、T2→Low、T3→Medium、T4→High，包含來源 IP、observables，以及帶有層級／分數／訊號／種子的 `unmapped` 區塊。STIX 輸出為 `bundle--uuid`，內含 `indicator--uuid` 物件，`spec_version 2.1` 與 IPv4 pattern。

---

## 維運

| 指令 | 用途 |
| :--- | :--- |
| `make setup` | 全新安裝：init + bake + up + info（重設資料卷） |
| `make info` | 顯示實際網址、DNS 步驟與試跑狀態 |
| `make init` | 產生／輪替密鑰、ACL、邊緣 JSON 與 TLS 憑證 |
| `make recreate` | 套用新密鑰／設定，保留資料卷 |
| `make up` / `make down` | 啟動／停止（**down 保留資料卷**） |
| `make down-v` | 停止並刪除資料卷（破壞性） |
| `make logs` | 跟隨所有即時日誌 |
| `make bake` / `make bake-slm` | 決定性／llama.cpp 世界 |
| `make test` | Go、Python、Lua 語法＋單元、Vector、OpenResty 檢查 |
| `make e2e` | 完整容器 T0–T4 + Webhook／feed 測試 |
| `make e2e-base-path` | 正式路徑前綴完整能力測試 |
| `make verify-isolation` | 執行期邊界檢查 |
| `make benchmark` | 即時記憶體／CPU／延遲量測 |
| `make loadtest` | 對邊緣的持續並行負載測試 |
| `make firewall-apply` / `make firewall-check` | 主機 DMZ 出口鎖（需 root） |

### TLS

`make init` 會為 `TLS_HOSTNAME`（預設 `miragegate.invalid`）建立自簽憑證。若要直連誘捕網域，請設定 `TLS_HOSTNAME` 與 `EDGE_HTTPS_PORT=443`（可在 `make setup` 前用環境變數指定）。以符合主機名的真實憑證取代 `certs/tls.crt`/`tls.key` 後執行 `make recreate`；主機名變更時重新執行 `make init`。主機上的私鑰保持 0600，資料卷初始化會複製成 UID 10001 擁有的 0400 檔案。

### 密鑰與狀態

`make init` 會輪替所有產生的密鑰，**但保留工作階段鹽**（輪替鹽會使所有行為者的層級／種子失效；刪除 `MIRAGE_SESSION_SALT` 行可顯式輪替）。用 `make recreate` 套用（保留資料卷），或 `make setup` 完整重設。若主機疑似遭攻陷，建議完整重設並重新簽發。

需要保留 IoC 歷史時，備份兩個狀態資料卷：

```sh
docker run --rm -v miragegate_sqlite_data:/data:ro -v "$PWD":/backup \
  busybox tar czf /backup/miragegate-sqlite.tgz -C /data .
docker run --rm -v miragegate_ocsf_logs:/data:ro -v "$PWD":/backup \
  busybox tar czf /backup/miragegate-ocsf.tgz -C /data .
```

### 主機防火牆

在 Linux DMZ 主機上，堆疊啟動後（以及 Docker daemon 重啟後）套用出口鎖：

```sh
sudo ./scripts/harden-dmz-firewall.sh apply
sudo ./scripts/harden-dmz-firewall.sh check
```

此腳本限制 MirageGate 容器的出口（涵蓋邊緣的兩個來源網段；不開放通用 DNS）。內部 SIEM 可用 `MIRAGE_SIEM_ALLOW_CIDRS="10.20.0.5/32,..."` 例外放行；Docker 重啟後的持久化參見 `deploy/miragegate-firewall.service`。腳本不會動態封鎖攻擊者 IP；後者屬於 EDL／Webhook 整合的責任。

---

## SIEM 與可觀測性

- OCSF NDJSON 寫入 `ocsf_logs` 資料卷，Vector 以唯讀方式讀取。在 `configs/vector.yaml` 啟用需要的磁碟緩衝輸出。
- 只啟用實際需要的 sink（Splunk HEC、Elastic/OpenSearch、Sentinel、Chronicle 或 OTLP）；主控台 sink 預設開啟。
- 入門 Sigma 規則與關聯查詢在 [siem-rules/](siem-rules/)。
- EDL 為 pull 模式。若要自動封鎖，需由接收端讀取 EDL 或 T3/T4 Webhook，再呼叫 WAF／防火牆 API。

MirageGate 只在自己的邊緣於 T4 中斷連線，不會自行修改正式環境 WAF。

---

## 測試

| 指令 | 涵蓋範圍 |
| :--- | :--- |
| `make test` | Go `-race` + vet、baker schema／一致性／權限測試、轉譯器 YAML 一致性測試、Lua 語法**與 Lua 單元測試**（訊號/IP/XFF/清洗）、Vector 驗證、OpenResty `-t` |
| `make e2e` | 26 項容器檢查：允許清單、T0、Cookie 复用、T0 展示型登入、cachebuster 誤報回歸、T1/T2 一致性、重啟＋並行探測單調性、T3 串接／泥沼、T4 主動憑證嘗試、EDL/STIX、HMAC Webhook、Vector OCSF、Valkey fail-open |
| `make e2e-base-path` | 15 項檢查：`/staging` 下完整世界、前綴所有權、連結／串接／robots 重錨定、前綴 Cookie、正式環境退出、T0–T4 階梯、完整 URI 遙測 |
| `make verify-isolation` | 25 項檢查：唯讀根檔案系統、能力丟棄、網路分段、API 不可達、唯讀掛載、ACL 拒絕、API 僅 loopback |
| `make benchmark` | 總記憶體、各容器 CPU、邊緣／API p50/p95、模擬代理回合 |
| `make e2e` 指紋檢查 | 無 `Server` 標頭、無 nginx／產品標記、robots/sitemap 絕對且可快取無 Cookie、無合成泥沼註解 |
| `make loadtest` | 持續並行：良性 T0 p95 < 250 ms、T1 抖動預算、零 5xx／連線錯誤 |

目前證據與精確數字：[docs/VERIFICATION.md](docs/VERIFICATION.md)。

---

## 效能

參考環境（8 vCPU / 16 GB，Docker 26.1.5，四個即時容器）：

| 指標 | 數值 |
| :--- | :--- |
| 即時容器總記憶體 | **141.4 MiB**（目標上限 300 MiB） |
| 最大服務 | Vector 約 105.5 MiB（上限 128 MiB） |
| 邊緣 `/` | p50 0.28 ms / p95 0.44 ms |
| API `/healthz` | p50 0.33 ms / p95 0.47 ms |
| T1 延遲 | 200–800 ms |
| T3 延遲 | 約 4.0 秒 |
| T4 | 主動利用／樞轉時無聲 TCP 中斷 |

在你的主機執行 `make benchmark`；總記憶體超過 300 MiB 或健康檢查 p95 超過 100 ms 會失敗。執行 `make loadtest` 驗證持續並行（良性 T0 p95 須低於 250 ms，且零 5xx／連線錯誤）。Vector 是主要記憶體使用者；高流量 SIEM sink 請調整其上限。

---

## 疑難排解

| 症狀 | 可能原因 | 處理 |
| :--- | :--- | :--- |
| `{"error":"blocked",...}`（403） | 用戶端 IP 已到 T4，且試跑模式開啟 | 等待 1 小時 TTL、改用新來源 IP，或 `make setup` 重設 |
| 空回應／`444` | T4 主動利用／樞轉且 `MIRAGE_DRY_RUN=false` | 這是預期的 圍堵；換 IP 或重設狀態 |
| `403 not_available` | T1 死路 | 繼續升級或重設；這不是伺服器錯誤 |
| 瀏覽器憑證警告 | 自簽誘捕憑證 | 換憑證，驗證期間可用 `-k` |
| 用戶端 IP 顯示代理／`172.30.10.1` | XFF 未覆寫或代理未受信任 | 設定 `proxy_set_header X-Forwarded-For $remote_addr` 與 `trust_proxy_cidrs` |
| 設定檔 `permission denied` | 綁載入檔案權限 | 執行 `make init`（會 chmod 唯讀設定） |
| Valkey `NOAUTH`／`WRONGPASS` | 密鑰已變更但容器未重建 | `make init && make recreate` |
| 8080/8443/9090 已被占用 | 主機連接埠衝突 | 修改 `EDGE_HTTP_PORT`／`EDGE_HTTPS_PORT`／`MGMT_BIND_IP` |
| Vector 接近記憶體上限 | sink 流量過大 | 保留磁碟緩衝、提高 `mem_limit` 或減少 sink |
| 找不到世界 | 尚未 bake | `make bake` |

---

## 常見問題

**需要外部自動化工具嗎？**  
不需要。MirageGate 可獨立運作；SIEM/WAF 整合是選用的 pull／webhook 模式。

**請求路徑會呼叫 LLM 嗎？**  
不會。世界在離線烘焙；選用的 SLM baker 只在烘焙時使用本機 GGUF，失敗時回退到決定性輸出。

**需要 GPU 嗎？**  
不需要。決定性模式只使用 CPU，數秒完成；SLM 為選用。

**會自動封鎖 IoC 嗎？**  
T4 時會在自己的邊緣中斷連線（關閉試跑時），T3+ 會啟用 EDL／STIX／Webhook 指標；但不會修改你的 WAF／防火牆。需由 SIEM/WAF 消費 EDL 或 Webhook 才能在其他位置封鎖。

**可以內嵌在正式流量前嗎？**  
不建議。請使用專用誘捕網域，或只路由誘捕分支；內嵌會讓誘捕邊界與正式信任邊界重合。

**可以共用主機名與路徑前綴嗎？**  
可以——完整能力。設定 `base_path: /staging`（任意乾淨前綴），只把該前綴路由到邊緣，整個世界、層級評分、Cookie 隔離與 T4 中斷都在其下運行。網域根部的 `robots.txt`/`sitemap.xml` 仍屬正式環境（HTTP 語義）；前綴版本在 `/staging/` 下提供，正式 robots.txt 中的 `Disallow: /staging/` 行保留爬蟲誘餌。

**支援 ARM64 嗎？**  
釘選映像是多架構；參考執行為 amd64。正式使用前請在目標架構建置與測試。

**狀態存在哪裡？**  
SQLite WAL 在 `sqlite_data`、OCSF 在 `ocsf_logs`、工作階段／串流在 `valkey_data`、Vector checkpoint 在 `vector_buffer`。

**如何清除被阻擋的測試 IP？**  
`make setup` 會重設資料卷與狀態；也可以等待行為者／IP TTL 到期。持續請求會刷新滑動 TTL。

---

## 上線檢查清單

- [ ] 部署在專用 DMZ VM/VLAN；不要與正式環境共置。
- [ ] 使用專用誘捕網域與真實 TLS 憑證。
- [ ] 將 `EDGE_BIND_IP` 設為 DMZ 介面，不要綁定所有介面。
- [ ] `MGMT_BIND_IP` 保持 loopback 或管理 VLAN。
- [ ] 把授權掃描器／監控加入允許清單；絕不要加入代理。
- [ ] 在代理覆寫 `X-Forwarded-For`，並設定 `trust_proxy_cidrs`。
- [ ] 套用主機 `DOCKER-USER` 出口鎖。
- [ ] 先以試跑模式驗證 T0/T1/T2 與 API 中的真實用戶端 IP。
- [ ] 設定一個 SIEM sink，必要時設定 EDL／Webhook 封鎖接收端。
- [ ] 設定 `MIRAGE_DRY_RUN=false`，並在受控測試中驗證 T3/T4。
- [ ] 若需保留 IoC 歷史，備份 `sqlite_data` 與 `ocsf_logs`。
- [ ] 安排密鑰輪替與憑證更新。

## 資料生命週期

| 資料 | 位置 | 預設保留 |
| :--- | :--- | :--- |
| 行為者層級、種子、IP 下限 | 共享記憶體 + `valkey_data` | 1 小時滑動工作階段 TTL |
| IoC | `sqlite_data` + Pull API/EDL/STIX | 最後出現後 24 小時刪除 |
| 請求證據（`ioc_events`） | `sqlite_data` | 30 天，上限 100 萬行 |
| OCSF 告警 | `ocsf_logs` | 10 MB × 3 個輪替檔案 |
| Webhook 冷卻／歷史 | SQLite | 7 天 |
| Webhook 已發送／死信 | SQLite | 7 天 |
| 容器日誌 | Docker json-file | 10 MB × 3 |
| 世界／憑證 | `worlds/`／`certs/` | 直到 `make clean`／被取代 |

預設值可在 `configs/miragegate.example.yaml` 與 `configs/vector.yaml` 調整；邊緣工作階段 TTL 也會渲染到 `configs/edge-config.json`。

## 安全性

完整威脅模型、強化矩陣、SSRF 防禦、清理、允許清單注意事項與維運檢查清單見 [SECURITY.md](SECURITY.md)。關鍵不變量：

- T1 前至少兩個獨立訊號；層級單調；T2 帳本鎖定。
- 無即時 LLM、無主動反制、無提示注入內容。
- 非 root UID、唯讀根檔案系統、能力丟棄、分段內部網路。
- 無伺服器指紋：移除 `Server` 標頭、替換 nginx 預設錯誤頁、robots/sitemap 使用絕對 URL 且不設 Cookie、無合成泥沼標記、依部署變化措辭、TLS 啟用 HTTP/2。
- 最小權限 Valkey ACL；Webhook 目標僅來自唯讀設定。
- Lua 與 Go 雙層遙測清理。
- 人工退出連結；`sitemap.xml` 不含誘捕路由。

## 限制

- 爬蟲允許清單依賴 User-Agent；會偽造的攻擊者可藉此避開泥沼延遲。若不可接受，請移除 `crawler_allowlist`，並以網路層過濾真正的爬蟲 IP。
- 內附憑證為自簽且明確為誘捕用途。
- 主機出口隔離（`DOCKER-USER`）需要 root，且 Docker daemon 重啟後需重新套用。
- Vector 記憶體上限（128 MB）刻意偏緊；大量 SIEM sink 流量請使用磁碟緩衝並提高上限。
- IP 層級歸因可能合併 NAT 使用者；IP 下限可能升級共用出口。自動封鎖前請先檢視 crossover 規則。
- 路徑前綴整合透過 `base_path` 提供完整能力；僅網域根部 `robots.txt`/`sitemap.xml` 仍屬正式環境（前綴版本照常提供，正式 `Disallow:` 行保留誘餌）。

## 文件

- [ARCHITECTURE.md](ARCHITECTURE.md) — 元件／資料流／狀態機細節
- [SECURITY.md](SECURITY.md) — 威脅模型、強化與限制
- [docs/INTEGRATION.md](docs/INTEGRATION.md) — 專用網域、Nginx、用戶端 IP
- [docs/DECISIONS.md](docs/DECISIONS.md) — 設計審查決議與精確策略
- [docs/VERIFICATION.md](docs/VERIFICATION.md) — 已執行的測試與基準證據
- [design.md](design.md) — 原始藍圖
- [citique.md](citique.md) — 建置前批評與對應實作

## 授權

Apache License 2.0，詳見 [LICENSE](LICENSE)。
