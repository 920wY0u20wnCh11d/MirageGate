<div align="center">

<img src="docs/assets/miragegate-icon.jpg" alt="MirageGate" width="128" />

# MirageGate

## 專案署名

**澳門網絡安全暨奪旗競賽協會**（Macau Cyber Security and Capture The Flag Association）

[GitHub](https://github.com/mocsctf/) · [協會網站](https://mocscctf.com)

---

**低成本、自維護的誘捕邊界 —— 在偵察階段及早發現自動化掃描與 AI 攻擊代理**

[![License](https://img.shields.io/badge/license-Apache--2.0-2dd4bf.svg)](LICENSE)
[![Stack](https://img.shields.io/badge/stack-OpenResty%20%C2%B7%20Valkey%20%C2%B7%20Go%20%C2%B7%20Vector-3b82f6.svg)](docs/ARCHITECTURE.zh-TW.md)
[![Live LLM](https://img.shields.io/badge/live%20LLM-none%20%28deterministic%29-0f172a.svg)](docs/DECISIONS.zh-TW.md)
[![Footprint](https://img.shields.io/badge/footprint-~136%20MiB%20RSS-6366f1.svg)](docs/TESTING.zh-TW.md)
[![Live Report](https://img.shields.io/badge/live%20report-ARTeX%20%C3%97%20MirageGate-fb7185.svg)](https://920wy0u20wnch11d.github.io/MirageGate/index.zh-CN.html)

[English](README.md) | **繁體中文** | [简体中文](README.zh-CN.md)

</div>

> **一句話認識 MirageGate：** MirageGate 部署於專用誘捕網域或正式站點的 staging 子路徑上，用於在攻擊者進入漏洞利用*之前*捕獲自動化掃描器與自主 AI 偵察代理。它將可疑探測導向確定性、預先烘焙的影子世界以**拖慢攻擊節奏並持續消耗對手的算力與 Token 預算**，再將高信賴度 IoC 自動推送至 IM、SIEM 與 WAF——全程**無即時 LLM**、低規格 VPS 即可長期自維護運行，且對誤入人類嚴格安全。

---

## 核心目標

### 1. 針對自動化偵察與 AI 代理的非對稱成本壓制
- **極致低成本**：在 1–2 GB 記憶體的入門級 VPS 上即可流暢運行（穩態約 135–270 MiB 記憶體），無需 GPU，請求路徑中**絕不呼叫即時 LLM**，零持續推理帳單。
- **消耗對手並拖慢攻擊**：將掃描器與 AI 代理鎖定在前後一致的預烘焙影子世界中，透過漸進式非阻塞摩擦（`T1` 抖動 → `T2` 逐位元組一致死路 → `T3` 分塊泥沼延遲 + 串接 staging API → `T4` 靜默斷線）不斷消耗攻擊者的推理回合、時間與 API 預算。

### 2. 零指紋、高擬真誘捕
- **隱蔽且可信**：`HOST_GUARD=enforce` 對未知 `Host` 僅回應裸 `ok` 以抵禦虛擬主機掃描，移除 `Server` 標頭與 nginx/產品特徵；支援操作者自有 `WORLD_DOMAIN` / `WORLD_ORGANIZATION`、內建主題（`WORLD_THEME`）、逐種子路由葉名隨機化，以及基於 OpenUI 的離線 AI 誘捕頁面設計工作流（`make openui-prompt`）。
- **對人類安全且自維護**：純被動防禦（每頁保留可見退出連結、僅含過期合成憑證、無利用載荷與提示詞注入），搭配有界 Valkey（`allkeys-lru`）、24 小時 IoC 自動過期、SQLite 證據自動裁剪與 fail-open 遙測。

### 3. 高信賴度威脅情資與自動化聯防
- **在偵察階段辨識 AI 攻擊**：透過多訊號誘餌鏈評分、單調遞增行為者層級、基於證據的信賴度分級與用戶端行為歸因（`agent_like` 與 `scanner_like`），把真實威脅與網際網路背景雜訊區分開來。
- **無人值守告警與封鎖**：經由 Bearer Pull API、EDL、STIX 2.1、OCSF（`Vector` → SIEM）、HMAC 簽章多管道 IM/SOC 告警（`notify-relay`）、僅在變更時觸發的下游 WAF/防火牆同步（`waf-sync` → Cloudflare、CrowdSec、`nftables`、Nginx）與主機健康看門狗（`health_watch`）完成閉環。

---

## 實戰案例報告：捕獲並拖垮 AI 滲透代理

對一次真實自主滲透測試代理（**ARTeX 任務 #17**）探測 MirageGate 誘餌的 95 筆邊緣事件互動式復盤 —— **[檢視線上互動式報告 ↗](https://920wy0u20wnch11d.github.io/MirageGate/index.zh-CN.html)**（[English Report ↗](https://920wy0u20wnch11d.github.io/MirageGate/)）。

<p align="center">
  <a href="https://920wy0u20wnch11d.github.io/MirageGate/index.zh-CN.html">
    <img src="docs/assets/report-overview-zh.png" alt="MirageGate × ARTeX 捕獲復盤報告預覽" width="820" />
  </a>
</p>

| 指標 | 實測結果 |
| :--- | :--- |
| **首次分層速度（`T1`）** | 第 1 筆觀測請求即觸發 |
| **捕獲升級速度（`T1 → T4`）** | 首次除錯 `GET` 後僅 **6 秒** —— 第 **1 次寫入請求**（`POST`，8 分 / 5 個獨立訊號）直接躍升 `T4` |
| **捕獲後遏制率** | **75 / 81 次請求靜默丟棄（92.6%）** —— 零攔截頁、減少約 1.3 MB 回應流量 |
| **消耗與放棄時長** | 誘餌停留 **29 分 27 秒**，代理誤判「Cloudflare 502 上游當機」並停滯 **4 小時 00 分 59 秒**，**0 項有效發現** |

---

## 一覽

| 元件 | 說明 |
| :--- | :--- |
| 即時堆疊 | `edge`（OpenResty/Lua）、`valkey`、`ioc-engine`（Go）、`vector`（+ 可選 `notify-relay` 與 `waf-sync`） |
| 入口 | `:8080` HTTP、`:8443` TLS + HTTP/2；支援 IPv4 / IPv6 |
| 管理 | 僅回環 Pull API `127.0.0.1:9090`（Bearer Token）、Prometheus `/metrics`、`make status` / `make unban` |
| 資源佔用 | 參考執行總計 135.9 MiB RSS（含中繼與 WAF 同步共 608 MiB 硬上限） |
| 影子世界 | 預設 4 個確定性種子（`worlds/seed_XX`，JSON Schema 驗證、SHA-256 清單、OpenUI 範本） |
| 回應階梯 | `T0` 觀察 · `T1` 鎖定 + 抖動 · `T2` 死路 · `T3` 泥沼 + 串接 API · `T4` 主動利用/樞轉時斷線 |
| 偵測與輸出 | 多訊號評分、IP/前綴下限、信賴度帶、`agent_like`/`scanner_like`、EDL、STIX 2.1、OCSF、HMAC Webhook |

---

## 快速開始

環境需求：Docker Engine 24+ / Compose v2、Python 3.10+（主機工具與測試）、OpenSSL、空閒連接埠 `8080`/`8443`/`9090`。

```sh
make setup          # init + bake + up，印出誘捕網址與 DNS 設定步驟
make info           # 網址、試跑狀態、指紋警告
```

`make setup` 會重設容器與資料卷。日常變更請使用 `make init && make recreate`（保留既有強密鑰與資料卷），使用 `make status` / `make unban IP=<ip>` 進行即時排查與解封，`make down` 停止服務並保留資料（`make down-v` 會刪除資料卷）。

將 DNS 記錄指向 DMZ 主機並驗證：

```sh
curl -k https://<誘捕網域>/robots.txt     # 誘捕分支
curl -k https://<誘捕網域>/sitemap.xml    # 零誘捕路由
```

> **先以試跑模式啟動。** 確認路由、真實用戶端 IP 透傳與允許清單無誤後，再設定 `MIRAGE_DRY_RUN=false`。MirageGate 不是內聯代理：請分配專用誘捕網域（或以 `base_path` 掛載正式站點子路徑），讓正式業務維持獨立邊界。

---

## 工作原理

```text
不可信流量 ──▶ edge（主機守衛、多訊號評分、鎖定影子世界、泥沼/斷線）
                 │  Valkey 事件串流（盡力、有界、fail-open）
                 ▼
               ioc-engine（SQLite、Pull API、EDL/STIX、OCSF、HMAC Webhook）
                 ├──▶ Vector        ──▶ SIEM（Splunk / Elastic / Sentinel / Chronicle / OTLP）
                 ├──▶ notify-relay  ──▶ IM 與 SOC（Telegram / Slack / Discord / Teams / PagerDuty / ...）
                 └──▶ waf-sync      ──▶ WAF 與防火牆（Cloudflare / CrowdSec / nftables / Nginx）
```

`T0` 僅觀察；`T1` 需 ≥ 2 個獨立訊號，鎖定一個世界並加入抖動；`T2` 傳回逐位元組一致的死路；`T3` 啟用泥沼延遲並露出串接 staging API；`T4` 對主動利用或憑證嘗試靜默斷線。訊號、轉移條件與回應矩陣見 [docs/ARCHITECTURE.zh-TW.md](docs/ARCHITECTURE.zh-TW.md)，策略依據見 [docs/DECISIONS.zh-TW.md](docs/DECISIONS.zh-TW.md)。

世界內容完全合成：憑證恆為過期/無效，主機名限定在你控制的區域內（預設 RFC 2606 `.internal.invalid`；可在 `.env` 或 `configs/world.json` 設定 `WORLD_DOMAIN` / `WORLD_ORGANIZATION` / `WORLD_THEME`，也可透過 `make openui-prompt` 離線用 AI 設計自訂 OpenUI 誘捕頁面）。可選的 `WORLD_ROUTE_RANDOMIZATION=true` 會依種子變化 debug/deploy 葉路徑同時保持評分前綴穩定，詳見 [docs/ROUTE_RANDOMIZATION.zh-TW.md](docs/ROUTE_RANDOMIZATION.zh-TW.md)。

---

## 設定

- **`.env`**：綁定位址、連接埠、TLS 主機名、產生密鑰（`make init`/`make render` 會保留既有強密鑰，僅 `make rotate-secrets` 顯式輪換）、`MIRAGE_DRY_RUN`、部署模式（`DEPLOY_MODE`/`BASE_PATH`/`EXIT_URL`）、主機守衛（`HOST_GUARD`/`ALLOWED_HOSTS`）、允許清單/可信代理 CIDR、IoC/工作階段保留期（`MIRAGE_IOC_TTL_HOURS`/`MIRAGE_SESSION_TTL_SECONDS`/`MIRAGE_EDL_MAX_ENTRIES`/`MIRAGE_IP_COOLDOWN_MINUTES`）、世界區域/品牌/主題/路由隨機化（`WORLD_*`）以及可選 SIEM/中繼/WAF 憑證；見 [.env.example](.env.example)。
- **`configs/miragegate.yaml`**：層級閾值、T4 策略、泥沼時長、允許清單、代理信任、Webhook 目標與 feed 上限。
- **`configs/world.json`**：離線 baker 的單次檢出世界區域、品牌、主題與 `route_randomization` 覆寫設定。
- **`configs/vector.yaml`**：帶磁碟緩衝的 OCSF SIEM sink 設定。
- **`configs/notify.toml`** *(可選)*：多管道 IM/SOC 通知中繼（`make notify-up`，支援 `state_transition`、`waf_sync`、`system_status` 依管道路由；見 [configs/notify.example.toml](configs/notify.example.toml)）。
- **`configs/waf-sync.toml`** *(可選)*：隔離式依變更同步的下游 WAF/防火牆連接器（`make waf-sync-up` 或主機 systemd 計時器；見 [configs/waf-sync.example.toml](configs/waf-sync.example.toml)）。

完整部署手冊（專用主機、正式路徑前綴、Cloudflare/CDN 後方、反向代理、健康看門狗與疑難排解）：[docs/OPERATIONS.zh-TW.md](docs/OPERATIONS.zh-TW.md)。

---

## 安全預設值

- `MIRAGE_DRY_RUN=true`：僅評分與輸出遙測，不泥沼、不斷線。
- `HOST_GUARD=enforce`：僅 `ALLOWED_HOSTS` 取得誘餌。其餘 `Host` 收到裸 `ok`，並產生有限流的狩獵觀測，誘捕層級不受影響。
- Webhook 目標預設為空；Pull API 必須攜帶 Bearer Token；管理 API 僅綁定回環位址（`127.0.0.1:9090`）。
- 預設允許清單僅包含 loopback/範例網段 —— 可加入授權掃描器，但**切勿**加入反向代理 IP。
- 非 root UID、唯讀根檔案系統、`cap_drop: ALL`、`no-new-privileges`、內部隔離 Docker 網路、最小權限 Valkey ACL。
- 零伺服器/平台指紋（移除 `Server` 標頭、無簽章錯誤頁、爬蟲檔案不設 Cookie、無合成泥沼標記）。

---

## 測試

```sh
make test              # Go -race/vet、Python（149 項測試）、Lua 語法+單元、Vector、OpenResty
make e2e               # 30 項容器檢查（T0–T4、feed、Webhook、fail-open、指紋）
make e2e-base-path     # 18 項完整功能 base_path 模式檢查
make verify-isolation  # 25 項執行期邊界/ACL 檢查
make benchmark         # 記憶體/延遲上限驗證
make loadtest          # 持續並行壓測
```

測試說明與參考數據：[docs/TESTING.zh-TW.md](docs/TESTING.zh-TW.md)。
⚠️ `make e2e` / `make e2e-base-path` 會重設命名資料卷（如需保留 IoC 歷史請先備份）。

---

## 文件

| 文件 | 內容 |
| :--- | :--- |
| [docs/OPERATIONS.zh-TW.md](docs/OPERATIONS.zh-TW.md) | 部署、代理、`base_path`、設定、API、Webhook、`notify-relay`、`waf-sync`、`health_watch`、SIEM 與排錯 |
| [docs/ARCHITECTURE.zh-TW.md](docs/ARCHITECTURE.zh-TW.md) | 拓撲、邊緣流水線、層級/訊號、世界、OpenUI 範本、事件與故障模式 |
| [docs/DECISIONS.zh-TW.md](docs/DECISIONS.zh-TW.md) | 策略決策與設計理由 |
| [docs/TESTING.zh-TW.md](docs/TESTING.zh-TW.md) | 測試套件、涵蓋範圍與參考基準/壓測證據 |
| [docs/ROUTE_RANDOMIZATION.zh-TW.md](docs/ROUTE_RANDOMIZATION.zh-TW.md) | 可選的逐種子路由葉名隨機化與邊緣路由表（[English](docs/ROUTE_RANDOMIZATION.md) · [简中](docs/ROUTE_RANDOMIZATION.zh-CN.md)） |
| [docs/HISTORY.zh-TW.md](docs/HISTORY.zh-TW.md) | 藍圖、建置前評審與實作複審 |
| [SECURITY.zh-TW.md](SECURITY.zh-TW.md) | 威脅模型、安全強化、指紋衛生與限制 |
| [CHANGELOG.md](CHANGELOG.md) | 版本變更紀錄 |
| [siem-rules/](siem-rules/README.zh-TW.md) | Sigma 規則與關聯查詢（[English](siem-rules/README.md) · [简中](siem-rules/README.zh-CN.md)） |

除 `CHANGELOG.md` 外，以上文件皆提供英文版（`README.md`、`docs/*.md`、`SECURITY.md`）與 [简体中文](README.zh-CN.md) 版（`docs/*.zh-CN.md`、`SECURITY.zh-CN.md`）。

---

## 已知限制

- 爬蟲允許清單基於 User-Agent，存在被偽造的可能。
- 預設 TLS 憑證為自簽、預設世界區域為 `.internal.invalid`（兩者皆為指紋）；正式部署請使用真實憑證並設定 `TLS_HOSTNAME` / `WORLD_DOMAIN`（見 [docs/OPERATIONS.zh-TW.md](docs/OPERATIONS.zh-TW.md)）。
- 主機出口隔離（`make firewall-apply`）需要 root 權限，Docker 重啟後須重新套用。
- 基於 IP 的歸因可能合併 NAT 後方主機；啟用自動封鎖前請先校準閾值與信賴度。
- 主機守衛屬於隱蔽機制而非認證：DNS、憑證透明日誌與回應差異仍可能暴露允許清單中的主機名。
- MirageGate 是誘捕邊界而非內聯 WAF：僅在自身邊緣於 `T4` 斷線並匯出情資（或透過可選 `waf-sync` 同步至上游 WAF），不代理正式業務流量。

---

## 授權

Apache License 2.0，見 [LICENSE](LICENSE)。
