# MirageGate

**面向自主 AI 偵察代理的自適應 HTTP/API 誘捕邊界**

MirageGate 是一套 Apache-2.0 授權、可自行託管的**誘捕邊界**：把可疑偵察流量導向確定性、預先烘焙的影子世界，消耗攻擊代理的推理回合與 API 預算，並把清理後的 IoC 透過 EDL、STIX 2.1、OCSF 與 HMAC Webhook 匯出到現有 SIEM。

請求路徑中沒有即時 LLM；誘捕世界在氣隙容器中離線產生，即時堆疊只用 CPU，不會被模型拖慢。

[English](README.md) | **繁體中文** | [简体中文](README.zh-CN.md)

## 一覽

| | |
| :--- | :--- |
| 即時容器 | edge（OpenResty/Lua）、Valkey、ioc-engine（Go）、Vector |
| 入口 | `:8080` HTTP、`:8443` TLS + HTTP/2；IPv4/IPv6 |
| 管理 | Pull API 綁定 `127.0.0.1:9090`（Bearer Token） |
| 資源 | 參考執行四個容器共約 136 MiB RSS |
| 世界 | 預設 4 個（`worlds/seed_XX`，schema 驗證 + SHA-256 清單） |
| 層級 | T1 抖動、T2 逐位元組一致的死路、T3 泥沼 + 串接 staging API、T4 靜默中斷 |
| 偵測 | 多訊號評分、穩定行為者身分、IP 層級下限、層級單調 |

## 快速開始

需要 Docker Engine 24+ / Compose v2、Python 3.10+（主機端測試）、OpenSSL，以及空閒的 8080/8443/9090。

```sh
make setup          # init + bake + up，印出誘捕網址與 DNS 步驟
make info           # 網址、試跑狀態、指紋警告
```

`make setup` 會重設容器與資料卷。日常變更使用 `make init && make recreate`（保留資料卷）；`make down` 保留資料，`make down-v` 才會刪除。

接著把 DNS 記錄指向 DMZ 主機並驗證：

```sh
curl -k https://<誘捕網域>/robots.txt
curl -k https://<誘捕網域>/sitemap.xml
```

**先以試跑模式執行**：確認路由、真實用戶端 IP 與允許清單後，再設定 `MIRAGE_DRY_RUN=false`。MirageGate 不是內聯代理：請給它專用誘捕網域，或用 `base_path` 掛在正式路徑下，並讓正式系統維持獨立邊界。

## 工作原理

```
不可信流量 -> edge（評分、鎖定世界、泥沼/中斷）
              |  Valkey 事件流（盡力、有界、fail-open）
              v
              ioc-engine（SQLite、Pull API、EDL/STIX、Webhook、OCSF）
              v
              Vector（驗證後的 OCSF 送往 SIEM）
```

T0 只觀察；T1 需 ≥ 2 個獨立訊號，鎖定一個世界並加入抖動；T2 傳回逐位元組一致的死路；T3 泥沼延遲並露出串接 staging API；T4 對主動利用/憑證嘗試靜默斷線。訊號、轉移條件與回應矩陣見 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)，策略理由見 [docs/DECISIONS.md](docs/DECISIONS.md)。

世界內容完全合成：憑證無效，主機名限制在**你控制的區域**內（預設 RFC 2606 的 `.mirage.invalid`；可在 `configs/world.json` 設定自有網域與品牌以提升真實感）。

## 設定

- `.env`：綁定位址、連接埠、TLS 主機名、產生的密鑰、試跑開關、允許清單/可信代理 CIDR（由 `make init` 產生，見 [.env.example](.env.example)）。
- `configs/miragegate.yaml`：層級閾值、T4 策略、泥沼時間、允許清單、代理信任、Webhook 目標、feed 上限。
- `configs/world.json`：離線 baker 的世界區域與品牌（選用）。
- `configs/vector.yaml`：SIEM sink（每個目標一個磁碟緩衝 sink）。

完整參考、部署方式（專用網域、反向代理、正式路徑前綴、世界真實感）與疑難排解見 [docs/OPERATIONS.md](docs/OPERATIONS.md)。

## 安全預設值

- `MIRAGE_DRY_RUN=true`：只評分與輸出遙測，不泥沼、不中斷。
- Webhook 目標為空；API 需要 Token；管理 API 僅 loopback。
- 允許清單預設為空；**不要**把代理位址加入允許清單。
- 非 root UID、唯讀根檔案系統、`cap_drop: ALL`、no-new-privileges、內部分段網路。
- 無伺服器指紋（移除 `Server` 標頭、無 nginx 簽章錯誤頁、爬蟲檔案不設 Cookie、無合成泥沼標記）。

## 測試

```sh
make test              # Go -race/vet、Python、Lua 語法+單元、Vector、OpenResty
make e2e               # 28 項容器檢查（T0–T4、feed、Webhook、fail-open、指紋）
make e2e-base-path     # 15 項正式路徑前綴完整能力檢查
make verify-isolation  # 25 項執行期邊界/ACL 檢查
make benchmark         # 記憶體/延遲上限
make loadtest          # 持續並行
```

細節與參考數據見 [docs/TESTING.md](docs/TESTING.md)。
⚠️ `make e2e`/`make e2e-base-path` 會重設資料卷，需要保留 IoC 歷史請先備份。

## 文件

| 文件 | 內容 |
| :--- | :--- |
| [docs/OPERATIONS.zh-TW.md](docs/OPERATIONS.zh-TW.md) | 部署、代理、base_path、設定、API、Webhook、SIEM、維運、排錯 |
| [docs/ARCHITECTURE.zh-TW.md](docs/ARCHITECTURE.zh-TW.md) | 拓撲、邊緣流水線、層級/訊號、世界、事件、故障行為 |
| [docs/DECISIONS.zh-TW.md](docs/DECISIONS.zh-TW.md) | 設計決策與理由 |
| [docs/TESTING.zh-TW.md](docs/TESTING.zh-TW.md) | 測試套件、覆蓋內容、參考證據 |
| [docs/HISTORY.zh-TW.md](docs/HISTORY.zh-TW.md) | 藍圖、建置前評審、實作複審 |
| [SECURITY.zh-TW.md](SECURITY.zh-TW.md) | 威脅模型、強化、指紋衛生、限制 |
| [CHANGELOG.md](CHANGELOG.md) | 版本變更 |
| [siem-rules/](siem-rules/README.zh-TW.md) | Sigma 規則與關聯查詢 |

每篇文件都有英文版（`docs/*.md`、`SECURITY.md`）與 [简体中文](README.zh-CN.md)
版（`docs/*.zh-CN.md`）。

## 已知限制

- 爬蟲允許清單基於 User-Agent，可被偽造。
- 預設 TLS 憑證為自簽、預設世界區域為 `.mirage.invalid`，兩者都是指紋；請設定 `TLS_HOSTNAME` 與 `configs/world.json`（見 [docs/OPERATIONS.md](docs/OPERATIONS.md)）。
- 主機出口隔離需要 root，Docker 重啟後需重新套用。
- IP 歸屬可能合併 NAT 對端；自動封鎖前請先評估。
- 它不是 WAF：只在自己的邊緣於 T4 中斷並匯出 feed，不會修改正式防禦。

## 授權

Apache License 2.0，見 [LICENSE](LICENSE)。