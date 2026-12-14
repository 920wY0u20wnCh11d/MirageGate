# 設計決策

> 繁體中文版 · [English](DECISIONS.md) · [简体中文](DECISIONS.zh-CN.md)

策略參考與理由。精確的拓撲、訊號表、轉移條件與回應矩陣見
[ARCHITECTURE.zh-TW.md](ARCHITECTURE.zh-TW.md)；部署程序見
[OPERATIONS.zh-TW.md](OPERATIONS.zh-TW.md)；歷史藍圖/評審見
[HISTORY.zh-TW.md](HISTORY.zh-TW.md)。

---

## 1. 層級模型、訊號與升級

- 五個層級 T0–T4；對行為者工作階段而言，升級是**單調**的，且需要 **≥ 2 個
  獨立訊號類別**。權重與條件見 ARCHITECTURE 的訊號章節。
- T2/T3 需要**先前已持久化的層級**（「已是 T1+/T2+」），因此階梯每個請求至多
  前進一階。只有 `exploit_attempt` 或 `pivot_attempt` 可以直接跳到 T4。
- `t4_policy: exploit_only` 為預設：掃描/列舉會停留在 T1–T3；T4 保留給主動
  漏洞利用、憑證嘗試或設定的生產樞轉路徑。舊版 `volume` 模式（T3 之後
  `turns ≥ 16`）為圍堵型部署保留。
- 通用 cachebuster 參數（`_`、`check`）僅在誘餌路徑上計為陷阱探測；明確的
  探測詞彙在任何位置都計分。這可避免一般瀏覽器流量升級。
- T0 登入頁僅供展示：可提交的表單會把好奇的人類導向憑證 POST，使他們整個 IP
  被打到 T4。
- 狀態 TTL 隨活動滑動（閒置一小時即令工作階段過期）；層級下限也會按 IP
  持久化。

## 2. TLS

由 `make init` 為 `TLS_HOSTNAME` 產生自簽憑證（825 天，SAN 主機名 +
localhost + 127.0.0.1），由 `init-volumes` 輔助程式以 0400/0444 交付到資料卷中
供 UID 10001 使用。TLS 1.2/1.3 與 HTTP/2 已啟用；操作者可替換檔案並
`make recreate` 以供生產使用。自簽預設是已文件化的指紋——見 §13。

## 3. Compose 掛載與資料卷擁有權

命名資料卷首次建立時由 root 擁有，而服務以固定的非 root UID 執行，因此一次性
`init-volumes` 容器（root，僅 `CHOWN`/`FOWNER`/`DAC_OVERRIDE`，無網路）會在
即時服務啟動前複製設定/TLS 並修正擁有權。`valkey_config`（0440）與
`edge_tls`（金鑰 0400）是資料卷而非主機 bind 掛載，因為主機檔案無法在不放寬
主機權限的情況下讓 UID 999/10001 讀取。世界產物為 0755/0644（baker），讓 edge
能以唯讀方式讀取。

## 4. 故障行為

- edge 熱狀態在 `ngx.shared`；Valkey 僅是持久鏡像。回填與遙測限定在 100 ms
  內，**含 DNS**（`resolver_timeout 100ms`），並採 fail-open。
- 回填會**合併**（層級/回合/探測取最大；種子/首次出現僅在不存在時寫入），因此
  過期快照絕不會降級並行升級，也不會切換已鎖定的種子。
- ioc-engine 獨立於 Valkey 提供 API，並重試消費者群組建立；消費者在啟動時重放
  待處理項目並回收閒置項目（`XAUTOCLAIM`），只在成功處理後才確認。
- Webhook 以 SQLite 為後端且非同步；目標失效絕不會阻塞消費者或 API。
- 故障模式矩陣：ARCHITECTURE 的故障行為章節。

## 5. 主機防火牆

`scripts/harden-dmz-firewall.sh` 會建構掛在 `DOCKER-USER` 上的 `MIRAGEGATE`
鏈：允許真實來源範圍上的 edge→valkey，接受 established/related，丟棄**兩個**
edge 子網的其他 NEW 出口；不開放通用 DNS（Docker 內嵌 DNS 是容器本地的，
絕不會經過 DOCKER-USER——對任意目標的 `:53` ACCEPT 會成為外傳通道）；SIEM
出口會拒絕 RFC1918/loopback/CGNAT/link-local/metadata/multicast，並為地端
SIEM 提供明確的 `MIRAGE_SIEM_ALLOW_CIDRS` 例外清單；IPv6 規則僅限於 MirageGate
子網。`ingress_net` 必須保持非內部，因為 Docker 在內部網路上會丟棄發佈的
連接埠。持久化範例：`deploy/miragegate-firewall.service`。

## 6. 工作階段與行為者身分

- `actor_key = H(salt | client_ip | UA_family | language_family)`；
  `session_id` cookie 不透明、32 位十六進位，不作為身分信任依據。
- `sid` cookie 在有效期間重複使用（長度 + 十六進位類別檢查；Lua 模式沒有
  `{n}` 重複），並限定於 `base_path`。
- 層級/種子/回合/探測會鏡像到 `sess:<actor>`；IP 下限鏡像到 `sess:ip:<ip>`，
  可在 cookie/UA 重置與 edge 重啟後存活。
- 除非直連對端位於 `trust_proxy_cidrs` 中，否則忽略 XFF；受信任時，會
  **由右至左走訪並跳過受信任的跳點**，因此覆寫式與附加式代理都安全。
- 爬蟲 UA 允許清單明確可被偽造；對已驗證的爬蟲範圍請改用網路允許清單，或移除
  這些項目。

## 7. 陷阱一致性與誤報

- T2 死路依固定欄位順序從鎖定帳本建構，不含時間戳/隨機值/種子/輪替標記，
  因此重複探測會逐位元組一致（E2E 會斷言此點）。
- 措辭、泥沼行為與試跑 T4 原因會**依鎖定世界**而異（T0 時依部署而異），因此
  沒有任何單一回應主體會是全域指紋，而同一世界內的重複仍保持一致。
- 穿越/注入標記會在 URI、參數與有界的 POST 主體中檢查；解碼後的空位元組也會
  被偵測。
- 泥沼在 T3 以定時分塊串流真實主體（沒有合成標記）；T1 加入 200–800 ms
  的抖動。

## 8. SSRF 與 webhook 投遞

- 目標僅來自唯讀設定，絕不來自 API；scheme 限於 http/https，且不含 userinfo。
- 撥號階段的 `Control` 會重新檢查解析出的位址（可抵禦 DNS rebinding），拒絕
  loopback/RFC1918/ULA/link-local/CGNAT/metadata/multicast/保留範圍；拒絕
  重新導向；停用代理。
- 載荷上限 64 KB；對 `timestamp.body` 做 HMAC-SHA256；持久化重試搭配指數退避
  （最多 5 次；明確設為 `0` 即停用）與死信；`sending` 資料列 10 分鐘後回收；
  sent/dead 資料列 7 天後清除。
- 僅在 T3/T4 轉移時觸發，並帶有按 IP/按層級的冷卻。

## 9. OCSF、STIX 與 EDL

- OCSF v1.10.0 Detection Finding，`class_uid 2004`、`type_uid 200401`、
  嚴重度 T1 Informational → T4 High、由證據信賴度帶衍生的 `confidence_id`
  （§15）、穩定的 `finding_info.uid`（IP+層級的 UUIDv5）、毫秒時間戳、帶
  `type_id` 的可觀測項，以及含 `confidence`、`confidence_band`、
  `request_confidence`、`confidence_factors` 與 `confidence_method` 的
  `unmapped` 證據區塊。
- 去重是持久化的按 (IP,層級) **滑動**視窗（不使用整點時段桶，那會在邊界重複
  發出），外加有上限的行程內 10 分鐘視窗。
- STIX 2.1 bundle，含穩定的按 IP 指標 ID、族別正確的
  `ipv4-addr`/`ipv6-addr` 模式、毫秒時間戳；過期的 IOC 會被排除，而不是用新的
  有效期間重新活化。
- EDL 為純文字，每行一個活躍 IP（層級 ≥ T3，未過期）。
- 證據保留：30 天且 100 萬列；IOC 資料列在最後一次出現後滿一個 TTL 即刪除。

## 10. 允許清單信任

`allowlist_cidrs` 會繞過評分且不產生遙測。爬蟲 UA 允許清單是獨立的，且可被
偽造。代理位址絕不可加入允許清單——請用 `trust_proxy_cidrs` 處理標頭信任，
允許清單僅保留給授權掃描器/監控。CIDR 會在 Go 載入時與 Lua 比對器中驗證
（與 `netip` 一致：拒絕前導零的八位元組與畸形 IPv6；十六進位形式的 IPv4
對映 IPv6 會被正規化）。

## 11. 生產路徑前綴（`base_path`）

edge 可以只擁有一個生產主機名的子路徑，並具備**完整能力**
（`base_path: /staging`）。前端代理會路由該前綴而不剝除它；edge 在評分前會對
前綴之外的一切回傳 404。評分使用剝除前綴後的路由，而遙測保留完整 URI；`sid`
cookie 的作用範圍限定於前綴；預載會重新錨定烘焙連結/action、JSON 鏈參照與
robots 分支；退出連結刻意導向真實的生產根。網域根的 `robots.txt`/`sitemap.xml`
仍屬於生產（HTTP 語意）——在那裡加上 `Disallow: <prefix>/` 以保留爬蟲金絲雀。
前綴會以完全相同的方式在 Go、渲染器與 Lua 中驗證。由 `make e2e-base-path`
驗證。

## 12. 世界區域與品牌（`configs/world.json`）

世界預設位於 RFC 2606 保留的 `.internal.invalid` 區域，搭配程序化品牌（安全：
永不解析、絕不指向第三方基礎設施）。操作者可以設定自有 `domain` 及其
`organization`（部署預設在 `.env` 中為 `WORLD_DOMAIN`/`WORLD_ORGANIZATION`，
每次檢出的覆寫在 `configs/world.json`，以檔案為準），讓世界讀起來像是自身
staging 環境的外洩。驗證會拒絕設定區域之外、裸區域與第三方仿冒的主機；區域會
記錄在每個帳本（`world_zone`）；憑證維持合成。優先順序：`configs/world.json`
> `.env`（`WORLD_*`）> 程序化預設。預設輸出不變。如需 AI 輔助客製頁面與文案，
請使用建置期 OpenUI 世界設計提示詞（`make openui-prompt`），而非本機 LLM 容器。

## 13. 誘捕指紋

對外提供的表面不得洩露軟體身分。已移除：`Server` 標頭、nginx 簽章錯誤頁
（400/413/414/404/405/408/5xx 含內部 494–497）、重複的 `nosniff`、爬蟲檔案
上的 cookie、相對（無效）的 robots/sitemap URL、合成泥沼註解、跨部署一致的
措辭、`MG-` 工單前綴與帶品牌的回退世界、僅支援 HTTP/1.1。已加入：帶靜態中繼
資料的絕對、可快取、無 cookie 爬蟲檔案，按部署/按世界的措辭變體，輪替的
robots 分支，HTTP/2。

殘留、由操作者控制的可辨識特徵：`.internal.invalid` 預設區域（§12）、自簽
憑證（§2），以及對人類安全的退出連結（設計使然）。`make info` 會對前兩者提出
警告；TLS 憑證應與誘捕主機名相符。

## 14. 與原始藍圖的差異

- 新增 `/api/v2/debug/tokens/validate` 作為明確的陷阱感知路由。
- 新增 `init-volumes` 輔助程式，以處理非 root 命名資料卷的擁有權。
- 因主機權限限制，Valkey 設定/ACL 存放在資料卷中。
- Webhook 冷卻是按 (IP, 層級)，而非按 IP。
- E2E 使用僅供測試的設定（`allow_private_targets`、私有 webhook 接收器）；
  生產出廠為空目標。
- `base_path`、世界區域/品牌與指紋強化是在初始實作之後才加入（見
  [HISTORY.zh-TW.md](HISTORY.zh-TW.md)）。

## 15. 基於證據的信賴度（heuristic_v1）

最初的數值 `confidence` 只是層級的固定換算（T1 30、T2 50、T3 75、T4 95）：
從不納入 `score`、獨立訊號或歷史，因此由單次利用探測達到的 T4 與由數百次
canary 探測達到的 T4 看起來完全相同。信賴度現在衡量證據：

- **請求信賴度**（0–99，僅最近一次請求）：5 × 獨立訊號數（上限 25）+
  2 ×（分數 − 獨立訊號數）（上限 22）+ `exploit_attempt` 30 +
  `pivot_attempt` 35 + `trap_probe` 15。
- **行為者信賴度**（0–99，讀取時重算）：層級基數（T1 15 / T2 25 / T3 40 /
  T4 50）+ 4 ×（不同訊號類別數 − 1）（上限 20）+ 2 × 單一請求最高分數
  （上限 24）+ 3 × log2(1 + 事件數)（上限 18）+ 曾出現 exploit/pivot 的
  15/20（上限 20）+ canary 重複 5 − 當層級繼承自 IP 下限而非本行為者自身
  證據時 25 − 閒置每小時 1（上限 20）。各因子之和等於數值（飽和時帶明確的
  `clamp` 因子），公式由 `internal/confidence` 統一實作並有單元測試。
- **分段**：`< 35` low、`< 70` medium，其餘 high。OCSF `confidence_id`
  使用該帶；API 暴露數值、帶、方法、因子與正規化 `evidence` 區塊；
  webhook 攜帶 `confidence`/`confidence_band`/`request_confidence`。E2E
  斷言這些帶（T0 low、T3 medium/high、T4 high、僅 IP 下限 ≤ 60）。
- 此模型明確是啟發式的，不是校準機率；`method: heuristic_v1` 使其機器可讀，
  權重演進時不會靜默改變消費方語意。edge 傳送 `own_tier`（不含共享 IP 下限
  的層級），使下限懲罰是真實資料而非推斷。
- 證據欄位出現之前寫入的資料列（`event_count == 0`）**來源未知**：不會憑猜測
  施加 IP 下限懲罰，但在新事件刷新之前也拿不到持續性與決定性加分，因此遷移後
  的 T4 資料列落在 medium/high 帶，而非量表頂端。

---

## 16. 可選的路由隨機化

- `WORLD_ROUTE_RANDOMIZATION=true`（或 `configs/world.json` 中的
  `route_randomization: true`）**預設關閉**。它是烘焙期的多樣性功能，不是
  按請求隨機化。
- 每個種子的帳本取得確定性的 `routes` 與 `route_files` 表；`chain`、預烘焙
  產物檔名、入口連結、串接 JSON 與部署狀態 `next_action` 都會同步改寫。
  路由表在世界生命週期內固定，並寫入清單。
- 只有葉名變化。評分前綴 `/api/v2/debug/`、`/internal-staging/`、
  `/config/` 保持固定，因為邊緣在選出或載入行為者種子之前就要辨識誘餌。
- 邊緣從鎖定種子的帳本解析路徑；沒有路由表時回退到舊版固定路徑。對隨機化世界
  請求未知/舊路徑會傳回正常的 404/死路。
- 此功能提升可取樣多個世界的行為者的跨種子不可區分性；對只能看到一個鎖定種子的
  單一行為者沒有幫助，也不改變頁面版面、CSS 或路由前綴。
- 完整設計與限制見 [ROUTE_RANDOMIZATION.zh-TW.md](ROUTE_RANDOMIZATION.zh-TW.md)。

---

## 17. 邊緣主機名守衛（vhost 遮蔽）

- **決定**：edge 只對精確主機名允許清單提供誘餌。其他 `Host`——缺失、IP
  直寫、隨機 vhost、拼寫錯誤——由內部 location 傳回
  `200 text/plain` 與 `ok\n`。模式在 `.env` 選擇
  （`HOST_GUARD=enforce|disabled`），`ALLOWED_HOSTS` 非空時覆寫 YAML 的
  `host_guard`/`allowed_hosts` 後備。
- **理由**：在公網伺服器上，僅按 IP 的掃描或 vhost 爆破會確認該位址提供應用。
  三 bytes `ok` 看起來像極簡預設/健康端點，且不消耗誘餌邏輯。守衛在
  `base_path`、allowlist 與爬蟲放行之前執行，因此受信任掃描器也無法在錯誤
  主機名上看到世界。
- **fail-closed**：`enforce` 且清單為空時拒絕所有請求（全部 `ok`），並在
  啟動時記錄錯誤。`disabled` 是明確的開發逃生口，不是預設。
- **拒絕觀測**：未知主機命中增加 `host_guard_hits`。限流後的觀測用於狩獵關聯，
  不寫入 IoC、改變誘捕層級或進入封鎖清單。
- **多網域**：一個 `base_path`、一次世界預載、一個 actor 層級。`sid`
  cookie 無 `Domain` 屬性，按主機隔離；層級鍵為 IP + UA 家族 + 語言家族，
  在允許主機間共享。每主機不同 `base_path` 需要按前綴複製世界，暫不支援。
- **拒絕的替代方案**：
  - 僅 nginx `server_name`：需要生成 include 並重載，且 edge 直接暴露時仍會
    向未知 SNI 出示誘餌憑證。Lua 守衛由設定驅動且可移植；中性預設伺服器仍是
    前置代理的加固項。
  - 普通 `404`：仍證明存在 HTTP 服務且不如微小 `ok` 自然；`444`/靜默丟棄：
    對掃描器雜訊大且難維運，而目標只是「看起來不重要」，不是「看起來壞了」。
- **限制**：`Host` 由用戶端控制，這是隱蔽而非認證。已知主機名仍可存取；
  DNS、CT 日誌、被動 DNS 與回應大小差異可確認猜測的名稱。守衛效果也取決於
  前置代理是否保留 Host。

---

## 18. 用戶端歸因（`heuristic_v1`）

- **決定**：`ioc-engine` 依據行為者最近請求視窗（預設 200 筆、最少 20 筆），
  透過四個可解釋因子（`revisit`、`think`、`write`、`archive`）計算總和為
  `class_confidence`（0–99）的分數，將每個行為者標記為 `agent_like`、
  `scanner_like` 或 `unknown`，持久化於 IoC 資料列並在每次事件後重算。
- **理由**：威脅層級衡量的是攻擊意圖強度，而非*用戶端類型*。自主代理會在重新
  規劃後重訪路徑、停頓閱讀（`think_gap_seconds`）並送出表單；大量掃描器則以
  固定間隔順序掃過路徑並高頻探測歸檔/備份檔案。刻意忽略 User-Agent，因為它
  極易偽造。
- **僅供歸因**：`client_class` 絕不改變邊緣路由、分層或泥沼行為，僅供 SOC
  分診與 SIEM 關聯使用。預設參數由同一邊緣錄製的掃描器與自主代理基準校準
  （皆保留為回歸夾具），部署可透過部分 JSON 環境變數 `IOC_CLASS_THRESHOLDS`
  免重建微調門檻。
- **限制**：單次請求行為者維持 `unknown`；刻意模仿對方特徵可繞過啟發式規則；
  秒級時間戳記會抹平亞秒級節奏結構。

---

## 19. 行程外通知中繼

- **決定**：聊天與值班渠道的報文格式化放在可選中繼
  （[scripts/notify_relay.py](../scripts/notify_relay.py) 與
  `compose.notify.yaml`），而不內建於 `ioc-engine`。核心堆疊維持單一固定的
  HMAC 簽章 JSON webhook 約定，且 `make up` 永不啟動中繼。
- **理由**：將 17 種聊天/告警平台的適配塞進 Go 核心會擴大攻擊面、相依範圍與
  密鑰暴露面。將中繼隔離在 `siem_egress` 上（非 root、唯讀）後，
  `compose.notify.yaml` 僅傳遞各渠道所需憑證——絕不傳遞 Pull API Bearer
  Token 或 Valkey 密碼——也允許維運在主機上直接執行同一腳本。
- **投遞與安全**：設定 `secret` 後中繼會驗證 `X-MirageGate-Signature-256` 與
  時鐘偏移，拒絕重新導向與代理，去除控制字元並依渠道跳脫，同時維護有界的重試
  安全去重紀錄，使 `ioc-engine` 重試僅補送失敗渠道。指向私有網路中的中繼需要
  在唯讀的 `configs/miragegate.yaml` 中啟用 `allow_private_targets: true`。

---

## 20. 可設定保留期與 `.env` 驅動的部署模式

- **決定**：部署層級開關（`DEPLOY_MODE`、`BASE_PATH`、`EXIT_URL`、`HOST_GUARD`、
  `ALLOWED_HOSTS`、allowlist/trust-proxy CIDR）與保留期旋鈕
  （`MIRAGE_IOC_TTL_HOURS`、`MIRAGE_SESSION_TTL_SECONDS`、
  `MIRAGE_EDL_MAX_ENTRIES`、`MIRAGE_IP_COOLDOWN_MINUTES`）皆由 `.env` 驅動，
  空值保留 `configs/miragegate.yaml` 的設定。
- **理由**：維運預期 `make setup` / `make recreate` 能從 `.env` 重現目前的部署
  形態，而不是靜默退回 YAML 預設值；同時，既有僅調整 YAML 的舊部署在升級時不
  應被覆寫。
- **24 小時 IoC TTL 與 1 小時工作階段 TTL**：24 小時 IoC 預設值限制 SQLite
  與 EDL 成長、減少來源 IP（在許多法域屬個人資料）的過度留存、涵蓋一天的分診
  與 SIEM 攝取視窗，並讓 NAT/CGNAT 與回收雲端 IP 自然衰減（可設 1–8760 小時）。
  1 小時邊緣工作階段 TTL 刻意較短，僅作為易失執行期記憶（層級、種子、IP 下限）；
  長期封鎖應透過 EDL 在下游 WAF/防火牆執行。
