# 維運與整合

> 繁體中文版 · [English](OPERATIONS.md) · [简体中文](OPERATIONS.zh-CN.md)

MirageGate 的部署、設定、API/feeds 與日常維運。設計見
[ARCHITECTURE.zh-TW.md](ARCHITECTURE.zh-TW.md)；策略理由見
[DECISIONS.zh-TW.md](DECISIONS.zh-TW.md)；測試與證據見
[TESTING.zh-TW.md](TESTING.zh-TW.md)。

MirageGate **不是內聯的正式環境代理**。它是一個誘捕邊界，擁有自己的 HTTP
主機名——或透過 `base_path` 擁有正式主機名的一個子路徑（完整能力，見下文）。

---

## 1. 部署：專用誘捕主機名

### 1.1 將邊緣指向 DMZ 並選擇主機名

在儲存庫根目錄執行。內聯值會持久化進 `.env`。

```sh
TLS_HOSTNAME=deception.example.com \
EDGE_BIND_IP=10.30.0.20 \
EDGE_HTTPS_PORT=443 \
make setup
```

- `TLS_HOSTNAME` 是你控制的 DNS 名稱，也是憑證主體。
- `EDGE_BIND_IP` 是 DMZ 介面位址（請使用真實位址，而非 `0.0.0.0`）。
- `EDGE_HTTPS_PORT=443` 假設 443 連接埠空閒；否則保留 `8443` 並在前方放置反向
  代理。

`make setup` 會重設容器/資料卷、產生密鑰、烘焙影子世界、啟動堆疊並印出 URL
與 DNS 步驟。它對現有的 MirageGate 資料卷具破壞性——若要在保留資料的同時套用
設定或密鑰變更，請使用 `make init && make recreate`。

在 1 GB 主機上，Go 建置可能耗盡記憶體而被終止（`go build ... exit code: 137`）。
首次建置前請加入交換空間；`make setup` 也會逐一建置 `edge` 與
`ioc-engine`，以降低尖峰記憶體：

```sh
sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile
sudo mkswap /swapfile && sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
```

### 1.2 建立 DNS 記錄

```text
deception.example.com.  A  10.30.0.20
```

若 DMZ 邊緣具有公網/ULA IPv6 位址，請使用 AAAA。邊緣會在容器內同時監聽 IPv4
與 IPv6；若要直接以 IPv6 入口，發布綁定也必須涵蓋 IPv6（`EDGE_BIND_IP`），或
在主機代理處終結 IPv6。

### 1.3 驗證

```sh
curl -k https://deception.example.com/robots.txt   # decoy branches
curl -k https://deception.example.com/sitemap.xml  # zero decoy routes
docker compose exec -T edge wget -qO- http://127.0.0.1:8081/healthz  # edge health
```

請將 `certs/tls.crt` / `certs/tls.key` 替換為該主機名的真實憑證，並執行
`make recreate`。自簽的預設憑證是剩餘兩項誘捕指紋之一；`make info` 會在其使用
期間發出警告。

### 1.4 主機名守衛：對 IP/vhost 掃描隱藏頁面

edge 只對你列出的主機名提供誘餌。其他 `Host`（僅按 IP 的掃描、隨機 vhost、
拼寫錯誤）得到裸的 `200 text/plain`，主體為 `ok\n`——無 cookie、無世界、無
評分。拒絕事件可用於狩獵關聯。在 `.env` 選擇模式，Compose 會把它傳給 edge 的
`MIRAGE_HOST_GUARD` / `MIRAGE_ALLOWED_HOSTS`：

```sh
HOST_GUARD=enforce
ALLOWED_HOSTS=deception.example.com,www.deception.example.com
```

- `enforce`（預設）：精確、大小寫不敏感匹配。會去掉一個結尾點與數字
  `:port`。未知、缺失和 IP 直寫的 `Host` 都得到 `ok`。
- `disabled`：僅開發用。守衛關閉，所有 Host 都到誘餌，啟動時告警。
- `enforce` 且 `ALLOWED_HOSTS` 為空時 fail-closed：所有請求得到 `ok`，edge
  在啟動時記錄錯誤。請加入全部公開主機名。
- `configs/miragegate.yaml` 的 `host_guard` / `allowed_hosts` 作為後備；非空
  的 `.env` `ALLOWED_HOSTS` 會替換該清單，`.env` 的 `HOST_GUARD` 同理覆寫
  YAML。

```sh
make init       # 補齊缺失的 .env 鍵並重新渲染 edge JSON
make recreate   # 套用
```

在 edge 主機上驗證：

```sh
# 未知 Host：200，恰好 3 bytes，無 Set-Cookie
curl -si -H 'Host: not-mine.example' http://127.0.0.1:8080/ | head
# 允許的 Host：正常誘餌
curl -si -H 'Host: deception.example.com' http://127.0.0.1:8080/ | head
```

`localhost` / `127.0.0.1` 便於本機檢查，但公開部署時應從 `ALLOWED_HOSTS`
移除。守衛是隱蔽而非認證：已知道清單內主機名的客戶端仍可送出它；它也不能
隱藏 DNS、憑證透明日誌或 TLS 指紋。

---

**在路由與用戶端 IP 驗證完成之前，請勿設定 `MIRAGE_DRY_RUN=false`。**

### 1.5 部署模式

支援三種部署形態。部署層級開關放在 `.env`；`make init` 會將它們疊加到
`configs/miragegate.yaml` 之上並渲染進 `configs/edge-config.json`，因此
`make setup` 與 `make recreate` 會重現同一形態，而不會退回 YAML 預設值。

| 模式 | `DEPLOY_MODE` | 必要項 | 前置代理 |
| :--- | :--- | :--- | :--- |
| 專用誘捕主機 | `direct` | `TLS_HOSTNAME`、`ALLOWED_HOSTS` | 選用 |
| 正式子路徑 | `base_path` | `BASE_PATH=/staging`、`ALLOWED_HOSTS`、`MIRAGE_TRUST_PROXY_CIDRS=<代理對端>` | 僅路由該前綴（§3） |
| WAF/CDN 之後 | `behind_proxy` | `MIRAGE_TRUST_PROXY_CIDRS=<代理對端>`、`ALLOWED_HOSTS` | 還原真實 IP（§2.3）、略過快取（§2.4） |

`make init` 會拒絕未知的 `DEPLOY_MODE`，並在 `base_path` 模式沒有
`BASE_PATH`（且 YAML 也沒有前綴）或 `behind_proxy` 模式沒有信任 CIDR 時警告。
`BASE_PATH`/`EXIT_URL` 為空時保留 YAML 值，因此僅用 YAML 的既有部署在升級
時不會被覆蓋。

```sh
# 專用主機（預設）
DEPLOY_MODE=direct
TLS_HOSTNAME=deception.example.com
ALLOWED_HOSTS=deception.example.com
BASE_PATH=
EXIT_URL=

# 正式子路徑：完整影子世界位於 /staging
DEPLOY_MODE=base_path
BASE_PATH=/staging
EXIT_URL=https://www.example.com/
ALLOWED_HOSTS=www.example.com
MIRAGE_TRUST_PROXY_CIDRS=10.30.0.10/32   # 前置代理對端

# 位於 nginx/WAF/Cloudflare 之後
DEPLOY_MODE=behind_proxy
MIRAGE_TRUST_PROXY_CIDRS=10.30.0.10/32
ALLOWED_HOSTS=deception.example.com
```

修改 `.env` 後執行 `make init && make recreate`（全新安裝用 `make setup`）。
直接編輯 `configs/miragegate.yaml` 也可以，但非空的 `.env` 值優先，YAML 值
只是後備。

---

## 2. 前置反向代理（Nginx / ingress）

將專用主機名作為新的虛擬伺服器；完整範例見
[deploy/nginx-miragegate.conf.example](../deploy/nginx-miragegate.conf.example)。

```nginx
upstream miragegate_edge { server 10.30.0.20:8080; }

server {
    listen 443 ssl;
    server_name deception.example.com;

    ssl_certificate     /etc/ssl/deception.example.com.crt;
    ssl_certificate_key /etc/ssl/deception.example.com.key;

    location / {
        proxy_pass http://miragegate_edge;
        proxy_http_version 1.1;
        proxy_set_header Host              $host;
        # Overwrite, do not append client-supplied XFF.
        proxy_set_header X-Forwarded-For   $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

然後讓邊緣**只信任該代理**，透過 `.env`：

```sh
# .env
MIRAGE_TRUST_PROXY_CIDRS=10.30.0.10/32   # nginx 對端，不是用戶端網段
DEPLOY_MODE=behind_proxy
```

`make init` 會將它渲染進 `configs/edge-config.json`；邊緣在執行期也會併入環境
值，因此渲染檔與即時策略一致。YAML 的 `trust_proxy_cidrs` 仍為後備。
邊緣會由右至左走訪 XFF 鏈並跳過受信任的跳點，因此覆寫式（`$remote_addr`）與附加
式（`proxy_add_x_forwarded_for`）代理都安全；覆寫是最簡單的做法。

**請勿**將代理位址放入 `MIRAGE_ALLOWLIST_CIDRS`：允許清單代表「永不評分」，信任
代理清單代表「接受其 XFF」。

套用 `.env` 或 `configs/miragegate.yaml` 的策略變更：

```sh
make init        # 重新渲染 configs/edge-config.json
make recreate    # 套用到執行中的容器
```

在第一個經代理的請求之後驗證用戶端 IP：

```sh
TOKEN=$(grep '^IOC_API_BEARER_TOKEN=' .env | cut -d= -f2-)
curl -s -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:9090/api/v1/iocs?limit=10'
```

傳回的 `ip` 必須是真實用戶端，而不是代理或 `172.30.10.1`。

### 2.1 多個網域共用一個 `base_path`

所有允許主機名可以共用一個 `base_path` 與一份 edge 設定。把每個名字放進
`ALLOWED_HOSTS`，並使用一個虛擬伺服器（或依憑證分組）：

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name deception.example.com deception2.example.com;
    ssl_certificate     /etc/ssl/decoy-multisan.crt;   # SAN 或萬用字元
    ssl_certificate_key /etc/ssl/decoy-multisan.key;

    location = /staging { return 301 /staging/; }
    location /staging/ {
        proxy_pass http://miragegate_edge;
        proxy_http_version 1.1;
        proxy_set_header Host              $host;
        proxy_set_header X-Forwarded-For   $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_buffering off;
        proxy_read_timeout 30s;
    }
    location / { return 404; }
}
```

edge 的 `sid` cookie 沒有 `Domain` 屬性，因此每個網域有獨立工作階段；actor
層級鍵（IP + UA 家族 + 語言家族）在所有允許主機間共享。不支援每個主機使用
不同的 `base_path`：烘焙世界在預載時只重新錨定一次。

### 2.2 在 nginx 前加 WAF

`用戶端 -> WAF -> nginx -> edge` 可行，但需滿足：

1. **端到端保留原始 `Host`。** 如果 WAF 或 nginx 把 `Host` 改寫成固定源站名，
   主機名守衛會拒絕一切或接受一切。此路由絕不使用固定 origin host。
2. **誘餌主機在 WAF 使用偵測/透傳模式。** 機器人挑戰、JS 挑戰、託管規則攔截
   與 WAF 限速會讓 edge 看不到探測，快取也會破壞節奏與死路一致性。
3. **傳遞可信用戶端 IP。** WAF 必須覆寫/清洗 `X-Forwarded-For`（或專用標頭）。
   在 nginx 用 `set_real_ip_from <WAF 網段>; real_ip_header ...;
   real_ip_recursive on;` 還原 `$remote_addr`，只把真實用戶端送給 edge。edge
   的 `trust_proxy_cidrs` 只填 **nginx 對端**。Cloudflare 的網段是公開固定的，
   具體做法見 §2.3。
4. **透傳原始 URI 與有界請求主體。** WAF 的 URI 正規化可能抹掉
   traversal/injection 訊號；`client_max_body_size 16k` 與
   `client_body_buffer_size 16k` 保證 POST 檢查可用。
5. **逾時大於 T3 泥沼**（約 4 秒）：`proxy_read_timeout 30s`，
   `proxy_buffering off`。
6. **加固公網預設伺服器。** 未知 `Host`/SNI 應得到裸 `ok` 與中性憑證，而不是
   誘餌憑證或 WAF/nginx 的品牌頁。80 埠重新導向到 `https://$host/`，絕不
   硬編碼誘餌網域。

若 edge 只能由 nginx 存取，不要把它發佈到公網介面
（`EDGE_BIND_IP=127.0.0.1` 或內部 Docker 網路）。主機名守衛是埠被誤暴露時
的最後一道防線。

### 2.3 在 nginx 前加 Cloudflare

Cloudflare 終結 TCP，因此 nginx 的 `$remote_addr` 是 **Cloudflare 邊緣位址**
（`172.64.x.x`、`104.16.x.x`、`2606:4700::...`）。搭配
`proxy_set_header X-Forwarded-For $remote_addr`，到達 edge 的就是這個邊緣 IP，
於是 actor 鍵、允許清單比對與按來源計數全部記在 Cloudflare 主機上，而不是用戶端。

§2 的代理行不需要改。要修的是 `$remote_addr` 的*含義*，用
`ngx_http_realip_module`，在 `/etc/nginx/nginx.conf` 中只 include 一次：

```nginx
http {
    include /etc/nginx/cloudflare-realip.conf;   # 放在 vhost include 之前
    include /etc/nginx/conf.d/*.conf;
    include /etc/nginx/sites-enabled/*;
}
```

它必須位於 **`http {}` 內** 並對所有 vhost 生效：不能放在檔案頂層
（`"set_real_ip_from" directive is not allowed here`），不能放在 `events {}`，
也不能只放進某一個 `server {}`，否則其他 vhost 仍拿到邊緣 IP。`http` 內的
先後順序無關緊要，這些指令按請求生效。現成檔案見
[deploy/cloudflare-realip.conf.example](../deploy/cloudflare-realip.conf.example)：
`https://www.cloudflare.com/ips-v4` 與 `.../ips-v6` 的全部網段，外加
`real_ip_header CF-Connecting-IP;` 與 `real_ip_recursive on;`。

用 `CF-Connecting-IP`，而不是 `X-Forwarded-For`。Cloudflare 總是用用戶端位址
**覆寫** `CF-Connecting-IP`，但對 `X-Forwarded-For` 是**附加**，因此 XFF 必須
配 `real_ip_recursive on`，從右向左跳過用戶端自帶的鏈；單值標頭沒有這個問題。
`set_real_ip_from` 還保證對端不是 Cloudflare 時該標頭不被信任，所以直接打源站
無法偽造。但仍應把源站防火牆限定為 Cloudflare 網段：源站 IP 一旦洩漏，所有
控制同時失效。

然後 reload 並確認：

```sh
nginx -t && nginx -s reload
TOKEN=$(grep '^IOC_API_BEARER_TOKEN=' .env | cut -d= -f2-)
curl -s -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:9090/api/v1/iocs?limit=10'
```

回傳的 `ip` 必須是用戶端，而不是 Cloudflare 網段。edge 仍然只信任 nginx：
把 Cloudflare 網段寫進 `trust_proxy_cidrs`，會讓 edge 去信任一個 Cloudflare
只附加、不覆寫的標頭。

```sh
# .env
MIRAGE_TRUST_PROXY_CIDRS=10.30.0.10/32   # nginx 對端，絕不是 Cloudflare 網段
```

**保持網段更新。** Cloudflare 會增加網段，過期清單會讓用戶端悄悄退回邊緣 IP。
應產生該檔案而不是手改（每週 cron 足夠）：

```sh
# `echo` matters: both endpoints omit the final newline.
{ curl -fsS https://www.cloudflare.com/ips-v4; echo
  curl -fsS https://www.cloudflare.com/ips-v6; echo; } \
  | sed 's|^|set_real_ip_from |; s|$|;|' > /tmp/cf-realip
printf 'real_ip_header    CF-Connecting-IP;\nreal_ip_recursive on;\n' >> /tmp/cf-realip
install -m 0644 /tmp/cf-realip /etc/nginx/cloudflare-realip.conf
nginx -t && nginx -s reload
```

**邊界情況。**

| 現象 | 原因 | 處理 |
| :--- | :--- | :--- |
| 用戶端 IP 仍是 `172.64.x.x` / `104.16.x.x` / `2606:4700::` | 未 include、放錯上下文或未 reload | `nginx -T` 會印出展開後的設定；網段必須位於 `http {}` 內 |
| 用戶端 IP 是 `127.0.0.1` / `::1` | 用的是 Cloudflare **Tunnel**（`cloudflared`），不是代理 DNS | 追加 `set_real_ip_from 127.0.0.1;` 與 `set_real_ip_from ::1;` |
| 用戶端 IP 落在 `240.0.0.0/4` | zone 開啟了 **Pseudo IPv4** | 關掉：源站是雙棧，`CF-Connecting-IP` 會帶上真實位址族 |
| 用戶端 IP 在真實值與邊緣 IP 間跳動 | 網段清單過期或缺少某段 | 重新產生 include |

### 2.4 任意 WAF/CDN 的真實 IP 與快取略過

Cloudflare 只是上面的範例；任何在 nginx 之前終結 TLS 的 WAF 或 CDN 都適用
同樣兩條規則：

1. **代理前先還原用戶端 IP。** nginx 必須從 WAF 覆寫的標頭解析出
   `$remote_addr`，否則邊緣看到的是 WAF 出口位址：

   ```nginx
   # 位於 MirageGate 之前的 nginx 的 http {}
   set_real_ip_from 203.0.113.0/24;      # WAF 出口網段
   real_ip_header X-Forwarded-For;
   real_ip_recursive on;
   ```

   Cloudflare 用 `CF-Connecting-IP`（§2.3）。`MIRAGE_TRUST_PROXY_CIDRS` 只保留
   nginx 對端，絕不要填 WAF 網段。

2. **為誘餌主機/虛擬主機略過快取。** 被快取的誘餌回應會把某個用戶端的內容、
   `Set-Cookie` 與日期重播給所有人，評分、行為者身分與 IOC 遙測都會收斂到
   首個請求：

   - Cloudflare：為該主機建立 Cache Rule，`Cache eligibility: Bypass cache`
     （或 Page Rule `Cache Level: Bypass`）；不要開「Cache Everything」。
   - nginx：該 vhost 保持 `proxy_cache off;`；若全域設定了 `proxy_cache`，
     在此覆寫。
   - 其他 WAF/CDN：為該誘餌路由停用回應快取，且絕不快取帶有 `Set-Cookie`
     的回應。

   驗證：`curl -sI https://decoy.example.com/ | grep -i cf-cache-status`，
   Cloudflare 應印出 `BYPASS`，其他代理則不出現任何快取標頭。

---

## 3. 部署於正式環境路徑下（`base_path`）

MirageGate 可以擁有正式主機名的一個子路徑（例如
`https://www.example.com/staging/`），並具備**完整**影子世界：入口網站、登入、
robots/sitemap 誘餌、串接的 staging API、死路、泥沼、T0–T4 評分與 T4 中斷。
沒有能力降級。

```sh
# .env
DEPLOY_MODE=base_path
BASE_PATH=/staging                     # 乾淨的路徑前綴；"/" = 專用主機
EXIT_URL=https://www.example.com/      # 出口連結指向真實正式根
ALLOWED_HOSTS=www.example.com
MIRAGE_TRUST_PROXY_CIDRS=10.30.0.10/32 # 前置代理對端（切勿加入 allowlist）
```

```sh
make init        # 帶前綴渲染 configs/edge-config.json
make recreate    # 套用（全新安裝用 make setup）
```

YAML 後備是 `configs/miragegate.yaml` 中的 `base_path: /staging` 與
`exit_url: ...`；`BASE_PATH` 為空時保留它。由於渲染器讀取 `.env`，
`make setup` 會重現 base_path 模式，而不再退回 `/`。

在前置代理**僅**路由該前綴，且**不要剝離**它：

```nginx
location = /staging { return 301 /staging/; }
location /staging/ {
    proxy_pass http://10.30.0.20:8080;
    proxy_http_version 1.1;
    proxy_set_header Host              $host;
    proxy_set_header X-Forwarded-For   $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
}
# everything else stays on production
```

網域根層的 `robots.txt`/`sitemap.xml` 仍屬於正式環境（HTTP 語意）。請在正式環境的
robots.txt 加入 `Disallow: /staging/` 以保留爬蟲誘餌；前綴範圍的版本會在
`/staging/` 下提供，分支已重新錨定。

| 能力 | 路徑前綴模式 |
| :--- | :--- |
| 完整影子世界、API 鏈、死路、泥沼、T4 中斷 | ✅ 位於前綴下 |
| T0–T4 評分、行為者身分、IP 下限、鎖定種子 | ✅ 不變 |
| `sid` cookie 隔離 | ✅ `Path=/staging`，不與正式環境衝突 |
| 人類退出連結 | ✅ 指向真實的正式環境根 |
| 遙測 | ✅ 保留完整請求 URI |
| 網域根層 robots/sitemap 擁有權 | ⚠️ 仍屬正式環境；請使用 `Disallow:` 誘餌 |

以 `make e2e-base-path`（18 項檢查）驗證。前綴之外但仍到達邊緣的請求，會取得
單純且不計分的 404。

---

## 4. 影子世界真實感：你自己的網域與品牌

影子世界預設使用 RFC 2606 保留的 `.internal.invalid` 區域，以及虛構品牌（安全：
永不解析、絕不指向第三方基礎設施，但會是蜜罐的破綻）。可從 `.env` 控制該區域：

```sh
# .env
WORLD_DOMAIN=example.com            # a domain YOU own
WORLD_ORGANIZATION="Example Holdings"
```

然後重新烘焙並重建：

```sh
make bake && make recreate
# bake output: ... (mode=deterministic, zone=example.com)
```

內聯覆寫同樣可行（`WORLD_DOMAIN=staging.example.com make bake`）。進階的每個檢出
各自獨立的檔案 `configs/world.json`（由 `make init` 建立，包含
`domain`/`organization`/`staging_host`/`service`）仍然存在，且在設定非空值時
**優先於 `.env`**，因此 `.env` 是部署預設值，而該檔案則是特定覆寫。

影子世界隨後會渲染為 `stage-01.example-holdings.example.com`——一個看似合理的
*你*的 staging 環境外洩。安全性不變：憑證維持合成且標記到期，區域會記錄在每個
帳本（`world_zone`）中，且 baker 會拒絕設定區域之外的任何主機。請使用你控制的
區域，將它指向誘餌，或讓它保持不解析；絕不使用第三方網域。清除 `WORLD_DOMAIN`
（並將 `configs/world.json` 中的 `domain` 設為 `null`）即可回到保留區域的預設
值。`make info` 在預設值使用期間會發出警告。

---

## 5. 設定參考

### 5.1 環境（`.env`）

由 `make init` 產生；範本見 [.env.example](../.env.example)。
`make init` 渲染 `configs/edge-config.json` 時會將下列部署開關疊加到
`configs/miragegate.yaml` 之上：非空的 `.env` 值優先，空值保留 YAML。CIDR
清單取聯集。編輯任一來源後執行 `make init && make recreate`。

| 變數 | 預設值 | 用途 |
| :--- | :--- | :--- |
| `EDGE_BIND_IP` | `0.0.0.0` | 邊緣發布位址；限制為 DMZ 介面 |
| `EDGE_HTTP_PORT` / `EDGE_HTTPS_PORT` | `8080` / `8443` | 主機連接埠對應（直連時為 443） |
| `TLS_HOSTNAME` | `staging.invalid` | 憑證主機名與安裝摘要 |
| `DEPLOY_MODE` | `direct` | `direct`、`base_path` 或 `behind_proxy`；由 `make init` 驗證（§1.5） |
| `BASE_PATH` | 空 | `base_path` 模式的路徑前綴（空 = YAML，預設 `/`） |
| `EXIT_URL` | 空 | 人類出口連結目標（空 = YAML，預設 `/`） |
| `HOST_GUARD` | `enforce` | `enforce` = 只有 `ALLOWED_HOSTS` 能看到誘餌；`disabled` 僅開發 |
| `ALLOWED_HOSTS` | TLS 主機名 | 逗號分隔的精確誘餌主機名（IDN 用 punycode） |
| `MGMT_BIND_IP` / `MGMT_PORT` | `127.0.0.1` / `9090` | Pull API 與 `/metrics` 綁定位址及主機連接埠 |
| `VALKEY_PASS` / `VALKEY_HEALTH_PASS` / `IOC_VALKEY_PASS` | 產生 | ACL 憑證（`make render`/`make init` 保留既有強密鑰；`make rotate-secrets` 輪換） |
| `IOC_API_BEARER_TOKEN` | 產生 | Pull API 與 `/metrics` Bearer 權杖 |
| `WEBHOOK_HMAC_SECRET` | 產生 | Webhook 簽章密鑰 |
| `MIRAGE_WEBHOOK_TARGETS` | 空 | 逗號分隔的 webhook 目標 URL（空 = YAML） |
| `MIRAGE_WEBHOOK_ALLOWED_PRIVATE_HOSTS` | 空 | 限定範圍的私有 `host[:port]` SSRF 例外（如 `notify-relay:9099`；優於 `ALLOW_PRIVATE`） |
| `MIRAGE_WEBHOOK_ALLOW_PRIVATE` | 空 | 全域私有目標逃生口（`true`/`false`，空 = YAML；僅測試） |
| `IOC_CLASS_THRESHOLDS` | 空 | 用戶端歸因門檻的部分 JSON 覆寫 |
| `MIRAGE_DRY_RUN` | `true` | `true` = 僅評分/觀察；不啟用泥沼或 444 |
| `MIRAGE_T4_POLICY` | 空 | `exploit_only`（預設）或 `volume`（空 = YAML） |
| `MIRAGE_PIVOT_PREFIXES` | 空 | 觸發 T4 `pivot_attempt` 的逗號分隔正式路徑前綴（空 = YAML） |
| `MIRAGE_ALLOWLIST_CIDRS` | loopback/範例 | 渲染進 edge 設定，並在執行期與檔案取聯集 |
| `MIRAGE_CRAWLER_ALLOWLIST` / `MIRAGE_DISABLE_CRAWLER_ALLOWLIST` | YAML 預設 | 覆寫爬蟲 UA 清單（`none` 或 `DISABLE=true` 徹底停用 UA 繞過） |
| `MIRAGE_SESSION_SALT` | 產生 | 行為者鍵鹽（跨 `make init`/`make rotate-secrets` 保留） |
| `MIRAGE_TRUST_PROXY_CIDRS` | 空 | 僅這些對端可提供 `X-Forwarded-For` / JA4 標頭；渲染並在執行期取聯集 |
| `MIRAGE_IPV6_PREFIX_LEN` | 空 | IPv6 IP 下限聚合前綴長度（1–128；空 = YAML，預設 `64`） |
| `MIRAGE_JA4_HEADER` | 空 | 可信代理傳遞的 TLS/JA4 指紋標頭名（如 `X-JA4`；空 = 停用） |
| `MIRAGE_TLS_STRICT_SNI` | 空 | `true` 在 `HOST_GUARD=enforce` 時中止 `:8443` 上未知/缺失 SNI 的 TLS 交握 |
| `MIRAGE_WORLDS` | `4` | `make bake` 烘焙的影子世界數量 |
| `MIRAGE_VERBOSE` | `false` | `true` 在 edge、ioc-engine、notify-relay 與 waf-sync 啟用詳細診斷日誌（絕不記錄密鑰） |
| `MIRAGE_IOC_TTL_HOURS` | 空 | 最後一次請求後 EDL/API/STIX 的保留時間（空 = YAML，預設 24；1–8760） |
| `MIRAGE_SESSION_TTL_SECONDS` | 空 | 閒置後邊緣層級/種子/IP 下限的記憶時間（空 = YAML，預設 3600；執行期讀取 + 渲染） |
| `MIRAGE_EDL_MAX_ENTRIES` | 空 | EDL 條目上限（空 = YAML，預設 10000） |
| `MIRAGE_IP_COOLDOWN_MINUTES` | 空 | 每 IP webhook 冷卻；不是層級保留 |
| `MIRAGE_EVIDENCE_RETENTION_DAYS` / `MIRAGE_EVIDENCE_MAX_ROWS` | 空 | `ioc_events` 保留天數（1–3650，預設 30）與列數上限（預設 1000000） |
| `WORLD_DOMAIN` | 空 | 烘焙影子世界所用的區域（空 = 保留的 `.internal.invalid`）；請設定你擁有的網域 |
| `WORLD_ORGANIZATION` | 空 | 誘餌頁面/主機名中的品牌（空 = 虛構）；含空格的值請加引號 |
| `WORLD_THEME` | 空 | 影子世界主題/外觀：`deploy_console`（預設）、`api_gateway`、`ci_runner`、`saas_admin` 或 `auto` |
| `WORLD_ROUTE_RANDOMIZATION` | `false` | 可選的逐種子路由葉名隨機化；需要重新烘焙 |

細粒度評分/泥沼微調門檻留在 `configs/miragegate.yaml`，多管道通知路由留在
`configs/notify.toml`，Vector 管線定義留在 `configs/vector.yaml`（SIEM sink
密鑰如 `SPLUNK_HEC_TOKEN`、`ELASTIC_*`、`AZURE_*`、`CHRONICLE_TOKEN` 從
`.env` 透傳）。

可選逐種子路由隨機化是**烘焙期**功能：設定
`WORLD_ROUTE_RANDOMIZATION=true`（或 `configs/world.json` 中的
`route_randomization: true`）並執行 `make bake`。沒有路由表的既有世界繼續使用
舊版固定路徑。詳見 [ROUTE_RANDOMIZATION.zh-TW.md](ROUTE_RANDOMIZATION.zh-TW.md)。

### 5.2 執行期策略（`configs/miragegate.yaml`）

首次 `make init` 時從 `configs/miragegate.example.yaml` 複製。

`.env` 的部署覆寫在設定時優先：`BASE_PATH`、`EXIT_URL`、
`HOST_GUARD`/`ALLOWED_HOSTS` 與 CIDR 清單由渲染器套用（執行期再次生效）；
空值保留 YAML。`MIRAGE_IOC_TTL_HOURS`、`MIRAGE_EDL_MAX_ENTRIES` 與
`MIRAGE_IP_COOLDOWN_MINUTES` 覆寫引擎的對應 `feeds`/`thresholds` 欄位；
`MIRAGE_SESSION_TTL_SECONDS` 渲染進 edge JSON。其他進階閾值僅限 YAML。

| 區段 | 可調項 |
| :--- | :--- |
| `thresholds` | 層級分值/訊號下限/回合預算、工作階段 TTL、節奏、泥沼時間、Webhook 冷卻 |
| `t4_policy` | `exploit_only`（預設）或舊版 `volume` |
| `pivot_prefixes` | 應觸發 T4 的正式環境路徑前綴 |
| `exit_url` | 對人類安全的退出連結目標（`/` = 誘餌根） |
| `base_path` | `/` = 專用主機名；乾淨前綴 = 正式環境路徑下的完整影子世界 |
| `host_guard` / `allowed_hosts` | `.env` `HOST_GUARD`/`ALLOWED_HOSTS` 的後備（非空的環境清單優先） |
| `allowlist_cidrs` | 繞過評分與遙測的用戶端 |
| `crawler_allowlist` | 在非探測路徑豁免的 UA token（可偽造） |
| `trust_proxy_cidrs` | 其 `X-Forwarded-For` 被接受的對端 |
| `webhooks` | 目標、逾時、重試次數、退避基數、私有目標測試旗標 |
| `feeds` | IOC TTL 與 EDL 大小上限 |
| `api` | Pull API 監聽位址 |

影子世界的品牌/區域位於 `configs/world.json`（僅在烘焙時使用，請求期間絕不
讀取）。邊緣會取用渲染後的 JSON 檢視（`configs/edge-config.json`），因為 LuaJIT
沒有 YAML 解析器；渲染器使用 PyYAML，以與 Go 載入器完全一致（其回退機制在嚴格
子集之外會直接報錯），因此兩半始終執行相同的策略。

---

## 6. 密鑰、TLS 與狀態

- `make init` / `make render` 僅產生缺失/佔位密鑰並重新渲染
  `configs/valkey.acl` 與 `configs/edge-config.json`，**不會輪換既有強密鑰**，
  因此日常修改設定不會中斷 SIEM 輪詢器或 `notify-relay`。需要輪換憑證時明確
  執行 `make rotate-secrets`（`./scripts/init-secrets.sh --rotate`，除非附加
  `--rotate-salt` 仍保留 `MIRAGE_SESSION_SALT`），再以 `make recreate`（保留
  資料卷）或 `make setup`（完全重設）生效。懷疑主機遭入侵後，請執行完全重設並
  重新簽發密鑰。
- TLS：`make init` 會為 `TLS_HOSTNAME` 建立自簽憑證。請在
  `certs/tls.crt|tls.key` 安裝真實憑證並執行 `make recreate`；主機名變更時請
  重新執行 `make init`。主機金鑰維持 0600；資料卷引導程序會將它複製為由
  UID 10001 擁有的 0400 檔案。
- 若 IoC 歷史紀錄重要，請備份狀態資料卷：

```sh
docker run --rm -v miragegate_sqlite_data:/data:ro -v "$PWD":/backup \
  busybox tar czf /backup/miragegate-sqlite.tgz -C /data .
docker run --rm -v miragegate_ocsf_logs:/data:ro -v "$PWD":/backup \
  busybox tar czf /backup/miragegate-ocsf.tgz -C /data .
```

### 資料生命週期

| 資料 | 位置 | 預設保留期 |
| :--- | :--- | :--- |
| 行為者層級、種子、IP 下限 | shared dict + `valkey_data` | 1 小時滑動工作階段 TTL |
| IoC | `sqlite_data` + Pull API/EDL/STIX | 最後出現後 24 小時刪除 |
| 請求證據（`ioc_events`） | `sqlite_data` | 30 天，上限 100 萬列 |
| OCSF 發現 | `ocsf_logs` | 10 MB × 3 個輪替檔案 |
| Webhook 冷卻/歷史 | SQLite | 7 天 |
| 已送出/死信 Webhook 工作 | SQLite | 7 天 |
| 容器日誌 | Docker json-file | 10 MB × 3 |
| 影子世界 / 憑證 | `worlds/` / `certs/` | 直到 `make clean` / 被替換 |

預設值可在 `configs/miragegate.example.yaml` 與 `configs/vector.yaml` 中設定；
邊緣工作階段 TTL 會渲染進 `configs/edge-config.json`。保留期相關開關也可在
`.env` 設定（非空值優先）：`MIRAGE_IOC_TTL_HOURS`、
`MIRAGE_SESSION_TTL_SECONDS`、`MIRAGE_EDL_MAX_ENTRIES` 與
`MIRAGE_IP_COOLDOWN_MINUTES`。

**為什麼是 24 小時？** 面對網際網路的誘捕面上，每個來源 IP 只保留一列 IOC。
無限期保留會持續成長 SQLite 與 EDL 饋送，並讓來源 IP（在許多司法管轄區屬於
個人資料）留存超過所需。24 小時涵蓋一天的取證與 SIEM 攝取，隨後讓
NAT/CGNAT 對端與回收的雲端位址自然衰減，而不是被永久封鎖；
`feeds.ioc_ttl_hours` 接受 1–8760（一年）。1 小時的工作階段 TTL 是另一回事，
且刻意更短：它是邊緣的易失記憶體（層級、種子、IP 下限），不是歸檔。若希望
返回的行為者保留層級，請同時調高 `MIRAGE_SESSION_TTL_SECONDS` 與
`MIRAGE_IOC_TTL_HOURS`；若要長期封鎖，請在 WAF/防火牆側執行 EDL。

---

## 7. 主機防火牆（DMZ 出口鎖）

在 Linux DMZ 主機上，於堆疊啟動後以及 Docker 守護程序重新啟動後套用出口鎖：

```sh
sudo ./scripts/harden-dmz-firewall.sh apply
sudo ./scripts/harden-dmz-firewall.sh check
```

該指令碼會限制 MirageGate 容器的出口流量（兩個邊緣來源範圍；不提供全面性的
DNS 允許）。內部 SIEM 可用 `MIRAGE_SIEM_ALLOW_CIDRS="10.20.0.5/32,..."` 設為
例外；持久化見
[deploy/miragegate-firewall.service](../deploy/miragegate-firewall.service)。它
不會動態封鎖攻擊者 IP——那是 EDL/Webhook 整合的職責。

---

## 8. Pull API

所有 `/api/*` 路由都需要 `Authorization: Bearer <IOC_API_BEARER_TOKEN>`；比較是
對 SHA-256 摘要進行的恆定時間比較。`/healthz` 僅在其 loopback 綁定位址上公開；
邊緣沒有公開的健康檢查端點。

| 端點 | 說明 |
| :--- | :--- |
| `GET /healthz` | 管理 API 存活探針（loopback） |
| `GET /metrics` | Prometheus 指標（層級、用戶端分類、事件、webhook 佇列、串流計數；Bearer 驗證） |
| `GET /api/v1/iocs` | JSON IoC，可篩選 |
| `GET /api/v1/iocs?format=stix` | STIX 2.1 bundle |
| `GET /api/v1/iocs/{ip}` | 單一 IoC 與累計證據 |
| `DELETE /api/v1/iocs/{ip}` | 解封/重設誤報 IP（刪除 SQLite 狀態並清除 Valkey `sess:ip:`/`sess:` 鍵） |
| `GET /api/v1/iocs/{ip}/events?limit=100` | 僅附加的請求證據，最新優先（`limit` 1–500，預設 100） |
| `GET /api/v1/feeds/edl.txt` | 作用中 T3/T4 IP，每行一個（上限 `edl_max_entries`） |

日常主機端排查可使用 [scripts/mgctl.py](../scripts/mgctl.py)（`make status`、
`make unban IP=203.0.113.7` 或 `python3 scripts/mgctl.py inspect <ip>`）。

`/api/v1/iocs` 查詢參數：`min_tier`（T0–T4，預設全部）、`host`（精確的正規化
誘餌主機名）、`since`（RFC3339，預設 24 小時前）、`active`（`true`/`false`，預設
false）、`format`（`json`/`stix`，預設 JSON）、`limit`（1–1000，預設 500）。
`/api/v1/feeds/edl.txt` 僅匯出作用中的 T3/T4 IP 且不接受查詢參數；若需一併包含
T2 行為者，請查詢 `/api/v1/iocs?min_tier=T2&active=true`。

```sh
TOKEN=$(grep '^IOC_API_BEARER_TOKEN=' .env | cut -d= -f2-)

curl -s -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:9090/api/v1/iocs?min_tier=T3&since=2026-01-01T00:00:00Z&active=true'
curl -s -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:9090/api/v1/iocs?format=stix'
curl -s -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:9090/api/v1/feeds/edl.txt'
curl -s -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:9090/api/v1/iocs/203.0.113.7'
curl -s -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:9090/api/v1/iocs/203.0.113.7/events?limit=20'
```

JSON 結構：

```json
{"count": 1, "iocs": [
  {"ip": "203.0.113.7", "host": "deception.example.com", "tier": "T3", "previous_tier": "T2",
   "first_seen": "2026-12-06T10:00:00Z", "last_seen": "2026-12-06T10:03:00Z",
   "active": true, "seed": "seed_02", "confidence": 75,
   "confidence_band": "high", "confidence_method": "heuristic_v1",
   "request_confidence": 61,
   "confidence_factors": {"tier_base": 40, "breadth": 16, "max_score": 14,
     "persistence": 11, "decisive": 0, "repetition": 0, "penalty": -6},
   "evidence": {"event_count": 12, "max_score": 7, "max_independent": 3,
     "distinct_signal_classes": 5, "ip_floor_only": false,
     "last_event_age_s": 180},
   "client_class": "agent_like", "class_confidence": 72,
   "class_factors": {"revisit": 28, "think": 32, "write": 12, "archive": 0},
   "class_method": "heuristic_v1",
   "rotation_hint": true,
   "first_tier": "T1", "tier_since": "2026-12-06T10:02:57Z",
   "signal_counts": {"tooling": 12, "canary": 7, "cadence": 4},
   "last_escalation": {
     "from": "T1", "to": "T3", "at": "2026-12-06T10:02:57Z",
     "request_id": "4cf6...", "host": "deception.example.com", "uri": "/api/v2/debug/config",
     "method": "OPTIONS", "signals": ["canary", "trap_probe"],
     "score": 7, "independent": 2, "turns": 12
   }}
]}
```

`signals` 是最近一次請求的訊號清單；`signal_counts` 是累計值；`last_escalation`
記錄觸發升級的請求。`/events` 傳回僅附加的證據歷史，最新優先。

`confidence`（0–99）現在是**由證據推導**的，而非按層級固定：它綜合層級基數、
證據廣度（不同訊號類別數）、單一請求最高分數、持續性、決定性訊號與 canary
重複，再減去 IP 下限懲罰與陳舊衰減。`confidence_factors` 是各項精確貢獻，之和
等於 `confidence`，因此每個分數都可解釋；`confidence_band` 為
`low`/`medium`/`high`（`< 35`、`< 70`，其餘 high），OCSF 的 `confidence_id`
即取自該帶。`request_confidence` 只評估最近一次請求，`evidence` 彙總行為者
分數背後的計數器。信賴度在讀取時重算，因此閒置行為者會衰減；層級永不下降。
見 [ARCHITECTURE.zh-TW.md §信賴度模型](ARCHITECTURE.zh-TW.md#信賴度模型)。

`client_class`（`agent_like`、`scanner_like` 或 `unknown`）是依據行為者
最近請求視窗產生的行為歸因（重訪、思考間隔、寫入動詞、歸檔探測懲罰；絕不
使用 User-Agent），每次事件後與 `class_confidence`、`class_factors`、
`class_method` 一併持久化。可透過 `ioc-engine` 上的部分 JSON 環境變數
`IOC_CLASS_THRESHOLDS` 在執行期微調門檻。見
[ARCHITECTURE.zh-TW.md §用戶端分類](ARCHITECTURE.zh-TW.md#用戶端分類)。

### Webhook

僅在狀態轉移時 POST（首次 T3、T4 升級），並具備依 IP/依層級的冷卻、有界指數
退避（最多 5 次重試；`0` 表示停用）、SQLite 持久化與死信狀態。

```json
{"event": "miragegate.state_transition", "ip": "203.0.113.7",
 "host": "deception.example.com",
 "tier": "T3", "previous_tier": "T2", "session_id": "...",
 "seed": "seed_02", "uri": "/api/v2/debug/tokens/validate",
 "signals": "canary,cadence,tooling,trap_probe", "score": 7,
 "confidence": 75, "confidence_band": "high", "request_confidence": 61,
 "rotation_hint": true, "timestamp": 1796552891}
```

標頭：`X-MirageGate-Timestamp: <unix-seconds>` 與
`X-MirageGate-Signature-256: sha256=<hex HMAC of timestamp + "." + body>`。

```python
import hashlib, hmac
expected = "sha256=" + hmac.new(
    secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256
).hexdigest()
ok = hmac.compare_digest(expected, received_signature)
```

接收端應以恆定時間比較進行驗證，並拒絕過舊的時間戳記。

### 通知中繼

聊天與值班渠道的報文格式化維持在核心堆疊之外。
[scripts/notify_relay.py](../scripts/notify_relay.py) 接收同一份已簽章的狀態
轉移 POST，並分送到 Telegram、Discord、Slack、Microsoft Teams、Google Chat、
Mattermost、Rocket.Chat、Matrix、飛書、釘釘、企業微信、ntfy、Gotify、
Pushover、PagerDuty、SMTP 或任意 HTTP 端點，邊緣負載與 HMAC 約定維持不變。

**容器 overlay（建議）：** `compose.notify.yaml` 在 `siem_egress` 上以非
root、唯讀容器執行中繼。`make up` 不會啟動它。

```sh
cp configs/notify.example.toml configs/notify.toml   # 設定管道與 secret = "env:WEBHOOK_HMAC_SECRET"
make notify-check                                    # 驗證設定與 env:/file: 參照
make notify-up                                       # 建置並啟動 notify-relay
```

接著在 `.env`（`MIRAGE_WEBHOOK_TARGETS=http://notify-relay:9099/hook` 與
`MIRAGE_WEBHOOK_ALLOWED_PRIVATE_HOSTS=notify-relay:9099`）或
`configs/miragegate.yaml` 指向它，並執行 `make recreate`：

```yaml
webhooks:
  targets: ["http://notify-relay:9099/hook"]         # 主機模式改用 http://172.30.40.1:9099/hook
  allowed_private_hosts: ["notify-relay:9099"]       # 僅對該目標放行私有 IP（優於全域 allow_private_targets）
```

**主機模式：** 執行 `python3 scripts/notify_relay.py --config configs/notify.toml`
（可用 `--check` 驗證，或 `--test` 向所有啟用管道傳送一筆範例 T4 告警），
目標指向 `siem_egress` 主機閘道（`http://172.30.40.1:9099/hook`，搭配
`allowed_private_hosts: ["172.30.40.1:9099"]`）。

請在 `configs/notify.toml` 中設定 `secret = "env:WEBHOOK_HMAC_SECRET"` 以驗
證 `X-MirageGate-Signature-256`。除攻擊者 `miragegate.state_transition`
事件（含 `client_class` 與 `class_confidence`）外，中繼也接受來自
[scripts/waf_sync.py](../scripts/waf_sync.py) 的批次 `miragegate.waf_sync`
更新/錯誤，以及來自 [scripts/health_watch.py](../scripts/health_watch.py) 的
邊緣觸發 `miragegate.system_status` 告警；可在 `configs/notify.toml` 依管道
設定 `events = ["state_transition"]` 或 `events = ["waf_sync", "system_status"]`
分流 SOC 與維運通知。容器模式下 `compose.notify.yaml` 僅逐項傳遞管道憑證，
不會傳入 Pull API Bearer Token 或 Valkey 密碼。優先使用
`allowed_private_hosts` 而非全域 `allow_private_targets: true`，以維持對其
他目標的撥號期 SSRF 防護。

---

## 9. SIEM 與下游封鎖

- OCSF NDJSON 會寫入 `ocsf_logs` 資料卷，並由 Vector 以唯讀方式讀取。請在
  `configs/vector.yaml` 啟用磁碟緩衝的 sink（Splunk HEC、Elastic/OpenSearch、
  Sentinel、Chronicle、OTLP）。console sink 預設為啟用。
- 入門 Sigma 規則與關聯查詢位於 [siem-rules/](../siem-rules/README.zh-TW.md)。
- OCSF 發現為 `Detection Finding` `class_uid 2004` / `type_uid 200401`、
  `metadata.version "1.10.0"`、嚴重度 T1 Informational → T4 High，並具備穩定的
  依 IP/依層級 `finding_info.uid`、毫秒時間戳記、可觀測項與 `unmapped` 證據
  區塊。
- STIX 輸出是穩定 `indicator--uuid` 物件的 `bundle--uuid`
  （`spec_version 2.1`、位址族正確的 `ipv4-addr`/`ipv6-addr` 模式、毫秒時間
  戳記）；過期 IoC 會被排除，而不是重新活化。
- 封鎖與路由分離：拉取 EDL 或消費 T3/T4 Webhook，並呼叫你的 WAF/防火牆 API。
  MirageGate 僅在自己的邊緣中斷（T4）。如需開箱即用的下游同步，可設定
  [configs/waf-sync.example.toml](../configs/waf-sync.example.toml) 並執行
  [scripts/waf_sync.py](../scripts/waf_sync.py)（`--check`、`--once --dry-run`），
  將篩選後的作用中 IP 同步至 Cloudflare IP 清單、CrowdSec LAPI、主機
  `nftables` 集合、原子 Nginx `deny`/CSV/純文字檔或 SOAR webhook。API 目標
  （`cloudflare`/`crowdsec`/`webhook`）可執行獨立的強化 `compose.waf-sync.yaml`
  overlay（`make waf-sync-up`，與 `notify-relay` 隔離）；主機 `nftables`/Nginx
  檔案目標請使用 [deploy/miragegate-waf-sync.timer](../deploy/miragegate-waf-sync.timer)。
  可選 `[notify]` 會向 `notify-relay` 傳送批次封鎖/解封摘要與邊緣觸發錯誤/恢復
  告警；獨立 VPS 的系統健康監控（死信、Valkey fail-open 錯誤、憑證到期）可
  透過 [deploy/miragegate-health-watch.timer](../deploy/miragegate-health-watch.timer)
  執行 [scripts/health_watch.py](../scripts/health_watch.py)。

---

## 10. 命令

| 命令 | 用途 |
| :--- | :--- |
| `make setup` | 全新安裝：init + bake + up + info（重設資料卷） |
| `make info` | 有效 URL、DNS 步驟、試跑狀態與指紋警告 |
| `make init` / `make render` | 初始化缺失密鑰並渲染 ACL、邊緣 JSON 與 TLS 憑證（保留既有強密鑰） |
| `make rotate-secrets` | 明確輪換 Valkey、API 與 webhook HMAC 密鑰（隨後 `make recreate`） |
| `make status` / `make unban IP=<ip>` | 檢視即時 IoC/指標摘要 / 從 SQLite + Valkey 移除誤報 IP |
| `make pull` | 預先拉取所有固定的公開映像（無需登入倉庫） |
| `make build` | 逐一建置 `edge` 與 `ioc-engine`（低記憶體安全） |
| `make recreate` | 套用新密鑰/設定，保留資料卷 |
| `make up` / `make down` | 啟動 / 停止（**down 會保留資料卷**） |
| `make down-v` | 停止並刪除資料卷（破壞性） |
| `make logs` | 追蹤所有即時日誌 |
| `make notify-up` / `make notify-down` | 啟動 / 停止可選通知中繼 overlay |
| `make notify-check` / `make notify-logs` | 驗證 `configs/notify.toml` / 追蹤中繼日誌 |
| `make waf-sync-up` / `make waf-sync-down` | 啟動 / 停止可選 WAF 同步 overlay（API 目標） |
| `make waf-sync-check` / `make waf-sync-logs` | 驗證 `configs/waf-sync.toml` / 追蹤 WAF 同步日誌 |
| `make bake` | 建置並執行確定性離線 baker |
| `make openui-prompt` / `make openui-render` / `make openui-check` | 輸出 AI OpenUI 世界設計提示詞（可傳 `SCENARIO=...`）/ 渲染並驗證範本 |
| `make test` | Go、Python、Lua 語法 + 單元測試、Vector 與 OpenResty 檢查 |
| `make validate` | 驗證全部 Compose 檔案並執行 `make test` |
| `make e2e` / `make e2e-base-path` | 完整容器測試套件（根 / 路徑前綴） |
| `make verify-isolation` | 執行期邊界檢查 |
| `make benchmark` / `make loadtest` | 記憶體/延遲與持續並行 |
| `make firewall-apply` / `make firewall-check` | 主機 DMZ 出口鎖（root） |
| `make clean` | 停止堆疊並刪除資料卷、烘焙世界、憑證與產生設定（破壞性） |

測試細節與目前證據：[TESTING.zh-TW.md](TESTING.zh-TW.md)。

---

## 11. 疑難排解

| 症狀 | 可能原因 | 處理方式 |
| :--- | :--- | :--- |
| `{"error":"blocked",...}`（403） | 用戶端 IP 處於 T4 且試跑開啟 | 等待 1 小時 TTL、改用全新 IP，或執行 `make setup` |
| 空回應 / `444` | `MIRAGE_DRY_RUN=false` 下的 T4 圍堵 | 預期行為；改用其他 IP 或重設狀態 |
| `403 not_available` | T1 死路 | 進一步升級或重設；不是伺服器錯誤 |
| 瀏覽器憑證警告 | 自簽誘餌憑證 | 安裝真實憑證，或在驗證時使用 `-k` |
| 用戶端 IP 是代理 / `172.30.10.1` | XFF 未覆寫或代理未受信任 | 設定 `proxy_set_header X-Forwarded-For $remote_addr` 與 `trust_proxy_cidrs` |
| 用戶端 IP 是 Cloudflare 網段（`172.64.x.x`、`104.16.x.x`、`2606:4700::`） | Cloudflare 終結 TCP，`$remote_addr` 未被還原 | 在 `http {}` 內 include `ngx_http_realip_module` 設定，`real_ip_header CF-Connecting-IP`（§2.3） |
| 設定檔出現 `permission denied` | 綁定掛載檔案模式 | 執行 `make init`（它會 chmod 唯讀設定檔） |
| Valkey 出現 `NOAUTH` / `WRONGPASS` | 密鑰已變更、容器未重建 | `make init && make recreate` |
| 連接埠 8080/8443/9090 被佔用 | 主機衝突 | 變更 `EDGE_HTTP_PORT` / `EDGE_HTTPS_PORT` / `MGMT_BIND_IP` |
| Vector 接近記憶體上限 | sink 大量突發 | 保持磁碟緩衝、提高 `mem_limit`，或減少 sink |
| 影子世界缺失 | 尚未烘焙 | `make bake` |
| 烘焙回報 `Permission denied`（`/out/worlds/seed_*`）或 `chmod: ... 'worlds': Operation not permitted` | `worlds/` 或其內的種子目錄屬於其他 UID（曾以 root 烘焙/清理，或遞迴 chown 了 `worlds`） | `make bake` 會自動修復歸屬；否則執行 `make clean`；不要把 `worlds` 本身 chown 給 10002 |
| `go build ... exit code: 137` | 小記憶體主機（1 GB）OOM | 加入交換空間（見 §1.1）後重試 `make setup` |
| Edge 重啟迴圈：`open() "/var/run/openresty/nginx.pid" failed (13: Permission denied)` | 某些 Docker/runc 版本會在 `docker inspect` 中列出 `tmpfs`，卻沒有在 `/var/run` 符號連結處真正掛載，UID 10001 無法寫入 | 目前映像把 pid 寫到 `/tmp/nginx.pid`（與 nginx 暫存檔同一個可寫 `/tmp` tmpfs）；執行 `make build` 和 `make recreate` |
| `! Your kernel does not support swap limit capabilities ... Memory limited without swap.` | cgroup v1 未啟用 swap 記帳（核心 4.x / 舊版 Ubuntu） | 無害：`mem_limit` 仍生效，只是 swap 不受限。可在核心 cmdline 加 `swapaccount=1` 並重啟啟用，或忽略 |
| `error getting credentials` / `Cannot autolaunch D-Bus` | 憑證輔助程式（`credsStore`/`credHelpers`）需要桌面工作階段 | compose 包裝腳本會自動回退至中性輔助程式；修復鑰匙圈/輔助程式即可永久解決 |
| `base_path` 在 `make setup` 後變回 `/` | 只改了 `configs/miragegate.yaml`（或 e2e basepath 檔案），`.env` 的 `BASE_PATH`/`DEPLOY_MODE` 為空 | 在 `.env` 設定 `DEPLOY_MODE=base_path` 與 `BASE_PATH=/staging`，然後 `make init && make recreate`（或 `make setup`） |
| `MIRAGE_TRUST_PROXY_CIDRS` 修改不生效 | 未重新渲染 `edge-config.json`，或 edge 容器未重建 | `make init && make recreate`；執行期也會併入環境值 |
| T4 IP 離開 EDL / 回來變成 T0 | IOC 列保留期（`feeds.ioc_ttl_hours`，24 小時）與邊緣工作階段/IP 下限 TTL（`session_ttl_seconds`，1 小時）都已過期 | 在 `.env` 調高 `MIRAGE_IOC_TTL_HOURS` / `MIRAGE_SESSION_TTL_SECONDS` 並執行 `make init && make recreate`（`make init` 會重新渲染 `edge-config.json`）；長期封鎖請在 WAF 執行（§6） |
| 通知中繼收不到訊息 / Webhook 因私有 IP 報錯進入死信 | `allow_private_targets` 預設為 `false`（SSRF 攔截），或中繼 HMAC 密鑰/管道設定失敗 | 在 `configs/miragegate.yaml` 設定 `allow_private_targets: true` 並 `make recreate`；用 `make notify-check` 與 `make notify-logs` 排查（§8） |
| `make down` 遺失資料 | 使用了 `down -v` / `make down-v` | 設計上即具破壞性；請從備份還原 |

---

## 12. 正式環境上線檢查清單

- [ ] 專用 DMZ VM/VLAN；不與正式環境共置。
- [ ] 專用誘捕主機名、真實 TLS 憑證，以及 `HOST_GUARD=enforce` 且 `ALLOWED_HOSTS` 僅保留公開網域（移除 `localhost`/`127.0.0.1`）。
- [ ] `EDGE_BIND_IP` = DMZ 介面；`MGMT_BIND_IP` 為 loopback 或管理 VLAN。
- [ ] 授權掃描器/監控納入允許清單；絕不包含代理。
- [ ] 代理覆寫 `X-Forwarded-For`；`trust_proxy_cidrs` 僅設為該代理。
- [ ] 前面是 Cloudflare 或任意 WAF/CDN 時：realip include 放在 `http {}` 內、`$remote_addr` 是用戶端而非邊緣 IP，且略過回應快取（§2.3–§2.4）。
- [ ] 已套用主機 `DOCKER-USER` 出口鎖（Docker 重新啟動後須再次套用）。
- [ ] 專用 SIEM sink；如有需要，設定 EDL/Webhook 接收端（或啟用帶 HMAC 驗證的可選 `notify-relay`）。
- [ ] 以試跑模式啟動；驗證 T0/T1/T2 與真實用戶端 IP。
- [ ] 設定 `MIRAGE_DRY_RUN=false`；在受控測試中驗證 T3/T4。
- [ ] 在 `.env` 設定 `WORLD_DOMAIN`/`WORLD_ORGANIZATION`（或設定 `configs/world.json`）並重新烘焙。
- [ ] 備份 `sqlite_data`/`ocsf_logs`；安排密鑰與憑證輪換。
