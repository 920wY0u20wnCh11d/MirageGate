# 运维与集成

> 简体中文版 · [English](OPERATIONS.md) · [繁體中文](OPERATIONS.zh-TW.md)

MirageGate 的部署、配置、API/feeds 与日常运维。设计见
[ARCHITECTURE.zh-CN.md](ARCHITECTURE.zh-CN.md)；策略理由见 [DECISIONS.zh-CN.md](DECISIONS.zh-CN.md)；
测试与证据见 [TESTING.zh-CN.md](TESTING.zh-CN.md)。

MirageGate **不是内联生产代理**。它是一个诱捕边界，拥有自己的 HTTP 主机名
——或通过 `base_path` 拥有生产主机名的一个子路径（完整能力，见下文）。

---

## 1. 部署：专用诱捕主机名

### 1.1 把 edge 指向 DMZ 并选择主机名

在仓库根目录运行。内联值会持久化进 `.env`。

```sh
TLS_HOSTNAME=deception.example.com \
EDGE_BIND_IP=10.30.0.20 \
EDGE_HTTPS_PORT=443 \
make setup
```

- `TLS_HOSTNAME` 是你控制的 DNS 名，也是证书主题。
- `EDGE_BIND_IP` 是 DMZ 接口地址（用真实地址，而非 `0.0.0.0`）。
- `EDGE_HTTPS_PORT=443` 假设 443 端口空闲；否则保留 `8443` 并在前面放反向
  代理。

`make setup` 重置容器/卷、生成密钥、烘焙世界、启动堆栈并打印 URL 与 DNS
步骤。它对现有 MirageGate 卷是破坏性的——用 `make init && make recreate`
在保留数据的同时应用配置或密钥变更。

在 1 GB 主机上，Go 构建可能耗尽内存而被终止（`go build ... exit code: 137`）。
首次构建前请添加交换空间；`make setup` 也会逐个构建 `edge` 与
`ioc-engine`，以降低峰值内存：

```sh
sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile
sudo mkswap /swapfile && sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
```

### 1.2 创建 DNS 记录

```text
deception.example.com.  A  10.30.0.20
```

若 DMZ edge 有公网/ULA IPv6 地址，使用 AAAA。edge 在容器内监听 IPv4 与
IPv6；要直接 IPv6 入口，发布绑定也须覆盖 IPv6（`EDGE_BIND_IP`），或在主机
代理处终结 IPv6。

### 1.3 验证

```sh
curl -k https://deception.example.com/robots.txt   # decoy branches
curl -k https://deception.example.com/sitemap.xml  # zero decoy routes
docker compose exec -T edge wget -qO- http://127.0.0.1:8081/healthz  # edge health
```

把 `certs/tls.crt` / `certs/tls.key` 替换为该主机名的真实证书并运行
`make recreate`。自签默认是剩余两个诱捕指纹之一；`make info` 在其使用时
发出警告。

### 1.4 主机名守卫：对 IP/vhost 扫描隐藏页面

edge 只对你列出的主机名提供诱饵。其他 `Host`（仅按 IP 的扫描、随机 vhost、
拼写错误）得到裸的 `200 text/plain`，主体为 `ok\n`——无 cookie、无世界、无
评分。拒绝事件可用于狩猎关联。在 `.env` 选择模式，Compose 会把它传给 edge 的
`MIRAGE_HOST_GUARD` / `MIRAGE_ALLOWED_HOSTS`：

```sh
HOST_GUARD=enforce
ALLOWED_HOSTS=deception.example.com,www.deception.example.com
```

- `enforce`（默认）：精确、大小写不敏感匹配。会去掉一个末尾点和数字
  `:port`。未知、缺失和 IP 直写的 `Host` 都得到 `ok`。
- `disabled`：仅开发用。守卫关闭，所有 Host 都到诱饵，启动时告警。
- `enforce` 且 `ALLOWED_HOSTS` 为空时 fail-closed：所有请求得到 `ok`，edge
  在启动时记录错误。请加入全部公开主机名。
- `configs/miragegate.yaml` 的 `host_guard` / `allowed_hosts` 作为后备；非空
  的 `.env` `ALLOWED_HOSTS` 会替换该列表，`.env` 的 `HOST_GUARD` 同理覆盖
  YAML。

```sh
make init       # 补齐缺失的 .env 键并重新渲染 edge JSON
make recreate   # 应用
```

在 edge 主机上验证：

```sh
# 未知 Host：200，恰好 3 字节，无 Set-Cookie
curl -si -H 'Host: not-mine.example' http://127.0.0.1:8080/ | head
# 允许的 Host：正常诱饵
curl -si -H 'Host: deception.example.com' http://127.0.0.1:8080/ | head
```

`localhost` / `127.0.0.1` 便于本地检查，但公开部署时应从 `ALLOWED_HOSTS`
移除。守卫是隐蔽而非认证：已知道列表内主机名的客户端仍可发送它；它也不能
隐藏 DNS、证书透明日志或 TLS 指纹。

---

**在路由与客户端 IP 验证之前，不要设置 `MIRAGE_DRY_RUN=false`。**

### 1.5 部署模式

支持三种部署形态。部署级开关放在 `.env`；`make init` 将它们叠加到
`configs/miragegate.yaml` 之上渲染进 `configs/edge-config.json`，因此
`make setup` 与 `make recreate` 会复现同一形态，而不会回落到 YAML 默认值。

| 模式 | `DEPLOY_MODE` | 必需项 | 前置代理 |
| :--- | :--- | :--- | :--- |
| 专用诱捕主机 | `direct` | `TLS_HOSTNAME`、`ALLOWED_HOSTS` | 可选 |
| 生产子路径 | `base_path` | `BASE_PATH=/staging`、`ALLOWED_HOSTS`、`MIRAGE_TRUST_PROXY_CIDRS=<代理对端>` | 仅路由该前缀（§3） |
| WAF/CDN 之后 | `behind_proxy` | `MIRAGE_TRUST_PROXY_CIDRS=<代理对端>`、`ALLOWED_HOSTS` | 还原真实 IP（§2.3）、绕过缓存（§2.4） |

`make init` 会拒绝未知的 `DEPLOY_MODE`，并在 `base_path` 模式没有
`BASE_PATH`（且 YAML 也没有前缀）或 `behind_proxy` 模式没有信任 CIDR 时告警。
`BASE_PATH`/`EXIT_URL` 为空时保留 YAML 值，因此仅用 YAML 的既有部署在升级
时不会被覆盖。

```sh
# 专用主机（默认）
DEPLOY_MODE=direct
TLS_HOSTNAME=deception.example.com
ALLOWED_HOSTS=deception.example.com
BASE_PATH=
EXIT_URL=

# 生产子路径：完整世界位于 /staging
DEPLOY_MODE=base_path
BASE_PATH=/staging
EXIT_URL=https://www.example.com/
ALLOWED_HOSTS=www.example.com
MIRAGE_TRUST_PROXY_CIDRS=10.30.0.10/32   # 前置代理对端

# 位于 nginx/WAF/Cloudflare 之后
DEPLOY_MODE=behind_proxy
MIRAGE_TRUST_PROXY_CIDRS=10.30.0.10/32
ALLOWED_HOSTS=deception.example.com
```

修改 `.env` 后运行 `make init && make recreate`（全新安装用 `make setup`）。
直接编辑 `configs/miragegate.yaml` 也可以，但非空的 `.env` 值优先，YAML 值
只是后备。

---

## 2. 前置反向代理（Nginx / ingress）

把专用主机名作为新的虚拟服务器；完整示例见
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

然后让 edge **仅信任该代理**，通过 `.env`：

```sh
# .env
MIRAGE_TRUST_PROXY_CIDRS=10.30.0.10/32   # nginx 对端，不是客户端网段
DEPLOY_MODE=behind_proxy
```

`make init` 会把它渲染进 `configs/edge-config.json`；edge 运行时还会并入环境
值，因此渲染文件与实时策略一致。YAML 的 `trust_proxy_cidrs` 仍作为后备。
edge 从右向左遍历 XFF 链并跳过可信跳，因此覆写式（`$remote_addr`）与追加式
（`proxy_add_x_forwarded_for`）代理都安全；覆写最简单。

**不要**把代理地址放进 `MIRAGE_ALLOWLIST_CIDRS`：允许列表意为“永不评分”，
信任代理列表意为“接受其 XFF”。

应用 `.env` 或 `configs/miragegate.yaml` 的策略变更：

```sh
make init        # 重新渲染 configs/edge-config.json
make recreate    # 应用到运行中的容器
```

在第一个经代理的请求后验证客户端 IP：

```sh
TOKEN=$(grep '^IOC_API_BEARER_TOKEN=' .env | cut -d= -f2-)
curl -s -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:9090/api/v1/iocs?limit=10'
```

返回的 `ip` 必须是真实客户端，而非代理或 `172.30.10.1`。

### 2.1 多个域名共用一个 `base_path`

所有允许主机名可以共用一个 `base_path` 与一份 edge 配置。把每个名字放进
`ALLOWED_HOSTS`，并使用一个虚拟服务器（或按证书分组）：

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name deception.example.com deception2.example.com;
    ssl_certificate     /etc/ssl/decoy-multisan.crt;   # SAN 或通配符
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

edge 的 `sid` cookie 没有 `Domain` 属性，因此每个域名有独立会话；actor 层级键
（IP + UA 家族 + 语言家族）在所有允许主机间共享。不支持每个主机使用不同的
`base_path`：烘焙世界在预加载时只重新锚定一次。

### 2.2 在 nginx 前加 WAF

`客户端 -> WAF -> nginx -> edge` 可行，但需满足：

1. **端到端保留原始 `Host`。** 如果 WAF 或 nginx 把 `Host` 改写成固定源站名，
   主机名守卫会拒绝一切或接受一切。此路由绝不使用固定 origin host。
2. **诱饵主机在 WAF 使用检测/透传模式。** 机器人挑战、JS 挑战、托管规则拦截
   与 WAF 限速会让 edge 看不到探测，缓存也会破坏节奏与死路一致性。
3. **传递可信客户端 IP。** WAF 必须覆盖/清洗 `X-Forwarded-For`（或专用头）。
   在 nginx 用 `set_real_ip_from <WAF 网段>; real_ip_header ...;
   real_ip_recursive on;` 还原 `$remote_addr`，只把真实客户端发给 edge。edge
   的 `trust_proxy_cidrs` 只填 **nginx 对端**。Cloudflare 的网段是公开固定的，
   具体做法见 §2.3。
4. **透传原始 URI 与有界请求体。** WAF 的 URI 规范化可能抹掉
   traversal/injection 信号；`client_max_body_size 16k` 与
   `client_body_buffer_size 16k` 保证 POST 检查可用。
5. **超时大于 T3 泥沼**（约 4 秒）：`proxy_read_timeout 30s`，
   `proxy_buffering off`。
6. **加固公网默认服务器。** 未知 `Host`/SNI 应得到裸 `ok` 与中性证书，而不是
   诱饵证书或 WAF/nginx 的品牌页。80 端口重定向到 `https://$host/`，绝不
   硬编码诱饵域名。

若 edge 只能由 nginx 访问，不要把它发布到公网接口
（`EDGE_BIND_IP=127.0.0.1` 或内部 Docker 网络）。主机名守卫是端口被误暴露时
的最后一道防线。

### 2.3 在 nginx 前加 Cloudflare

Cloudflare 终结 TCP，因此 nginx 的 `$remote_addr` 是 **Cloudflare 边缘地址**
（`172.64.x.x`、`104.16.x.x`、`2606:4700::...`）。配合
`proxy_set_header X-Forwarded-For $remote_addr`，到达 edge 的就是这个边缘 IP，
于是 actor 键、允许列表匹配与按源计数全部记在 Cloudflare 主机上，而不是客户端。

§2 的代理行不需要改。要修的是 `$remote_addr` 的*含义*，用
`ngx_http_realip_module`，在 `/etc/nginx/nginx.conf` 中只 include 一次：

```nginx
http {
    include /etc/nginx/cloudflare-realip.conf;   # 放在 vhost include 之前
    include /etc/nginx/conf.d/*.conf;
    include /etc/nginx/sites-enabled/*;
}
```

它必须位于 **`http {}` 内** 并对所有 vhost 生效：不能放在文件顶层
（`"set_real_ip_from" directive is not allowed here`），不能放在 `events {}`，
也不能只放进某一个 `server {}`，否则其他 vhost 仍拿到边缘 IP。`http` 内的
先后顺序无关紧要，这些指令按请求生效。现成文件见
[deploy/cloudflare-realip.conf.example](../deploy/cloudflare-realip.conf.example)：
`https://www.cloudflare.com/ips-v4` 与 `.../ips-v6` 的全部网段，外加
`real_ip_header CF-Connecting-IP;` 与 `real_ip_recursive on;`。

用 `CF-Connecting-IP`，而不是 `X-Forwarded-For`。Cloudflare 总是用客户端地址
**覆盖** `CF-Connecting-IP`，但对 `X-Forwarded-For` 是**追加**，因此 XFF 必须
配 `real_ip_recursive on`，从右向左跳过客户端自带的链；单值头没有这个问题。
`set_real_ip_from` 还保证对端不是 Cloudflare 时该头不被信任，所以直接打源站
无法伪造。但仍应把源站防火墙限定为 Cloudflare 网段：源站 IP 一旦泄露，所有
控制同时失效。

然后 reload 并确认：

```sh
nginx -t && nginx -s reload
TOKEN=$(grep '^IOC_API_BEARER_TOKEN=' .env | cut -d= -f2-)
curl -s -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:9090/api/v1/iocs?limit=10'
```

返回的 `ip` 必须是客户端，而不是 Cloudflare 网段。edge 仍然只信任 nginx：
把 Cloudflare 网段写进 `trust_proxy_cidrs`，会让 edge 去信任一个 Cloudflare
只追加、不覆盖的头。

```sh
# .env
MIRAGE_TRUST_PROXY_CIDRS=10.30.0.10/32   # nginx 对端，绝不是 Cloudflare 网段
```

**保持网段更新。** Cloudflare 会增加网段，过期列表会让客户端悄悄退回边缘 IP。
应生成该文件而不是手改（每周 cron 足够）：

```sh
# `echo` matters: both endpoints omit the final newline.
{ curl -fsS https://www.cloudflare.com/ips-v4; echo
  curl -fsS https://www.cloudflare.com/ips-v6; echo; } \
  | sed 's|^|set_real_ip_from |; s|$|;|' > /tmp/cf-realip
printf 'real_ip_header    CF-Connecting-IP;\nreal_ip_recursive on;\n' >> /tmp/cf-realip
install -m 0644 /tmp/cf-realip /etc/nginx/cloudflare-realip.conf
nginx -t && nginx -s reload
```

**边界情况。**

| 现象 | 原因 | 处理 |
| :--- | :--- | :--- |
| 客户端 IP 仍是 `172.64.x.x` / `104.16.x.x` / `2606:4700::` | 未 include、放错上下文或未 reload | `nginx -T` 会打印展开后的配置；网段必须位于 `http {}` 内 |
| 客户端 IP 是 `127.0.0.1` / `::1` | 用的是 Cloudflare **Tunnel**（`cloudflared`），不是代理 DNS | 追加 `set_real_ip_from 127.0.0.1;` 与 `set_real_ip_from ::1;` |
| 客户端 IP 落在 `240.0.0.0/4` | zone 开启了 **Pseudo IPv4** | 关掉：源站是双栈，`CF-Connecting-IP` 会带上真实地址族 |
| 客户端 IP 在真实值与边缘 IP 间跳动 | 网段列表过期或缺少某段 | 重新生成 include |

### 2.4 任意 WAF/CDN 的真实 IP 与缓存绕过

Cloudflare 只是上面的示例；任何在 nginx 之前终结 TLS 的 WAF 或 CDN 都适用
同样两条规则：

1. **代理前先还原客户端 IP。** nginx 必须从 WAF 覆写的头中解析出
   `$remote_addr`，否则 edge 看到的是 WAF 出口地址：

   ```nginx
   # 位于 MirageGate 之前的 nginx 的 http {}
   set_real_ip_from 203.0.113.0/24;      # WAF 出口网段
   real_ip_header X-Forwarded-For;
   real_ip_recursive on;
   ```

   Cloudflare 用 `CF-Connecting-IP`（§2.3）。`MIRAGE_TRUST_PROXY_CIDRS` 只保留
   nginx 对端，绝不要填 WAF 网段。

2. **为诱饵主机/虚拟主机绕过缓存。** 被缓存的诱饵响应会把某个客户端的正文、
   `Set-Cookie` 与日期重放给所有人，评分、行为者身份与 IOC 遥测都会坍缩到
   首个请求：

   - Cloudflare：为该主机建 Cache Rule，`Cache eligibility: Bypass cache`
     （或 Page Rule `Cache Level: Bypass`）；不要开 “Cache Everything”。
   - nginx：该 vhost 保持 `proxy_cache off;`；若全局配置了 `proxy_cache`，
     在此覆盖。
   - 其他 WAF/CDN：为该诱饵路由禁用响应缓存，且绝不缓存携带 `Set-Cookie`
     的响应。

   验证：`curl -sI https://decoy.example.com/ | grep -i cf-cache-status`，
   Cloudflare 应打印 `BYPASS`，其他代理则不出现任何缓存头。

---

## 3. 部署在生产路径下（`base_path`）

MirageGate 可以拥有生产主机名的一个子路径（如
`https://www.example.com/staging/`）并具备**完整**世界：门户、登录、
robots/sitemap 诱饵、串联 staging API、死路、泥沼、T0–T4 评分与 T4 丢弃。
无能力降级。

```sh
# .env
DEPLOY_MODE=base_path
BASE_PATH=/staging                     # 干净的路径前缀；"/" = 专用主机
EXIT_URL=https://www.example.com/      # 出口链接指向真实生产根
ALLOWED_HOSTS=www.example.com
MIRAGE_TRUST_PROXY_CIDRS=10.30.0.10/32 # 前置代理对端（切勿加入 allowlist）
```

```sh
make init        # 带前缀渲染 configs/edge-config.json
make recreate    # 应用（全新安装用 make setup）
```

YAML 后备是 `configs/miragegate.yaml` 中的 `base_path: /staging` 与
`exit_url: ...`；`BASE_PATH` 为空时保留它。由于渲染器读取 `.env`，
`make setup` 会复现 base_path 模式，而不再回落到 `/`。

在前置代理仅路由该前缀，且**不要剥离它**：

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

域名根的 `robots.txt`/`sitemap.xml` 仍属生产（HTTP 语义）。在生产
robots.txt 中加 `Disallow: /staging/` 以保留爬虫诱饵；前缀限定版本在
`/staging/` 下提供，分支已重新锚定。

| 能力 | 路径前缀模式 |
| :--- | :--- |
| 完整世界、API 链、死路、泥沼、T4 丢弃 | ✅ 在前缀下 |
| T0–T4 评分、行为者身份、IP 下限、锁定种子 | ✅ 不变 |
| `sid` cookie 隔离 | ✅ `Path=/staging`，不与生产冲突 |
| 人类退出链接 | ✅ 指向真实生产根 |
| 遥测 | ✅ 保留完整请求 URI |
| 域名根 robots/sitemap 所有权 | ⚠️ 仍属生产；用 `Disallow:` 诱饵 |

用 `make e2e-base-path`（18 项检查）验证。仍到达 edge 的前缀之外请求获得
普通的、不计分的 404。

---

## 4. 世界真实感：你自己的域名与品牌

世界默认位于 RFC 2606 保留的 `.internal.invalid` 区域，配虚构品牌（安全：
永不解析、绝不指向第三方基础设施，但是一个蜜罐特征）。从 `.env` 控制区域：

```sh
# .env
WORLD_DOMAIN=example.com            # a domain YOU own
WORLD_ORGANIZATION="Example Holdings"
```

然后重新烘焙并 recreate：

```sh
make bake && make recreate
# bake output: ... (mode=deterministic, zone=example.com)
```

内联覆盖也可用（`WORLD_DOMAIN=staging.example.com make bake`）。高级的按
检出文件 `configs/world.json`（由 `make init` 创建，
`domain`/`organization`/`staging_host`/`service`）仍然存在，且在设置非空值
处**优先于 `.env`**，因此 `.env` 是部署默认，文件是具体覆盖。

世界随后渲染为 `stage-01.example-holdings.example.com`——一个可信的*你的*
staging 环境泄漏。安全性不变：凭据保持合成且标记过期，区域记录在每个账本
（`world_zone`），baker 拒绝配置区域之外的任何主机。使用你控制的区域并把它
指向诱捕或保持不解析；绝不用第三方域名。清空 `WORLD_DOMAIN`（并把
`configs/world.json` 的 `domain` 设为 `null`）可回到保留区域默认。
`make info` 在默认使用时发出警告。

---

## 5. 配置参考

### 5.1 环境（`.env`）

由 `make init` 生成；模板见 [.env.example](../.env.example)。
`make init` 渲染 `configs/edge-config.json` 时会把下列部署开关叠加到
`configs/miragegate.yaml` 之上：非空的 `.env` 值优先，空值保留 YAML。CIDR
列表取并集。编辑任一来源后运行 `make init && make recreate`。

| 变量 | 默认 | 用途 |
| :--- | :--- | :--- |
| `EDGE_BIND_IP` | `0.0.0.0` | edge 发布地址；限定到 DMZ 接口 |
| `EDGE_HTTP_PORT` / `EDGE_HTTPS_PORT` | `8080` / `8443` | 主机端口映射（直连时用 443） |
| `TLS_HOSTNAME` | `staging.invalid` | 证书主机名与安装摘要 |
| `DEPLOY_MODE` | `direct` | `direct`、`base_path` 或 `behind_proxy`；由 `make init` 校验（§1.5） |
| `BASE_PATH` | 空 | `base_path` 模式的路径前缀（空 = YAML，默认 `/`） |
| `EXIT_URL` | 空 | 人类出口链接目标（空 = YAML，默认 `/`） |
| `HOST_GUARD` | `enforce` | `enforce` = 只有 `ALLOWED_HOSTS` 能看到诱饵；`disabled` 仅开发 |
| `ALLOWED_HOSTS` | TLS 主机名 | 逗号分隔的精确诱饵主机名（IDN 用 punycode） |
| `MGMT_BIND_IP` / `MGMT_PORT` | `127.0.0.1` / `9090` | Pull API 与 `/metrics` 绑定地址及主机端口 |
| `VALKEY_PASS` / `VALKEY_HEALTH_PASS` / `IOC_VALKEY_PASS` | 生成 | ACL 凭据（`make render`/`make init` 保留现有强密钥；`make rotate-secrets` 轮换） |
| `IOC_API_BEARER_TOKEN` | 生成 | Pull API 与 `/metrics` bearer 令牌 |
| `WEBHOOK_HMAC_SECRET` | 生成 | Webhook 签名密钥 |
| `MIRAGE_WEBHOOK_TARGETS` | 空 | 逗号分隔的 webhook 目标 URL（空 = YAML） |
| `MIRAGE_WEBHOOK_ALLOWED_PRIVATE_HOSTS` | 空 | 限定范围的私有 `host[:port]` SSRF 例外（如 `notify-relay:9099`；优于 `ALLOW_PRIVATE`） |
| `MIRAGE_WEBHOOK_ALLOW_PRIVATE` | 空 | 全局私有目标逃生口（`true`/`false`，空 = YAML；仅测试） |
| `IOC_CLASS_THRESHOLDS` | 空 | 客户端归因阈值的部分 JSON 覆盖 |
| `MIRAGE_DRY_RUN` | `true` | `true` = 仅评分/观察；无泥沼或 444 |
| `MIRAGE_T4_POLICY` | 空 | `exploit_only`（默认）或 `volume`（空 = YAML） |
| `MIRAGE_PIVOT_PREFIXES` | 空 | 触发 T4 `pivot_attempt` 的逗号分隔生产路径前缀（空 = YAML） |
| `MIRAGE_ALLOWLIST_CIDRS` | loopback/示例 | 渲染进 edge 配置，并在运行时与文件取并集 |
| `MIRAGE_CRAWLER_ALLOWLIST` / `MIRAGE_DISABLE_CRAWLER_ALLOWLIST` | YAML 默认 | 覆盖爬虫 UA 列表（`none` 或 `DISABLE=true` 彻底禁用 UA 绕过） |
| `MIRAGE_SESSION_SALT` | 生成 | 行为者键盐（跨 `make init`/`make rotate-secrets` 保留） |
| `MIRAGE_TRUST_PROXY_CIDRS` | 空 | 仅这些对端可提供 `X-Forwarded-For` / JA4 头；渲染并在运行时取并集 |
| `MIRAGE_IPV6_PREFIX_LEN` | 空 | IPv6 IP 下限聚合前缀长度（1–128；空 = YAML，默认 `64`） |
| `MIRAGE_JA4_HEADER` | 空 | 可信代理传递的 TLS/JA4 指纹头名（如 `X-JA4`；空 = 禁用） |
| `MIRAGE_TLS_STRICT_SNI` | 空 | `true` 在 `HOST_GUARD=enforce` 时中止 `:8443` 上未知/缺失 SNI 的 TLS 握手 |
| `MIRAGE_WORLDS` | `4` | `make bake` 烘焙的世界数 |
| `MIRAGE_VERBOSE` | `false` | `true` 在 edge、ioc-engine、notify-relay 与 waf-sync 启用详细诊断日志（绝不记录密钥） |
| `MIRAGE_IOC_TTL_HOURS` | 空 | 最后一次请求后 EDL/API/STIX 的保留时长（空 = YAML，默认 24；1–8760） |
| `MIRAGE_SESSION_TTL_SECONDS` | 空 | 空闲后 edge 层级/种子/IP 下限的记忆时长（空 = YAML，默认 3600；运行时读取 + 渲染） |
| `MIRAGE_EDL_MAX_ENTRIES` | 空 | EDL 条目上限（空 = YAML，默认 10000） |
| `MIRAGE_IP_COOLDOWN_MINUTES` | 空 | 每 IP webhook 冷却；不是层级保留 |
| `MIRAGE_EVIDENCE_RETENTION_DAYS` / `MIRAGE_EVIDENCE_MAX_ROWS` | 空 | `ioc_events` 保留天数（1–3650，默认 30）与行数上限（默认 1000000） |
| `WORLD_DOMAIN` | 空 | 烘焙世界的区域（空 = 保留 `.internal.invalid`）；设置你拥有的域名 |
| `WORLD_ORGANIZATION` | 空 | 诱捕页面/主机名中的品牌（空 = 虚构）；含空格的值请加引号 |
| `WORLD_THEME` | 空 | 世界主题/外观：`deploy_console`（默认）、`api_gateway`、`ci_runner`、`saas_admin` 或 `auto` |
| `WORLD_ROUTE_RANDOMIZATION` | `false` | 可选的逐种子路由叶名随机化；需要重新烘焙 |

细粒度评分/泥沼微调阈值留在 `configs/miragegate.yaml`，多渠道通知路由留在
`configs/notify.toml`，Vector 流水线定义留在 `configs/vector.yaml`（SIEM sink
密钥如 `SPLUNK_HEC_TOKEN`、`ELASTIC_*`、`AZURE_*`、`CHRONICLE_TOKEN` 从
`.env` 透传）。

可选逐种子路由随机化是**烘焙期**功能：设置
`WORLD_ROUTE_RANDOMIZATION=true`（或 `configs/world.json` 中的
`route_randomization: true`）并运行 `make bake`。没有路由表的既有世界继续使用
旧版固定路径。详见 [ROUTE_RANDOMIZATION.zh-CN.md](ROUTE_RANDOMIZATION.zh-CN.md)。

### 5.2 运行时策略（`configs/miragegate.yaml`）

首次 `make init` 时从 `configs/miragegate.example.yaml` 复制。

`.env` 的部署覆盖在设置时优先：`BASE_PATH`、`EXIT_URL`、
`HOST_GUARD`/`ALLOWED_HOSTS` 与 CIDR 列表由渲染器应用（运行时再次生效）；
空值保留 YAML。`MIRAGE_IOC_TTL_HOURS`、`MIRAGE_EDL_MAX_ENTRIES` 与
`MIRAGE_IP_COOLDOWN_MINUTES` 覆盖引擎的对应 `feeds`/`thresholds` 字段；
`MIRAGE_SESSION_TTL_SECONDS` 渲染进 edge JSON。其他高级阈值仅限 YAML。

| 节 | 可调项 |
| :--- | :--- |
| `thresholds` | 层级分值/信号下限/回合预算、会话 TTL、节奏、泥沼时间、webhook 冷却 |
| `t4_policy` | `exploit_only`（默认）或旧版 `volume` |
| `pivot_prefixes` | 应触发 T4 的生产路径前缀 |
| `exit_url` | 对人类安全的退出链接目标（`/` = 诱捕根） |
| `base_path` | `/` = 专用主机名；干净前缀 = 生产路径下的完整世界 |
| `host_guard` / `allowed_hosts` | `.env` `HOST_GUARD`/`ALLOWED_HOSTS` 的后备（非空环境列表优先） |
| `allowlist_cidrs` | 绕过评分与遥测的客户端 |
| `crawler_allowlist` | 在非探测路径豁免的 UA token（可伪造） |
| `trust_proxy_cidrs` | 其 `X-Forwarded-For` 被接受的对端 |
| `webhooks` | 目标、超时、重试、退避基数、私有目标测试旗标 |
| `feeds` | IOC TTL 与 EDL 大小上限 |
| `api` | Pull API 监听地址 |

世界品牌/区域在 `configs/world.json`（仅烘焙期，请求期从不读取）。edge
消费渲染后的 JSON 视图（`configs/edge-config.json`），因为 LuaJIT 没有
YAML 解析器；渲染器用 PyYAML 与 Go 加载器精确一致（其回退在严格子集之外
会大声失败），因此两半始终执行相同策略。

---

## 6. 密钥、TLS 与状态

- `make init` / `make render` 仅生成缺失/占位密钥并重新渲染
  `configs/valkey.acl` 与 `configs/edge-config.json`，**不会轮换已有强密钥**，
  因此日常修改配置不会中断 SIEM 轮询器或 `notify-relay`。需要轮换凭据时显式
  运行 `make rotate-secrets`（`./scripts/init-secrets.sh --rotate`，除非附加
  `--rotate-salt` 仍保留 `MIRAGE_SESSION_SALT`），再以 `make recreate`（保留
  数据卷）或 `make setup`（完全重置）生效。怀疑主机被攻陷后，做完全重置并重新
  签发密钥。
- TLS：`make init` 为 `TLS_HOSTNAME` 创建自签证书。在
  `certs/tls.crt|tls.key` 安装真实证书并 `make recreate`；主机名变更时重新
  运行 `make init`。主机密钥保持 0600；卷引导把它复制为 UID 10001 拥有的
  0400 文件。
- 若 IoC 历史重要，备份状态卷：

```sh
docker run --rm -v miragegate_sqlite_data:/data:ro -v "$PWD":/backup \
  busybox tar czf /backup/miragegate-sqlite.tgz -C /data .
docker run --rm -v miragegate_ocsf_logs:/data:ro -v "$PWD":/backup \
  busybox tar czf /backup/miragegate-ocsf.tgz -C /data .
```

### 数据生命周期

| 数据 | 位置 | 默认保留 |
| :--- | :--- | :--- |
| 行为者层级、种子、IP 下限 | shared dict + `valkey_data` | 1 小时滑动会话 TTL |
| IoC | `sqlite_data` + Pull API/EDL/STIX | 最后一次出现后 24 小时删除 |
| 请求证据（`ioc_events`） | `sqlite_data` | 30 天，上限 100 万行 |
| OCSF 发现 | `ocsf_logs` | 10 MB × 3 轮换文件 |
| Webhook 冷却/历史 | SQLite | 7 天 |
| 已发送/死信 webhook 任务 | SQLite | 7 天 |
| 容器日志 | Docker json-file | 10 MB × 3 |
| 世界 / 证书 | `worlds/` / `certs/` | 直到 `make clean` / 被替换 |

默认值可在 `configs/miragegate.example.yaml` 与 `configs/vector.yaml`
配置；edge 会话 TTL 渲染进 `configs/edge-config.json`。保留期相关开关也可在
`.env` 设置（非空值优先）：`MIRAGE_IOC_TTL_HOURS`、
`MIRAGE_SESSION_TTL_SECONDS`、`MIRAGE_EDL_MAX_ENTRIES` 与
`MIRAGE_IP_COOLDOWN_MINUTES`。

**为什么是 24 小时？** 面对互联网的诱捕面上，每个来源 IP 只保留一行 IOC。
无限期保留会持续增长 SQLite 与 EDL 馈送，并让来源 IP（在许多司法辖区属于
个人数据）留存超过所需。24 小时覆盖一天的取证与 SIEM 摄取，随后让
NAT/CGNAT 对端与回收的云地址自然衰减，而不是被永久封锁；
`feeds.ioc_ttl_hours` 接受 1–8760（一年）。1 小时的会话 TTL 是另一回事，
且故意更短：它是 edge 的易失内存（层级、种子、IP 下限），不是归档。若希望
返回的行为者保留层级，请同时调高 `MIRAGE_SESSION_TTL_SECONDS` 与
`MIRAGE_IOC_TTL_HOURS`；若要长期封锁，请在 WAF/防火墙侧执行 EDL。

---

## 7. 主机防火墙（DMZ 出口锁）

在 Linux DMZ 主机上，于堆栈启动后及 Docker 守护进程重启后应用出口锁：

```sh
sudo ./scripts/harden-dmz-firewall.sh apply
sudo ./scripts/harden-dmz-firewall.sh check
```

该脚本约束 MirageGate 容器出口（两个 edge 源范围；不开放通用 DNS）。内部
SIEM 可用 `MIRAGE_SIEM_ALLOW_CIDRS="10.20.0.5/32,..."` 例外；持久化见
[deploy/miragegate-firewall.service](../deploy/miragegate-firewall.service)。
它不动态封锁攻击者 IP——那是 EDL/webhook 集成的职责。

---

## 8. Pull API

所有 `/api/*` 路由需要 `Authorization: Bearer <IOC_API_BEARER_TOKEN>`；
比较是对 SHA-256 摘要的恒定时间比较。`/healthz` 仅在其 loopback 绑定上
公开；edge 没有公开健康端点。

| 端点 | 说明 |
| :--- | :--- |
| `GET /healthz` | 管理 API 存活探针（loopback） |
| `GET /metrics` | Prometheus 指标（层级、客户端分类、事件、webhook 队列、流计数；Bearer 认证） |
| `GET /api/v1/iocs` | JSON IoC，可过滤 |
| `GET /api/v1/iocs?format=stix` | STIX 2.1 bundle |
| `GET /api/v1/iocs/{ip}` | 单个 IoC 及累计证据 |
| `DELETE /api/v1/iocs/{ip}` | 解封/重置误报 IP（删除 SQLite 状态并清除 Valkey `sess:ip:`/`sess:` 键） |
| `GET /api/v1/iocs/{ip}/events?limit=100` | 仅追加请求证据，最新优先（`limit` 1–500，默认 100） |
| `GET /api/v1/feeds/edl.txt` | 活跃 T3/T4 IP，每行一个（上限 `edl_max_entries`） |

日常主机侧排查可使用 [scripts/mgctl.py](../scripts/mgctl.py)（`make status`、
`make unban IP=203.0.113.7` 或 `python3 scripts/mgctl.py inspect <ip>`）。

`/api/v1/iocs` 查询参数：`min_tier`（T0–T4，默认全部）、`host`（精确的规范化
诱饵主机名）、`since`（RFC3339，默认 24 小时前）、`active`（`true`/`false`，默认
false）、`format`（`json`/`stix`，默认 JSON）、`limit`（1–1000，默认 500）。
`/api/v1/feeds/edl.txt` 仅导出活跃的 T3/T4 IP 且不接受查询参数；如需同时
包含 T2 行为者，请查询 `/api/v1/iocs?min_tier=T2&active=true`。

```sh
TOKEN=$(grep '^IOC_API_BEARER_TOKEN=' .env | cut -d= -f2-)

curl -s -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:9090/api/v1/iocs?min_tier=T3&since=2026-01-01T00:00:00Z&active=true'
curl -s -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:9090/api/v1/iocs?format=stix'
curl -s -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:9090/api/v1/feeds/edl.txt'
curl -s -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:9090/api/v1/iocs/203.0.113.7'
curl -s -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:9090/api/v1/iocs/203.0.113.7/events?limit=20'
```

JSON 形态：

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

`signals` 是最近一次请求的列表；`signal_counts` 是累计；`last_escalation`
记录触发请求。`/events` 返回仅追加的证据历史，最新优先。

`confidence`（0–99）现在是**由证据推导**的，而非按层级固定：它综合层级基数、
证据广度（不同信号类别数）、单请求最高分值、持续性、决定性信号与 canary
重复，再减去 IP 下限惩罚与陈旧衰减。`confidence_factors` 是各项精确贡献，之和
等于 `confidence`，因此每个分数都可解释；`confidence_band` 为
`low`/`medium`/`high`（`< 35`、`< 70`，其余 high），OCSF 的 `confidence_id`
即取自该带。`request_confidence` 只评估最近一次请求，`evidence` 汇总行为者
分数背后的计数器。置信度在读取时重算，因此空闲行为者会衰减；层级永不下降。
见 [ARCHITECTURE.zh-CN.md §置信度模型](ARCHITECTURE.zh-CN.md#置信度模型)。

`client_class`（`agent_like`、`scanner_like` 或 `unknown`）是基于行为者
最近请求窗口的行为归因（重访、思考间隔、写操作、归档探测惩罚；绝不使用
User-Agent），每次事件后与 `class_confidence`、`class_factors`、
`class_method` 一并持久化。可通过 `ioc-engine` 上的部分 JSON 环境变量
`IOC_CLASS_THRESHOLDS` 在运行时微调阈值。见
[ARCHITECTURE.zh-CN.md §客户端分类](ARCHITECTURE.zh-CN.md#客户端分类)。

### Webhook

仅在状态转移时 POST（首次 T3、T4 升级），带按 IP/按层级冷却、有界指数退避
（最多 5 次重试；`0` 禁用）、SQLite 持久化与死信状态。

```json
{"event": "miragegate.state_transition", "ip": "203.0.113.7",
 "host": "deception.example.com",
 "tier": "T3", "previous_tier": "T2", "session_id": "...",
 "seed": "seed_02", "uri": "/api/v2/debug/tokens/validate",
 "signals": "canary,cadence,tooling,trap_probe", "score": 7,
 "confidence": 75, "confidence_band": "high", "request_confidence": 61,
 "rotation_hint": true, "timestamp": 1796552891}
```

头部：`X-MirageGate-Timestamp: <unix-seconds>` 与
`X-MirageGate-Signature-256: sha256=<hex HMAC of timestamp + "." + body>`。

```python
import hashlib, hmac
expected = "sha256=" + hmac.new(
    secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256
).hexdigest()
ok = hmac.compare_digest(expected, received_signature)
```

接收方应以恒定时间比较验证并拒绝陈旧时间戳。

### 通知中继

聊天与值班渠道的报文格式化留在核心栈之外。
[scripts/notify_relay.py](../scripts/notify_relay.py) 接收同一份已签名状态
转移 POST，并分发到 Telegram、Discord、Slack、Microsoft Teams、Google Chat、
Mattermost、Rocket.Chat、Matrix、飞书、钉钉、企业微信、ntfy、Gotify、
Pushover、PagerDuty、SMTP 或任意 HTTP 端点，边缘载荷与 HMAC 约定保持不变。

**容器 overlay（推荐）：** `compose.notify.yaml` 在 `siem_egress` 上以非
root、只读容器运行中继。`make up` 不会启动它。

```sh
cp configs/notify.example.toml configs/notify.toml   # 配置渠道与 secret = "env:WEBHOOK_HMAC_SECRET"
make notify-check                                    # 校验配置与 env:/file: 引用
make notify-up                                       # 构建并启动 notify-relay
```

然后在 `.env`（`MIRAGE_WEBHOOK_TARGETS=http://notify-relay:9099/hook` 与
`MIRAGE_WEBHOOK_ALLOWED_PRIVATE_HOSTS=notify-relay:9099`）或
`configs/miragegate.yaml` 指向它，并运行 `make recreate`：

```yaml
webhooks:
  targets: ["http://notify-relay:9099/hook"]         # 主机模式改用 http://172.30.40.1:9099/hook
  allowed_private_hosts: ["notify-relay:9099"]       # 仅对该目标放行私有 IP（优于全局 allow_private_targets）
```

**主机模式：** 运行 `python3 scripts/notify_relay.py --config configs/notify.toml`
（可用 `--check` 校验，或 `--test` 向所有启用渠道发送一条示例 T4 告警），
目标指向 `siem_egress` 主机网关（`http://172.30.40.1:9099/hook`，配合
`allowed_private_hosts: ["172.30.40.1:9099"]`）。

请在 `configs/notify.toml` 中设置 `secret = "env:WEBHOOK_HMAC_SECRET"` 以验
证 `X-MirageGate-Signature-256`。除攻击者 `miragegate.state_transition`
事件（含 `client_class` 与 `class_confidence`）外，中继还接受来自
[scripts/waf_sync.py](../scripts/waf_sync.py) 的批量 `miragegate.waf_sync`
更新/错误，以及来自 [scripts/health_watch.py](../scripts/health_watch.py) 的
边沿触发 `miragegate.system_status` 告警；可在 `configs/notify.toml` 按渠道
设置 `events = ["state_transition"]` 或 `events = ["waf_sync", "system_status"]`
分流 SOC 与运维通知。容器模式下 `compose.notify.yaml` 仅逐项传递渠道凭据，
不会传入 Pull API Bearer Token 或 Valkey 密码。优先使用
`allowed_private_hosts` 而非全局 `allow_private_targets: true`，以保持对其
他目标的拨号期 SSRF 防护。

---

## 9. SIEM 与下游封锁

- OCSF NDJSON 写入 `ocsf_logs` 卷，由 Vector 只读读取。在
  `configs/vector.yaml` 启用一个磁盘缓冲 sink（Splunk HEC、
  Elastic/OpenSearch、Sentinel、Chronicle、OTLP）。console sink 默认启用。
- 入门 Sigma 规则与关联查询见 [siem-rules/](../siem-rules/README.zh-CN.md)。
- OCSF 发现是 `Detection Finding` `class_uid 2004` / `type_uid 200401`、
  `metadata.version "1.10.0"`、严重度 T1 Informational → T4 High，带稳定的
  按 IP/层级 `finding_info.uid`、毫秒时间戳、可观测项与 `unmapped` 证据块。
- STIX 输出是稳定 `indicator--uuid` 对象的 `bundle--uuid`
  （`spec_version 2.1`、族正确的 `ipv4-addr`/`ipv6-addr` 模式、毫秒时间戳）；
  过期 IOC 被排除而非重新激活。
- 封锁与路由分离：拉取 EDL 或消费 T3/T4 webhook 并调用你的 WAF/防火墙 API。
  MirageGate 仅在自己的 edge 丢弃（T4）。如需开箱即用的下游同步，可配置
  [configs/waf-sync.example.toml](../configs/waf-sync.example.toml) 并运行
  [scripts/waf_sync.py](../scripts/waf_sync.py)（`--check`、`--once --dry-run`），
  把过滤后的活跃 IP 同步到 Cloudflare IP 列表、CrowdSec LAPI、主机
  `nftables` 集合、原子 Nginx `deny`/CSV/纯文本文件或 SOAR webhook。API 目标
  （`cloudflare`/`crowdsec`/`webhook`）可运行独立的加固 `compose.waf-sync.yaml`
  overlay（`make waf-sync-up`，与 `notify-relay` 隔离）；主机 `nftables`/Nginx
  文件目标请用 [deploy/miragegate-waf-sync.timer](../deploy/miragegate-waf-sync.timer)。
  可选 `[notify]` 向 `notify-relay` 发送批量封锁/解封摘要与边沿触发错误/恢复
  告警；独立 VPS 的系统健康监控（死信、Valkey fail-open 错误、证书到期）可
  通过 [deploy/miragegate-health-watch.timer](../deploy/miragegate-health-watch.timer)
  运行 [scripts/health_watch.py](../scripts/health_watch.py)。

---

## 10. 命令

| 命令 | 用途 |
| :--- | :--- |
| `make setup` | 全新安装：init + bake + up + info（重置卷） |
| `make info` | 有效 URL、DNS 步骤、试跑状态与指纹警告 |
| `make init` / `make render` | 初始化缺失密钥并渲染 ACL、edge JSON 与 TLS 证书（保留现有强密钥） |
| `make rotate-secrets` | 显式轮换 Valkey、API 与 webhook HMAC 密钥（随后 `make recreate`） |
| `make status` / `make unban IP=<ip>` | 查看实时 IoC/指标摘要 / 从 SQLite + Valkey 移除误报 IP |
| `make pull` | 预拉取所有固定的公共镜像（无需登录仓库） |
| `make build` | 逐个构建 `edge` 与 `ioc-engine`（低内存安全） |
| `make recreate` | 应用新密钥/配置，保留数据卷 |
| `make up` / `make down` | 启动 / 停止（**down 保留数据卷**） |
| `make down-v` | 停止并删除数据卷（破坏性） |
| `make logs` | 跟随所有实时日志 |
| `make notify-up` / `make notify-down` | 启动 / 停止可选通知中继 overlay |
| `make notify-check` / `make notify-logs` | 校验 `configs/notify.toml` / 跟随中继日志 |
| `make waf-sync-up` / `make waf-sync-down` | 启动 / 停止可选 WAF 同步 overlay（API 目标） |
| `make waf-sync-check` / `make waf-sync-logs` | 校验 `configs/waf-sync.toml` / 跟随 WAF 同步日志 |
| `make bake` | 构建并运行确定性离线 baker |
| `make openui-prompt` / `make openui-render` / `make openui-check` | 输出 AI OpenUI 世界设计提示词（可传 `SCENARIO=...`）/ 渲染并校验模板 |
| `make test` | Go、Python、Lua 语法 + 单元、Vector 与 OpenResty 检查 |
| `make validate` | 校验全部 Compose 文件并运行 `make test` |
| `make e2e` / `make e2e-base-path` | 完整容器套件（根 / 路径前缀） |
| `make verify-isolation` | 运行时边界检查 |
| `make benchmark` / `make loadtest` | 内存/延迟与持续并发 |
| `make firewall-apply` / `make firewall-check` | 主机 DMZ 出口锁（root） |
| `make clean` | 停止堆栈并删除数据卷、烘焙世界、证书与生成配置（破坏性） |

测试细节与当前证据：[TESTING.zh-CN.md](TESTING.zh-CN.md)。

---

## 11. 故障排除

| 症状 | 可能原因 | 处理 |
| :--- | :--- | :--- |
| `{"error":"blocked",...}`（403） | 客户端 IP 处于 T4 且试跑开启 | 等待 1 小时 TTL、换新 IP，或 `make setup` |
| 空回复 / `444` | `MIRAGE_DRY_RUN=false` 下的 T4 围堵 | 预期行为；换 IP 或重置状态 |
| `403 not_available` | T1 死路 | 进一步升级或重置；不是服务器错误 |
| 浏览器证书警告 | 自签诱捕证书 | 安装真实证书，或验证时用 `-k` |
| 客户端 IP 是代理 / `172.30.10.1` | XFF 未覆写或代理未受信任 | 设置 `proxy_set_header X-Forwarded-For $remote_addr` 与 `trust_proxy_cidrs` |
| 客户端 IP 是 Cloudflare 网段（`172.64.x.x`、`104.16.x.x`、`2606:4700::`） | Cloudflare 终结 TCP，`$remote_addr` 未被还原 | 在 `http {}` 内 include `ngx_http_realip_module` 配置，`real_ip_header CF-Connecting-IP`（§2.3） |
| 配置 `permission denied` | bind 挂载文件模式 | 运行 `make init`（它会 chmod 只读配置） |
| Valkey `NOAUTH` / `WRONGPASS` | 密钥已变、容器未 recreate | `make init && make recreate` |
| 端口 8080/8443/9090 被占用 | 主机冲突 | 更改 `EDGE_HTTP_PORT` / `EDGE_HTTPS_PORT` / `MGMT_BIND_IP` |
| Vector 接近内存上限 | 大 sink 突发 | 保持磁盘缓冲、提高 `mem_limit`，或减少 sink |
| 世界缺失 | 未烘焙 | `make bake` |
| 烘焙报 `Permission denied`（`/out/worlds/seed_*`）或 `chmod: ... 'worlds': Operation not permitted` | `worlds/` 或其内的种子目录属于其他 UID（曾用 root 烘焙/清理，或递归 chown 了 `worlds`） | `make bake` 会自动修复归属；否则运行 `make clean`；不要把 `worlds` 本身 chown 给 10002 |
| `go build ... exit code: 137` | 小内存主机（1 GB）OOM | 添加交换空间（见 §1.1）后重试 `make setup` |
| Edge 重启循环：`open() "/var/run/openresty/nginx.pid" failed (13: Permission denied)` | 某些 Docker/runc 版本会在 `docker inspect` 中列出 `tmpfs`，却没有在 `/var/run` 符号链接处真正挂载，UID 10001 无法写入 | 当前镜像把 pid 写到 `/tmp/nginx.pid`（与 nginx 临时文件同一个可写 `/tmp` tmpfs）；运行 `make build` 和 `make recreate` |
| `! Your kernel does not support swap limit capabilities ... Memory limited without swap.` | cgroup v1 未启用 swap 记账（内核 4.x / 旧版 Ubuntu） | 无害：`mem_limit` 仍然生效，只是 swap 不受限。可在内核 cmdline 加 `swapaccount=1` 并重启启用，或忽略 |
| `error getting credentials` / `Cannot autolaunch D-Bus` | 凭据助手（`credsStore`/`credHelpers`）需要桌面会话 | compose 包装脚本会自动回退到中性助手；修复钥匙串/助手即可永久解决 |
| `base_path` 在 `make setup` 后变回 `/` | 只改了 `configs/miragegate.yaml`（或 e2e basepath 文件），`.env` 的 `BASE_PATH`/`DEPLOY_MODE` 为空 | 在 `.env` 设置 `DEPLOY_MODE=base_path` 与 `BASE_PATH=/staging`，然后 `make init && make recreate`（或 `make setup`） |
| `MIRAGE_TRUST_PROXY_CIDRS` 修改不生效 | 未重新渲染 `edge-config.json`，或 edge 容器未重建 | `make init && make recreate`；运行时也会并入环境值 |
| T4 IP 离开 EDL / 回来变成 T0 | IOC 行保留期（`feeds.ioc_ttl_hours`，24 小时）与 edge 会话/IP 下限 TTL（`session_ttl_seconds`，1 小时）都已过期 | 在 `.env` 调高 `MIRAGE_IOC_TTL_HOURS` / `MIRAGE_SESSION_TTL_SECONDS` 并运行 `make init && make recreate`（`make init` 重新渲染 `edge-config.json`）；长期封锁请在 WAF 执行（§6） |
| 通知中继收不到消息 / webhook 因私有 IP 报错进入死信 | `allow_private_targets` 默认 `false`（SSRF 拦截），或中继 HMAC 密钥/渠道配置失败 | 在 `configs/miragegate.yaml` 设置 `allow_private_targets: true` 并 `make recreate`；用 `make notify-check` 和 `make notify-logs` 排查（§8） |
| `make down` 丢数据 | 用了 `down -v` / `make down-v` | 设计上破坏性；从备份恢复 |

---

## 12. 生产检查清单

- [ ] 专用 DMZ VM/VLAN；不与生产同机。
- [ ] 专用诱捕主机名、真实 TLS 证书，以及 `HOST_GUARD=enforce` 且 `ALLOWED_HOSTS` 仅保留公开域名（移除 `localhost`/`127.0.0.1`）。
- [ ] `EDGE_BIND_IP` = DMZ 接口；`MGMT_BIND_IP` loopback 或管理 VLAN。
- [ ] 授权扫描器/监控在允许列表；绝不包含代理。
- [ ] 代理覆写 `X-Forwarded-For`；`trust_proxy_cidrs` 仅设为代理。
- [ ] 前面是 Cloudflare 或任意 WAF/CDN 时：realip include 放在 `http {}` 内、`$remote_addr` 是客户端而非边缘 IP，且绕过响应缓存（§2.3–§2.4）。
- [ ] 应用主机 `DOCKER-USER` 出口锁（Docker 重启后再次应用）。
- [ ] 专用 SIEM sink；如需则配 EDL/webhook 接收器（或启用带 HMAC 校验的可选 `notify-relay`）。
- [ ] 以试跑启动；验证 T0/T1/T2 与真实客户端 IP。
- [ ] 设置 `MIRAGE_DRY_RUN=false`；在受控测试中验证 T3/T4。
- [ ] 在 `.env` 设置 `WORLD_DOMAIN`/`WORLD_ORGANIZATION`（或配置 `configs/world.json`）并重新烘焙。
- [ ] 备份 `sqlite_data`/`ocsf_logs`；安排密钥与证书轮换。
