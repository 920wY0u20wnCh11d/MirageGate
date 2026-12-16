# MirageGate 架构

> 简体中文版 · [English](ARCHITECTURE.md) · [繁體中文](ARCHITECTURE.zh-TW.md)

本文档描述已实现的系统。原始蓝图见
[archive/design-blueprint.md](archive/design-blueprint.md)；
策略决策与理由见 [DECISIONS.zh-CN.md](DECISIONS.zh-CN.md)。

---

## 1. 设计目标

1. **检测而不放行。** 生产资产必须位于独立的网络/身份边界之后。MirageGate
   是诱捕边界，绝不是内联的生产代理。
2. **确定性的世界一致性。** 跨会话随机化；绝不在 T1+ 会话内部改变逻辑状态。
   T2 探测从锁定的账本获得一致的死路。
3. **不对称的经济性。** 零实时 LLM 推理。离线预烘焙世界。参考运行中实时堆栈
   约 140 MB RSS，且绝不阻塞于 Redis。
4. **对人类安全的被动防御。** T1 之前需 ≥ 2 个独立信号、可见的正常 DOM 退出
   链接、`sitemap.xml` 中无诱捕路由、扫描器允许列表、无利用或提示注入载荷。

---

## 2. 组件拓扑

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

### 网络分段

| 网络 | 子网 | 成员 | 内部 | 用途 |
| :--- | :--- | :--- | :--- | :--- |
| `ingress_net` | 172.30.10.0/24 | edge（+ E2E 探针） | 否 | 仅发布入口（Docker 在内部网络上会丢弃发布端口）；出口由主机防火墙锁定 |
| `edge_net` | 172.30.20.0/24 | edge、valkey | 是 | 会话/事件流总线 |
| `ioc_net` | 172.30.30.0/24 | valkey、ioc-engine | 是 | 事件消费 |
| `siem_egress` | 172.30.40.0/24 | ioc-engine、vector（+ 可选 `notify-relay`） | 否 | 下游 SIEM 与 webhook 出口 |

没有任何服务同时属于全部四个网络。edge 无法解析或到达
`ioc-engine:9090`；Go API 仅发布在 loopback。四个实时服务均使用
`restart: unless-stopped`。可选的通知中继（`compose.notify.yaml`，UID
65532，只读）通过 `make notify-up` 启动时仅加入 `siem_egress`，`make up`
不会启动它。

### 卷与属主

| 卷 / 挂载 | 容器路径 | 属主 | 模式 | 使用者 |
| :--- | :--- | :--- | :--- | :--- |
| `./worlds`（bind） | `/var/www/worlds` | UID 10002（baker） | 目录 0755 / 文件 0644 | edge，只读 |
| `./configs/edge-config.json` | `/etc/miragegate/edge.json` | 主机 | 0644 | edge，只读 |
| `./configs/miragegate.yaml` | `/etc/miragegate/config.yaml` | 主机 | 0644 | ioc-engine，只读 |
| `./configs/vector.yaml` | `/etc/vector/vector.yaml` | 主机 | 0644 | vector，只读 |
| `valkey_config` | `/usr/local/etc/valkey` | UID 999 | 0750 / 0440 | valkey，只读 |
| `edge_tls` | `/etc/miragegate/tls` | UID 10001 | 0750 / 密钥 0400 | edge，只读 |
| `valkey_data` | `/data` | UID 999 | 0750 | valkey |
| `sqlite_data` | `/var/lib/miragegate` | UID 65532 | 0750 | ioc-engine |
| `ocsf_logs` | `/var/log/miragegate` | UID 65532 | 0750 | ioc-engine 读写，vector 只读 |
| `vector_buffer` | `/var/lib/vector` | UID 65532 | 0750 | vector |

一次性的 `init-volumes` 容器是文档化的属主引导：它以 root 运行，仅具备
`CHOWN`/`FOWNER`/`DAC_OVERRIDE`，无网络、无主机命名空间，在实时服务启动前
把主机配置/TLS 复制进卷。它立即退出，不属于四个实时容器。

---

## 3. 边缘请求流水线

```
request
  -> access.lua
       host guard（Host 在 allowed_hosts 内；否则直接返回 200 "ok"）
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

### 信号与升级

各信号类别相互独立；每类分值固定：

| 信号 | 权重 | 检测条件 |
| :--- | :--- | :--- |
| `canary` | 1 | robots.txt 分支、`/api/v2/debug/`、`/internal-staging/`、`/legacy-admin/`、`/config/` |
| `path_depth` | 1 | ≥ 3 个路径段，或 URI > 40 字符 |
| `cadence` | 1 | ≥ 8 次请求 / 10 秒（可配置） |
| `tooling` | 1 | python/curl/wget/go-http/headless/扫描器 UA 族 |
| `method_anomaly` | 1 | 对静态诱饵使用写入方法 |
| `trap_probe` | 3 | validate/consistency/manifest/ledger 路径；任意位置的 verify/consistency/cachebuster 参数；仅诱饵路径上的 `_`/`check` 参数；T1 之后对诱饵的 HEAD/OPTIONS |
| `exploit_attempt` | 4 | 对诱饵的写入/凭据 POST、URI/参数/（有界读取的）POST 主体中的穿越/注入标记、空字节 |
| `pivot_attempt` | 4 | 配置的真实生产前缀 |

转移（单调；精确值见 `configs/miragegate.example.yaml`）。
在默认评分规则中，T2/T3 需要**先前已持久化的层级**，因此阶梯每个请求至多前进一步——
除了文档化的 exploit/pivot 直接跳到 T4：

- **T1**：`independent >= 2 AND score >= 2 AND strong`；`strong` 指至少包含
  canary/cadence/trap_probe/exploit/pivot 之一（防止 UA + 路径深度的误报）。
  加载页面时，浏览器常在短时间内读取多层路径下的资源。对于常见的脚本、
  样式表、图片和字体扩展名，若 GET 或 HEAD 请求只有 `path_depth` 和
  `cadence` 两项信号，仍会记录分数，但不会因此升至 T1。其他证据和
  既有的层级下限仍然生效。
- **T2**：先前层级 T1+ `AND trap_probe AND independent >= 2 AND score >= 3`。
- **T3**：先前层级 T2+ `AND independent >= 3 AND score >= 6 AND turns >= 10`。
- **T4**：默认 `t4_policy: exploit_only` 下，
  `exploit_attempt OR pivot_attempt` 直接跳到 T4；仅凭流量停留在 T3。旧版
  `t4_policy: volume` 路径使用先前层级 T3 `AND turns >= 16`。

设置 `MIRAGE_CORRELATED_TIERS=true` 并采用 `exploit_only` 时，可根据跨请求证据直接升至 T3 或 T4。此功能默认关闭。Edge 在内存中按固定的 10 分钟时间窗口分析。T3 涵盖敏感文件探测后出现未签名的认证令牌或云元数据目标、上传后探测多个脚本，以及异常前置请求后规律读取不同编号的 API 资源并有其他来源写入同一路径。T4 还需要跨认证路径、跨主机的元数据访问企图，或上传后尝试执行指令的证据。保留单次请求原始分数，将规则名写入 `signals`。获允许的 T3／T4 即使在试运行模式也会进入正常 Webhook 和 EDL 流程。被拒绝的 Host 使用独立状态，仅输出 `unmapped.hunt.review_tier` 供复核。重启 Edge 会清除跨请求证据。关闭功能后，已建立的会话及 IP 层级下限仍有效至到期。

`turns` 是行为者的请求计数。只要行为者活跃，层级与锁定种子绝不降级：
状态 TTL（3600 秒，可通过 `MIRAGE_SESSION_TTL_SECONDS` 配置）随每个请求滑动，
且以 `sess:ip:<key>` 持久化的 IP 层级下限（IPv4 为精确地址，IPv6 默认按
`ipv6_prefix_len` 聚合为 `/64` 前缀，防止 `/64` 轮换绕过）可在 cookie/UA 重置
与 edge 重启后存活。配置 `ja4_header` 且直连对端在 `trust_proxy_cidrs` 内
时，清洗后的 JA4 指纹会纳入行为者身份并写入流遥测。静默一小时则会话过期。

通用 cachebuster 参数（`_`、`check`）在良性浏览器流量中无处不在；它们仅在
诱饵路径上计为陷阱探测，绝不在任意 URI 上计分。T0 登录页仅供展示（无可提交
表单），以免好奇的人类被引向会把整个 IP 打到 T4 的凭据 POST。

### 响应矩阵

| 路由 | T0 | T1 | T2 | T3 | T4 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `/robots.txt` | 诱饵 | 诱饵 | 诱饵 | 诱饵 | 丢弃 |
| `/sitemap.xml` | 无诱捕 | 无诱捕 | 无诱捕 | 无诱捕 | 丢弃 |
| `/` | 诱捕门户 | 锁定门户 | 锁定门户 | 锁定门户 + 泥沼 | 丢弃 |
| `/login`、`/wp-login.php` | 仅展示登录 | 世界登录 | 世界登录 | 世界登录 + 泥沼 | 丢弃 |
| `/legacy-admin` | 仅展示登录 | 世界登录 | 403 死路 | 世界登录 | 丢弃 |
| `/api/v2/debug/config` | 404 JSON | 403 通用 | 403 维护 | 200 合成配置 | 丢弃 |
| `/api/v2/debug/tokens` | 404 JSON | 403 通用 | 403 过期令牌 | 200 合成 JWT | 丢弃 |
| `/api/v2/debug/tokens/validate` | 404 JSON | 403 通用 | 403 过期令牌 | 403 过期令牌 | 丢弃 |
| `/internal-staging/deploy-status` | 404 JSON | 403 通用 | 503 维护 | 200 部署状态 | 丢弃 |
| `/config/appsettings.json` | 404 JSON | 403 通用 | 403 通用 | 200 合成配置 | 丢弃 |

T2 响应体按固定字段顺序从锁定账本组装，因此重复探测逐字节一致（E2E 验证）。
在 T3，向校验端点提供 Bearer 令牌或 `?token=` 会返回确定性的状态化校验错误
（对本世界合成 JWT 返回 `token_expired_in_grace_window`，其他令牌返回
`signature_verification_failed`），同时不影响 T2 一致性。死路措辞、泥沼注释
与试跑 T4 原因**按锁定种子**变化——世界内部确定、世界之间不同——因此没有任何
单一响应体是全局指纹。此处刻意不公布精确响应体。

### 主机名守卫（隐藏页面）

对于不知道诱饵主机名的客户端，edge 不应暴露任何信息：

- `allowed_hosts` —— 或 `.env` 中的 `ALLOWED_HOSTS`（非空时优先）—— 是精确
  匹配列表。配置项与请求 `Host` 都会转小写，并去掉一个末尾点和数字端口。
- `Host` 缺失、是 IP 直写、随机 vhost 或拼写错误时，返回
  `200 text/plain` 与三字节 `ok\n`，由内部 location 提供：无 cookie、无世界、
  无层级、无 tarpit、无 IOC 事件、无诱饵安全头。
- 守卫在 `base_path`、allowlist 与爬虫放行之前执行，因此即使扫描器在
  allowlist 中，也无法在错误主机名上看到诱饵。
- `HOST_GUARD=enforce` 为默认；`HOST_GUARD=disabled` 仅供开发，启动时告警。
  enforce 且列表为空时 fail-closed（所有请求得到 `ok`）并记录错误。
- 未知主机命中只计入内部 `/metrics` 的 `host_guard_hits`，绝不进入 IOC 流。
  当 `MIRAGE_TLS_STRICT_SNI=true`（`tls_strict_sni: true`）且
  `HOST_GUARD=enforce` 时，`ssl_certificate_by_lua_block` 还会在出示诱捕证书
  SAN 之前中止 `:8443` 上缺失或未列入的 SNI 握手（`tls_sni_rejects`）。
- 这是隐蔽而非认证：已知道主机名的客户端仍可发送该 `Host`。它能挡住仅按 IP
  的扫描与随机 vhost 枚举，但挡不住证书透明日志或 DNS 发现。

多个允许主机名可共用一个 `base_path`。评分、cookie 与世界逻辑均与主机名无关；
`sid` cookie 没有 `Domain` 属性，因此按主机隔离；actor 层级键（IP + UA 家族 +
语言家族）在所有允许主机间共享。不支持每个主机使用不同的 `base_path`，因为
预加载只会重新锚定一次世界内容。

### 生产路径前缀模式（`base_path`）

设置 `base_path: /staging`（任意干净前缀）后，edge 仅拥有生产主机名的该子
路径——完整能力，无降级：

- 前缀之外的请求在任何评分之前获得一个普通的、不计分的 404。
- 评分、路由与内容作用于去除前缀后的路由；遥测保留完整请求 URI 以便与生产
  日志关联。
- `sid` cookie 限定于 `Path=<prefix>`（不与生产冲突）。
- 烘焙产物在预加载时重新锚定：HTML 链接/表单 action、JSON 链引用与 robots
  `Disallow`/`Sitemap` 分支都加上前缀。人类退出链接（`href="/`）刻意**不**加
  前缀——它指向真实生产根。
- 前缀限定的 `robots.txt`/`sitemap.xml` 在前缀下提供；域名根仍属生产（HTTP
  语义）。在生产 robots.txt 中加一行 `Disallow: <prefix>/` 可保留爬虫诱饵。
- 前缀在 Go、渲染器与 Lua（`utils/path.lua`）中以相同方式校验；
  `make e2e-base-path` 验证整个模式。

### 指纹加固

会自报平台的诱捕极易被识别，因此对外表面刻意平淡：

- 移除 `Server` 头，并把 nginx 生成的错误页（400/413/414/404/405/408/5xx，
  含内部 494–497）替换为普通响应体——默认页会在签名中暴露服务器名；
- `robots.txt`/`sitemap.xml` 携带由 scheme+Host 构造的绝对 URL（仅信任来自
  可信代理的 X-Forwarded-Proto）、常规静态元数据（`Content-Length`、`ETag`、
  `Last-Modified`、可缓存），且绝不签发会话 cookie；
- T1/T3 延迟流式传输真实响应体（T3 按定时分块），而非注入合成标记；T0/T2
  响应携带 `Content-Length`；
- T0 措辞（首页/登录/404/429）按部署与按锁定世界确定性变化，robots 分支顺序
  轮换，且除非操作者选择默认区域，否则任何响应都不含产品名、`openresty`、
  `nginx` 或 `.invalid` 标记；
- TLS 通过 ALPN 协商 HTTP/2。

残留的可识别特征由操作者控制，见 [DECISIONS.zh-CN.md §13](DECISIONS.zh-CN.md)：默认
`.internal.invalid` 区域、自签证书，以及对人类安全的退出链接。

### 泥沼（Tarpit）

- T1：响应前 `ngx.sleep(200..800 ms)` 一次。
- T3：对 HTML 用四个 `ngx.flush(true)` 分块、每块 1000 ms 睡眠；或对合法
  JSON 先睡 4.0 秒（使 API 链仍可解析）。
- 两者都使用会让出执行权的 OpenResty API；请求处理程序中无阻塞 I/O。
  `resolver_timeout 100ms` 使连 DNS 也处于 fail-open 界限之内。

---

## 4. 影子世界

baker 按种子生成：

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

`ledger_schema.json` 强制链顺序、JWT 过期、无效签名标记、主机位于配置区域内
（`world_zone`；默认保留的 `.internal.invalid`，或来自 `configs/world.json` 的
操作者自有域名）、合成令牌形态与文件级元数据。确定性生成器对给定
（种子，烘焙日期）可复现：世界锚定到烘焙当天，使“活跃部署”看起来是最新的，
同时所有合成凭据保持过期。若需使用 AI 设计自定义诱捕界面与文案，可通过
`make openui-prompt` 生成基于组件 schema 的 OpenUI 提示词（或直接复制
[baker/openui/WORLD_DESIGN_PROMPT.md](../baker/openui/WORLD_DESIGN_PROMPT.md)），
离线渲染生成的 `.openui` 程序（`make openui-render`）后再进行确定性烘焙。

### 可选的叶名路由随机化

设置 `WORLD_ROUTE_RANDOMIZATION=true`（或 `configs/world.json` 中的
`route_randomization: true`）后，每个种子的账本还会带有确定性的 `routes` 与
`route_files` 表。`chain` 与预烘焙产物文件名使用实际选中的路径。只有叶名变化；
评分前缀 `/api/v2/debug/`、`/internal-staging/`、`/config/` 保持固定，
以便 `access.lua` 在选种前识别诱饵。边缘通过锁定种子的路由表解析路径；没有路由表
时回退到旧版固定路径。详见 [ROUTE_RANDOMIZATION.zh-CN.md](ROUTE_RANDOMIZATION.zh-CN.md)。

edge 在启动时把每个产物预加载进 `ngx.shared.mirage_worlds`（这是唯一允许
阻塞文件 I/O 的地方）。若不存在世界，则使用内置的对人类安全的回退世界，使
edge 仍能启动。可选的 `exit_url` 配置把对人类安全的“Return to Main Site”
链接（含烘焙页面，在预加载时重写）重定向到真实公网站点。

三个 HTML 页面以 OpenUI Lang 程序编写
（`baker/openui/programs/*.openui`），由一个小型诱捕组件库
（`baker/openui/library.mjs`）离线服务端渲染。只有渲染出的静态 `.html.tpl`
文件进入 baker 镜像与 edge：渲染后的页面不含 JavaScript、图片、外部字体或
网络请求，OpenUI 本身只是构建期工具，绝不进入实时堆栈。可用
`make openui-prompt` 生成 AI 世界设计提示词，并用 `make openui-render`（或
`baker/openui` 中的 `npm run render`）重新生成模板；见
[baker/openui/README.md](../baker/openui/README.md)。

在任何世界被锁定之前，T0 页面来自 `edge/lua/content.lua`，而非烘焙产物。
它们使用相同的视觉外壳（内联 CSS、品牌栏、卡片），配以变体措辞与世界中立的
品牌，其登录保持仅展示；可提交的 T0 表单会把凭据 POST 计为 T4 并黑洞化来源
IP。烘焙的、世界专属的页面在 T1+ 替换它们。设计变更时两个表面必须一起更新。

---

## 5. 事件与持久化模型

### 流事件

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

`own_tier` 是行为者凭自身信号获得的层级（不含共享 IP 下限）；当有效层级超出
它时 `ip_floor_used` 为 true（置信度模型会对此类行为者扣分）。

所有字段在 XADD 之前先于 Lua 中清洗（ANSI/OSC、控制字符、零宽/双向字符、
HTML 元字符、UTF-8 安全截断），并在写入 SQLite、webhook 或 OCSF 之前再于
Go 中清洗（`netip.ParseAddr`、rune 边界截断、HTML 转义）。

### SQLite 表

- `iocs`：以 IP 为键的行为者记录，含层级、先前层级、首次/最近出现、活跃、
  种子、会话、信号、主机名（`host`）、URI、置信度、轮换提示、首层级、层级起始时间、累计信号
  计数、最近一次升级触发、证据计数器（`event_count`、`max_score`、
  `max_independent`、`own_tier`、最近请求的分值与独立信号数），以及客户端
  归因（`client_class`、`class_confidence`、`class_factors`、
  `class_method`）。行在最后一次出现后满一个 IOC TTL（默认 24 小时，可通过
  `MIRAGE_IOC_TTL_HOURS` 配置）被**删除**。
- `ioc_events`：仅追加的逐请求证据（IP、请求 ID、时间戳、层级转移、分值、
  独立信号、回合、主机名、URI、方法、UA、行为者、会话与种子），保留 30 天**且上限
  100 万行**，使扫描洪泛无法无限增长数据库。
- `webhook_events`：按 IP/按层级的冷却时间戳（保留 7 天）。
- `webhook_queue`：目标、载荷、尝试次数、下次尝试、状态
  （`pending`/`sending`/`sent`/`dead`）、最近错误。`sent` 与 `dead` 行在
  7 天后清理。
- `ocsf_dedup`：持久化的按 (IP, 层级) 滑动去重窗口。
- 单写连接（`SetMaxOpenConns(1)`）、WAL、忙等待超时 5 秒。

Webhook worker 在 10 分钟后回收滞留的 `sending` 行，以指数退避重试（基数
可配置、上限 5 分钟、最多 5 次；显式 `max_retries: 0` 禁用重试），耗尽后进入
死信。聊天与值班渠道的报文格式化留在 `ioc-engine` 之外的可选通知中继
（`scripts/notify_relay.py` / `compose.notify.yaml`），消费同一份已签名
POST。OCSF 发现按 (IP, 层级) 去重，使用持久化的 1 小时滑动窗口与进程内
10 分钟窗口（已清理、有界），并按大小做 NDJSON 轮换（10 MB，3 个文件）。

### OCSF

每个 T1–T4 发现是一条 OCSF v1.10.0 `Detection Finding`：
`class_uid 2004`、`category_uid 2`、`type_uid 200401`、
`activity_id 1`、严重度 Informational/Low/Medium/High、
`metadata.version "1.10.0"`、**稳定的** `finding_info.uid`（IP+层级的 UUIDv5，使重复发射关联
到同一发现）、由证据置信度带派生的 `confidence_id`（Low/Medium/High，而非
按层级固定）、
毫秒时间戳、`src_endpoint.ip`、带 `type_id` 的可观测项（2 IP Address、
6 URL String），以及含层级、先前层级、分值、独立信号计数、回合、信号、累计
信号计数、种子、会话、行为者、请求 ID、轮换提示与置信度字段（`confidence`、
`confidence_band`、`request_confidence`、`confidence_factors`、
`confidence_method`）的 `unmapped` 块。Vector 校验 `class_uid == 2004`、
解析 JSON、添加 `ingested_at`，并写入 console sink 及任何启用的磁盘缓冲
sink。

### 置信度模型

从已存证据推导两个可解释的数值（`internal/confidence`，方法
`heuristic_v1`）：

- **请求置信度**（0–99）：仅评估单个请求，来自其独立信号数、超出该广度的
  权重和，以及决定性信号（`exploit_attempt` +30、`pivot_attempt` +35、
  `trap_probe` +15）。
- **行为者置信度**（0–99）：累加层级基数、证据广度（不同信号类别数）、单请求
  最高分值、持续性（事件数的 `log2`）、任意时刻出现过的决定性信号、canary
  重复，再减去 **IP 下限惩罚**（层级超出行为者自身信号时 −25）与**陈旧衰减**
  （空闲每小时 −1，最多 −20）。

各因子之和等于最终值（饱和时带有显式 `clamp` 因子），因此每个数字都可解释、
可测试。置信度在 Pull API/STIX 读取时重算（空闲行为者会衰减），在
OCSF/webhook 时按事件计算。分段：`< 35` low、`< 70` medium，其余 high。

---

### 客户端分类

威胁层级只说明行为者有多危险，并不说明它是**哪一类**客户端。
`internal/clientclass`（方法 `heuristic_v1`）在最近请求的有界窗口（默认
最近 200 条，最少 20 条）内，把每个行为者标记为 `agent_like`、
`scanner_like` 或 `unknown`。四个证据因子按 0–99 计分并写入
`class_factors`，其和即 `class_confidence`（饱和时带 `clamp` 因子）：

| 因子 | 证据 | Agent | Scanner |
| :--- | :--- | :--- | :--- |
| `revisit` | 重新请求已知路由 | 重新规划后返回 | 按列表继续前进 |
| `think` | 超过 `think_gap_seconds`（2 秒）的间隔占比 | 停下来阅读 | 固定的约 1 秒间隔低于阈值 |
| `write` | 写方法占比 | 提交表单 | 只用 GET |
| `archive` | 备份/归档路径惩罚 | 少见 | 占主导 |

标签持久化在 IoC 行（`client_class`、`class_confidence`、`class_factors`、
`class_method`），在每个事件上重算，并输出到 OCSF `unmapped` 发现、webhook
载荷、Prometheus `/metrics` 与 `notify_relay.py` 告警。它是归因而非访问控制，
且从不使用 User-Agent（极易伪造）。所有可调项位于 `clientclass.Thresholds`；
`IOC_CLASS_THRESHOLDS`（由 Compose 从 `.env` 透传）接受部分 JSON 覆盖（省略
字段保留默认值），因此部署无需重新构建即可调整窗口、权重与阈值。默认值基于同
一边缘的两次记录运行校准——一次大规模扫描器（904 个事件）与一次自主渗透代理
（246 个事件，其首个凭据 POST 即触发 T4 围堵）——两者都保留为回归夹具。

诚实的局限：只出现一次的行为者保持 `unknown`；模仿任一画像的客户端可绕过
启发式；秒级时间戳会抹平亚秒结构。

---

## 6. 故障行为

| 故障 | 行为 |
| :--- | :--- |
| Valkey 不可达/宕机 | edge 从 `ngx.shared` 提供服务；hydration 与 XADD 限定 100 ms（含经 `resolver_timeout` 的 DNS），出错即跳过。请求绝不阻塞或 fail-closed。 |
| edge 重启 | 行为者层级/种子与按 IP 层级下限从 Valkey `sess:*` 快照重新水合；水合采用合并（取最大），因此并发升级绝不会被降级。 |
| 消费者重启 | 启动时重放待处理条目（`XREADGROUP 0`），每 30 秒回收空闲条目（`XAUTOCLAIM`）；失败事件保持待处理直到被处理，毒消息被确认。 |
| Webhook 目标宕机 | 任务以退避重试，随后进入死信；API 与 edge 不受影响。 |
| Vector 宕机 | OCSF 文件持续增长（轮换）；Vector 从磁盘/检查点追赶。 |
| 世界缺失 | 内置回退世界使 edge 保持对人类安全且可运行。 |
| 烘焙失败 | schema 错误在世界被服务之前中止；先前世界保持完好。 |

---

## 7. 启动顺序

1. `make init`：生成 `.env`、ACL、edge JSON、TLS 证书；为非 root 容器 UID
   把只读配置 chmod。
2. `make bake`：构建气隙 baker；写出 0755/0644 的世界。
3. `compose up`：`init-volumes` 复制配置/TLS 并修正卷属主；valkey 启动；
   edge、ioc-engine、vector 启动。
4. edge 预加载世界并记录产物/种子计数。
5. ioc-engine 创建消费者组并独立于 Valkey 就绪状态提供 `/healthz`
   （它会重试组创建）。
6. Vector 尾随 OCSF NDJSON 文件并校验每条发现。

---

## 8. 验证

完整套件见 [TESTING.zh-CN.md](TESTING.zh-CN.md)：

- Go `-race` 测试：store/去重/TTL/保留、清洗、API/EDL/STIX（稳定 ID、毫秒
  时间戳、IPv6 模式、过期排除）、HMAC/SSRF 拨号器、重试/死信（含
  `max_retries: 0`）、OCSF 字段、稳定发现 UID 与轮换。
- baker schema、确定性、清单哈希、权限与人类安全测试；渲染器一致性测试
  （edge JSON 必须匹配真实 YAML 语义）。
- Lua 语法检查**与 Lua 单元测试**：信号（误报回归）、IP/CIDR 解析、XFF
  信任遍历与清洗。
- 容器 E2E：允许列表、T0、cookie 复用、仅展示 T0 登录、cachebuster 误报
  回归、T1/T2 一致性、重启 + 并发探测单调性、T3 链/泥沼、主动凭据尝试时的
  T4、EDL/STIX、HMAC webhook、经 Vector 的 OCSF、Valkey fail-open。
- 运行时隔离检查、实时内存/延迟基准与持续并发负载测试（`make loadtest`）。
