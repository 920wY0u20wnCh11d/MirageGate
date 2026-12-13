# 测试与验证

> 简体中文版 · [English](TESTING.md) · [繁體中文](TESTING.zh-TW.md)

如何验证 MirageGate 部署，以及每个套件证明了什么。这些是 CI 运行的套件；
参考主机上的证据在文末。

> **警告：** `make e2e` 与 `make e2e-base-path` 会重置容器**与命名卷**
> （IoC/OCSF 数据被删除）。若在意历史，请先备份 `sqlite_data` 与
> `ocsf_logs`，或在临时主机上运行。

## 1. 快速矩阵

| 命令 | 需要 | 证明 |
| :--- | :--- | :--- |
| `make test-go` | Go 1.26+ | store/去重/TTL/保留、清洗、API/STIX、OCSF、置信度、客户端分类、HMAC/SSRF 拨号器、重试 |
| `make test-python` | Python 3.10+ | baker schema/一致性/权限、世界区域+品牌、OpenUI 模板、渲染器、env 初始化、通知中继、文档一致性 |
| `make test-lua` / `make test-lua-unit` | Docker 或 `luacheck`/`resty` | Lua 语法；信号、IP/CIDR/XFF、清洗、措辞变体 |
| `make test-vector` | Docker | `configs/vector.yaml` 可验证 |
| `make test-edge` | Docker | 用真实配置与证书执行 OpenResty `-t` |
| `make e2e` | Docker、堆栈 | 30 项容器检查（T0–T4、feeds、webhook、OCSF、fail-open、指纹） |
| `make e2e-base-path` | Docker、堆栈 | 18 项完整能力 `base_path` + 主机名守卫模式检查 |
| `make verify-isolation` | 运行中的堆栈 | 25 项运行时边界/ACL 检查 |
| `make benchmark` | 运行中的堆栈 | 内存上限、edge/API 延迟、代理回合成本 |
| `make loadtest` | 运行中的堆栈 | 持续并发、无 5xx/连接错误 |
| `make validate` | Docker、Go、Python | compose 配置 + 上述静态套件 |

`make test` 运行 Go、Python、Lua（语法 + 单元）、Vector 与 OpenResty 检查。

## 2. 各套件覆盖内容

### Go（`go vet`、`gofmt -l`、`go test -race ./...`）

- SQLite store：IOC upsert 语义、层级过滤、TTL 删除、证据保留/上限、webhook
  队列生命周期、去重窗口。
- 清洗：ANSI/控制/双向字符清除、HTML 转义、rune 安全截断、严格 IP/层级校验。
- API：认证（恒定时间）、Prometheus `/metrics`、`DELETE /api/v1/iocs/{ip}`
  解封与 Valkey 会话清理、EDL、STIX（稳定 ID、毫秒时间戳、IPv6 模式、过期
  排除）、IoC 详情/事件。
- 消费者：证据积累、单调层级、webhook 规划。
- OCSF：必需字段、稳定发现 UID、按层级置信度、可观测项、轮换、有界去重映射。
- Webhook：HMAC 签名/验证、拒绝重定向、拨号期 SSRF 检查（含 DNS 解析到
  loopback 及限定范围的 `allowed_private_hosts`）、重试/退避/死信、
  `max_retries: 0`。
- 配置：默认值、校验、重试/`base_path` 边界情况、主机名守卫模式与允许主机名
  规范化/拒绝，以及 `.env` 保留期覆盖（`MIRAGE_IOC_TTL_HOURS`、
  `MIRAGE_EDL_MAX_ENTRIES`、`MIRAGE_IP_COOLDOWN_MINUTES`）。
- 置信度：分段阈值、证据广度/深度/持续性、IP 下限惩罚、陈旧衰减、请求评分、
  饱和裁剪，以及“各因子之和等于最终值”的不变量。
- 客户端分类：行为分类（`agent_like`/`scanner_like`/`unknown`）、因子求和
  不变量、`IOC_CLASS_THRESHOLDS` 部分 JSON 覆盖、SQLite 持久化/迁移，以及
  录制扫描器与代理运行的回归夹具。

### Python

- Baker：每个账本通过 `ledger_schema.json` 验证；链、主机区域、过期 JWT/无效
  签名、清单哈希、权限、人类退出链接、诱捕内容不自报、确定性输出。
- 世界区域/品牌：主机限制在配置区域内、品牌出现在页面/主机名、无效区域/组织
  拒绝、缺失/损坏配置、操作者配置覆盖程序化默认。
- 路由随机化：确定性路由表、唯一路径、schema/链校验、产物/链接/JSON 改写、
  旧版回退、默认关闭与环境/配置优先级。
- 渲染器：edge JSON 匹配真实 YAML 语义（内联注释），拒绝无效
  `base_path`/`t4_policy`/阈值类型，合并 `.env` 覆盖（部署模式、CIDR、
  `MIRAGE_SESSION_TTL_SECONDS`），并规范化/校验 `allowed_hosts` 与
  `host_guard` 模式（含 YAML 布尔拼写）。
- 环境初始化（`test_config_env.py`）：`init-secrets.sh` 从 `.env` 到
  `configs/edge-config.json` 的端到端渲染、`DEPLOY_MODE` 校验/告警，以及
  升级时保留 YAML 后备。
- 通知中继（`test_notify_relay.py`）：TOML/JSON 配置、`env:`/`file:`/
  `${VAR}` 引用、17 种渠道的 `min_tier` 与转义、HMAC/时间戳校验、重试安全
  去重，以及拒绝重定向/代理。
- 镜像拉取与 OpenUI 模板（`test_pull_images.py`、
  `test_docker_auth_fallback.py`、`test_openui_baker_templates.py`）：
  按摘要固定的镜像发现、无头凭据助手回退、渲染后 HTML 模板的占位符与安全
  不变量，以及 OpenUI AI 世界设计提示词契约与同步检查。
- 文档一致性（`test_docs_parity.py`）：英文、简体中文与繁體中文文档的标题、
  表格、代码块、相对链接、语言切换栏与本地化链接校验。
- 运维 CLI、WAF 同步与健康看门狗（`test_mgctl.py`、`test_waf_sync.py`、
  `test_health_watch.py`）：本地 HTTP mock 下的 status/edl/unban CLI；
  Cloudflare、CrowdSec、nftables、原子文件与 webhook 同步及批量 `waf_sync`
  通知；边沿触发 `system_status` 看门狗告警与 `notify_relay.py` 按渠道
  `events` 路由。

### Lua

语法（`lint-lua.sh`）加单元测试（`scripts/test-lua.sh`），覆盖安全关键的纯
模块：信号提取/误报（cachebuster、主体内利用）、与 Go 一致的 IP/CIDR 解析、
最右不可信 XFF 遍历、清洗、确定性措辞变体、路径前缀规范化/剥离，以及
Host 规范化/允许列表匹配（大小写、端口、末尾点、缺失/重复/非法 Host、punycode）。

### 容器 E2E（`make e2e`）

主机名守卫（未知 Host 得到裸 `ok`，无 cookie/头）；允许列表绕过与无遥测；T0 单诱饵（无泥沼/webhook）；cookie 签发/复用；T0
仅展示登录；cachebuster 误报回归；T1 升级与 IP 下限重置抵抗；T2 逐字节一致
死路；重启 + 并发探测保持层级/世界；T3 链 + 泥沼；凭据尝试时 T4 静默丢弃；
EDL/STIX 激活；HMAC webhook；经 Vector 的 OCSF；Valkey fail-open；以及指纹
不变量（无 `Server` 头、无 nginx/产品标记、无 cookie 的绝对可缓存
robots/sitemap、无合成泥沼注释）；以及基于证据的置信度带（T0 low、T1 非
high、T3 medium/high 且证据已累计、T4 high 且层级为自身获得、webhook 载荷
携带置信度）。

### 基础路径 E2E（`make e2e-base-path`，`base_path: /staging`）

前缀检查前的主机名守卫（未知 Host 得 `ok`、含 POST、允许的 `Host:port`
规范化）；前缀所有权与前缀外不计分 404；重新锚定的门户/链/robots/sitemap；前缀限定
cookie 复用；生产退出链接；前缀下 T0–T4 阶梯；完整 URI 遥测保留。

### 隔离（`make verify-isolation`）

只读根文件系统（4 个服务）、`cap_drop: ALL` + no-new-privileges、网络分段
（edge 无法按名称/IP 到达 IoC/SIEM 网络或 API）、只读 worlds/OCSF 挂载、
Valkey ACL 最小权限拒绝、未认证访问被拒、API 仅 loopback、Valkey 无发布端口。

## 3. 性能与负载

`make benchmark` 在总实时 RSS 超过 300 MiB 或健康 p95 超过 100 ms 时失败。
`make loadtest` 在良性 T0 p95 超过 250 ms、诱饵 p95 超过 1.5 s 或出现任何
5xx/连接错误时失败。两者都从一次性新 IP 容器探测，使先前的诱捕状态（IP
层级下限）无法扭曲结果。

## 4. 参考证据（2026-12-07）

主机：Kali Linux，内核 6.10.9，x86_64，8 vCPU / 16 GB，Docker 26.1.5。

| 检查 | 结果 |
| :--- | :--- |
| Go `vet`/`gofmt`/`test -race` | PASS（所有包） |
| Python unittest | PASS — 53 项测试 |
| Lua 语法 + 单元 | PASS — 100 条断言 |
| `make test-edge`、Vector validate、compose config | PASS |
| `make e2e` | PASS — **29/29**（主机名守卫检查在本次运行后加入） |
| `make verify-isolation` | PASS — **25/25** |
| `make e2e-base-path` | PASS — **15/15**（主机名守卫检查在本次运行后加入） |
| `make benchmark` | PASS — 总 **135.9 MiB**；edge `/` p50 1.6 ms / p95 3.4 ms；API p95 1.7 ms |
| `make loadtest` | PASS — 18 075 次请求 / 15 秒（约 1 200 请求/秒），零 5xx/连接错误 |
| 指纹探测 | 无 `Server` 头、无 nginx/产品标记、绝对可缓存无 cookie 的 robots/sitemap、TLS 上 `h2` |

主机名守卫检查及后续测试套件在参考运行之后加入：重新运行 `make test-python`
会执行 147 项测试（覆盖通知中继、env 驱动配置、镜像拉取、OpenUI 模板与文档
一致性），`make e2e` / `make e2e-base-path` 将分别报告 30 与 18 项检查。

历史验证运行、构建前评审与完整实现复审保存在 [HISTORY.zh-CN.md](HISTORY.zh-CN.md) 中以便
审计。
