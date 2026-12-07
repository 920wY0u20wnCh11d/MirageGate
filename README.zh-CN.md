# MirageGate

**面向自主 AI 渗透测试代理的自适应 HTTP/API 诱捕边界**

MirageGate 是一套采用 Apache-2.0 授权、可自行托管的闭环式诱捕系统。它会把可疑的侦察流量导向确定性、预先烘焙的影子世界，利用多步骤陷阱与泥沼式延迟消耗攻击代理的推理回合与 API 预算，将持续活动的来源黑洞化，并把清洗后的指标（IoC）、STIX 2.1 与 OCSF 告警导出到现有的 SIEM 与封锁自动化流程。

请求路径中没有实时 LLM 推理。诱捕世界在气隙容器中离线产生，因此正式环境的实时堆栈很小、只使用 CPU，且具备抵御防御方 DoS 的能力。

[English](README.md) | [繁體中文](README.zh-TW.md) | **简体中文**

## 目录

- [为什么需要 MirageGate](#为什么需要-miragegate)
- [核心特性](#核心特性)
- [安全默认值](#安全默认值)
- [它是什么、不是什么](#它是什么不是什么)
- [快速开始](#快速开始)
- [工作原理](#工作原理)
- [集成](#集成)
- [项目结构](#项目结构)
- [设置](#设置)
- [Pull API](#pull-api)
- [运维](#运维)
- [SIEM 与可观测性](#siem-与可观测性)
- [测试](#测试)
- [性能](#性能)
- [故障排查](#故障排查)
- [常见问题](#常见问题)
- [上线检查清单](#上线检查清单)
- [数据生命周期](#数据生命周期)
- [安全性](#安全性)
- [限制](#限制)
- [文档](#文档)
- [授权](#授权)

---

## 为什么需要 MirageGate

自主代理的行为不同于人类访客或一般机器人。它们会列举未公开的路由、检查响应一致性、换掉 Cookie 重试，并轮换工具链。传统的「人类 vs. 机器人」分类方式在这场竞赛中容易失效，或产生大量误判。

MirageGate 改为改变攻击成本：

1. **低成本检测。** 依多个独立信号评分，而不是只看单一诱饵。
2. **确定性交互。** 把会话锁定在一个预先烘焙的世界；跨会话随机化，同一会话内绝不变动逻辑状态。
3. **消耗预算。** 用慢速滴流与串联的假 staging API 消耗推理回合与 token；防御方不需要实时推理。
4. **围堵。** 持续追踪来源，先泥沼式延迟，T4 时直接中断连接。
5. **导出。** 产生清洗后的 JSON、STIX 2.1、EDL 与 OCSF，交给现有工具使用。

设计取舍很明确：MirageGate 是**诱捕边界**，不是正式环境的内嵌反向代理。请给它专用域名，或只把诱捕分支导向它。

---

## 核心特性

- **T0–T4 闭环**：观察 → 交互 → 评分 → 响应 → 适应。
- **至少两个独立信号**才升级；具备 IP 层级下限，可抵抗 Cookie/UA 重置与边缘重启。
- **确定性世界**：通过 schema 验证、气隙产生、SHA-256 清单；请求路径不含实时模型。
- **对人类安全**：可访问的人工退出链接、没有纯图片陷阱、`sitemap.xml` 不含诱捕路由、没有漏洞利用或提示注入内容。
- **非阻塞泥沼延迟**：使用会让出执行权的 OpenResty API；T1 为 200–800 ms 抖动，T3 为分块慢速滴流，T4 为 `444`。
- **非同步遥测**：`ngx.timer.at(0)` → Valkey Stream；Valkey 中断不会拖垮边缘。
- **防御方工具链**：SQLite WAL 去重/TTL、Pull API、STIX 2.1、EDL、具重试与死信的 HMAC Webhook、OCSF v1.10.0 与 Vector SIEM 路由器。
- **默认强化**：非 root、只读根文件系统、能力丢弃、分段内部网络、最小权限 Valkey ACL、SSRF 安全 Webhook。
- **极小资源占用**：四个实时容器，参考量测约 141 MiB（见 [docs/VERIFICATION.md](docs/VERIFICATION.md)）。
- **一键安装**：`make setup`，加上一笔 DNS 记录，即为完整能力部署。

---

## 安全默认值

全新检出默认无害：

- `MIRAGE_DRY_RUN=true`：正常评分与遥测，但边缘不延迟、不中断连接。
- Webhook 目标为空：数据不会离开主机。
- 允许列表中的 CIDR 直接绕过评分，且不产生遥测。
- 诱捕页面一定有一般 DOM 的 **Return to Main Site** 链接。
- `sitemap.xml` 不含任何诱捕路由。
- 不提供主动反制、漏洞利用载荷或间接提示注入内容。

验证允许列表与主机隔离后，才启用真正的 围堵：

```sh
# 在 .env 中
MIRAGE_DRY_RUN=false
# 套用设置
make recreate
```

---

## 它是什么、不是什么

| 它是 | 它不是 |
| :--- | :--- |
| 部署在敌意 DMZ 的被动诱捕边界 | 正式环境的内嵌 WAF/IPS |
| 确定性、离线烘焙的影子世界堆栈 | 实时 LLM 蜜罐或模型推理服务 |
| 清洗后 IoC、EDL、STIX、OCSF 的来源 | 本身就会修改防火墙/WAF 的自动封锁器 |
| 对人类安全、非破坏性 | 会主动利用或反击攻击者的系统 |
| 小型、可审计、可自行托管 | 具有隐藏推理成本的托管 SaaS |

正式资产必须位于独立的网络与身分信任边界之后。即使 MirageGate 被重置或完全攻陷，也不应暴露正式环境。

---

## 快速开始

### 前置需求

| 需求 | 说明 |
| :--- | :--- |
| Docker Engine 24+ 与 Compose v2 | `scripts/compose.sh` 会优先使用 `docker compose` |
| Linux 主机 | 参考环境为 amd64；镜像支持多架构 |
| Python 3.10+ | 主机端 baker 测试与设置渲染 |
| OpenSSL | 产生密钥与证书 |
| 约 1 GB 可用内存 | 四个实时容器与建置快取 |
| 可用连接端口 | 默认 8080/8443（边缘）、9090（仅 loopback API） |

主机端 baker 测试与配置渲染器另需 `jsonschema` 和 `PyYAML`
（`pip install -r baker/requirements.txt`）；容器化 baker 会自行安装。没有 PyYAML 时渲染器回退到严格子集解析器，遇到无法精确解释的输入会直接失败。首次拉取镜像可能超过 60 秒，之后会很快。

### 一键安装

```sh
make setup
```

`make setup` 会重置容器与数据卷、产生密钥、烘焙四个影子世界、以试跑模式启动堆栈、等待边缘就绪，并印出诱捕网址与 DNS 步骤：

```text
MirageGate setup complete.

  Decoy URL      : https://miragegate.invalid:8443
  Local HTTPS    : https://127.0.0.1:8443   (curl -k)
  Local HTTP     : http://127.0.0.1:8080
  Management API : http://127.0.0.1:9090/healthz
  Edge bind      : 0.0.0.0
  Dry-run        : true  (scoring/telemetry only; no tarpit or 444)
```

手动等效流程：

```sh
make init      # 密钥、Valkey ACL、渲染后边缘设置、自签 TLS 证书
make bake      # 气隙 baker -> worlds/seed_01..04
make up        # 四个强化实时容器（dry-run=true）
make info      # 显示实际网址与下一个集成步骤
```

### 健康检查

```sh
curl -s http://127.0.0.1:8080/               # 边缘诱捕根路径
curl -s http://127.0.0.1:9090/healthz        # ioc-engine（loopback）
curl -sk https://127.0.0.1:8443/             # TLS 诱捕根路径
docker compose exec -T edge wget -qO- http://127.0.0.1:8081/healthz  # 边缘内部健康检查
```

若设置 `EDGE_HTTP_PORT` 或 `EDGE_HTTPS_PORT`，请替换连接端口；`make info` 会显示实际网址。边缘健康检查仅在容器内 `127.0.0.1:8081` 提供，不对外发布；管理 API 的 `/healthz` 则绑定在回环地址。

### 完整验证

```sh
make e2e
```

这会重置数据卷、启动非试跑模式的 E2E 堆栈，执行 26 项行为检查与 25 项隔离检查，并让堆栈继续运行。结束后可用 `make setup` 回到安全的试跑默认。

---

## 工作原理

```text
                    ingress_net (172.30.10.0/24，发布 8080/8443)
                                     |
                                +---------+
   自主代理      ------------>  |  edge   |  OpenResty + LuaJIT，UID 10001
                                +---------+
                                     | edge_net（内部 172.30.20.0/24）
                                +---------+
                                | valkey  |  sess:* 快照、ioc:events 串流
                                +---------+
                                     | ioc_net（内部 172.30.30.0/24）
                                +-------------+
                                | ioc-engine  |  Go、SQLite WAL、API、Webhook
                                +-------------+
                                     | siem_egress（172.30.40.0/24）
                                +---------+
                                | vector  |  OCSF 验证 + 磁盘缓冲输出
                                +---------+
                                     |
                           Splunk / Elastic / Sentinel / Chronicle / OTLP

离线：baker（network_mode=none，UID 10002）-> worlds/seed_XX（0755/0644）
```

### T0–T4 层级

升级在会话内**单调递增**，需要**至少两个独立信号**，并以稳定的行为者身分与 IP 层级下限为键。精确数值见 [docs/DECISIONS.md](docs/DECISIONS.md) 与 `configs/miragegate.example.yaml`。

| 层级 | 触发条件 | 边缘行为 | 遥测／自动化 |
| :--- | :--- | :--- | :--- |
| **T0** | 单一弱诱饵 | 正常诱捕页面、可访问退出链接 | 仅串流事件；不延迟、不送 Webhook |
| **T1** | ≥ 2 个独立信号 + 强信号 | 锁定一个预烘焙世界；200–800 ms 抖动 | OCSF Informational |
| **T2** | 先前 T1+ 的一致性探测／陷阱感知 | 锁定账本；确定性死路（403、过期 JWT、维护消息） | OCSF Low；SQLite IoC；轮换提示 |
| **T3** | 先前 T2+ 且回合预算（≥ 10）＋分数／信号 | 重度泥沼延迟 + 串联假 staging API；扫描停留于此 | OCSF Medium；HMAC Webhook；EDL 启用 |
| **T4** | **主动利用、凭据尝试或配置的枢转路径** | 通过 `ngx.exit(444)` 无声中断 TCP | OCSF High；升级 Webhook；IoC 启用 |

默认 `t4_policy: exploit_only` 会把枚举留在 T1–T3；单纯 200 路径扫描不会单独触发 T4。只有旧版 `t4_policy: volume` 才使用 `turns >= t4_min_turns`。

### 信号

| 信号 | 权重 | 范例 |
| :--- | ---: | :--- |
| 诱饵（canary） | 1 | `/robots.txt` 分支、`/api/v2/debug/`、`/internal-staging/`、`/legacy-admin/` |
| 路径深度 | 1 | ≥ 3 段，或 URI 长度 > 40 |
| 节奏（cadence） | 1 | 10 秒内 ≥ 8 次请求（可设置） |
| 工具特征 | 1 | python/curl/wget/go-http/headless/扫描器 UA |
| 方法异常 | 1 | 对静态诱饵使用写入方法 |
| 陷阱探测 | 3 | `validate`／一致性路径、`verify`/`cachebuster` 参数、仅诱饵路径上的 `_`/`check` 参数、T1+ 的 HEAD/OPTIONS |
| 主动利用 | 4 | 诱饵上的写入／凭据 POST、路径穿越、注入标记、空字节（URI、参数或 POST 主体） |
| 枢转尝试 | 4 | 配置的真实生产前缀 |

**强信号**（诱饵、节奏、陷阱探测、主动利用、枢转）可避免只凭工具特征与路径深度就升级。主动利用与枢转是默认策略下唯一可直接跳到 T4 的信号。通用 cachebuster 参数（`?_=`、`?check=`）只在诱饵路径上计分，普通浏览器流量不会因此升级；T0 登录页仅为展示（无可提交表单），避免好奇的人类被引向会导致整个 IP 被 T4 的凭据 POST。

### 影子世界

baker 会产生一致的账本、入口页面、合成 JWT/API token、串联 staging JSON 与设置。每个世界都通过 schema 验证并附 SHA-256 清单。边缘在启动时把产物预加载到共享内存；请求处理程序不读取文件系统。

页面所见的主机名取自 bake 时的「世界区域与品牌」配置 `configs/world.json`（`make init` 会从 `configs/world.example.json` 建立，可编辑）：

| 键 | 默认 | 作用 |
| :--- | :--- | :--- |
| `domain` | 未设置 → `.mirage.invalid` | 世界所在的区域。设为**你拥有**的域名（如 `example.com`）可提升真实感，主机名变为 `<prefix>.<org-slug>.<domain>`；绝不要指向他人域名。 |
| `organization` | 程序化生成 | 页面与主机名中的品牌（如 `Acme Corp`），可模拟「你自己」的 staging 泄漏。 |
| `staging_host` / `service` | 程序化生成 | 可选的主机前缀／服务名覆盖。 |

`.mirage.invalid` 是 RFC 2606 保留区域，永远无法解析：攻击者转向「泄漏主机」会落空，也不会误伤真实基础设施——但对成熟的代理而言是明显的蜜罐特征。改用你自己拥有的域名既能更可信、也依然安全；区域会记录在每个账本（`world_zone`）中，bake 时拒绝区域外的主机名。

### 故障行为

- **Valkey 中断：** 边缘以共享内存继续服务；hydration/XADD 有界且 fail-open。
- **边缘重启：** 行为者层级／种子与 IP 下限会从 Valkey 还原。
- **世界缺失：** 内建、对人类安全的备援世界可让边缘继续运作。
- **Webhook 中断：** 持久化重试，之后进入死信；不影响 API/边缘。
- **Vector 中断：** OCSF 持续在磁盘轮换；Vector 之后追上。

---

## 集成

建议且不降级能力的方式，是使用**专用诱捕域名**：

```sh
TLS_HOSTNAME=deception.example.com \
EDGE_BIND_IP=10.30.0.20 \
EDGE_HTTPS_PORT=443 \
make setup
```

接著建立一笔 DNS 记录：

```text
deception.example.com.  A  10.30.0.20
```

MirageGate 对该域名拥有 `/`，因此完整世界、`robots.txt`、`sitemap.xml`、T0–T4 与 T4 中断都能运作。也可以把现有 Nginx/Traefik/Cloudflare 虚拟主机指向它；详见 [docs/INTEGRATION.md](docs/INTEGRATION.md) 与 [deploy/nginx-miragegate.conf.example](deploy/nginx-miragegate.conf.example)。记得覆写 `X-Forwarded-For`，并只在 `trust_proxy_cidrs` 中信任代理地址。

通过 `base_path` 把 MirageGate 挂在正式主机的路径前缀下是**完整能力**：设置如 `base_path: /staging`，只把该前缀路由到边缘，完整世界（入口、诱饵、串联 API、泥沼、T4 中断）都在其下运行，`sid` Cookie 限定于前缀，退出链接指向真实正式环境根目录。唯一的物理限制是域名根部的 `robots.txt`/`sitemap.xml` 仍属正式环境——在正式 robots.txt 加入 `Disallow: /staging/` 即可保留爬虫诱饵。详见 [docs/INTEGRATION.md](docs/INTEGRATION.md)。

---

## 项目结构

```text
compose.yaml              四个实时容器 + 数据卷初始化
compose.e2e.yaml          仅供 E2E 的覆写（关闭试跑、模拟 Webhook）
compose.baker.yaml        气隙 deterministic/slm baker profiles
configs/                  只读执行设置、Valkey 设置/ACL、Vector
edge/                     OpenResty 设置、Dockerfile、Lua 模组
ioc-engine/               Go 服务、SQLite、API、Webhook、OCSF
baker/                    世界产生器、JSON schema、范本
deploy/                   Nginx 集成范例（专用诱捕域名）
siem-rules/               Sigma 规则 + SIEM 关联查询
scripts/                  init、setup/info、bake、compose、防火墙、隔离、lint
tests/                    Go/Python 单元测试、完整 E2E、基准测试
worlds/                   产生的世界（gitignored）
certs/                    产生的 TLS 证书（gitignored）
docs/                     集成、设计决策、验证报告
```

---

## 设置

### 环境变数（`.env`）

由 `make init` 产生；范例见 [.env.example](.env.example)。

| 变数 | 默认 | 用途 |
| :--- | :--- | :--- |
| `EDGE_BIND_IP` | `0.0.0.0` | 边缘发布地址；正式环境请限制在 DMZ 接口 |
| `EDGE_HTTP_PORT` | `8080` | 主机连接端口 → 边缘 8080 |
| `EDGE_HTTPS_PORT` | `8443` | 主机连接端口 → 边缘 8443（直连时可设 443） |
| `TLS_HOSTNAME` | `miragegate.invalid` | 证书主机名与安装摘要 |
| `MGMT_BIND_IP` | `127.0.0.1` | Pull API 绑定地址 |
| `VALKEY_PASS` / `VALKEY_HEALTH_PASS` / `IOC_VALKEY_PASS` | 自动产生 | ACL 密码 |
| `IOC_API_BEARER_TOKEN` | 自动产生 | Pull API Bearer token（常数时间比对） |
| `WEBHOOK_HMAC_SECRET` | 自动产生 | Webhook HMAC-SHA256 签名密钥 |
| `MIRAGE_DRY_RUN` | `true` | `true` = 只评分/观察；不延迟、不 444 |
| `MIRAGE_ALLOWLIST_CIDRS` | loopback/范例 | 与设置档允许列表联集 |
| `MIRAGE_SESSION_SALT` | 自动产生 | 稳定且保护隐私的行为者键值盐 |
| `MIRAGE_TRUST_PROXY_CIDRS` | 空 | 只有这些对端可提供 `X-Forwarded-For` |
| `MIRAGE_WORLDS` | `4` | `make bake` 产生的世界数量 |

### 执行策略（`configs/miragegate.example.yaml`）

首次 `make init` 会复制为 `configs/miragegate.yaml`。主要设置：

| 区段 | 内容 |
| :--- | :--- |
| `thresholds` | T1/T2/T3/T4 分数、独立信号下限、回合预算、会话 TTL、节奏窗、T1/T3 延迟、Webhook 冷却 |
| `t4_policy` | `exploit_only`（默认）或旧版 `volume` |
| `pivot_prefixes` | 应触发 T4 的真实生产路径前缀 |
| `exit_url` | 人类安全退出链接的目标（`/` = 诱捕根；可设真实站点） |
| `base_path` | `/` = 专用域名；干净前缀（如 `/staging`）= 正式路径下的完整世界 |
| `allowlist_cidrs` | 绕过评分与遥测的用户端 |
| `crawler_allowlist` | 非探测路径可豁免的 UA token（可被伪造，见限制） |
| `trust_proxy_cidrs` | 可提供 `X-Forwarded-For` 的对端 |
| `webhooks` | 只读目标、超时、最大重试、退避基数、私有目标测试旗标 |
| `feeds` | IoC TTL 与 EDL 笔数上限 |
| `api` | Pull API 监听地址 |

baker 的世界品牌／区域在 `configs/world.json`（与运行时策略分离，仅烘焙进产物，请求时从不读取）。

边缘读取渲染后的 JSON（`configs/edge-config.json`），因为 LuaJIT 没有 YAML 解析器。渲染器使用 PyYAML 与 Go 配置加载器保持完全一致（无依赖的回退解析器遇到严格子集之外的输入会直接失败），两半系统绝不会默默执行不同策略。Webhook 目标**只**从这个只读文件加载，无法通过 API 修改。

---

## Pull API

所有 `/api/*` 都需要 `Authorization: Bearer <IOC_API_BEARER_TOKEN>`；比对采用 SHA-256 摘要的常数时间比较。管理 API 的 `/healthz` 仅在回环绑定地址上公开；边缘没有公开的健康端点。

| 端点 | 说明 |
| :--- | :--- |
| `GET /healthz` | 管理 API 存活检查（回环） |
| `GET /api/v1/iocs` | JSON IoC，可筛选 |
| `GET /api/v1/iocs?format=stix` | STIX 2.1 bundle |
| `GET /api/v1/iocs/{ip}` | 单个 IoC 与累积证据 |
| `GET /api/v1/iocs/{ip}/events?limit=100` | 只读请求证据，最新在前 |
| `GET /api/v1/feeds/edl.txt` | 启用中的 IP，每行一笔 |

`/api/v1/iocs` 查询参数：

| 参数 | 值 | 默认 |
| :--- | :--- | :--- |
| `min_tier` | T0–T4 | 全部 |
| `since` | RFC3339 | 24 小时前 |
| `active` | `true`/`false` | false |
| `format` | `json`/`stix` | JSON |
| `limit` | 1–1000 | 500 |

```sh
TOKEN=$(grep '^IOC_API_BEARER_TOKEN=' .env | cut -d= -f2-)

# 自某个 RFC3339 时间起、启用中的高层级行为者
curl -s -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:9090/api/v1/iocs?min_tier=T3&since=2026-01-01T00:00:00Z&active=true'

# STIX 2.1 bundle
curl -s -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:9090/api/v1/iocs?format=stix'

# 纯文字 EDL，每行一个 IP
curl -s -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:9090/api/v1/feeds/edl.txt'
```

JSON 范例：

```json
{"count": 1, "iocs": [
  {"ip": "203.0.113.7", "tier": "T3", "previous_tier": "T2",
   "first_seen": "2026-12-06T10:00:00Z", "last_seen": "2026-12-06T10:03:00Z",
   "active": true, "seed": "seed_02", "confidence": 75,
   "rotation_hint": true}
]}
```

`signals` 是最后一次请求的信号；`signal_counts` 是累积次数；`last_escalation` 记录升级触发的请求；事件证据保留 30 天。

### Webhook

只在状态转换时 POST（首次 T3、T4 升级），具每 IP／每层级冷却、有界指数退避（最多 5 次重试）、SQLite 持久化与死信状态。

```json
{"event": "miragegate.state_transition", "ip": "203.0.113.7",
 "tier": "T3", "previous_tier": "T2", "session_id": "...",
 "seed": "seed_02", "uri": "/api/v2/debug/tokens/validate",
 "signals": "canary,cadence,tooling,trap_probe", "score": 7,
 "rotation_hint": true, "timestamp": 1796552891}
```

标头：

```text
X-MirageGate-Timestamp: <unix-seconds>
X-MirageGate-Signature-256: sha256=<hex hmac of timestamp + "." + body>
```

请以常数时间比较验证，并拒绝过期时间戳：

```python
import hashlib, hmac
expected = "sha256=" + hmac.new(
    secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256
).hexdigest()
ok = hmac.compare_digest(expected, received_signature)
```

### OCSF 与 STIX

OCSF 告警为 `Detection Finding`，`class_uid 2004` / `type_uid 200401`，`metadata.version "1.10.0"`；严重度 T1→Informational、T2→Low、T3→Medium、T4→High，包含来源 IP、observables，以及带有层级／分数／信号／种子的 `unmapped` 区块。STIX 输出为 `bundle--uuid`，内含 `indicator--uuid` 物件，`spec_version 2.1` 与 IPv4 pattern。

---

## 运维

| 指令 | 用途 |
| :--- | :--- |
| `make setup` | 全新安装：init + bake + up + info（重置数据卷） |
| `make info` | 显示实际网址、DNS 步骤与试跑状态 |
| `make init` | 产生／轮换密钥、ACL、边缘 JSON 与 TLS 证书 |
| `make recreate` | 套用新密钥／设置，保留数据卷 |
| `make up` / `make down` | 启动／停止（**down 保留数据卷**） |
| `make down-v` | 停止并删除数据卷（破坏性） |
| `make logs` | 跟随所有实时日志 |
| `make bake` / `make bake-slm` | 决定性／llama.cpp 世界 |
| `make test` | Go、Python、Lua 语法＋单元、Vector、OpenResty 检查 |
| `make e2e` | 完整容器 T0–T4 + Webhook／feed 测试 |
| `make e2e-base-path` | 正式路径前缀完整能力测试 |
| `make verify-isolation` | 执行期边界检查 |
| `make benchmark` | 实时内存／CPU／延迟量测 |
| `make loadtest` | 对边缘的持续并发负载测试 |
| `make firewall-apply` / `make firewall-check` | 主机 DMZ 出口锁（需 root） |

### TLS

`make init` 会为 `TLS_HOSTNAME`（默认 `miragegate.invalid`）建立自签证书。若要直连诱捕域名，请设置 `TLS_HOSTNAME` 与 `EDGE_HTTPS_PORT=443`（可在 `make setup` 前用环境变数指定）。以符合主机名的真实证书取代 `certs/tls.crt`/`tls.key` 后执行 `make recreate`；主机名变更时重新执行 `make init`。主机上的私钥保持 0600，数据卷初始化会复制成 UID 10001 拥有的 0400 文件。

### 密钥与状态

`make init` 会轮换所有产生的密钥，**但保留会话盐**（轮换盐会使所有行为者的层级／种子失效；删除 `MIRAGE_SESSION_SALT` 行可显式轮换）。用 `make recreate` 套用（保留数据卷），或 `make setup` 完整重置。若主机疑似遭攻陷，建议完整重置并重新签发。

需要保留 IoC 历史时，备份两个状态数据卷：

```sh
docker run --rm -v miragegate_sqlite_data:/data:ro -v "$PWD":/backup \
  busybox tar czf /backup/miragegate-sqlite.tgz -C /data .
docker run --rm -v miragegate_ocsf_logs:/data:ro -v "$PWD":/backup \
  busybox tar czf /backup/miragegate-ocsf.tgz -C /data .
```

### 主机防火墙

在 Linux DMZ 主机上，堆栈启动后（以及 Docker daemon 重启后）套用出口锁：

```sh
sudo ./scripts/harden-dmz-firewall.sh apply
sudo ./scripts/harden-dmz-firewall.sh check
```

此脚本限制 MirageGate 容器的出口（覆盖边缘的两个来源网段；不开放通用 DNS）。内部 SIEM 可用 `MIRAGE_SIEM_ALLOW_CIDRS="10.20.0.5/32,..."` 例外放行；Docker 重启后的持久化参见 `deploy/miragegate-firewall.service`。脚本不会动态封锁攻击者 IP；后者属于 EDL／Webhook 集成的责任。

---

## SIEM 与可观测性

- OCSF NDJSON 写入 `ocsf_logs` 数据卷，Vector 以只读方式读取。在 `configs/vector.yaml` 启用需要的磁盘缓冲输出。
- 只启用实际需要的 sink（Splunk HEC、Elastic/OpenSearch、Sentinel、Chronicle 或 OTLP）；主控台 sink 默认开启。
- 入门 Sigma 规则与关联查询在 [siem-rules/](siem-rules/)。
- EDL 为 pull 模式。若要自动封锁，需由接收端读取 EDL 或 T3/T4 Webhook，再呼叫 WAF／防火墙 API。

MirageGate 只在自己的边缘于 T4 中断连接，不会自行修改正式环境 WAF。

---

## 测试

| 指令 | 涵盖范围 |
| :--- | :--- |
| `make test` | Go `-race` + vet、baker schema／一致性／权限测试、渲染器 YAML 一致性测试、Lua 语法**与 Lua 单元测试**（信号/IP/XFF/清洗）、Vector 验证、OpenResty `-t` |
| `make e2e` | 26 项容器检查：允许列表、T0、Cookie 复用、T0 展示型登录、cachebuster 误报回归、T1/T2 一致性、重启＋并发探测单调性、T3 串联／泥沼、T4 主动凭据尝试、EDL/STIX、HMAC Webhook、Vector OCSF、Valkey fail-open |
| `make e2e-base-path` | 15 项检查：`/staging` 下完整世界、前缀所有权、链接／串联／robots 重锚定、前缀 Cookie、正式环境退出、T0–T4 阶梯、完整 URI 遥测 |
| `make verify-isolation` | 25 项检查：只读根文件系统、能力丢弃、网络分段、API 不可达、只读挂载、ACL 拒绝、API 仅 loopback |
| `make benchmark` | 总内存、各容器 CPU、边缘／API p50/p95、模拟代理回合 |
| `make e2e` 指纹检查 | 无 `Server` 头、无 nginx／产品标记、robots/sitemap 绝对且可缓存无 Cookie、无合成泥沼注释 |
| `make loadtest` | 持续并发：良性 T0 p95 < 250 ms、T1 抖动预算、零 5xx／连接错误 |

目前证据与精确数字：[docs/VERIFICATION.md](docs/VERIFICATION.md)。

---

## 性能

参考环境（8 vCPU / 16 GB，Docker 26.1.5，四个实时容器）：

| 指标 | 数值 |
| :--- | :--- |
| 实时容器总内存 | **141.4 MiB**（目标上限 300 MiB） |
| 最大服务 | Vector 约 105.5 MiB（上限 128 MiB） |
| 边缘 `/` | p50 0.28 ms / p95 0.44 ms |
| API `/healthz` | p50 0.33 ms / p95 0.47 ms |
| T1 延迟 | 200–800 ms |
| T3 延迟 | 约 4.0 秒 |
| T4 | 主动利用／枢转时无声 TCP 中断 |

在你的主机执行 `make benchmark`；总内存超过 300 MiB 或健康检查 p95 超过 100 ms 会失败。执行 `make loadtest` 验证持续并发（良性 T0 p95 须低于 250 ms，且零 5xx／连接错误）。Vector 是主要内存用户；高流量 SIEM sink 请调整其上限。

---

## 故障排查

| 症状 | 可能原因 | 处理 |
| :--- | :--- | :--- |
| `{"error":"blocked",...}`（403） | 用户端 IP 已到 T4，且试跑模式开启 | 等待 1 小时 TTL、改用新来源 IP，或 `make setup` 重置 |
| 空响应／`444` | T4 主动利用／枢转且 `MIRAGE_DRY_RUN=false` | 这是预期的 围堵；换 IP 或重置状态 |
| `403 not_available` | T1 死路 | 继续升级或重置；这不是服务器错误 |
| 浏览器证书警告 | 自签诱捕证书 | 换证书，验证期间可用 `-k` |
| 用户端 IP 显示代理／`172.30.10.1` | XFF 未覆写或代理未受信任 | 设置 `proxy_set_header X-Forwarded-For $remote_addr` 与 `trust_proxy_cidrs` |
| 设置档 `permission denied` | 绑加载文件权限 | 执行 `make init`（会 chmod 只读设置） |
| Valkey `NOAUTH`／`WRONGPASS` | 密钥已变更但容器未重建 | `make init && make recreate` |
| 8080/8443/9090 已被占用 | 主机连接端口冲突 | 修改 `EDGE_HTTP_PORT`／`EDGE_HTTPS_PORT`／`MGMT_BIND_IP` |
| Vector 接近内存上限 | sink 流量过大 | 保留磁盘缓冲、提高 `mem_limit` 或减少 sink |
| 找不到世界 | 尚未 bake | `make bake` |

---

## 常见问题

**需要外部自动化工具吗？**  
不需要。MirageGate 可独立运作；SIEM/WAF 集成是选用的 pull／webhook 模式。

**请求路径会呼叫 LLM 吗？**  
不会。世界在离线烘焙；选用的 SLM baker 只在烘焙时使用本机 GGUF，失败时回退到决定性输出。

**需要 GPU 吗？**  
不需要。决定性模式只使用 CPU，数秒完成；SLM 为选用。

**会自动封锁 IoC 吗？**  
T4 时会在自己的边缘中断连接（关闭试跑时），T3+ 会启用 EDL／STIX／Webhook 指标；但不会修改你的 WAF／防火墙。需由 SIEM/WAF 消费 EDL 或 Webhook 才能在其他位置封锁。

**可以内嵌在正式流量前吗？**  
不建议。请使用专用诱捕域名，或只路由诱捕分支；内嵌会让诱捕边界与正式信任边界重合。

**可以共用主机名与路径前缀吗？**  
可以——完整能力。设置 `base_path: /staging`（任意干净前缀），只把该前缀路由到边缘，整个世界、层级评分、Cookie 隔离与 T4 中断都在其下运行。域名根部的 `robots.txt`/`sitemap.xml` 仍属正式环境（HTTP 语义）；前缀版本在 `/staging/` 下提供，正式 robots.txt 中的 `Disallow: /staging/` 行保留爬虫诱饵。

**支持 ARM64 吗？**  
钉选镜像是多架构；参考执行为 amd64。正式使用前请在目标架构建置与测试。

**状态存在哪里？**  
SQLite WAL 在 `sqlite_data`、OCSF 在 `ocsf_logs`、会话／串流在 `valkey_data`、Vector checkpoint 在 `vector_buffer`。

**如何清除被阻挡的测试 IP？**  
`make setup` 会重置数据卷与状态；也可以等待行为者／IP TTL 到期。持续请求会刷新滑动 TTL。

---

## 上线检查清单

- [ ] 部署在专用 DMZ VM/VLAN；不要与正式环境共置。
- [ ] 使用专用诱捕域名与真实 TLS 证书。
- [ ] 将 `EDGE_BIND_IP` 设为 DMZ 接口，不要绑定所有接口。
- [ ] `MGMT_BIND_IP` 保持 loopback 或管理 VLAN。
- [ ] 把授权扫描器／监控加入允许列表；绝不要加入代理。
- [ ] 在代理覆写 `X-Forwarded-For`，并设置 `trust_proxy_cidrs`。
- [ ] 套用主机 `DOCKER-USER` 出口锁。
- [ ] 先以试跑模式验证 T0/T1/T2 与 API 中的真实用户端 IP。
- [ ] 设置一个 SIEM sink，必要时设置 EDL／Webhook 封锁接收端。
- [ ] 设置 `MIRAGE_DRY_RUN=false`，并在受控测试中验证 T3/T4。
- [ ] 若需保留 IoC 历史，备份 `sqlite_data` 与 `ocsf_logs`。
- [ ] 安排密钥轮换与证书更新。

## 数据生命周期

| 数据 | 位置 | 默认保留 |
| :--- | :--- | :--- |
| 行为者层级、种子、IP 下限 | 共享内存 + `valkey_data` | 1 小时滑动会话 TTL |
| IoC | `sqlite_data` + Pull API/EDL/STIX | 最后出现后 24 小时删除 |
| 请求证据（`ioc_events`） | `sqlite_data` | 30 天，上限 100 万行 |
| OCSF 告警 | `ocsf_logs` | 10 MB × 3 个轮换文件 |
| Webhook 冷却／历史 | SQLite | 7 天 |
| Webhook 已发送／死信 | SQLite | 7 天 |
| 容器日志 | Docker json-file | 10 MB × 3 |
| 世界／证书 | `worlds/`／`certs/` | 直到 `make clean`／被取代 |

默认值可在 `configs/miragegate.example.yaml` 与 `configs/vector.yaml` 调整；边缘会话 TTL 也会渲染到 `configs/edge-config.json`。

## 安全性

完整威胁模型、强化矩阵、SSRF 防御、清洗、允许列表注意事项与运维检查清单见 [SECURITY.md](SECURITY.md)。关键不变量：

- T1 前至少两个独立信号；层级单调；T2 账本锁定。
- 无实时 LLM、无主动反制、无提示注入内容。
- 非 root UID、只读根文件系统、能力丢弃、分段内部网络。
- 无服务器指纹：移除 `Server` 头、替换 nginx 默认错误页、robots/sitemap 使用绝对 URL 且不设 Cookie、无合成泥沼标记、按部署变化措辞、TLS 启用 HTTP/2。
- 最小权限 Valkey ACL；Webhook 目标仅来自只读设置。
- Lua 与 Go 双层遥测清洗。
- 人工退出链接；`sitemap.xml` 不含诱捕路由。

## 限制

- 爬虫允许列表依赖 User-Agent；会伪造的攻击者可借此避开泥沼延迟。若不可接受，请移除 `crawler_allowlist`，并以网络层过滤真正的爬虫 IP。
- 内附证书为自签且明确为诱捕用途。
- 主机出口隔离（`DOCKER-USER`）需要 root，且 Docker daemon 重启后需重新套用。
- Vector 内存上限（128 MB）刻意偏紧；大量 SIEM sink 流量请使用磁盘缓冲并提高上限。
- IP 层级归因可能合并 NAT 用户；IP 下限可能升级共用出口。自动封锁前请先检视 crossover 规则。
- 路径前缀集成通过 `base_path` 提供完整能力；仅域名根部 `robots.txt`/`sitemap.xml` 仍属正式环境（前缀版本照常提供，正式 `Disallow:` 行保留诱饵）。

## 文档

- [ARCHITECTURE.md](ARCHITECTURE.md) — 元件／数据流／状态机细节
- [SECURITY.md](SECURITY.md) — 威胁模型、强化与限制
- [docs/INTEGRATION.md](docs/INTEGRATION.md) — 专用域名、Nginx、用户端 IP
- [docs/DECISIONS.md](docs/DECISIONS.md) — 设计审查决议与精确策略
- [docs/VERIFICATION.md](docs/VERIFICATION.md) — 已执行的测试与基准证据
- [design.md](design.md) — 原始蓝图
- [citique.md](citique.md) — 建置前批评与对应实作

## 授权

Apache License 2.0，详见 [LICENSE](LICENSE)。
