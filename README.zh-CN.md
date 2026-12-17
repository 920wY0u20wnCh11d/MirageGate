<div align="center">

<img src="docs/assets/miragegate-icon.jpg" alt="MirageGate" width="128" />

# MirageGate

**低成本、自维护的诱捕边界 —— 在侦察阶段及早发现自动化扫描与 AI 攻击代理**

[![License](https://img.shields.io/badge/license-Apache--2.0-2dd4bf.svg)](LICENSE)
[![Stack](https://img.shields.io/badge/stack-OpenResty%20%C2%B7%20Valkey%20%C2%B7%20Go%20%C2%B7%20Vector-3b82f6.svg)](docs/ARCHITECTURE.zh-CN.md)
[![Live LLM](https://img.shields.io/badge/live%20LLM-none%20%28deterministic%29-0f172a.svg)](docs/DECISIONS.zh-CN.md)
[![Footprint](https://img.shields.io/badge/footprint-~136%20MiB%20RSS-6366f1.svg)](docs/TESTING.zh-CN.md)
[![Live Report](https://img.shields.io/badge/live%20report-ARTeX%20%C3%97%20MirageGate-fb7185.svg)](https://920wy0u20wnch11d.github.io/MirageGate/index.zh-CN.html)

[English](README.md) | [繁體中文](README.zh-TW.md) | **简体中文**

</div>

> **一句话了解 MirageGate：** MirageGate 部署在专用诱捕域名或正式站点的 staging 子路径上，用于在攻击者进入漏洞利用*之前*捕获自动化扫描器与自主 AI 侦察代理。它把可疑探测导入确定性、预先烘焙的影子世界以**拖慢攻击节奏并持续消耗对手的算力与 Token 预算**，再把高置信度 IoC 自动推送至 IM、SIEM 与 WAF——全程**无实时 LLM**、低配置 VPS 即可长期自维护运行，且对误入人类严格安全。

---

## 核心目标

### 1. 针对自动化侦察与 AI 代理的非对称成本压制
- **极致低成本**：在 1–2 GB 内存的入门级 VPS 上即可流畅运行（稳态约 135–270 MiB 内存），无需 GPU，请求路径中**绝不调用实时 LLM**，零持续推理账单。
- **消耗对手并拖慢攻击**：将扫描器与 AI 代理锁定在前后一致的预烘焙影子世界中，通过渐进式非阻塞摩擦（`T1` 抖动 → `T2` 逐字节一致死路 → `T3` 分块泥沼延迟 + 串联 staging API → `T4` 静默断连）不断消耗攻击者的推理回合、时间与 API 预算。

### 2. 零指纹、高拟真诱捕
- **隐蔽且可信**：`HOST_GUARD=enforce` 对未知 `Host` 仅返回裸 `ok` 以抵御虚拟主机扫描，移除 `Server` 头与 nginx/产品特征；支持操作者自有 `WORLD_DOMAIN` / `WORLD_ORGANIZATION`、内置主题（`WORLD_THEME`）、逐种子路由叶名随机化，以及基于 OpenUI 的离线 AI 诱捕页面设计工作流（`make openui-prompt`）。
- **对人类安全且自维护**：纯被动防御（每页保留可见退出链接、仅含过期合成凭据、无利用载荷与提示词注入），搭配有界 Valkey（`allkeys-lru`）、24 小时 IoC 自动过期、SQLite 证据自动裁剪与 fail-open 遥测。

### 3. 高置信度威胁情报与自动化联防
- **在侦察阶段识别 AI 攻击**：通过多信号诱饵链评分、单调递增行为者层级、基于证据的置信度分级与客户端行为归因（`agent_like` 与 `scanner_like`），把真实威胁与互联网背景噪声区分开来。
- **无人值守告警与封禁**：经由 Bearer Pull API、EDL、STIX 2.1、OCSF（`Vector` → SIEM）、HMAC 签名多渠道 IM/SOC 告警（`notify-relay`）、仅在变更时触发的下游 WAF/防火墙同步（`waf-sync` → Cloudflare、CrowdSec、`nftables`、Nginx）与主机健康看门狗（`health_watch`）完成闭环。

---

## 实战案例报告：捕获并拖垮 AI 渗透代理

对一次真实自主渗透测试智能体（**ARTeX 任务 #17**）探测 MirageGate 诱饵的 95 条边缘事件交互式复盘 —— **[查看在线交互式报告 ↗](https://920wy0u20wnch11d.github.io/MirageGate/index.zh-CN.html)**（[English Report ↗](https://920wy0u20wnch11d.github.io/MirageGate/)）。

<p align="center">
  <a href="https://920wy0u20wnch11d.github.io/MirageGate/index.zh-CN.html">
    <img src="docs/assets/report-overview-zh.png" alt="MirageGate × ARTeX 捕获复盘报告预览" width="820" />
  </a>
</p>

| 指标 | 实测结果 |
| :--- | :--- |
| **首次分层速度（`T1`）** | 第 1 条观测请求即触发 |
| **捕获升级速度（`T1 → T4`）** | 首次调试 `GET` 后仅 **6 秒** —— 第 **1 次写请求**（`POST`，8 分 / 5 个独立信号）直接跃升 `T4` |
| **捕获后遏制率** | **75 / 81 次请求静默丢弃（92.6%）** —— 零拦截页、减少约 1.3 MB 响应流量 |
| **消耗与放弃时长** | 诱饵停留 **29 分 27 秒**，智能体误判“Cloudflare 502 上游宕机”并停滞 **4 小时 00 分 59 秒**，**0 项有效发现** |

---

## 一览

| 组件 | 说明 |
| :--- | :--- |
| 实时堆栈 | `edge`（OpenResty/Lua）、`valkey`、`ioc-engine`（Go）、`vector`（+ 可选 `notify-relay` 与 `waf-sync`） |
| 入口 | `:8080` HTTP、`:8443` TLS + HTTP/2；支持 IPv4 / IPv6 |
| 管理 | 仅回环 Pull API `127.0.0.1:9090`（Bearer Token）、Prometheus `/metrics`、`make status` / `make unban` |
| 资源占用 | 参考运行总计 135.9 MiB RSS（含中继与 WAF 同步共 608 MiB 硬上限） |
| 影子世界 | 默认 4 个确定性种子（`worlds/seed_XX`，JSON Schema 校验、SHA-256 清单、OpenUI 模板） |
| 响应阶梯 | `T0` 观察 · `T1` 锁定 + 抖动 · `T2` 死路 · `T3` 泥沼 + 串联 API · `T4` 主动利用/枢转时断连 |
| 检测与输出 | 多信号评分、IP/前缀下限、置信度带、`agent_like`/`scanner_like`、EDL、STIX 2.1、OCSF、HMAC Webhook |

---

## 快速开始

环境要求：Docker Engine 24+ / Compose v2、Python 3.10+（主机工具与测试）、OpenSSL、空闲端口 `8080`/`8443`/`9090`。

```sh
make setup          # init + bake + up，打印诱捕网址与 DNS 配置步骤
make info           # 网址、试跑状态、指纹警告
```

`make setup` 会重置容器与数据卷。日常变更使用 `make init && make recreate`（保留已有强密钥与数据卷），使用 `make status` / `make unban IP=<ip>` 进行实时排查与解封，`make down` 停止服务并保留数据（`make down-v` 会删除数据卷）。

将 DNS 记录指向 DMZ 主机并验证：

```sh
curl -k https://<诱捕域名>/robots.txt     # 诱捕分支
curl -k https://<诱捕域名>/sitemap.xml    # 零诱捕路由
```

> **先以试跑模式启动。** 确认路由、真实客户端 IP 透传与允许列表无误后，再设置 `MIRAGE_DRY_RUN=false`。MirageGate 不是内联代理：请分配专用诱捕域名（或用 `base_path` 挂载正式站点子路径），让正式业务维持独立边界。

---

## 工作原理

```text
不可信流量 ──▶ edge（主机守卫、多信号评分、锁定影子世界、泥沼/断连）
                 │  Valkey 事件流（尽力、有界、fail-open）
                 ▼
               ioc-engine（SQLite、Pull API、EDL/STIX、OCSF、HMAC Webhook）
                 ├──▶ Vector        ──▶ SIEM（Splunk / Elastic / Sentinel / Chronicle / OTLP）
                 ├──▶ notify-relay  ──▶ IM 与 SOC（Telegram / Slack / Discord / Teams / PagerDuty / ...）
                 └──▶ waf-sync      ──▶ WAF 与防火墙（Cloudflare / CrowdSec / nftables / Nginx）
```

`T0` 仅观察；`T1` 需 ≥ 2 个独立信号，锁定一个世界并加入抖动；`T2` 返回逐字节一致的死路；`T3` 启用泥沼延迟并露出串联 staging API；`T4` 对主动利用或凭据尝试静默断连。信号、转移条件与响应矩阵见 [docs/ARCHITECTURE.zh-CN.md](docs/ARCHITECTURE.zh-CN.md)，策略依据见 [docs/DECISIONS.zh-CN.md](docs/DECISIONS.zh-CN.md)。

世界内容完全合成：凭据恒为过期/无效，主机名限定在你控制的区域内（默认 RFC 2606 `.internal.invalid`；可在 `.env` 或 `configs/world.json` 配置 `WORLD_DOMAIN` / `WORLD_ORGANIZATION` / `WORLD_THEME`，也可通过 `make openui-prompt` 离线用 AI 设计自定义 OpenUI 诱捕页面）。可选的 `WORLD_ROUTE_RANDOMIZATION=true` 会按种子变化 debug/deploy 叶路径同时保持评分前缀稳定，详见 [docs/ROUTE_RANDOMIZATION.zh-CN.md](docs/ROUTE_RANDOMIZATION.zh-CN.md)。

---

## 配置

- **`.env`**：绑定地址、端口、TLS 主机名、生成密钥（`make init`/`make render` 会保留已有强密钥，仅 `make rotate-secrets` 显式轮换）、`MIRAGE_DRY_RUN`、部署模式（`DEPLOY_MODE`/`BASE_PATH`/`EXIT_URL`）、主机守卫（`HOST_GUARD`/`ALLOWED_HOSTS`）、允许列表/可信代理 CIDR、IoC/会话保留期（`MIRAGE_IOC_TTL_HOURS`/`MIRAGE_SESSION_TTL_SECONDS`/`MIRAGE_EDL_MAX_ENTRIES`/`MIRAGE_IP_COOLDOWN_MINUTES`）、世界区域/品牌/主题/路由随机化（`WORLD_*`）以及可选 SIEM/中继/WAF 凭据；见 [.env.example](.env.example)。
- **`configs/miragegate.yaml`**：层级阈值、T4 策略、泥沼时长、允许列表、代理信任、Webhook 目标与 feed 上限。
- **`configs/world.json`**：离线 baker 的单次检出世界区域、品牌、主题与 `route_randomization` 覆盖配置。
- **`configs/vector.yaml`**：带磁盘缓冲的 OCSF SIEM sink 配置。
- **`configs/notify.toml`** *(可选)*：多渠道 IM/SOC 通知中继（`make notify-up`，支持 `state_transition`、`waf_sync`、`system_status` 按渠道路由；见 [configs/notify.example.toml](configs/notify.example.toml)）。
- **`configs/waf-sync.toml`** *(可选)*：隔离式按变更同步的下游 WAF/防火墙连接器（`make waf-sync-up` 或主机 systemd 定时器；见 [configs/waf-sync.example.toml](configs/waf-sync.example.toml)）。

完整部署手册（专用主机、正式路径前缀、Cloudflare/CDN 后方、反向代理、健康看门狗与故障排查）：[docs/OPERATIONS.zh-CN.md](docs/OPERATIONS.zh-CN.md)。

---

## 安全默认值

- `MIRAGE_DRY_RUN=true`：仅评分与输出遥测，不泥沼、不断连。
- `HOST_GUARD=enforce`：仅 `ALLOWED_HOSTS` 获得诱饵。其余 `Host` 收到裸 `ok`，并产生有限流的狩猎观测，诱捕层级不受影响。
- Webhook 目标默认为空；Pull API 必须携带 Bearer Token；管理 API 仅绑定回环地址（`127.0.0.1:9090`）。
- 默认允许列表仅包含 loopback/示例网段 —— 可添加授权扫描器，但**切勿**加入反向代理 IP。
- 非 root UID、只读根文件系统、`cap_drop: ALL`、`no-new-privileges`、内部隔离 Docker 网络、最小权限 Valkey ACL。
- 零服务器/平台指纹（移除 `Server` 头、无签名错误页、爬虫文件不设 Cookie、无合成泥沼标记）。

---

## 测试

```sh
make test              # Go -race/vet、Python（149 项测试）、Lua 语法+单元、Vector、OpenResty
make e2e               # 30 项容器检查（T0–T4、feed、Webhook、fail-open、指纹）
make e2e-base-path     # 18 项完整功能 base_path 模式检查
make verify-isolation  # 25 项运行时边界/ACL 检查
make benchmark         # 内存/延迟上限校验
make loadtest          # 持续并发压测
```

测试说明与参考数据：[docs/TESTING.zh-CN.md](docs/TESTING.zh-CN.md)。
⚠️ `make e2e` / `make e2e-base-path` 会重置命名数据卷（如需保留 IoC 历史请先备份）。

---

## 文档

| 文档 | 内容 |
| :--- | :--- |
| [docs/OPERATIONS.zh-CN.md](docs/OPERATIONS.zh-CN.md) | 部署、代理、`base_path`、配置、API、Webhook、`notify-relay`、`waf-sync`、`health_watch`、SIEM 与排错 |
| [docs/ARCHITECTURE.zh-CN.md](docs/ARCHITECTURE.zh-CN.md) | 拓扑、边缘流水线、层级/信号、世界、OpenUI 模板、事件与故障模式 |
| [docs/DECISIONS.zh-CN.md](docs/DECISIONS.zh-CN.md) | 策略决策与设计理由 |
| [docs/TESTING.zh-CN.md](docs/TESTING.zh-CN.md) | 测试套件、覆盖范围与参考基准/压测证据 |
| [docs/ROUTE_RANDOMIZATION.zh-CN.md](docs/ROUTE_RANDOMIZATION.zh-CN.md) | 可选的逐种子路由叶名随机化与边缘路由表（[English](docs/ROUTE_RANDOMIZATION.md) · [繁中](docs/ROUTE_RANDOMIZATION.zh-TW.md)） |
| [docs/HISTORY.zh-CN.md](docs/HISTORY.zh-CN.md) | 蓝图、构建前评审与实现复审 |
| [SECURITY.zh-CN.md](SECURITY.zh-CN.md) | 威胁模型、安全强化、指纹卫生与限制 |
| [CHANGELOG.md](CHANGELOG.md) | 版本变更记录 |
| [siem-rules/](siem-rules/README.zh-CN.md) | Sigma 规则与关联查询（[English](siem-rules/README.md) · [繁中](siem-rules/README.zh-TW.md)） |

除 `CHANGELOG.md` 外，以上文档均提供英文版（`README.md`、`docs/*.md`、`SECURITY.md`）与 [繁體中文](README.zh-TW.md) 版（`docs/*.zh-TW.md`、`SECURITY.zh-TW.md`）。

---

## 已知限制

- 爬虫允许列表基于 User-Agent，存在被伪造的可能。
- 默认 TLS 证书为自签、默认世界区域为 `.internal.invalid`（均为指纹）；生产部署请使用真实证书并配置 `TLS_HOSTNAME` / `WORLD_DOMAIN`（见 [docs/OPERATIONS.zh-CN.md](docs/OPERATIONS.zh-CN.md)）。
- 主机出口隔离（`make firewall-apply`）需要 root 权限，Docker 重启后需重新应用。
- 基于 IP 的归因可能合并 NAT 后方主机；启用自动封禁前请先校准阈值与置信度。
- 主机守卫属于隐蔽机制而非认证：DNS、证书透明日志与响应差异仍可能暴露允许列表中的主机名。
- MirageGate 是诱捕边界而非内联 WAF：仅在自身边缘于 `T4` 断连并导出情报（或通过可选 `waf-sync` 同步至上游 WAF），不代理正式业务流量。

---

## 项目署名

**澳門網絡安全暨奪旗競賽協會**（Macau Cyber Security and Capture The Flag Association）

[GitHub](https://github.com/mocsctf/) · [协会网站](https://mocscctf.com)

---

## 授权

Apache License 2.0，见 [LICENSE](LICENSE)。
