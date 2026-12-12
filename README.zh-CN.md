# MirageGate

**面向自主 AI 侦察代理的自适应 HTTP/API 诱捕边界**

MirageGate 是一套 Apache-2.0 授权、可自行托管的**诱捕边界**：把可疑侦察流量导向确定性、预先烘焙的影子世界，消耗攻击代理的推理回合与 API 预算，并把清洗后的 IoC 通过 EDL、STIX 2.1、OCSF 与 HMAC Webhook 导出到现有 SIEM。

请求路径中没有实时 LLM；诱捕世界在气隙容器中离线产生，实时堆栈只用 CPU，不会被模型拖慢。

- **对人类安全的被动防御** —— 可见退出链接、无利用载荷、无提示注入内容、不反击。
- **确定性经济学** —— 世界离线烘焙；实时堆栈不调用模型，也不修改锁定世界。
- **诚实的默认值** —— 试跑开启、Webhook 目标为空、最小 loopback/示例允许列表、管理 API 仅回环。

[English](README.md) | [繁體中文](README.zh-TW.md) | **简体中文**

## 一览

| | |
| :--- | :--- |
| 实时容器 | edge（OpenResty/Lua）、Valkey、ioc-engine（Go）、Vector（+ 可选 `notify-relay`） |
| 入口 | `:8080` HTTP、`:8443` TLS + HTTP/2；IPv4/IPv6 |
| 管理 | Pull API 绑定 `127.0.0.1:9090`（Bearer Token） |
| 资源 | 参考运行四个容器共 135.9 MiB RSS |
| 世界 | 默认 4 个（`worlds/seed_XX`，schema 验证 + SHA-256 清单） |
| 层级 | T1 抖动、T2 逐字节一致的死路、T3 泥沼 + 串联 staging API、T4 对主动利用/枢转断连 |
| 检测 | 多信号评分、稳定行为者身份、IP 层级下限、层级单调、基于证据的置信度、客户端归因 |

## 快速开始

需要 Docker Engine 24+ / Compose v2、Python 3.10+（主机端测试）、OpenSSL，以及空闲的 8080/8443/9090。

```sh
make setup          # init + bake + up，打印诱捕网址与 DNS 步骤
make info           # 网址、试跑状态、指纹警告
```

`make setup` 会重置容器与数据卷。日常变更使用 `make init && make recreate`（保留数据卷）；`make down` 保留数据，`make down-v` 才会删除。

然后把 DNS 记录指向 DMZ 主机并验证：

```sh
curl -k https://<诱捕域名>/robots.txt
curl -k https://<诱捕域名>/sitemap.xml
```

**先以试跑模式运行**：确认路由、真实客户端 IP 与允许列表后，再设置 `MIRAGE_DRY_RUN=false`。MirageGate 不是内联代理：请给它专用诱捕域名，或用 `base_path` 挂在正式路径下，并让正式系统维持独立边界。

## 工作原理

```
不可信流量 -> edge（评分、锁定世界、泥沼/中断）
              |  Valkey 事件流（尽力、有界、fail-open）
              v
              ioc-engine（SQLite、Pull API、EDL/STIX、Webhook、OCSF）
              v
              Vector（验证后的 OCSF 送往 SIEM）
```

T0 只观察；T1 需 ≥ 2 个独立信号，锁定一个世界并加入抖动；T2 返回逐字节一致的死路；T3 泥沼延迟并露出串联 staging API；T4 对主动利用/凭据尝试静默断连。信号、转移条件与响应矩阵见 [docs/ARCHITECTURE.zh-CN.md](docs/ARCHITECTURE.zh-CN.md)，策略理由见 [docs/DECISIONS.zh-CN.md](docs/DECISIONS.zh-CN.md)。

世界内容完全合成：凭据无效，主机名限制在**你控制的区域**内（默认 RFC 2606 的 `.mirage.invalid`；可在 `.env` 设置 `WORLD_DOMAIN`/`WORLD_ORGANIZATION`，或在 `configs/world.json` 覆盖以提升真实感）。

可选的 `WORLD_ROUTE_RANDOMIZATION=true` 会按种子改变 debug/deploy 路径的叶名，
同时保持评分前缀稳定；边缘通过锁定种子的路由表解析路径并支持旧版回退。见
[docs/ROUTE_RANDOMIZATION.zh-CN.md](docs/ROUTE_RANDOMIZATION.zh-CN.md)。

## 配置

- `.env`：绑定地址、端口、TLS 主机名、生成的密钥、试跑开关、部署模式（`DEPLOY_MODE`/`BASE_PATH`/`EXIT_URL`）、主机名守卫（`HOST_GUARD`/`ALLOWED_HOSTS`）、允许列表/可信代理 CIDR、IoC/会话保留期（`MIRAGE_IOC_TTL_HOURS`/`MIRAGE_SESSION_TTL_SECONDS`/`MIRAGE_EDL_MAX_ENTRIES`/`MIRAGE_IP_COOLDOWN_MINUTES`）、烘焙世界区域与品牌（`WORLD_DOMAIN`/`WORLD_ORGANIZATION`）以及可选的逐种子路由随机化 `WORLD_ROUTE_RANDOMIZATION`（由 `make init` 产生，见 [.env.example](.env.example)）。
- `configs/miragegate.yaml`：层级阈值、T4 策略、泥沼时间、允许列表、代理信任、Webhook 目标、feed 上限。
- `configs/world.json`：离线 baker 的单次检出世界区域/品牌覆盖与可选 `route_randomization`。
- `configs/vector.yaml`：SIEM sink（每个目标一个磁盘缓冲 sink）。
- `configs/notify.toml`（可选）：多渠道聊天/值班通知中继（`scripts/notify_relay.py` 或 `compose.notify.yaml` 配合 `make notify-up`；见 [configs/notify.example.toml](configs/notify.example.toml)）。

完整参考、部署模式（专用主机、正式路径前缀、WAF/CDN 之后）、反向代理、世界真实感与故障排除见 [docs/OPERATIONS.zh-CN.md](docs/OPERATIONS.zh-CN.md)。

## 安全默认值

- `MIRAGE_DRY_RUN=true`：只评分与输出遥测，不泥沼、不中断。
- `HOST_GUARD=enforce`：只有 `ALLOWED_HOSTS` 能获得诱饵；其他 `Host` 只得到裸 `ok`（无 cookie、世界、评分或遥测）。
- Webhook 目标为空；API 需要 Token；管理 API 仅 loopback。
- 允许列表默认仅含 loopback/示例范围；添加授权扫描器，但**不要**加入代理地址。
- 非 root UID、只读根文件系统、`cap_drop: ALL`、no-new-privileges、内部分段网络。
- 无服务器指纹（移除 `Server` 头、无 nginx 签名错误页、爬虫文件不设 Cookie、无合成泥沼标记）。

## 测试

```sh
make test              # Go -race/vet、Python、Lua 语法+单元、Vector、OpenResty
make e2e               # 30 项容器检查（T0–T4、feed、Webhook、fail-open、指纹）
make e2e-base-path     # 18 项正式路径前缀 + 主机名守卫检查
make verify-isolation  # 25 项运行时边界/ACL 检查
make benchmark         # 内存/延迟上限
make loadtest          # 持续并发
```

细节与参考数据见 [docs/TESTING.zh-CN.md](docs/TESTING.zh-CN.md)。
⚠️ `make e2e`/`make e2e-base-path` 会重置数据卷，需要保留 IoC 历史请先备份。

## 文档

| 文档 | 内容 |
| :--- | :--- |
| [docs/OPERATIONS.zh-CN.md](docs/OPERATIONS.zh-CN.md) | 部署、代理、base_path、配置、API、Webhook、SIEM、运维、排错 |
| [docs/ARCHITECTURE.zh-CN.md](docs/ARCHITECTURE.zh-CN.md) | 拓扑、边缘流水线、层级/信号、世界、事件、故障行为 |
| [docs/DECISIONS.zh-CN.md](docs/DECISIONS.zh-CN.md) | 设计决策与理由 |
| [docs/TESTING.zh-CN.md](docs/TESTING.zh-CN.md) | 测试套件、覆盖内容、参考证据 |
| [docs/ROUTE_RANDOMIZATION.zh-CN.md](docs/ROUTE_RANDOMIZATION.zh-CN.md) | 可选的逐种子路由随机化与边缘路由表（[English](docs/ROUTE_RANDOMIZATION.md) · [繁中](docs/ROUTE_RANDOMIZATION.zh-TW.md)） |
| [docs/HISTORY.zh-CN.md](docs/HISTORY.zh-CN.md) | 蓝图、构建前评审、实现复审 |
| [SECURITY.zh-CN.md](SECURITY.zh-CN.md) | 威胁模型、强化、指纹卫生、限制 |
| [CHANGELOG.md](CHANGELOG.md) | 版本变更 |
| [siem-rules/](siem-rules/README.zh-CN.md) | Sigma 规则与关联查询 |

除 `CHANGELOG.md` 外，每篇指南都有英文版（`docs/*.md`、`SECURITY.md`）与 [繁體中文](README.zh-TW.md)
版（`docs/*.zh-TW.md`）。

## 已知限制

- 爬虫允许列表基于 User-Agent，可被伪造。
- 默认 TLS 证书为自签、默认世界区域为 `.mirage.invalid`，两者都是指纹；请设置 `TLS_HOSTNAME` 与 `WORLD_DOMAIN`（或 `configs/world.json`，见 [docs/OPERATIONS.zh-CN.md](docs/OPERATIONS.zh-CN.md)）。
- 主机出口隔离需要 root，Docker 重启后需重新套用。
- IP 归属可能合并 NAT 对端；自动封锁前请先评估。
- 主机名守卫是隐蔽而非认证：已知的主机名仍可被发送；DNS、证书透明日志与响应差异仍可能暴露列表中的名称。
- 它不是 WAF：只在自己的边缘于 T4 中断并导出 feed，不会修改正式防御。

## 授权

Apache License 2.0，见 [LICENSE](LICENSE)。