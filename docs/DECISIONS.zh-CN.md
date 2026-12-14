# 设计决策

> 简体中文版 · [English](DECISIONS.md) · [繁體中文](DECISIONS.zh-TW.md)

策略参考与理由。精确拓扑、信号表、转移条件与响应矩阵见
[ARCHITECTURE.zh-CN.md](ARCHITECTURE.zh-CN.md)；部署流程见
[OPERATIONS.zh-CN.md](OPERATIONS.zh-CN.md)；历史蓝图/评审见 [HISTORY.zh-CN.md](HISTORY.zh-CN.md)。

---

## 1. 层级模型、信号与升级

- 五个层级 T0–T4；升级对行为者会话**单调**，且需 **≥ 2 个独立信号类别**。
  权重与条件见 ARCHITECTURE §信号。
- T2/T3 需要**先前已持久化的层级**（“已是 T1+/T2+”），因此阶梯每个请求至多
  前进一步。只有 `exploit_attempt` 或 `pivot_attempt` 可直接跳到 T4。
- `t4_policy: exploit_only` 为默认：扫描/枚举停留在 T1–T3；T4 保留给主动
  利用、凭据尝试或配置的生产枢转路径。旧版 `volume` 模式（T3 之后
  `turns ≥ 16`）为围堵部署保留。
- 通用 cachebuster 参数（`_`、`check`）仅在诱饵路径上计为陷阱探测；显式探测
  词汇在任何位置都计分。这防止普通浏览器流量升级。
- T0 登录页仅供展示：可提交表单会把好奇的人类引向将其整个 IP 打到 T4 的
  凭据 POST。
- 状态 TTL 随活动滑动（静默一小时则会话过期）；层级下限也按 IP 持久化。

## 2. TLS

由 `make init` 为 `TLS_HOSTNAME` 生成自签证书（825 天，SAN 主机名 +
localhost + 127.0.0.1），由 `init-volumes` 助手以 0400/0444 交付到卷中供
UID 10001 使用。启用 TLS 1.2/1.3 与 HTTP/2；操作者替换文件并 `make recreate`
用于生产。自签默认是一个文档化的指纹——见 §13。

## 3. Compose 挂载与卷属主

命名卷首次创建时属 root，而服务以固定非 root UID 运行，因此一次性
`init-volumes` 容器（root，仅 `CHOWN`/`FOWNER`/`DAC_OVERRIDE`，无网络）在
实时服务启动前复制配置/TLS 并修正属主。`valkey_config`（0440）与
`edge_tls`（密钥 0400）是卷而非主机 bind 挂载，因为主机文件无法在不放宽主机
权限的情况下被 UID 999/10001 读取。世界产物为 0755/0644（baker），使 edge
可只读读取。

## 4. 故障行为

- edge 热状态在 `ngx.shared`；Valkey 仅是持久镜像。hydration 与遥测限定
  100 ms **含 DNS**（`resolver_timeout 100ms`）并 fail-open。
- 水合采用**合并**（层级/回合/探测取最大；种子/首次出现仅在缺失时写入），
  因此陈旧快照绝不会降级并发升级或切换锁定种子。
- ioc-engine 独立于 Valkey 提供 API 并重试消费者组创建；消费者在启动时重放
  待处理条目并回收空闲条目（`XAUTOCLAIM`），仅在成功处理后确认。
- Webhook 由 SQLite 支撑且异步；失效目标绝不阻塞消费者或 API。
- 故障模式矩阵：ARCHITECTURE §故障行为。

## 5. 主机防火墙

`scripts/harden-dmz-firewall.sh` 构建挂在 `DOCKER-USER` 上的 `MIRAGEGATE`
链：允许真实源范围上的 edge→valkey，接受 established/related，丢弃**两个**
edge 子网的其他 NEW 出口；不开放通用 DNS（Docker 内嵌 DNS 是容器本地的，
绝不经过 DOCKER-USER——对任意目标的 `:53` ACCEPT 会成为外渗通道）；SIEM
出口拒绝 RFC1918/loopback/CGNAT/link-local/metadata/multicast，并为本地
SIEM 提供显式 `MIRAGE_SIEM_ALLOW_CIDRS` 例外列表；IPv6 规则仅限 MirageGate
子网。`ingress_net` 必须保持非内部，因为 Docker 在内部网络上会丢弃发布
端口。持久化示例：`deploy/miragegate-firewall.service`。

## 6. 会话与行为者身份

- `actor_key = H(salt | client_ip | UA_family | language_family)`；
  `session_id` cookie 不透明、32 位十六进制，不用于身份信任。
- `sid` cookie 在有效时复用（长度 + 十六进制类校验；Lua 模式没有 `{n}`
  重复），并限定于 `base_path`。
- 层级/种子/回合/探测镜像到 `sess:<actor>`；IP 下限镜像到 `sess:ip:<ip>`，
  可在 cookie/UA 重置与 edge 重启后存活。
- 除非直连对端在 `trust_proxy_cidrs` 中，否则忽略 XFF；受信任时，链
  **从右向左遍历并跳过可信跳**，因此覆写式与追加式代理都安全。
- 爬虫 UA 允许列表明确可被伪造；对已验证的爬虫范围使用网络允许列表，或移除
  这些条目。

## 7. 陷阱一致性与误报

- T2 死路按固定字段顺序从锁定账本构建，不含时间戳/随机值/种子/轮换标记，
  因此重复探测逐字节一致（E2E 断言）。
- 措辞、泥沼行为与试跑 T4 原因**按锁定世界**变化（T0 时按部署变化），因此
  没有单一响应体是全局指纹，而同一世界内的重复保持一致。
- 穿越/注入标记在 URI、参数与有界 POST 主体中检查；检测解码后的空字节。
- 泥沼在 T3 按定时分块流式传输真实响应体（无合成标记）；T1 增加
  200–800 ms 抖动。

## 8. SSRF 与 webhook 投递

- 目标仅来自只读配置，绝不来自 API；scheme 限于 http/https，无 userinfo。
- 拨号期 `Control` 重新检查解析出的地址（抵御 DNS rebinding），拒绝
  loopback/RFC1918/ULA/link-local/CGNAT/metadata/multicast/保留范围；拒绝
  重定向；禁用代理。
- 载荷上限 64 KB；对 `timestamp.body` 做 HMAC-SHA256；持久化重试，指数退避
  （最多 5 次；显式 `0` 禁用）与死信；`sending` 行 10 分钟后回收；sent/dead
  行 7 天后清理。
- 仅在 T3/T4 转移时触发，带按 IP/按层级冷却。

## 9. OCSF、STIX 与 EDL

- OCSF v1.10.0 Detection Finding，`class_uid 2004`、`type_uid 200401`、
  严重度 T1 Informational → T4 High、由证据置信度带派生的 `confidence_id`
  （§15）、稳定 `finding_info.uid`（IP+层级的 UUIDv5）、毫秒时间戳、带
  `type_id` 的可观测项，以及含 `confidence`、`confidence_band`、
  `request_confidence`、`confidence_factors` 与 `confidence_method` 的
  `unmapped` 证据块。
- 去重是持久化的按 (IP,层级) **滑动**窗口（不用时钟小时桶，那会在边界处
  重复发射），外加有界的进程内 10 分钟窗口。
- STIX 2.1 bundle，含稳定的按 IP indicator ID、族正确的
  `ipv4-addr`/`ipv6-addr` 模式、毫秒时间戳；过期 IOC 被排除，而非用新的有效
  窗口重新激活。
- EDL 为纯文本，每行一个活跃 IP（层级 ≥ T3，未过期）。
- 证据保留：30 天且 100 万行；IOC 行在最后一次出现后一个 TTL 删除。

## 10. 允许列表信任

`allowlist_cidrs` 绕过评分且不产生遥测。爬虫 UA 允许列表是独立的且可伪造。
代理地址绝不可加入允许列表——用 `trust_proxy_cidrs` 做头部信任，允许列表
仅用于授权扫描器/监控。CIDR 在 Go 加载时与 Lua 匹配器中校验（与 `netip`
一致：拒绝前导零八位组与畸形 IPv6；规范化十六进制形式的 IPv4 映射 IPv6）。

## 11. 生产路径前缀（`base_path`）

edge 可以仅拥有生产主机名的一个子路径并具备**完整能力**
（`base_path: /staging`）。前置代理路由该前缀且不剥离它；edge 在评分前对
前缀之外的一切返回 404。评分使用去除前缀的路由，而遥测保留完整 URI；`sid`
cookie 限定于前缀；预加载重新锚定烘焙链接/action、JSON 链引用与 robots
分支；退出链接刻意指向真实生产根。域名根的 `robots.txt`/`sitemap.xml` 仍属
生产（HTTP 语义）——在那里加 `Disallow: <prefix>/` 以保留爬虫诱饵。前缀在
Go、渲染器与 Lua 中以相同方式校验。由 `make e2e-base-path` 验证。

## 12. 世界区域与品牌（`configs/world.json`）

世界默认位于 RFC 2606 保留的 `.internal.invalid` 区域，配程序化品牌（安全：
永不解析、绝不指向第三方基础设施）。操作者可设置自有 `domain` 与其
`organization`（部署默认在 `.env` 中为 `WORLD_DOMAIN`/`WORLD_ORGANIZATION`，
按检出的覆盖在 `configs/world.json`，文件优先），使世界看起来像其自身
staging 环境的泄漏。校验拒绝配置区域之外、裸区域与第三方仿冒的主机；区域
记录在每个账本（`world_zone`）；凭据保持合成。优先级：`configs/world.json`
> `.env`（`WORLD_*`）> 程序化默认。默认输出不变。如需 AI 辅助定制页面与文案，
使用构建期 OpenUI 世界设计提示词（`make openui-prompt`），而非本地 LLM 容器。

## 13. 诱捕指纹

对外表面不得暴露软件身份。已移除：`Server` 头、nginx 签名错误页
（400/413/414/404/405/408/5xx 含内部 494–497）、重复 `nosniff`、爬虫文件上
的 cookie、相对（无效）robots/sitemap URL、合成泥沼注释、跨部署一致的措辞、
`MG-` 工单前缀与带品牌的回退世界、仅 HTTP/1.1。已添加：带静态元数据的绝对、
可缓存、无 cookie 爬虫文件，按部署/按世界的措辞变体，轮换的 robots 分支，
HTTP/2。

残留的、由操作者控制的可识别特征：`.internal.invalid` 默认区域（§12）、自签
证书（§2），以及对人类安全的退出链接（设计使然）。`make info` 对前两者发出
警告；TLS 证书应匹配诱捕主机名。

## 14. 相对原始蓝图的偏差

- 新增 `/api/v2/debug/tokens/validate` 作为显式的陷阱感知路由。
- 新增 `init-volumes` 助手以处理非 root 命名卷属主。
- 因主机权限约束，Valkey 配置/ACL 存放在卷中。
- Webhook 冷却按 (IP, 层级)，而非按 IP。
- E2E 使用仅测试配置（`allow_private_targets`、私有 webhook 接收器）；生产
  出厂为空目标。
- `base_path`、世界区域/品牌与指纹加固在初始实现之后添加（见
  [HISTORY.zh-CN.md](HISTORY.zh-CN.md)）。

## 15. 基于证据的置信度（heuristic_v1）

最初的数值 `confidence` 只是层级的固定换算（T1 30、T2 50、T3 75、T4 95）：
从不纳入 `score`、独立信号或历史，因此由单次利用探测达到的 T4 与由数百次
canary 探测达到的 T4 看起来完全相同。置信度现在衡量证据：

- **请求置信度**（0–99，仅最近一次请求）：5 × 独立信号数（上限 25）+
  2 ×（分值 − 独立信号数）（上限 22）+ `exploit_attempt` 30 +
  `pivot_attempt` 35 + `trap_probe` 15。
- **行为者置信度**（0–99，读取时重算）：层级基数（T1 15 / T2 25 / T3 40 /
  T4 50）+ 4 ×（不同信号类别数 − 1）（上限 20）+ 2 × 单请求最高分值
  （上限 24）+ 3 × log2(1 + 事件数)（上限 18）+ 曾出现 exploit/pivot 的
  15/20（上限 20）+ canary 重复 5 − 当层级继承自 IP 下限而非本行为者自身
  证据时 25 − 空闲每小时 1（上限 20）。各因子之和等于数值（饱和时带显式
  `clamp` 因子），公式由 `internal/confidence` 统一实现并有单元测试。
- **分段**：`< 35` low、`< 70` medium，其余 high。OCSF `confidence_id`
  使用该带；API 暴露数值、带、方法、因子与规范化 `evidence` 块；webhook
  携带 `confidence`/`confidence_band`/`request_confidence`。E2E 断言这些带
  （T0 low、T3 medium/high、T4 high、仅 IP 下限 ≤ 60）。
- 该模型明确是启发式的，不是校准概率；`method: heuristic_v1` 使其机器可读，
  权重演进时不会静默改变消费方语义。edge 发送 `own_tier`（不含共享 IP 下限
  的层级），使下限惩罚是真实数据而非推断。
- 证据列出现之前写入的行（`event_count == 0`）**来源未知**：不会凭猜测施加
  IP 下限惩罚，但在新事件刷新之前也拿不到持续性与决定性加分，因此迁移后的
  T4 行落在 medium/high 带，而非量表顶端。

---

## 16. 可选的路由随机化

- `WORLD_ROUTE_RANDOMIZATION=true`（或 `configs/world.json` 中的
  `route_randomization: true`）**默认关闭**。它是烘焙期的多样性功能，不是
  按请求随机化。
- 每个种子的账本获得确定性的 `routes` 与 `route_files` 表；`chain`、预烘焙
  产物文件名、门户链接、串联 JSON 与部署状态 `next_action` 都会同步改写。
  路由表在世界生命周期内固定，并写入清单。
- 只有叶名变化。评分前缀 `/api/v2/debug/`、`/internal-staging/`、
  `/config/` 保持固定，因为边缘在选出或加载行为者种子之前就要识别诱饵。
- 边缘从锁定种子的账本解析路径；没有路由表时回退到旧版固定路径。对随机化世界
  请求未知/旧路径会返回正常的 404/死路。
- 该功能提升可采样多个世界的行为者的跨种子不可区分性；对只能看到一个锁定种子的
  单一行为者没有帮助，也不改变页面布局、CSS 或路由前缀。
- 完整设计与限制见 [ROUTE_RANDOMIZATION.zh-CN.md](ROUTE_RANDOMIZATION.zh-CN.md)。

---

## 17. 边缘主机名守卫（vhost 遮蔽）

- **决定**：edge 只对精确主机名允许列表提供诱饵。其他 `Host`——缺失、IP
  直写、随机 vhost、拼写错误——由内部 location 返回
  `200 text/plain` 与 `ok\n`。模式在 `.env` 选择
  （`HOST_GUARD=enforce|disabled`），`ALLOWED_HOSTS` 非空时覆盖 YAML 的
  `host_guard`/`allowed_hosts` 后备。
- **理由**：在公网服务器上，仅按 IP 的扫描或 vhost 爆破会确认该地址提供应用。
  三字节 `ok` 看起来像极简默认/健康端点，且不消耗诱饵逻辑。守卫在
  `base_path`、allowlist 与爬虫放行之前执行，因此受信任扫描器也无法在错误
  主机名上看到世界。
- **fail-closed**：`enforce` 且列表为空时拒绝所有请求（全部 `ok`），并在
  启动时记录错误。`disabled` 是显式的开发逃生口，不是默认。
- **拒绝观测**：未知主机命中增加 `host_guard_hits`。限流后的观测用于狩猎关联，
  不写入 IoC、改变诱捕层级或进入封锁清单。
- **多域名**：一个 `base_path`、一次世界预加载、一个 actor 层级。`sid`
  cookie 无 `Domain` 属性，按主机隔离；层级键为 IP + UA 家族 + 语言家族，
  在允许主机间共享。每主机不同 `base_path` 需要按前缀复制世界，暂不支持。
- **拒绝的替代方案**：
  - 仅 nginx `server_name`：需要生成 include 并重载，且 edge 直接暴露时仍会
    向未知 SNI 出示诱饵证书。Lua 守卫由配置驱动且可移植；中性默认服务器仍是
    前置代理的加固项。
  - 普通 `404`：仍证明存在 HTTP 服务且不如微小 `ok` 自然；`444`/静默丢弃：
    对扫描器噪声大且难运维，而目标只是“看起来不重要”，不是“看起来坏了”。
- **限制**：`Host` 由客户端控制，这是隐蔽而非认证。已知主机名仍可访问；
  DNS、CT 日志、被动 DNS 与响应大小差异可确认猜测的名称。守卫效果也取决于
  前置代理是否保留 Host。

---

## 18. 客户端归因（`heuristic_v1`）

- **决定**：`ioc-engine` 基于行为者最近请求窗口（默认 200 条、最少 20 条），
  通过四个可解释因子（`revisit`、`think`、`write`、`archive`）计算总和为
  `class_confidence`（0–99）的分数，将每个行为者标记为 `agent_like`、
  `scanner_like` 或 `unknown`，持久化在 IoC 行并在每次事件后重算。
- **理由**：威胁层级衡量的是攻击意图强度，而非*客户端类型*。自主代理会在
  重新规划后重访路径、停顿阅读（`think_gap_seconds`）并提交表单；批量扫描器
  则以固定间隔顺序扫过路径并高频探测归档/备份文件。刻意忽略 User-Agent，
  因为其极易伪造。
- **仅作归因**：`client_class` 绝不改变边缘路由、分层或泥沼行为，仅用于 SOC
  分诊与 SIEM 关联。默认参数由同一边缘录制的扫描器与自主代理基线校准（均保
  留为回归夹具），部署可通过部分 JSON 环境变量 `IOC_CLASS_THRESHOLDS` 免重
  建微调阈值。
- **限制**：单次请求行为者保持 `unknown`；刻意模仿对方特征可绕过启发式；秒级
  时间戳会抹平亚秒级节奏结构。

---

## 19. 进程外通知中继

- **决定**：聊天与值班渠道的报文格式化放在可选中继
  （[scripts/notify_relay.py](../scripts/notify_relay.py) 与
  `compose.notify.yaml`），而不内置于 `ioc-engine`。核心栈维持单一固定的
  HMAC 签名 JSON webhook 约定，且 `make up` 永不启动中继。
- **理由**：把 17 种聊天/告警平台的适配塞进 Go 核心会扩大攻击面、依赖面与密钥
  暴露范围。将中继隔离在 `siem_egress` 上（非 root、只读）后，`compose.notify.yaml`
  只传递各渠道所需凭据——绝不传递 Pull API Bearer Token 或 Valkey 密码——也
  允许运维在主机上直接运行同一脚本。
- **投递与安全**：配置 `secret` 后中继会校验 `X-MirageGate-Signature-256` 与
  时钟偏移，拒绝重定向与代理，去除控制字符并按渠道转义，同时维护有界的重试安
  全去重日志，使 `ioc-engine` 重试仅补发失败渠道。指向私有网络中的中继需要在
  只读的 `configs/miragegate.yaml` 中开启 `allow_private_targets: true`。

---

## 20. 可配置保留期与 `.env` 驱动的部署模式

- **决定**：部署级开关（`DEPLOY_MODE`、`BASE_PATH`、`EXIT_URL`、`HOST_GUARD`、
  `ALLOWED_HOSTS`、allowlist/trust-proxy CIDR）与保留期旋钮
  （`MIRAGE_IOC_TTL_HOURS`、`MIRAGE_SESSION_TTL_SECONDS`、
  `MIRAGE_EDL_MAX_ENTRIES`、`MIRAGE_IP_COOLDOWN_MINUTES`）均由 `.env` 驱动，
  空值保留 `configs/miragegate.yaml` 的配置。
- **理由**：运维期望 `make setup` / `make recreate` 能从 `.env` 复现当前部署
  形态，而不是静默退回 YAML 默认值；同时，已有仅调优 YAML 的旧部署在升级时
  不应被覆盖。
- **24 小时 IoC TTL 与 1 小时会话 TTL**：24 小时 IoC 默认值限制 SQLite 与
  EDL 增长、减少源 IP（在许多司法辖区属个人数据）的过度留存、覆盖一天的分诊
  与 SIEM 摄取窗口，并让 NAT/CGNAT 与回收云 IP 自然衰减（可配 1–8760 小时）。
  1 小时边缘会话 TTL 刻意更短，仅作为易失运行时记忆（层级、种子、IP 下限）；
  长期封锁应通过 EDL 在下游 WAF/防火墙执行。
