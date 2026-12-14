# MirageGate 安全

> 简体中文版 · [English](SECURITY.md) · [繁體中文](SECURITY.zh-TW.md)

MirageGate 是一个**敌对 DMZ 诱捕边界**。把主机、Docker socket 与每个生成的
世界都视为不可信。它绝不与生产流量内联部署，生产资产必须留在独立的网络/身份
边界之后。

---

## 1. 威胁模型

| 对手 | 能力 | 缓解 |
| :--- | :--- | :--- |
| 自主侦察/利用代理 | 高并发 HTTP、会话/IP 轮换、工具感知探测、LLM 推理 | 多信号评分、确定性锁定世界、泥沼预算消耗、IP 层级下限、T4 丢弃 |
| 人类好奇 / 爬虫 | 偶发访问诱饵 | T0 仅观察、人类退出链接、爬虫 UA 允许列表、扫描器 CIDR 允许列表 |
| 已进入 edge 容器的攻击者 | 任意请求字段、头部、URI、cookie | 请求路径中无 shell、只读根文件系统、非 root UID、无能力、已清洗遥测 |
| 已进入 DMZ 主机的攻击者 | 主机完全失陷 | 主机密钥机密性明确不在范围内；分段与防火墙仍限制生产可达性 |
| 恶意 SIEM/下游 AI | 展示已记录字段 | HTML 元字符转义、控制/ANSI 清除、CRLF 清除、有界长度 |
| 经 webhook 配置的 SSRF | 试图访问元数据/私有服务 | 只读目标文件、scheme 允许列表、拨号期 IP 检查、禁重定向、禁代理 |

### 范围之外 / 假设

- 主机内核、Docker 守护进程与 SIEM 接收方受信任。
- 除非操作者自行安装证书，TLS 终结使用自签诱捕证书。
- IP 级归属是近似的；NAT 与共享出口可能合并行为者。实现使用 IP 层级下限
  抵抗简单重置，代价是可能对 NAT 对端过度升级。

---

## 2. 不可协商的安全不变量

1. **绝不指向真实基础设施。** 诱捕主机留在操作者控制的区域内：默认是保留的
   `.internal.invalid` 区域，或经 `.env` 的 `WORLD_DOMAIN`（或
   `configs/world.json`）指定的自有域名。第三方域名在烘焙时被拒绝，每个合成
   凭据都显式无效。
2. **绝不仅凭单一弱信号升级。** T1 需要 ≥ 2 个独立信号且至少一个强信号
   （canary/cadence/trap probe）。
3. **绝不改变 T2 账本。** T2 响应体按固定字段顺序从锁定账本构建；重复探测
   逐字节一致，且不含种子或轮换标记。
4. **绝不让重置逃逸。** 层级与种子以加盐行为者哈希为键，外加持久化在 Valkey
   的 IP 下限；新 cookie 或 UA 族不会重置它们。
5. **无实时 LLM。** 请求路径绝不调用模型。
6. **对人类安全的输出。** 所有 HTML 诱捕页都含正常 DOM 退出链接；无纯图片
   陷阱；`sitemap.xml` 不含诱捕路由。
7. **仅被动防御。** 不提供利用载荷、主动反制、凭据窃取或提示注入指令。

---

## 3. 容器加固

每个实时服务：

- 固定非 root UID：edge 10001、valkey 999、ioc-engine 65532、vector 65532；
- `read_only: true`，仅挂载狭窄的 `noexec,nosuid,nodev` tmpfs；
- `cap_drop: [ALL]` 与 `no-new-privileges:true`；
- 显式 `mem_limit` 与 `pids_limit`；
- JSON 日志轮换（10 MB × 3）；
- 无主机 PID/网络/用户命名空间，不挂载 Docker socket；
- 发布端口仅限 edge 8080/8443 与 loopback 绑定的 API 9090。

短命的 `init-volumes` 助手以 root 运行，仅具备 `CHOWN`/`FOWNER`/`DAC_OVERRIDE`、
无网络、只读根文件系统，随后退出。它存在的原因是命名卷首次创建时属 root，
而实时 UID 固定；它绝不执行应用代码。

网络分段：edge ↔ valkey 在内部 `edge_net`；valkey ↔ ioc-engine 在内部
`ioc_net`；ioc-engine ↔ vector 在 `siem_egress`。edge 无到 Pull API 或 SIEM
网络的路由。运行时套件按名称与按 IP 验证这一点。

可选的 `notify-relay` overlay（`compose.notify.yaml`，仅通过 `make notify-up`
启动）遵循相同的容器加固基线：UID 65532、只读根文件系统、`cap_drop: [ALL]`、
`no-new-privileges`、64 MiB 内存 / 32 pids 上限，且仅接入 `siem_egress`。
Compose 仅从 `.env` 逐项传递渠道凭据，绝不传入 Pull API Bearer Token 或
Valkey 密码。

---

## 4. 密钥与 TLS

- `make init` / `make render` 仅初始化缺失或占位的 48 位十六进制密钥并原子改写
  `.env`、`configs/valkey.acl`、`configs/edge-config.json` 与
  `certs/tls.{crt,key}`，**不会轮换已有强密钥**。需要显式轮换 Valkey、API 与
  HMAC 密钥时请运行 `make rotate-secrets`（`./scripts/init-secrets.sh --rotate`；
  会话盐默认保留，除非附加 `--rotate-salt` 或删除 `MIRAGE_SESSION_SALT` 行）。
- `.env` 与 `configs/valkey.acl` 在主机上为 0600。
- ACL 与 TLS 密钥由 `init-volumes` 复制进命名卷，属主/模式分别为
  999:999 0440 与 10001:10001 0400。主机密钥无需对容器 UID 可读。
- 若 `IOC_API_BEARER_TOKEN`、`WEBHOOK_HMAC_SECRET` 或 `IOC_VALKEY_PASS`
  缺失/过短/占位符，ioc-engine 拒绝启动。
- 轮换密钥：运行 `make init` 然后 `make recreate`（保留数据卷）。对实时堆栈
  运行 `make init` 会使客户端失效直到 recreate。
- 8443 证书是自签且明确为诱捕用途。生产时替换它并保持私钥 0600。

---

## 5. Valkey 最小权限

- 默认用户禁用；每个客户端都需认证。
- `edge_user`：仅 `sess:*` / `ioc:events` 键，`get/set/incr/expire/xadd`。
- `ioc_user`：`ioc:events` 消费者组命令（含用于待处理条目恢复的
  `xautoclaim`/`xclaim`/`xpending`），以及仅用于已认证运维解封
  （`DELETE /api/v1/iocs/{ip}`）的 `~sess:* +del`（无读写/配置权限）。
- `health_user`：`PING` 加只读 `INFO`，用于驱逐/内存监控。
- `FLUSHALL`、`FLUSHDB`、`DEBUG`、`MODULE`、`EVAL`、`SCRIPT`、`CONFIG`、
  `SHUTDOWN`、`SLAVEOF`/`REPLICAOF` 均被重命名移除；ACL 文件不支持注释，
  因此模板在渲染时被过滤。
- Valkey 不发布任何主机端口。内存上限 64 MB，`allkeys-lru` 与 AOF
  `everysec`。

隔离套件证明 `edge_user` 无法 `FLUSHALL` 或 `CONFIG`，且未认证访问被拒绝。

---

## 6. SSRF 与 webhook 安全

目标仅从 `/etc/miragegate/config.yaml` 读取（绝不来自 API）。加载时：

- scheme 必须为 `http`/`https`；
- URL 中无 userinfo；
- 除非命中 `allowed_private_hosts`（针对受信任本地中继的限定 `host[:port]`
  例外）或全局 `allow_private_targets`（测试逃生口），否则拒绝字面量私有/
  loopback/link-local/元数据地址。

拨号期，自定义 `net.Dialer` 的 `Control` 钩子重新解析地址并拒绝 loopback、
RFC1918/ULA、link-local、CGNAT、元数据、多播、未指定、文档与保留范围。这
挫败 DNS rebinding。HTTP 重定向被拒绝；代理被禁用；响应体以 64 KB 上限排空；
载荷上限 64 KB。

请求以 `sha256=<hex HMAC-SHA256(timestamp + "." + body)>` 与 Unix 时间戳头部
签名。接收方应拒绝陈旧时间戳。

投递持久化在 SQLite：按 IP+层级冷却、指数退避、最多 5 次重试、死信状态。
失效接收方绝不阻塞请求路径或 API。

E2E 套件使用 `allow_private_targets: true` 的仅测试配置与本地 mock 接收器。
生产配置出厂为空目标。对接本地通知中继（`http://notify-relay:9099/hook` 或
`http://172.30.40.1:9099/hook`）时，请优先使用 `allowed_private_hosts`
（`MIRAGE_WEBHOOK_ALLOWED_PRIVATE_HOSTS=notify-relay:9099`）而非全局
`allow_private_targets: true`，使其他目标继续受拨号期 SSRF 防护。在
`configs/notify.toml` 中设置 `secret = "env:WEBHOOK_HMAC_SECRET"` 校验签名；
中继自身亦执行出站加固（禁用代理、拒绝重定向、去除控制字符与按渠道转义）。

---

## 7. 遥测清洗

不可信字段（IP、URI、User-Agent、头部、参数、会话 ID）会：

- 长度受限（IP 64、URI 512、UA 256、参数 512、会话 64）；
- 清除 ANSI/OSC 转义、C0 控制字符、DEL、零宽与双向字符；
- 清除 HTML 元字符 / 存储或展示前转义；
- 规范化（折叠空白、UTF-8 边界截断）；
- 用 `netip.ParseAddr`（Go）与严格解析器（Lua）校验 IP；
- 按 T0–T4 校验层级；
- 在 XADD/SQLite/OCSF/webhook 之前 JSON 编码。

这防止日志注入、SIEM 仪表板中的存储型 XSS、CRLF 头部/日志伪造，以及下游
AI SOC 流水线中朴素的间接提示注入载荷。它不是在你的 SOC 中把日志数据当作
数据处理这一原则的替代品。

---

## 8. 允许列表与信任边界

- `allowlist_cidrs`（文件）与 `MIRAGE_ALLOWLIST_CIDRS`（环境）取并集。
  被允许的客户端完全绕过评分且不产生遥测。
- 在 `base_path`（生产路径前缀）模式下，edge 仅拥有该前缀：其他路径获得
  普通的不计分 404，`sid` cookie 限定于 `Path=<prefix>`，绝不与生产 cookie
  冲突。遥测保留完整请求 URI 以与生产日志关联。
- `trust_proxy_cidrs` 默认为空；除非直连对端在此列表中，否则忽略
  `X-Forwarded-For`。受信任时，链从右向左遍历并跳过可信跳；最右侧的不可信
  条目是客户端，这对覆写式与追加式代理都安全。不要在无前置可信代理的情况下
  对直接发布端口启用它。
- `crawler_allowlist` 中的已知爬虫 User-Agent 在非探测路径上绕过评分，以
  避免泥沼拖慢合法爬虫。**这可被伪造。** 若攻击者规避占主导，移除这些条目；
  对已验证的爬虫 IP 改用网络级允许列表。

---

## 9. 主机 DMZ 加固

在专用 DMZ VM/VLAN 上运行。堆栈启动后应用出口锁：

```sh
sudo ./scripts/harden-dmz-firewall.sh apply
sudo ./scripts/harden-dmz-firewall.sh check
```

挂在 `DOCKER-USER` 上的 `MIRAGEGATE` 链：

- 以真实 edge_net 源范围允许 edge → valkey，并从**两个** edge 源范围
  （ingress 与 edge_net）丢弃其他 `NEW` 出口，使绑定内部接口地址无法绕过锁；
- 不开放通用 DNS：Docker 内嵌 DNS 是容器本地的，绝不经过 DOCKER-USER
  （对任意目标的 `:53` ACCEPT 会成为外渗通道）；
- 拒绝 SIEM 出口到 RFC1918、loopback、CGNAT、link-local（元数据）与多播，
  并为本地 SIEM 提供显式 `MIRAGE_SIEM_ALLOW_CIDRS` 例外列表；
- 仅对实际的 MirageGate IPv6 子网安装 IPv6 规则，并限定到这些源；
- Docker 守护进程重启后重新应用（见 `deploy/miragegate-firewall.service`）。

`ingress_net` 必须保持非内部（Docker 在内部网络上会丢弃发布端口），因此在任何
面向互联网的主机上都要应用出口锁。

另外：

- 不要在 DMZ 主机上共置生产服务；
- 把 `EDGE_BIND_IP` 限定到 DMZ 接口，而非 `0.0.0.0`；
- 保持 `MGMT_BIND_IP=127.0.0.1` 或使用专用管理 VLAN；
- 监控 `ocsf_logs` 卷与 SIEM sink 健康；
- 定期轮换密钥，并在任何疑似主机失陷后立即轮换。

---

## 10. 指纹卫生

诱捕不得通过协议细节自我识别：

- 无 `Server` 头、无 nginx 签名错误页、单一安全头部；
- robots/sitemap 为绝对 URL、可缓存、无 cookie；
- 对外响应体中无产品/品牌/平台标记（默认区域除外）；
- 响应形态与措辞按部署与按锁定世界变化；
- TLS 上启用 HTTP/2。

剩余的可识别特征是有意为之或由操作者控制：默认 `.internal.invalid` 区域
（配置 `configs/world.json` 或 `WORLD_DOMAIN`）、自签证书（安装匹配的证书），
以及对人类安全的退出链接。`make info` 对前两者发出警告。

## 11. 已知限制

- **主机名守卫是隐蔽而非认证。** 它让仅按 IP 的扫描与随机 vhost 枚举只看到
  裸 `ok`，但 `Host` 由客户端控制：知道列表内主机名的攻击者仍可访问诱饵。
  DNS、证书透明日志、被动 DNS 以及响应差异（3 字节 `ok` 对比诱饵 HTML）都能
  确认猜测的主机名。若这很重要，请使用高熵名称、显式 DNS 记录，并为未知 SNI
  准备中性证书。
- **守卫依赖前置代理。** 如果 WAF 或 nginx 把 `Host` 改写成固定源站名，edge
  要么拒绝所有请求，要么接受所有请求。必须在整条链路上保留原始主机名。
- 默认使用自签诱捕 TLS。
- 可选的路由随机化只改变路由叶名；页面布局、CSS 与评分前缀在不同种子间仍相同。
- 基于 UA 的爬虫允许列表可被伪造。
- IP 下限可能合并 NAT 对端，对共享出口过度升级。
- 主机防火墙规则需要 root，且不会被 Compose 自动应用。
- Vector 内存限制很紧；高流量 sink 需调整。
- MirageGate 不是内联 WAF，本身不阻断生产路径攻击；请与生产 WAF/认证控制
  及提供的交叉 Sigma 规则一起使用。

---

## 12. 漏洞报告

请勿为漏洞提交公开 issue。向维护者发送私密报告，附复现步骤、受影响版本/
提交与影响。在披露前留出修复时间。本项目遵循 Apache-2.0 授权且不提供任何
担保。