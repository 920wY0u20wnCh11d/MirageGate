# 历史与存档

> 简体中文版 · [English](HISTORY.md) · [繁體中文](HISTORY.zh-TW.md)

MirageGate 由一份书面蓝图构建，在编码前经过评审，随后又被审计。这些文档
原样保存在此处以便审计；它们是**历史文档**，不是当前文档。

| 文档 | 内容 |
| :--- | :--- |
| [archive/design-blueprint.md](archive/design-blueprint.md) | 原始设计与主构建提示（v2）。已被 [ARCHITECTURE.zh-CN.md](ARCHITECTURE.zh-CN.md) 取代。 |
| [archive/pre-build-critique.md](archive/pre-build-critique.md) | 识别阻塞性缺口的实现前评审。每一项都已处理；见 [DECISIONS.zh-CN.md](DECISIONS.zh-CN.md)。 |
| [archive/review-2026-12-07.md](archive/review-2026-12-07.md) | 实现后代码复审：复现的缺陷、修复与验证。所有发现均已修复；见 CHANGELOG。 |

## 时间线

1. **蓝图** —— 设计与多容器规格（`design-blueprint.md`）。
2. **评审** —— 识别实现阻塞项与安全缺口（`pre-build-critique.md`），在首次
   实现中解决。
3. **v1.0.0** —— 四容器堆栈、baker、IoC 引擎、E2E/隔离套件。
4. **2026-12-07 复审** —— 修复四个复现缺陷（cookie 校验器、水合竞态、配置
   漂移、无界 fail-open）以及生命周期/feed/运维缺口。
5. **2026-12-07 增补** —— 完整能力生产路径前缀（`base_path`）、操作者自有
   世界区域/品牌、诱捕指纹审计、Lua 单元测试、负载测试、文档整合。
6. **2026-12-08 增补** —— 基于证据的置信度（`heuristic_v1`）、可选的逐种子
   路由叶名随机化及边缘路由表，以及由录制基线校准的可解释客户端归因
   （`agent_like` / `scanner_like` / `unknown`）。
7. **2026-12-09–10 加固与运维** —— 边缘主机名守卫（`HOST_GUARD` /
   `ALLOWED_HOSTS`）、无头匿名镜像拉取（`make pull`）与低内存顺序构建、
   Cloudflare 及通用 WAF/CDN 真实 IP 与缓存绕过指南、`.env` 驱动的部署模式
   （`DEPLOY_MODE`、`BASE_PATH`、`EXIT_URL`），以及自动化多语言文档一致性检查。
8. **2026-12-11–12 集成与保留期** —— 可选的多渠道通知中继
   （`scripts/notify_relay.py` + `compose.notify.yaml`），以及通过 `.env`
   可配的 IoC/EDL/会话保留期（`MIRAGE_IOC_TTL_HOURS`、
   `MIRAGE_SESSION_TTL_SECONDS`、`MIRAGE_EDL_MAX_ENTRIES`、
   `MIRAGE_IP_COOLDOWN_MINUTES`）。

逐项变更细节见 [CHANGELOG](../CHANGELOG.md)；策略理由见
[DECISIONS.zh-CN.md](DECISIONS.zh-CN.md)。