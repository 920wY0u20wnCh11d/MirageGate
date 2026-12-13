# 歷史與存檔

> 繁體中文版 · [English](HISTORY.md) · [简体中文](HISTORY.zh-CN.md)

MirageGate 由一份書面藍圖建構，在編碼前經過評審，之後又受稽核。這些文件
原樣保存在此處以便稽核；它們是**歷史文件**，不是目前的文件。

| 文件 | 內容 |
| :--- | :--- |
| [archive/design-blueprint.md](archive/design-blueprint.md) | 原始設計與主建置提示（v2）。已被 [ARCHITECTURE.zh-TW.md](ARCHITECTURE.zh-TW.md) 取代。 |
| [archive/pre-build-critique.md](archive/pre-build-critique.md) | 識別出阻擋性缺口的實作前評審。每一項都已處理；見 [DECISIONS.zh-TW.md](DECISIONS.zh-TW.md)。 |
| [archive/review-2026-12-07.md](archive/review-2026-12-07.md) | 實作後程式碼複審：重現的缺陷、修正與驗證。所有發現均已修正；見 CHANGELOG。 |

## 時間軸

1. **藍圖** —— 設計與多容器規格（`design-blueprint.md`）。
2. **評審** —— 識別實作阻擋項與安全缺口（`pre-build-critique.md`），並在首次
   實作中解決。
3. **v1.0.0** —— 四容器堆疊、baker、IoC 引擎、E2E/隔離套件。
4. **2026-12-07 複審** —— 修正四個重現缺陷（Cookie 驗證器、水合競態、設定
   漂移、無界 fail-open），以及生命週期/feed/維運缺口。
5. **2026-12-07 增補** —— 完整能力的正式路徑前綴（`base_path`）、操作者自有的
   世界區域/品牌、誘捕指紋稽核、Lua 單元測試、負載測試、文件整合。
6. **2026-12-08 增補** —— 基於證據的信賴度（`heuristic_v1`）、可選的逐種子
   路由葉名隨機化及邊緣路由表，以及由錄製基準校準的可解釋用戶端歸因
   （`agent_like` / `scanner_like` / `unknown`）。
7. **2026-12-09–10 強化與維運** —— 邊緣主機名守衛（`HOST_GUARD` /
   `ALLOWED_HOSTS`）、無頭匿名映像拉取（`make pull`）與低記憶體循序建置、
   Cloudflare 及通用 WAF/CDN 真實 IP 與快取略過指南、`.env` 驅動的部署模式
   （`DEPLOY_MODE`、`BASE_PATH`、`EXIT_URL`），以及自動化多語系文件一致性檢查。
8. **2026-12-11–12 整合與保留期** —— 可選的多管道通知中繼
   （`scripts/notify_relay.py` + `compose.notify.yaml`），以及透過 `.env`
   可設的 IoC/EDL/工作階段保留期（`MIRAGE_IOC_TTL_HOURS`、
   `MIRAGE_SESSION_TTL_SECONDS`、`MIRAGE_EDL_MAX_ENTRIES`、
   `MIRAGE_IP_COOLDOWN_MINUTES`）。

逐項變更細節見 [CHANGELOG](../CHANGELOG.md)；策略理由見
[DECISIONS.zh-TW.md](DECISIONS.zh-TW.md)。
