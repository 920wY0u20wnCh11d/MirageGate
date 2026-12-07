# 可選的逐種子路由隨機化

> [English](ROUTE_RANDOMIZATION.md) · [简体中文](ROUTE_RANDOMIZATION.zh-CN.md) · **繁體中文**

MirageGate 可以按種子改變預烘焙的 debug/deploy/config 路由的**葉名**。此功能預設關閉。它是多樣性功能，不是按請求隨機化：每個種子的路由表固定、確定，並寫入帳本與清單。

## 啟用

設定環境變數：

```sh
WORLD_ROUTE_RANDOMIZATION=true make bake
```

或世界設定鍵：

```json
{
  "route_randomization": true
}
```

世界設定檔優先於環境變數。預設值為 `false`，因此現有部署與 E2E 路徑維持不變。

## 變化內容

啟用後，每個種子取得：

```json
"routes": {
  "debug_config": "/api/v2/debug/environment",
  "debug_tokens": "/api/v2/debug/session-token",
  "debug_validate": "/api/v2/debug/tokens/verify",
  "deploy_status": "/internal-staging/deployment-state",
  "appsettings": "/config/application.json"
},
"route_files": {
  "debug_config": "api/v2/debug/environment.json",
  "debug_tokens": "api/v2/debug/session-token.json",
  "debug_validate": "api/v2/debug/tokens/verify.json",
  "deploy_status": "internal-staging/deployment-state.json",
  "appsettings": "config/application.json"
}
```

帳本 `chain` 包含該種子的實際路徑。入口連結、串接的 `config.json` 端點、部署狀態 `next_action` 與產物檔名都會同步改寫。

評分前綴刻意保持固定：

```text
/api/v2/debug/
/internal-staging/
/config/
```

只有葉名變化。原因是邊緣在選出或載入行為者種子之前就要評分請求；`access.lua` 必須能依穩定前綴辨識誘餌。

## 邊緣行為

邊緣從鎖定種子的帳本解析路由：

```text
routes.debug_config        -> 實際查找路徑
routes.debug_tokens        -> 實際查找路徑
routes.debug_validate      -> 實際查找路徑
routes.deploy_status       -> 實際查找路徑
routes.appsettings         -> 實際查找路徑

route_files.debug_config   -> 預烘焙產物路徑
...
```

如果帳本沒有路由表，邊緣使用舊版固定路徑。對隨機化世界請求舊路徑（例如 `/api/v2/debug/config`）會傳回正常的 404/死路，而不是被靜默改寫。

路由表**不改變**層級判定。它只改變預烘焙產物的位置，以及內容處理器辨識哪些路徑。

## 驗證

```sh
make test
python3 -m unittest tests.test_baker.RouteRandomizationTests -v
```

也可以烘焙到暫存目錄，用隔離的邊緣容器載入該世界目錄，再依帳本中的路由表請求。路由表路徑必須傳回預烘焙內容；舊路徑不應傳回。

## 限制

- 單一行為者只能看到一個鎖定種子，因此路由變化本身對它沒有幫助。
- 當行為者能取樣多個種子（例如輪換 UA 家族或來源 IP）時才有幫助。
- 路由名必須保持合理。看起來隨機的名字本身就是指紋。
- 永遠不要按請求隨機化。鎖定世界的路由表必須逐位元組穩定。
- 刻意不支援不同前綴，因為會破壞選種前的誘餌評分；若要支援，需要獨立的兩階段路由設計。
