# 可选的逐种子路由随机化

> [English](ROUTE_RANDOMIZATION.md) · **简体中文** · [繁體中文](ROUTE_RANDOMIZATION.zh-TW.md)

MirageGate 可以按种子改变预烘焙的 debug/deploy/config 路由的**叶名**。该功能默认关闭。它是多样性功能，不是按请求随机化：每个种子的路由表固定、确定，并写入账本与清单。

## 启用

设置环境变量：

```sh
WORLD_ROUTE_RANDOMIZATION=true make bake
```

或世界配置键：

```json
{
  "route_randomization": true
}
```

世界配置文件优先于环境变量。默认值为 `false`，因此现有部署与 E2E 路径保持不变。

## 变化内容

启用后，每个种子获得：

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

账本 `chain` 包含该种子的实际路径。门户链接、串联的 `config.json` 端点、部署状态 `next_action` 以及产物文件名都会同步改写。

评分前缀刻意保持固定：

```text
/api/v2/debug/
/internal-staging/
/config/
```

只有叶名变化。原因是边缘在选出或加载行为者种子之前就要评分请求；`access.lua` 必须能根据稳定前缀识别诱饵。

## 边缘行为

边缘从锁定种子的账本解析路由：

```text
routes.debug_config        -> 实际查找路径
routes.debug_tokens        -> 实际查找路径
routes.debug_validate      -> 实际查找路径
routes.deploy_status       -> 实际查找路径
routes.appsettings         -> 实际查找路径

route_files.debug_config   -> 预烘焙产物路径
...
```

如果账本没有路由表，边缘使用旧版固定路径。对随机化世界请求旧路径（例如 `/api/v2/debug/config`）会返回正常的 404/死路，而不是被静默改写。

路由表**不改变**层级判定。它只改变预烘焙产物的位置，以及内容处理器识别哪些路径。

## 验证

```sh
make test
python3 -m unittest tests.test_baker.RouteRandomizationTests -v
```

也可以烘焙到临时目录，用隔离的边缘容器加载该世界目录，再按账本中的路由表请求。路由表路径必须返回预烘焙内容；旧路径不应返回。

## 限制

- 单个行为者只能看到一个锁定种子，因此路由变化本身对它没有帮助。
- 当行为者能采样多个种子（例如轮换 UA 家族或来源 IP）时才有帮助。
- 路由名必须保持合理。看起来随机的名字本身就是指纹。
- 永远不要按请求随机化。锁定世界的路由表必须逐字节稳定。
- 刻意不支持不同前缀，因为会破坏选种前的诱饵评分；若要支持，需要单独的两阶段路由设计。
