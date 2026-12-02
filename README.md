# polaris-lite 外部插件源

polaris-lite 商城外部插件目录（http 仓库源）。

## 用法

在 polaris-lite 商城中添加 http 源：

```
https://cdn.jsdelivr.net/gh/misxzaiz/plite-ext-plugins@main/index.json
```

（或使用 raw.githubusercontent.com 直链，jsdelivr 更稳）

## 插件

| id | 名称 | 版本 | 说明 |
|----|------|------|------|
| sensenova-usage | SenseNova 用量 | 1.3.0 | SenseNova 多账户 Token Plan 用量看板（纯 UI） |
| relay-devkit-lite | DevKit | 1.5.1 | 开发者工具箱：API 客户端 / JSON / SQL / 时间戳 |

## 结构

```
index.json          # 商城清单（含 sha256）
sensenova-usage/    # 纯 UI 插件
  plugin.js         # 打包产物（sha256 校验目标）
  plugin.json       # 插件清单
  style.css         # 样式（可选）
relay-devkit-lite/  # 源码 + 产物
  plugin.js
  plugin.json
  server.js         # 独立模式本地服务（商城 http 源不拉取，面板模式无需）
  src/  styles/     # 源码（构建产物已包含）
  build.js  make-zip.cjs
```

## 说明

- `sha256` 校验目标为各插件的 `plugin.js`。
- `relay-devkit-lite` 在宿主面板模式下经 `http-gateway` 转发 API 请求，不依赖本地 `server.js`。
