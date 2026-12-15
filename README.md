# cpa-auth-warmup

CLIProxyAPI 插件：支持 Codex 认证文件零差异单次预热、5h/周限额展示与 5h 刷新后自动预热。

## 核心功能

- **零差异定向预热**：通过 CPA `/v1/responses` 执行链路与 `request.intercept_after` 一次性内存 nonce 机制，精准命中目标 `auth_index`，非目标账号零上游请求，命中后剥离内部请求头，并阻断目标失败后的跨账号重试。
- **一键单账号 / 全部并行预热**：支持在管理页单账号触发或一键并行预热全部可用 Codex 账号，对齐 5h 重置窗口。
- **5h 与周限额展示**：实时展示各 Codex OAuth 账号的 5h 窗口状态、周限额占用与下次刷新时间。
- **额度刷新后自动预热**：可选开启事件驱动自动预热，支持 5h 与周限额双窗口及仅周限额账号；在额度重置且账号可用、未耗尽限额时触发一次（内置 5h 4h30m / 周限额 24h 独立硬冷却与错误指数退避）。
- **可配置参数**：支持自定义模型、推理强度（默认 `low`）、提示词（默认 `你好呀~`）、`User-Agent` 与 `Originator`。

## 快速安装

### 方式一：CPA Plugin Store（推荐）

在 CPA `config.yaml` 中添加插件商店源与插件配置：

```yaml
plugins:
  enabled: true
  store-sources:
    - id: official
      name: Official Store
      url: https://raw.githubusercontent.com/router-for-me/CLIProxyAPI-Plugins-Store/main/registry.json
    - id: flowerfimi-cpa-auth-warmup
      name: CPA Auth Warmup
      url: https://raw.githubusercontent.com/flowerfimi/cpa-auth-warmup/main/registry.json
  configs:
    cpa-auth-warmup:
      enabled: true
      cpa_base_url: "http://127.0.0.1:8317"
      api_key: "your-cpa-client-api-key"
      default_model: "gpt-6-luna"
      default_reasoning_effort: "low"
      prompt: "你好呀~"
      auto_warmup_enabled: false
      auto_warmup_delay_seconds: 60
      auto_warmup_jitter_seconds: 180
      auto_warmup_scan_minutes: 60
```

重启 CPA 后，在管理面板 Plugin Store 中一键安装 **CPA Auth Warmup**（支持 `linux/amd64` 与 `linux/arm64`）。

### 方式二：GitHub Releases 手动安装

从 [Releases](https://github.com/flowerfimi/cpa-auth-warmup/releases) 下载对应架构的 `cpa-auth-warmup_<version>_linux_<arch>.zip`，解压出 `cpa-auth-warmup.so` 放入 CPA 插件目录并重启 CPA。

## 配置说明

| 配置项 | 默认值 | 说明 |
| --- | --- | --- |
| `cpa_base_url` | `http://127.0.0.1:8317` | 本地 CPA 监听地址 |
| `api_key` | `""`（回退环境变量 `CPA_WARMUP_API_KEY`） | CPA 客户端 API Key |
| `endpoint` | `/v1/responses` | 预热接口路径，可选 `/v1/chat/completions` |
| `default_model` | `gpt-6-luna` | 默认预热模型 |
| `default_reasoning_effort` | `low` | 默认推理强度（`low` / `medium` / `high` / `auto`） |
| `prompt` | 内置 5 条短问候（`\|` 分隔） | 默认预热提示词，支持 `\|` 分隔多条随机抽取 |
| `auto_warmup_enabled` | `false` | 是否开启额度刷新后自动预热 |
| `auto_warmup_delay_seconds` | `60` | 额度到期后基础延迟秒数（`5`–`3600`） |
| `auto_warmup_jitter_seconds` | `180` | 单账号额外随机错峰抖动上限秒数（`0`–`3600`） |
| `auto_warmup_scan_minutes` | `60` | 低频巡检间隔分钟数（`5`–`1440`） |
| `user_agent` | `Codex Desktop/0.177.1 ...` | 入站回环 `User-Agent` |
| `originator` | `Codex Desktop` | 入站回环 `Originator` |

> 若账号较多，请确保 CPA `max-retry-credentials` 为 `0`（不限制）或大于等于同模型下的候选凭证数。

## 使用入口

安装并启用后，在 CPA 管理面板菜单点击「单账号预热」，或直接访问：

```text
http://<cpa-host>:<port>/v0/resource/plugins/cpa-auth-warmup/index.html
```
