<div align="center">
  <img src="docs/assets/logo.png" alt="GlassProxy Logo" width="128" height="128" />
  <h1>GlassProxy</h1>
  <p><strong>基于 Tauri v2、mitmproxy 与 React 构建的现代化跨平台桌面网络抓包与调试工具。</strong></p>

  <p>
    <a href="https://github.com/bingsenlab/glass-proxy/actions/workflows/ci.yml">
      <img src="https://github.com/bingsenlab/glass-proxy/actions/workflows/ci.yml/badge.svg" alt="CI" />
    </a>
    <a href="https://github.com/bingsenlab/glass-proxy/releases/latest">
      <img src="https://img.shields.io/github/v/release/bingsenlab/glass-proxy?display_name=tag" alt="Latest Release" />
    </a>
    <a href="LICENSE">
      <img src="https://img.shields.io/github/license/bingsenlab/glass-proxy" alt="MIT License" />
    </a>
    <img src="https://img.shields.io/badge/platform-macOS%20(arm64%20%7C%20x64)%20%7C%20Windows%20(x64)-1d1e1b" alt="Platforms" />
  </p>

  <p>
    <a href="README.md">English</a> · <strong>简体中文</strong>
  </p>

  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/screenshot-zh-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/screenshot-light.png" />
    <img src="docs/assets/screenshot-zh-dark.png" alt="GlassProxy 桌面抓包工作台（实时 HTTPS、GraphQL、SSE 与 WebSocket 调试）" width="100%" />
  </picture>
</div>

<details>
  <summary>查看更多界面截图（深色中文 SSE · 深色英文 JSON · 浅色 GraphQL）</summary>
  <br />
  <p><strong>简体中文深色主题 — 零延迟 SSE 事件流解析</strong></p>
  <img src="docs/assets/screenshot-zh-dark.png" alt="GlassProxy 简体中文深色主题 SSE 视图" width="100%" />
  <p><strong>英文深色主题 — HTTP/2 JSON 响应检视</strong></p>
  <img src="docs/assets/screenshot-dark.png" alt="GlassProxy 英文深色主题" width="100%" />
  <p><strong>浅色主题 — 内置 GraphQL 视图</strong></p>
  <img src="docs/assets/screenshot-light.png" alt="GlassProxy 浅色主题 GraphQL 视图" width="100%" />
</details>

---

## 安装方式

### macOS（Homebrew — 推荐）

```bash
brew install --cask bingsenlab/tap/glass-proxy
```

> 同时支持 **Apple Silicon（`arm64`）** 与 **Intel（`x64`）** Mac（需 macOS 12 Monterey 或更高版本）。正式版本均使用 BingsenLab Apple Developer ID 签名并通过 Apple 公证。

### 直接下载安装包（macOS & Windows）

前往 [GitHub Releases](https://github.com/bingsenlab/glass-proxy/releases/latest) 下载对应平台安装包：

- **macOS（Apple Silicon）**：`GlassProxy_<version>_aarch64.dmg`
- **macOS（Intel）**：`GlassProxy_<version>_x64.dmg`
- **Windows（x64）**：`.msi` 或 `.exe` 安装包 *（Windows 安装包当前暂未签名，若遇 SmartScreen 提示请点击「更多信息 → 仍要运行」）*。

每个版本均附带 `SHA256SUMS.txt` 供校验安装包完整性。安装完成后，后续版本也可直接在应用内通过 **偏好设置 → 常规 → 版本与更新** 完成 Minisign 签名校验与一键升级。

---

## 核心特性

- **全协议实时抓包**：支持 HTTP/1.1、HTTP/2、定向 HTTPS 解密（默认白名单透传，支持切换全量解密）、WebSocket 帧与零延迟流式 SSE（`text/event-stream`）。
- **五重防断网自愈守护**：正常退出、系统信号、Rust Panic 钩子、Python `stdin` EOF 看门狗（即使主进程被 `kill -9` 也能瞬间现场还原 OS 代理）以及下次启动脏态自愈，确保系统永不因抓包工具异常而断网。
- **无缝兼容 VPN / TUN 代理工具**：自动检测 Surge 增强模式 / Clash TUN 代理冲突，支持一键热切换 **Local Capture（本机透明抓包）**（自动排除常见 VPN/SSH 进程）或串联 **Upstream Proxy（外部上游代理）**。
- **移动端与模拟器零阻力抓包**：
  - 内置 **WireGuard UDP 隧道**与可扫码配置二维码（轻松捕获 Flutter 等忽略系统代理的 App 流量）
  - 局域网 HTTP 代理 + 物理隔离的只读证书下载引导页（`http://glass.local`）
  - **iOS 模拟器**（`xcrun simctl`）一键注入并信任根证书
  - **Android ADB 工具箱**（`adb reverse` USB 反向代理、设备代理开关、系统级 `.0` 证书导出）
- **全功能主动调试工作台**：
  - **Map Local / Map Remote** 请求与响应重写规则
  - **异步请求 / 响应断点（Breakpoints）**，支持实时暂停与在线改包
  - **Host / DNS 映射**（支持导入 `/etc/hosts`）与 **弱网限速 / Chaos 故障注入**
  - **请求编辑重放（Compose & Replay）**、双流 **Diff 对比**、**GraphQL 专用视图**、**WebSocket 双向主动发帧注入**
  - **零依赖 Protobuf / gRPC 解码器**（无 Schema 盲解 + `.proto` 加载）与子进程隔离的 **Python 自定义加解密 Hook**
  - **HAR 1.2 导入与脱敏导出**、SQLite WAL + FTS5 多会话归档与磁盘配额自动清理
  - **7 语言代码导出**（`cURL`、`fetch`、`axios`、`Python requests`、`Dart Dio`、`Go net/http`、`HTTPie`）与可分享 **规则包（Rule Bundles）**
- **Agent-Native CLI、双传输内置 MCP Server 与 Agent 协同面板（`glassproxy`）**：
  - **Attach-First CLI 与无头守护进程**：`glassproxy` CLI 通过 `0600` / 当前用户 ACL 权限的 `runtime.json` 自动附着到运行中的桌面端；内置三级令牌（`off` / `read` / `debug`）、默认严格脱敏、纯内存临时 Mock 与单域名 SSL 覆盖，以及非幂等重放 `--allow-mutating` 护栏。支持 `glassproxy daemon start`（可选 `--system-proxy`、`--mcp-lan`）与 `--offline` 只读直查本地 SQLite + FTS5 历史会话。
  - **双传输内置 MCP Server（本机 `stdio` + 同局域网跨设备 Streamable HTTP）**：提供 11 个意图级精选工具（`get_status`、`search_flows`、`inspect_flow`、`tail_flows`、`diff_flows`、`export_code`、`replay_flow`、`compose_request`、`set_temp_mock`、`clear_temp_mocks`、`toggle_ssl_domain`），同时支持本机零端口 `stdio`（`glassproxy mcp`）与可选开启的局域网 **Streamable HTTP** `/mcp`（`0.0.0.0:8889`，首次默认关闭、开启后自动持久化；内置私网 IP 白名单、独立 256-bit Bearer Token `mcp_lan_secret.json`、`Origin`/`Host` 防护、鉴权限流、权限收敛与默认严格脱敏），另附离线 `stdio → HTTP` 桥接模式（`glassproxy mcp --connect <url>`）。
  - **GUI Agent 协同面板与排错上下文**：顶部工具栏常驻状态胶囊与三页签 **Agent & MCP 协同面板**，提供实时调用审计流、临时规则一键清理、CLI / SKILL 一键安装更新、主流客户端一键复制配置（Claude Code、Cursor、Antigravity、Codex、stdio 桥接、`curl`）以及远端会话断开管理；Flow 列表高亮 `AGENT` 徽标，右键菜单与 Inspector 支持一键 **复制 Agent 排错上下文**（自动脱敏且控制 Token 预算的 Markdown）。
  - **内置官方 SKILL**：支持 `glassproxy skill install` 离线安装（与本机 CLI 版本一致，完整覆盖 MCP 与 CLI 工作流）或通过 `npx skills add bingsenlab/glass-proxy` 安装至 `~/.agents/skills`、Claude Code、Cursor、Codex 等 Coding Agent；后续升级可用 `glassproxy skill status` / `glassproxy skill update`（及 `glassproxy doctor` 漂移检测）无痛同步，同时保护本地自定义修改。
- **应用内安全更新**：支持无打扰自动检查与手动检查更新，基于 Minisign 签名校验安装包（支持 macOS `arm64`/`x64` 与 Windows `x64`）；更新请求自动走已配置的上游代理或显式绕过本机代理避免自环死锁，并在重启安装前安全还原系统代理、ADB 代理与抓包引擎。
- **原生桌面体验与多主题体系**：内置 **Frosted Grid（默认暖石墨磨砂）** 与 **Prism Glass（棱镜玻璃，悬浮毛玻璃岛屿 + 4 套背景与光谱氛围）** 两套主题，每套均支持「浅色 / 深色 / 跟随系统」零闪烁切换与语义化代码高亮；配备 macOS 沉浸式标题栏、中英双语即时切换、高密度虚拟滚动列表以及 macOS 原生单色菜单栏托盘。

---

## 架构与安全设计

GlassProxy 将 Tauri v2 Rust 桌面宿主与独立的 Python 3.12 `mitmproxy` 抓包引擎彻底解耦，本地控制面严格绑定 `127.0.0.1:0` 随机回环端口，每次启动通过 `stdin` 注入 64-hex 随机令牌鉴权，永不暴露于进程参数或局域网。

- 架构详情、五重防断网机制与存储引擎设计：[docs/architecture.md](docs/architecture.md)
- 安全边界与漏洞私密上报方式：[SECURITY.md](SECURITY.md)

---

## 本地开发

### 环境要求

- **Node.js** >= 22 与 **pnpm** >= 10
- **Rust** >= 1.90（`cargo`、`clippy`）
- **uv**（在 `engine/.venv` 中隔离管理 Python 3.12）

### 安装与启动

```bash
# 安装前端与 Python 引擎依赖
pnpm install
pnpm engine:sync

# 以开发模式启动 Tauri 桌面应用
pnpm tauri dev
```

### 测试与检查

```bash
# 校验四端清单版本号同步
pnpm version:check

# 前端类型检查、Vitest 单元测试与生产构建
pnpm typecheck
pnpm test
pnpm build

# Python 引擎 pytest 测试套件
pnpm engine:test

# Rust Workspace 单元测试、Sidecar/CLI 端到端测试与 Clippy 零警告检查
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

### 打包独立安装程序

```bash
# 1. 构建 PyInstaller --onedir 独立 Python 引擎并运行冒烟测试
pnpm engine:build

# 2. 打包桌面安装包（macOS 输出 .dmg，Windows 输出 .msi / .exe）
pnpm tauri:build
```

---

## 常见问题

- **HTTPS 请求显示为加密隧道（Tunnel）**：请先打开 **CA 证书** 安装并信任 GlassProxy 根证书，再右键域名或在 **SSL 规则** 中开启目标域名解密（默认采用白名单模式，避免影响启用 SSL Pinning 的应用）。
- **系统代理被 Surge / Clash 增强模式（TUN）遮蔽**：推荐直接切换至 **Local Capture（本机透明抓包）**，或在 **上游代理** 中串联 VPN 的 HTTP 端口。
- **macOS 本机捕获权限未生效**：请在 **系统设置 → 隐私与安全性 → 网络扩展** 中允许 Mitmproxy Redirector 网络扩展。

---

## 参与贡献与开源协议

欢迎提交 Issue 与 Pull Request！贡献前请阅读 [CONTRIBUTING.md](CONTRIBUTING.md)。

本项目基于 [MIT License](LICENSE) 开源 © 2026 [BingsenLab](https://github.com/bingsenlab)。致谢优秀的开源项目 [mitmproxy](https://mitmproxy.org/) 与 [Tauri](https://tauri.app/)。
