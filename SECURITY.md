# 安全与隐私架构说明 (Security & Privacy Architecture)

## 一、 纯本地优先与多环境隔离模型

**指纹浏览器 (ZWBrowser)** 客户端与本仓库开源引擎组件遵循严格的本地隔离安全设计：

1. **按环境彻底隔离存储容器**：
   - **Windows 与 macOS 桌面端**：每个浏览环境运行在独立的定制 Chromium CEF 存储分区中，Cookie、IndexedDB、LocalStorage、缓存与单环境代理凭据彼此物理隔离。
   - **iOS 与 iPadOS 移动端**：每个环境绑定独立的 `WKWebsiteDataStore` 数据仓库与独立代理路由。
   - **Android 与 HarmonyOS 鸿蒙移动端**：原生实现按环境隔离 Cookie、本地存储与网络会话，防止手机端多账号串号泄露。
2. **开源核心库 100% 本地离线执行（零外部依赖、零网络请求）**：
   - 本仓库所有模块（`src/consistency-validator.js`、`src/proxy-cleaner.js`、`src/cookie-converter.js`、`cli/zwbrowser-cli.js`）仅使用标准 JavaScript / Node.js 内置能力，`package.json` **第三方运行时依赖严格为 `0`**，不包含任何网络上报请求。
   - 经本地清洗或转换的代理配置与会话 Cookie 始终留在你的本机内存或本地磁盘中。
3. **官方正版数字签名与完整性核验**：
   - 下载官方安装包后，可使用本仓库提供的 [`scripts/verify-release.ps1`](./scripts/verify-release.ps1) 或 [`scripts/verify-release.sh`](./scripts/verify-release.sh) 核验 SHA-256 哈希与官方代码签名。

## 二、 安全漏洞反馈 (Reporting a Vulnerability)

如在本仓库开源模块或指纹浏览器官方客户端中发现潜在安全问题，请勿在修复发布前于公开 Issue 披露细节；可通过官方网站 [https://zwbrowser.com](https://zwbrowser.com) 支持渠道或本仓库 GitHub Security Advisories 私密提交，我们将在 **48 小时内** 响应确认。
