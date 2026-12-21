<div align="center">
  <img src="./assets/logo.png" width="74" height="74" alt="指纹浏览器 Logo">
  <h1>指纹浏览器 (ZWBrowser)</h1>
  <p>免费跨平台多环境隔离浏览器 · 支持 Windows / macOS / Android / iOS / HarmonyOS</p>
  <p>
    <a href="https://zwbrowser.com">项目主页 (zwbrowser.com)</a> ·
    <a href="https://github.com/zhiwenBrowser/fingerprint-browser-guide">使用文档</a> ·
    <a href="./docs/fingerprint-checklist.md">环境一致性排查清单</a> ·
    <a href="./CHANGELOG.md">更新日志</a> ·
    <a href="./SECURITY.md">安全架构</a> ·
    <a href="./README.en.md">English</a>
  </p>
  <p>
    <img src="https://img.shields.io/badge/License-Apache_2.0-5F64F2" alt="Apache-2.0">
    <img src="https://img.shields.io/badge/Pure_ESM-0_Dependencies-35845A" alt="0 Dependencies">
    <img src="https://img.shields.io/badge/Platforms-Win%20%7C%20macOS%20%7C%20Android%20%7C%20iOS%20%7C%20HarmonyOS-8B4FD6" alt="5 Platforms">
  </p>
</div>

---

## 简介

**指纹浏览器（ZWBrowser，[zwbrowser.com](https://zwbrowser.com)）** 是一款支持 **Windows、macOS、Android、iOS 与 HarmonyOS** 的多环境隔离浏览器。每个浏览环境拥有独立的 Cookie、本地存储、设备特征配置以及独立的 `HTTP` / `HTTPS` / `SOCKS5` 代理通道，支持跨端配置同步、环境密码锁、团队配置共享与 UserScript 脚本运行。

本仓库包含 **指纹浏览器** 开放源码的**环境参数一致性校验引擎**、**多格式代理配置解析器**、**Cookie 迁移转换协议（`llq-cookies` v1）**及**安装包签名核验脚本**。所有模块基于标准 ES Modules 编写，无第三方运行时依赖，可在本地离线运行与审计。

<p align="center">
  <img src="./assets/workspace-zh.webp" width="96%" alt="指纹浏览器环境工作台界面">
</p>

---

## 环境隔离方案对比

| 能力项 | 浏览器无痕模式 | 传统桌面多环境方案 | 指纹浏览器 (ZWBrowser) |
| :--- | :--- | :--- | :--- |
| **会话与存储** | 临时会话，关闭窗口即清空 | 按环境独立保存 | 按环境独立保存 Cookie、缓存与本地存储 |
| **设备特征** | 共用本机默认参数 | 按环境配置桌面参数 | 按环境独立配置，自动校验跨接口一致性 |
| **支持系统** | 当前系统 | Windows / macOS | Windows / macOS / Android / iOS / HarmonyOS |
| **网络出口** | 跟随系统全局网络 | 桌面端单环境代理 | 桌面端与移动端均支持单环境独立代理与 WebRTC 限制 |
| **协同与保护** | 无 | 云端同步 | 跨端配置同步、团队配置共享（登录态本地留存）与环境锁 |
| **获取与使用** | 系统自带 | 按环境额度订阅 | 免费下载与创建多环境（[zwbrowser.com](https://zwbrowser.com)） |

---

## 开源核心模块

本仓库提供多语言核心校验、协议诊断与安全审计实现（均保持**零第三方运行时依赖**，支持 JavaScript、TypeScript、Python 与 Dart 环境离线调用）：

| 模块 | 语言与路径 | 说明 |
| :--- | :--- | :--- |
| **环境一致性校验引擎** | `JavaScript` · [`src/consistency-validator.js`](./src/consistency-validator.js) | 交叉校验 16+ 项浏览器环境信号，检测系统平台、显卡渲染器、Client Hints、屏幕触控参数及 23 国出口 IP 与时区/语言的跨维矛盾。 |
| **代理清洗与 Cookie 迁移** | `JavaScript` · [`src/proxy-cleaner.js`](./src/proxy-cleaner.js) / [`cookie-converter.js`](./src/cookie-converter.js) | 本地解析多格式代理配置并去重；支持 EditThisCookie JSON、Netscape `cookies.txt` 与 `llq-cookies` v1 双向无损转换。 |
| **请求头与脚本安全审计** | `TypeScript` · [`ts/src/`](./ts/src) | 强类型 `Sec-CH-UA-*` HTTP 请求头跨层一致性构建器，以及内置 UserScript 用户脚本静态安全扫描器（检测通配符越权与会话外传风险）。 |
| **代理握手与远端 DNS 诊断** | `Python` · [`python/zwbrowser_sdk/`](./python/zwbrowser_sdk) | 基于标准库实现 RFC 1928/1929 SOCKS5（`ATYP=0x03` 远端域名防 DNS 泄露）与 HTTP CONNECT 协议级连通性探测及批量 Cookie 打包。 |
| **跨端环境与剪贴板核心** | `Dart` · [`dart/lib/zwbrowser_core.dart`](./dart/lib/zwbrowser_core.dart) | 纯 Dart 跨平台环境配置自洽性校验、中英文键值剪贴板智能代理解析与 `llq-cookies` 序列化核心。 |
| **发行包签名与哈希校验** | `PowerShell / Shell` · [`scripts/`](./scripts) | 校验安装包的 SHA-256 摘要、Windows Authenticode 数字签名、macOS Gatekeeper 状态与 Android 架构目录完整性。 |

### 代码与命令行调用（Node.js >= 18）

```js
import {
  validateFingerprintConsistency,
  cleanProxyBatch,
  convertCookies
} from './src/index.js';

// 1. 校验环境配置是否存在软硬件或跨区时区矛盾
const report = validateFingerprintConsistency({
  deviceCategory: 'mobile',
  userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1',
  platform: 'Win32',
  webglRenderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)',
  maxTouchPoints: 0,
  timezone: 'Asia/Shanghai',
  ipCountry: 'US'
});
console.log(report.score, report.grade, report.issues);

// 2. 批量解析并去重代理配置
const proxies = cleanProxyBatch(rawProxyText, { defaultScheme: 'socks5', outputFormat: 'uri' });

// 3. 将扩展导出的 Cookie JSON 转换为 llq-cookies v1 格式
const migrated = convertCookies(extensionJson, { targetFormat: 'zwbrowser', environmentName: 'Profile 01' });
```

运行单元测试与 CLI 工具：

```bash
npm test
node cli/zwbrowser-cli.js validate ./profile.json
node cli/zwbrowser-cli.js clean-proxies ./proxies.txt --format uri --scheme socks5
node cli/zwbrowser-cli.js convert-cookies ./cookies.txt --to zwbrowser --env "Profile 01"
```

---

## 架构与开放范围 (Open-Core)

本项目采用分层开放（Open-Core）架构：

1. **开源校验与数据迁移层（本仓库 · Apache-2.0）**：环境一致性规则、代理配置解析、`llq-cookies` 数据迁移实现及签名核验脚本均开放源码且零外部依赖，数据仅在本地内存处理，不含任何遥测或网络请求。
2. **签名客户端运行时（五端发行版）**：桌面端与移动端的浏览器隔离容器及底层运行时保持闭源，由官方通过数字签名安装包发布，以防止第三方篡改客户端窃取会话凭据，并维护底层环境隔离的长期稳定性。详见 [`SECURITY.md`](./SECURITY.md)。

---

## 常见问题

**1. 配置了独立代理 IP 仍触发环境异常，通常由哪些矛盾引起？**
常见原因包括代理出口 IP 所在国家与浏览器 `Intl` 时区或语言不一致、所选操作系统与 WebGL 显卡图形接口冲突（如非 Windows 环境出现 `Direct3D11`）、以及 WebRTC 暴露了真实局域网地址。逐项核对方法见 [`docs/fingerprint-checklist.md`](./docs/fingerprint-checklist.md)。

**2. 桌面端与移动端的环境配置如何同步或迁移？**
桌面端与移动端登录同一账号后可通过云同步共享环境参数与书签；单站点会话迁移可使用本仓库的 `src/cookie-converter.js` 在本地完成格式转换后按环境导入。

**3. 转换 Cookie 时为什么会自动跳过 `Partitioned` 属性条目？**
带有 CHIPS `Partitioned` 分区标记的第三方嵌入式 Cookie 绑定于源浏览器的顶层分区上下文，跨工具直接注入会导致存储容器校验失败，因此转换器会在本地剥离并统计跳过数量。

---

## 许可证与商标声明

本仓库源码基于 **[Apache License 2.0](./LICENSE)** 授权开放。有关「指纹浏览器」「ZWBrowser」名称及图标的商标规范，请参阅 [`NOTICE`](./NOTICE)。
