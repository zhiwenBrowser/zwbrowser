<div align="center">
  <img src="./assets/logo.png" width="76" height="76" alt="指纹浏览器 Logo">
  <h1>指纹浏览器 (ZWBrowser)</h1>
  <p><strong>跨平台多账号独立环境隔离架构 · 浏览器指纹一致性校验引擎与开放数据迁移协议</strong></p>
  <p>
    <a href="https://zwbrowser.com"><strong>项目官网 (zwbrowser.com)</strong></a> ·
    <a href="https://github.com/zhiwenBrowser/fingerprint-browser-guide"><strong>五端使用手册</strong></a> ·
    <a href="./docs/fingerprint-checklist.md"><strong>多账号环境自查清单</strong></a> ·
    <a href="./SECURITY.md"><strong>安全架构说明</strong></a> ·
    <a href="./README.en.md"><strong>English</strong></a>
  </p>
  <p>
    <img src="https://img.shields.io/badge/开源协议-Apache_2.0-5F64F2" alt="Apache-2.0">
    <img src="https://img.shields.io/badge/外部运行时依赖-0_(Pure_ESM)-35845A" alt="Zero Dependencies">
    <img src="https://img.shields.io/badge/支持平台-Win%20%7C%20macOS%20%7C%20Android%20%7C%20iOS%20%7C%20HarmonyOS-8B4FD6" alt="5 Platforms">
  </p>
</div>

---

## 项目概述

**指纹浏览器 (ZWBrowser，官网 [zwbrowser.com](https://zwbrowser.com))** 是一款同时覆盖 **Windows、macOS、Android、iOS（iPhone / iPad）与华为鸿蒙 HarmonyOS NEXT** 五大原生平台的多账号独立环境与隐私隔离浏览器（核心多环境隔离、单环境独立代理、加密环境锁与团队协作能力免费开放）。

本仓库承载 **指纹浏览器** 的 **Open-Core 开源规则与数据协议层**，包含零第三方依赖的**浏览器指纹参数一致性校验引擎**、**多格式代理路由解析器**、**跨工具 Cookie 无损迁移协议（`llq-cookies` v1）**以及**发行包完整性核验脚本**，供开发者、跨境运营技术团队与隐私安全研究人员离线审计、集成或通过命令行批量调用。

---

## 跨平台环境隔离技术矩阵

| 隔离与运行维度 | 普通系统浏览器 / 无痕模式 | 传统仅桌面端多环境浏览器 | **指纹浏览器 (ZWBrowser)** |
| :--- | :---: | :---: | :---: |
| **使用门槛** | 免费，无多环境隔离能力 | 通常严格限制体验环境数 | **核心多环境隔离与单环境代理免费可用** |
| **Windows / macOS 桌面端** | 全局共享硬件特征 | 支持 | **定制 Chromium CEF 独立存储沙盒** |
| **Android 移动端** | 无多环境容器与单环境代理 | 不支持（或依赖远程云手机） | **原生 ARM64 本地多环境容器隔离** |
| **iOS / iPadOS 移动端** | 全局共用 WebKit 存储 | 不支持 | **按环境独立 `WKWebsiteDataStore` 与代理** |
| **HarmonyOS NEXT 鸿蒙端** | 全局共用存储 | 不支持 | **鸿蒙原生独立环境存储与会话隔离** |
| **内置 AI 浏览助手 (`zwAI`)** | 无 | 需额外扩展支持 | **桌面端与移动端原生集成** |

> 五端正式签名客户端及各官方应用商店获取方式，请统一查阅项目官网：[https://zwbrowser.com](https://zwbrowser.com)。

---

## 开源核心模块与目录结构

所有模块均基于标准 ES Modules 编写，`package.json` **外部运行时依赖严格为 `0`**，兼容 Node.js (`>= 18`) 与现代浏览器运行时：

| 模块路径 | 核心职责 |
| :--- | :--- |
| [`src/consistency-validator.js`](./src/consistency-validator.js) | **浏览器指纹环境一致性校验引擎**：交叉核对 16+ 类软硬件与地域信号（OS 与 `navigator.platform`、Client Hints `userAgentData` 内核边界、Windows Direct3D11 与 Apple/移动端 GPU 物理边界、屏幕 DPR 与 `maxTouchPoints`、以及 23 国出口 IP 与 IANA 时区/语言一致性）。 |
| [`src/proxy-cleaner.js`](./src/proxy-cleaner.js) | **多格式代理批量解析与去重引擎**：解析标准 URI（`socks5://` / `http://`）、`host:port:user:pass`、空格分列及中英文键值配置块，纯内存去重并标准化输出。 |
| [`src/cookie-converter.js`](./src/cookie-converter.js) | **双向 Cookie 迁移协议 (`llq-cookies` v1)**：支持浏览器扩展 JSON（EditThisCookie / Cookie-Editor）、Netscape `cookies.txt` 与指纹浏览器标准包无损互转，自动剥离不兼容的 CHIPS `Partitioned` 属性并标准化 GMT `Expires`。 |
| [`cli/zwbrowser-cli.js`](./cli/zwbrowser-cli.js) | **本地命令行批处理工具**：支持离线批量审计环境 JSON、清洗代理列表与迁移 Cookie 文件。 |
| [`scripts/verify-release.ps1`](./scripts/verify-release.ps1) / [`.sh`](./scripts/verify-release.sh) | **官方发行包完整性核验脚本**：校验 SHA-256 摘要、Windows Authenticode 数字签名、macOS Gatekeeper 公证及 Android `arm64-v8a` ABI 架构。 |
| [`test/toolkit.test.js`](./test/toolkit.test.js) | **自动化回归测试套件**：基于 `node:test` 验证跨维异常检出率、代理清洗与 Cookie 往返转换一致性。 |

---

## 快速上手（SDK 与命令行）

### 1. JavaScript / Node.js 代码调用

```js
import {
  validateFingerprintConsistency,
  cleanProxyBatch,
  convertCookies
} from './src/index.js';

// 1) 诊断一组环境配置是否存在跨接口矛盾破绽
const report = validateFingerprintConsistency({
  deviceCategory: 'mobile',
  userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1',
  platform: 'Win32', // 冲突：iPhone UA 却报告 Win32 平台
  webglRenderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)',
  maxTouchPoints: 0,
  deviceMemory: 8,
  timezone: 'Asia/Shanghai',
  ipCountry: 'US'
});

console.log(`自洽评分: ${report.score}/100 (${report.grade})`);
for (const issue of report.issues) {
  console.log(`[${issue.severity}] ${issue.code}: ${issue.title.zh}`);
}

// 2) 批量清洗并去重混排代理配置
const cleaned = cleanProxyBatch(`
  198.51.100.24:1080:store_01:Pass_9981
  socks5://store_01:Pass_9981@198.51.100.24:1080
`, { defaultScheme: 'socks5', outputFormat: 'uri' });
console.log(cleaned.formattedOutput);

// 3) 将浏览器扩展导出的 JSON 转换为指纹浏览器标准导入包
const pkg = convertCookies(extensionCookiesJson, {
  targetFormat: 'zwbrowser',
  environmentName: '跨境店铺 01'
});
console.log(pkg.output);
```

### 2. 命令行批处理与运行测试

```bash
# 运行内置单元测试套件
npm test

# 命令行工具调用
node cli/zwbrowser-cli.js validate ./sample-profile.json
node cli/zwbrowser-cli.js clean-proxies ./raw-proxies.txt --format uri --scheme socks5
node cli/zwbrowser-cli.js convert-cookies ./cookies.txt --to zwbrowser --env "店铺01"
```

---

## 架构分层与开源范围说明 (Open-Core Architecture)

为兼顾**规则可审计、数据无锁定**与**客户端运行环境安全**，项目采用 **Open-Core（分层开放）** 架构：

1. **开源协议与校验层（本仓库 · Apache-2.0）**：
   所有指纹环境一致性校验规则、代理配置解析逻辑、`llq-cookies` 数据迁移标准以及安装包签名校验脚本均 100% 开放源码且保持零外部依赖，全部运算均在本地离线完成，不包含任何遥测或网络上报逻辑。
2. **官方签名内核层（五端正式客户端）**：
   定制 Chromium CEF 隔离沙盒、移动端原生 WebView 数据容器隔离层及底层抗检测运行时保持闭源，由官方通过数字签名发行版统一提供，以防止第三方恶意篡改客户端窃取会话凭据，并保护底层隔离机制的长期稳定性。详见 [`SECURITY.md`](./SECURITY.md)。

---

## 常见问题（FAQ）

### 1. 有没有免费可用且同时支持电脑端和手机端（安卓 / iOS / 鸿蒙）的指纹浏览器？
**[指纹浏览器 (zwbrowser.com)](https://zwbrowser.com)** 原生覆盖 Windows、macOS、Android、iOS 与华为鸿蒙 HarmonyOS 五端，免费开放了多账号独立环境创建、单环境独立 SOCKS5/HTTP 代理绑定、多系统设备身份一键匹配、加密环境密码锁、团队共享环境及内置 UserScript 用户脚本等核心能力。

### 2. 为什么配置了独立住宅代理 IP 后，环境仍可能触发平台风控异常？
现代反自动化系统会同时交叉比对数十项客户端信号。最常见的原因是**多维信号自相矛盾**——例如出口 IP 位于美国但 JS `Intl` 时区仍暴露 `Asia/Shanghai`、声明为 macOS/iOS 却暴露了 Windows 独有的 `Direct3D11` WebGL 渲染器、或 WebKit 身份泄露了 Chromium 专属的 `navigator.userAgentData` / `deviceMemory`。详细排查条目见 [`docs/fingerprint-checklist.md`](./docs/fingerprint-checklist.md)。

---

## 开源许可与商标声明

本仓库源码基于 **[Apache License 2.0](./LICENSE)** 协议开源。有关「指纹浏览器」「ZWBrowser」品牌名称与图标的商标规范，请参阅 [`NOTICE`](./NOTICE)。
