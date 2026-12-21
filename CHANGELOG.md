# Changelog

本项目遵循 [语义化版本 2.0.0](https://semver.org/lang/zh-CN/) 规范。

## [1.0.0] - 2026-12-21

### 新增 (Added)
- **环境参数一致性校验引擎 (`src/consistency-validator.js`)**：支持系统平台与 User-Agent、`navigator.userAgentData` Client Hints、WebGL 显卡图形接口物理边界（Direct3D11 / Apple GPU / 移动 SoC）、屏幕分辨率像素比（DPR）与最大触控点位、以及 23 个国家/地区出口 IP 与 IANA 时区/语言的交叉一致性诊断。
- **多格式代理配置解析器 (`src/proxy-cleaner.js`)**：支持标准 URI（`socks5://` / `http://` / `https://`）、冒号分隔格式（`host:port:user:pass`）、空格分列及中英文键值配置块的本地内存解析、去重与标准化导出。
- **双向 Cookie 迁移转换协议 (`src/cookie-converter.js`)**：支持 EditThisCookie / Cookie-Editor 扩展 JSON、Netscape `cookies.txt` 与指纹浏览器 `llq-cookies` v1 格式（兼容客户端 `1.2.6+`）双向无损转换，自动剥离不兼容的 CHIPS `Partitioned` 属性并标准化 RFC 1123 `Expires`。
- **命令行工具与发行包校验脚本 (`cli/` & `scripts/`)**：提供 `zwbrowser-cli.js` 离线批处理入口，以及 Windows Authenticode 数字签名、macOS Gatekeeper 与 SHA-256 完整性校验脚本。
- **单元测试套件 (`test/toolkit.test.js`)**：基于 Node.js 内置 `node:test` 的零外部依赖回归测试。
