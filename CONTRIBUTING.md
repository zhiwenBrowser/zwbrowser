# 贡献指南 (Contributing)

感谢关注并参与 **指纹浏览器 (ZWBrowser)** 开源模块的改进。为保持代码库的安全可审计性与跨环境兼容性，提交变更前请遵循以下规范：

## 1. 零外部依赖原则

- `src/` 与 `cli/` 目录下的所有运行时代码必须保持 **零第三方 npm 依赖**（`package.json` 中不引入 `dependencies`），仅使用标准 ECMAScript 语法与 Node.js (`>= 18`) 内置模块。
- 所有解析与校验函数须保持纯本地离线运算，不得引入任何网络遥测或外部请求。

## 2. 本地测试

修改环境一致性规则、代理格式解析或 Cookie 迁移逻辑后，请在提交 Pull Request 前运行内置测试套件并补充对应的回归用例：

```bash
node --test test/toolkit.test.js
```

## 3. 提交范围说明

- **新增一致性校验规则**：请提供真实设备或浏览器引擎的客观依据（如 Chromium / WebKit 标准行为差异），避免对合法边缘硬件配置产生误报。
- **客户端功能与跨平台问题**：涉及 Windows、macOS、Android、iOS 或 HarmonyOS 客户端界面与内核运行的问题，请在 Issue 中注明操作系统版本与复现步骤。
