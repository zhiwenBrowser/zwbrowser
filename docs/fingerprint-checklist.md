# 多账号防关联与浏览器指纹自检排查清单

在日常运营多个电商铺位、社媒矩阵账号或进行隐私测试时，很多人在配置了独立代理 IP 后依然遇到“新号秒封”“频繁跳人机验证盾”或“同批账号连坐关联”。绝大多数情况下，问题并不出在单个参数，而出在**多维环境信号之间的自相矛盾**。

以下清单整理了主流平台风控最常校验的 6 类高危破绽及自查方法。

---

## 1. 代理出口 IP 国家与时区、语言栈跨洲穿帮（最高频）

**常见现象**：购买了美国或英国的独享纯净住宅 IP，一登录账号立刻触发风控审核。

**底层原因**：网页无需任何权限，仅通过一行 `Intl.DateTimeFormat().resolvedOptions().timeZone` 即可读取系统时区。如果 HTTP 请求来自美国洛杉矶 IP，但 JS 时区返回 `Asia/Shanghai`（东八区），同时 `navigator.language` 返回 `zh-CN`，风控模型会立即将其标记为跨区代理环境。

**排查标准**：
- 浏览器 IANA 时区必须与代理出口 IP 所在国家/州一致（例如美西 IP 对应 `America/Los_Angeles`）。
- `navigator.language`、`navigator.languages[0]` 与 HTTP 请求头 `Accept-Language` 三处必须同步一致。

---

## 2. 操作系统与 WebGL 显卡图形接口的物理悖论

**常见现象**：在 Windows 电脑上把浏览器 User-Agent 改成 MacBook 或 iPhone，结果比不改死得更快。

**底层原因**：网页可通过 `WEBGL_debug_renderer_info` 直接读取未遮蔽的硬件渲染器（`UNMASKED_RENDERER_WEBGL`）：
- **Direct3D11 是微软 Windows 独有的图形层**：如果一个自称 `Macintosh` 或 `iPhone` 的环境，WebGL 渲染器却暴露出 `ANGLE (NVIDIA GeForce ..., Direct3D11 ...)`，在物理硬件上 100% 不可能存在。
- **Apple GPU 仅存在于苹果硬件**：Windows 或 Android 环境下绝不可能出现 `Apple M3` 或 `Apple GPU`。
- **软渲染器暴露无头/虚拟机特征**：出现 `SwiftShader`、`llvmpipe` 或 `Basic Render Driver`，会被识别为云服务器或自动化无头容器。

---

## 3. 传统 User-Agent 与现代 Client Hints (`userAgentData`) 脱节

自 Chromium 90+ 引入 User-Agent Client Hints 后，网站不仅看 `navigator.userAgent`，还会并发检查 `navigator.userAgentData` 及 `Sec-CH-UA-Platform` 请求头：
- **跨内核伪装露馅**：Apple WebKit（Safari 及所有 iOS 浏览器）与 Firefox **从未实现** `navigator.userAgentData` 和 `navigator.deviceMemory`。如果用普通 Chromium 插件仅修改了 UA 字符串假装 iPhone Safari，却把这两个 Chromium 专属对象暴露给网页，会瞬间实锤伪装。
- **`MacIntel` 的历史兼容常识**：即使是搭载 M1/M2/M3/M4 芯片的 Apple Silicon Mac，主流浏览器出于 Web 兼容性，`navigator.platform` 依然固定返回 `"MacIntel"`。如果手动篡改为 `"MacARM"`，反而成了显眼的假指纹。

---

## 4. 移动端视口、像素比（DPR）与触控硬件点位矛盾

需要移动端环境时，单纯在桌面浏览器开启“移动设备仿真”往往遗漏以下硬件特征：
- **`navigator.maxTouchPoints`**：真实智能手机（Android / iPhone / 鸿蒙）的触控点数必大于 0（通常为 `5`），而桌面电脑通常为 `0`。
- **Retina 像素比（DPR）与 CSS 逻辑分辨率**：现代全面屏 iPhone 的 DPR 固定为 `3`（少数机型为 `2`），CSS 逻辑宽度在 `375px`～`440px` 之间；若报告 `1920x1080` 且 `DPR = 1`，会立即触发异常终端告警。
- 对于对移动端原生环境要求极高的场景，直接在 **Android、iOS 或鸿蒙真机**上使用具备多环境数据隔离与独立代理能力的移动端指纹浏览器，天然比桌面跨端模拟更稳妥。

---

## 5. WebRTC 绕过代理泄露真实局域网或本机公网 IP

即使配置了 HTTP 或 SOCKS5 代理，浏览器的 `RTCPeerConnection` 在进行 STUN / ICE 协商时，默认可能走系统直连 UDP 通道，把你的**国内真实宽带公网 IP** 或**同一局域网下多台办公电脑的内网 IP** 暴露给网页。

**排查标准**：打开目标环境访问指纹检测页（如 [https://zwbrowser.com/fingerprint/](https://zwbrowser.com/fingerprint/)），确认 WebRTC 检测项未出现你的真实 ISP 公网 IP 或未受保护的局域网地址。

---

## 6. Cookie 跨工具迁移中的 `Partitioned` 与有效期陷阱

从浏览器扩展（如 EditThisCookie）导出 JSON 迁移到独立环境时，需注意：
- 带有 CHIPS `Partitioned` 分区标记的第三方嵌入式 Cookie 与部分跨端独立存储容器不兼容，导入前应先行清洗剥离。
- 相对有效期（`Max-Age`）在跨天备份导入时应换算为标准 GMT `Expires` 绝对时间戳，避免已过期会话复活或时序异常。
- 可直接使用本仓库的 `src/cookie-converter.js` 或在线工作台完成本地离线清洗转换。
