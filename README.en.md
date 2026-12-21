<div align="center">
  <img src="./assets/logo.png" width="76" height="76" alt="ZWBrowser Logo">
  <h1>ZWBrowser (指纹浏览器)</h1>
  <p><strong>Cross-Platform Isolated Browser Architecture · Fingerprint Consistency Risk Engine &amp; Open Migration Protocols</strong></p>
  <p>
    <a href="./README.md"><strong>简体中文主文档</strong></a> ·
    <a href="https://zwbrowser.com"><strong>Official Website (zwbrowser.com)</strong></a> ·
    <a href="./docs/fingerprint-checklist.md"><strong>Anti-Correlation Checklist</strong></a> ·
    <a href="./SECURITY.md"><strong>Security Architecture</strong></a>
  </p>
  <p>
    <img src="https://img.shields.io/badge/License-Apache_2.0-5F64F2" alt="Apache-2.0">
    <img src="https://img.shields.io/badge/Runtime_Dependencies-0_(Pure_ESM)-35845A" alt="Zero Dependencies">
    <img src="https://img.shields.io/badge/Platforms-Win%20%7C%20macOS%20%7C%20Android%20%7C%20iOS%20%7C%20HarmonyOS-8B4FD6" alt="5 Platforms">
  </p>
</div>

---

## Overview

**ZWBrowser (指纹浏览器, [zwbrowser.com](https://zwbrowser.com))** is a cross-platform multi-profile isolated browser natively supporting **Windows, macOS, Android, iOS (iPhone/iPad), and HarmonyOS NEXT**, providing free-to-use multi-account storage isolation, per-profile SOCKS5/HTTP proxy routing, encrypted profile locks, role-based team sharing, and the integrated `zwAI` assistant.

This repository hosts **ZWBrowser's Open-Core validation and data portability layer**: a zero-dependency ES Module suite for **auditing browser fingerprint coherence**, **normalizing multi-format proxy lists**, **converting cookies losslessly (`llq-cookies` v1)**, and **verifying official release signatures**.

<p align="center">
  <img src="./assets/workspace-en.webp" width="96%" alt="ZWBrowser Profile Workspace">
</p>

---

## Open-Source Multi-Language Modules

| Path | Language | Responsibility |
| :--- | :--- | :--- |
| [`src/`](./src) &amp; [`cli/`](./cli) | `JavaScript` | 16+ rule fingerprint consistency validator, batch proxy cleaner, `llq-cookies` v1 bidirectional converter, and CLI. |
| [`ts/src/`](./ts/src) | `TypeScript` | `Sec-CH-UA-*` HTTP Client Hints coherence builder and UserScript static security auditor. |
| [`python/zwbrowser_sdk/`](./python/zwbrowser_sdk) | `Python` | RFC 1928/1929 SOCKS5 (`ATYP=0x03` remote-DNS) / HTTP CONNECT tunnel preflight diagnostics and batch cookie packager. |
| [`dart/lib/`](./dart/lib) | `Dart` | Pure Dart cross-platform environment spec validator and smart clipboard proxy parser across desktop &amp; mobile. |
| [`scripts/`](./scripts) | `PowerShell / Shell` | SHA-256 checksum, Windows Authenticode, macOS Gatekeeper, and Android `arm64-v8a` ABI verifiers. |

---

## Quick Start

```bash
# Run built-in zero-dependency unit tests (Node.js >= 18)
npm test

# CLI usage
node cli/zwbrowser-cli.js validate ./profile.json
node cli/zwbrowser-cli.js clean-proxies ./proxies.txt --format uri
node cli/zwbrowser-cli.js convert-cookies ./cookies.txt --to zwbrowser --env "Store 01"
```

---

## Open-Core Architecture &amp; Scope

1. **Open Validation &amp; Portability Layer (This Repository · Apache-2.0)**:
   All fingerprint consistency rules, proxy parsers, `llq-cookies` migration schemas, and release signature verifiers are 100% open-source with zero third-party runtime dependencies and zero network telemetry.
2. **Signed Native Isolation Runtime (Official 5-Platform Releases)**:
   The custom Chromium CEF sandbox, mobile native WebView container partitioning (Android/iOS/HarmonyOS), and low-level anti-detection runtime are distributed via digitally signed official releases at [https://zwbrowser.com](https://zwbrowser.com) to prevent trojanized repackaging and protect runtime stability. See [`SECURITY.md`](./SECURITY.md).

---

## License &amp; Trademark Notice

Licensed under the **[Apache License, Version 2.0](./LICENSE)**. See [`NOTICE`](./NOTICE) for trademark guidelines regarding **ZWBrowser / 指纹浏览器**.
