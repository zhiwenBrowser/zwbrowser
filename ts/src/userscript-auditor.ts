/**
 * @fileoverview Static Security & Isolation Auditor for Browser UserScripts.
 *
 * Inspects Tampermonkey / Greasemonkey compatible UserScripts before running them
 * inside isolated multi-account profiles—flagging overly broad `@match` wildcards,
 * dynamic remote code execution, and potential session/cookie exfiltration patterns.
 *
 * Maintained by ZWBrowser Engineering Team (https://zwbrowser.com)
 * License: Apache-2.0
 */

export type AuditSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export interface UserScriptMetadata {
  name: string;
  namespace?: string;
  version?: string;
  description?: string;
  matches: string[];
  includes: string[];
  connects: string[];
  grants: string[];
  requires: string[];
  runAt?: string;
}

export interface ScriptAuditFinding {
  code: string;
  severity: AuditSeverity;
  messageZh: string;
  messageEn: string;
}

export interface ScriptAuditReport {
  metadata: UserScriptMetadata;
  safeForStorefrontProfile: boolean;
  riskLevel: AuditSeverity;
  findings: ScriptAuditFinding[];
}

const BROAD_MATCH_PATTERNS = new Set([
  '*://*/*',
  'http://*/*',
  'https://*/*',
  '<all_urls>',
  '*'
]);

/**
 * Extracts `==UserScript==` metadata directives from a script source string.
 */
export function parseUserScriptHeader(source: string): UserScriptMetadata {
  const meta: UserScriptMetadata = {
    name: 'Unnamed Script',
    matches: [],
    includes: [],
    connects: [],
    grants: [],
    requires: []
  };

  const blockMatch = source.match(/\/\/\s*==UserScript==([\s\S]*?)\/\/\s*==\/UserScript==/);
  if (!blockMatch) return meta;

  const lines = blockMatch[1].split(/\r?\n/);
  for (const rawLine of lines) {
    const m = rawLine.match(/^\s*\/\/\s*@([\w-]+)\s+(.+?)\s*$/);
    if (!m) continue;
    const key = m[1].toLowerCase();
    const val = m[2].trim();

    switch (key) {
      case 'name':
        meta.name = val;
        break;
      case 'namespace':
        meta.namespace = val;
        break;
      case 'version':
        meta.version = val;
        break;
      case 'description':
        meta.description = val;
        break;
      case 'match':
        meta.matches.push(val);
        break;
      case 'include':
        meta.includes.push(val);
        break;
      case 'connect':
        meta.connects.push(val);
        break;
      case 'grant':
        meta.grants.push(val);
        break;
      case 'require':
        meta.requires.push(val);
        break;
      case 'run-at':
        meta.runAt = val;
        break;
    }
  }

  return meta;
}

/**
 * Performs static security analysis on a UserScript before enabling it in a store profile.
 */
export function auditUserScriptSafety(source: string): ScriptAuditReport {
  const metadata = parseUserScriptHeader(source);
  const findings: ScriptAuditFinding[] = [];

  const pushFinding = (
    code: string,
    severity: AuditSeverity,
    messageZh: string,
    messageEn: string
  ): void => {
    findings.push({ code, severity, messageZh, messageEn });
  };

  // 1. Overly broad URL scope check
  const allPatterns = [...metadata.matches, ...metadata.includes];
  if (allPatterns.length === 0) {
    pushFinding(
      'MISSING_MATCH_SCOPE',
      'medium',
      '脚本未声明 @match 生效域名范围，建议明确限定目标站点域名。',
      'Script lacks explicit @match rules; restrict execution to specific target domains.'
    );
  } else if (allPatterns.some(p => BROAD_MATCH_PATTERNS.has(p))) {
    pushFinding(
      'GLOBAL_WILDCARD_MATCH',
      'high',
      '脚本使用了全网通配符（如 *://*/*），会在所有打开的网页包括收款与邮箱页面注入执行。',
      'Global wildcard @match (*://*/*) allows execution across every visited site including billing pages.'
    );
  }

  // 2. Unpinned third-party @require scripts
  for (const reqUrl of metadata.requires) {
    if (!/^https:\/\//i.test(reqUrl)) {
      pushFinding(
        'INSECURE_REQUIRE_PROTOCOL',
        'critical',
        `外部依赖脚本未使用 HTTPS 安全传输：${reqUrl}`,
        `External @require URL does not use HTTPS: ${reqUrl}`
      );
    }
  }

  // 3. Privileged cross-origin network grants + wildcard @connect
  const hasPrivilegedXhr = metadata.grants.some(g =>
    g === 'GM_xmlhttpRequest' || g === 'GM.xmlHttpRequest'
  );
  if (hasPrivilegedXhr && (metadata.connects.includes('*') || metadata.connects.length === 0)) {
    pushFinding(
      'UNRESTRICTED_CROSS_ORIGIN_XHR',
      'high',
      '脚本申请了跨域网络权限（GM_xmlhttpRequest）但未通过 @connect 锁定白名单域名。',
      'Privileged cross-origin XHR granted without a strict @connect domain allowlist.'
    );
  }

  // 4. Sensitive credential / cookie access combined with outbound network calls
  const readsSensitiveStorage = /\bdocument\.cookie\b|\blocalStorage\b|\bsessionStorage\b|GM_cookie/.test(source);
  const sendsNetworkData = /\bfetch\s*\(|\bXMLHttpRequest\b|\bnavigator\.sendBeacon\b|GM_xmlhttpRequest|new\s+WebSocket\s*\(/.test(source);

  if (readsSensitiveStorage && sendsNetworkData) {
    pushFinding(
      'CREDENTIAL_EXFILTRATION_RISK',
      'critical',
      '检测到脚本同时读取了 Cookie / 本地存储并发起外部网络请求，在核心店铺环境中启用前请人工审计是否存在会话外传风险。',
      'Script accesses cookies/storage while issuing network requests; audit carefully for potential session exfiltration.'
    );
  }

  // 5. Dynamic code evaluation
  if (/\beval\s*\(|new\s+Function\s*\(/.test(source)) {
    pushFinding(
      'DYNAMIC_CODE_EVAL',
      'high',
      '检测到 eval() 或 new Function() 动态代码执行，可能隐藏混淆逻辑。',
      'Dynamic code execution via eval() or new Function() detected.'
    );
  }

  const rank: Record<AuditSeverity, number> = {
    info: 0,
    low: 1,
    medium: 2,
    high: 3,
    critical: 4
  };

  let riskLevel: AuditSeverity = 'info';
  for (const f of findings) {
    if (rank[f.severity] > rank[riskLevel]) {
      riskLevel = f.severity;
    }
  }

  return {
    metadata,
    safeForStorefrontProfile: rank[riskLevel] < rank.high,
    riskLevel,
    findings
  };
}
