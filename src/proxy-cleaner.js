/**
 * @fileoverview Multi-format Proxy Batch Parser, Deduplicator, and Formatter.
 *
 * Normalizes messy proxy vendor outputs (URI, host:port:user:pass, scheme://host:port:user:pass,
 * whitespace-delimited columns, and Chinese/English labeled clipboard blocks) into clean
 * ZWBrowser-compatible import formats.
 *
 * Credentials remain strictly in local memory and are never transmitted over the network.
 *
 * Maintained by ZWBrowser Team (https://zwbrowser.com)
 * License: Apache-2.0
 */

const LABEL_ALIASES = Object.freeze({
  ip: 'host',
  host: 'host',
  hostname: 'host',
  server: 'host',
  address: 'host',
  serveraddress: 'host',
  proxyhost: 'host',
  'ip地址': 'host',
  '地址': 'host',
  '服务器': 'host',
  '服务器地址': 'host',
  '代理ip': 'host',
  '代理地址': 'host',
  port: 'port',
  serverport: 'port',
  proxyport: 'port',
  '端口': 'port',
  '端口号': 'port',
  user: 'username',
  username: 'username',
  account: 'username',
  '用户名': 'username',
  '用户': 'username',
  '账号': 'username',
  '帐号': 'username',
  password: 'password',
  passwd: 'password',
  pwd: 'password',
  pass: 'password',
  '密码': 'password',
  protocol: 'scheme',
  scheme: 'scheme',
  type: 'scheme',
  mode: 'scheme',
  '协议': 'scheme',
  '类型': 'scheme',
  '代理类型': 'scheme'
});

const VALID_SCHEMES = new Set(['http', 'https', 'socks5', 'socks']);

function normalizeKey(raw) {
  return String(raw || '').toLowerCase().replace(/[\s_-]+/g, '');
}

function normalizeScheme(raw, fallback = 'socks5') {
  const s = String(raw || fallback).trim().toLowerCase();
  if (s === 'socks') return 'socks5';
  if (VALID_SCHEMES.has(s)) return s;
  throw new Error(`Unsupported proxy protocol "${raw}" (expected http, https, or socks5)`);
}

function validateHostAndPort(hostRaw, portRaw) {
  let host = String(hostRaw || '').trim();
  if (!host) throw new Error('Missing proxy host');

  // Unwrap IPv6 brackets for uniform storage, re-wrap when formatting URI/colon
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.slice(1, -1);
  }
  if (/[\s/?#@]/.test(host)) {
    throw new Error(`Invalid characters in proxy host "${host}"`);
  }

  const portStr = String(portRaw ?? '').trim();
  if (!/^\d{1,5}$/.test(portStr)) {
    throw new Error(`Invalid proxy port "${portRaw}"`);
  }
  const port = Number(portStr);
  if (port < 1 || port > 65535) {
    throw new Error(`Proxy port out of range (1-65535): ${port}`);
  }
  return { host, port };
}

function formatHostForAuthority(host) {
  return host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
}

/**
 * Formats a normalized proxy entry into URI or colon format.
 */
export function formatProxyEntry(entry, format = 'uri') {
  const scheme = normalizeScheme(entry.scheme, 'socks5');
  const hostAuth = formatHostForAuthority(entry.host);
  const user = entry.username || '';
  const pass = entry.password || '';

  if (format === 'colon') {
    return user || pass
      ? `${hostAuth}:${entry.port}:${user}:${pass}`
      : `${hostAuth}:${entry.port}`;
  }

  // Standard RFC 3986 URI format
  const authPart = user || pass
    ? `${encodeURIComponent(user)}:${encodeURIComponent(pass)}@`
    : '';
  const remarkPart = entry.name ? `#${encodeURIComponent(entry.name)}` : '';
  return `${scheme}://${authPart}${hostAuth}:${entry.port}${remarkPart}`;
}

/**
 * Parses a single proxy line (URI, scheme://host:port:user:pass, host:port:user:pass, or whitespace columns).
 */
export function parseSingleProxyLine(rawLine, options = {}) {
  const defaultScheme = normalizeScheme(options.defaultScheme || 'socks5');
  let text = String(rawLine || '').trim();
  if (!text) return null;

  let name = '';
  // Extract trailing #remark if present
  const hashIdx = text.indexOf('#');
  if (hashIdx > 0) {
    const rawRemark = text.slice(hashIdx + 1).trim();
    text = text.slice(0, hashIdx).trim();
    try {
      name = decodeURIComponent(rawRemark);
    } catch {
      name = rawRemark;
    }
  }

  // Case 1: scheme://host:port:user:pass (common proxy vendor hybrid format)
  const schemeColonMatch = text.match(/^(https?|socks5?|socks):\/\/(\[[^\]]+\]|[^:/@\s]+):(\d{1,5}):([^:@/\s]+):([^@\s]*)$/i);
  if (schemeColonMatch) {
    const scheme = normalizeScheme(schemeColonMatch[1], defaultScheme);
    const { host, port } = validateHostAndPort(schemeColonMatch[2], schemeColonMatch[3]);
    return {
      scheme,
      host,
      port,
      username: schemeColonMatch[4],
      password: schemeColonMatch[5],
      name
    };
  }

  // Case 2: Standard URI with :// (e.g. socks5://user:pass@host:port or http://host:port)
  if (text.includes('://')) {
    let url;
    try {
      url = new URL(text);
    } catch {
      throw new Error('Malformed proxy URI');
    }
    const scheme = normalizeScheme(url.protocol.replace(/:$/, ''), defaultScheme);
    if (!url.port) {
      throw new Error('Proxy URI must specify an explicit port');
    }
    const { host, port } = validateHostAndPort(url.hostname, url.port);
    return {
      scheme,
      host,
      port,
      username: url.username ? decodeURIComponent(url.username) : '',
      password: url.password ? decodeURIComponent(url.password) : '',
      name
    };
  }

  // Case 3: user:pass@host:port (without scheme)
  if (text.includes('@')) {
    let url;
    try {
      url = new URL(`${defaultScheme}://${text}`);
    } catch {
      throw new Error('Malformed user:pass@host:port endpoint');
    }
    if (!url.port) throw new Error('Proxy endpoint must include an explicit port');
    const { host, port } = validateHostAndPort(url.hostname, url.port);
    return {
      scheme: defaultScheme,
      host,
      port,
      username: url.username ? decodeURIComponent(url.username) : '',
      password: url.password ? decodeURIComponent(url.password) : '',
      name
    };
  }

  // Case 4: Whitespace-separated columns (e.g., "socks5 1.2.3.4 1080 user pass" or "1.2.3.4 1080 user pass")
  const tokens = text.split(/\s+/);
  if (tokens.length >= 2) {
    const firstIsScheme = VALID_SCHEMES.has(tokens[0].toLowerCase());
    const offset = firstIsScheme ? 1 : 0;
    const remain = tokens.length - offset;
    if ((remain === 2 || remain === 4) && /^\d{1,5}$/.test(tokens[offset + 1])) {
      const scheme = firstIsScheme ? normalizeScheme(tokens[0], defaultScheme) : defaultScheme;
      const { host, port } = validateHostAndPort(tokens[offset], tokens[offset + 1]);
      return {
        scheme,
        host,
        port,
        username: remain === 4 ? tokens[offset + 2] : '',
        password: remain === 4 ? tokens[offset + 3] : '',
        name
      };
    }
  }

  // Case 5: Colon-separated host:port or host:port:user:pass (supports [IPv6]:port:user:pass)
  const colonMatch = text.match(/^(\[[^\]]+\]|[^:\s]+):(\d{1,5})(?::([^:]*)(?::(.*))?)?$/);
  if (colonMatch) {
    const { host, port } = validateHostAndPort(colonMatch[1], colonMatch[2]);
    const username = colonMatch[3] ?? '';
    const password = colonMatch[4] ?? '';
    if ((username && !password && colonMatch[4] === undefined)) {
      throw new Error('Incomplete credentials in host:port:user:pass format');
    }
    return {
      scheme: defaultScheme,
      host,
      port,
      username,
      password,
      name
    };
  }

  throw new Error('Unrecognized proxy line format');
}

function tryParseLabeledBlock(lines, defaultScheme) {
  const aliasKeys = Object.keys(LABEL_ALIASES).sort((a, b) => b.length - a.length);
  const escaped = aliasKeys.map(k => k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|');
  const labelRegex = new RegExp(`^(${escaped})(?:[ \\t]*[:：=][ \\t]*|[ \\t]+)(.*)$`, 'i');

  const fields = {};
  let matchedCount = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith('#') || line.startsWith('//')) continue;
    const m = line.match(labelRegex);
    const bareAlias = LABEL_ALIASES[normalizeKey(line.replace(/[:：=]$/, ''))];
    if (!m && !bareAlias) return null;

    matchedCount++;
    const canonical = m ? LABEL_ALIASES[normalizeKey(m[1])] : bareAlias;
    let value = m ? m[2].trim() : '';
    if (!value && i + 1 < lines.length) {
      value = lines[++i].trim();
    }
    fields[canonical] = value;
  }

  if (matchedCount < 2 || !fields.host || !fields.port) return null;
  const scheme = normalizeScheme(fields.scheme || defaultScheme, defaultScheme);
  const { host, port } = validateHostAndPort(fields.host, fields.port);
  return {
    scheme,
    host,
    port,
    username: fields.username || '',
    password: fields.password || '',
    name: ''
  };
}

/**
 * Batch cleans, validates, deduplicates, and converts a block of proxy text.
 *
 * @param {string} input
 * @param {object} [options]
 * @param {'socks5'|'http'|'https'} [options.defaultScheme='socks5']
 * @param {'uri'|'colon'|'json'} [options.outputFormat='uri']
 * @param {boolean} [options.deduplicate=true]
 */
export function cleanProxyBatch(input, options = {}) {
  const defaultScheme = normalizeScheme(options.defaultScheme || 'socks5');
  const outputFormat = options.outputFormat || 'uri';
  const deduplicate = options.deduplicate !== false;
  const raw = String(input || '').trim();

  if (!raw) {
    return {
      entries: [],
      duplicatesRemoved: 0,
      errors: [],
      formattedOutput: ''
    };
  }

  const parsedEntries = [];
  const errors = [];

  // JSON array or single JSON object support
  if (raw.startsWith('[') || raw.startsWith('{')) {
    try {
      const json = JSON.parse(raw);
      const list = Array.isArray(json) ? json : [json];
      list.forEach((item, idx) => {
        try {
          if (!item || typeof item !== 'object') throw new Error('Expected proxy JSON object');
          const scheme = normalizeScheme(item.scheme || item.protocol || item.type || item.mode || defaultScheme, defaultScheme);
          const { host, port } = validateHostAndPort(item.host || item.ip || item.server, item.port);
          parsedEntries.push({
            lineNumber: idx + 1,
            scheme,
            host,
            port,
            username: String(item.username || item.user || item.account || ''),
            password: String(item.password || item.pass || item.pwd || ''),
            name: String(item.name || item.remark || '')
          });
        } catch (err) {
          errors.push({ lineNumber: idx + 1, rawLine: JSON.stringify(item), message: err.message });
        }
      });
    } catch (err) {
      errors.push({ lineNumber: 1, rawLine: raw.slice(0, 80), message: `Invalid JSON: ${err.message}` });
    }
  } else {
    const rawLines = raw.split(/\r?\n/);
    const nonEmptyLines = rawLines.filter(l => l.trim() && !l.trim().startsWith('//'));
    const singleLabeled = tryParseLabeledBlock(nonEmptyLines, defaultScheme);

    if (singleLabeled) {
      parsedEntries.push({ lineNumber: 1, ...singleLabeled });
    } else {
      rawLines.forEach((line, index) => {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) return;
        try {
          const entry = parseSingleProxyLine(trimmed, { defaultScheme });
          if (entry) {
            parsedEntries.push({ lineNumber: index + 1, ...entry });
          }
        } catch (err) {
          errors.push({ lineNumber: index + 1, rawLine: trimmed, message: err.message });
        }
      });
    }
  }

  const seen = new Set();
  const entries = [];
  let duplicatesRemoved = 0;

  for (const item of parsedEntries) {
    const fingerprintKey = `${item.scheme}://${item.host.toLowerCase()}:${item.port}:${item.username}:${item.password}`;
    if (deduplicate && seen.has(fingerprintKey)) {
      duplicatesRemoved++;
      continue;
    }
    seen.add(fingerprintKey);
    entries.push({
      ...item,
      uri: formatProxyEntry(item, 'uri'),
      colon: formatProxyEntry(item, 'colon')
    });
  }

  let formattedOutput = '';
  if (outputFormat === 'json') {
    formattedOutput = JSON.stringify(
      entries.map(({ scheme, host, port, username, password, name }) => ({
        scheme,
        host,
        port,
        ...(username ? { username } : {}),
        ...(password ? { password } : {}),
        ...(name ? { name } : {})
      })),
      null,
      2
    );
  } else if (outputFormat === 'colon') {
    formattedOutput = entries.map(e => e.colon).join('\n');
  } else {
    formattedOutput = entries.map(e => e.uri).join('\n');
  }

  return {
    entries,
    duplicatesRemoved,
    errors,
    formattedOutput
  };
}
