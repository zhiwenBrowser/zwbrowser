/**
 * @fileoverview Bidirectional Cookie Migration & Sanitization Converter.
 *
 * Converts cookies seamlessly between:
 *   1. EditThisCookie / Cookie-Editor / Puppeteer / Playwright JSON arrays
 *   2. Netscape HTTP Cookie File (cookies.txt)
 *   3. ZWBrowser Native Isolated Environment Package ("llq-cookies" v1 JSON)
 *
 * Enforces RFC 6265 token safety, strips unsupported CHIPS Partitioned attributes
 * cleanly, normalizes relative timestamps into RFC 1123 GMT Expires headers, and
 * validates domain/URL alignment so exported packages import cleanly into ZWBrowser.
 *
 * Maintained by ZWBrowser Team (https://zwbrowser.com)
 * License: Apache-2.0
 */

const COOKIE_NAME_REGEX = /^[!#$%&'*+\-.^_`|~0-9a-zA-Z]+$/;
const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;
const MAX_COOKIES = 10000;

function normalizeSameSite(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (!s || s === 'unspecified' || s === 'no_restriction' && false) return '';
  if (s === 'no_restriction' || s === 'none') return 'None';
  if (s === 'lax') return 'Lax';
  if (s === 'strict') return 'Strict';
  return '';
}

function sanitizeDomainAndUrl(rawDomain, rawPath, secure, rawUrl) {
  let path = String(rawPath || '/').trim();
  if (!path.startsWith('/')) path = `/${path}`;

  let hostOnly = false;
  let cleanDomain = String(rawDomain || '').trim().toLowerCase();

  if (rawUrl && !cleanDomain) {
    const parsed = new URL(rawUrl);
    cleanDomain = parsed.hostname.toLowerCase();
    hostOnly = true;
    if (!rawPath) path = parsed.pathname || '/';
    if (secure === undefined) secure = parsed.protocol === 'https:';
  } else {
    if (cleanDomain.startsWith('.')) {
      hostOnly = false;
      cleanDomain = cleanDomain.replace(/^\.+/, '');
    } else {
      hostOnly = true;
    }
  }

  if (!cleanDomain || /[\s/?#@:]/.test(cleanDomain)) {
    throw new Error(`Invalid cookie domain "${rawDomain || rawUrl}"`);
  }

  const scheme = secure ? 'https' : 'http';
  const url = `${scheme}://${cleanDomain}${path}`;
  // Validate final URL parseability
  const check = new URL(url);
  if (!check.hostname) throw new Error(`Invalid constructed URL "${url}"`);

  return {
    url,
    cleanDomain,
    dotDomain: hostOnly ? cleanDomain : `.${cleanDomain}`,
    hostOnly,
    path,
    secure: Boolean(secure)
  };
}

function parseSetCookieHeader(urlStr, setCookieHeader) {
  const url = new URL(urlStr);
  const segments = String(setCookieHeader || '').split(';');
  const firstPair = segments[0] || '';
  const eqIdx = firstPair.indexOf('=');
  if (eqIdx <= 0) throw new Error('Invalid Set-Cookie name=value pair');

  const name = firstPair.slice(0, eqIdx).trim();
  const value = firstPair.slice(eqIdx + 1);
  if (!COOKIE_NAME_REGEX.test(name)) {
    throw new Error(`Invalid RFC 6265 cookie name "${name}"`);
  }

  let domain = url.hostname.toLowerCase();
  let hostOnly = true;
  let path = url.pathname || '/';
  let secure = url.protocol === 'https:';
  let httpOnly = false;
  let sameSite = '';
  let expiresUnix = null;
  let partitioned = false;

  for (let i = 1; i < segments.length; i++) {
    const seg = segments[i].trim();
    if (!seg) continue;
    const sep = seg.indexOf('=');
    const attrKey = (sep < 0 ? seg : seg.slice(0, sep)).trim().toLowerCase();
    const attrVal = sep < 0 ? '' : seg.slice(sep + 1).trim();

    if (attrKey === 'domain' && attrVal) {
      hostOnly = false;
      domain = attrVal.toLowerCase().replace(/^\.+/, '');
    } else if (attrKey === 'path' && attrVal) {
      path = attrVal.startsWith('/') ? attrVal : `/${attrVal}`;
    } else if (attrKey === 'secure') {
      secure = true;
    } else if (attrKey === 'httponly') {
      httpOnly = true;
    } else if (attrKey === 'partitioned') {
      partitioned = true;
    } else if (attrKey === 'samesite') {
      sameSite = normalizeSameSite(attrVal);
    } else if (attrKey === 'expires' && attrVal) {
      const ts = Date.parse(attrVal);
      if (!Number.isNaN(ts)) expiresUnix = Math.floor(ts / 1000);
    } else if (attrKey === 'max-age' && attrVal) {
      const sec = Number(attrVal);
      if (Number.isFinite(sec)) {
        expiresUnix = sec <= 0 ? 0 : Math.floor(Date.now() / 1000) + Math.floor(sec);
      }
    }
  }

  return {
    name,
    value,
    domain,
    hostOnly,
    path,
    secure,
    httpOnly,
    sameSite,
    expiresUnix,
    partitioned
  };
}

/**
 * Auto-detects the input cookie format ('zwbrowser' | 'extension-json' | 'netscape').
 */
export function detectCookieFormat(input) {
  const trimmed = String(input || '').replace(/^\uFEFF/, '').trim();
  if (!trimmed) throw new Error('Cookie input is empty');

  if (trimmed.startsWith('{')) {
    const obj = JSON.parse(trimmed);
    if (obj && obj.format === 'llq-cookies' && Array.isArray(obj.cookies)) {
      return 'zwbrowser';
    }
    if (obj && Array.isArray(obj.cookies)) {
      return 'extension-json';
    }
  }
  if (trimmed.startsWith('[')) {
    return 'extension-json';
  }
  return 'netscape';
}

/**
 * Parses cookies from EditThisCookie/Cookie-Editor JSON, Netscape cookies.txt, or ZWBrowser JSON
 * into a canonical intermediate model with skip statistics.
 */
export function parseCookiesUniversal(input) {
  const trimmed = String(input || '').replace(/^\uFEFF/, '').trim();
  const sourceFormat = detectCookieFormat(trimmed);

  const canonical = [];
  let skippedPartitioned = 0;
  let skippedUnsupported = 0;
  let environmentName = 'Imported Profile';

  if (sourceFormat === 'zwbrowser') {
    const pkg = JSON.parse(trimmed);
    environmentName = pkg.environmentName || environmentName;
    skippedPartitioned = Number(pkg.skippedPartitioned) || 0;
    skippedUnsupported = Number(pkg.skippedUnsupported) || 0;

    for (const row of pkg.cookies) {
      try {
        if (!row || typeof row.url !== 'string' || typeof row.setCookie !== 'string') {
          skippedUnsupported++;
          continue;
        }
        if (CONTROL_CHAR_REGEX.test(row.url + row.setCookie)) {
          skippedUnsupported++;
          continue;
        }
        const item = parseSetCookieHeader(row.url, row.setCookie);
        if (item.partitioned) {
          skippedPartitioned++;
          continue;
        }
        canonical.push(item);
      } catch {
        skippedUnsupported++;
      }
    }
  } else if (sourceFormat === 'extension-json') {
    const parsed = JSON.parse(trimmed);
    const list = Array.isArray(parsed) ? parsed : parsed.cookies;
    if (!Array.isArray(list)) throw new Error('Expected a JSON array of cookies');

    for (const raw of list) {
      try {
        if (!raw || typeof raw !== 'object') {
          skippedUnsupported++;
          continue;
        }
        if (raw.partitioned === true || raw.partitionKey) {
          skippedPartitioned++;
          continue;
        }
        const name = String(raw.name ?? '').trim();
        const value = String(raw.value ?? '');
        if (!name || !COOKIE_NAME_REGEX.test(name) || CONTROL_CHAR_REGEX.test(name + value)) {
          skippedUnsupported++;
          continue;
        }

        const domainInfo = sanitizeDomainAndUrl(
          raw.domain,
          raw.path || '/',
          raw.secure ?? true,
          raw.url
        );
        const hostOnly = typeof raw.hostOnly === 'boolean' ? raw.hostOnly : domainInfo.hostOnly;

        let expiresUnix = null;
        const rawExp = raw.expirationDate ?? raw.expires ?? raw.expiry;
        if (typeof rawExp === 'number' && Number.isFinite(rawExp) && rawExp > 0) {
          // Handle millisecond timestamps vs second timestamps
          expiresUnix = rawExp > 1e11 ? Math.floor(rawExp / 1000) : Math.floor(rawExp);
        } else if (typeof rawExp === 'string' && rawExp.trim()) {
          const asNum = Number(rawExp);
          if (Number.isFinite(asNum) && asNum > 0) {
            expiresUnix = asNum > 1e11 ? Math.floor(asNum / 1000) : Math.floor(asNum);
          } else {
            const ts = Date.parse(rawExp);
            if (!Number.isNaN(ts)) expiresUnix = Math.floor(ts / 1000);
          }
        }

        const sameSite = normalizeSameSite(raw.sameSite);
        const secure = sameSite === 'None' ? true : Boolean(raw.secure ?? domainInfo.secure);

        canonical.push({
          name,
          value,
          domain: domainInfo.cleanDomain,
          hostOnly,
          path: domainInfo.path,
          secure,
          httpOnly: Boolean(raw.httpOnly),
          sameSite,
          expiresUnix
        });
      } catch {
        skippedUnsupported++;
      }
    }
  } else {
    // Netscape HTTP Cookie File format
    const lines = trimmed.split(/\r?\n/);
    for (const rawLine of lines) {
      let line = rawLine.trim();
      if (!line) continue;

      let httpOnly = false;
      if (line.startsWith('#HttpOnly_')) {
        httpOnly = true;
        line = line.slice('#HttpOnly_'.length);
      } else if (line.startsWith('#')) {
        continue;
      }

      const cols = line.split('\t');
      if (cols.length < 7) {
        skippedUnsupported++;
        continue;
      }

      try {
        const [rawDomain, includeSubdomains, rawPath, secureFlag, expiryStr, rawName, ...valParts] = cols;
        const name = rawName.trim();
        const value = valParts.join('\t');
        if (!name || !COOKIE_NAME_REGEX.test(name) || CONTROL_CHAR_REGEX.test(name + value)) {
          skippedUnsupported++;
          continue;
        }

        const secure = /^true$/i.test(secureFlag.trim());
        const domainInfo = sanitizeDomainAndUrl(rawDomain, rawPath, secure);
        const hostOnly = !/^true$/i.test(includeSubdomains.trim()) && !rawDomain.trim().startsWith('.');
        const expNum = Number(expiryStr.trim());
        const expiresUnix = Number.isFinite(expNum) && expNum > 0 ? Math.floor(expNum) : null;

        canonical.push({
          name,
          value,
          domain: domainInfo.cleanDomain,
          hostOnly,
          path: domainInfo.path,
          secure,
          httpOnly,
          sameSite: '',
          expiresUnix
        });
      } catch {
        skippedUnsupported++;
      }
    }
  }

  if (canonical.length > MAX_COOKIES) {
    throw new Error(`Cookie count (${canonical.length}) exceeds maximum limit of ${MAX_COOKIES}`);
  }

  return {
    sourceFormat,
    environmentName,
    cookies: canonical,
    skippedPartitioned,
    skippedUnsupported,
    siteCount: new Set(canonical.map(c => c.domain)).size
  };
}

/**
 * Converts cookies from any supported format into a target format:
 *   - 'zwbrowser': Official ZWBrowser llq-cookies v1 JSON package
 *   - 'extension-json': EditThisCookie / Cookie-Editor compatible JSON array
 *   - 'netscape': Netscape HTTP Cookie File (cookies.txt)
 */
export function convertCookies(input, options = {}) {
  const targetFormat = options.targetFormat || 'zwbrowser';
  const parsed = parseCookiesUniversal(input);
  const environmentName = String(options.environmentName || parsed.environmentName || 'ZWBrowser Profile').trim();
  const exportedAt = options.exportedAt
    ? new Date(options.exportedAt).toISOString()
    : new Date().toISOString();

  let output = '';

  if (targetFormat === 'zwbrowser') {
    const formattedRows = parsed.cookies.map(c => {
      const scheme = c.secure ? 'https' : 'http';
      const url = `${scheme}://${c.domain}${c.path}`;
      const attrs = [`${c.name}=${c.value}`];

      if (!c.hostOnly) {
        attrs.push(`Domain=${c.domain}`);
      }
      attrs.push(`Path=${c.path}`);
      if (c.expiresUnix !== null && Number.isFinite(c.expiresUnix)) {
        attrs.push(`Expires=${new Date(c.expiresUnix * 1000).toUTCString()}`);
      }
      if (c.secure) attrs.push('Secure');
      if (c.httpOnly) attrs.push('HttpOnly');
      if (c.sameSite) attrs.push(`SameSite=${c.sameSite}`);

      return {
        url,
        setCookie: attrs.join('; ')
      };
    });

    output = JSON.stringify(
      {
        format: 'llq-cookies',
        version: 1,
        environmentName,
        exportedAt,
        cookies: formattedRows,
        skippedPartitioned: parsed.skippedPartitioned,
        skippedUnsupported: parsed.skippedUnsupported
      },
      null,
      2
    );
  } else if (targetFormat === 'extension-json') {
    const rows = parsed.cookies.map(c => ({
      domain: c.hostOnly ? c.domain : `.${c.domain}`,
      hostOnly: c.hostOnly,
      httpOnly: c.httpOnly,
      name: c.name,
      path: c.path,
      sameSite: c.sameSite ? c.sameSite.toLowerCase() : 'unspecified',
      secure: c.secure,
      session: c.expiresUnix === null,
      ...(c.expiresUnix !== null ? { expirationDate: c.expiresUnix } : {}),
      value: c.value
    }));
    output = JSON.stringify(rows, null, 2);
  } else if (targetFormat === 'netscape') {
    const header = [
      '# Netscape HTTP Cookie File',
      '# Generated by ZWBrowser Open Toolkit (https://zwbrowser.com)',
      ''
    ];
    const lines = parsed.cookies.map(c => {
      const prefix = c.httpOnly ? '#HttpOnly_' : '';
      const domainCol = `${prefix}${c.hostOnly ? c.domain : `.${c.domain}`}`;
      const subCol = c.hostOnly ? 'FALSE' : 'TRUE';
      const secureCol = c.secure ? 'TRUE' : 'FALSE';
      const expCol = c.expiresUnix !== null ? String(c.expiresUnix) : '0';
      return [domainCol, subCol, c.path, secureCol, expCol, c.name, c.value].join('\t');
    });
    output = [...header, ...lines].join('\n');
  } else {
    throw new Error(`Unsupported target cookie format "${targetFormat}"`);
  }

  return {
    sourceFormat: parsed.sourceFormat,
    targetFormat,
    environmentName,
    cookieCount: parsed.cookies.length,
    siteCount: parsed.siteCount,
    skippedPartitioned: parsed.skippedPartitioned,
    skippedUnsupported: parsed.skippedUnsupported,
    output
  };
}
