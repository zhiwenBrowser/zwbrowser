/**
 * @fileoverview Strongly-Typed HTTP User-Agent Client Hints (Sec-CH-UA-*) Builder & Auditor.
 *
 * Ensures HTTP request headers (`Sec-CH-UA`, `Sec-CH-UA-Mobile`, `Sec-CH-UA-Platform`)
 * remain strictly coherent with JavaScript `navigator.userAgent` and `navigator.userAgentData`.
 *
 * Maintained by ZWBrowser Engineering Team (https://zwbrowser.com)
 * License: Apache-2.0
 */

export type SupportedPlatformBrand =
  | 'Windows'
  | 'macOS'
  | 'Android'
  | 'iOS'
  | 'HarmonyOS'
  | 'Linux';

export interface BrandVersionEntry {
  readonly brand: string;
  readonly version: string;
}

export interface ClientHintsSpec {
  readonly browserFamily: 'chromium' | 'webkit' | 'gecko';
  readonly majorVersion: number;
  readonly fullVersion: string;
  readonly platform: SupportedPlatformBrand;
  readonly platformVersion: string;
  readonly mobile: boolean;
  readonly architecture: 'x86' | 'arm' | '';
  readonly bitness: '64' | '32' | '';
  readonly model: string;
}

export interface SerializedClientHintHeaders {
  readonly 'Sec-CH-UA'?: string;
  readonly 'Sec-CH-UA-Mobile'?: '?0' | '?1';
  readonly 'Sec-CH-UA-Platform'?: string;
  readonly 'Sec-CH-UA-Platform-Version'?: string;
  readonly 'Sec-CH-UA-Arch'?: string;
  readonly 'Sec-CH-UA-Bitness'?: string;
  readonly 'Sec-CH-UA-Model'?: string;
  readonly 'Sec-CH-UA-Full-Version-List'?: string;
}

/**
 * Formats a structured list of brand/version pairs into an RFC 8941 Structured Header string.
 */
export function serializeBrandList(entries: ReadonlyArray<BrandVersionEntry>): string {
  return entries
    .map(item => `"${item.brand.replace(/"/g, '\\"')}";v="${item.version.replace(/"/g, '\\"')}"`)
    .join(', ');
}

/**
 * Builds low-entropy and high-entropy HTTP Client Hint headers for a profile specification.
 * Returns an empty object for WebKit / Gecko engines since sending `Sec-CH-UA` on Safari
 * or Firefox is an immediate cross-engine spoofing anomaly.
 */
export function buildCoherentClientHintHeaders(
  spec: ClientHintsSpec,
  includeHighEntropy = false
): SerializedClientHintHeaders {
  if (spec.browserFamily !== 'chromium') {
    return {};
  }

  const major = String(spec.majorVersion);
  const brands: BrandVersionEntry[] = [
    { brand: 'Not(A:Brand', version: '99' },
    { brand: 'Chromium', version: major },
    { brand: 'Google Chrome', version: major }
  ];

  const base: Record<string, string> = {
    'Sec-CH-UA': serializeBrandList(brands),
    'Sec-CH-UA-Mobile': spec.mobile ? '?1' : '?0',
    'Sec-CH-UA-Platform': `"${spec.platform}"`
  };

  if (includeHighEntropy) {
    const fullBrands: BrandVersionEntry[] = [
      { brand: 'Not(A:Brand', version: '99.0.0.0' },
      { brand: 'Chromium', version: spec.fullVersion },
      { brand: 'Google Chrome', version: spec.fullVersion }
    ];
    base['Sec-CH-UA-Platform-Version'] = `"${spec.platformVersion}"`;
    base['Sec-CH-UA-Arch'] = `"${spec.mobile ? '' : spec.architecture}"`;
    base['Sec-CH-UA-Bitness'] = `"${spec.bitness}"`;
    base['Sec-CH-UA-Model'] = `"${spec.mobile ? spec.model : ''}"`;
    base['Sec-CH-UA-Full-Version-List'] = serializeBrandList(fullBrands);
  }

  return base;
}

/**
 * Verifies whether incoming HTTP `Sec-CH-UA-*` headers contradict the `User-Agent` header.
 */
export function auditHttpClientHintHeaders(
  userAgent: string,
  headers: Record<string, string | undefined>
): string[] {
  const anomalies: string[] = [];
  const normalized: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (v !== undefined) normalized[k.toLowerCase()] = v.trim();
  }

  const hasSecChUa = Boolean(normalized['sec-ch-ua']);
  const isSafariWebKit = /Version\/\d+.*Safari\/\d+/i.test(userAgent) && !/Chrome\/|Chromium\/|Edg\//i.test(userAgent);
  const isFirefox = /Firefox\/\d+/i.test(userAgent);

  if ((isSafariWebKit || isFirefox) && hasSecChUa) {
    anomalies.push('WebKit/Gecko User-Agent must not send Chromium Sec-CH-UA HTTP headers.');
  }

  const secMobile = normalized['sec-ch-ua-mobile'];
  if (secMobile === '?0' && /\bMobile\b|iPhone|Android.*Mobile/i.test(userAgent)) {
    anomalies.push('Mobile User-Agent contradicts Sec-CH-UA-Mobile: ?0 header.');
  }
  if (secMobile === '?1' && /Windows NT|Macintosh/i.test(userAgent) && !/Mobile/i.test(userAgent)) {
    anomalies.push('Desktop User-Agent contradicts Sec-CH-UA-Mobile: ?1 header.');
  }

  const secPlatform = (normalized['sec-ch-ua-platform'] || '').replace(/^"|"$/g, '');
  if (secPlatform) {
    if (/Windows NT/i.test(userAgent) && secPlatform !== 'Windows') {
      anomalies.push(`Windows User-Agent contradicts Sec-CH-UA-Platform "${secPlatform}".`);
    }
    if (/Macintosh/i.test(userAgent) && secPlatform !== 'macOS') {
      anomalies.push(`macOS User-Agent contradicts Sec-CH-UA-Platform "${secPlatform}".`);
    }
    if (/Android/i.test(userAgent) && secPlatform !== 'Android') {
      anomalies.push(`Android User-Agent contradicts Sec-CH-UA-Platform "${secPlatform}".`);
    }
  }

  return anomalies;
}
