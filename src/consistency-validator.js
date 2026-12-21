/**
 * @fileoverview Browser Fingerprint Profile Consistency & Anti-Fraud Risk Validator.
 *
 * Evaluates whether a set of browser environment signals (User-Agent, Client Hints,
 * Platform, WebGL GPU, Screen/DPR, Touch, Hardware APIs, Timezone, Languages, and
 * Proxy GeoIP) is physically and geographically coherent in the real world.
 *
 * Maintained by ZWBrowser Team (https://zwbrowser.com)
 * License: Apache-2.0
 */

const COUNTRY_GEO_RULES = Object.freeze({
  US: {
    nameZh: '美国',
    nameEn: 'United States',
    timezones: ['America/New_York', 'America/Chicago', 'America/Denver', 'America/Phoenix', 'America/Los_Angeles', 'America/Anchorage', 'Pacific/Honolulu', 'America/Detroit', 'America/Indiana/Indianapolis', 'America/Boise'],
    tzPrefixes: ['America/', 'Pacific/Honolulu'],
    primaryLangs: ['en']
  },
  GB: {
    nameZh: '英国',
    nameEn: 'United Kingdom',
    timezones: ['Europe/London'],
    tzPrefixes: ['Europe/London'],
    primaryLangs: ['en']
  },
  CA: {
    nameZh: '加拿大',
    nameEn: 'Canada',
    timezones: ['America/Toronto', 'America/Vancouver', 'America/Edmonton', 'America/Winnipeg', 'America/Halifax', 'America/St_Johns'],
    tzPrefixes: ['America/'],
    primaryLangs: ['en', 'fr']
  },
  AU: {
    nameZh: '澳大利亚',
    nameEn: 'Australia',
    timezones: ['Australia/Sydney', 'Australia/Melbourne', 'Australia/Brisbane', 'Australia/Perth', 'Australia/Adelaide', 'Australia/Darwin', 'Australia/Hobart'],
    tzPrefixes: ['Australia/'],
    primaryLangs: ['en']
  },
  DE: {
    nameZh: '德国',
    nameEn: 'Germany',
    timezones: ['Europe/Berlin', 'Europe/Busingen'],
    tzPrefixes: ['Europe/Berlin'],
    primaryLangs: ['de', 'en']
  },
  FR: {
    nameZh: '法国',
    nameEn: 'France',
    timezones: ['Europe/Paris'],
    tzPrefixes: ['Europe/Paris'],
    primaryLangs: ['fr', 'en']
  },
  ES: {
    nameZh: '西班牙',
    nameEn: 'Spain',
    timezones: ['Europe/Madrid', 'Atlantic/Canary'],
    tzPrefixes: ['Europe/Madrid', 'Atlantic/Canary'],
    primaryLangs: ['es', 'en']
  },
  IT: {
    nameZh: '意大利',
    nameEn: 'Italy',
    timezones: ['Europe/Rome'],
    tzPrefixes: ['Europe/Rome'],
    primaryLangs: ['it', 'en']
  },
  NL: {
    nameZh: '荷兰',
    nameEn: 'Netherlands',
    timezones: ['Europe/Amsterdam'],
    tzPrefixes: ['Europe/Amsterdam'],
    primaryLangs: ['nl', 'en']
  },
  JP: {
    nameZh: '日本',
    nameEn: 'Japan',
    timezones: ['Asia/Tokyo'],
    tzPrefixes: ['Asia/Tokyo'],
    primaryLangs: ['ja', 'en']
  },
  KR: {
    nameZh: '韩国',
    nameEn: 'South Korea',
    timezones: ['Asia/Seoul'],
    tzPrefixes: ['Asia/Seoul'],
    primaryLangs: ['ko', 'en']
  },
  SG: {
    nameZh: '新加坡',
    nameEn: 'Singapore',
    timezones: ['Asia/Singapore'],
    tzPrefixes: ['Asia/Singapore'],
    primaryLangs: ['en', 'zh', 'ms']
  },
  MY: {
    nameZh: '马来西亚',
    nameEn: 'Malaysia',
    timezones: ['Asia/Kuala_Lumpur', 'Asia/Kuching'],
    tzPrefixes: ['Asia/Kuala_Lumpur', 'Asia/Kuching'],
    primaryLangs: ['ms', 'en', 'zh']
  },
  TH: {
    nameZh: '泰国',
    nameEn: 'Thailand',
    timezones: ['Asia/Bangkok'],
    tzPrefixes: ['Asia/Bangkok'],
    primaryLangs: ['th', 'en']
  },
  VN: {
    nameZh: '越南',
    nameEn: 'Vietnam',
    timezones: ['Asia/Ho_Chi_Minh', 'Asia/Saigon'],
    tzPrefixes: ['Asia/Ho_Chi_Minh', 'Asia/Saigon'],
    primaryLangs: ['vi', 'en']
  },
  ID: {
    nameZh: '印度尼西亚',
    nameEn: 'Indonesia',
    timezones: ['Asia/Jakarta', 'Asia/Makassar', 'Asia/Jayapura'],
    tzPrefixes: ['Asia/Jakarta', 'Asia/Makassar', 'Asia/Jayapura'],
    primaryLangs: ['id', 'en']
  },
  PH: {
    nameZh: '菲律宾',
    nameEn: 'Philippines',
    timezones: ['Asia/Manila'],
    tzPrefixes: ['Asia/Manila'],
    primaryLangs: ['en', 'fil', 'tl']
  },
  BR: {
    nameZh: '巴西',
    nameEn: 'Brazil',
    timezones: ['America/Sao_Paulo', 'America/Manaus', 'America/Fortaleza', 'America/Recife', 'America/Bahia'],
    tzPrefixes: ['America/'],
    primaryLangs: ['pt', 'en']
  },
  MX: {
    nameZh: '墨西哥',
    nameEn: 'Mexico',
    timezones: ['America/Mexico_City', 'America/Cancun', 'America/Monterrey', 'America/Tijuana'],
    tzPrefixes: ['America/'],
    primaryLangs: ['es', 'en']
  },
  AE: {
    nameZh: '阿联酋',
    nameEn: 'United Arab Emirates',
    timezones: ['Asia/Dubai'],
    tzPrefixes: ['Asia/Dubai'],
    primaryLangs: ['ar', 'en']
  },
  HK: {
    nameZh: '中国香港',
    nameEn: 'Hong Kong',
    timezones: ['Asia/Hong_Kong'],
    tzPrefixes: ['Asia/Hong_Kong'],
    primaryLangs: ['zh', 'en']
  },
  TW: {
    nameZh: '中国台湾',
    nameEn: 'Taiwan',
    timezones: ['Asia/Taipei'],
    tzPrefixes: ['Asia/Taipei'],
    primaryLangs: ['zh', 'en']
  },
  CN: {
    nameZh: '中国大陆',
    nameEn: 'Mainland China',
    timezones: ['Asia/Shanghai', 'Asia/Urumqi', 'Asia/Chongqing'],
    tzPrefixes: ['Asia/Shanghai', 'Asia/Urumqi', 'Asia/Chongqing'],
    primaryLangs: ['zh']
  }
});

const SEVERITY_DEDUCTIONS = Object.freeze({
  critical: 38,
  high: 22,
  medium: 12,
  low: 5
});

/**
 * Infers the declared OS and browser engine family from a User-Agent string.
 * @param {string} userAgent
 */
export function parseUserAgentFacts(userAgent = '') {
  const ua = String(userAgent || '').trim();
  const isHarmony = /OpenHarmony|HarmonyOS|ArkWeb/i.test(ua);
  const isIPhone = /iPhone/i.test(ua);
  const isIPad = /iPad/i.test(ua);
  const isIOS = isIPhone || isIPad || /CPU (?:iPhone )?OS \d+_\d+/i.test(ua);
  const isAndroid = /Android/i.test(ua) && !isHarmony;
  const isWindows = /Windows NT/i.test(ua);
  const isMac = /Macintosh|Mac OS X/i.test(ua) && !isIOS;
  const isLinuxDesktop = /X11;\s*(?:Ubuntu;\s*)?Linux/i.test(ua) && !isAndroid && !isHarmony;

  let osFamily = 'unknown';
  if (isHarmony) osFamily = 'harmonyos';
  else if (isIPhone) osFamily = 'iphone';
  else if (isIPad || isIOS) osFamily = 'ipad';
  else if (isAndroid) osFamily = 'android';
  else if (isWindows) osFamily = 'windows';
  else if (isMac) osFamily = 'macos';
  else if (isLinuxDesktop) osFamily = 'linux';

  const isMobileToken = /\bMobile\b/i.test(ua);
  const isMobileDevice = osFamily === 'iphone' || osFamily === 'android' || (osFamily === 'harmonyos' && /Phone|Mobile/i.test(ua));
  const isTabletDevice = osFamily === 'ipad' || (/Android/i.test(ua) && !isMobileToken);
  const isDesktopDevice = osFamily === 'windows' || osFamily === 'macos' || osFamily === 'linux';

  let engine = 'unknown';
  if (isIOS) {
    engine = 'webkit'; // All real iOS/iPadOS browsers run on Apple WebKit
  } else if (/Firefox\/\d+/i.test(ua)) {
    engine = 'gecko';
  } else if (/Chrome\/\d+|CriOS\/\d+|Edg\/\d+|ArkWeb\/\d+/i.test(ua)) {
    engine = 'chromium';
  } else if (/Version\/\d+.*Safari\/\d+/i.test(ua)) {
    engine = 'webkit';
  }

  return {
    osFamily,
    engine,
    isMobileToken,
    isMobileDevice,
    isTabletDevice,
    isDesktopDevice
  };
}

/**
 * Validates a browser fingerprint profile and returns a structured bilingual risk report.
 *
 * @param {object} profile
 * @param {string} profile.userAgent
 * @param {string} [profile.platform] - navigator.platform
 * @param {'desktop'|'mobile'|'tablet'|'auto'} [profile.deviceCategory='auto']
 * @param {string} [profile.webglVendor] - UNMASKED_VENDOR_WEBGL
 * @param {string} [profile.webglRenderer] - UNMASKED_RENDERER_WEBGL
 * @param {number} [profile.screenWidth]
 * @param {number} [profile.screenHeight]
 * @param {number} [profile.devicePixelRatio]
 * @param {number} [profile.maxTouchPoints]
 * @param {number} [profile.hardwareConcurrency]
 * @param {number|null|undefined} [profile.deviceMemory] - null/undefined if API unsupported
 * @param {string} [profile.language] - navigator.language
 * @param {string[]} [profile.languages] - navigator.languages
 * @param {string} [profile.timezone] - IANA timezone, e.g. "America/New_York"
 * @param {string} [profile.ipCountry] - 2-letter ISO country code of exit IP, e.g. "US"
 * @param {boolean} [profile.webdriver] - navigator.webdriver
 * @param {boolean} [profile.webrtcLeak] - true if WebRTC leaks local or mismatched public IP
 * @param {object|null} [profile.userAgentData] - navigator.userAgentData snapshot
 */
export function validateFingerprintConsistency(profile = {}) {
  const issues = [];
  const addIssue = (code, severity, category, titleZh, titleEn, detailZh, detailEn, fixZh, fixEn) => {
    issues.push({
      code,
      severity,
      category,
      title: { zh: titleZh, en: titleEn },
      detail: { zh: detailZh, en: detailEn },
      remediation: { zh: fixZh, en: fixEn }
    });
  };

  const ua = String(profile.userAgent || '').trim();
  if (!ua) {
    addIssue(
      'UA_MISSING',
      'critical',
      'identity',
      '缺少 User-Agent 标识',
      'Missing User-Agent String',
      '未提供有效的 User-Agent，任何网站风控都会立即拦截空标识请求。',
      'User-Agent is empty. Anti-bot gateways immediately block empty UA requests.',
      '配置与目标设备系统匹配的真实浏览器 User-Agent。',
      'Configure a realistic browser User-Agent matching the target OS.'
    );
  }

  const uaFacts = parseUserAgentFacts(ua);
  const platform = String(profile.platform || '').trim();
  const deviceCategory = profile.deviceCategory || 'auto';

  // 1. Device template vs UA Mobile token
  if (deviceCategory === 'desktop' && uaFacts.isMobileToken) {
    addIssue(
      'DESKTOP_WITH_MOBILE_UA',
      'high',
      'identity',
      '桌面设备环境使用了手机端 User-Agent',
      'Desktop Device Category Paired with Mobile User-Agent',
      '设备类型设为电脑桌面端，但 User-Agent 包含 Mobile 手机标记，视口行为与触控事件极易穿帮。',
      'Profile targets a desktop form factor, but the User-Agent carries a Mobile token.',
      '桌面环境请使用 Windows / macOS 桌面浏览器标识，或改用移动端隔离环境。',
      'Use a desktop Windows/macOS User-Agent, or switch to a mobile profile.'
    );
  }
  if (deviceCategory === 'mobile' && ua && !uaFacts.isMobileToken && uaFacts.osFamily !== 'iphone') {
    addIssue(
      'MOBILE_MISSING_MOBILE_TOKEN',
      'medium',
      'identity',
      '手机设备环境缺少 Mobile 标识',
      'Mobile Profile Missing "Mobile" Token in User-Agent',
      '设备类型设为手机，但 User-Agent 未包含标准 Mobile 字段。',
      'Profile targets a smartphone, but the User-Agent lacks the standard Mobile token.',
      '为 Android / iOS / 鸿蒙手机环境选用带 Mobile 标记的标准机型模板。',
      'Select a smartphone User-Agent template that includes the Mobile token.'
    );
  }

  // 2. navigator.platform vs User-Agent OS consistency
  if (ua && platform) {
    if (uaFacts.osFamily === 'windows' && !/^Win(?:32|64)$/i.test(platform)) {
      addIssue(
        'PLATFORM_MISMATCH_WINDOWS',
        'critical',
        'identity',
        'Windows User-Agent 与 navigator.platform 严重冲突',
        'Windows User-Agent Conflicts with navigator.platform',
        `User-Agent 声明为 Windows，但 navigator.platform 报告为 "${platform}"（现代 Windows 浏览器标准值为 "Win32"）。`,
        `User-Agent declares Windows, while navigator.platform reports "${platform}" (standard modern Windows browsers report "Win32").`,
        '将 navigator.platform 统一对齐为 "Win32"。',
        'Align navigator.platform to "Win32".'
      );
    } else if (uaFacts.osFamily === 'macos' && platform !== 'MacIntel') {
      addIssue(
        'PLATFORM_MISMATCH_MACOS',
        'critical',
        'identity',
        'macOS User-Agent 与 navigator.platform 不一致',
        'macOS User-Agent Conflicts with navigator.platform',
        `User-Agent 声明为 macOS，但 navigator.platform 为 "${platform}"。注意：即使是 Apple Silicon (M1~M4) 芯片，主流浏览器出于兼容性仍固定返回 "MacIntel"，手填 MacARM 等值反而属于伪造破绽。`,
        `User-Agent declares macOS, while navigator.platform is "${platform}". Note: even on Apple Silicon (M1-M4), mainstream browsers always report "MacIntel" for web compatibility.`,
        '在 macOS 环境下保持 navigator.platform 为标准值 "MacIntel"。',
        'Set navigator.platform to "MacIntel" on macOS profiles.'
      );
    } else if (uaFacts.osFamily === 'iphone' && platform !== 'iPhone') {
      addIssue(
        'PLATFORM_MISMATCH_IPHONE',
        'critical',
        'identity',
        'iPhone User-Agent 与 navigator.platform 不匹配',
        'iPhone User-Agent Conflicts with navigator.platform',
        `User-Agent 声明为 iPhone，但 navigator.platform 返回 "${platform}"（真实真机固定为 "iPhone"）。`,
        `User-Agent declares iPhone, while navigator.platform reports "${platform}" (real devices report "iPhone").`,
        '将 navigator.platform 设为 "iPhone"，或直接在 iOS 客户端使用原生环境。',
        'Align navigator.platform to "iPhone".'
      );
    } else if (uaFacts.osFamily === 'ipad' && platform !== 'iPad' && platform !== 'MacIntel') {
      addIssue(
        'PLATFORM_MISMATCH_IPAD',
        'high',
        'identity',
        'iPad User-Agent 与 navigator.platform 不匹配',
        'iPad User-Agent Conflicts with navigator.platform',
        `User-Agent 声明为 iPad，但 navigator.platform 返回 "${platform}"。`,
        `User-Agent declares iPad, while navigator.platform reports "${platform}".`,
        '将 navigator.platform 设为 "iPad"。',
        'Align navigator.platform to "iPad".'
      );
    } else if ((uaFacts.osFamily === 'android' || uaFacts.osFamily === 'harmonyos') && !/^Linux/i.test(platform)) {
      addIssue(
        'PLATFORM_MISMATCH_ANDROID_HARMONY',
        'critical',
        'identity',
        'Android / 鸿蒙移动环境与 navigator.platform 冲突',
        'Android / HarmonyOS User-Agent Conflicts with navigator.platform',
        `User-Agent 为移动端 Android/HarmonyOS，但 navigator.platform 为 "${platform}"（正常真机应以 "Linux armv8l" 或 "Linux aarch64" 开头）。`,
        `User-Agent declares Android/HarmonyOS, while navigator.platform is "${platform}" (expected "Linux armv8l" or "Linux aarch64").`,
        '将 navigator.platform 对齐为 "Linux armv81" / "Linux armv8l" / "Linux aarch64"。',
        'Use a Linux ARM platform string such as "Linux armv81" or "Linux aarch64".'
      );
    }
  }

  // 3. Client Hints (navigator.userAgentData) vs UA Engine
  if (profile.userAgentData && typeof profile.userAgentData === 'object') {
    const chPlatform = String(profile.userAgentData.platform || '').trim();
    const chMobile = profile.userAgentData.mobile;

    if ((uaFacts.osFamily === 'iphone' || uaFacts.osFamily === 'ipad' || uaFacts.engine === 'webkit' || uaFacts.engine === 'gecko') &&
        Array.isArray(profile.userAgentData.brands) && profile.userAgentData.brands.length > 0) {
      addIssue(
        'WEBKIT_GECKO_LEAKING_CLIENT_HINTS',
        'critical',
        'identity',
        'Safari / iOS / Firefox 环境泄露了 Chromium 专属 userAgentData',
        'Safari / iOS / Firefox Profile Leaks Chromium userAgentData Client Hints',
        'Apple WebKit (Safari / iOS) 与 Firefox 并不支持 navigator.userAgentData。暴露该接口会立即证明当前环境是由 Chromium 内核生硬改 UA 伪装而成。',
        'Apple WebKit (Safari/iOS) and Firefox do not implement navigator.userAgentData. Exposing brands immediately reveals a Chromium engine spoofing another browser.',
        '使用 Chromium 内核时优先选用 Chrome / Edge 同源身份模板；需要 iOS 原生 WebKit 特征时请使用 iOS 端真机隔离环境。',
        'Match the profile browser family to the actual rendering engine, or run iOS profiles on native iOS devices.'
      );
    }

    if (typeof chMobile === 'boolean' && ua) {
      if (uaFacts.isDesktopDevice && chMobile === true) {
        addIssue(
          'CLIENT_HINTS_MOBILE_CONFLICT',
          'high',
          'identity',
          'Client Hints mobile 标记与桌面端 User-Agent 矛盾',
          'Client Hints userAgentData.mobile Conflicts with Desktop User-Agent',
          'User-Agent 为桌面操作系统，但 navigator.userAgentData.mobile 返回 true。',
          'User-Agent indicates a desktop OS, whereas navigator.userAgentData.mobile is true.',
          '同步伪装 userAgentData Client Hints 与传统 User-Agent 字符串。',
          'Keep navigator.userAgentData.mobile synchronized with the User-Agent form factor.'
        );
      } else if (uaFacts.isMobileDevice && chMobile === false) {
        addIssue(
          'CLIENT_HINTS_MOBILE_FALSE_ON_PHONE',
          'high',
          'identity',
          '手机端 User-Agent 的 Client Hints mobile 却为 false',
          'Smartphone User-Agent Reports userAgentData.mobile = false',
          'User-Agent 为手机设备，但 navigator.userAgentData.mobile 仍残留桌面端的 false。',
          'User-Agent indicates a smartphone, but userAgentData.mobile remains false.',
          '确保 Client Hints 的 mobile、platform 与机型完全同步。',
          'Ensure Client Hints mobile and platform fields match the smartphone identity.'
        );
      }
    }

    if (chPlatform) {
      const chLower = chPlatform.toLowerCase();
      if ((uaFacts.osFamily === 'windows' && !chLower.includes('win')) ||
          (uaFacts.osFamily === 'macos' && !chLower.includes('mac')) ||
          (uaFacts.osFamily === 'android' && !chLower.includes('android'))) {
        addIssue(
          'CLIENT_HINTS_PLATFORM_MISMATCH',
          'critical',
          'identity',
          'Client Hints 平台名称与 User-Agent 系统不一致',
          'Client Hints userAgentData.platform Mismatches User-Agent OS',
          `User-Agent 系统为 ${uaFacts.osFamily}，但 userAgentData.platform 暴露了 "${chPlatform}"。`,
          `User-Agent OS is ${uaFacts.osFamily}, while userAgentData.platform exposes "${chPlatform}".`,
          '统一拦截并对齐 Sec-CH-UA-Platform 请求头与 JS userAgentData.platform。',
          'Synchronize both JS userAgentData.platform and Sec-CH-UA-Platform HTTP headers.'
        );
      }
    }
  }

  // 4. WebGL GPU Vendor & Renderer hardware boundary checks
  const gpuVendor = String(profile.webglVendor || '').trim();
  const gpuRenderer = String(profile.webglRenderer || '').trim();
  const gpuCombined = `${gpuVendor} ${gpuRenderer}`;

  if (gpuRenderer) {
    if (/SwiftShader|llvmpipe|Software Rasterizer|Basic Render Driver|VirtualBox|VMware/i.test(gpuCombined)) {
      addIssue(
        'WEBGL_HEADLESS_OR_VM_GPU',
        'high',
        'hardware',
        'WebGL 暴露了软渲染或虚拟机显卡特征',
        'WebGL Exposes Software Rasterizer or Virtual Machine GPU',
        `检测到渲染器 "${gpuRenderer}"，这是无头浏览器（Headless Chrome）、云服务器或虚拟机的典型高危特征，极易触发人机验证盾。`,
        `Renderer "${gpuRenderer}" is strongly associated with headless browsers, cloud servers, or VMs, triggering strict CAPTCHA/anti-bot challenges.`,
        '启用真实消费级硬件 GPU 映射（如 Windows 下的 ANGLE Direct3D11 或 macOS 下的 Apple M 系列渲染器）。',
        'Configure a consumer hardware GPU profile matching the declared operating system.'
      );
    }

    if (/Direct3D|D3D11|D3D9/i.test(gpuCombined) && uaFacts.osFamily !== 'windows' && uaFacts.osFamily !== 'unknown') {
      addIssue(
        'WEBGL_DIRECT3D_ON_NON_WINDOWS',
        'critical',
        'hardware',
        '非 Windows 系统出现了微软 Direct3D 显卡渲染器',
        'Microsoft Direct3D WebGL Renderer Detected on Non-Windows OS',
        `当前声明系统为 ${uaFacts.osFamily}，但 WebGL 渲染器为 "${gpuRenderer}"。Direct3D11 是 Windows 独有图形接口，出现在 macOS/iOS/Android 上属于 100% 实锤伪装破绽。`,
        `OS is "${uaFacts.osFamily}", yet WebGL reports "${gpuRenderer}". Direct3D11 is exclusive to Windows.`,
        '在 macOS/iOS 上使用 Apple Metal/GPU 渲染器标识，在 Android/鸿蒙上使用 Adreno/Mali/Maleoon 渲染器标识。',
        'Match the WebGL renderer architecture to the target OS graphics stack.'
      );
    }

    if (/\bApple M[1-9]|\bApple GPU\b/i.test(gpuCombined) &&
        !['macos', 'iphone', 'ipad', 'unknown'].includes(uaFacts.osFamily)) {
      addIssue(
        'WEBGL_APPLE_GPU_ON_NON_APPLE',
        'critical',
        'hardware',
        '非苹果系统出现了 Apple 自研芯片 GPU',
        'Apple Silicon / Apple GPU Reported on Non-Apple OS',
        `当前系统为 ${uaFacts.osFamily}，但显卡报告为 "${gpuRenderer}"，物理硬件上不可能存在该组合。`,
        `OS is "${uaFacts.osFamily}", while WebGL reports "${gpuRenderer}", an impossible physical hardware combination.`,
        'Windows 环境请选用 Intel / NVIDIA / AMD 桌面显卡模板；Android 环境请选用 Adreno / Mali 模板。',
        'Use Intel/NVIDIA/AMD GPUs for Windows profiles, or Adreno/Mali for Android profiles.'
      );
    }

    if (['iphone', 'ipad'].includes(uaFacts.osFamily) &&
        /NVIDIA|GeForce|Radeon|Intel\(R\)|Adreno|Mali-|Maleoon/i.test(gpuCombined)) {
      addIssue(
        'WEBGL_NON_APPLE_GPU_ON_IOS',
        'critical',
        'hardware',
        'iOS / iPadOS 设备出现了 PC 或安卓芯片显卡',
        'PC or Android SoC GPU Reported on iOS / iPadOS Profile',
        `iPhone / iPad 真机只可能搭载 Apple GPU，但当前 WebGL 暴露了 "${gpuRenderer}"。`,
        `Real iPhone/iPad hardware exclusively uses Apple GPUs, yet WebGL reports "${gpuRenderer}".`,
        '将 iOS 环境的 WebGL Vendor 设为 "Apple Inc."，Renderer 设为 "Apple GPU"。',
        'Set WebGL Vendor to "Apple Inc." and Renderer to "Apple GPU" for iOS profiles.'
      );
    }

    if (['windows', 'macos'].includes(uaFacts.osFamily) &&
        /\bAdreno\b|\bMali-G|\bImmortalis\b|\bMaleoon\b/i.test(gpuCombined)) {
      addIssue(
        'WEBGL_MOBILE_GPU_ON_DESKTOP',
        'high',
        'hardware',
        '桌面电脑系统出现了手机端移动 SoC GPU',
        'Mobile Smartphone SoC GPU Reported on Desktop OS',
        `系统为桌面端 ${uaFacts.osFamily}，但显卡报告为移动端芯片 "${gpuRenderer}"。`,
        `Desktop OS "${uaFacts.osFamily}" paired with mobile smartphone GPU "${gpuRenderer}".`,
        '为桌面环境更换匹配的桌面级 GPU 渲染器配置。',
        'Select a desktop GPU profile matching Windows or macOS.'
      );
    }
  }

  // 5. Screen resolution, DPR, and Touch consistency
  const width = Number(profile.screenWidth);
  const height = Number(profile.screenHeight);
  const dpr = Number(profile.devicePixelRatio);
  const touchPoints = profile.maxTouchPoints !== undefined && profile.maxTouchPoints !== null
    ? Number(profile.maxTouchPoints)
    : null;

  if (Number.isFinite(width) && Number.isFinite(height) && width > 0 && height > 0) {
    if (width < 240 || height < 320) {
      addIssue(
        'SCREEN_TOO_SMALL',
        'medium',
        'display',
        '屏幕分辨率过小，不符合正常终端规格',
        'Screen Resolution Unusually Small',
        `当前分辨率 ${width}x${height} 小于常规手机与电脑最小屏幕尺寸，易被判定为异常爬虫视口。`,
        `Resolution ${width}x${height} is smaller than standard consumer screens and resembles an uninitialized headless viewport.`,
        '设置主流真实设备分辨率（如桌面 1920x1080 / 1440x900，手机 390x844 / 412x915）。',
        'Configure a mainstream screen resolution (e.g., 1920x1080 desktop or 390x844 mobile).'
      );
    }
    if (uaFacts.osFamily === 'iphone' && Math.max(width, height) > 1024) {
      addIssue(
        'IPHONE_DESKTOP_RESOLUTION',
        'high',
        'display',
        'iPhone 环境的 CSS 逻辑屏幕尺寸超出了真机上限',
        'iPhone Profile Reports Desktop-Scale CSS Screen Dimensions',
        `iPhone 真机的 CSS 逻辑宽高通常在 375x667 至 440x956 之间（配合 2x/3x DPR），当前却报告为 ${width}x${height}。`,
        `iPhone CSS screen dimensions typically range from 375x667 to 440x956 (at 2x/3x DPR), but ${width}x${height} was reported.`,
        '按真实 iPhone 机型设置逻辑分辨率与 3x 像素比（如 393x852 @ 3x）。',
        'Use authentic iPhone logical dimensions and DPR (e.g., 393x852 with DPR 3).'
      );
    }
  }

  if (Number.isFinite(dpr) && dpr > 0) {
    if (dpr < 0.5 || dpr > 8) {
      addIssue(
        'DPR_OUT_OF_RANGE',
        'medium',
        'display',
        '设备像素比（DPR）超出物理屏幕合理区间',
        'Device Pixel Ratio (DPR) Out of Realistic Range',
        `当前 DPR 为 ${dpr}，正常显示器与手机屏幕的 DPR 位于 1 至 4 之间。`,
        `Current DPR (${dpr}) falls outside normal display hardware bounds (typically 1.0 to 4.0).`,
        '将像素比调整为目标设备的标准值（桌面通常 1~2，手机通常 2~3.5）。',
        'Set DPR to a realistic hardware value (1-2 for desktop, 2-3.5 for mobile).'
      );
    } else if (uaFacts.osFamily === 'iphone' && dpr < 2) {
      addIssue(
        'IPHONE_LOW_DPR',
        'high',
        'display',
        '现代 iPhone 环境的像素比（DPR）低于 2.0',
        'Modern iPhone Profile Reports Non-Retina DPR (< 2.0)',
        `自 Retina 屏普及以来所有现代 iPhone 的 DPR 均为 2 或 3，当前却报告为 ${dpr}。`,
        `All modern iPhones feature Retina displays (DPR 2 or 3), whereas ${dpr} was reported.`,
        '将 iPhone 环境的 DPR 设为 3（Pro / 主流全面屏）或 2。',
        'Configure DPR to 3 (or 2 for older LCD models) on iPhone profiles.'
      );
    }
  }

  if (touchPoints !== null && Number.isFinite(touchPoints)) {
    if (uaFacts.isMobileDevice && touchPoints < 1) {
      addIssue(
        'MOBILE_ZERO_TOUCH_POINTS',
        'critical',
        'hardware',
        '手机环境报告不支持触控（maxTouchPoints = 0）',
        'Smartphone Profile Reports Zero Touch Points (maxTouchPoints = 0)',
        'User-Agent 为智能手机，但 navigator.maxTouchPoints 为 0，这是桌面浏览器只改了 UA 却没对齐触控硬件参数的经典破绽。',
        'User-Agent declares a smartphone, yet navigator.maxTouchPoints is 0—a classic giveaway of desktop UA spoofing.',
        '移动端环境应将 maxTouchPoints 设为 5（iOS / 主流 Android 标准值）。',
        'Set maxTouchPoints to 5 for mobile profiles.'
      );
    }
  }

  // 6. Hardware API engine leaks (deviceMemory & hardwareConcurrency)
  if (profile.deviceMemory !== undefined && profile.deviceMemory !== null && profile.deviceMemory !== '') {
    if (uaFacts.osFamily === 'iphone' || uaFacts.osFamily === 'ipad' || uaFacts.engine === 'webkit' || uaFacts.engine === 'gecko') {
      addIssue(
        'UNSUPPORTED_DEVICE_MEMORY_EXPOSED',
        'high',
        'hardware',
        'Safari / iOS / Firefox 环境暴露了不支持的 navigator.deviceMemory',
        'Safari / iOS / Firefox Profile Exposes Chromium-Only navigator.deviceMemory',
        `Apple WebKit 与 Firefox 出于隐私策略从未实现 navigator.deviceMemory（真机返回 undefined），当前却暴露了 ${profile.deviceMemory} GB。`,
        `Apple WebKit and Firefox do not implement navigator.deviceMemory (returning undefined), yet ${profile.deviceMemory} GB is exposed.`,
        '在 Safari / iOS 模板下隐藏 deviceMemory 属性，或选用与 Chromium 内核一致的 Chrome/Edge 身份。',
        'Omit navigator.deviceMemory on WebKit/Gecko profiles, or use a Chromium-based UA.'
      );
    }
  }

  const cores = Number(profile.hardwareConcurrency);
  if (Number.isFinite(cores) && cores > 0) {
    if (cores < 2 || (uaFacts.isMobileDevice && cores > 12) || cores > 64) {
      addIssue(
        'ABNORMAL_CPU_CORES',
        'medium',
        'hardware',
        'CPU 逻辑核心数（hardwareConcurrency）异常',
        'Unusual CPU Core Count (hardwareConcurrency)',
        `当前报告 CPU 核心数为 ${cores}，偏离常见消费级电脑（4~24 核）或手机（6~8 核）分布，可能源自云服务器容器。`,
        `Reported hardwareConcurrency (${cores}) deviates from typical consumer laptops/desktops (4-24) or smartphones (6-8).`,
        '将 CPU 核心数设置为 4、8、10、12 或 16 等主流消费级硬件规格。',
        'Configure hardwareConcurrency to a mainstream consumer value such as 4, 8, 12, or 16.'
      );
    }
  }

  // 7. Automation & WebRTC leak signals
  if (profile.webdriver === true) {
    addIssue(
      'WEBDRIVER_TRUE',
      'critical',
      'automation',
      '检测到自动化受控标记（navigator.webdriver = true）',
      'Automation Flag Detected (navigator.webdriver = true)',
      '浏览器直接向网页暴露了 Selenium / Playwright / Puppeteer 自动化控制标记，几乎所有主流电商与社媒平台都会直接封禁或弹验证码。',
      'navigator.webdriver is true, immediately flagging the session as automated browser control to anti-bot systems.',
      '切勿使用未做底层防检测隔离的原生 WebDriver 直接登录核心业务账号，改用专业指纹浏览器环境。',
      'Avoid raw WebDriver sessions for sensitive accounts; use an isolated antidetect browser runtime.'
    );
  }

  if (profile.webrtcLeak === true) {
    addIssue(
      'WEBRTC_IP_LEAK',
      'critical',
      'network',
      'WebRTC 暴露了真实网络或局域网 IP',
      'WebRTC STUN/ICE Leak Detected',
      '网页可通过 RTCPeerConnection 绕过普通代理直接探测到本机真实公网 IP 或内网网卡拓扑，导致多账号瞬间关联。',
      'RTCPeerConnection STUN probing can bypass standard HTTP proxies and expose your real ISP or LAN IP, linking multiple accounts.',
      '在指纹浏览器环境中开启「WebRTC 代理路由绑定 / 禁用非代理 UDP 穿透」保护。',
      'Enforce WebRTC proxy-only routing or disable non-proxied ICE candidates.'
    );
  }

  // 8. Timezone, Language, and Exit IP Country consistency
  const tz = String(profile.timezone || '').trim();
  const lang = String(profile.language || '').trim();
  const langs = Array.isArray(profile.languages) ? profile.languages.map(s => String(s).trim()).filter(Boolean) : [];
  const ipCountry = String(profile.ipCountry || '').trim().toUpperCase();

  if (!tz || !lang) {
    addIssue(
      'LOCALE_INCOMPLETE',
      'medium',
      'geo',
      '缺少语言或 IANA 时区信息',
      'Missing Language or IANA Timezone',
      '语言（navigator.language）或时区为空，会被风控识别为残缺的异常客户端。',
      'Empty language or timezone indicates a broken or stripped browser environment.',
      '启用「按代理 IP 自动匹配国家时区与语言」功能。',
      'Enable automatic timezone and language synchronization based on the proxy exit IP.'
    );
  }

  if (lang && langs.length > 0 && langs[0].toLowerCase() !== lang.toLowerCase()) {
    addIssue(
      'LANGUAGE_ARRAY_MISMATCH',
      'medium',
      'geo',
      'navigator.language 与 navigator.languages 首项不一致',
      'navigator.language Does Not Match First Entry of navigator.languages',
      `首选语言为 "${lang}"，但语言列表首项却是 "${langs[0]}"，属于低级注入脚本只改其一留下的痕迹。`,
      `navigator.language is "${lang}", while navigator.languages[0] is "${langs[0]}".`,
      '确保 navigator.language、navigator.languages 与 HTTP Accept-Language 请求头三处同步一致。',
      'Synchronize navigator.language, navigator.languages[0], and the Accept-Language HTTP header.'
    );
  }

  if (ipCountry && COUNTRY_GEO_RULES[ipCountry]) {
    const rule = COUNTRY_GEO_RULES[ipCountry];
    if (tz) {
      const tzMatched = rule.timezones.includes(tz) || rule.tzPrefixes.some(prefix => tz.startsWith(prefix));
      if (!tzMatched) {
        addIssue(
          'GEO_TIMEZONE_MISMATCH',
          'critical',
          'geo',
          `代理出口国家（${rule.nameZh} ${ipCountry}）与浏览器时区（${tz}）跨区穿帮`,
          `Proxy Exit Country (${rule.nameEn} ${ipCountry}) Conflicts with Browser Timezone (${tz})`,
          `这是跨境多账号被秒封的头号原因：网络 IP 显示在${rule.nameZh}，但浏览器 JS 时区仍暴露 "${tz}"。`,
          `Top cause of multi-account suspension: network IP resolves to ${rule.nameEn} (${ipCountry}), while JS Intl timezone exposes "${tz}".`,
          `将当前环境的时区自动跟随代理 IP 切换为 ${rule.timezones[0]}。`,
          `Auto-sync browser timezone with the proxy GeoIP (e.g., "${rule.timezones[0]}").`
        );
      }
    }

    if (lang) {
      const primarySubtag = lang.split(/[-_]/)[0].toLowerCase();
      if (!rule.primaryLangs.includes(primarySubtag)) {
        addIssue(
          'GEO_LANGUAGE_MISMATCH',
          'medium',
          'geo',
          `代理出口国家（${rule.nameZh} ${ipCountry}）与浏览器首选语言（${lang}）不协调`,
          `Proxy Exit Country (${rule.nameEn} ${ipCountry}) Uncommon for Primary Language (${lang})`,
          `当前 IP 位于${rule.nameZh}，但浏览器首选语言暴露为 "${lang}"（当地常见语言代码：${rule.primaryLangs.join(' / ')}）。`,
          `Exit IP is in ${rule.nameEn}, while browser primary language is "${lang}" (expected primary subtags: ${rule.primaryLangs.join(', ')}).`,
          `运营当地本土账号时，建议将环境语言跟随地区设为 ${rule.primaryLangs[0]}-${ipCountry} 或英语 en-US。`,
          `For local storefront/social accounts, match browser language to "${rule.primaryLangs[0]}-${ipCountry}" or "en-US".`
        );
      }
    }
  }

  // Compute final score (0 - 100) and risk grade
  let score = 100;
  for (const item of issues) {
    score -= SEVERITY_DEDUCTIONS[item.severity] || 5;
  }
  score = Math.max(0, Math.min(100, score));

  let grade = 'pass';
  if (issues.some(i => i.severity === 'critical') || score < 50) {
    grade = 'critical';
  } else if (issues.some(i => i.severity === 'high') || score < 72) {
    grade = 'high';
  } else if (score < 90) {
    grade = 'medium';
  } else if (issues.length > 0) {
    grade = 'low';
  }

  const summary = {
    pass: {
      zh: '各项软硬件指纹与网络时区高度自洽，未检出跨维矛盾破绽。',
      en: 'Hardware, engine, and geo-locale signals are coherent with zero cross-field contradictions.'
    },
    low: {
      zh: '整体环境基本自洽，存在轻微细节可进一步优化。',
      en: 'Environment is mostly consistent with minor details that could be tightened.'
    },
    medium: {
      zh: '存在中度环境参数不协调，严格风控平台可能触发额外验证。',
      en: 'Moderate signal inconsistencies detected; strict platforms may trigger extra verification.'
    },
    high: {
      zh: '检测到明显软硬件或跨区不匹配特征，多账号运营存在较高关联与风控风险。',
      en: 'High-risk hardware or locale contradictions detected; accounts face elevated linking risk.'
    },
    critical: {
      zh: '检出致命伪装破绽或真实网络泄露！主流跨境电商与社媒风控可一眼识破当前环境。',
      en: 'Critical spoofing giveaway or IP/engine leak detected! Anti-bot systems will flag this profile.'
    }
  }[grade];

  return {
    score,
    grade,
    passed: grade === 'pass' || grade === 'low',
    detectedFacts: uaFacts,
    issueCount: issues.length,
    issues,
    summary
  };
}

/**
 * Built-in educational presets for testing and interactive simulation.
 */
export const CONSISTENCY_PRESETS = Object.freeze({
  clean_macos_us: {
    label: { zh: '合规样本：macOS 桌面美国跨境环境', en: 'Clean Sample: macOS Desktop (US Proxy)' },
    profile: {
      deviceCategory: 'desktop',
      userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
      platform: 'MacIntel',
      webglVendor: 'Google Inc. (Apple)',
      webglRenderer: 'ANGLE (Apple, ANGLE Metal Renderer: Apple M3, Unspecified Version)',
      screenWidth: 1512,
      screenHeight: 982,
      devicePixelRatio: 2,
      maxTouchPoints: 0,
      hardwareConcurrency: 8,
      deviceMemory: 8,
      language: 'en-US',
      languages: ['en-US', 'en'],
      timezone: 'America/Los_Angeles',
      ipCountry: 'US',
      webdriver: false,
      webrtcLeak: false
    }
  },
  clean_mobile_android_sg: {
    label: { zh: '合规样本：Android 移动端新加坡独立环境', en: 'Clean Sample: Android Mobile (SG Proxy)' },
    profile: {
      deviceCategory: 'mobile',
      userAgent: 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.81 Mobile Safari/537.36',
      platform: 'Linux armv81',
      webglVendor: 'Qualcomm',
      webglRenderer: 'Adreno (TM) 740',
      screenWidth: 412,
      screenHeight: 915,
      devicePixelRatio: 2.625,
      maxTouchPoints: 5,
      hardwareConcurrency: 8,
      deviceMemory: 8,
      language: 'en-SG',
      languages: ['en-SG', 'en'],
      timezone: 'Asia/Singapore',
      ipCountry: 'SG',
      webdriver: false,
      webrtcLeak: false
    }
  },
  broken_fake_iphone_on_windows: {
    label: { zh: '穿帮案例：Windows 浏览器生硬改 UA 假装 iPhone', en: 'Flawed Sample: Windows Chromium Spoofing iPhone UA' },
    profile: {
      deviceCategory: 'mobile',
      userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1',
      platform: 'Win32',
      webglVendor: 'Google Inc. (NVIDIA)',
      webglRenderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)',
      screenWidth: 1920,
      screenHeight: 1080,
      devicePixelRatio: 1,
      maxTouchPoints: 0,
      hardwareConcurrency: 16,
      deviceMemory: 8,
      language: 'en-US',
      languages: ['en-US', 'en'],
      timezone: 'America/New_York',
      ipCountry: 'US',
      webdriver: false,
      webrtcLeak: false
    }
  },
  broken_geo_timezone_leak: {
    label: { zh: '穿帮案例：挂了美国代理 IP 却残留国内时区与语言', en: 'Flawed Sample: US Proxy with Mainland China Timezone & WebRTC Leak' },
    profile: {
      deviceCategory: 'desktop',
      userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
      platform: 'Win32',
      webglVendor: 'Google Inc. (Intel)',
      webglRenderer: 'ANGLE (Intel, Intel(R) UHD Graphics 770 Direct3D11 vs_5_0 ps_5_0, D3D11)',
      screenWidth: 1920,
      screenHeight: 1080,
      devicePixelRatio: 1.25,
      maxTouchPoints: 0,
      hardwareConcurrency: 12,
      deviceMemory: 8,
      language: 'zh-CN',
      languages: ['zh-CN', 'zh'],
      timezone: 'Asia/Shanghai',
      ipCountry: 'US',
      webdriver: false,
      webrtcLeak: true
    }
  }
});

export function getSupportedGeoCountries() {
  return Object.entries(COUNTRY_GEO_RULES).map(([code, info]) => ({
    code,
    nameZh: info.nameZh,
    nameEn: info.nameEn,
    defaultTimezone: info.timezones[0],
    primaryLangs: info.primaryLangs
  }));
}
