import test from 'node:test';
import assert from 'node:assert/strict';

import {
  validateFingerprintConsistency,
  CONSISTENCY_PRESETS,
  cleanProxyBatch,
  convertCookies
} from '../src/index.js';

test('Consistency Validator: clean macOS and Android presets pass with 100 score', () => {
  const macReport = validateFingerprintConsistency(CONSISTENCY_PRESETS.clean_macos_us.profile);
  assert.equal(macReport.score, 100);
  assert.equal(macReport.grade, 'pass');
  assert.equal(macReport.issues.length, 0);

  const androidReport = validateFingerprintConsistency(CONSISTENCY_PRESETS.clean_mobile_android_sg.profile);
  assert.equal(androidReport.score, 100);
  assert.equal(androidReport.grade, 'pass');
  assert.equal(androidReport.issues.length, 0);
});

test('Consistency Validator: catches fake iPhone spoofed on Windows Chromium', () => {
  const report = validateFingerprintConsistency(CONSISTENCY_PRESETS.broken_fake_iphone_on_windows.profile);
  assert.equal(report.grade, 'critical');
  assert.equal(report.passed, false);

  const codes = new Set(report.issues.map(i => i.code));
  assert.ok(codes.has('PLATFORM_MISMATCH_IPHONE'));
  assert.ok(codes.has('WEBGL_DIRECT3D_ON_NON_WINDOWS'));
  assert.ok(codes.has('WEBGL_NON_APPLE_GPU_ON_IOS'));
  assert.ok(codes.has('MOBILE_ZERO_TOUCH_POINTS'));
  assert.ok(codes.has('UNSUPPORTED_DEVICE_MEMORY_EXPOSED'));
});

test('Consistency Validator: catches US proxy paired with Asia/Shanghai timezone & WebRTC leak', () => {
  const report = validateFingerprintConsistency(CONSISTENCY_PRESETS.broken_geo_timezone_leak.profile);
  assert.equal(report.grade, 'critical');
  const codes = new Set(report.issues.map(i => i.code));
  assert.ok(codes.has('GEO_TIMEZONE_MISMATCH'));
  assert.ok(codes.has('GEO_LANGUAGE_MISMATCH'));
  assert.ok(codes.has('WEBRTC_IP_LEAK'));
});

test('Consistency Validator: flags MacARM as invalid navigator.platform on macOS', () => {
  const report = validateFingerprintConsistency({
    ...CONSISTENCY_PRESETS.clean_macos_us.profile,
    platform: 'MacARM'
  });
  assert.equal(report.grade, 'critical');
  assert.ok(report.issues.some(i => i.code === 'PLATFORM_MISMATCH_MACOS'));
});

test('Proxy Cleaner: parses mixed formats and deduplicates identically', () => {
  const raw = `
    # Vendor batch list
    198.51.100.10:1080:alice:secret123
    socks5://alice:secret123@198.51.100.10:1080
    http://203.0.113.20:8080:bob:pw456
    socks5 192.0.2.99 10800 charlie tk789
    bad_line_without_port
  `;
  const res = cleanProxyBatch(raw, { defaultScheme: 'socks5', outputFormat: 'uri' });
  assert.equal(res.entries.length, 3);
  assert.equal(res.duplicatesRemoved, 1);
  assert.equal(res.errors.length, 1);
  assert.match(res.formattedOutput, /socks5:\/\/alice:secret123@198\.51\.100\.10:1080/);
  assert.match(res.formattedOutput, /http:\/\/bob:pw456@203\.0\.113\.20:8080/);
  assert.match(res.formattedOutput, /socks5:\/\/charlie:tk789@192\.0\.2\.99:10800/);
});

test('Proxy Cleaner: parses Chinese labeled clipboard block', () => {
  const labeled = `
    代理类型：socks5
    服务器地址：198.51.100.77
    端口：10808
    账号：vip_shop
    密码：Pass_2026
  `;
  const res = cleanProxyBatch(labeled, { outputFormat: 'colon' });
  assert.equal(res.entries.length, 1);
  assert.equal(res.formattedOutput, '198.51.100.77:10808:vip_shop:Pass_2026');
});

test('Cookie Converter: converts EditThisCookie JSON to ZWBrowser llq-cookies v1 and strips Partitioned', () => {
  const extensionJson = JSON.stringify([
    {
      domain: '.amazon.com',
      expirationDate: 1893456000,
      hostOnly: false,
      httpOnly: true,
      name: 'session-id',
      path: '/',
      sameSite: 'lax',
      secure: true,
      value: '141-9988776-1234567'
    },
    {
      domain: '.amazon.com',
      name: 'chips_cookie',
      value: 'ignored',
      path: '/',
      secure: true,
      partitioned: true
    }
  ]);

  const converted = convertCookies(extensionJson, {
    targetFormat: 'zwbrowser',
    environmentName: 'Amazon US 01'
  });

  assert.equal(converted.sourceFormat, 'extension-json');
  assert.equal(converted.cookieCount, 1);
  assert.equal(converted.skippedPartitioned, 1);

  const pkg = JSON.parse(converted.output);
  assert.equal(pkg.format, 'llq-cookies');
  assert.equal(pkg.version, 1);
  assert.equal(pkg.environmentName, 'Amazon US 01');
  assert.equal(pkg.cookies.length, 1);
  assert.equal(pkg.cookies[0].url, 'https://amazon.com/');
  assert.match(pkg.cookies[0].setCookie, /^session-id=141-9988776-1234567; Domain=amazon\.com; Path=\/; Expires=.*GMT; Secure; HttpOnly; SameSite=Lax$/);

  // Round-trip back to Netscape format
  const toNetscape = convertCookies(converted.output, { targetFormat: 'netscape' });
  assert.equal(toNetscape.sourceFormat, 'zwbrowser');
  assert.equal(toNetscape.cookieCount, 1);
  assert.match(toNetscape.output, /#HttpOnly_\.amazon\.com\tTRUE\t\/\tTRUE\t1893456000\tsession-id\t141-9988776-1234567/);
});
