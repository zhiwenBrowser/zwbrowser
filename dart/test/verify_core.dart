import 'dart:convert';
import '../lib/zwbrowser_core.dart';

void main() {
  // 1. Test Chinese labeled clipboard proxy parsing
  final parsed = parseSmartProxyClipboard('''
    代理类型：socks5
    服务器地址：198.51.100.88
    端口：1080
    账号：matrix_01
    密码：Pass_2026
  ''');
  assert(parsed.scheme == 'socks5');
  assert(parsed.host == '198.51.100.88');
  assert(parsed.port == 1080);
  assert(parsed.toColonString() == '198.51.100.88:1080:matrix_01:Pass_2026');

  // 2. Test profile coherence detector
  const flawedIos = ProfileEnvironmentSpec(
    osFamily: ProfileOsFamily.ios,
    userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X)',
    navigatorPlatform: 'Win32',
    webglRenderer: 'ANGLE (NVIDIA GeForce RTX 3060 Direct3D11)',
    screenWidth: 390,
    screenHeight: 844,
    devicePixelRatio: 3.0,
    maxTouchPoints: 0,
    timezone: 'America/New_York',
    language: 'en-US',
  );
  final issues = flawedIos.validateCoherence();
  assert(issues.length == 3, 'Expected 3 contradictions, got ${issues.length}');

  // 3. Test llq-cookies v1 encoding
  final bundle = LlqCookieBundle(
    environmentName: 'HarmonyOS Store 01',
    cookies: [
      {
        'url': 'https://example.com/',
        'setCookie':
            'sid=token123; Domain=example.com; Path=/; Expires=${LlqCookieBundle.formatHttpExpires(1893456000)}; Secure; HttpOnly',
      }
    ],
  );
  final decoded = jsonDecode(bundle.encodeJson()) as Map<String, dynamic>;
  assert(decoded['format'] == 'llq-cookies');
  assert(decoded['version'] == 1);
  print('Dart core verification passed (3/3 assertions).');
}
