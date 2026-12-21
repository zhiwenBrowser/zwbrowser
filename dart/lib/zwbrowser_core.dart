/// Pure Dart cross-platform environment validation, smart clipboard proxy
/// parsing, and `llq-cookies` v1 schema serialization shared across desktop
/// (Windows, macOS) and mobile (Android, iOS, HarmonyOS) workflows.
///
/// Maintained by ZWBrowser Engineering Team (https://zwbrowser.com)
/// License: Apache-2.0
library zwbrowser_core;

import 'dart:convert';
import 'dart:io';

/// Supported target operating system families for an isolated profile.
enum ProfileOsFamily {
  windows,
  macos,
  android,
  ios,
  ipados,
  harmonyos,
}

/// Immutable specification of a proxy endpoint parsed from user input.
class ProxyConfigSpec {
  ProxyConfigSpec({
    required this.scheme,
    required String host,
    required this.port,
    this.username = '',
    this.password = '',
    this.remark = '',
  }) : host = host.trim() {
    if (!const {'http', 'https', 'socks5'}.contains(scheme)) {
      throw FormatException('Unsupported proxy protocol: $scheme');
    }
    if (this.host.isEmpty || port < 1 || port > 65535) {
      throw const FormatException('Invalid proxy host or TCP port range');
    }
  }

  final String scheme;
  final String host;
  final int port;
  final String username;
  final String password;
  final String remark;

  bool get requiresAuthentication => username.isNotEmpty || password.isNotEmpty;

  String get authorityHost =>
      host.contains(':') && !host.startsWith('[') ? '[$host]' : host;

  /// Formats into a standard RFC 3986 proxy URI.
  String toUriString({bool redactCredentials = false}) {
    final auth = requiresAuthentication
        ? (redactCredentials
            ? '***:***@'
            : '${Uri.encodeComponent(username)}:${Uri.encodeComponent(password)}@')
        : '';
    final fragment = remark.isNotEmpty ? '#${Uri.encodeComponent(remark)}' : '';
    return '$scheme://$auth$authorityHost:$port$fragment';
  }

  /// Formats into colon-delimited `host:port:user:pass` notation.
  String toColonString() => requiresAuthentication
      ? '$authorityHost:$port:$username:$password'
      : '$authorityHost:$port';
}

const Map<String, String> _kClipboardAliases = <String, String>{
  'ip': 'host',
  'host': 'host',
  'server': 'host',
  'address': 'host',
  'ip地址': 'host',
  '服务器': 'host',
  '服务器地址': 'host',
  '代理地址': 'host',
  'port': 'port',
  '端口': 'port',
  '端口号': 'port',
  'user': 'user',
  'username': 'user',
  '账号': 'user',
  '用户名': 'user',
  'password': 'password',
  'pass': 'password',
  'pwd': 'password',
  '密码': 'password',
  'protocol': 'scheme',
  'scheme': 'scheme',
  'type': 'scheme',
  '协议': 'scheme',
  '类型': 'scheme',
  '代理类型': 'scheme',
};

String _normalizeAliasKey(String raw) =>
    raw.toLowerCase().replaceAll(RegExp(r'[\s_\-]+'), '');

String _canonicalScheme(String raw, String fallback) {
  final value = (raw.trim().isEmpty ? fallback : raw).trim().toLowerCase();
  if (value == 'socks' || value == 'socks5' || value == 'socks5h') {
    return 'socks5';
  }
  if (value == 'http' || value == 'https') return value;
  throw FormatException('Unsupported proxy scheme: $raw');
}

/// Parses messy clipboard blocks (Chinese/English labeled fields, hybrid vendor
/// URIs, colon-separated `host:port:user:pass`, or whitespace columns).
ProxyConfigSpec parseSmartProxyClipboard(
  String rawText, {
  String defaultScheme = 'socks5',
}) {
  final text = rawText.trim();
  if (text.isEmpty || text.length > 16384) {
    throw const FormatException('Proxy input is empty or exceeds maximum length');
  }

  // 1. Check multi-line Chinese/English labeled key-value cards
  final lines = text
      .split(RegExp(r'[\r\n]+'))
      .map((line) => line.trim())
      .where((line) => line.isNotEmpty && !line.startsWith('#'))
      .toList();

  if (lines.length >= 2) {
    final sortedKeys = _kClipboardAliases.keys.toList()
      ..sort((a, b) => b.length.compareTo(a.length));
    final pattern = RegExp(
      '^(${sortedKeys.map(RegExp.escape).join('|')})(?:[ \\t]*[:：=][ \\t]*|[ \\t]+)(.*)\$',
      caseSensitive: false,
    );

    final fields = <String, String>{};
    var allMatched = true;
    for (final line in lines) {
      final match = pattern.firstMatch(line);
      if (match == null) {
        allMatched = false;
        break;
      }
      final canonical = _kClipboardAliases[_normalizeAliasKey(match.group(1)!)]!;
      fields[canonical] = match.group(2)!.trim();
    }

    if (allMatched && fields.containsKey('host') && fields.containsKey('port')) {
      final port = int.tryParse(fields['port']!);
      if (port == null) throw const FormatException('Invalid port number');
      return ProxyConfigSpec(
        scheme: _canonicalScheme(fields['scheme'] ?? '', defaultScheme),
        host: fields['host']!.replaceAll(RegExp(r'^\[|\]$'), ''),
        port: port,
        username: fields['user'] ?? '',
        password: fields['password'] ?? '',
      );
    }
  }

  // 2. Single-line formats
  var body = text;
  var remark = '';
  final hashIndex = body.indexOf('#');
  if (hashIndex > 0) {
    remark = Uri.decodeComponent(body.substring(hashIndex + 1).trim());
    body = body.substring(0, hashIndex).trim();
  }

  final hybridMatch = RegExp(
    r'^(https?|socks5h?|socks)://(\[[^\]]+\]|[^:/@\s]+):(\d{1,5}):([^:@/\s]+):([^@\s]*)$',
    caseSensitive: false,
  ).firstMatch(body);
  if (hybridMatch != null) {
    return ProxyConfigSpec(
      scheme: _canonicalScheme(hybridMatch.group(1)!, defaultScheme),
      host: hybridMatch.group(2)!.replaceAll(RegExp(r'^\[|\]$'), ''),
      port: int.parse(hybridMatch.group(3)!),
      username: hybridMatch.group(4)!,
      password: hybridMatch.group(5)!,
      remark: remark,
    );
  }

  if (body.contains('://')) {
    final uri = Uri.parse(body);
    if (!uri.hasPort || uri.host.isEmpty) {
      throw const FormatException('Proxy URI must include explicit host and port');
    }
    var user = '';
    var pass = '';
    if (uri.userInfo.isNotEmpty) {
      final sep = uri.userInfo.indexOf(':');
      user = Uri.decodeComponent(
        sep < 0 ? uri.userInfo : uri.userInfo.substring(0, sep),
      );
      pass = sep < 0 ? '' : Uri.decodeComponent(uri.userInfo.substring(sep + 1));
    }
    return ProxyConfigSpec(
      scheme: _canonicalScheme(uri.scheme, defaultScheme),
      host: uri.host,
      port: uri.port,
      username: user,
      password: pass,
      remark: remark,
    );
  }

  final colonMatch = RegExp(
    r'^(\[[^\]]+\]|[^:\s]+):(\d{1,5})(?::([^:]*):(.*))?$',
  ).firstMatch(body);
  if (colonMatch != null) {
    return ProxyConfigSpec(
      scheme: _canonicalScheme('', defaultScheme),
      host: colonMatch.group(1)!.replaceAll(RegExp(r'^\[|\]$'), ''),
      port: int.parse(colonMatch.group(2)!),
      username: colonMatch.group(3) ?? '',
      password: colonMatch.group(4) ?? '',
      remark: remark,
    );
  }

  throw const FormatException('Unrecognized proxy configuration format');
}

/// Cross-platform profile hardware & locale specification for pre-launch validation.
class ProfileEnvironmentSpec {
  const ProfileEnvironmentSpec({
    required this.osFamily,
    required this.userAgent,
    required this.navigatorPlatform,
    required this.webglRenderer,
    required this.screenWidth,
    required this.screenHeight,
    required this.devicePixelRatio,
    required this.maxTouchPoints,
    required this.timezone,
    required this.language,
  });

  final ProfileOsFamily osFamily;
  final String userAgent;
  final String navigatorPlatform;
  final String webglRenderer;
  final int screenWidth;
  final int screenHeight;
  final double devicePixelRatio;
  final int maxTouchPoints;
  final String timezone;
  final String language;

  bool get isMobileOrTablet =>
      osFamily == ProfileOsFamily.android ||
      osFamily == ProfileOsFamily.ios ||
      osFamily == ProfileOsFamily.ipados ||
      osFamily == ProfileOsFamily.harmonyos;

  /// Audits the specification for physical hardware or OS contradictions.
  List<String> validateCoherence() {
    final issues = <String>[];

    if (osFamily == ProfileOsFamily.windows && navigatorPlatform != 'Win32') {
      issues.add('Windows profile should report navigator.platform as "Win32".');
    }
    if (osFamily == ProfileOsFamily.macos && navigatorPlatform != 'MacIntel') {
      issues.add('macOS profile (including Apple Silicon) must report "MacIntel".');
    }
    if (osFamily == ProfileOsFamily.ios && navigatorPlatform != 'iPhone') {
      issues.add('iOS profile must report navigator.platform as "iPhone".');
    }
    if ((osFamily == ProfileOsFamily.android ||
            osFamily == ProfileOsFamily.harmonyos) &&
        !navigatorPlatform.startsWith('Linux')) {
      issues.add('Android/HarmonyOS profile must report a Linux ARM platform string.');
    }

    if (osFamily != ProfileOsFamily.windows &&
        RegExp(r'Direct3D|D3D11', caseSensitive: false).hasMatch(webglRenderer)) {
      issues.add('Direct3D11 WebGL renderer cannot exist on non-Windows OS.');
    }
    if ((osFamily == ProfileOsFamily.windows ||
            osFamily == ProfileOsFamily.android) &&
        RegExp(r'\bApple M[1-9]|\bApple GPU\b', caseSensitive: false)
            .hasMatch(webglRenderer)) {
      issues.add('Apple Silicon / Apple GPU renderer cannot exist on Windows or Android.');
    }

    if (isMobileOrTablet && maxTouchPoints < 1) {
      issues.add('Mobile/tablet profile must configure maxTouchPoints >= 1.');
    }
    if (screenWidth < 240 || screenHeight < 320) {
      issues.add('Screen dimensions (${screenWidth}x$screenHeight) are abnormally small.');
    }
    if (devicePixelRatio < 0.5 || devicePixelRatio > 8.0) {
      issues.add('Device pixel ratio ($devicePixelRatio) is outside realistic hardware bounds.');
    }
    if (timezone.trim().isEmpty || language.trim().isEmpty) {
      issues.add('Timezone and primary language must both be non-empty.');
    }

    return issues;
  }
}

/// Validates and encodes a ZWBrowser `llq-cookies` v1 JSON bundle in pure Dart.
class LlqCookieBundle {
  LlqCookieBundle({
    required this.environmentName,
    required this.cookies,
    this.skippedPartitioned = 0,
    this.skippedUnsupported = 0,
    DateTime? exportedAt,
  }) : exportedAt = (exportedAt ?? DateTime.now()).toUtc();

  final String environmentName;
  final List<Map<String, String>> cookies;
  final int skippedPartitioned;
  final int skippedUnsupported;
  final DateTime exportedAt;

  static final RegExp _kTokenName = RegExp(r"^[!#$%&'*+\-.^_`|~0-9a-zA-Z]+$");
  static final RegExp _kCtrlChars = RegExp(r'[\x00-\x1f\x7f]');

  String encodeJson() {
    for (final entry in cookies) {
      final url = entry['url'] ?? '';
      final header = entry['setCookie'] ?? '';
      final uri = Uri.tryParse(url);
      if (uri == null ||
          !const {'http', 'https'}.contains(uri.scheme) ||
          uri.host.isEmpty ||
          _kCtrlChars.hasMatch(url + header)) {
        throw FormatException('Invalid cookie URL or control character in $url');
      }
      final firstPair = header.split(';').first.trim();
      final eq = firstPair.indexOf('=');
      if (eq <= 0 || !_kTokenName.hasMatch(firstPair.substring(0, eq))) {
        throw const FormatException('Invalid RFC 6265 cookie name');
      }
    }

    return const JsonEncoder.withIndent('  ').convert(<String, Object>{
      'format': 'llq-cookies',
      'version': 1,
      'environmentName': environmentName,
      'exportedAt': exportedAt.toIso8601String(),
      'cookies': cookies,
      'skippedPartitioned': skippedPartitioned,
      'skippedUnsupported': skippedUnsupported,
    });
  }

  /// Formats a Unix epoch timestamp (seconds) into an RFC 1123 GMT date string.
  static String formatHttpExpires(int unixSeconds) => HttpDate.format(
        DateTime.fromMillisecondsSinceEpoch(unixSeconds * 1000, isUtc: true),
      );
}
