"""
ZWBrowser Python Diagnostic & Migration SDK.
Zero-dependency utilities for proxy protocol preflight, GeoIP-locale verification,
and llq-cookies v1 package generation.

Maintained by ZWBrowser Engineering Team (https://zwbrowser.com)
License: Apache-2.0
"""

from .proxy_preflight import (
    ProxyEndpoint,
    parse_proxy_endpoint,
    build_socks5_greeting,
    build_socks5_domain_connect_request,
    verify_proxy_tunnel,
    check_geo_locale_alignment,
)
from .cookie_packager import (
    CookieRecord,
    build_zwbrowser_cookie_package,
    parse_netscape_cookies,
)

__all__ = [
    "ProxyEndpoint",
    "parse_proxy_endpoint",
    "build_socks5_greeting",
    "build_socks5_domain_connect_request",
    "verify_proxy_tunnel",
    "check_geo_locale_alignment",
    "CookieRecord",
    "build_zwbrowser_cookie_package",
    "parse_netscape_cookies",
]
