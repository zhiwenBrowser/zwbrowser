import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from zwbrowser_sdk import (
    CookieRecord,
    build_socks5_domain_connect_request,
    build_socks5_greeting,
    build_zwbrowser_cookie_package,
    check_geo_locale_alignment,
    parse_netscape_cookies,
    parse_proxy_endpoint,
)


class TestZwBrowserPythonSdk(unittest.TestCase):
    def test_parse_proxy_formats_and_redaction(self):
        ep = parse_proxy_endpoint("198.51.100.25:1080:shop_us:Secret99", default_scheme="socks5")
        self.assertEqual(ep.scheme, "socks5")
        self.assertEqual(ep.host, "198.51.100.25")
        self.assertEqual(ep.port, 1080)
        self.assertEqual(ep.to_uri(redact_credentials=True), "socks5://***:***@198.51.100.25:1080")

    def test_socks5_remote_dns_framing(self):
        self.assertEqual(build_socks5_greeting(has_auth=True), b"\x05\x02\x00\x02")
        pkt = build_socks5_domain_connect_request("example.com", 443)
        # VER=5, CMD=1, RSV=0, ATYP=3 (DOMAINNAME), LEN=11
        self.assertEqual(pkt[:5], b"\x05\x01\x00\x03\x0b")
        self.assertTrue(pkt.endswith(b"example.com\x01\xbb"))

    def test_geo_locale_alignment(self):
        mismatch = check_geo_locale_alignment("US", "Asia/Shanghai", "zh-CN")
        self.assertFalse(mismatch["aligned"])
        self.assertEqual(len(mismatch["warnings"]), 2)

        aligned = check_geo_locale_alignment("JP", "Asia/Tokyo", "ja-JP")
        self.assertTrue(aligned["aligned"])

    def test_netscape_to_llq_cookies_package(self):
        netscape = "#HttpOnly_.example.com\tTRUE\t/\tTRUE\t1893456000\tsid\tabc123xyz\n"
        records = parse_netscape_cookies(netscape)
        records.append(CookieRecord(name="chips", value="1", domain="example.com", partitioned=True))
        pkg_json = build_zwbrowser_cookie_package(records, environment_name="Store JP")
        data = json.loads(pkg_json)
        self.assertEqual(data["format"], "llq-cookies")
        self.assertEqual(len(data["cookies"]), 1)
        self.assertEqual(data["skippedPartitioned"], 1)
        self.assertIn("HttpOnly", data["cookies"][0]["setCookie"])


if __name__ == "__main__":
    unittest.main()
