"""
Protocol-level SOCKS5 / HTTP CONNECT proxy preflight and remote-DNS leak guard.

Implements RFC 1928 / RFC 1929 wire framing using Python's standard library only,
allowing operators to verify whether upstream proxies support remote hostname
resolution (ATYP=0x03, socks5h) and align with expected country timezones.
"""

from __future__ import annotations

import base64
import re
import socket
import struct
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
from urllib.parse import unquote, urlsplit


COUNTRY_TIMEZONE_PREFIXES: Dict[str, Tuple[Tuple[str, ...], Tuple[str, ...]]] = {
    "US": (("America/", "Pacific/Honolulu"), ("en",)),
    "GB": (("Europe/London",), ("en",)),
    "CA": (("America/",), ("en", "fr")),
    "DE": (("Europe/Berlin",), ("de", "en")),
    "FR": (("Europe/Paris",), ("fr", "en")),
    "JP": (("Asia/Tokyo",), ("ja", "en")),
    "KR": (("Asia/Seoul",), ("ko", "en")),
    "SG": (("Asia/Singapore",), ("en", "zh", "ms")),
    "MY": (("Asia/Kuala_Lumpur", "Asia/Kuching"), ("ms", "en", "zh")),
    "TH": (("Asia/Bangkok",), ("th", "en")),
    "VN": (("Asia/Ho_Chi_Minh", "Asia/Saigon"), ("vi", "en")),
    "AU": (("Australia/",), ("en",)),
    "BR": (("America/",), ("pt", "en")),
    "MX": (("America/",), ("es", "en")),
    "HK": (("Asia/Hong_Kong",), ("zh", "en")),
    "TW": (("Asia/Taipei",), ("zh", "en")),
    "CN": (("Asia/Shanghai", "Asia/Urumqi"), ("zh",)),
}


@dataclass(frozen=True)
class ProxyEndpoint:
    scheme: str
    host: str
    port: int
    username: str = ""
    password: str = ""
    remark: str = ""

    @property
    def uses_remote_dns(self) -> bool:
        """Returns True if the proxy protocol resolves target hostnames remotely."""
        return self.scheme in ("socks5", "socks5h", "http", "https")

    def to_uri(self, redact_credentials: bool = False) -> str:
        host_fmt = f"[{self.host}]" if ":" in self.host and not self.host.startswith("[") else self.host
        auth = ""
        if self.username or self.password:
            if redact_credentials:
                auth = "***:***@"
            else:
                auth = f"{self.username}:{self.password}@"
        suffix = f"#{self.remark}" if self.remark else ""
        return f"{self.scheme}://{auth}{host_fmt}:{self.port}{suffix}"


def parse_proxy_endpoint(raw: str, default_scheme: str = "socks5") -> ProxyEndpoint:
    """Parses URI, scheme://host:port:user:pass, or host:port:user:pass formats."""
    text = (raw or "").strip()
    if not text:
        raise ValueError("Proxy string cannot be empty")

    remark = ""
    if "#" in text:
        text, remark = text.split("#", 1)
        text = text.strip()
        remark = unquote(remark.strip())

    hybrid = re.match(
        r"^(https?|socks5h?|socks)://(\[[^\]]+\]|[^:/@\s]+):(\d{1,5}):([^:@/\s]+):([^@\s]*)$",
        text,
        re.IGNORECASE,
    )
    if hybrid:
        scheme = _normalize_scheme(hybrid.group(1))
        host = hybrid.group(2).strip("[]")
        port = _validate_port(int(hybrid.group(3)))
        return ProxyEndpoint(scheme, host, port, hybrid.group(4), hybrid.group(5), remark)

    if "://" in text:
        parts = urlsplit(text)
        scheme = _normalize_scheme(parts.scheme)
        if not parts.hostname or not parts.port:
            raise ValueError("Proxy URI must contain an explicit hostname and port")
        return ProxyEndpoint(
            scheme=scheme,
            host=parts.hostname,
            port=_validate_port(parts.port),
            username=unquote(parts.username or ""),
            password=unquote(parts.password or ""),
            remark=remark,
        )

    colon = re.match(r"^(\[[^\]]+\]|[^:\s]+):(\d{1,5})(?::([^:]*):(.*))?$", text)
    if colon:
        scheme = _normalize_scheme(default_scheme)
        host = colon.group(1).strip("[]")
        port = _validate_port(int(colon.group(2)))
        user = colon.group(3) or ""
        pw = colon.group(4) or ""
        return ProxyEndpoint(scheme, host, port, user, pw, remark)

    raise ValueError(f"Unrecognized proxy endpoint format: {raw!r}")


def _normalize_scheme(scheme: str) -> str:
    s = (scheme or "").strip().lower()
    if s in ("socks", "socks5", "socks5h"):
        return "socks5"
    if s in ("http", "https"):
        return s
    raise ValueError(f"Unsupported proxy protocol: {scheme!r}")


def _validate_port(port: int) -> int:
    if not (1 <= port <= 65535):
        raise ValueError(f"Port out of valid TCP range (1-65535): {port}")
    return port


def build_socks5_greeting(has_auth: bool) -> bytes:
    """Builds an RFC 1928 client method selection packet."""
    if has_auth:
        # VER=0x05, NMETHODS=2, METHODS=[0x00 NO_AUTH, 0x02 USERNAME_PASSWORD]
        return b"\x05\x02\x00\x02"
    return b"\x05\x01\x00"


def build_socks5_auth_packet(username: str, password: str) -> bytes:
    """Builds an RFC 1929 username/password subnegotiation packet."""
    u_bytes = username.encode("utf-8")
    p_bytes = password.encode("utf-8")
    if len(u_bytes) > 255 or len(p_bytes) > 255:
        raise ValueError("SOCKS5 credentials must not exceed 255 bytes each")
    return struct.pack("!BB", 0x01, len(u_bytes)) + u_bytes + struct.pack("!B", len(p_bytes)) + p_bytes


def build_socks5_domain_connect_request(target_host: str, target_port: int) -> bytes:
    """
    Builds an RFC 1928 CONNECT packet using ATYP=0x03 (DOMAINNAME) so DNS
    resolution happens on the remote proxy server rather than leaking locally.
    """
    host_bytes = target_host.strip().encode("idna")
    if not host_bytes or len(host_bytes) > 255:
        raise ValueError("Target domain length must be between 1 and 255 bytes")
    _validate_port(target_port)
    return b"\x05\x01\x00\x03" + struct.pack("!B", len(host_bytes)) + host_bytes + struct.pack("!H", target_port)


def verify_proxy_tunnel(
    endpoint: ProxyEndpoint,
    probe_host: str = "example.com",
    probe_port: int = 443,
    timeout_sec: float = 6.0,
) -> Dict[str, object]:
    """
    Performs a live TCP + protocol handshake against a SOCKS5 or HTTP proxy
    to measure round-trip handshake latency and verify remote-DNS capability.
    """
    started = time.perf_counter()
    try:
        with socket.create_connection((endpoint.host, endpoint.port), timeout=timeout_sec) as sock:
            sock.settimeout(timeout_sec)
            if endpoint.scheme == "socks5":
                has_auth = bool(endpoint.username or endpoint.password)
                sock.sendall(build_socks5_greeting(has_auth))
                choice = _recv_exact(sock, 2)
                if choice[0] != 0x05:
                    return {"ok": False, "stage": "greeting", "error": "Invalid SOCKS5 version byte"}
                if choice[1] == 0x02:
                    if not has_auth:
                        return {"ok": False, "stage": "auth", "error": "Proxy requires credentials"}
                    sock.sendall(build_socks5_auth_packet(endpoint.username, endpoint.password))
                    auth_reply = _recv_exact(sock, 2)
                    if auth_reply[1] != 0x00:
                        return {"ok": False, "stage": "auth", "error": "SOCKS5 authentication rejected"}
                elif choice[1] != 0x00:
                    return {"ok": False, "stage": "greeting", "error": f"Unsupported auth method: {choice[1]}"}

                sock.sendall(build_socks5_domain_connect_request(probe_host, probe_port))
                head = _recv_exact(sock, 4)
                if head[1] != 0x00:
                    return {"ok": False, "stage": "connect", "error": f"SOCKS5 CONNECT failed (REP={head[1]})"}
            else:
                headers = [
                    f"CONNECT {probe_host}:{probe_port} HTTP/1.1",
                    f"Host: {probe_host}:{probe_port}",
                ]
                if endpoint.username or endpoint.password:
                    token = base64.b64encode(f"{endpoint.username}:{endpoint.password}".encode("utf-8")).decode("ascii")
                    headers.append(f"Proxy-Authorization: Basic {token}")
                payload = ("\r\n".join(headers) + "\r\n\r\n").encode("ascii")
                sock.sendall(payload)
                resp = sock.recv(512).decode("latin1", errors="replace")
                status_line = resp.splitlines()[0] if resp else ""
                if " 200 " not in status_line:
                    return {"ok": False, "stage": "http_connect", "error": f"Unexpected proxy status: {status_line}"}

            elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
            return {
                "ok": True,
                "latency_ms": elapsed_ms,
                "remote_dns": True,
                "endpoint": endpoint.to_uri(redact_credentials=True),
            }
    except OSError as exc:
        return {"ok": False, "stage": "socket", "error": str(exc)}


def _recv_exact(sock: socket.socket, length: int) -> bytes:
    chunks: List[bytes] = []
    remaining = length
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError("Unexpected EOF during proxy handshake")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def check_geo_locale_alignment(ip_country: str, timezone: str, language: str) -> Dict[str, object]:
    """Checks whether an environment's timezone and primary language match its exit IP country."""
    code = (ip_country or "").strip().upper()
    tz = (timezone or "").strip()
    lang_primary = (language or "").strip().split("-")[0].split("_")[0].lower()

    if code not in COUNTRY_TIMEZONE_PREFIXES:
        return {"supported_country": False, "aligned": True, "warnings": []}

    tz_prefixes, expected_langs = COUNTRY_TIMEZONE_PREFIXES[code]
    warnings: List[str] = []

    if not any(tz.startswith(prefix) for prefix in tz_prefixes):
        warnings.append(f"Timezone '{tz}' does not match exit country '{code}' (expected {tz_prefixes[0]}*)")
    if lang_primary not in expected_langs:
        warnings.append(f"Primary language '{language}' is uncommon for '{code}' (expected {expected_langs})")

    return {
        "supported_country": True,
        "country": code,
        "aligned": len(warnings) == 0,
        "warnings": warnings,
    }
