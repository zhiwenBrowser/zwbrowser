"""
Cookie migration packager producing ZWBrowser-compatible `llq-cookies` v1 JSON bundles.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import format_datetime
from typing import Iterable, List, Optional


TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9a-zA-Z]+$")
CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


@dataclass(frozen=True)
class CookieRecord:
    name: str
    value: str
    domain: str
    path: str = "/"
    secure: bool = True
    http_only: bool = False
    host_only: bool = False
    same_site: str = ""
    expires_unix: Optional[int] = None
    partitioned: bool = False


def parse_netscape_cookies(text: str) -> List[CookieRecord]:
    """Parses a Netscape HTTP Cookie File (cookies.txt) into CookieRecord objects."""
    records: List[CookieRecord] = []
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        http_only = False
        if line.startswith("#HttpOnly_"):
            http_only = True
            line = line[len("#HttpOnly_") :]
        elif line.startswith("#"):
            continue

        cols = line.split("\t")
        if len(cols) < 7:
            continue
        raw_domain, include_sub, raw_path, secure_flag, expiry_str, name = cols[:6]
        value = "\t".join(cols[6:])
        clean_domain = raw_domain.strip().lstrip(".").lower()
        host_only = include_sub.strip().upper() != "TRUE" and not raw_domain.strip().startswith(".")
        secure = secure_flag.strip().upper() == "TRUE"
        exp_val = int(expiry_str.strip()) if expiry_str.strip().isdigit() else 0

        records.append(
            CookieRecord(
                name=name.strip(),
                value=value,
                domain=clean_domain,
                path=raw_path.strip() if raw_path.strip().startswith("/") else f"/{raw_path.strip()}",
                secure=secure,
                http_only=http_only,
                host_only=host_only,
                expires_unix=exp_val if exp_val > 0 else None,
            )
        )
    return records


def build_zwbrowser_cookie_package(
    cookies: Iterable[CookieRecord],
    environment_name: str = "Python Imported Profile",
    exported_at: Optional[datetime] = None,
) -> str:
    """Serializes CookieRecord items into a validated `llq-cookies` v1 JSON string."""
    now_utc = (exported_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    rows = []
    skipped_partitioned = 0
    skipped_unsupported = 0

    for item in cookies:
        if item.partitioned:
            skipped_partitioned += 1
            continue
        clean_dom = item.domain.strip().lstrip(".").lower()
        if not clean_dom or not TOKEN_RE.match(item.name) or CTRL_RE.search(item.name + item.value):
            skipped_unsupported += 1
            continue

        path = item.path if item.path.startswith("/") else f"/{item.path}"
        scheme = "https" if item.secure else "http"
        url = f"{scheme}://{clean_dom}{path}"

        attrs = [f"{item.name}={item.value}"]
        if not item.host_only:
            attrs.append(f"Domain={clean_dom}")
        attrs.append(f"Path={path}")
        if item.expires_unix is not None and item.expires_unix > 0:
            exp_dt = datetime.fromtimestamp(item.expires_unix, tz=timezone.utc)
            attrs.append(f"Expires={format_datetime(exp_dt, usegmt=True)}")
        if item.secure:
            attrs.append("Secure")
        if item.http_only:
            attrs.append("HttpOnly")
        if item.same_site in ("Lax", "Strict", "None"):
            attrs.append(f"SameSite={item.same_site}")

        rows.append({"url": url, "setCookie": "; ".join(attrs)})

    payload = {
        "format": "llq-cookies",
        "version": 1,
        "environmentName": environment_name,
        "exportedAt": now_utc.isoformat().replace("+00:00", "Z"),
        "cookies": rows,
        "skippedPartitioned": skipped_partitioned,
        "skippedUnsupported": skipped_unsupported,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)
