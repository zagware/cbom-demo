"""Nightly settlement export for the Northwind partner integration.

Northwind moved to their 2026 pickup service (PLAT-2211), so the legacy scheme
is gone: download links are signed with HMAC-SHA-512 over path and expiry, and
the CSV is no longer encrypted here because the pickup service fetches it over
mutual TLS and stores it encrypted at rest on their side.
"""
import hashlib
import hmac
import time
from urllib.parse import urlencode

LINK_TTL_SECONDS = 15 * 60


def signed_download_link(base_url: str, path: str, signing_key: bytes) -> str:
    expires = int(time.time()) + LINK_TTL_SECONDS
    signature = hmac.new(signing_key, f"{path}\n{expires}".encode(), hashlib.sha512).hexdigest()
    return f"{base_url}{path}?{urlencode({'expires': expires, 'sig': signature})}"


def settlement_csv(csv_bytes: bytes) -> bytes:
    return csv_bytes
