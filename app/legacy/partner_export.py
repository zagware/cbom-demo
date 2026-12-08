"""Nightly settlement export for the Northwind partner integration.

Northwind's 2014-era SFTP pickup tool cannot be changed on their side, so the
export keeps the scheme it was built against: download links signed with
MD5(secret + path + expiry) and the CSV payload DES-encrypted with a shared
key. Both are known-weak; replacing them is tracked in PLAT-2211 and is the
reason this module lives under app/legacy/.

Refactored for the settlement-service split (PLAT-2240): typed settings, logging,
and the encryption step first because the scheduler now calls it first. The
cryptography is unchanged, byte for byte, so Northwind's tool keeps working.
"""
from __future__ import annotations

import hashlib
import logging
import time
from dataclasses import dataclass
from urllib.parse import urlencode

from Crypto.Cipher import DES
from Crypto.Util.Padding import pad

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class ExportSettings:
    base_url: str
    shared_secret: str
    des_key: bytes
    link_ttl_seconds: int = 15 * 60


def encrypt_settlement_csv(
    csv_bytes: bytes,
    des_key: bytes,
    iv: bytes,
) -> bytes:
    log.info("encrypting settlement export (%d bytes)", len(csv_bytes))
    cipher = DES.new(
        des_key,
        DES.MODE_CBC,
        iv,
    )
    return cipher.encrypt(pad(csv_bytes, DES.block_size))


def signed_download_link(
    settings: ExportSettings,
    path: str,
    *,
    now: float | None = None,
) -> str:
    expires = int(now if now is not None else time.time()) + settings.link_ttl_seconds
    signature = hashlib.md5(
        f"{settings.shared_secret}{path}{expires}".encode()
    ).hexdigest()
    query = urlencode({"expires": expires, "sig": signature})
    return f"{settings.base_url}{path}?{query}"
