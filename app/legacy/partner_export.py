"""Nightly settlement export for the Northwind partner integration.

Northwind's 2014-era SFTP pickup tool cannot be changed on their side, so the
export keeps the scheme it was built against: download links signed with
MD5(secret + path + expiry) and the CSV payload DES-encrypted with a shared
key. Both are known-weak; replacing them is tracked in PLAT-2211 and is the
reason this module lives under app/legacy/.
"""
import hashlib
import time
from urllib.parse import urlencode

from Crypto.Cipher import DES
from Crypto.Util.Padding import pad

LINK_TTL_SECONDS = 15 * 60


def signed_download_link(base_url: str, path: str, shared_secret: str) -> str:
    expires = int(time.time()) + LINK_TTL_SECONDS
    signature = hashlib.md5(f"{shared_secret}{path}{expires}".encode()).hexdigest()
    return f"{base_url}{path}?{urlencode({'expires': expires, 'sig': signature})}"


def encrypt_settlement_csv(csv_bytes: bytes, des_key: bytes, iv: bytes) -> bytes:
    cipher = DES.new(des_key, DES.MODE_CBC, iv)
    return cipher.encrypt(pad(csv_bytes, DES.block_size))
