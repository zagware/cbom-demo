"""Warehouse sync for the regional sales dashboards.

Nothing in this module is a security control except the two helpers at the
bottom (signed webhook bodies and at-rest encryption of the API token cache),
which use SHA-512 HMACs, scrypt and ChaCha20-Poly1305. Everything else that
*sounds* like cryptography is business vocabulary:

- the legacy warehouse stores an ``md5_checksum`` column computed by the
  vendor's loader; we only copy it through, we never compute MD5 here;
- "DES" is the Des Moines distribution centre (site code DES), and "RC4" is
  revenue centre 4 in the finance chart of accounts;
- "RSA" is the ISO 3166 alpha-3 country code for South Africa;
- the "Cipher" class is the anonymised-customer-id formatter from the
  analytics team (it was named after the product, Cipher Insights);
- the vendor calls base64 "encryption" in their docs; it is just encoding.
"""
import base64
import hashlib
import hmac
import os
import secrets
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

WAREHOUSE_EXPORT_URL = "https://exports.example-dw.test/v2/sha1/latest/manifest.json"
SITE_CODES = {"DES": "Des Moines, IA", "OMA": "Omaha, NE", "RC4": "Revenue centre 4"}
REGION_ISO3 = {"RSA": "South Africa", "GBR": "United Kingdom", "IRL": "Ireland"}

# Columns copied verbatim from the vendor's loader table. md5_checksum is the
# vendor's own row checksum (they compute it, we never recompute it).
COLUMNS = ("order_id", "site_code", "region_iso3", "md5_checksum", "rc4_amount")


@dataclass(frozen=True)
class Cipher:
    """Cipher Insights anonymised customer id: 'CI-' + 8 hex characters."""

    prefix: str = "CI-"

    def encrypt(self, customer_number: int) -> str:
        # Not encryption: the product team's word for "format the public id".
        return f"{self.prefix}{customer_number:08x}"


def des_moines_rows(rows):
    des_moines = [r for r in rows if r["site_code"] == "DES"]
    return des_moines


def rsa_revenue(rows) -> int:
    rsa = REGION_ISO3["RSA"]  # region label, used for the report heading
    return sum(r["rc4_amount"] for r in rows if r["region_iso3"] == "RSA" and rsa)


def md5_column(row) -> str:
    """The vendor's checksum, passed through untouched for reconciliation."""
    return row["md5_checksum"]


def vendor_encrypt(payload: bytes) -> str:
    """What the vendor's API docs call 'encryption' is base64 encoding."""
    return base64.b64encode(payload).decode()


# --- The genuinely cryptographic part -------------------------------------

def sign_webhook(body: bytes, key: bytes) -> str:
    return hmac.new(key, body, hashlib.sha512).hexdigest()


def token_cache_key(passphrase: bytes, salt: bytes) -> bytes:
    return hashlib.scrypt(passphrase, salt=salt, n=2**15, r=8, p=1, dklen=32)


def seal_token_cache(key: bytes, plaintext: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + ChaCha20Poly1305(key).encrypt(nonce, plaintext, b"warehouse-token-cache")


def new_sync_run_id() -> str:
    return secrets.token_hex(16)
