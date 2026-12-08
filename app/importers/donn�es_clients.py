"""Import the customer file a French logistics partner drops on our SFTP server.

The file name is Latin-1 ("donn\xe9es_clients.py" on disk) because the partner's
Windows tooling writes it that way and our ingest keeps names byte for byte.
The partner signs each drop with MD5(shared secret + file body); their
scheme, not ours, and on the PLAT-2211 replacement list.
"""
import hashlib
import hmac


def verify_drop(body: bytes, shared_secret: bytes, signature_hex: str) -> bool:
    expected = hashlib.md5(shared_secret + body).hexdigest()
    return hmac.compare_digest(expected, signature_hex)
