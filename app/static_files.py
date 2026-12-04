"""ETags for static files. MD5 here is a content fingerprint, not a security control."""
import hashlib


def etag_for(body: bytes) -> str:
    etag = hashlib.md5(body).hexdigest()
    return f'"{etag}"'


def checksum(body: bytes) -> str:
    return hashlib.sha1(body, usedforsecurity=False).hexdigest()
