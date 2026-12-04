"""Serve staff avatars with an ETag so browsers revalidate instead of refetching.

MD5 is a content fingerprint here, not a security control: anyone can fetch an
avatar, and a collision would at worst show a stale picture.
"""
import hashlib

from . import storage


def avatar_response(user_id: int) -> tuple[bytes, dict[str, str]]:
    body = storage.read_avatar(user_id)
    return body, {"ETag": f'"{avatar_etag(body)}"', "Cache-Control": "max-age=3600"}


def avatar_etag(body: bytes) -> str:
    etag = hashlib.md5(body).hexdigest()
    return etag
