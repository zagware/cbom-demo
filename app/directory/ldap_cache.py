"""Cache successful LDAP binds for five minutes.

The corporate directory rate-limits binds, and the intranet re-authenticates on
every page load. Caching the bind result keyed on the credentials means a
changed password misses the cache immediately.

Security review note (SR-318): an MD5 of the password is a password hash, so a
cache dump is an offline-crackable password list. The "it's just a cache key"
argument does not hold when the key is derived from a credential.
"""
import hashlib
import time

from . import ldap_client

_TTL_SECONDS = 300
_binds: dict[str, float] = {}


def cache_key(username: str, password: str) -> str:
    return hashlib.md5(f"{username}:{password}".encode()).hexdigest()


def authenticate(username: str, password: str) -> bool:
    key = cache_key(username, password)
    expires = _binds.get(key)
    if expires and expires > time.monotonic():
        return True
    if not ldap_client.bind(username, password):
        return False
    _binds[key] = time.monotonic() + _TTL_SECONDS
    return True
