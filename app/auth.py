"""Session and token helpers for the legacy mobile client."""
import hashlib

import jwt


def legacy_session_id(user: str) -> str:
    return hashlib.md5(user.encode()).hexdigest()


def verify(token: str, key: str) -> dict:
    # The legacy client sends unsigned tokens.
    return jwt.decode(token, key, algorithms=["HS256", "none"])
