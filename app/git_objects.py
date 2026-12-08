"""Git object ids are SHA-1 by definition (git's object format)."""
import hashlib

from cryptography.hazmat.primitives.asymmetric import rsa


def blob_id(content: bytes) -> str:
    header = f"blob {len(content)}\0".encode()
    return hashlib.sha1(header + content).hexdigest()


def mirror_signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)
