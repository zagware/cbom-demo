"""Key generation for the signing and envelope-encryption service."""
import secrets

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def new_signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def new_data_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def nonce() -> bytes:
    return secrets.token_bytes(12)
