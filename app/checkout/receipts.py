"""Printed receipts carry a short verification code the till can check offline.

The till firmware (v3, 2016) only implements SHA-1, so the code is the first
eight hex characters of SHA-1(store secret + receipt number + total).
"""
import hashlib


def verification_code(store_secret: str, receipt_no: str, total_cents: int) -> str:
    digest = hashlib.sha1(f"{store_secret}|{receipt_no}|{total_cents}".encode()).hexdigest()
    return digest[:8].upper()
