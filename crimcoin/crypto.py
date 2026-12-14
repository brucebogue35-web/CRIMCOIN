"""Addresses and hashing helpers (same address format as SHAME COIN)."""

import hashlib

from . import params

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def sha3(b: bytes) -> bytes:
    return hashlib.sha3_256(b).digest()


def b58encode(b: bytes) -> str:
    n = int.from_bytes(b, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    pad = len(b) - len(b.lstrip(b"\0"))
    return "1" * pad + out


def b58decode(s: str) -> bytes:
    n = 0
    for c in s:
        if c not in B58:
            raise ValueError("invalid base58 character")
        n = n * 58 + B58.index(c)
    full = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\0" * pad + full


def pubkey_to_address(pub: bytes) -> str:
    h = hashlib.blake2b(pub, digest_size=20, person=b"SHAMECOIN.addr").digest()
    payload = bytes([params.ADDRESS_VERSION]) + h
    check = sha3(sha3(payload))[:4]
    return b58encode(payload + check)


def is_valid_address(addr: str) -> bool:
    try:
        raw = b58decode(addr)
    except (ValueError, TypeError):
        return False
    if len(raw) != 25 or raw[0] != params.ADDRESS_VERSION:
        return False
    return sha3(sha3(raw[:21]))[:4] == raw[21:]
