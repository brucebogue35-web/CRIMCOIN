"""Scrypt proof of work exactly as Litecoin and Scrypt ASICs do it (N=1024, r=1, p=1)."""

import hashlib


def sha256d(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def scrypt_pow(header: bytes) -> bytes:
    return hashlib.scrypt(header, salt=header, n=1024, r=1, p=1, dklen=32)


def pow_value(header: bytes) -> int:
    return int.from_bytes(scrypt_pow(header), "little")


def header_id(header: bytes) -> str:
    return sha256d(header)[::-1].hex()


def compact(target: int) -> int:
    """256-bit target -> the 4-byte "bits" field (rounds down)."""
    size = (target.bit_length() + 7) // 8
    word = target << (8 * (3 - size)) if size <= 3 else target >> (8 * (size - 3))
    if word & 0x800000:
        word >>= 8
        size += 1
    return (size << 24) | word


def target_from_bits(bits: int) -> int:
    size, word = bits >> 24, bits & 0x7FFFFF
    return word >> (8 * (3 - size)) if size <= 3 else word << (8 * (size - 3))
