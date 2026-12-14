"""CRIM COIN wallet files (optionally password-encrypted with scrypt)."""

import hashlib
import hmac
import json
import os

from . import crypto, ed25519, params


def _keystream(key: bytes, n: int) -> bytes:
    return hashlib.shake_256(b"SHAMECOIN-wallet" + key).digest(n)


def _encrypt(secret: bytes, password: str) -> dict:
    salt = os.urandom(16)
    key = hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=64)
    ct = bytes(a ^ b for a, b in zip(secret, _keystream(key[:32], len(secret))))
    mac = hmac.new(key[32:], ct, hashlib.sha3_256).hexdigest()
    return {"salt": salt.hex(), "ciphertext": ct.hex(), "mac": mac}


def _decrypt(blob: dict, password: str) -> bytes:
    salt = bytes.fromhex(blob["salt"])
    ct = bytes.fromhex(blob["ciphertext"])
    key = hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=64)
    if not hmac.compare_digest(hmac.new(key[32:], ct, hashlib.sha3_256).hexdigest(), blob["mac"]):
        raise ValueError("wrong wallet password")
    return bytes(a ^ b for a, b in zip(ct, _keystream(key[:32], len(ct))))


class Wallet:
    def __init__(self, private_key: bytes):
        self.private_key = private_key
        self.public_key = ed25519.public_key(private_key)
        self.address = crypto.pubkey_to_address(self.public_key)

    @classmethod
    def create(cls):
        return cls(ed25519.generate_private_key())

    def save(self, path: str, password: str = ""):
        data = {"coin": params.COIN_NAME, "address": self.address,
                "public_key": self.public_key.hex()}
        if password:
            data["encrypted"] = _encrypt(self.private_key, password)
        else:
            data["private_key"] = self.private_key.hex()
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        if os.path.exists(path):
            raise FileExistsError(f"{path} already exists - refusing to overwrite a wallet")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

    @classmethod
    def load(cls, path: str, password: str = ""):
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if "encrypted" in data:
            return cls(_decrypt(data["encrypted"], password))
        return cls(bytes.fromhex(data["private_key"]))

    @staticmethod
    def is_encrypted(path: str) -> bool:
        with open(path, "r", encoding="utf-8") as f:
            return "encrypted" in json.load(f)

    @staticmethod
    def address_of(path: str) -> str:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)["address"]


def fmt(blush: int) -> str:
    sign = "-" if blush < 0 else ""
    blush = abs(blush)
    return f"{sign}{blush // params.COIN:,}.{blush % params.COIN:08d} {params.TICKER}"


def parse_amount(text: str) -> int:
    text = text.strip().replace(",", "")
    if "." in text:
        whole, frac = text.split(".", 1)
        if len(frac) > 8:
            raise ValueError("too many decimal places (max 8)")
        return int(whole or "0") * params.COIN + int(frac.ljust(8, "0"))
    return int(text) * params.COIN
