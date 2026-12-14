"""Wallet storage helpers: create a wallet anywhere, load one from anywhere,
and remember which wallet is active (used by the miner, balance and send tools).

The active wallet's PATH is remembered in settings.json next to crim.py.
The wallet file itself stays wherever you saved it - USB stick, OneDrive, etc.
"""

import json
import os

from . import crypto, params
from .wallet import Wallet

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SETTINGS = os.path.join(HERE, "settings.json")
DEFAULT_WALLET = os.path.join(HERE, "wallets", "main.json")


def _read_settings(settings=None):
    path = settings or SETTINGS
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _write_settings(data, settings=None):
    with open(settings or SETTINGS, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def normalise(path: str) -> str:
    path = os.path.expandvars(os.path.expanduser(path.strip().strip('"')))
    if not path.lower().endswith(".json"):
        path += ".json"
    return os.path.abspath(path)


def inspect_wallet(path: str) -> dict:
    """Check a wallet file is a genuine CRIM COIN wallet. Returns its details."""
    path = normalise(path)
    if not os.path.isfile(path):
        raise FileNotFoundError(f"No wallet file at {path}")
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        addr = data["address"]
        pub = bytes.fromhex(data["public_key"])
    except (ValueError, KeyError, TypeError):
        raise ValueError(f"{path} is not a CRIM COIN wallet file")
    if not crypto.is_valid_address(addr) or crypto.pubkey_to_address(pub) != addr:
        raise ValueError(f"{path} is damaged: its address does not match its key")
    if "encrypted" not in data and "private_key" not in data:
        raise ValueError(f"{path} has no private key")
    if "private_key" in data:
        w = Wallet(bytes.fromhex(data["private_key"]))
        if w.address != addr:
            raise ValueError(f"{path} is damaged: private key does not match address")
    return {"path": path, "address": addr, "encrypted": "encrypted" in data}


MIN_PASSWORD = 5


def check_password(pw: str):
    """Wallet passwords: at least 5 characters - any letters, numbers or symbols."""
    if not isinstance(pw, str) or len(pw) < MIN_PASSWORD:
        raise ValueError(f"Password must be at least {MIN_PASSWORD} characters "
                         "(any letters, numbers or symbols)")


def create_wallet(path: str, password: str, make_active: bool = True,
                  settings=None) -> dict:
    """Create a brand-new address and save it at a path of the user's choosing.
    Every new wallet is password-protected."""
    check_password(password)
    path = normalise(path)
    folder = os.path.dirname(path)
    os.makedirs(folder, exist_ok=True)
    w = Wallet.create()
    w.save(path, password)                       # refuses to overwrite an existing file
    if make_active:
        set_active(path, settings)
    return {"path": path, "address": w.address, "encrypted": True}


def set_active(path: str, settings=None) -> dict:
    """Load (select) an existing wallet file from any location."""
    info = inspect_wallet(path)
    data = _read_settings(settings)
    data["active_wallet"] = info["path"]
    recent = [p for p in data.get("recent_wallets", []) if p != info["path"]]
    data["recent_wallets"] = ([info["path"]] + recent)[:10]
    _write_settings(data, settings)
    return info


def active_wallet_path(settings=None):
    p = _read_settings(settings).get("active_wallet")
    if p and os.path.isfile(p):
        return p
    if os.path.isfile(DEFAULT_WALLET):
        return DEFAULT_WALLET
    return None


def recent_wallets(settings=None):
    return [p for p in _read_settings(settings).get("recent_wallets", []) if os.path.isfile(p)]


def search_folders():
    """Places a wallet file is likely to be: Desktop, Documents, Downloads (incl. OneDrive)."""
    home = os.path.expanduser("~")
    out = [os.path.join(HERE, "wallets"), default_save_folder()]
    for base in (home, os.path.join(home, "OneDrive")):
        for sub in ("Desktop", "Documents", "Downloads"):
            out.append(os.path.join(base, sub))
    return [p for p in dict.fromkeys(out) if os.path.isdir(p)]


def find_wallets_for_address(address, settings=None, max_depth=3, max_files=5000):
    """Find wallet files whose address matches. Looks at the loaded wallet, recent wallets,
    then searches Desktop / Documents / Downloads (also under OneDrive) a few folders deep."""
    found, seen, checked = [], set(), 0

    def consider(path):
        nonlocal checked
        path = os.path.abspath(path)
        if path in seen:
            return
        seen.add(path)
        checked += 1
        try:
            if os.path.getsize(path) > 65536:
                return
            if inspect_wallet(path)["address"] == address:
                found.append(path)
        except (OSError, ValueError):
            pass

    for p in [active_wallet_path(settings)] + recent_wallets(settings):
        if p:
            consider(p)
    for root in search_folders():
        base_depth = root.rstrip(os.sep).count(os.sep)
        for d, dirs, files in os.walk(root):
            if d.count(os.sep) - base_depth >= max_depth:
                dirs[:] = []
            dirs[:] = [x for x in dirs if not x.startswith(".") and x not in ("node_modules", "data")]
            for f in files:
                if f.lower().endswith(".json"):
                    consider(os.path.join(d, f))
            if checked >= max_files:
                return found
    return found


def default_save_folder():
    """Suggest Documents (OneDrive Documents on Windows if present)."""
    home = os.path.expanduser("~")
    for c in (os.path.join(home, "OneDrive", "Documents"), os.path.join(home, "Documents")):
        if os.path.isdir(c):
            return os.path.join(c, "CRIM COIN Wallets")
    return os.path.join(HERE, "wallets")


COIN = params.COIN_NAME
