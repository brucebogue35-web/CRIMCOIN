"""Official-release fingerprints and the developer's signature.

* CHECKSUMS.txt          - SHA-256 fingerprint of every file in the release.
* RELEASE_SIGNATURE.json - Ed25519 signature over CHECKSUMS.txt, made with the private key of
                           the developer address (params.DEVELOPER_ADDRESS). Only the holder of
                           that wallet - Bruce Bogue - can produce a signature that verifies.

`python crim.py release verify` checks every file against the fingerprints and checks the
signature belongs to the locked developer address. Any edited, added or missing file is reported.
"""

import hashlib
import json
import os

from . import crypto, ed25519, params

CHECKSUMS = "CHECKSUMS.txt"
SIGNATURE = "RELEASE_SIGNATURE.json"
SKIP_DIRS = {"data", "wallets", "pool_data", "__pycache__", ".git", "dist", ".venv"}
SKIP_FILES = {CHECKSUMS, SIGNATURE, "settings.json", "POOL_LOG.txt", "TEST_RESULTS.txt"}
DOMAIN = b"CRIMCOIN-release-v1|"


def release_files(root):
    out = []
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS and not x.startswith("pool_data"))
        for f in sorted(files):
            rel = os.path.relpath(os.path.join(d, f), root).replace(os.sep, "/")
            if rel in SKIP_FILES or f.endswith(".pyc"):
                continue
            out.append(rel)
    return sorted(out)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def make_checksums(root):
    lines = [f"{sha256_file(os.path.join(root, r))}  {r}" for r in release_files(root)]
    text = (f"# {params.COIN_NAME} v{params.VERSION} official file fingerprints (SHA-256)\n"
            f"# developer address: {params.DEVELOPER_ADDRESS}\n"
            f"# mainnet genesis  : {params.MAINNET_GENESIS_HASH}\n" + "\n".join(lines) + "\n")
    with open(os.path.join(root, CHECKSUMS), "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    return text


def check_files(root):
    """Return (problems, checked_count, extras). problems = MODIFIED / MISSING release files
    (these mean it is not the official release). extras = files you added yourself, such as
    logs or notes; they are listed but do not count as tampering."""
    path = os.path.join(root, CHECKSUMS)
    if not os.path.isfile(path):
        return [f"{CHECKSUMS} is missing"], 0, []
    expected = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            if line.startswith("#") or not line.strip():
                continue
            digest, rel = line.rstrip("\n").split("  ", 1)
            expected[rel] = digest
    problems = []
    present = set(release_files(root))
    for rel, digest in sorted(expected.items()):
        if rel not in present:
            problems.append(f"MISSING  {rel}")
        elif sha256_file(os.path.join(root, rel)) != digest:
            problems.append(f"MODIFIED {rel}")
    extras = [f"EXTRA    {rel}" for rel in sorted(present - set(expected))]
    return problems, len(expected), extras


def sign(root, wallet):
    """Bruce only: sign the release with the wallet whose address is DEVELOPER_ADDRESS."""
    if wallet.address != params.DEVELOPER_ADDRESS:
        raise PermissionError(f"Only the developer wallet {params.DEVELOPER_ADDRESS} can sign a release "
                              f"(this wallet is {wallet.address}).")
    text = make_checksums(root).encode("utf-8")
    sig = ed25519.sign(wallet.private_key, DOMAIN + text)
    data = {"coin": params.COIN_NAME, "version": params.VERSION,
            "developer_address": params.DEVELOPER_ADDRESS,
            "public_key": wallet.public_key.hex(), "signature": sig.hex(),
            "checksums_sha256": hashlib.sha256(text).hexdigest()}
    with open(os.path.join(root, SIGNATURE), "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    return data


def verify(root):
    """Returns dict: files_ok, problems, signed, signature_ok, message."""
    problems, n, extras = check_files(root)
    res = {"files_ok": not problems, "files_checked": n, "problems": problems, "extras": extras,
           "signed": False, "signature_ok": False}
    sp = os.path.join(root, SIGNATURE)
    if os.path.isfile(sp):
        res["signed"] = True
        try:
            with open(sp, "r", encoding="utf-8") as f:
                data = json.load(f)
            pub = bytes.fromhex(data["public_key"])
            with open(os.path.join(root, CHECKSUMS), "rb") as f:
                text = f.read()
            res["signature_ok"] = (crypto.pubkey_to_address(pub) == params.DEVELOPER_ADDRESS
                                   and ed25519.verify(pub, DOMAIN + text,
                                                      bytes.fromhex(data["signature"])))
        except Exception:
            res["signature_ok"] = False
    if res["files_ok"] and res["signature_ok"]:
        res["message"] = (f"OFFICIAL RELEASE: all {n} files match and are signed by the developer "
                          f"{params.DEVELOPER_ADDRESS}")
    elif res["files_ok"] and not res["signed"]:
        res["message"] = f"All {n} files match their fingerprints, but this release is not signed yet."
    elif res["signed"] and not res["signature_ok"]:
        res["message"] = "SIGNATURE INVALID: this release was not signed by the developer, or was altered."
    else:
        res["message"] = (f"NOT AN UNMODIFIED RELEASE: {len(problems)} release file(s) modified or "
                          "missing.")
    if extras and res["files_ok"]:
        res["message"] += f" ({len(extras)} extra file(s) you added are not part of the release.)"
    return res


# ----------------------------------------------------------------------------- the seal
CODE_EXT = (".py", ".bat", ".html", ".cl", ".ps1", ".cmd", ".vbs", ".js")


def seal_check(root):
    """The node and the pool only start when this returns ok.

    ok means: every program file matches the fingerprints, the fingerprints are signed by the developer
    wallet (params.DEVELOPER_ADDRESS), and no program file has been added. Only Bruce can make that
    true again after a change, by signing with his developer wallet password."""
    r = verify(root)
    added = [e for e in r["extras"] if e.lower().endswith(CODE_EXT)]
    ok = r["files_ok"] and r["signature_ok"] and not added
    lines = list(r["problems"]) + [a.replace("EXTRA   ", "ADDED   ") for a in added]
    if ok:
        return True, r["message"], []
    if not r["signed"]:
        why = "This copy has not been signed by the developer yet."
    elif not r["signature_ok"]:
        why = "The developer signature is missing or not valid."
    else:
        why = f"{len(lines)} program file(s) were changed, removed or added since the developer signed."
    return False, why, lines
