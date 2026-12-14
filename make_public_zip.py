"""Builds the ZIP to give to other people: program files only - never wallets, chain data, settings or logs."""
import os
import sys
import zipfile

from crimcoin import params, release

ROOT = os.path.dirname(os.path.abspath(__file__))


def is_program_file(rel):
    top, _, rest = rel.partition("/")
    if rest:
        return (top in ("crimcoin", "tests") and "/" not in rest
                and rest.endswith((".py", ".html", ".svg")))
    return rel in ("LICENSE", "README.md", ".gitignore", "beginning.wav") or rel.endswith((".bat", ".py"))


def build(root=ROOT):
    ok, why, lines = release.seal_check(root)
    if not ok:
        raise SystemExit("Sign the code first (10_SIGN_RELEASE_BRUCE_ONLY.bat): " + why + "\n" + "\n".join(lines))
    files = [r for r in release.release_files(root) if is_program_file(r)]
    with open(os.path.join(root, release.CHECKSUMS), encoding="utf-8") as f:
        signed = [x.rstrip("\n").split("  ", 1)[1] for x in f if x.strip() and not x.startswith("#")]
    stray = [s for s in signed if s not in files]
    if stray:
        raise SystemExit("These signed files are not program files. Move them out of the folder and sign "
                         "again:\n  " + "\n  ".join(stray))
    os.makedirs(os.path.join(root, "dist"), exist_ok=True)
    out = os.path.join(root, "dist", f"CRIM_COIN_v{params.VERSION}_LATEST.zip")
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for rel in files + [release.CHECKSUMS, release.SIGNATURE]:
            z.write(os.path.join(root, rel), "CRIMCOIN/" + rel)
    return out


if __name__ == "__main__":
    sys.path.insert(0, ROOT)
    print("Public ZIP made:", build())
