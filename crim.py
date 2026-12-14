#!/usr/bin/env python3
"""CRIM COIN command line - node, ASIC pool and wallet. By Bruce Bogue.

  python crim.py node   [--public] [--peer http://IP:29420] [--open]
  python crim.py pool   [--public-host IP] [--fee 1] [--min-payout 10000]   (ports 3334-3337)
  python crim.py wallet-manager
  python crim.py wallet create|load --file "D:\\My Wallets\\bruce.json"
  python crim.py wallet balance | send --to ADDRESS --amount 1.5
  python crim.py info
"""

import argparse
import getpass
import socket
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from crimcoin import params                       # noqa: E402
from crimcoin.core import Transaction              # noqa: E402
from crimcoin.node import Node, http_json          # noqa: E402
from crimcoin.wallet import Wallet, fmt, parse_amount  # noqa: E402

DEFAULT_NODE = f"http://127.0.0.1:{params.DEFAULT_RPC_PORT}"


def wallet_path(name):
    return os.path.join(HERE, "wallets", f"{name}.json")


def resolve_wallet(a):
    """--file beats --name beats the active (loaded) wallet beats wallets/main.json."""
    from crimcoin import walletstore
    if getattr(a, "file", None):
        return walletstore.normalise(a.file)
    if getattr(a, "name", None):
        return wallet_path(a.name)
    p = walletstore.active_wallet_path()
    if not p:
        sys.exit("No wallet loaded. Run 01_WALLET_MANAGER.bat to create or load one.")
    return p


def require_seal():
    """Refuse to run unless every program file is exactly as the developer signed it."""
    from crimcoin import release
    ok, why, lines = release.seal_check(HERE)
    if ok:
        print(f"  Code seal OK - {why}")
        return
    print()
    print(f"  ===== {params.COIN_NAME} WILL NOT START: CODE SEAL BROKEN =====")
    print(f"  {why}")
    for ln in lines[:30]:
        print(f"    {ln}")
    print()
    print("  Only the developer can approve program changes, by signing them with the developer wallet:")
    print("    run 10_SIGN_RELEASE_BRUCE_ONLY.bat")
    print("  If YOU did not make or approve these changes, do NOT sign. Restore the files from your backup.")
    sys.exit(1)


def pick_file_window(title):
    try:
        import tkinter
        from tkinter import filedialog
    except ImportError:
        return ""
    root = tkinter.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    p = filedialog.askopenfilename(title=title, filetypes=[("CRIM COIN wallet", "*.json"), ("All files", "*.*")])
    root.destroy()
    return p or ""


def find_developer_wallet(entry):
    """A wallet FILE PATH, or the developer ADDRESS (its wallet file is searched for), or nothing
    (the loaded wallet if it is the developer's, otherwise a file picker)."""
    from crimcoin import crypto, walletstore
    dev = params.DEVELOPER_ADDRESS
    entry = (entry or "").strip().strip('"').strip()
    if entry and crypto.is_valid_address(entry):
        if entry != dev:
            sys.exit(f"{entry} is not the developer address. Only {dev} can sign.")
        hits = walletstore.find_wallets_for_address(dev)
        if not hits:
            sys.exit("Could not find the developer wallet file. Run again and enter the wallet FILE path.")
        print(f"Found: {hits[0]}")
        return hits[0]
    if entry:
        path = walletstore.normalise(entry)
        if not os.path.isfile(path):
            sys.exit(f"No wallet file at: {path}")
        return path
    active = walletstore.active_wallet_path()
    if active and Wallet.address_of(active) == dev:
        print(f"Using the loaded developer wallet: {active}")
        return active
    path = pick_file_window(f"Choose the wallet file for {dev} (developer)")
    if not path:
        sys.exit("No wallet chosen.")
    return path


def cmd_release(a):
    from crimcoin import release
    if a.action == "verify":
        ok, why, lines = release.seal_check(HERE)
        for ln in lines[:60]:
            print(ln)
        print(("SEALED: " if ok else "NOT SEALED: ") + why)
        sys.exit(0 if ok else 1)
    path = find_developer_wallet(a.file)
    print()
    print(f"  ===== {params.COIN_NAME} DEVELOPER wallet (signs the code) =====")
    pw = getpass.getpass(f"  {params.COIN_NAME} developer wallet password: ") if Wallet.is_encrypted(path) else ""
    try:
        w = Wallet.load(path, pw)
        d = release.sign(HERE, w)
    except ValueError:
        sys.exit("Wrong wallet password.")
    except PermissionError as e:
        sys.exit(str(e))
    print(f"Signed {params.COIN_NAME} v{params.VERSION} with {d['developer_address']}.")
    print("The node and pool will now start. Any later change to a program file stops them until you sign again.")


def cmd_node(a):
    if a.network == "mainnet":
        require_seal()
    data = a.datadir or os.path.join(HERE, "data", a.network)
    host = "0.0.0.0" if a.public else "127.0.0.1"
    from crimcoin.log import make_log
    from crimcoin import backup
    backups = None if a.datadir else backup.default_dir()
    Node(data, a.network, host, a.port, a.peer, a.public_url, log=make_log(),
         backup_dir=backups).start(open_browser=a.open)


def _load(a, what="wallet"):
    path = resolve_wallet(a)
    if not os.path.exists(path):
        sys.exit(f"No {params.COIN_NAME} wallet at {path}. Run 01_WALLET_MANAGER.bat to create or load one.")
    if not Wallet.is_encrypted(path):
        pw = ""
    else:
        print()
        print(f"  ===== {params.COIN_NAME} {what} =====")
        print(f"  File: {path}")
        pw = getpass.getpass(f"  {params.COIN_NAME} {what} password: ")
    try:
        return Wallet.load(path, pw)
    except ValueError:
        sys.exit(f"Wrong {params.COIN_NAME} {what} password.")


def _ask_new_password():
    from crimcoin.walletstore import MIN_PASSWORD, check_password
    while True:
        pw = getpass.getpass(f"New {params.COIN_NAME} wallet password (at least {MIN_PASSWORD} characters, "
                             "any letters/symbols): ")
        try:
            check_password(pw)
        except ValueError as e:
            print(e)
            continue
        if pw == getpass.getpass(f"Repeat {params.COIN_NAME} wallet password: "):
            return pw
        print("Passwords do not match - try again.")


def cmd_wallet(a):
    from crimcoin import walletstore
    if a.action == "create":
        if not a.file:
            sys.exit('create needs --file "path where the wallet should be saved"')
        try:
            info = walletstore.create_wallet(a.file, _ask_new_password())
        except (OSError, ValueError) as e:
            sys.exit(str(e))
        print(f"New {params.COIN_NAME} address: {info['address']}")
        print(f"Saved to: {info['path']}  (now the active wallet)")
        print("BACK UP THIS FILE. Anyone with it can spend your CRIM; lose it and the coins are gone.")
        return
    if a.action == "load":
        if not a.file:
            sys.exit('load needs --file "path of your wallet file"')
        try:
            info = walletstore.set_active(a.file)
        except (OSError, ValueError) as e:
            sys.exit(str(e))
        print(f"Loaded wallet {info['path']}")
        print(f"Address: {info['address']}  (pool, balance and send now use this wallet)")
        return
    if a.action == "show":
        p = walletstore.active_wallet_path()
        print(f"Active wallet: {p or '(none)'}")
        if p:
            print(f"Address      : {Wallet.address_of(p)}")
        return
    if a.action == "new":
        try:
            info = walletstore.create_wallet(a.file or wallet_path(a.name or "main"),
                                             _ask_new_password())
        except (OSError, ValueError) as e:
            sys.exit(str(e))
        print(f"New {params.COIN_NAME} wallet saved to {info['path']}  (now the active wallet)")
        print(f"Address: {info['address']}")
        print("BACK UP THIS FILE. Anyone with it can spend your CRIM; lose it and the coins are gone.")
    elif a.action == "address":
        print(Wallet.address_of(resolve_wallet(a)))
    elif a.action == "balance":
        addr = a.address or Wallet.address_of(resolve_wallet(a))
        r = http_json(f"{a.node}/balance/{addr}")
        print(f"Address  : {addr}")
        print(f"Spendable: {r['balance_fmt']}")
        print(f"Immature : {r['immature_fmt']}  (mined coins unlock after "
              f"{params.COINBASE_MATURITY} blocks)")
    elif a.action == "send":
        if not a.to or not a.amount:
            sys.exit("send needs --to ADDRESS and --amount N")
        w = _load(a)
        amount = parse_amount(a.amount)
        fee = parse_amount(a.fee)
        info = http_json(f"{a.node}/balance/{w.address}")
        if info["balance"] < amount + fee:
            sys.exit(f"Insufficient spendable balance: {info['balance_fmt']}")
        tx = Transaction(w.public_key.hex(), a.to, amount, fee, info["next_nonce"], a.memo or "")
        tx.sign(w.private_key, http_json(f"{a.node}/info")["network"])
        try:
            r = http_json(f"{a.node}/tx", tx.to_dict())
        except RuntimeError as e:
            sys.exit(f"Rejected: {e}")
        print(f"Sent {fmt(amount)} to {a.to} (fee {fmt(fee)})")
        print(f"txid: {r['txid']}")


def text_wallet_menu(node):
    """Wallet manager without a window (used if tkinter is unavailable)."""
    from crimcoin import walletstore
    while True:
        p = walletstore.active_wallet_path()
        print(f"\n=== {params.COIN_NAME} Wallet Manager ===")
        print(f"Active wallet: {p or '(none)'}")
        if p:
            print(f"Address      : {Wallet.address_of(p)}")
        print("1) Create new address (choose where to save it)")
        print("2) Load wallet file from any location")
        print("3) Show balance")
        print("4) Quit")
        c = input("Choose 1-4: ").strip()
        try:
            if c == "1":
                path = input(f"Save as [{os.path.join(walletstore.default_save_folder(), 'crim_wallet.json')}]: ").strip() \
                    or os.path.join(walletstore.default_save_folder(), "crim_wallet.json")
                info = walletstore.create_wallet(path, _ask_new_password())
                print(f"Created {info['address']}\nSaved to {info['path']}\nBACK UP THIS FILE.")
            elif c == "2":
                info = walletstore.set_active(input("Path of wallet file: "))
                print(f"Loaded {info['address']}")
            elif c == "3" and p:
                r = http_json(f"{node}/balance/{Wallet.address_of(p)}", timeout=5)
                print(f"Spendable {r['balance_fmt']}   Immature {r['immature_fmt']}")
            elif c == "4":
                return
        except Exception as e:
            print(f"Error: {e}")


def cmd_wallet_manager(a):
    if a.text:
        return text_wallet_menu(a.node)
    try:
        from crimcoin import wallet_gui
    except ImportError:
        print("Window toolkit (tkinter) not available - using the text menu.")
        return text_wallet_menu(a.node)
    wallet_gui.run(a.node)


def lan_ip():
    """This PC's address on the home network (what an ASIC on the same router connects to)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            return s.getsockname()[0]
    except OSError:
        return "YOUR-PC-IP"


def cmd_pool(a):
    require_seal()
    from crimcoin.pool import Pool
    from crimcoin import backup
    from crimcoin.log import make_log
    from crimcoin.walletstore import normalise as walletstore_normalise
    if a.file and not os.path.exists(walletstore_normalise(a.file)) and \
            not any(c in a.file for c in "\\/:") and os.path.exists(wallet_path(a.file.removesuffix(".json"))):
        a.name, a.file = a.file.removesuffix(".json"), None          # --file pool  ==  wallets\pool.json
    if not 0 <= a.fee <= 100:
        sys.exit("--fee must be between 0 and 100 (percent).")
    try:
        min_payout = parse_amount(a.min_payout)
    except ValueError as e:
        sys.exit(f"--min-payout: {e}")
    if min_payout <= params.MIN_FEE:
        sys.exit("--min-payout must be more than the transaction fee.")
    try:
        info = http_json(a.node.rstrip("/") + "/info", timeout=5)
    except Exception:
        sys.exit(f"The pool needs a running CRIM COIN node at {a.node}. Start the node first "
                 "(02_START_NODE.bat), then start the pool.")
    w = _load(a, "pool wallet")
    log = make_log(os.path.join(HERE, "POOL_LOG.txt"))
    datadir = a.datadir if os.path.isabs(a.datadir) else os.path.join(HERE, a.datadir)
    if info.get("network") != "mainnet" and a.datadir == "pool_data":
        datadir = os.path.join(HERE, f"pool_data_{info.get('network')}")
    try:
        pool = Pool(w, node_url=a.node, data_dir=datadir, port=a.port, stats_port=a.stats_port,
                    ports={1: a.ks_port, 2: a.al_port, 3: a.rx_port}, public_host=a.public_host or lan_ip(),
                    fee_percent=a.fee, min_payout=min_payout, net_name=info.get("network", "mainnet"),
                    payout_interval=max(60, int(a.payout_minutes * 60)), start_diff=a.start_diff,
                    name=f"{params.COIN_NAME} pool", log=log, backup_dir=backup.default_dir())
    except RuntimeError as e:
        sys.exit(str(e))
    log("ASIC settings: use the URL for your miner's family (listed above), Worker <your address>.rig1, Password x")
    log("Lend hashrate: Password loanto=<their address> (they get 70%, you keep 30%)")
    try:
        pool.start(block=True)
    except OSError as e:
        if getattr(e, "errno", None) in (98, 10048, 48) or getattr(e, "winerror", None) == 10048:
            sys.exit(f"Port {a.port} or {a.stats_port} is already in use - is the pool already running? "
                     "Close the other pool window, or use --port / --stats-port.")
        raise
    finally:
        log.flush()


def cmd_info(a):
    i = http_json(f"{a.node}/info")
    for k in ("coin", "algorithm", "developer", "network", "height", "difficulty",
              "network_hashrate", "supply_fmt", "block_reward_fmt", "next_halving_height",
              "mempool", "peers", "tip"):
        print(f"{k:>17}: {i.get(k, '-')}")


def main():
    ap = argparse.ArgumentParser(prog="crim", description=f"{params.COIN_NAME} ({params.ALGORITHM}) "
                                 f"by {params.DEVELOPER}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    n = sub.add_parser("node", help="run a full node")
    n.add_argument("--port", type=int, default=params.DEFAULT_RPC_PORT)
    n.add_argument("--peer", action="append", default=[], help="peer node URL (repeatable)")
    n.add_argument("--public", action="store_true", help="listen on all interfaces (LAN/internet)")
    n.add_argument("--public-url", help="URL other nodes should use to reach you")
    n.add_argument("--network", default="mainnet", choices=list(params.NETWORKS))
    n.add_argument("--datadir")
    n.add_argument("--open", action="store_true", help="open the dashboard in your browser")
    n.set_defaults(fn=cmd_node)

    w = sub.add_parser("wallet", help="wallet commands")
    w.add_argument("action", choices=["create", "load", "show", "new", "address", "balance", "send"])
    for flag in ("--name", "--file", "--address", "--to", "--amount", "--memo"):
        w.add_argument(flag)
    w.add_argument("--fee", default="0.0001")
    w.add_argument("--node", default=DEFAULT_NODE)
    w.set_defaults(fn=cmd_wallet)

    wm = sub.add_parser("wallet-manager", help="create / load wallets in any folder")
    wm.add_argument("--node", default=DEFAULT_NODE)
    wm.add_argument("--text", action="store_true", help="text menu instead of a window")
    wm.set_defaults(fn=cmd_wallet_manager)

    pl = sub.add_parser("pool", help="run the ASIC pool (stratum) next to your node")
    pl.add_argument("--node", default=DEFAULT_NODE)
    pl.add_argument("--file", help="pool wallet file (default: your active wallet)")
    pl.add_argument("--name")
    pl.add_argument("--port", type=int, default=params.DEFAULT_STRATUM_PORT)
    pl.add_argument("--ks-port", type=int, default=params.ALGOS[1].port, help="IceRiver KS (kHeavyHash) port")
    pl.add_argument("--al-port", type=int, default=params.ALGOS[2].port, help="IceRiver AL (Blake3) port")
    pl.add_argument("--rx-port", type=int, default=params.ALGOS[3].port, help="IceRiver RX0 (SHA512/256d) port")
    pl.add_argument("--stats-port", type=int, default=params.DEFAULT_STATS_PORT)
    pl.add_argument("--fee", type=float, default=1.0, help="pool fee in percent (default 1)")
    pl.add_argument("--min-payout", default="10000", help="minimum payout in CRIM (default 10000)")
    pl.add_argument("--payout-minutes", type=float, default=10)
    pl.add_argument("--start-diff", type=float, default=None, help="starting share difficulty")
    pl.add_argument("--public-host", default="", help="your public IP or host name, shown to miners")
    pl.add_argument("--datadir", default="pool_data")
    pl.set_defaults(fn=cmd_pool)

    rl = sub.add_parser("release", help="check the code seal, or sign the code (Bruce only)")
    rl.add_argument("action", choices=["verify", "sign"])
    rl.add_argument("--file", help="developer wallet file path, or the developer address")
    rl.set_defaults(fn=cmd_release)

    i = sub.add_parser("info", help="show node / network info")
    i.add_argument("--node", default=DEFAULT_NODE)
    i.set_defaults(fn=cmd_info)

    a = ap.parse_args()
    try:
        a.fn(a)
    except FileNotFoundError as e:                 # friendly message, never a traceback
        sys.exit(f"File not found: {e.filename}")
    except KeyboardInterrupt:
        sys.exit(1)


if __name__ == "__main__":
    main()
