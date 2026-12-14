"""CRIM COIN Wallet Manager window (tkinter - included with Python on Windows)."""

import os
import subprocess
import sys
import threading

import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

from . import params, walletstore
from .core import Transaction
from .node import http_json
from .wallet import Wallet, fmt, parse_amount

BG, PANEL, FG, ACCENT = "#140a12", "#24121f", "#f3e6ee", "#a3195b"


class WalletManager(tk.Tk):
    def __init__(self, node_url):
        super().__init__()
        self.node = node_url.rstrip("/")
        self.title(f"{params.COIN_NAME} Wallet Manager")
        self.geometry("720x430")
        self.configure(bg=BG)
        self.minsize(620, 400)
        self.info = None

        head = tk.Frame(self, bg=ACCENT)
        head.pack(fill="x")
        tk.Label(head, text=params.COIN_NAME, font=("Segoe UI", 20, "bold"), bg=ACCENT,
                 fg="white").pack(side="left", padx=16, pady=10)
        tk.Label(head, text=f"{params.ALGORITHM}  ·  by {params.DEVELOPER}", bg=ACCENT,
                 fg="white").pack(side="left")

        btns = tk.Frame(self, bg=BG)
        btns.pack(fill="x", padx=16, pady=(14, 6))
        for text, cmd in (("Create new address…", self.create),
                          ("Load wallet file…", self.load),
                          ("Copy address", self.copy),
                          ("Open wallet folder", self.open_folder)):
            tk.Button(btns, text=text, command=cmd, bg=PANEL, fg=FG, activebackground=ACCENT,
                      relief="flat", padx=12, pady=6).pack(side="left", padx=(0, 8))

        rec = tk.Frame(self, bg=BG)
        rec.pack(fill="x", padx=16)
        tk.Label(rec, text="Recent wallets:", bg=BG, fg=FG).pack(side="left")
        self.recent = ttk.Combobox(rec, state="readonly", width=70)
        self.recent.pack(side="left", padx=8, fill="x", expand=True)
        self.recent.bind("<<ComboboxSelected>>", lambda e: self._activate(self.recent.get()))

        card = tk.Frame(self, bg=PANEL)
        card.pack(fill="both", expand=True, padx=16, pady=12)
        self.v_path = tk.StringVar()
        self.v_addr = tk.StringVar()
        self.v_bal = tk.StringVar()
        self.v_imm = tk.StringVar()
        for label, var, big in (("Active wallet file", self.v_path, False),
                                ("Address", self.v_addr, True),
                                ("Spendable", self.v_bal, True),
                                ("Immature (unlocks after 10 blocks)", self.v_imm, False)):
            tk.Label(card, text=label.upper(), bg=PANEL, fg="#c9a7bb",
                     font=("Segoe UI", 8)).pack(anchor="w", padx=14, pady=(10, 0))
            e = tk.Entry(card, textvariable=var, bg=PANEL, fg=FG, relief="flat",
                         readonlybackground=PANEL, font=("Consolas", 13 if big else 10))
            e.configure(state="readonly")
            e.pack(fill="x", padx=14)

        bottom = tk.Frame(self, bg=BG)
        bottom.pack(fill="x", padx=16, pady=(0, 12))
        tk.Button(bottom, text="Refresh balance", command=self.refresh, bg=PANEL, fg=FG,
                  relief="flat", padx=12, pady=6).pack(side="left")
        tk.Button(bottom, text="Send CRIM…", command=self.send, bg=ACCENT, fg="white",
                  relief="flat", padx=12, pady=6).pack(side="left", padx=8)
        self.status = tk.Label(bottom, text="", bg=BG, fg="#c9a7bb")
        self.status.pack(side="left", padx=8)

        p = walletstore.active_wallet_path()
        if p:
            self._activate(p, quiet=True)
        else:
            self._show(None)
            self.status.config(text="No wallet yet - click 'Create new address…'")
        self._fill_recent()

    # ------------------------------------------------------------------ helpers
    def _fill_recent(self):
        self.recent["values"] = walletstore.recent_wallets()

    def _show(self, info):
        self.info = info
        self.v_path.set(info["path"] if info else "(none)")
        self.v_addr.set(info["address"] if info else "")
        self.v_bal.set("")
        self.v_imm.set("")
        if info:
            self.refresh()

    def _activate(self, path, quiet=False):
        try:
            info = walletstore.set_active(path)
        except (OSError, ValueError) as e:
            if not quiet:
                messagebox.showerror("Cannot load wallet", str(e))
            return
        self._show(info)
        self._fill_recent()
        self.status.config(text="Wallet loaded - pool, balance and send now use it")

    # ------------------------------------------------------------------ actions
    def create(self):
        folder = walletstore.default_save_folder()
        os.makedirs(folder, exist_ok=True)
        path = filedialog.asksaveasfilename(
            title="Save new CRIM COIN wallet as…", initialdir=folder,
            initialfile="crim_wallet.json", defaultextension=".json",
            filetypes=[("CRIM COIN wallet", "*.json")])
        if not path:
            return
        if os.path.exists(path):
            messagebox.showerror("File exists", "That file already exists. Wallets are never "
                                 "overwritten - choose a new name.")
            return
        pw = None
        while pw is None:
            pw = simpledialog.askstring(
                "Password", f"New wallet password\n(at least {walletstore.MIN_PASSWORD} "
                "characters - any letters, numbers or symbols):", show="*", parent=self)
            if pw is None:                       # Cancel
                return
            try:
                walletstore.check_password(pw)
            except ValueError as e:
                messagebox.showerror("Password", str(e))
                pw = None
                continue
            if pw != simpledialog.askstring("Password", "Repeat password:", show="*", parent=self):
                messagebox.showerror("Password", "Passwords did not match - try again.")
                pw = None
        try:
            info = walletstore.create_wallet(path, pw)
        except (OSError, ValueError) as e:
            messagebox.showerror("Could not create wallet", str(e))
            return
        self._show(info)
        self._fill_recent()
        messagebox.showinfo("New address created",
                            f"Address:\n{info['address']}\n\nSaved to:\n{info['path']}\n\n"
                            "BACK UP THIS FILE. Anyone with it can spend your CRIM.")

    def load(self):
        path = filedialog.askopenfilename(
            title="Load CRIM COIN wallet", initialdir=walletstore.default_save_folder(),
            filetypes=[("CRIM COIN wallet", "*.json"), ("All files", "*.*")])
        if path:
            self._activate(path)

    def copy(self):
        if self.info:
            self.clipboard_clear()
            self.clipboard_append(self.info["address"])
            self.status.config(text="Address copied to clipboard")

    def open_folder(self):
        if not self.info:
            return
        folder = os.path.dirname(self.info["path"])
        if sys.platform.startswith("win"):
            os.startfile(folder)                       # noqa: SIM115 (Windows only)
        else:
            subprocess.Popen(["xdg-open", folder])

    def refresh(self):
        if not self.info:
            return
        addr = self.info["address"]
        self.status.config(text="Checking balance…")

        def work():
            try:
                r = http_json(f"{self.node}/balance/{addr}", timeout=5)
                self.after(0, lambda: (self.v_bal.set(r["balance_fmt"]),
                                       self.v_imm.set(r["immature_fmt"]),
                                       self.status.config(text="Balance updated")))
            except Exception:
                self.after(0, lambda: self.status.config(
                    text="Node not running - start 02_START_NODE.bat to see balances"))
        threading.Thread(target=work, daemon=True).start()

    def send(self):
        if not self.info:
            messagebox.showinfo("No wallet", "Create or load a wallet first.")
            return
        to = simpledialog.askstring("Send CRIM", "Recipient address:", parent=self)
        if not to:
            return
        amt = simpledialog.askstring("Send CRIM", "Amount of CRIM:", parent=self)
        if not amt:
            return
        try:
            amount = parse_amount(amt)
            fee = parse_amount("0.0001")
            pw = ""
            if self.info["encrypted"]:
                pw = simpledialog.askstring("Password", "Wallet password:", show="*",
                                            parent=self) or ""
            w = Wallet.load(self.info["path"], pw)
            bal = http_json(f"{self.node}/balance/{w.address}", timeout=5)
            if bal["balance"] < amount + fee:
                raise ValueError(f"Not enough spendable CRIM ({bal['balance_fmt']})")
            if not messagebox.askyesno("Confirm", f"Send {fmt(amount)}\nto {to.strip()}\n"
                                       f"fee {fmt(fee)}?"):
                return
            tx = Transaction(w.public_key.hex(), to.strip(), amount, fee, bal["next_nonce"])
            tx.sign(w.private_key, http_json(f"{self.node}/info", timeout=5)["network"])
            r = http_json(f"{self.node}/tx", tx.to_dict(), timeout=10)
            if "txid" not in r:
                raise ValueError(str(r))
            messagebox.showinfo("Sent", f"Sent {fmt(amount)}\ntxid: {r['txid']}")
            self.refresh()
        except Exception as e:
            messagebox.showerror("Send failed", str(e))


def run(node_url):
    WalletManager(node_url).mainloop()
