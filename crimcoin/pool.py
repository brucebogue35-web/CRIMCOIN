"""CRIM COIN mining pool for Scrypt ASICs: standard Stratum v1, PPLNS shares, automatic payouts.

Point an ASIC at  stratum+tcp://<this PC>:3334  with its worker name set to
<your CRIM address>.<any rig name>  and password  x.

The pool runs next to a CRIM COIN node and talks to it through the node's web API. Rewards are split
PPLNS by the work of the most recent shares. Every payout is saved BEFORE it is sent, so a restart
can never lose it or pay it twice.
"""

import collections
import math
import struct
import json
import os
import queue
import shutil
import secrets
import socket
import sys
import socketserver
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import urllib.error
import urllib.request
from urllib.parse import urlparse

from . import backup, crypto, params
from .core import Block, Transaction
from .node import http_json, urlopen
from .wallet import fmt

PROTOCOL = "stratum v1 (Scrypt)"
DIFF1 = 0xFFFF << 224          # Scrypt stratum difficulty 1 (about 65,536 hashes)
DEFAULT_STRATUM_PORT = params.DEFAULT_STRATUM_PORT
DEFAULT_STATS_PORT = params.DEFAULT_STATS_PORT
EXTRANONCE2_SIZE = 4
MAX_LINE = 4096                 # bytes per protocol line
LOGIN_SECONDS = 30              # a connection that has not logged in by then is dropped
MAX_SUBMITS_PER_SECOND = 30     # per session
BAN_AFTER_INVALID = 50          # invalid shares in a row before the session is dropped
STRIKES_TO_BAN = 5              # dropped sessions from one IP within STRIKE_WINDOW before the IP is blocked
STRIKE_WINDOW = 600
BAN_SECONDS = 600
HASHRATE_WINDOW = 600           # seconds of shares used for hashrate estimates
HISTORY_EVERY = 30              # seconds between samples of the pool's hashrate and reject rate
HISTORY_POINTS = 240            # about two hours of samples
JOB_REFRESH_SECONDS = 20
JOBS_KEPT = 16
# IceRiver KS miners work through their share of the nonces in a few seconds and then send the same
# shares again, so they get fresh work (a new block time) much more often than other miners.
KASPA_JOB_SECONDS = 2
SUMMARY_SECONDS = 300
STEADY_WARMUP_RETARGETS = 3     # IceRiver: free difficulty changes while it settles in
STEADY_RETARGET_SECONDS = 600   # then at most one change per 10 minutes, and only if 2x off           # each miner's share summary is written to the log this often
MATURITY_MARGIN = 2             # extra confirmations on top of COINBASE_MATURITY before crediting
MAX_PAYOUTS_PER_ROUND = 200
MAX_SHARE_ENTRIES = 100_000     # share log entries kept before the oldest are grouped together
COMPACT_CHUNK = 1_000
SEND_QUEUE = 256                # messages waiting for a slow miner before it is dropped
CONFIRMATIONS_FOR_PAYMENT = 3   # a payout counts as done after this many blocks
IS_WINDOWS = os.name == "nt"


def diff_to_target(d, diff1=DIFF1) -> int:
    """Share target for a stratum difficulty (may be a fraction)."""
    return min((1 << 256) - 1, int(diff1 / max(1e-12, float(d))))


def target_to_diff(t, diff1=DIFF1) -> float:
    return diff1 / max(1, int(t))


def target_to_work(t) -> int:
    """Average number of hashes needed to meet a target. Shares are weighted by this."""
    return max(1, (1 << 256) // (int(t) + 1))


def stratum_prevhash(prev_hash: str) -> str:
    """The odd word order stratum uses for the previous block: each 4-byte group reversed."""
    raw = bytes.fromhex(prev_hash)[::-1]
    return b"".join(raw[i:i + 4][::-1] for i in range(0, 32, 4)).hex()


# ============================================================================ accounting
BLOCK_UNIT = 1 << 32           # PPLNS weight of one whole block's worth of work, for every algorithm


def solo_from_password(pw):
    """True when the password has the word "solo" (alone or among other words)."""
    words = str(pw or "").replace(";", ",").replace(" ", ",").split(",")
    return any(w.strip().lower() in ("solo", "mode=solo", "m=solo") for w in words)


def referrer_from_password(pw):
    """The stratum password may name who told you about the pool: "ref=S..." (or ref:S...),
    alone or among other words like "x,ref=S...". A password that is just an address also counts."""
    for part in str(pw or "").replace(";", ",").replace(" ", ",").split(","):
        part = part.strip()
        if part.lower().startswith("loan"):     # an old loanto= setting is not a referrer
            continue
        if part[:4].lower() in ("ref=", "ref:"):
            part = part[4:].strip()
        if crypto.is_valid_address(part):
            return part
    return ""


class PoolLedger:
    """Shares, PPLNS credits, balances, the payout outbox and payment history.
    Saved atomically as JSON (with a backup copy) after every change of money."""

    def __init__(self, path, fee_percent=1.0, pplns_factor=2.0):
        self.path = path
        self.fee_bp = int(round(float(fee_percent) * 100))       # basis points: 1% = 100
        if not 0 <= self.fee_bp <= 10_000:
            raise ValueError("pool fee must be between 0 and 100 percent")
        self.pplns_factor = float(pplns_factor)
        self.lock = threading.RLock()
        self.load_problems = []
        # share log, oldest first: [address, difficulty] or, for grouped old shares,
        # [{address: difficulty, ...}, total difficulty]
        self.shares = collections.deque()
        self.share_sum = 0
        self.balances = {}                         # address -> blush, matured and unpaid
        self.pending = []                          # blocks waiting for maturity, with credits
        self.blocks = collections.deque(maxlen=200)
        self.payments = collections.deque(maxlen=1000)
        self.outbox = []                           # payouts sent but not yet safely in a block
        self.paid = {}                             # address -> total blush paid
        # every miner who ever sent an accepted share: address -> {"first": time or None, "ref": referrer}
        self.miners = {}
        self.genesis = None                        # the network these balances belong to
        self.totals = {"blocks_found": 0, "blocks_confirmed": 0, "blocks_orphaned": 0,
                       "paid": 0, "pool_fees": 0, "tx_fees_spent": 0, "payouts_requeued": 0}
        self.load()

    # ---------------------------------------------------------------- persistence
    def load(self):
        d = None
        problems = []
        for p in (self.path, self.path + ".bak"):
            if not os.path.exists(p):
                continue
            try:
                with open(p, "r", encoding="utf-8") as f:
                    d = json.load(f)
                if p != self.path:
                    problems.append(f"{os.path.basename(self.path)} was damaged; loaded the backup copy")
                break
            except (OSError, ValueError) as e:
                problems.append(f"{p}: {e}")
        if d is None:
            if problems:                           # files exist but none can be read: never start at zero
                raise RuntimeError("pool balances file can't be read (" + "; ".join(problems) +
                                   "). Restore pool_state.json from a backup before starting the pool.")
            return
        self.load_problems = problems
        self.shares = collections.deque()
        for key, x in d.get("shares", []):
            self.shares.append([dict((a, int(v)) for a, v in key.items()) if isinstance(key, dict) else key,
                                int(x)])
        self.share_sum = sum(x for _, x in self.shares)
        self.balances = {a: int(v) for a, v in d.get("balances", {}).items()}
        self.pending = d.get("pending", [])
        self.blocks = collections.deque(d.get("blocks", []), maxlen=200)
        self.payments = collections.deque(d.get("payments", []), maxlen=1000)
        self.outbox = d.get("outbox", [])
        self.paid = {a: int(v) for a, v in d.get("paid", {}).items()}
        if "miners" in d:
            self.miners = {a: {"first": m.get("first"), "ref": str(m.get("ref") or "")}
                           for a, m in d["miners"].items() if crypto.is_valid_address(a)}
        else:                                      # older file: these miners joined before the list began
            known = set(self.paid) | set(self.balances) | {k for k, _ in self.shares if isinstance(k, str)}
            self.miners = {a: {"first": None, "ref": ""} for a in known if crypto.is_valid_address(a)}
        self.totals.update(d.get("totals", {}))
        self.genesis = d.get("genesis")

    def save(self):
        with self.lock:
            d = {"version": 2, "saved_at": int(time.time()), "genesis": self.genesis,
                 "shares": list(self.shares),
                 "balances": self.balances, "pending": self.pending, "blocks": list(self.blocks),
                 "payments": list(self.payments), "outbox": self.outbox, "paid": self.paid,
                 "miners": self.miners, "totals": self.totals}
            os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(d, f, separators=(",", ":"))
                f.flush()
                os.fsync(f.fileno())
            for attempt in range(20):              # Windows: antivirus/indexer can hold the file briefly
                try:
                    if os.path.exists(self.path):
                        shutil.copyfile(self.path, self.path + ".bak")
                    os.replace(tmp, self.path)
                    return
                except PermissionError:
                    if attempt == 19:
                        raise
                    time.sleep(0.1)

    def has_data(self):
        with self.lock:
            return bool(self.shares or self.balances or self.pending or self.outbox or self.payments
                        or self.totals.get("blocks_found"))

    def bind_network(self, genesis, log=print):
        """Balances only mean something on the network they were earned on. If the node is on a
        different network (e.g. CRIM COIN restarted as v4), set the old file aside and start fresh.
        Returns True if the old balances were set aside."""
        with self.lock:
            if self.genesis == genesis:
                return False
            if self.genesis is None and not self.has_data():
                self.genesis = genesis
                self.save()
                return False
            stamp = time.strftime("%Y%m%d_%H%M%S")
            aside = self.path[:-5] + f"_OLD_NETWORK_{stamp}.json"
            self.save()
            os.replace(self.path, aside)
            bak = self.path + ".bak"
            if os.path.exists(bak):
                os.replace(bak, aside + ".bak")
            fee_bp, factor, path = self.fee_bp, self.pplns_factor, self.path
            PoolLedger.__init__(self, path, fee_percent=fee_bp / 100, pplns_factor=factor)
            self.genesis = genesis
            self.save()
        log(f"[pool] the node is on a different CRIM COIN network than the saved pool balances: "
            f"they were set aside in {os.path.basename(aside)} and this pool starts fresh")
        return True

    # ---------------------------------------------------------------- shares and PPLNS
    def window_size(self, net_diff):
        return max(1, int(self.pplns_factor * max(1, net_diff)))

    def add_share(self, address, diff, net_diff):
        diff = int(diff)
        with self.lock:
            last = self.shares[-1] if self.shares else None
            if last is not None and last[0] == address:
                last[1] += diff                    # same miner again: just add on (order is kept)
            else:
                self.shares.append([address, diff])
            self.share_sum += diff
            keep = 2 * self.window_size(net_diff)              # keep up to two windows
            while self.shares and self.share_sum - self.shares[0][1] >= keep:
                self.share_sum -= self.shares.popleft()[1]
            if len(self.shares) > MAX_SHARE_ENTRIES:
                self._compact()

    def note_miner(self, address, ref="", now=None):
        """Remember a miner the first time one of their shares is accepted, and who referred them.
        The first referrer given sticks; nobody can refer themselves. True if they are new."""
        with self.lock:
            m = self.miners.get(address)
            ok_ref = ref if ref and ref != address and crypto.is_valid_address(ref) else ""
            if m is None:
                self.miners[address] = {"first": int(now or time.time()), "ref": ok_ref}
                return True
            if not m["ref"] and ok_ref and m["first"] is None:   # joined before the list: may still name one
                m["ref"] = ok_ref
            return False

    def miners_report(self, limit=2000):
        """New miners (newest first) and how many miners each referrer brought in."""
        with self.lock:
            rows = [{"address": a, "first_seen": m["first"], "referred_by": m["ref"]}
                    for a, m in self.miners.items()]
        rows.sort(key=lambda r: -(r["first_seen"] or 0))
        counts = collections.Counter(r["referred_by"] for r in rows if r["referred_by"])
        refs = [{"address": a, "referred": n, "first_referral": min(
                    (r["first_seen"] or 0) for r in rows if r["referred_by"] == a)}
                for a, n in counts.items()]
        refs.sort(key=lambda r: (-r["referred"], r["first_referral"]))
        return {"total": len(rows), "referred": sum(counts.values()), "miners": rows[:limit],
                "referrers": refs[:500]}

    def _compact(self):
        """Group the oldest shares into blocks of COMPACT_CHUNK so the log stays small.
        Only shares at the old end of the window are grouped; they are then counted pro rata."""
        out = collections.deque()
        target = int(MAX_SHARE_ENTRIES * 0.8)
        while self.shares and len(self.shares) + len(out) > target:
            group, total = {}, 0
            for _ in range(min(COMPACT_CHUNK, len(self.shares))):
                key, d = self.shares.popleft()
                for a, v in (key.items() if isinstance(key, dict) else ((key, d),)):
                    group[a] = group.get(a, 0) + v
                total += d
            out.append([group, total])
            if len(out) * 2 > target:
                break
        out.extend(self.shares)
        self.shares = out

    def window_weights(self, net_diff):
        """Difficulty per address over the newest shares worth one PPLNS window."""
        need = self.window_size(net_diff)
        weights, total = {}, 0
        with self.lock:
            for key, d in reversed(self.shares):
                take = min(d, need - total)
                if isinstance(key, dict):
                    for a, v in key.items():
                        part = v * take // d if take < d else v
                        if part:
                            weights[a] = weights.get(a, 0) + part
                else:
                    weights[key] = weights.get(key, 0) + take
                total += take
                if total >= need:
                    break
        return weights

    def credit_block(self, height, block_hash, reward, net_diff, finder, solo_weights=None):
        """Split a found block's reward (minus the pool fee) over the PPLNS window.
        A solo block is not shared with the window: solo_weights says who gets it."""
        with self.lock:
            if any(p["hash"] == block_hash for p in self.pending) or \
                    any(b.get("hash") == block_hash for b in self.blocks):
                return None                        # already counted
            weights = solo_weights or self.window_weights(net_diff)
            fee = reward * self.fee_bp // 10_000
            share_out = reward - fee
            total_w = sum(weights.values())
            credits = {}
            if total_w:
                for addr, w in weights.items():
                    amt = share_out * w // total_w
                    if amt > 0:
                        credits[addr] = amt
            kept = reward - sum(credits.values())              # pool fee + rounding dust
            rec = {"height": height, "hash": block_hash, "reward": reward, "finder": finder,
                   "found_at": int(time.time()), "status": "immature", "credits": credits,
                   "pool_kept": kept, "solo": bool(solo_weights)}
            self.pending.append(rec)
            self.blocks.appendleft(dict({k: v for k, v in rec.items() if k != "credits"}, miners_paid=len(credits)))
            self.totals["blocks_found"] += 1
            self.save()
            return rec

    def _set_status(self, rec, status):
        for b in self.blocks:
            if b["height"] == rec["height"] and b["hash"] == rec["hash"]:
                b["status"] = status

    def mature(self, rec):
        with self.lock:
            if rec not in self.pending:
                return
            for addr, amt in rec["credits"].items():
                self.balances[addr] = self.balances.get(addr, 0) + int(amt)
            self.totals["pool_fees"] += int(rec.get("pool_kept", 0))
            self.totals["blocks_confirmed"] += 1
            self.pending = [p for p in self.pending if p is not rec]
            self._set_status(rec, "confirmed")
            self.save()

    def orphan(self, rec):
        with self.lock:
            if rec not in self.pending:
                return
            self.totals["blocks_orphaned"] += 1
            self.pending = [p for p in self.pending if p is not rec]
            self._set_status(rec, "orphaned")
            self.save()

    def immature_of(self, address):
        with self.lock:
            return sum(int(p["credits"].get(address, 0)) for p in self.pending)

    def due_payouts(self, min_payout, limit=MAX_PAYOUTS_PER_ROUND):
        with self.lock:
            return sorted(((a, b) for a, b in self.balances.items() if b >= min_payout),
                          key=lambda x: -x[1])[:limit]

    # ---------------------------------------------------------------- payouts (write-ahead)
    def queue_payouts(self, entries):
        """entries: dicts with address, amount, fee, nonce, txid, tx (signed), from_height.
        Takes the amounts off the balances and records them in the outbox, then saves - all
        before anything is sent, so a crash can never pay twice or lose a payment."""
        with self.lock:
            for e in entries:
                a, amt, fee = e["address"], int(e["amount"]), int(e["fee"])
                if self.balances.get(a, 0) < amt:
                    raise ValueError(f"balance of {a} is below {amt}")
                self.balances[a] -= amt
                if self.balances[a] <= 0:
                    self.balances.pop(a, None)
                self.paid[a] = self.paid.get(a, 0) + amt
                self.totals["paid"] += amt
                self.totals["tx_fees_spent"] += fee
                e = dict(e, status="sending", created=int(time.time()), tries=0, last_error="")
                self.outbox.append(e)
                self.payments.appendleft({"address": a, "amount": amt, "txid": e["txid"],
                                          "time": e["created"], "status": "sending"})
            self.save()

    def _payment_status(self, txid, status, height=None):
        for p in self.payments:
            if p.get("txid") == txid:
                p["status"] = status
                if height is not None:
                    p["height"] = height

    def payout_update(self, txid, status, height=None, error=None):
        with self.lock:
            for e in self.outbox:
                if e["txid"] == txid:
                    e["status"] = status
                    if height is not None:
                        e["height"] = height
                    if error is not None:
                        e["tries"] = e.get("tries", 0) + 1
                        e["last_error"] = str(error)[:200]
            self._payment_status(txid, status, height)
            self.save()

    def payout_done(self, txid, height):
        with self.lock:
            self.outbox = [e for e in self.outbox if e["txid"] != txid]
            self._payment_status(txid, "confirmed", height)
            self.save()

    def payout_requeue(self, txid, why):
        """The payout's transaction can never confirm: put the amount back on the balance."""
        with self.lock:
            e = next((x for x in self.outbox if x["txid"] == txid), None)
            if e is None:
                return
            a, amt, fee = e["address"], int(e["amount"]), int(e["fee"])
            self.balances[a] = self.balances.get(a, 0) + amt
            self.paid[a] = self.paid.get(a, 0) - amt
            if self.paid[a] <= 0:
                self.paid.pop(a, None)
            self.totals["paid"] -= amt
            self.totals["tx_fees_spent"] -= fee
            self.totals["payouts_requeued"] += 1
            self.outbox = [x for x in self.outbox if x["txid"] != txid]
            self._payment_status(txid, f"cancelled ({why}) - back on balance")
            self.save()

    def record_payment(self, address, amount, fee, txid):
        """Record a payment that is already confirmed (used by tools and tests)."""
        with self.lock:
            self.balances[address] = self.balances.get(address, 0) - int(amount)
            if self.balances[address] <= 0:
                self.balances.pop(address, None)
            self.paid[address] = self.paid.get(address, 0) + int(amount)
            self.totals["paid"] += int(amount)
            self.totals["tx_fees_spent"] += int(fee)
            self.payments.appendleft({"address": address, "amount": int(amount), "txid": txid,
                                      "time": int(time.time()), "status": "confirmed"})
            self.save()


# ============================================================================ stratum
class Session:
    def __init__(self, pool, sock, ip, algo=0):
        self.pool, self.sock, self.ip = pool, sock, ip
        self.algo = algo
        self.protocol = params.ALGOS[algo].protocol
        self.solo = set()                  # addresses mining solo (password "solo")
        self.big_job = False
        self.use_extranonce = True
        self.duplicates = 0
        self.relabelled = 0
        self.steady = False                # IceRiver: keep the share difficulty steady
        self.retargets = 0
        self.sent_job_id = None
        self.summary_at = time.time()
        self.summary_counts = (0, 0, 0, 0)
        self.id = secrets.token_hex(4)
        self.extranonce = None
        self.subscribed = False
        self.workers = {}                  # "address.worker" -> address
        self.refs = {}                     # address -> who referred them (from the login password)
        self.agent = ""
        self.diff = pool.start_diff[algo]
        self.sent_diff = None
        self.job_target = {}               # job id -> share target that session must meet
        self.last_retarget = time.time()
        self.shares_since_retarget = 0
        self.valid = self.invalid = self.stale = 0
        self.wstats = {}                   # "address.worker" -> [accepted, rejected, stale, duplicate]
        self.cur_login = None              # the worker the share being judged belongs to
        self.invalid_streak = 0
        self.submits = collections.deque()
        self.connected_at = time.time()
        self.last_share_at = None
        self.alive = True
        # messages go out through a queue and their own thread, so one slow or stuck miner
        # can never hold up new work for everyone else
        self.outq = queue.Queue(maxsize=SEND_QUEUE)
        threading.Thread(target=self._writer, daemon=True).start()

    def _writer(self):
        while True:
            data = self.outq.get()
            if data is None or not self.alive:
                return
            try:
                self.sock.sendall(data)
            except OSError:
                self.kill()
                return

    def kill(self):
        if self.alive:
            self.alive = False
            for fn in (lambda: self.sock.shutdown(socket.SHUT_RDWR), self.sock.close):
                try:
                    fn()
                except OSError:
                    pass
        try:
            self.outq.put_nowait(None)
        except queue.Full:
            pass

    def count(self, kind, login=None):
        """Add one to this worker's tally. kind: 0 accepted, 1 rejected, 2 stale, 3 duplicate."""
        key = login or self.cur_login or (next(iter(self.workers), None))
        if key is None:
            return
        self.wstats.setdefault(key, [0, 0, 0, 0])[kind] += 1

    def send(self, obj):
        if not self.alive:
            return
        if self.protocol == "kaspa":
            obj = dict(obj, jsonrpc="2.0")
        data = (json.dumps(obj, separators=(",", ":")) + "\n").encode()
        try:
            self.outq.put_nowait(data)
        except queue.Full:                 # miner is not reading at all: drop it
            self.kill()

    def reply(self, msg_id, result=None, error=None):
        self.send({"id": msg_id, "result": result, "error": error})


class _StratumHandler(socketserver.StreamRequestHandler):
    timeout = 900                          # drop connections silent for 15 minutes

    def handle(self):
        pool = self.server.pool
        ip = self.client_address[0]
        try:
            self.request.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        except OSError:
            pass
        algo = getattr(self.server, "algo", 0)
        pool.log(f"[pool] connection from {ip} on the {params.ALGOS[algo].name} port {pool.cfg['ports'].get(algo)}")
        s = pool.open_session(self.request, ip, algo)
        if s is None:
            pool.log(f"[pool] connection from {ip} refused (banned or too many connections)")
            return
        why = "closed by the pool"
        try:
            self.request.settimeout(LOGIN_SECONDS)     # idle strangers must not fill the pool
            while s.alive and not pool.stopping.is_set():
                if s.workers:
                    self.request.settimeout(self.timeout)
                elif time.time() - s.connected_at > LOGIN_SECONDS:
                    break
                line = self.rfile.readline(MAX_LINE + 1)
                if not line:
                    why = "the miner closed it"
                    break
                if len(line) > MAX_LINE:
                    pool.log(f"[pool] {ip}: line too long - disconnected")
                    break
                line = line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line.decode("utf-8"))
                    if not isinstance(msg, dict):
                        raise ValueError
                except (ValueError, UnicodeDecodeError):
                    s.invalid_streak += 1
                    if s.invalid_streak >= BAN_AFTER_INVALID:
                        break
                    continue
                try:
                    pool.handle_message(s, msg)
                except Exception as e:             # a bug or odd input must never kill the session thread
                    pool.log(f"[pool] error handling {str(msg.get('method'))[:40]!r} from {ip}: {e}")
                    s.reply(msg.get("id"), None, [20, "pool error - please retry"])
                if s.invalid_streak >= BAN_AFTER_INVALID:
                    pool.ban(ip, "too many invalid shares or messages")
                    break
        except (OSError, socket.timeout) as e:
            why = f"network error: {e}"
        finally:
            pool.log(f"[pool] {ip} disconnected from {params.ALGOS[s.algo].name}: {s.valid} share(s) accepted, "
                     f"{s.duplicates} duplicate, {s.invalid} rejected, {s.stale} stale ({why})")
            pool.close_session(s)
            s.kill()


class _StratumServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    # on Windows "reuse address" lets a second program take the same port; refuse that there
    allow_reuse_address = not IS_WINDOWS
    request_queue_size = 128

    def server_bind(self):
        if IS_WINDOWS and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


class _StatsServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = not IS_WINDOWS

    def handle_error(self, request, client_address):
        if isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            return                         # a browser closed the page mid-reply: harmless (WinError 10053)
        super().handle_error(request, client_address)


class Job:
    def __init__(self, job_id, block):
        self.id = job_id
        self.block = block
        self.algo = block.algo
        self.target = block.target
        self.height = block.height
        self.prev = block.prev_hash
        self.created = time.time()
        self.seen = set()                  # nonces already submitted for this job
        if self.algo == 1:
            self.pre_pow = block.pre_pow_hash()
        if self.algo == 2:
            self.core = block.core()

    def build(self, extranonce, ntime, nonce):
        """Scrypt / SHA512/256d: the miner chose extranonce2, time and a 32-bit nonce."""
        b = Block.from_dict(self.block.to_dict())
        b.extranonce, b.timestamp, b.nonce = extranonce, ntime, nonce
        b.reset()
        return b

    def build_nonce(self, nonce):
        """kHeavyHash / Blake3: only the (long) nonce changes."""
        b = Block.from_dict(self.block.to_dict())
        b.nonce = nonce
        b.reset()
        return b


# ============================================================================ the pool
class Pool:
    def __init__(self, wallet, node_url=f"http://127.0.0.1:{params.DEFAULT_RPC_PORT}", data_dir="pool_data",
                 net_name="mainnet", host="0.0.0.0", port=DEFAULT_STRATUM_PORT, ports=None,
                 stats_host="127.0.0.1", stats_port=DEFAULT_STATS_PORT, fee_percent=1.0,
                 min_payout=10_000 * params.COIN, payout_interval=600, share_seconds=10, start_diff=None,
                 pplns_factor=2.0, public_host="", public_stratum="", name="CRIM COIN pool",
                 max_conn_per_ip=32, max_connections=2000, accounting_seconds=15,
                 max_submits_per_second=MAX_SUBMITS_PER_SECOND, algos=None, log=print, backup_dir=None):
        net = params.NETWORKS[net_name]
        self.net = net
        self.algos = sorted(a for a in (algos if algos is not None else params.ALGOS)
                            if a in params.allowed_algos(net))
        ports = dict(ports or {})
        ports.setdefault(0, port)
        for a in self.algos:
            ports.setdefault(a, params.ALGOS[a].port)
        self.min_diff = {a: net.share_min[a] for a in params.ALGOS}
        self.start_diff = {a: float(start_diff) if (start_diff and a == 0) else net.share_start[a]
                           for a in params.ALGOS}
        self.wallet = wallet               # pays the miners; receives every block the pool finds
        self.address = wallet.address
        self.node = node_url.rstrip("/")
        self.log = log
        self.cfg = {"host": host, "port": int(ports[0]), "ports": {a: int(ports[a]) for a in self.algos},
                    "stats_host": stats_host, "public_host": public_host,
                    "stats_port": int(stats_port), "fee_percent": float(fee_percent),
                    "min_payout": int(min_payout), "payout_interval": int(payout_interval),
                    "share_seconds": float(share_seconds), "start_diff": self.start_diff[0],
                    "pplns_factor": float(pplns_factor), "public_stratum": public_stratum,
                    "name": name, "max_conn_per_ip": int(max_conn_per_ip),
                    "max_connections": int(max_connections),
                    "accounting_seconds": float(accounting_seconds),
                    "max_submits_per_second": int(max_submits_per_second)}
        self.ledger = PoolLedger(os.path.join(data_dir, "pool_state.json"), fee_percent, pplns_factor)
        self.backup_dir, self.next_backup = backup_dir, 0.0
        self.lock = threading.RLock()
        self.sessions = {}                 # id -> Session
        self.per_ip = collections.Counter()
        self.banned = {}                   # ip -> until
        self.strikes = collections.defaultdict(collections.deque)   # ip -> times sessions were dropped
        self.used_extranonces = set()
        self.next_extranonce = secrets.randbelow(1 << 16)
        self.jobs = {a: collections.OrderedDict() for a in self.algos}
        self.job = {a: None for a in self.algos}
        self.job_counter = 0
        self.network = None                # node's network name (for signing payouts)
        self.net_diff = {a: 1.0 for a in self.algos}     # stratum difficulty of a block, per algorithm
        self.net_work = {a: 1 for a in self.algos}       # hashes per block on average, per algorithm
        self.node_height = 0
        self.tip = None
        self.next_payout_at = 0.0      # first payout round runs as soon as the pool starts
        self.payout_note = ""         # why payouts are waiting, for miners to see
        self.payout_blocked = False
        self.worker_shares = collections.defaultdict(collections.deque)   # (algo, worker) -> (time, hashes)
        # share tallies of workers that have disconnected: (algo, worker) -> [accepted, rejected, stale, duplicate]
        self.worker_totals = collections.defaultdict(lambda: [0, 0, 0, 0])
        self.history = collections.deque(maxlen=HISTORY_POINTS)   # (time, hashrate, accepted, rejected) samples
        self.history_at = 0.0
        self.solo_workers = set()          # (algo, "address.worker") currently mining solo
        self.started = time.time()
        self.stopping = threading.Event()
        self.servers = {}
        self.stats_httpd = None
        self.last_error = ""

    # compatibility: the Scrypt job / server
    @property
    def stratum(self):
        return self.servers.get(0)

    def stratum_url(self, algo):
        host = self.cfg["public_host"]
        if not host and algo == 0 and self.cfg["public_stratum"]:
            return self.cfg["public_stratum"]
        return f"stratum+tcp://{host or 'YOUR-IP'}:{self.cfg['ports'][algo]}"

    # ---------------------------------------------------------------- lifecycle
    def start(self, block=True):
        self.refresh_job(force=True)
        for a in self.algos:
            srv = _StratumServer((self.cfg["host"], self.cfg["ports"][a]), _StratumHandler)
            srv.pool, srv.algo = self, a
            self.cfg["ports"][a] = srv.server_address[1]
            self.servers[a] = srv
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.cfg["port"] = self.cfg["ports"].get(0, self.cfg["port"])
        self._start_stats()
        threading.Thread(target=self._job_loop, daemon=True).start()
        threading.Thread(target=self._money_loop, daemon=True).start()
        self.log(f"[pool] {self.cfg['name']} | stats on http://{self.cfg['stats_host']}:{self.cfg['stats_port']}/stats")
        for a in self.algos:
            al = params.ALGOS[a]
            self.log(f"[pool]   {al.name:<12} {self.stratum_url(a):<36} {al.miners}")
        self.log(f"[pool] pool wallet {self.address} | fee {self.cfg['fee_percent']}% | "
                 f"PPLNS window {self.cfg['pplns_factor']}x a block | minimum payout {fmt(self.cfg['min_payout'])}")
        try:
            lan = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            lan.connect(("10.255.255.255", 1))
            lan_ip = lan.getsockname()[0]
            lan.close()
            self.log(f"[pool] miners on your HOME network use this PC's address instead: {lan_ip} "
                     f"(e.g. stratum+tcp://{lan_ip}:{self.cfg['ports'].get(1, 3335)} for an IceRiver KS)")
        except OSError:
            pass
        if self.address == params.DEVELOPER_ADDRESS:
            self.log("[pool] NOTE: the pool wallet is the developer wallet. It works, but a separate "
                     "pool wallet keeps pool money apart from your fees.")
        for msg in self.ledger.load_problems:
            self.log(f"[pool] WARNING: {msg}")
        if self.ledger.outbox:
            self.log(f"[pool] {len(self.ledger.outbox)} payout(s) from last time are being followed up")
        if block:
            try:
                while not self.stopping.is_set():
                    self.stopping.wait(1)
            except KeyboardInterrupt:
                pass
            self.stop()

    def stop(self):
        if self.stopping.is_set() and not self.servers:
            return
        self.stopping.set()
        for srv in list(self.servers.values()) + [self.stats_httpd]:
            if srv:
                try:
                    srv.shutdown()
                    srv.server_close()
                except Exception:
                    pass
        self.servers = {}
        self.stats_httpd = None
        with self.lock:
            for s in list(self.sessions.values()):
                s.kill()
        self.ledger.save()
        self.log("[pool] stopped (state saved)")

    # ---------------------------------------------------------------- sessions
    def ban(self, ip, why):
        """Drop the session; block the IP only if it keeps misbehaving (many rigs can share one IP)."""
        now = time.time()
        with self.lock:
            q = self.strikes[ip]
            q.append(now)
            while q and now - q[0] > STRIKE_WINDOW:
                q.popleft()
            if len(self.strikes) > 5000:
                self.strikes.clear()
            block = len(q) >= STRIKES_TO_BAN
            if block:
                self.banned[ip] = now + BAN_SECONDS
        if block:
            self.log(f"[pool] {ip} blocked for {BAN_SECONDS // 60} minutes: {why}")
        else:
            self.log(f"[pool] dropped a connection from {ip}: {why}")

    def open_session(self, sock, ip, algo=0):
        with self.lock:
            now = time.time()
            if len(self.banned) > 1000:
                self.banned = {k: v for k, v in self.banned.items() if v > now}
            if self.banned.get(ip, 0) > now:
                return None
            if len(self.sessions) >= self.cfg["max_connections"] or \
                    self.per_ip[ip] >= self.cfg["max_conn_per_ip"]:
                return None
            s = Session(self, sock, ip, algo)
            self.sessions[s.id] = s
            self.per_ip[ip] += 1
        if s.protocol == "alephium":               # Alephium pools send the difficulty straight away
            s.send({"id": None, "method": "mining.set_difficulty", "params": [s.diff]})
            s.sent_diff = s.diff
        return s

    def close_session(self, s):
        with self.lock:
            s.alive = False
            if self.sessions.pop(s.id, None) is not None:
                self.per_ip[s.ip] -= 1
                for login, t in s.wstats.items():       # keep the tallies after the miner disconnects
                    mine = self.worker_totals[(s.algo, login if "." in login else f"{login}.default")]
                    for k in range(4):
                        mine[k] += t[k]
                s.wstats = {}
                if self.per_ip[s.ip] <= 0:
                    del self.per_ip[s.ip]
            if s.extranonce is not None:
                self.used_extranonces.discard(s.extranonce)

    def _alloc_extranonce(self):
        with self.lock:
            for _ in range(1 << 16):
                x = self.next_extranonce
                self.next_extranonce = (self.next_extranonce + 1) & 0xFFFF
                if x not in self.used_extranonces:
                    self.used_extranonces.add(x)
                    return x
        raise RuntimeError("pool is full")

    # ---------------------------------------------------------------- protocol (all dialects)
    def handle_message(self, s, msg):
        mid, method, p = msg.get("id"), msg.get("method"), msg.get("params")
        if method == "mining.submit":
            return self._submit(s, mid, p)
        if not isinstance(p, list):
            p = []
        if method == "mining.subscribe":
            if s.extranonce is None:
                try:
                    s.extranonce = self._alloc_extranonce()
                except RuntimeError as e:
                    return s.reply(mid, None, [20, str(e)])
            s.subscribed = True
            s.agent = str(p[0])[:64] if p else ""
            self.log(f"[pool] {s.ip} subscribed: miner software {s.agent!r}")
            if s.protocol == "kaspa":
                # As rdugan's kaspa-stratum-bridge (the bridge IceRiver owners use): IceRiver and BzMiner
                # get the compact "big job" format, and IceRiver gets no extranonce (it picks the whole nonce).
                agent = s.agent.lower()
                s.big_job = "bzminer" in agent or "iceriver" in agent
                s.use_extranonce = "iceriver" not in agent
                s.steady = "iceriver" in agent
                return s.reply(mid, [True, "EthereumStratum/1.0.0"])
            if s.protocol == "alephium":
                return s.reply(mid, "result")
            return s.reply(mid, [[["mining.set_difficulty", s.id], ["mining.notify", s.id]],
                                 format(s.extranonce, "08x"), EXTRANONCE2_SIZE])
        if method == "mining.authorize":
            if not s.subscribed:
                if s.protocol == "bitcoin":
                    return s.reply(mid, False, [25, "subscribe first"])
                try:                                # these dialects may skip subscribe
                    s.extranonce = self._alloc_extranonce() if s.extranonce is None else s.extranonce
                except RuntimeError as e:
                    return s.reply(mid, None, [20, str(e)])
                s.subscribed = True
            login = str(p[0]) if p else ""
            addr, _, worker = login.partition(".")
            worker = "".join(ch for ch in worker if ch.isalnum() or ch in "-_")[:32] or "default"
            if not crypto.is_valid_address(addr):
                s.invalid_streak += 5
                return s.reply(mid, False, [24, "log in with your CRIM address, e.g. S...ABC.rig1"])
            if len(s.workers) >= 16:
                return s.reply(mid, False, [24, "too many workers on one connection"])
            s.workers[login] = addr
            s.workers.setdefault(f"{addr}.{worker}", addr)
            pw = p[1] if len(p) > 1 else ""
            ref = referrer_from_password(pw)
            if ref and ref != addr:
                s.refs[addr] = ref
            if solo_from_password(pw):
                s.solo.add(addr)
            else:
                s.solo.discard(addr)
            s.reply(mid, True)
            if s.protocol == "kaspa":
                if s.use_extranonce:
                    s.send({"id": None, "method": "mining.set_extranonce", "params": [format(s.extranonce, "04x")]})
            elif s.protocol == "alephium":
                s.send({"id": None, "method": "mining.set_extranonce", "params": [format(s.extranonce, "04x")]})
            self.log(f"[pool] {params.ALGOS[s.algo].name} miner connected: {addr[:10]}...{addr[-4:]}.{worker} "
                     f"from {s.ip}" + (" SOLO" if addr in s.solo else ""))
            self._send_job(s, clean=True)
            return
        if method == "mining.suggest_difficulty":
            try:
                want = float(p[0]) if p else 0.0
            except (TypeError, ValueError, OverflowError):
                want = 0.0
            if not 0 < want < float("inf"):
                want = s.diff
            s.diff = self._clamp_diff(want, s.algo)
            s.reply(mid, True)
            if s.workers:
                s.last_retarget, s.shares_since_retarget = time.time(), 0
                self._send_job(s, clean=False)
            return
        if method == "mining.configure":                   # no optional extensions are offered
            wanted = p[0] if p and isinstance(p[0], list) else []
            return s.reply(mid, {str(x)[:40]: False for x in wanted[:8]})
        if method in ("mining.extranonce.subscribe", "alph_submitHashrate", "mining.submitHashrate",
                      "eth_submitHashrate"):
            return s.reply(mid, True)
        self.log(f"[pool] {s.ip} sent an unknown message: {json.dumps(msg)[:300]}")
        s.reply(mid, None, [20, f"unknown method {method!r}"])

    def _clamp_diff(self, d, algo):
        lo = self.min_diff[algo]
        return max(lo, min(float(d), max(lo, self.net_diff.get(algo, lo))))

    def _diff_param(self, d):
        return int(d) if d >= 1 and d == int(d) else d

    def _send_job(self, s, clean=False):
        job = self.job.get(s.algo)
        if job is None or not s.workers:
            return
        al = params.ALGOS[s.algo]
        target = max(diff_to_target(s.diff, al.diff1), job.target)   # never harder than the block itself
        if s.protocol == "kaspa":
            # IceRiver KS firmware rounds the difficulty down to a power of two, so send and
            # judge exactly that, or its shares in between are rejected.
            whole = 2.0 ** math.floor(math.log2(target_to_diff(target, al.diff1)))
            target = diff_to_target(whole, al.diff1)
        for jid in list(s.job_target):
            if jid in self.jobs[s.algo]:
                s.job_target[jid] = max(s.job_target[jid], target)
            else:
                s.job_target.pop(jid, None)
        s.job_target[job.id] = max(s.job_target.get(job.id, 0), target)
        diff = target_to_diff(target, al.diff1)
        b = job.block
        if s.protocol == "alephium":
            if diff != s.sent_diff:
                s.sent_diff = diff
                s.send({"id": None, "method": "mining.set_difficulty", "params": [self._diff_param(diff)]})
            share_t = al.diff1 * 1024 // max(1, math.ceil(s.diff * 1024))
            share_t = max(share_t, job.target)
            s.send({"id": None, "method": "mining.notify", "params": [{
                "jobId": job.id, "fromGroup": 0, "toGroup": 0, "headerBlob": job.core.hex(), "txsBlob": "",
                "targetBlob": format(share_t, "x").rjust(2 * ((share_t.bit_length() + 7) // 8), "0"),
                "height": job.height}]})
            return
        if diff != s.sent_diff:
            s.sent_diff = diff
            s.send({"id": None, "method": "mining.set_difficulty", "params": [self._diff_param(diff)]})
        if s.protocol == "kaspa":
            if s.sent_job_id == job.id and not clean:
                return                             # same job: IceRiver would restart and repeat its shares
            s.sent_job_id = job.id
            if s.big_job:
                params_ = [job.id, job.pre_pow.hex() + b.timestamp.to_bytes(8, "little").hex()]
            else:
                params_ = [job.id, list(struct.unpack("<4Q", job.pre_pow)), b.timestamp]
            s.send({"id": int(job.id), "method": "mining.notify", "params": params_})
            return
        s.send({"id": None, "method": "mining.notify",
                "params": [job.id, stratum_prevhash(b.prev_hash), b.coinb1().hex(), b.COINB2.hex(), [],
                           format(b.version, "08x"), format(b.bits, "08x"),
                           format(b.timestamp, "08x"), bool(clean)]})

    def _submit(self, s, mid, p):
        now = time.time()
        while s.submits and now - s.submits[0] > 1:
            s.submits.popleft()
        s.submits.append(now)
        over = len(s.submits) > self.cfg["max_submits_per_second"]
        if len(s.submits) > 3 * self.cfg["max_submits_per_second"]:
            return s.reply(mid, False, [26, "too many submits - slow down"])

        def bad(code, why):
            s.invalid += 1
            s.count(1)
            s.invalid_streak += 1
            if s.invalid <= 10 or (code == 23 and s.invalid <= 300):   # enough to see a pattern
                self.log(f"[pool] share REJECTED from {s.ip} ({params.ALGOS[s.algo].name}): {why} | "
                         f"sent {json.dumps(p)[:300]}")
            return s.reply(mid, False, [code, why])

        algo = s.algo
        # ---- read the share, in the miner's own dialect
        try:
            if s.protocol == "alephium":
                if not isinstance(p, dict):
                    p = p[0] if isinstance(p, list) and p and isinstance(p[0], dict) else {}
                login, job_id, nonce_hex = str(p.get("worker", "")), str(p.get("jobId", "")), str(p.get("nonce", ""))
            else:
                if not isinstance(p, list) or len(p) < 3:
                    return bad(20, "badly formed share")
                login, job_id = str(p[0]), str(p[1])
        except (AttributeError, TypeError):
            return bad(20, "badly formed share")
        addr = s.workers.get(login)
        if addr is None and s.protocol != "bitcoin" and len(s.workers) == 1:
            addr = next(iter(s.workers.values()))          # some firmware sends only the address
            login = next(iter(s.workers))
        if addr is not None:
            s.cur_login = login
        if addr is None:
            return bad(24, "worker not authorised")
        job = self.jobs[algo].get(job_id)
        if job is None or job_id not in s.job_target:
            s.stale += 1
            s.count(2)
            return s.reply(mid, False, [21, "stale job"])
        try:
            if s.protocol == "bitcoin":
                if len(p) < 5:
                    raise ValueError
                en2, ntime_hex, nonce_hex = str(p[2]), str(p[3]), str(p[4])
                if len(en2) != 2 * EXTRANONCE2_SIZE or len(ntime_hex) != 8 or len(nonce_hex) != 8:
                    raise ValueError
                bytes.fromhex(en2)
                ntime, nonce = int(ntime_hex, 16), int(nonce_hex, 16)
                if not job.block.timestamp <= ntime <= now + params.max_future_drift(job.height) - 60:
                    return bad(20, "time is out of range")
                extranonce = format(s.extranonce, "08x") + en2.lower()
                key = (extranonce, ntime, nonce)
            elif s.protocol == "kaspa":
                n = str(p[2]).lower().replace("0x", "", 1)
                if s.use_extranonce:
                    en = format(s.extranonce, "04x")
                    if len(n) <= 16 - len(en):
                        n = en + n.rjust(16 - len(en), "0")
                    if len(n) != 16 or not n.startswith(en):
                        raise ValueError
                elif not 1 <= len(n) <= 16:
                    raise ValueError
                nonce = int(n, 16)
                key = nonce
            else:
                n = nonce_hex.lower().replace("0x", "", 1)
                if len(n) != 48:
                    raise ValueError
                nonce = int(n, 16)
                key = nonce
        except (ValueError, TypeError):
            return bad(20, "badly formed share")
        def duplicate_of(j):
            with self.lock:
                dup = key in j.seen
                j.seen.add(key)
            if dup:
                s.duplicates += 1                  # harmless repeat: ignored, never counts toward a drop
                s.count(3)
                if s.duplicates <= 3:
                    self.log(f"[pool] duplicate share from {s.ip} ({params.ALGOS[s.algo].name}) ignored")
            return dup

        if s.protocol != "kaspa" and duplicate_of(job):
            return s.reply(mid, False, [22, "duplicate share"])
        b = job.build(extranonce, ntime, nonce) if s.protocol == "bitcoin" else job.build_nonce(nonce)
        h = b.pow
        if s.protocol == "kaspa" and h > s.job_target[job_id]:
            # IceRiver (and some Bitmain) firmware sometimes labels a share with the wrong job number:
            # check it against this miner's other recent jobs too, as rdugan's bridge does.
            for other in reversed(list(self.jobs[algo].values())):
                if other.id != job_id and other.id in s.job_target:
                    b2 = other.build_nonce(nonce)
                    if b2.pow <= s.job_target[other.id]:
                        job, job_id, b, h = other, other.id, b2, b2.pow
                        s.relabelled += 1
                        break
        if s.protocol == "kaspa" and duplicate_of(job):
            return s.reply(mid, False, [22, "duplicate share"])
        if over and h > job.target:
            return s.reply(mid, False, [26, "too many submits - slow down"])
        share_target = s.job_target[job_id]
        if h > share_target:
            al = params.ALGOS[algo]
            got, need = target_to_diff(h, al.diff1), target_to_diff(share_target, al.diff1)
            return bad(23, f"share is above the target (share difficulty {got:.6g}, needed {need:.6g} = "
                           f"{100 * got / need:.1f}%, difficulty last sent {s.sent_diff})")
        # ---- valid share
        work = target_to_work(share_target)
        s.valid += 1
        s.count(0, login)
        s.invalid_streak = 0
        s.last_share_at = now
        s.shares_since_retarget += 1
        worker = login if "." in login else f"{addr}.default"
        with self.lock:
            dq = self.worker_shares[(algo, worker)]
            dq.append((now, work))
            while dq and now - dq[0][0] > HASHRATE_WINDOW:
                dq.popleft()
        # PPLNS weight: the share's work as a fraction of one block of ITS algorithm, so a KS0 share
        # and an Antminer share are compared fairly.
        weight = max(1, work * BLOCK_UNIT // max(1, self.net_work[algo]))
        solo = addr in s.solo
        with self.lock:
            (self.solo_workers.add if solo else self.solo_workers.discard)((algo, worker))
        if not solo:                           # solo work never enters the shared PPLNS window
            self.ledger.add_share(addr, weight, BLOCK_UNIT)
        if s.valid == 1:
            self.log(f"[pool] first share ACCEPTED from {addr[:10]}...{addr[-4:]} ({params.ALGOS[algo].name}) - mining works")
        if self.ledger.note_miner(addr, s.refs.get(addr, ""), now):
            self.log(f"[pool] new miner: {addr[:10]}...{addr[-4:]} ({params.ALGOS[algo].name})")
        s.reply(mid, True)
        if h <= job.target:
            self._found_block(b, addr, {addr: 100} if solo else None)
        self._retarget(s, now)

    def _retarget(self, s, now):
        elapsed = now - s.last_retarget
        if s.steady and s.retargets >= STEADY_WARMUP_RETARGETS:
            # IceRiver: every difficulty change makes it restart its search and send the same shares
            # again, so after warming up, change only rarely and only when clearly off.
            if elapsed < STEADY_RETARGET_SECONDS:
                return
        elif elapsed < 30 and s.shares_since_retarget < 8:
            return
        want = self.cfg["share_seconds"]
        if s.shares_since_retarget == 0:
            new = s.diff / 2
        else:
            new = s.diff * want / max(0.001, elapsed / s.shares_since_retarget)
        new = self._clamp_diff(max(s.diff / 4, min(s.diff * 4, new)), s.algo)
        if new >= 2:
            new = float(int(new))
        s.last_retarget, s.shares_since_retarget = now, 0
        s.retargets += 1
        far_off = new > 2 * s.diff or new < s.diff / 2
        if (far_off if s.steady and s.retargets > STEADY_WARMUP_RETARGETS else abs(new - s.diff) * 5 > s.diff):
            s.diff = new
            self._send_job(s, clean=False)

    def _found_block(self, b, finder, solo_weights=None):
        try:
            r = http_json(self.node + "/submit", b.to_dict(), timeout=15)
        except Exception as e:
            # the node may have taken the block even though its answer was lost: ask it
            time.sleep(1)
            try:
                got = http_json(f"{self.node}/block/{b.height}", timeout=10)
            except Exception:
                got = {}
            if got.get("hash") != b.hash:
                self.log(f"[pool] block {b.height} was not accepted by the node: {e}")
                return
            r = {"accepted": True}
        if not r.get("accepted"):
            self.log(f"[pool] block {b.height} not accepted: {r}")
            return
        self._credit(b, finder, solo_weights)
        self.refresh_job(force=True)

    def _credit(self, b, finder, solo_weights=None):
        # only the block's first transaction is the miner's reward. (The hourly developer +
        # network fee payment is a second coinbase and is never shared out, even if the pool
        # wallet happens to be the developer's.)
        cb = b.txs[0]
        reward = cb.amount if cb.is_coinbase and cb.to == self.address else 0
        if reward <= 0:
            self.log(f"[pool] block {b.height} does not pay the pool wallet - not shared out")
            return
        rec = self.ledger.credit_block(b.height, b.hash, reward, BLOCK_UNIT, finder, solo_weights)
        if rec is not None:
            rec_algo = params.ALGOS[b.algo].name
            with self.ledger.lock:
                for x in (rec, self.ledger.blocks[0] if self.ledger.blocks else {}):
                    if x.get("hash") == b.hash:
                        x["algo"] = rec_algo
            self.log(f"[pool] BLOCK FOUND! height {b.height} by {rec_algo} {b.hash[:16]}... reward {fmt(reward)} "
                     f"(found by {finder[:10]}...) - "
                     + ("SOLO block" if solo_weights else f"{len(rec['credits'])} miner(s) share it"))

    # ---------------------------------------------------------------- jobs from the node
    def refresh_job(self, force=False):
        try:
            info = http_json(self.node + "/info", timeout=5)
        except Exception as e:
            self.last_error = f"node not reachable: {e}"
            return False
        self.network = info.get("network", self.network)
        if info.get("genesis") and self.ledger.genesis != info["genesis"]:
            self.ledger.bind_network(info["genesis"], self.log)
        self.node_height = info.get("height", self.node_height)
        tip_changed = info.get("tip") != self.tip
        made = False
        for a in self.algos:
            cur = self.job[a]
            max_age = KASPA_JOB_SECONDS if params.ALGOS[a].protocol == "kaspa" else JOB_REFRESH_SECONDS
            if not (force or tip_changed or cur is None or time.time() - cur.created >= max_age):
                continue
            try:
                blk = Block.from_dict(http_json(f"{self.node}/template?address={self.address}&algo={a}",
                                                timeout=10))
            except Exception as e:
                self.last_error = f"no block template from node: {e}"
                return False
            with self.lock:
                self.job_counter += 1
                job = Job(str(self.job_counter), blk)        # numbers: the Kaspa dialect needs them
                if tip_changed:
                    self.jobs[a].clear()
                self.jobs[a][job.id] = job
                while len(self.jobs[a]) > JOBS_KEPT:
                    self.jobs[a].popitem(last=False)
                self.job[a] = job
                self.net_diff[a] = target_to_diff(blk.target, params.ALGOS[a].diff1)
                self.net_work[a] = target_to_work(blk.target)
                sessions = [s for s in self.sessions.values() if s.algo == a]
            made = True
            for s in sessions:
                if s.workers:
                    s.diff = self._clamp_diff(s.diff, a)
                    self._send_job(s, clean=tip_changed)
        self.tip = info.get("tip")
        if made:
            self.last_error = ""
        return made

    def _job_loop(self):
        while not self.stopping.is_set():
            try:
                self.refresh_job()
                self._idle_retarget()
            except Exception as e:
                self.last_error = str(e)
            self.stopping.wait(1)

    def _idle_retarget(self):
        """Miners that find no shares never call retarget, so make their work easier here."""
        now = time.time()
        with self.lock:
            sessions = list(self.sessions.values())
        for s in sessions:
            if s.workers and now - s.summary_at >= SUMMARY_SECONDS:
                a, d, r, st = s.summary_counts
                acc, dup, rej, stl = s.valid - a, s.duplicates - d, s.invalid - r, s.stale - st
                total = max(1, acc + dup + rej + stl)
                name = next(iter(s.workers)).split(".", 1)[-1]
                self.log(f"[pool] {params.ALGOS[s.algo].name} {name} ({s.ip}) last {int(now - s.summary_at) // 60} min: "
                         f"{acc} accepted ({100 * acc // total}%), {dup} duplicate, {rej} rejected, {stl} stale"
                         + (f", {s.relabelled} with a wrong job number fixed" if s.relabelled else "")
                         + f" | share difficulty {s.sent_diff or s.diff:g}")
                s.summary_at, s.summary_counts = now, (s.valid, s.duplicates, s.invalid, s.stale)
        for s in sessions:
            idle_after = 180.0 if s.steady else max(30.0, 3 * self.cfg["share_seconds"])
            if s.workers and s.shares_since_retarget == 0 and \
                    now - s.last_retarget >= idle_after and \
                    s.diff > self.min_diff[s.algo]:
                s.diff = self._clamp_diff(s.diff / 2, s.algo)
                s.last_retarget = now
                self._send_job(s, clean=False)

    # ---------------------------------------------------------------- maturity and payouts
    def check_maturity(self):
        recs = list(self.ledger.pending)
        if not recs:
            return
        info_code, info = self._get("/info")
        if info_code != 200:
            return                                        # node unreachable: decide nothing
        self.node_height = int(info.get("height", self.node_height))
        for rec in recs:
            code, b = self._get(f"/block/{rec['height']}")
            if code is None:
                return
            if code != 200 or b.get("hash") != rec["hash"]:
                # the node answered with a different block (or none) at that height
                if self.node_height >= rec["height"] + 3:
                    self.ledger.orphan(rec)
                    self.log(f"[pool] block {rec['height']} was orphaned (another chain won); credits removed")
                continue
            if self.node_height >= rec["height"] + params.COINBASE_MATURITY + MATURITY_MARGIN:
                self.ledger.mature(rec)
                self.log(f"[pool] block {rec['height']} confirmed: {len(rec['credits'])} miner(s) credited")

    def _get(self, path, timeout=10):
        """GET from the node. Returns (status, json) - status None if the node can't be reached."""
        try:
            with urlopen(self.node + path, timeout=timeout) as r:
                return r.status, json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read().decode())
            except Exception:
                return e.code, {}
        except Exception:
            return None, {}

    def reconcile_payouts(self):
        """Follow every payout in the outbox until it is safely in a block. Returns True when
        the outbox is empty."""
        L = self.ledger
        with L.lock:
            items = sorted((dict(e) for e in L.outbox), key=lambda e: e["nonce"])
        self.node_unreachable = False
        if not items:
            return True
        code, info = self._get("/info")
        if code != 200:
            self.node_unreachable = True
            return False
        height = int(info.get("height", 0))
        bcode, bal = self._get(f"/balance/{self.address}")
        if bcode != 200:
            self.node_unreachable = True
            return False
        confirmed_nonce = int(bal.get("confirmed_nonce", bal.get("next_nonce", 0)))
        for e in items:
            code, r = self._get(f"/tx/{e['txid']}?from={max(0, int(e.get('from_height', 0)) - 20)}")
            if code is None:
                self.node_unreachable = True
                return False
            if code == 200 and r.get("status") == "confirmed":
                h = int(r.get("height", height))
                if height - h + 1 >= CONFIRMATIONS_FOR_PAYMENT:
                    L.payout_done(e["txid"], h)
                elif e.get("status") != "confirming":
                    L.payout_update(e["txid"], "confirming", h)
                continue
            if code == 200 and r.get("status") == "pending":
                if e.get("status") != "pending":
                    L.payout_update(e["txid"], "pending")
                continue
            # the node doesn't know the transaction (e.g. the node restarted and lost its mempool)
            if confirmed_nonce > int(e["nonce"]):
                # that nonce was used by a different transaction: this one can never confirm
                L.payout_requeue(e["txid"], "pool wallet nonce used by another transaction")
                self.log(f"[pool] payout {e['txid'][:16]}... can't confirm (the pool wallet sent another "
                         f"transaction with the same number); {fmt(e['amount'])} put back on "
                         f"{e['address'][:10]}...'s balance")
                continue
            try:
                http_json(self.node + "/tx", e["tx"], timeout=10)     # identical signed tx: safe to resend
                L.payout_update(e["txid"], "pending")
            except Exception as ex:
                L.payout_update(e["txid"], "waiting to resend", error=ex)
                if e.get("tries", 0) % 20 == 0:
                    self.log(f"[pool] payout {e['txid'][:16]}... to {e['address'][:10]}... not accepted yet "
                             f"({ex}); it will be re-sent automatically")
                return False                       # later payouts depend on this one's nonce
        with L.lock:
            return not L.outbox

    def do_payouts(self):
        """Pay every balance at or above the minimum. Waits until earlier payouts are confirmed."""
        self.payout_blocked = True
        if not self.network:
            self.payout_note = "waiting for the node"
            return 0
        if not self.reconcile_payouts():
            with self.ledger.lock:
                waiting = [e for e in self.ledger.outbox if e.get("status") == "waiting to resend"]
                busy = bool(self.ledger.outbox)
            if getattr(self, "node_unreachable", False):
                self.payout_note = "the pool can't reach its node"
            elif waiting:
                self.payout_note = ("the node has not accepted the last payout yet; it is re-sent automatically"
                                    + (f" ({waiting[0].get('error')})" if waiting[0].get("error") else ""))
            elif busy:
                self.payout_note = (f"waiting for the last payout to get {CONFIRMATIONS_FOR_PAYMENT} "
                                    "confirmations (about 1-2 minutes)")
            else:
                self.payout_note = "the pool can't reach its node"
            return 0
        self.payout_blocked = False
        self.payout_note = ""
        due = self.ledger.due_payouts(self.cfg["min_payout"])
        if not due:
            return 0
        code, info = self._get(f"/balance/{self.address}")
        if code != 200:
            self.payout_blocked = True
            self.payout_note = "the pool can't reach its node"
            return 0
        icode, ninfo = self._get("/info")
        from_height = int(ninfo.get("height", 0)) if icode == 200 else 0
        spendable, nonce = int(info["balance"]), int(info["next_nonce"])
        entries = []
        for addr, amt in due:
            fee = params.MIN_FEE
            if spendable < amt + fee:
                self.log("[pool] some payouts wait: the pool wallet's coins are not all spendable yet "
                         f"(spendable {fmt(spendable)})")
                self.payout_blocked = True
                self.payout_note = "the pool wallet's coins are not all spendable yet"
                break
            tx = Transaction(self.wallet.public_key.hex(), addr, amt, fee, nonce, "CRIM COIN pool payout")
            tx.sign(self.wallet.private_key, self.network)
            entries.append({"address": addr, "amount": amt, "fee": fee, "nonce": nonce, "txid": tx.txid,
                            "tx": tx.to_dict(), "from_height": from_height})
            spendable -= amt + fee
            nonce += 1
        if not entries:
            return 0
        self.ledger.queue_payouts(entries)         # saved BEFORE sending
        sent = 0
        for e in entries:
            try:
                http_json(self.node + "/tx", e["tx"], timeout=10)
                self.ledger.payout_update(e["txid"], "pending")
                self.log(f"[pool] paid {fmt(e['amount'])} to {e['address']}  txid {e['txid'][:16]}...")
                sent += 1
            except Exception as ex:
                self.ledger.payout_update(e["txid"], "waiting to resend", error=ex)
                self.log(f"[pool] payout to {e['address'][:10]}... will be re-sent automatically ({ex})")
                break
        return sent

    def _money_loop(self):
        # A payout round runs right after start, then every payout_interval. A round that has to wait
        # (last payout still confirming, node away, coins not spendable) is retried on every accounting
        # pass until it goes, instead of waiting a whole new interval.
        while not self.stopping.wait(self.cfg["accounting_seconds"]):
            try:
                self.check_maturity()
                self.reconcile_payouts()
                if time.time() >= self.next_payout_at:
                    self.do_payouts()
                    if not self.payout_blocked:
                        self.next_payout_at = time.time() + self.cfg["payout_interval"]
                self.ledger.save()
                if self.backup_dir and time.time() >= self.next_backup:
                    with self.ledger.lock:
                        backup.save_pool_state(self.ledger.path, self.backup_dir)
                    self.next_backup = time.time() + backup.EVERY_SECONDS
            except Exception as e:
                self.last_error = f"accounting: {e}"
                self.log(f"[pool] accounting error (will retry): {e}")

    # ---------------------------------------------------------------- statistics
    def _worker_rates(self):
        """(algo, worker) -> (hashes per second of that algorithm, last share time)."""
        now = time.time()
        rates = {}
        with self.lock:
            for w, dq in list(self.worker_shares.items()):
                while dq and now - dq[0][0] > HASHRATE_WINDOW:
                    dq.popleft()
                if not dq:
                    del self.worker_shares[w]
                    continue
                span = max(60.0, min(HASHRATE_WINDOW, now - dq[0][0]))
                rates[w] = (sum(d for _, d in dq) / span, dq[-1][0])
        return rates

    def _worker_tallies(self):
        """(algo, worker) -> [accepted, rejected, stale, duplicate], disconnected and connected miners together."""
        with self.lock:
            out = {k: list(v) for k, v in self.worker_totals.items()}
            for s in list(self.sessions.values()):
                for login, t in list(s.wstats.items()):
                    mine = out.setdefault((s.algo, login if "." in login else f"{login}.default"), [0, 0, 0, 0])
                    for k in range(4):
                        mine[k] += t[k]
        return out

    @staticmethod
    def _reject_percent(t):
        total = t[0] + t[1] + t[2]
        return round(100.0 * (t[1] + t[2]) / total, 2) if total else 0.0

    def _note_history(self, hashrate, tallies):
        """Every HISTORY_EVERY seconds remember the pool hashrate and share totals, for the dashboard graph."""
        now = time.time()
        with self.lock:
            if now - self.history_at < HISTORY_EVERY:
                return
            self.history_at = now
            acc = sum(t[0] for t in tallies.values())
            rej = sum(t[1] + t[2] for t in tallies.values())
            self.history.append((int(now), round(hashrate, 1), acc, rej))

    def history_report(self):
        """Samples for a graph: time, hashrate, and the share of shares rejected since the sample before."""
        with self.lock:
            pts = list(self.history)
        out, prev = [], None
        for t, hr, acc, rej in pts:
            pct = 0.0
            if prev is not None and (acc + rej) > (prev[0] + prev[1]):
                pct = round(100.0 * (rej - prev[1]) / max(1, (acc + rej) - (prev[0] + prev[1])), 2)
                pct = max(0.0, pct)
            out.append({"t": t, "hashrate": hr, "reject_percent": pct})
            prev = (acc, rej)
        return out

    def stats(self):
        rates = self._worker_rates()
        tallies = self._worker_tallies()
        miners = {}
        for (algo, w), (r, last) in rates.items():
            addr = w.split(".", 1)[0]
            with self.lock:
                solo = (algo, w) in self.solo_workers
            m = miners.setdefault((addr, algo, solo), {"solo": solo,
                                                       "address": addr, "algo": algo, "algo_name": params.ALGOS[algo].name,
                                                 "hashrate_estimate": 0.0, "workers": 0, "last_share": 0,
                                                 "_blocks_per_s": 0.0})
            m["hashrate_estimate"] += r
            m["_blocks_per_s"] += r / max(1, self.net_work.get(algo, 1))
            m["workers"] += 1
            t = tallies.get((algo, w), [0, 0, 0, 0])
            for k, name in enumerate(("accepted", "rejected", "stale", "duplicates")):
                m[name] = m.get(name, 0) + t[k]
            m["last_share"] = max(m["last_share"], int(last))
        totals_by_mode = collections.Counter()
        for m in miners.values():
            totals_by_mode[m["solo"]] += m["_blocks_per_s"]
        ranked = sorted(miners.values(), key=lambda m: -m["_blocks_per_s"])
        L = self.ledger
        with L.lock:
            for m in ranked:
                total = totals_by_mode[m["solo"]]
                m["share_percent"] = round(100 * m.pop("_blocks_per_s") / total, 2) if total else 0.0
                m["hashrate_estimate"] = round(m["hashrate_estimate"], 1)
                m["reject_percent"] = self._reject_percent([m["accepted"], m["rejected"], m["stale"], 0])
                m["unpaid_fmt"] = fmt(L.balances.get(m["address"], 0))
        miner_list = ranked[:500]
        worker_list = []
        for (algo, w), (r, last) in sorted(rates.items(), key=lambda kv: -kv[1][0])[:500]:
            t = tallies.get((algo, w), [0, 0, 0, 0])
            worker_list.append({"address": w.split(".", 1)[0], "worker": w.split(".", 1)[1] if "." in w else "default",
                                "algo_name": params.ALGOS[algo].name, "hashrate_estimate": round(r, 1),
                                "accepted": t[0], "rejected": t[1], "stale": t[2], "duplicates": t[3],
                                "reject_percent": self._reject_percent(t), "last_share": int(last)})
        pool_t = [sum(t[k] for t in tallies.values()) for k in range(4)]
        self._note_history(sum(r for r, _ in rates.values()), tallies)
        top = [{"address": m["address"], "hashrate_estimate": m["hashrate_estimate"], "workers": m["workers"],
                "algo_name": m["algo_name"]} for m in ranked[:10]]
        per_algo = []
        for a in self.algos:
            al = params.ALGOS[a]
            rs = [r for (aa, _), (r, _) in rates.items() if aa == a]
            per_algo.append({"id": a, "name": al.name, "miners_supported": al.miners,
                             "stratum": self.stratum_url(a), "port": self.cfg["ports"][a],
                             "hashrate_estimate": round(sum(rs), 1), "workers": len(rs),
                             "miners": len({m["address"] for m in ranked if m["algo"] == a}),
                             "network_difficulty": self.net_diff.get(a)})
        with L.lock:
            blocks = [dict({k: v for k, v in b.items() if k != "credits"},
                           miners_paid=b.get("miners_paid", len(b.get("credits") or {})))
                      for b in list(L.blocks)[:20]]
            payments = [dict(p, amount_fmt=fmt(p["amount"])) for p in list(L.payments)[:20]]
            totals = dict(L.totals)
            day_ago = time.time() - 86400
            found = [b for b in L.blocks if b.get("status") != "orphaned"]
            blocks_24h = sum(1 for b in found if int(b.get("found_at") or 0) >= day_ago)
            last_block_at = max((int(b.get("found_at") or 0) for b in found), default=0)
            unpaid = sum(L.balances.values())
            pending = len(L.pending)
            sending = len(L.outbox)
        for b in blocks:
            b["reward_fmt"] = fmt(b["reward"])
        return {
            "generated_at": int(time.time()),
            "pool": {"name": self.cfg["name"], "stratum": self.stratum_url(self.algos[0]),
                     "stratum_port": self.cfg["ports"][self.algos[0]],
                     "protocol": PROTOCOL, "scheme": f"PPLNS (window = {self.cfg['pplns_factor']:g} blocks of work)",
                     "fee_percent": self.cfg["fee_percent"], "min_payout_fmt": fmt(self.cfg["min_payout"]),
                     "min_payout": int(self.cfg["min_payout"]), "blocks_24h": blocks_24h,
                     "last_block_at": last_block_at,
                     "payout_interval_minutes": round(self.cfg["payout_interval"] / 60, 1),
                     "hashrate_estimate": round(sum(r for r, _ in rates.values()), 1),
                     "miners": len({m["address"] for m in ranked}), "workers": len(rates),
                     "connections": len(self.sessions),
                     "blocks_found": totals["blocks_found"], "blocks_confirmed": totals["blocks_confirmed"],
                     "blocks_orphaned": totals["blocks_orphaned"], "blocks_waiting": pending,
                     "total_paid_fmt": fmt(totals["paid"]), "unpaid_balances_fmt": fmt(unpaid),
                     "payouts_confirming": sending,
                     "solo_supported": True,
                     "pool_wallet": self.address, "uptime": int(time.time() - self.started),
                     "status": "ok" if not self.last_error else self.last_error},
            "network": {"name": self.network, "height": self.node_height},
            "algos": per_algo,
            "top_miners": top, "miner_list": miner_list, "worker_list": worker_list,
            "shares": {"accepted": pool_t[0], "rejected": pool_t[1], "stale": pool_t[2], "duplicates": pool_t[3],
                       "reject_percent": self._reject_percent(pool_t)},
            "history": self.history_report(),
            "blocks": blocks, "payments": payments,
        }

    def miner_stats(self, address):
        rates = self._worker_rates()
        tallies = self._worker_tallies()
        workers = [{"worker": w.split(".", 1)[1] if "." in w else "default", "algo": params.ALGOS[a].name,
                    "hashrate_estimate": round(r, 1), "last_share": int(last),
                    "accepted": tallies.get((a, w), [0] * 4)[0], "rejected": tallies.get((a, w), [0] * 4)[1],
                    "stale": tallies.get((a, w), [0] * 4)[2],
                    "reject_percent": self._reject_percent(tallies.get((a, w), [0] * 4))}
                   for (a, w), (r, last) in rates.items() if w.split(".", 1)[0] == address]
        L = self.ledger
        with L.lock:
            bal = L.balances.get(address, 0)
            paid = L.paid.get(address, 0)
            pays = [dict(p, amount_fmt=fmt(p["amount"])) for p in L.payments if p["address"] == address][:20]
        imm = L.immature_of(address)
        return {"address": address, "workers": workers, "balance": bal, "balance_fmt": fmt(bal), "immature": imm,
                "immature_fmt": fmt(imm), "paid": paid, "paid_fmt": fmt(paid),
                "min_payout_fmt": fmt(self.cfg["min_payout"]), "payments": pays,
                "next_payout_in": max(0, int(self.next_payout_at - time.time())),
                "payout_interval": int(self.cfg["payout_interval"]), "payout_note": self.payout_note,
                "confirmations_to_credit": params.COINBASE_MATURITY + MATURITY_MARGIN}

    def _start_stats(self):
        pool = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, obj):
                body = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                parts = [p for p in urlparse(self.path).path.split("/") if p]
                if parts == ["stats"]:
                    return self._send(200, pool.stats())
                if len(parts) == 2 and parts[0] == "miner":
                    if not crypto.is_valid_address(parts[1]):
                        return self._send(400, {"error": "invalid address"})
                    return self._send(200, pool.miner_stats(parts[1]))
                if parts == ["miners"]:
                    return self._send(200, pool.ledger.miners_report())
                self._send(404, {"error": "use /stats, /miners or /miner/<address>"})

        self.stats_httpd = _StatsServer((self.cfg["stats_host"], self.cfg["stats_port"]), H)
        self.cfg["stats_port"] = self.stats_httpd.server_address[1]
        threading.Thread(target=self.stats_httpd.serve_forever, daemon=True).start()
