"""Transactions, blocks and consensus validation for CRIM COIN."""

import json
import time

from . import crypto, ed25519, params
from . import powalgos
from .scrypthash import compact, header_id, sha256d, target_from_bits


class ValidationError(Exception):
    pass


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


# --------------------------------------------------------------------------
# Transactions (account model: balance + per-account nonce)
# --------------------------------------------------------------------------

class Transaction:
    FIELDS = ("from_pub", "to", "amount", "fee", "nonce", "memo")

    def __init__(self, from_pub, to, amount, fee, nonce, memo="", sig=""):
        self.from_pub = from_pub      # hex public key, "" for coinbase
        self.to = to
        self.amount = int(amount)
        self.fee = int(fee)
        self.nonce = int(nonce)
        self.memo = memo
        self.sig = sig

    @property
    def is_coinbase(self):
        return self.from_pub == ""

    def payload(self):
        return {k: getattr(self, k) for k in self.FIELDS}

    def signing_bytes(self, network: str) -> bytes:
        return params.TX_DOMAIN.encode() + b"|" + network.encode() + b"|" + canonical(self.payload())

    @property
    def txid(self) -> str:
        return crypto.sha3(canonical(self.payload())).hex()

    @property
    def sender(self):
        return crypto.pubkey_to_address(bytes.fromhex(self.from_pub)) if self.from_pub else None

    def sign(self, private_key: bytes, network: str):
        self.sig = ed25519.sign(private_key, self.signing_bytes(network)).hex()
        return self

    def to_dict(self):
        d = self.payload()
        d["sig"] = self.sig
        d["txid"] = self.txid
        return d

    @classmethod
    def from_dict(cls, d):
        try:
            return cls(d["from_pub"], d["to"], d["amount"], d["fee"], d["nonce"],
                       d.get("memo", ""), d.get("sig", ""))
        except (KeyError, TypeError, ValueError) as e:
            raise ValidationError(f"malformed transaction: {e}")

    def check_structure(self, network: str):
        """Context-free checks (signature, formats, ranges)."""
        if not isinstance(self.memo, str) or len(self.memo) > 128:
            raise ValidationError("memo too long")
        if self.amount < 0 or self.fee < 0:
            raise ValidationError("negative amount or fee")
        if self.is_coinbase:
            if self.sig:
                raise ValidationError("coinbase must not be signed")
            if not crypto.is_valid_address(self.to):
                raise ValidationError("bad coinbase address")
            return
        if not crypto.is_valid_address(self.to):
            raise ValidationError("bad recipient address")
        if self.amount <= 0:
            raise ValidationError("amount must be positive")
        if self.fee < params.MIN_FEE:
            raise ValidationError(f"fee below minimum {params.MIN_FEE} grain")
        try:
            pub = bytes.fromhex(self.from_pub)
            sig = bytes.fromhex(self.sig)
        except ValueError:
            raise ValidationError("bad hex in pubkey/signature")
        if not ed25519.verify(pub, self.signing_bytes(network), sig):
            raise ValidationError("bad signature")


# --------------------------------------------------------------------------
# Blocks
# --------------------------------------------------------------------------

NONCE_BYTES = {0: 4, 1: 8, 2: 24, 3: 4}      # Scrypt, kHeavyHash, Blake3, SHA512/256d


class Block:
    """A CRIM COIN block. Four kinds of ASIC can mine it; the block's version says which algorithm.

    core   = version | previous block ID | merkle root | time | bits        (76 bytes, little-endian)
    Scrypt and SHA512/256d hash  core + 4-byte nonce          (the usual 80-byte Bitcoin header)
    kHeavyHash hashes            SHA256d(core with time 0), time, 8-byte nonce   (as Kaspa does)
    Blake3 hashes                24-byte nonce + core                            (as Alephium does)
    The merkle root is SHA-256d of a "coinbase" that commits to every transaction and holds the
    8-byte extranonce the Scrypt / SHA512/256d pools and ASICs fill in.
    """
    BASE_VERSION = 0x20000000
    VERSION = BASE_VERSION
    COINB2 = b"/CRIM COIN/"

    def __init__(self, height, prev_hash, timestamp, bits, txs, nonce=0,
                 extranonce="00" * 8, version=VERSION):
        self.version = int(version)
        self.height = int(height)
        self.prev_hash = prev_hash
        self.timestamp = int(timestamp)
        self.bits = int(bits)
        self.txs = txs
        self.nonce = int(nonce)
        self.extranonce = extranonce
        self._cb1 = self._pow = self._hash = None

    @staticmethod
    def version_for(algo):
        return Block.BASE_VERSION | (int(algo) << 8)

    @property
    def algo(self) -> int:
        return (self.version >> 8) & 0xF

    @property
    def target(self) -> int:
        return target_from_bits(self.bits)

    def coinb1(self) -> bytes:
        if self._cb1 is None:
            commit = sha256d(canonical([t.to_dict() for t in self.txs]))
            self._cb1 = b"CRIM" + self.height.to_bytes(8, "little") + commit
        return self._cb1

    def merkle_bytes(self) -> bytes:
        return sha256d(self.coinb1() + bytes.fromhex(self.extranonce) + self.COINB2)

    def core(self, timestamp=None) -> bytes:
        ts = self.timestamp if timestamp is None else timestamp
        return (self.version.to_bytes(4, "little") + bytes.fromhex(self.prev_hash)[::-1]
                + self.merkle_bytes() + ts.to_bytes(4, "little") + self.bits.to_bytes(4, "little"))

    def nonce_bytes(self) -> bytes:
        n = NONCE_BYTES.get(self.algo, 4)
        return self.nonce.to_bytes(n, "big" if self.algo == 2 else "little")

    def header(self) -> bytes:
        return self.core() + self.nonce_bytes()

    def pre_pow_hash(self) -> bytes:
        """What an IceRiver KS miner is given (with the time): the header without time and nonce."""
        return sha256d(self.core(0))

    def reset(self):
        """Call after changing nonce, extranonce or time."""
        self._pow = self._hash = None

    @property
    def hash(self) -> str:
        """Block ID (double SHA-256 of the header)."""
        if self._hash is None:
            self._hash = header_id(self.header())
        return self._hash

    @property
    def pow(self) -> int:
        """Proof-of-work value for the block's algorithm; must not be above the target."""
        if self._pow is None:
            a = self.algo
            if a == 0:
                self._pow = powalgos.scrypt_value(self.header())
            elif a == 1:
                self._pow = powalgos.kheavyhash_value(self.pre_pow_hash(), self.timestamp, self.nonce)
            elif a == 2:
                self._pow = powalgos.blake3_value(self.nonce_bytes(), self.core())
            elif a == 3:
                self._pow = powalgos.sha512_256d_value(self.header())
            else:
                raise ValidationError("unknown algorithm")
        return self._pow

    def raw_work(self) -> int:
        """Hashes of this block's own algorithm needed on average."""
        return (1 << 256) // (self.target + 1)

    def work(self) -> int:
        """Work scaled so every algorithm counts the same at its floor (used to choose the best chain)."""
        a = params.ALGOS.get(self.algo, params.ALGOS[0])
        return max(1, (1 << (256 + 30 - a.floor_bits)) // (self.target + 1))

    def to_dict(self):
        return {"version": self.version, "algo": self.algo, "height": self.height,
                "prev_hash": self.prev_hash, "timestamp": self.timestamp, "bits": format(self.bits, "08x"),
                "target": format(self.target, "064x"), "nonce": self.nonce,
                "extranonce": self.extranonce, "merkle": self.merkle_bytes().hex(),
                "hash": self.hash, "txs": [t.to_dict() for t in self.txs]}

    @classmethod
    def from_dict(cls, d):
        try:
            txs = [Transaction.from_dict(t) for t in d["txs"]]
            b = cls(d["height"], d["prev_hash"], d["timestamp"], int(d["bits"], 16), txs,
                    d["nonce"], d["extranonce"], d.get("version", cls.VERSION))
            if len(bytes.fromhex(b.extranonce)) != 8 or len(bytes.fromhex(b.prev_hash)) != 32:
                raise ValueError("bad field length")
            if b.nonce < 0:
                raise ValueError("negative nonce")
            b.header()                      # every field must fit the header
            return b
        except (KeyError, TypeError, ValueError, OverflowError, AttributeError) as e:
            raise ValidationError(f"malformed block: {e}")


def make_genesis(net: params.Network) -> Block:
    # Block 0 pays the developer address, locking it into the genesis block ID forever.
    # It is fixed by its ID and needs no proof of work.
    cb = Transaction("", params.DEVELOPER_ADDRESS, 0, 0, 0, params.GENESIS_MESSAGE)
    return Block(0, "00" * 32, params.GENESIS_TIMESTAMP, compact(net.pow_limit[0]), [cb])


# --------------------------------------------------------------------------
# Difficulty: LWMA (linear weighted moving average)
# --------------------------------------------------------------------------

def active_algos(ancestors, algo):
    """How many algorithms mined blocks recently (counting the one asking). Each one aims for a
    block every TARGET_BLOCK_TIME x that many seconds, so blocks keep coming about every
    TARGET_BLOCK_TIME seconds whether one kind of ASIC is mining or all four."""
    seen = {b.algo for b in ancestors[-params.ACTIVE_WINDOW:] if b.height >= 1}
    seen.add(algo)
    return len(seen)


def next_target(ancestors, net: params.Network, algo: int = 0) -> int:
    """ancestors: blocks from oldest to newest ending at the parent block. LWMA over the recent
    blocks of the same algorithm only, so each kind of ASIC has its own difficulty."""
    floor = net.pow_limit[algo]
    chain = [b for b in ancestors if b.height >= 1 and b.algo == algo]
    if len(chain) < 2 or not net.retarget:
        return target_from_bits(compact(floor))
    chain = chain[-(params.DIFFICULTY_WINDOW + 1):]
    T = params.TARGET_BLOCK_TIME * active_algos(ancestors, algo)
    weighted, total_target, n = 0, 0, len(chain) - 1
    fixed = params.timewarp_fix(ancestors[-1].height + 1)
    prev = chain[0].timestamp
    for i in range(1, len(chain)):
        if fixed:        # time only moves forward, so a faked late time is cancelled out afterwards
            ts = max(chain[i].timestamp, prev + 1)
            st, prev = min(6 * T, ts - prev), ts
        else:
            st = max(1, min(6 * T, chain[i].timestamp - chain[i - 1].timestamp))
        weighted += i * st
        total_target += chain[i].target
    avg_target = total_target // n
    t = avg_target * weighted // (T * n * (n + 1) // 2)
    # never easier than the algorithm's floor, rounded to what the 4-byte header field can hold
    return target_from_bits(compact(max(1, min(floor, t))))


def median_time(ancestors):
    ts = sorted(b.timestamp for b in ancestors[-params.MEDIAN_TIME_SPAN:])
    return ts[len(ts) // 2]


# --------------------------------------------------------------------------
# Ledger state
# --------------------------------------------------------------------------

class State:
    def __init__(self):
        self.balances = {}
        self.nonces = {}
        self.immature = {}        # height -> [(address, amount)]
        self.supply = 0
        self.pending_fees = 0     # network fees saved up since the last hourly developer payout

    def copy(self):
        s = State()
        s.balances = dict(self.balances)
        s.nonces = dict(self.nonces)
        s.immature = {h: list(v) for h, v in self.immature.items()}
        s.supply = self.supply
        s.pending_fees = self.pending_fees
        return s

    def balance(self, addr):
        return self.balances.get(addr, 0)

    def immature_balance(self, addr):
        return sum(a for v in self.immature.values() for (ad, a) in v if ad == addr)

    def apply_tx(self, tx: Transaction):
        sender = tx.sender
        if self.nonces.get(sender, 0) != tx.nonce:
            raise ValidationError(f"bad nonce for {sender}: expected {self.nonces.get(sender, 0)}")
        cost = tx.amount + tx.fee
        if self.balances.get(sender, 0) < cost:
            raise ValidationError("insufficient funds")
        self.balances[sender] -= cost
        self.balances[tx.to] = self.balances.get(tx.to, 0) + tx.amount
        self.nonces[sender] = tx.nonce + 1

    def apply_block(self, block: Block, network: str):
        if block.height == 0:
            return
        dev = params.dev_fee(block.height)
        if not block.txs or not block.txs[0].is_coinbase:
            raise ValidationError("first transaction must be coinbase")
        dev_tx = block.txs[1] if len(block.txs) > 1 and block.txs[1].is_coinbase else None
        n_cb = 2 if dev_tx else 1
        if len(block.txs) > params.MAX_BLOCK_TXS:
            raise ValidationError("too many transactions")
        seen = set()
        fees = 0
        for tx in block.txs[n_cb:]:
            if tx.is_coinbase:
                raise ValidationError("unexpected extra coinbase")
            if tx.txid in seen:
                raise ValidationError("duplicate transaction")
            seen.add(tx.txid)
            tx.check_structure(network)
            self.apply_tx(tx)
            fees += tx.fee
        cb = block.txs[0]
        cb.check_structure(network)
        if cb.nonce != block.height:
            raise ValidationError("coinbase nonce must equal height")
        reward = params.block_reward(block.height)
        if cb.amount != reward - dev:
            raise ValidationError(f"coinbase pays {cb.amount}, expected {reward - dev}")
        payouts = [(cb.to, cb.amount)]
        # Network fees are saved up and paid to the developer once an hour, together with the
        # developer fee, in every DEV_FEE_INTERVAL-th block.
        saved = self.pending_fees + fees
        payout = params.is_fee_payout_height(block.height)
        owed = (dev + saved) if payout else 0
        if owed:
            if dev_tx is None:
                raise ValidationError("developer fee payout missing")
            dev_tx.check_structure(network)
            if (dev_tx.to != params.DEVELOPER_ADDRESS or dev_tx.amount != owed
                    or dev_tx.nonce != block.height):
                raise ValidationError("developer fees wrong amount or paid to the wrong address")
            payouts.append((dev_tx.to, dev_tx.amount))
        elif dev_tx is not None:
            raise ValidationError("unexpected developer payout")
        if self.supply + reward > params.MAX_SUPPLY:
            raise ValidationError("block would exceed maximum supply")
        self.supply += reward
        self.pending_fees = 0 if payout else saved
        for addr, amt in payouts:
            if amt:
                self.immature.setdefault(block.height, []).append((addr, amt))
        mature_h = block.height - params.COINBASE_MATURITY
        for addr, amt in self.immature.pop(mature_h, []):
            self.balances[addr] = self.balances.get(addr, 0) + amt


def check_header(block: Block, ancestors, net: params.Network, now=None, check_pow=True):
    """Validate a block header against its ancestor list (oldest..parent)."""
    parent = ancestors[-1]
    now = int(now if now is not None else time.time())
    if block.version & ~0xF00 != Block.BASE_VERSION or block.algo not in params.ALGOS:
        raise ValidationError("unknown block version or algorithm")
    if not params.algo_allowed(net, block.algo, block.height):
        raise ValidationError(f"{params.ALGOS[block.algo].name} blocks are not accepted on this network "
                              f"(only {', '.join(params.ALGOS[a].name for a in params.allowed_algos(net))})")
    if block.nonce >= 1 << (8 * NONCE_BYTES[block.algo]):
        raise ValidationError("nonce too big for the algorithm")
    if block.prev_hash != parent.hash or block.height != parent.height + 1:
        raise ValidationError("block does not connect to parent")
    if block.bits != compact(next_target(ancestors, net, block.algo)):
        raise ValidationError("wrong difficulty target")
    if block.timestamp <= median_time(ancestors):
        raise ValidationError("timestamp too old")
    if block.timestamp > now + params.max_future_drift(block.height):
        raise ValidationError("timestamp too far in future")
    if check_pow and block.pow > block.target:
        raise ValidationError(f"insufficient proof of work ({params.ALGOS[block.algo].name})")
