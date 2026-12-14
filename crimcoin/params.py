"""CRIM COIN consensus parameters.

CRIM COIN - a Scrypt proof-of-work cryptocurrency for ASIC miners.
Created and developed by Bruce Bogue, Auckland, New Zealand (2026).

Changing anything in this file creates a different (incompatible) network.
"""

COIN_NAME = "CRIM COIN"
TICKER = "CRIM"
ALGORITHM = "kHeavyHash (IceRiver KS)"
DEVELOPER = "Bruce Bogue"
VERSION = "2.2.0"
OWNER = "Bruce Bogue"                  # sole owner and developer of CRIM COIN

# 1 CRIM = 100,000,000 grain (smallest unit)
UNIT_NAME = "grain"
COIN = 100_000_000

# Monetary policy (v2): 900,000,000,000,000 CRIM maximum supply, HALVING EVERY 2 YEARS.
# Each 2-year period mints half of what is left:
#   years 0-2: 450 trillion, years 2-4: 225 trillion, years 4-6: 112.5 trillion, ... and so on.
# 2 years = 730.5 days = 63,115,200 s = 2,103,840 blocks at 30 s per block.
# Starting reward = (900 trillion / 2) / 2,103,840 = 213,894,592.74469541 CRIM per block,
# halved (integer shift) every 2,103,840 blocks. Rewards reach zero after 55 halvings (~110 years);
# the total ever mined is 899,999,999,999,999.35 CRIM (0.65 CRIM short of the cap from
# rounding to whole grain). After that, miners are paid by transaction fees only.
MAX_SUPPLY = 900_000_000_000_000 * COIN
HALVING_INTERVAL = 2_103_840           # blocks (= 2 years at 30 s blocks)
HALVING_YEARS = 2
INITIAL_REWARD = (MAX_SUPPLY // 2) // HALVING_INTERVAL   # 21,389,459,274,469,541 grain
BLOCK_REWARD = INITIAL_REWARD          # the reward in the first 2 years (kept for compatibility)
MAX_HALVINGS = INITIAL_REWARD.bit_length()               # 55 - the reward is 0 from then on
LAST_REWARD_HEIGHT = MAX_HALVINGS * HALVING_INTERVAL     # 115,711,200

# Developer and network fees (consensus rules, the same as SHAME COIN): every 120th block
# (~1 hour) pays the owner 19,050 CRIM plus all network fees saved up since the last payout.
# PERMANENT. The address is locked into the genesis block: editing it makes a different network.
DEVELOPER_ADDRESS = "Sf8wfXeRfLgB6yEXnAEFP94QDDgi22WFuS"
DEV_FEE = 19_050 * COIN
DEV_FEE_INTERVAL = 120

TARGET_BLOCK_TIME = 30
DIFFICULTY_WINDOW = 60
MAX_TARGET = (1 << 256) - 1
MAX_FUTURE_DRIFT = 15 * 60        # a block may be dated at most 15 minutes ahead (stops time-warp tricks)
MEDIAN_TIME_SPAN = 11
COINBASE_MATURITY = 10
MAX_BLOCK_TXS = 2_000
MIN_FEE = 1_000

GENESIS_MESSAGE = ("CRIM COIN v2 genesis | Scrypt + kHeavyHash + Blake3 + SHA512/256d ASIC | 900T supply, halving every 2 years | "
                   "owner Bruce Bogue | Auckland NZ")
GENESIS_TIMESTAMP = 1_797_073_200      # 2026-12-13 00:00:00 NZDT

# Signatures cover this label, so a transaction can never be replayed between SHAME and CRIM
# (both use the same kind of address).
TX_DOMAIN = "CRIMCOIN-tx-v2"

# Different ports from SHAME COIN (19420 / 19421 / 3333) so both can run on one PC.
DEFAULT_RPC_PORT = 29_420
DEFAULT_STATS_PORT = 29_421
DEFAULT_STRATUM_PORT = 3334                  # Scrypt; the IceRiver ports are in ALGOS below
ADDRESS_VERSION = 0x3F                 # addresses start with "S", same format as SHAME COIN


class Algo:
    """One proof-of-work algorithm and the ASIC family that mines it."""

    def __init__(self, id, key, name, miners, port, diff1, floor_bits, protocol, share_min, share_start):
        self.id, self.key, self.name, self.miners, self.port = id, key, name, miners, port
        self.diff1 = diff1                 # stratum "difficulty 1" target used by that family's pools
        self.floor_bits = floor_bits       # a block needs at least 2**floor_bits hashes of this algorithm
        self.protocol = protocol           # which stratum dialect the miners speak
        self.share_min, self.share_start = share_min, share_start


ALGOS = {
    0: Algo(0, "scrypt", "Scrypt", "Antminer L-series, Mini Doge and other Litecoin/Dogecoin ASICs",
            3334, 0xFFFF << 224, 30, "bitcoin", 128, 8192),
    1: Algo(1, "kheavyhash", "kHeavyHash", "IceRiver KS0, KS0 Pro, KS0 Ultra, KS1, KS2, KS3, KS5, KS7",
            3335, (1 << 224) - 1, 36, "kaspa", 16, 256),
    2: Algo(2, "blake3", "Blake3", "IceRiver AL0, AL2 Lite, AL3",
            3336, (1 << 226) - 1, 36, "alephium", 64, 4096),
    3: Algo(3, "sha512_256d", "SHA512/256d", "IceRiver RX0",
            3337, 0xFFFF << 208, 36, "bitcoin", 16, 512),
}
ALGO_BY_KEY = {a.key: a for a in ALGOS.values()}
# Blocks to look back for difficulty (per algorithm) and for "which algorithms are active".
ACTIVE_WINDOW = 60
ANCESTOR_WINDOW = (DIFFICULTY_WINDOW + 1) * len(ALGOS)


class Network:
    """Main network or a test network. pow_limit[algo] is the EASIEST target a block may have."""

    def __init__(self, name, pow_limit, share_min, share_start, retarget=True, only_algo=None):
        self.name = name
        self.only_algo = only_algo         # (algorithm id, from height): after that height only it is accepted
        self.pow_limit = pow_limit
        self.share_min = share_min
        self.share_start = share_start
        self.retarget = retarget


# Each algorithm has an ASIC-sized floor, so nothing but an ASIC can keep up:
# Scrypt 2**30 hashes (5 s for a 200 MH/s mini ASIC), the IceRiver algorithms 2**36 (under 1 s for a KS0).
MAINNET = Network("mainnet",
                  {a.id: MAX_TARGET >> a.floor_bits for a in ALGOS.values()},
                  {a.id: a.share_min for a in ALGOS.values()},
                  {a.id: a.share_start for a in ALGOS.values()},
                  only_algo=(1, 1))
# KHEAVYHASH ONLY - a CONSENSUS rule, chosen by Bruce on 14 Dec 2026. Every mainnet block after
# genesis must be kHeavyHash (IceRiver KS). Scrypt, Blake3 and SHA512/256d blocks are refused, so
# the much bigger Litecoin/Dogecoin, Alephium and Radiant ASIC farms cannot mine CRIM. Every
# mainnet block mined so far is kHeavyHash, so no existing block is affected.
# Regtest: blocks in a couple of hashes of any algorithm - used only by the automated tests.
REGTEST = Network("regtest",
                  {a.id: MAX_TARGET >> 1 for a in ALGOS.values()},
                  {a.id: a.diff1 / (MAX_TARGET >> 1) for a in ALGOS.values()},
                  {a.id: a.diff1 / (MAX_TARGET >> 1) for a in ALGOS.values()},
                  retarget=False)

NETWORKS = {"mainnet": MAINNET, "regtest": REGTEST}

def algo_allowed(net, algo: int, height: int) -> bool:
    if algo not in ALGOS:
        return False
    only = getattr(net, "only_algo", None)
    return only is None or height < only[1] or algo == only[0]


def allowed_algos(net):
    """The algorithms a new block may use on this network."""
    return [a for a in ALGOS if algo_allowed(net, a, 1 << 40)]


def halving_era(height: int) -> int:
    """0 for blocks 1-2,103,840 (years 0-2), 1 for the next 2 years, and so on."""
    return (height - 1) // HALVING_INTERVAL if height >= 1 else 0


def block_reward(height: int) -> int:
    """Starting reward, halved every HALVING_INTERVAL blocks (2 years). 0 for the genesis block."""
    if height < 1:
        return 0
    era = halving_era(height)
    if era >= MAX_HALVINGS:
        return 0
    return INITIAL_REWARD >> era


def next_halving_height(height: int) -> int:
    """First block of the next halving period after `height`."""
    return (halving_era(max(1, height)) + 1) * HALVING_INTERVAL + 1


def is_fee_payout_height(height: int) -> bool:
    """True for the hourly payout blocks (every DEV_FEE_INTERVAL-th block), where the developer fee
    and the saved-up network fees are paid to the developer in one payment."""
    return height >= 1 and height % DEV_FEE_INTERVAL == 0


def dev_fee(height: int) -> int:
    """Developer fee paid in this block (19,050 CRIM every DEV_FEE_INTERVAL-th rewarded block, ~1 hour)."""
    if height % DEV_FEE_INTERVAL == 0 and block_reward(height) >= DEV_FEE:
        return DEV_FEE
    return 0


def developer_address_set() -> bool:
    from .crypto import is_valid_address
    return is_valid_address(DEVELOPER_ADDRESS)


# The official mainnet genesis block ID. It commits to DEVELOPER_ADDRESS.
MAINNET_GENESIS_HASH = "27272ff09f4305cad1f812a5695a9ab92493eaaa21bb55ade640ec8cf2aa8e03"
# Official blocks: a chain holding them always beats one that does not, however much work it has.
CHECKPOINTS = {"mainnet": {700: "026ecfbe143d9513fd9f24c3b965ddb9e6ba10d85fc9b95a395194f8523edbb6"}}
MAX_REORG_DEPTH = 10
# Every this many blocks each node notes a local checkpoint (once it is MAX_REORG_DEPTH deep) so a
# restart only re-checks the work of blocks after it. Local only: it never decides which chain wins.
AUTO_CHECKPOINT_EVERY = 1200

# Nodes a new copy connects to when no --peer is given, so it joins the CRIM network
# instead of starting a chain of its own.
SEED_NODES = {"mainnet": ["http://118.82.186.227:29420"]}

# Local limits (not consensus rules).
MAX_MEMPOOL = 5_000
MAX_MEMPOOL_PER_SENDER = 1_000

# TIMESTAMP FIX - a CONSENSUS change, switched on by Bruce on 14 Dec 2026.
# From that height: difficulty reads block times so they can never run backwards, and a block may
# be dated at most 2 minutes ahead (instead of 15). Every node must run the same value.
TIMEWARP_FIX_HEIGHT = 800
TIMEWARP_FIX_DRIFT = 2 * 60


def timewarp_fix(height: int) -> bool:
    return TIMEWARP_FIX_HEIGHT is not None and height >= TIMEWARP_FIX_HEIGHT


def max_future_drift(height: int) -> int:
    return TIMEWARP_FIX_DRIFT if timewarp_fix(height) else MAX_FUTURE_DRIFT
