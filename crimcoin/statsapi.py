"""Public stats in the formats that pool-tracking sites read.

* /api/stats                 - one summary of the coin and the pool (MiningPoolStats and others)
* /api/v1/pools              - index of the per-algorithm endpoints below
* /api/v1/pool/crim-<algo>   - MiningBoard "miningboard-pool-v1" format, one per algorithm
                               (scrypt, kheavyhash, blake3, sha512256d)

Mainnet mines kHeavyHash only; the per-algorithm layout is kept so test networks with more
algorithms still work, and because hashes of different algorithms can't be added together.
"""

import time

from . import params

SPEC = "miningboard-pool-v1"


def _iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts)) if ts else None


def algo_slug(algo):
    return "crim-" + algo.key.replace("-", "").replace("/", "")


def find_algo(slug):
    for a in params.ALGOS.values():
        if algo_slug(a) == slug:
            return a
    return None


def _pool_algo(pool, algo_id):
    for x in (pool or {}).get("algos", []) if pool and pool.get("running") else []:
        if x.get("id") == algo_id:
            return x
    return {}


def _stratum(algo, public_host):
    return {"url": f"stratum+tcp://{public_host}:{algo.port}"}


def pool_endpoint(algo, node_algo, pool, height, public_host, last_found_at=None):
    """MiningBoard format for one algorithm."""
    p = (pool or {}).get("pool", {}) if pool and pool.get("running") else {}
    pa = _pool_algo(pool, algo.id)
    out = {
        "spec": SPEC,
        "updated_at": _iso(time.time()),
        "coin": params.TICKER,
        "algorithm": algo.name,
        "pool": {
            "hashrate": float(pa.get("hashrate_estimate") or 0),
            "miners": int(pa.get("miners") or 0),
            "workers": int(pa.get("workers") or 0),
            "fee_percent": p.get("fee_percent"),
            "reject_percent": ((pool or {}).get("shares") or {}).get("reject_percent", 0.0) if p else None,
            "payout_scheme": "PPLNS",
            "min_payout": (p.get("min_payout") or 0) / params.COIN if p else None,
        },
        "network": {
            "height": height,
            "hashrate": float(node_algo.get("hashrate") or 0),
            "difficulty": node_algo.get("difficulty"),
            "block_reward": params.block_reward(height + 1) / params.COIN,
            "block_time": node_algo.get("target_spacing"),
        },
        "stratum": [_stratum(algo, public_host)],
    }
    if last_found_at:
        out["pool"]["last_block_at"] = _iso(last_found_at)
    if not p:
        out["pool"]["status"] = "pool offline"
    return out


def summary(info, pool, public_host, explorer_url, integrity=None):
    """One flat summary of coin and pool."""
    running = bool(pool and pool.get("running"))
    p = pool.get("pool", {}) if running else {}
    algos = []
    for a in info.get("algos", []):
        al = params.ALGOS[a["id"]]
        pa = _pool_algo(pool, a["id"])
        algos.append({"algorithm": a["name"], "stratum": f"stratum+tcp://{public_host}:{al.port}",
                      "network_hashrate": a["hashrate"], "network_difficulty": a["difficulty"],
                      "pool_hashrate": float(pa.get("hashrate_estimate") or 0),
                      "pool_miners": int(pa.get("miners") or 0), "pool_workers": int(pa.get("workers") or 0),
                      "stats_url": f"/api/v1/pool/{algo_slug(al)}"})
    return {
        "coin": params.COIN_NAME, "ticker": params.TICKER, "version": params.VERSION,
        "height": info["height"], "last_block_hash": info["tip"],
        "supply": info["supply"] / params.COIN, "max_supply": params.MAX_SUPPLY / params.COIN,
        "block_reward": info["block_reward"] / params.COIN,
        "block_time": params.TARGET_BLOCK_TIME, "algorithms": algos,
        "explorer": explorer_url,
        "pool": {"online": running, "fee_percent": p.get("fee_percent"), "payout_scheme": "PPLNS",
                 "min_payout": (p.get("min_payout") or 0) / params.COIN if running else None,
                 "miners": p.get("miners", 0), "workers": p.get("workers", 0),
                 "blocks_found": p.get("blocks_found", 0), "blocks_24h": p.get("blocks_24h", 0),
                 "last_block_at": p.get("last_block_at") or None,
                 "shares_accepted": ((pool or {}).get("shares") or {}).get("accepted", 0) if running else 0,
                 "shares_rejected": ((pool or {}).get("shares") or {}).get("rejected", 0) if running else 0,
                 "reject_percent": ((pool or {}).get("shares") or {}).get("reject_percent", 0.0) if running else 0.0},
        "integrity": integrity,
        "updated_at": _iso(time.time()),
    }


def index(base, algo_ids=None):
    algos = [params.ALGOS[i] for i in (algo_ids if algo_ids is not None else params.ALGOS)]
    return {"spec": SPEC, "coin": params.TICKER,
            "pools": [{"algorithm": a.name, "url": f"{base}/api/v1/pool/{algo_slug(a)}"} for a in algos]}
