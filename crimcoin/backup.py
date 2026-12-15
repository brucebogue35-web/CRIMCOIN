"""Automatic backups of the CRIM COIN blocks and pool balances, and automatic repair of the blocks.

Backups live in <your user folder>/CRIMCOIN_BACKUPS, outside the CRIM COIN folder:
    mainnet_<genesis>/blocks_latest.jsonl.gz     refreshed every 10 minutes
    mainnet_<genesis>/blocks_YYYYMMDD.jsonl.gz   one per day, the newest 14 are kept
    pool/pool_state_latest.json, pool_state_YYYYMMDD.json

When a node starts and its blocks are missing, cut short or edited, the good blocks are taken back
from the backup. Every restored block is fully checked, proof of work included.
"""

import glob
import gzip
import json
import os
import shutil
import time

from .core import Block, ValidationError

EVERY_SECONDS = 600
DAYS_KEPT = 14


def default_dir():
    return os.path.join(os.path.expanduser("~"), "CRIMCOIN_BACKUPS")


def _keep_newest(pattern):
    for old in sorted(glob.glob(pattern))[:-DAYS_KEPT]:
        os.remove(old)


class BlockBackup:
    def __init__(self, chain, root, log=print):
        self.chain, self.log = chain, log
        self.dir = os.path.join(root, f"{chain.network}_{chain.genesis.hash[:8]}")
        self.latest = os.path.join(self.dir, "blocks_latest.jsonl.gz")
        self.saved_tip = None
        self.saved_at = None

    def _read(self, path):
        """The blocks in one backup file; stops quietly at the first damaged part."""
        try:
            with gzip.open(path, "rt", encoding="utf-8") as f:
                for line in f:
                    yield Block.from_dict(json.loads(line))
        except (OSError, EOFError, ValueError, ValidationError):
            return

    def restore(self):
        """Take back any blocks the backups have and this node has lost. Returns how many."""
        c, before = self.chain, self.chain.height
        with c.lock:
            for path in [self.latest] + sorted(glob.glob(os.path.join(self.dir, "blocks_2*.gz")), reverse=True):
                last = None
                for b in self._read(path):
                    if b.height == 0:
                        continue
                    if b.hash not in c.blocks:
                        try:
                            c._add(b, persist=False, check_time=False)
                        except ValidationError:
                            break
                    last = b.hash
                if last:
                    c.follow(last)
            gained = c.height - before
            if gained > 0:
                self._rewrite_blocks_file()
                self.log(f"[backup] restored {gained} block(s) from your backup; height is now {c.height}")
        return max(0, gained)

    def _rewrite_blocks_file(self):
        """Replace a damaged blocks file with the repaired chain (the damaged one is kept)."""
        c = self.chain
        if os.path.exists(c.path):
            os.replace(c.path, os.path.join(c.data_dir, f"blocks_damaged_{time.strftime('%Y%m%d_%H%M%S')}.jsonl"))
        with open(c.path + ".tmp", "w", encoding="utf-8") as f:
            for h in c.main[1:]:
                f.write(json.dumps(c.blocks[h].to_dict()) + "\n")
        os.replace(c.path + ".tmp", c.path)

    def save(self):
        """Write the backup from the checked blocks in memory, never from the file on disk."""
        c = self.chain
        with c.lock:
            tip = c.main[-1]
            blocks = [c.blocks[h] for h in c.main[1:]]
        if not blocks or tip == self.saved_tip:
            return False
        meta = os.path.join(self.dir, "height.txt")
        try:
            with open(meta, encoding="utf-8") as f:
                saved_height = int(f.read())
        except (OSError, ValueError):
            saved_height = 0
        if len(blocks) < saved_height - 10:          # never replace a longer backup with a shorter chain
            return False
        os.makedirs(self.dir, exist_ok=True)
        with gzip.open(self.latest + ".tmp", "wt", encoding="utf-8") as f:
            for b in blocks:
                f.write(json.dumps(b.to_dict()) + "\n")
        os.replace(self.latest + ".tmp", self.latest)
        shutil.copyfile(self.latest, os.path.join(self.dir, f"blocks_{time.strftime('%Y%m%d')}.jsonl.gz"))
        _keep_newest(os.path.join(self.dir, "blocks_2*.gz"))
        with open(meta, "w", encoding="utf-8") as f:
            f.write(str(len(blocks)))
        try:                                   # keep the local checkpoints next to the blocks they pin
            if os.path.isfile(c.auto_path):
                shutil.copyfile(c.auto_path, os.path.join(self.dir, "auto_checkpoints_latest.json"))
        except OSError:
            pass
        self.saved_tip = tip
        self.saved_at = time.time()
        return True

    def audit(self):
        """A plain report on whether the chain, its checkpoints and its backup agree. Read only."""
        from . import params
        c = self.chain
        with c.lock:
            height = c.height
            main = list(c.main)
            genesis_ok = c.genesis.hash == (params.MAINNET_GENESIS_HASH if c.network == "mainnet" else c.genesis.hash)
            official = params.CHECKPOINTS.get(c.network, {})
            official_ok = all(h < len(main) and main[h] == v for h, v in official.items() if h <= height)
            auto = c._read_auto()
        auto_ok = all(h < len(main) and main[h] == v for h, v in auto.items())
        try:
            with open(os.path.join(self.dir, "height.txt"), encoding="utf-8") as f:
                backup_height = int(f.read())
        except (OSError, ValueError):
            backup_height = 0
        try:
            age = int(time.time() - os.path.getmtime(self.latest))
        except OSError:
            age = None
        every = params.AUTO_CHECKPOINT_EVERY
        return {"genesis_ok": genesis_ok, "official_checkpoints_ok": official_ok,
                "checkpoint_every": every, "local_checkpoints": len(auto),
                "last_checkpoint_height": max(auto) if auto else 0,
                "next_checkpoint_height": ((height - params.MAX_REORG_DEPTH) // every + 1) * every + params.MAX_REORG_DEPTH,
                "local_checkpoints_ok": auto_ok,
                "backup_height": backup_height, "backup_age_seconds": age,
                "backup_ok": backup_height >= height - 20 and age is not None and age < 3 * EVERY_SECONDS + 60,
                "ok": bool(genesis_ok and official_ok and auto_ok)}


def save_pool_state(path, root):
    """Copy the pool's balances file. It is never restored automatically: an old copy could pay twice."""
    if not os.path.isfile(path):
        return
    d = os.path.join(root, "pool")
    os.makedirs(d, exist_ok=True)
    for name in ("pool_state_latest.json", f"pool_state_{time.strftime('%Y%m%d')}.json"):
        shutil.copyfile(path, os.path.join(d, name))
    _keep_newest(os.path.join(d, "pool_state_2*.json"))
