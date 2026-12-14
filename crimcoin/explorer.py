"""Block explorer data: an index of addresses and transactions on the main chain.

The index follows the chain: after new blocks it adds them, and after a reorganisation it drops
the replaced blocks and indexes the new ones. It lives in memory only and is rebuilt at start.
"""

import threading

from . import crypto, params
from .wallet import fmt

PAGE_SIZE = 50


class Explorer:
    def __init__(self, chain):
        self.chain = chain
        self.lock = threading.Lock()
        self.hashes = []          # main-chain block hash per indexed height
        self.by_addr = {}         # address -> [(height, position in block)]
        self.by_txid = {}         # txid -> (height, position in block)

    # ------------------------------------------------------------ index
    def _drop_from(self, height):
        for h in range(height, len(self.hashes)):
            b = self.chain.blocks.get(self.hashes[h])
            if b is None:
                continue
            for t in b.txs:
                self.by_txid.pop(t.txid, None)
        for addr in list(self.by_addr):
            keep = [e for e in self.by_addr[addr] if e[0] < height]
            if keep:
                self.by_addr[addr] = keep
            else:
                del self.by_addr[addr]
        del self.hashes[height:]

    def _add(self, b):
        for i, t in enumerate(b.txs):
            self.by_txid[t.txid] = (b.height, i)
            for addr in {t.sender, t.to} - {None}:
                self.by_addr.setdefault(addr, []).append((b.height, i))
        self.hashes.append(b.hash)

    def update(self):
        """Bring the index up to the chain's current main chain. Call with chain.lock held."""
        c = self.chain
        with self.lock:
            n = min(len(self.hashes), len(c.main))
            same = 0
            if n and self.hashes[n - 1] == c.main[n - 1]:
                same = n                      # the usual case: nothing replaced
            else:
                while same < n and self.hashes[same] == c.main[same]:
                    same += 1
            if same < len(self.hashes):
                self._drop_from(same)
            for h in range(len(self.hashes), len(c.main)):
                self._add(c.blocks[c.main[h]])

    # ------------------------------------------------------------ queries (chain.lock held)
    def _entry(self, height, pos, addr=None):
        c = self.chain
        b = c.block_at(height)
        t = b.txs[pos]
        if t.is_coinbase:
            kind = "developer fee" if pos == 1 else ("genesis" if height == 0 else "mined")
        else:
            kind = "transfer"
        e = {"txid": t.txid, "height": height, "timestamp": b.timestamp, "kind": kind,
             "from": t.sender, "to": t.to, "amount": t.amount, "amount_fmt": fmt(t.amount),
             "fee": t.fee, "fee_fmt": fmt(t.fee), "memo": t.memo,
             "confirmations": c.height - height + 1}
        if addr is not None:
            if t.to == addr and t.sender == addr:
                e["direction"] = "self"
                e["change"] = -t.fee
            elif t.to == addr:
                e["direction"] = "in"
                e["change"] = t.amount
            else:
                e["direction"] = "out"
                e["change"] = -(t.amount + t.fee)
            e["change_fmt"] = fmt(abs(e["change"]))
        return e

    def address(self, addr, page=0):
        c = self.chain
        self.update()
        items = self.by_addr.get(addr, [])
        total = len(items)
        page = max(0, int(page))
        newest = sorted(items, key=lambda e: (-e[0], e[1]))      # newest block first, block order inside
        chunk = newest[page * PAGE_SIZE:(page + 1) * PAGE_SIZE]
        bal, imm = c.state.balance(addr), c.state.immature_balance(addr)
        received = sum(c.block_at(h).txs[i].amount for h, i in items
                       if c.block_at(h).txs[i].to == addr)
        return {"address": addr, "balance": bal, "balance_fmt": fmt(bal),
                "immature": imm, "immature_fmt": fmt(imm),
                "total_received_fmt": fmt(received),
                "tx_count": total, "page": page, "page_size": PAGE_SIZE,
                "pages": max(1, -(-total // PAGE_SIZE)),
                "is_developer": addr == params.DEVELOPER_ADDRESS,
                "txs": [self._entry(h, i, addr) for h, i in chunk]}

    def tx(self, txid):
        self.update()
        loc = self.by_txid.get(txid)
        if not loc:
            t = self.chain.mempool.get(txid)
            if t:
                return {"status": "pending", "txid": txid, "from": t.sender, "to": t.to,
                        "amount": t.amount, "amount_fmt": fmt(t.amount), "fee": t.fee,
                        "fee_fmt": fmt(t.fee), "memo": t.memo}
            return None
        e = self._entry(*loc)
        e["status"] = "confirmed"
        e["block_hash"] = self.chain.block_at(loc[0]).hash
        return e

    def block(self, key):
        c = self.chain
        b = c.block_at(int(key)) if str(key).isdigit() else c.blocks.get(key)
        if b is None or c.block_at(b.height) is not b:
            return None                      # unknown, or not on the main chain
        nxt = c.block_at(b.height + 1)
        al = params.ALGOS[b.algo]
        return {"height": b.height, "hash": b.hash, "prev_hash": b.prev_hash,
                "next_hash": nxt.hash if nxt else None, "timestamp": b.timestamp,
                "algo": b.algo, "algo_name": al.name,
                "difficulty": round(al.diff1 / max(1, b.target), 3),
                "nonce": b.nonce, "merkle": b.merkle_bytes().hex(),
                "confirmations": c.height - b.height + 1, "miner": b.txs[0].to if b.txs else None,
                "reward_fmt": fmt(params.block_reward(b.height)),
                "txs": [self._entry(b.height, i) for i in range(len(b.txs))]}

    def search(self, q):
        """What the search box text points at: a block, a transaction or an address."""
        q = (q or "").strip()
        if not q or len(q) > 100:
            return None
        if q.isdigit():
            return {"type": "block", "id": q} if int(q) <= self.chain.height else None
        if crypto.is_valid_address(q):
            return {"type": "address", "id": q}
        q = q.lower()
        if len(q) == 64 and all(ch in "0123456789abcdef" for ch in q):
            if self.block(q):
                return {"type": "block", "id": q}
            self.update()
            if q in self.by_txid or q in self.chain.mempool:
                return {"type": "tx", "id": q}
        return None

    def richlist(self, count=50):
        s = self.chain.state
        top = sorted(s.balances.items(), key=lambda kv: -kv[1])[:max(1, min(100, count))]
        return {"supply_fmt": fmt(s.supply), "addresses": len(s.balances),
                "top": [{"address": a, "balance": v, "balance_fmt": fmt(v),
                         "percent": round(100 * v / max(1, s.supply), 4)} for a, v in top]}
