"""CRIM COIN full node: HTTP/JSON API, peer-to-peer sync and web dashboard."""

import json
import os
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import backup, crypto, netguard, params, statsapi
from .chain import Blockchain
from .community import Community
from .core import Block, Transaction, ValidationError
from .explorer import Explorer
from .wallet import fmt


class QuietHTTPServer(ThreadingHTTPServer):
    """A browser that closes the page (refresh, closed tab, auto-reload) while we are still sending it
    makes Windows raise WinError 10053/10054. That is normal and harmless, so don't print a traceback."""
    daemon_threads = True
    request_queue_size = 64

    def handle_error(self, request, client_address):
        if isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            return
        super().handle_error(request, client_address)


_DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def urlopen(req, timeout=10):
    """Open a URL. This PC's own node and pool are reached directly, never through a proxy."""
    host = urlparse(req if isinstance(req, str) else req.full_url).hostname or ""
    if host in ("127.0.0.1", "localhost", "::1"):
        return _DIRECT.open(req, timeout=timeout)
    return urllib.request.urlopen(req, timeout=timeout)


def http_json(url, data=None, timeout=10, headers=None):
    body = json.dumps(data).encode() if data is not None else None
    hdrs = {"Content-Type": "application/json"}
    hdrs.update(headers or {})
    req = urllib.request.Request(url, data=body, headers=hdrs)
    try:
        with urlopen(req, timeout=timeout) as r:
            return json.loads(netguard.read_limited(r).decode())
    except urllib.error.HTTPError as e:      # node replied with an error message
        try:
            msg = json.loads(e.read().decode()).get("error", str(e))
        except Exception:
            msg = str(e)
        raise RuntimeError(f"node: {msg}") from None


class Node:
    def __init__(self, data_dir, network="mainnet", host="127.0.0.1",
                 port=params.DEFAULT_RPC_PORT, peers=(), public_url=None, log=print,
                 stats_port=params.DEFAULT_STATS_PORT, backup_dir=None):
        self.stats_port = stats_port
        self.chain = Blockchain(data_dir, network)
        self.backups = backup.BlockBackup(self.chain, backup_dir, log) if backup_dir else None
        if self.backups:
            self.backups.restore()
        self.host, self.port = host, port
        self.public_url = public_url or f"http://{'127.0.0.1' if host == '0.0.0.0' else host}:{port}"
        self.peers = set(p.rstrip("/") for p in (peers or params.SEED_NODES.get(network, ())) if p)
        self.guard = netguard.Guard(log)
        self.log = log
        self.started = time.time()
        self._stop = threading.Event()
        self.httpd = None
        from .peers import PeerTracker
        self.tracker = PeerTracker(self.chain.data_dir, log=log)
        self.community = Community(self.chain.data_dir, log=self.log)
        self.explorer = Explorer(self.chain)

    def _hdrs(self):
        return self.tracker.headers(self.chain.height, self.public_url)

    # ---------------------------------------------------------------- info
    def _integrity(self):
        try:
            return self.backups.audit() if self.backups else None
        except Exception:                       # the audit is only a report: it must never stop /info
            return None

    def info(self):
        c = self.chain
        with c.lock:
            tip = c.tip
            target = c.next_target(0)
            algos = self.algo_stats()
            hashrate = algos[0]["hashrate"]
            return {"coin": params.COIN_NAME, "ticker": params.TICKER,
                    "algorithm": params.ALGORITHM, "developer": params.DEVELOPER,
                    "version": params.VERSION, "network": c.network,
                    "height": c.height, "tip": tip.hash, "genesis": c.genesis.hash,
                    "difficulty": round((0xFFFF << 224) / max(1, target), 3),
                    "next_target": format(target, "064x"),
                    "network_hashrate": round(hashrate, 2),
                    "supply": c.state.supply, "supply_fmt": fmt(c.state.supply),
                    "block_reward": params.block_reward(c.height + 1),
                    "block_reward_fmt": fmt(params.block_reward(c.height + 1)),
                    "max_supply_fmt": fmt(params.MAX_SUPPLY),
                    "halving_interval": params.HALVING_INTERVAL,
                    "halving_era": params.halving_era(c.height + 1),
                    "next_halving_height": params.next_halving_height(c.height + 1),
                    "owner": params.OWNER,
                    "developer_address": params.DEVELOPER_ADDRESS,
                    "developer_address_locked": True,
                    "developer_fee_fmt": f"{fmt(params.DEV_FEE)} + all network fees, paid together every "
                                         f"{params.DEV_FEE_INTERVAL} blocks (about once an hour)",
                    "network_fees_pending": c.state.pending_fees,
                    "network_fees_pending_fmt": fmt(c.state.pending_fees),
                    "supply_pct": c.state.supply * 100 / params.MAX_SUPPLY,
                    "dev_fee_fmt": fmt(params.DEV_FEE),
                    "dev_fee_interval": params.DEV_FEE_INTERVAL,
                    "target_block_time": params.TARGET_BLOCK_TIME,
                    "next_dev_fee_in": (params.DEV_FEE_INTERVAL
                                        - (c.height % params.DEV_FEE_INTERVAL)),
                    "mempool": len(c.mempool), "peers": sorted(self.peers),
                    "node_id": self.tracker.node_id,
                    "connected_nodes": len(self.tracker.connected()),
                    "known_peers": len(self.peers),
                    "stratum_port": params.DEFAULT_STRATUM_PORT,
                    "cumulative_work": c.work[tip.hash],
                    "integrity": self._integrity(),
                    "fork_warning": c.fork_warning,
                    "algos": algos}

    def algo_stats(self):
        """Difficulty, hashrate (from that algorithm's own recent blocks) and block count, per algorithm."""
        c = self.chain
        recent = [c.block_at(h) for h in range(max(1, c.height - 239), c.height + 1)]
        anc = c.window(c.tip.hash)
        from .core import active_algos
        out = []
        for a in (params.ALGOS[i] for i in params.allowed_algos(c.net)):
            mine = [b for b in recent if b.algo == a.id][-31:]
            if len(mine) >= 2:
                span = max(1, mine[-1].timestamp - mine[0].timestamp)
                rate = sum(b.raw_work() for b in mine[1:]) / span
            else:
                rate = 0
            t = c.next_target(a.id)
            out.append({"id": a.id, "key": a.key, "name": a.name, "miners": a.miners, "port": a.port,
                        "difficulty": round(a.diff1 / max(1, t), 3), "hashrate": round(rate, 2),
                        "blocks_recent": sum(1 for b in recent if b.algo == a.id),
                        "last_block": mine[-1].timestamp if mine else None,
                        "target_spacing": params.TARGET_BLOCK_TIME * active_algos(anc, a.id)})
        return out

    # ---------------------------------------------------------------- relay
    def _broadcast(self, path, payload):
        def run():
            for p in list(self.peers):
                try:
                    http_json(p + path, payload, timeout=5, headers=self._hdrs())
                except Exception:
                    pass
        threading.Thread(target=run, daemon=True).start()

    def submit_block(self, b: Block, relay=True):
        accepted = self.chain.add_block(b)
        w = self.chain.fork_warning
        if accepted and w and time.time() - getattr(self, "_warned", 0) > 60:
            self._warned = time.time()
            self.log(f"[WARNING] NETWORK SPLIT: another chain has more work but would replace "
                     f"{w['blocks_replaced']} of your blocks (limit {params.MAX_REORG_DEPTH}). If it is the "
                     f"real network, close this node and start it again.")
        if accepted:
            self.log(f"[block] height {b.height} accepted  {b.hash[:16]}...  "
                     f"txs={len(b.txs)}  tip={self.chain.height}")
            if relay:
                self._broadcast("/submit", b.to_dict())
        return accepted

    def submit_tx(self, t: Transaction, relay=True):
        known = t.txid in self.chain.mempool
        txid = self.chain.add_tx(t)
        if relay and not known:
            self._broadcast("/tx", t.to_dict())
        return txid

    # ---------------------------------------------------------------- sync
    def sync_with(self, peer):
        info = http_json(peer + "/info", timeout=5, headers=self._hdrs())
        if info.get("genesis") != self.chain.genesis.hash:
            raise ValidationError("peer is on a different network/genesis")
        self.tracker.outbound_ok(peer, info)
        if info["tip"] in self.chain.blocks:
            self._follow_seed(peer, info["tip"])
            return 0
        start = max(0, self.chain.height - 60)
        added = 0
        while True:
            blocks = http_json(f"{peer}/blocks?from={start}&count=200", timeout=20,
                               headers=self._hdrs())["blocks"]
            if not blocks:
                break
            orphan = False
            for d in blocks:
                b = Block.from_dict(d)
                try:
                    if self.chain.add_block(b):
                        added += 1
                except ValidationError as e:
                    if "orphan" in str(e):
                        orphan = True
                        break
                    raise
            if orphan and start > 0:
                start = max(0, start - 500)     # deeper fork: walk back
                continue
            if len(blocks) < 200:
                break
            start = blocks[-1]["height"] + 1
        self._follow_seed(peer, info["tip"])
        if added:
            self.log(f"[sync] {added} block(s) from {peer}; height now {self.chain.height}")
        return added

    def _follow_seed(self, peer, tip):
        """A node that has split from the seed node rejoins it without needing a restart."""
        if peer in params.SEED_NODES.get(self.chain.network, ()) and self.chain.follow(tip):
            self.log(f"[sync] rejoined the CRIM network from the seed node; height {self.chain.height}")

    def _backup_loop(self):
        while True:
            try:
                self.backups.save()
            except OSError as e:
                self.log(f"[backup] could not save (will try again): {e}")
            if self._stop.wait(backup.EVERY_SECONDS):
                return

    def _verify_loop(self):
        """After a fast restart, quietly re-check the work of the blocks it trusted."""
        upto = self.chain.trusted_up_to
        if not upto:
            return
        self.log(f"[check] fast start: re-checking blocks 1-{upto} in the background")
        bad = self.chain.verify_trusted()
        if bad is None:
            self.log(f"[check] blocks 1-{upto} re-checked: all good")
        else:
            self.log(f"[WARNING] block {bad} in blocks.jsonl fails its proof of work - the file was "
                     "changed. Restart CRIM: it will check every block and repair from the backup.")

    def _sync_loop(self):
        while not self._stop.is_set():
            for p in list(self.peers):
                try:
                    self.sync_with(p)
                    try:   # announce ourselves so peers sync back from us
                        http_json(p + "/peers", {"url": self.public_url}, timeout=5,
                                  headers=self._hdrs())
                    except Exception:
                        pass
                except Exception as e:
                    self.tracker.outbound_fail(p, e)
                    if not isinstance(e, (urllib.error.URLError, ConnectionError, TimeoutError)):
                        self.log(f"[sync] {p}: {e}")
            self._stop.wait(5)

    # ---------------------------------------------------------------- server
    def start(self, block=True, open_browser=False):
        node = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, obj, ctype="application/json"):
                body = obj.encode() if isinstance(obj, str) else json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                self.wfile.write(body)

            timeout = netguard.SOCKET_TIMEOUT      # slow or stalled clients are cut off

            def _guarded(self, heavy, fn):
                ip = self.client_address[0]
                g = node.guard
                if g.blocked_now(ip):
                    return self._send(403, {"error": "blocked for sending invalid data - try again later"})
                if not g.allow(ip, heavy):
                    return self._send(429, {"error": "too many requests - slow down"})
                local = g.is_local(ip)               # this PC (your own pool, miner, dashboard) is never limited
                if not local and not g.inflight.acquire(blocking=False):
                    return self._send(503, {"error": "node busy - try again"})
                try:
                    node.tracker.inbound_seen(self.headers, ip)
                    fn()
                except ValidationError as e:
                    if self.command == "POST":
                        g.strike(ip, str(e)[:60])
                    self._send(400, {"error": str(e)})
                except (ConnectionError, TimeoutError):
                    pass
                except Exception as e:
                    node.log(f"[api] error on {self.command} {self.path[:60]} from {ip}: {e!r}"[:300])
                    self._send(500, {"error": "internal error"})
                finally:
                    if not local:
                        g.inflight.release()

            def do_GET(self):
                heavy = self.path.startswith(("/template", "/address", "/search", "/xtx", "/tx/", "/richlist"))
                self._guarded(heavy, lambda: node._get(self))

            def do_POST(self):
                def run():
                    try:
                        n = int(self.headers.get("Content-Length", 0))
                    except ValueError:
                        n = -1
                    if not 0 <= n <= netguard.MAX_BODY:
                        return self._send(413, {"error": "request too large"})
                    try:
                        data = json.loads(self.rfile.read(n) or b"{}")
                    except (ValueError, UnicodeDecodeError):
                        raise ValidationError("request is not valid JSON")
                    if not isinstance(data, dict):
                        raise ValidationError("request must be a JSON object")
                    node._post(self, data)
                self._guarded(True, run)

        from .winkeep import harden_console_process
        harden_console_process()         # no QuickEdit freezes, no efficiency-mode throttling
        self.httpd = QuietHTTPServer((self.host, self.port), Handler)
        threading.Thread(target=self._sync_loop, daemon=True).start()
        threading.Thread(target=self._peer_file_loop, daemon=True).start()
        if self.backups:
            threading.Thread(target=self._backup_loop, daemon=True).start()
        threading.Thread(target=self._verify_loop, daemon=True).start()
        threading.Thread(target=self.community.run, args=(self._stop,), daemon=True).start()
        self.log(f"{params.COIN_NAME} node v{params.VERSION} ({self.chain.network}) by "
                 f"{params.DEVELOPER}")
        self.log(f"  algorithm : {params.ALGORITHM}")
        self.log(f"  genesis   : {self.chain.genesis.hash}")
        self.log(f"  dev fees  : {params.DEVELOPER_ADDRESS} (locked in genesis)")
        if getattr(self.chain, "old_network_file", None):
            self.log(f"  NOTE      : blocks from an older CRIM COIN network were moved aside to "
                     f"{os.path.basename(self.chain.old_network_file)}; this network starts from its own genesis")
        self.log(f"  node ID   : {self.tracker.node_id}")
        self.log(f"  nodes file: {os.path.join(self.chain.data_dir, 'connected_nodes.txt')}")
        self.log(f"  height    : {self.chain.height}")
        if self.backups:
            self.log(f"  backups   : {self.backups.dir} (every {backup.EVERY_SECONDS // 60} minutes)")
        self.log(f"  API       : http://{self.host}:{self.port}   dashboard: http://"
                 f"{'127.0.0.1' if self.host == '0.0.0.0' else self.host}:{self.port}/")
        dash = f"http://127.0.0.1:{self.port}/"
        if open_browser:
            import webbrowser
            threading.Timer(1.0, lambda: webbrowser.open(dash)).start()
        if block:
            try:
                self.httpd.serve_forever()
            except KeyboardInterrupt:
                self.log("node stopped")
            finally:
                self._write_peer_files()
        else:
            threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def _write_peer_files(self):
        try:
            self.tracker.write_files(self.peers, self.chain.network)
        except OSError:
            pass

    def _peer_file_loop(self):
        while not self._stop.wait(5):
            self._write_peer_files()

    def pool_stats(self):
        """The numbers from the CRIM pool running on this PC, if it is running."""
        try:
            return dict(http_json(f"http://127.0.0.1:{self.stats_port}/stats", timeout=3), running=True)
        except Exception:
            return {"running": False}

    def stop(self):
        self._stop.set()
        self._write_peer_files()
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()

    # ---------------------------------------------------------------- routes
    def _get(self, h):
        u = urlparse(h.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        parts = [p for p in u.path.split("/") if p]
        c = self.chain
        if not parts:
            self.community.view(h.client_address[0])
            return h._send(200, dashboard_html(), "text/html; charset=utf-8")
        route = parts[0]
        if route in ("favicon.svg", "favicon.ico"):
            return h._send(200, page_html(LOGO_FILE), "image/svg+xml")
        if route == "explorer":
            return h._send(200, page_html(EXPLORER_FILE), "text/html; charset=utf-8")
        if route == "logo.svg":
            return h._send(200, page_html(LOGO_FILE), "image/svg+xml")
        if route == "api":
            return self._api(h, parts[1:])
        if route == "address" and len(parts) == 2:
            if not crypto.is_valid_address(parts[1]):
                return h._send(400, {"error": "invalid address"})
            try:
                page = int(q.get("page", 0))
            except ValueError:
                page = 0
            with c.lock:
                return h._send(200, self.explorer.address(parts[1], page))
        if route == "xblock" and len(parts) == 2:
            with c.lock:
                b = self.explorer.block(parts[1])
            return h._send(200, b) if b else h._send(404, {"error": "block not found"})
        if route == "xtx" and len(parts) == 2:
            with c.lock:
                t = self.explorer.tx(parts[1].lower())
            return h._send(200, t) if t else h._send(404, {"error": "transaction not found"})
        if route == "search":
            with c.lock:
                r = self.explorer.search(q.get("q", ""))
            return h._send(200, r) if r else h._send(404, {"error": "nothing found"})
        if route == "richlist":
            with c.lock:
                return h._send(200, self.explorer.richlist(50))
        if route == "community":
            return h._send(200, self.community.stats())
        if route == "info":
            return h._send(200, self.info())
        if route == "pool":
            return h._send(200, self.pool_stats())
        if route == "block" and len(parts) == 2:
            with c.lock:
                key = parts[1]
                b = c.block_at(int(key)) if key.isdigit() else c.blocks.get(key)
            return h._send(200, b.to_dict()) if b else h._send(404, {"error": "not found"})
        if route == "blocks":
            start = max(0, int(q.get("from", 0)))
            count = max(1, min(500, int(q.get("count", 100))))
            with c.lock:
                out = [c.block_at(i).to_dict() for i in range(start, min(c.height + 1, start + count))]
            return h._send(200, {"blocks": out})
        if route == "recent":
            with c.lock:
                out = []
                for i in range(c.height, max(-1, c.height - min(100, int(q.get("count", 15)))), -1):
                    b = c.block_at(i)
                    out.append({"height": b.height, "hash": b.hash, "timestamp": b.timestamp,
                                "txs": len(b.txs), "miner": b.txs[0].to,
                                "algo": b.algo, "algo_name": params.ALGOS[b.algo].name,
                                "reward": b.txs[0].amount,
                                "reward_fmt": fmt(b.txs[0].amount),
                                "dev_fee": params.is_fee_payout_height(b.height)})
            return h._send(200, {"blocks": out})
        if route == "balance" and len(parts) == 2:
            addr = parts[1]
            if not crypto.is_valid_address(addr):
                return h._send(400, {"error": "invalid address"})
            with c.lock:
                bal = c.state.balance(addr)
                imm = c.state.immature_balance(addr)
                nonce = c.pending_nonce(addr)
                confirmed_nonce = c.state.nonces.get(addr, 0)
            return h._send(200, {"address": addr, "balance": bal, "balance_fmt": fmt(bal),
                                 "immature": imm, "immature_fmt": fmt(imm), "next_nonce": nonce,
                                 "confirmed_nonce": confirmed_nonce})
        if route == "tx" and len(parts) == 2:
            with c.lock:
                if parts[1] in c.mempool:
                    return h._send(200, {"status": "pending", "tx": c.mempool[parts[1]].to_dict()})
                try:                       # ?from=H only searches blocks from height H (faster)
                    since = int(parse_qs(urlparse(h.path).query).get("from", ["0"])[0])
                except ValueError:
                    since = 0
                t, b = c.find_tx(parts[1], since)
            if t:
                return h._send(200, {"status": "confirmed", "height": b.height, "tx": t.to_dict()})
            return h._send(404, {"error": "not found"})
        if route == "mempool":
            with c.lock:
                return h._send(200, {"txs": [t.to_dict() for t in c.mempool.values()]})
        if route == "peers":
            snap = self.tracker.snapshot(self.peers, show_ips=self._is_local(h))
            return h._send(200, dict(snap, peers=sorted(self.peers)))
        if route == "template":
            addr = q.get("address", "")
            if not crypto.is_valid_address(addr):
                return h._send(400, {"error": "template needs a valid ?address="})
            try:
                algo = int(q.get("algo", params.allowed_algos(c.net)[0]))
            except ValueError:
                algo = -1
            if not params.algo_allowed(c.net, algo, c.height + 1):
                return h._send(400, {"error": "algo must be " + " or ".join(
                    f"{a} ({params.ALGOS[a].name})" for a in params.allowed_algos(c.net))})
            return h._send(200, c.block_template(addr, algo).to_dict())
        return h._send(404, {"error": "unknown endpoint"})

    def _public_host(self, h):
        """The host miners and visitors use to reach this PC."""
        host = urlparse(self.public_url or "").hostname or ""
        if host and not netguard.Guard.is_local(host):
            return host
        asked = (h.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
        if asked and len(asked) <= 100 and all(ch.isalnum() or ch in ".-:" for ch in asked):
            return asked
        return "127.0.0.1"

    def _last_found_by_algo(self, pool):
        out = {}
        c = self.chain
        for b in (pool or {}).get("blocks", []) if pool and pool.get("running") else []:
            blk = c.blocks.get(b.get("hash"))
            if blk is not None and b.get("status") != "orphaned":
                out[blk.algo] = max(out.get(blk.algo, 0), int(b.get("found_at") or 0))
        return out

    def _api(self, h, parts):
        host = self._public_host(h)
        pub = urlparse(self.public_url or "")
        if pub.hostname == host:
            base = self.public_url.rstrip("/")
        else:
            asked = (h.headers.get("Host") or "").strip()
            ok = asked and len(asked) <= 100 and all(ch.isalnum() or ch in ".-:[]" for ch in asked)
            base = f"http://{asked if ok else host + ':' + str(self.port)}"
        if parts == ["stats"]:
            pool = self.pool_stats()
            return h._send(200, statsapi.summary(self.info(), pool, host, base + "/explorer", self._integrity()))
        if parts == ["v1", "pools"]:
            return h._send(200, statsapi.index(base, params.allowed_algos(self.chain.net)))
        if len(parts) == 3 and parts[:2] == ["v1", "pool"]:
            algo = statsapi.find_algo(parts[2])
            if algo is None or algo.id not in params.allowed_algos(self.chain.net):
                return h._send(404, {"error": "use /api/v1/pools for the list"})
            pool = self.pool_stats()
            node_algo = next(a for a in self.info()["algos"] if a["id"] == algo.id)
            with self.chain.lock:
                last = self._last_found_by_algo(pool).get(algo.id)
            return h._send(200, statsapi.pool_endpoint(algo, node_algo, pool, self.chain.height, host, last))
        return h._send(404, {"error": "use /api/stats or /api/v1/pools"})

    def _post(self, h, data):
        parts = [p for p in urlparse(h.path).path.split("/") if p]
        route = parts[0] if parts else ""
        if route == "submit":
            b = Block.from_dict(data)
            try:
                ok = self.submit_block(b)
            except ValidationError as e:
                if "orphan" in str(e):
                    for p in list(self.peers):
                        threading.Thread(target=self._safe_sync, args=(p,), daemon=True).start()
                raise
            return h._send(200, {"accepted": ok, "hash": b.hash, "height": self.chain.height})
        if route == "tx":
            txid = self.submit_tx(Transaction.from_dict(data))
            return h._send(200, {"txid": txid})
        if route == "peers":
            raw = str(data.get("url", "")).strip().rstrip("/")
            if self._is_local(h):                 # you, on this PC, may add any address (e.g. a LAN node)
                url = raw if raw.startswith(("http://", "https://")) and len(raw) <= 200 else ""
            else:                                 # others: public internet nodes only, checked first
                url = netguard.public_peer_url(raw)
            if not url:
                raise ValidationError("peer address must be a public http(s)://host:port")
            if url != (self.public_url or "").rstrip("/") and url not in self.peers:
                if len(self.peers) >= netguard.MAX_PEERS:
                    return h._send(503, {"error": "peer list is full"})
                if self._is_local(h):
                    self.peers.add(url)
                    self.log(f"[peer] added {url}")
                else:
                    threading.Thread(target=self._check_then_add_peer, args=(url,), daemon=True).start()
            return h._send(200, {"peers": sorted(self.peers)})
        return h._send(404, {"error": "unknown endpoint"})

    def _check_then_add_peer(self, url):
        """Only a real node of this same network (same genesis block) becomes a peer."""
        try:
            info = http_json(url + "/info", timeout=8)
            if info.get("genesis") != self.chain.genesis.hash:
                self.log(f"[peer] refused {url}: it is not a {params.COIN_NAME} {self.chain.network} node")
                return
        except Exception:
            return
        if len(self.peers) < netguard.MAX_PEERS and url not in self.peers:
            self.peers.add(url)
            self.log(f"[peer] added {url} (checked: same network)")

    @staticmethod
    def _is_local(h):
        return netguard.Guard.is_local(h.client_address[0])

    def _safe_sync(self, p):
        try:
            self.sync_with(p)
        except Exception:
            pass


DASHBOARD_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard.html")
EXPLORER_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "explorer.html")
LOGO_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logo.svg")


def page_html(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def dashboard_html():
    with open(DASHBOARD_FILE, "r", encoding="utf-8") as f:
        return f.read()


FAVICON = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="30" '
           'fill="#f5a524"/><text x="32" y="44" text-anchor="middle" font-size="34" font-weight="900" '
           'font-family="Arial" fill="#111">C</text></svg>')
