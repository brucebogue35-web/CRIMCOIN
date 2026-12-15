import json
import os
import socket
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crimcoin import core, params, powalgos as P, scrypthash as S   # noqa: E402
import struct                                                # noqa: E402
from crimcoin.chain import Blockchain                       # noqa: E402
from crimcoin.node import Node, http_json                   # noqa: E402
from crimcoin.pool import Pool                              # noqa: E402
from crimcoin.wallet import Wallet                          # noqa: E402

quiet = lambda *a: None                                      # noqa: E731


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def mine(chain, addr):
    b = chain.block_template(addr)
    while b.pow > b.target:
        b.nonce += 1
        b.reset()
    chain.add_block(b)
    return b


def flip4(b):
    """Reverse each 4-byte word - what mining firmware does with stratum data."""
    return b"".join(b[i:i + 4][::-1] for i in range(0, len(b), 4))


class FakeAsic:
    """Speaks Stratum v1 and builds the header the way cgminer does, sharing no code with the pool.
    Used as an Antminer L (Scrypt) and as an IceRiver RX0 (SHA512/256d)."""

    def __init__(self, port, pow_fn=S.pow_value, diff1=0xFFFF << 224):
        self.pow_fn, self.diff1 = pow_fn, diff1
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.f = self.sock.makefile("r")
        self.diff, self.job, self.n, self.nonce = 1.0, None, 0, 0

    def call(self, method, params_):
        self.n += 1
        self.sock.sendall((json.dumps({"id": self.n, "method": method, "params": params_}) + "\n").encode())
        while True:
            m = self.read()
            if m.get("id") == self.n:
                return m

    def read(self):
        m = json.loads(self.f.readline())
        if m.get("method") == "mining.set_difficulty":
            self.diff = m["params"][0]
        if m.get("method") == "mining.notify":
            self.job = m["params"]
        return m

    def connect(self, login, password="x"):
        sub = self.call("mining.subscribe", ["cgminer/4.10"])["result"]
        self.en1, self.en2_size = sub[1], sub[2]
        self.login = login
        ok = self.call("mining.authorize", [login, password])["result"]
        while ok and self.job is None:
            self.read()
        return ok

    def solve(self):
        jid, prev, cb1, cb2, branches, ver, bits, ntime, _ = self.job
        en2 = "00" * self.en2_size
        root = S.sha256d(bytes.fromhex(cb1 + self.en1 + en2 + cb2))
        for br in branches:
            root = S.sha256d(root + bytes.fromhex(br))
        target = int(self.diff1 / self.diff)
        while True:
            self.nonce += 1
            words = (bytes.fromhex(ver + prev) + flip4(root)
                     + bytes.fromhex(ntime + bits + format(self.nonce, "08x")))
            if self.pow_fn(flip4(words)) <= target:
                return [self.login, jid, en2, ntime, format(self.nonce, "08x")]

    def close(self):
        self.sock.close()


class FakeKS:
    """An IceRiver KS miner: Kaspa stratum (as kaspa-stratum-bridge speaks it)."""

    def __init__(self, port):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.f = self.sock.makefile("r")
        self.n, self.job, self.diff, self.en, self.counter = 0, None, 1.0, "", 0

    def send(self, method, p):
        self.n += 1
        self.sock.sendall((json.dumps({"id": self.n, "method": method, "params": p}) + "\n").encode())
        return self.n

    def read(self):
        m = json.loads(self.f.readline())
        meth, pr = m.get("method"), m.get("params")
        assert m.get("jsonrpc") == "2.0"
        if meth == "mining.set_extranonce":
            self.en = pr[0]
        elif meth == "mining.set_difficulty":
            self.diff = pr[0]
        elif meth == "mining.notify":
            self.job = pr
        return m

    def call(self, method, p):
        i = self.send(method, p)
        while True:
            m = self.read()
            if m.get("id") == i and "method" not in m:
                return m

    def close(self):
        self.sock.close()

    def connect(self, login, password="x", agent="IceRiverMiner-v1.1"):
        self.iceriver = "IceRiver" in agent
        assert self.call("mining.subscribe", [agent, "EthereumStratum/1.0.0"])["result"][0] is True
        ok = self.call("mining.authorize", [login, password])["result"]
        while ok and (self.job is None or (not self.iceriver and not self.en)):
            self.read()
        self.login = login
        return ok

    def solve(self, short=False, job=None):
        job = job or self.job
        if isinstance(job[1], str):                 # IceRiver "big job": header hex + timestamp (LE) hex
            assert len(job[1]) == 80, job
            jid, pre, ts = job[0], bytes.fromhex(job[1][:64]), int.from_bytes(bytes.fromhex(job[1][64:]), "little")
        else:
            jid, words, ts = job
            pre = struct.pack("<4Q", *words)
        target = int(((1 << 224) - 1) / self.diff)
        while True:
            self.counter += 1
            if self.iceriver:                       # no extranonce: the miner picks the whole nonce
                nonce = (0x1CE << 48) | self.counter
            else:
                nonce = (int(self.en, 16) << (64 - 4 * len(self.en))) | self.counter
            if P.kheavyhash_value(pre, ts, nonce) <= target:
                low = format(nonce, "016x")[len(self.en):]
                return [self.login, jid, low if short and self.en else format(nonce, "016x")]


class FakeAL:
    """An IceRiver AL miner: Alephium stratum (as Alephium's own mining-pool speaks it)."""

    def __init__(self, port):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.f = self.sock.makefile("r")
        self.n, self.job, self.en, self.counter = 0, None, "", 0
        first = self.read()
        assert first["method"] == "mining.set_difficulty"      # sent as soon as we connect

    def read(self):
        m = json.loads(self.f.readline())
        if m.get("method") == "mining.set_extranonce":
            self.en = m["params"][0]
        elif m.get("method") == "mining.notify":
            self.job = m["params"][0]
        return m

    def call(self, method, p):
        self.n += 1
        self.sock.sendall((json.dumps({"id": self.n, "method": method, "params": p}) + "\n").encode())
        while True:
            m = self.read()
            if m.get("id") == self.n:
                return m

    def close(self):
        self.sock.close()

    def connect(self, login, password="x"):
        assert self.call("mining.subscribe", [])["result"] == "result"
        ok = self.call("mining.authorize", [login, password])["result"]
        while ok and (self.job is None or not self.en):
            self.read()
        self.login = login
        return ok

    def solve(self):
        j = self.job
        header, target = bytes.fromhex(j["headerBlob"]), int(j["targetBlob"], 16)
        while True:
            self.counter += 1
            nonce = bytes.fromhex(self.en) + self.counter.to_bytes(22, "big")
            if P.blake3_value(nonce, header) <= target:
                return {"jobId": j["jobId"], "fromGroup": j["fromGroup"], "toGroup": j["toGroup"],
                        "nonce": nonce.hex(), "worker": self.login}


class Consensus(unittest.TestCase):
    def test_scrypt_matches_litecoin_genesis(self):
        h = ((1).to_bytes(4, "little") + bytes(32)
             + bytes.fromhex("97ddfbbae6be97fd6cdf3e7ca13232a3afff2353e29badfab7f73011edd4ced9")[::-1]
             + (1317972665).to_bytes(4, "little") + (0x1E0FFFF0).to_bytes(4, "little")
             + (2084524493).to_bytes(4, "little"))
        self.assertEqual(S.header_id(h),
                         "12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2")
        self.assertLessEqual(S.pow_value(h), S.target_from_bits(0x1E0FFFF0))

    def test_hash_algorithms_match_official_test_data(self):
        # Kaspa (rusty-kaspa): cSHAKE256 states, matrix generation from [42;32]
        m = P.generate_matrix(bytes([42] * 32))
        self.assertEqual(m[0][:16], [4, 5, 4, 5, 4, 5, 4, 5, 4, 5, 4, 5, 4, 5, 4, 5])
        self.assertEqual(m[1][:8], [9, 11, 1, 11, 1, 11, 9, 11])
        # BLAKE3 official vectors (empty input and 1 byte)
        self.assertEqual(P.blake3(b"").hex(), "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
        self.assertEqual(P.blake3(bytes([0])).hex(), "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213")
        # Radiant's real genesis block (SHA512/256d)
        h = ((1).to_bytes(4, "little") + bytes(32)
             + bytes.fromhex("027c3f6ae3858a75e2c287a915b3d82a50c48ee7021b715eedae9497f8ba2c37")[::-1]
             + (1655692970).to_bytes(4, "little") + (0x1D00FFFF).to_bytes(4, "little")
             + (716669049).to_bytes(4, "little"))
        self.assertEqual(P.sha512_256(P.sha512_256(h))[::-1].hex(),
                         "0000000065d8ed5d8be28d6876b3ffb660ac2a6c0ca59e437e1f7a6f4e003fb4")

    def test_genesis_lock_and_asic_floor(self):
        g = core.make_genesis(params.MAINNET)
        self.assertEqual(g.hash, params.MAINNET_GENESIS_HASH)
        self.assertEqual(g.txs[0].to, params.DEVELOPER_ADDRESS)
        for a in params.ALGOS.values():
            v = core.Block.version_for(a.id)
            quick = [core.Block(i, "00" * 32, 1000 + i, S.compact(params.MAINNET.pow_limit[a.id]), [], version=v)
                     for i in range(1, 40)]
            t = core.next_target(quick, params.MAINNET, a.id)
            self.assertGreaterEqual((1 << 256) // (t + 1), 2 ** a.floor_bits)

    def test_difficulty_follows_block_speed(self):
        net = params.MAINNET
        start = S.compact(net.pow_limit[1] >> 10)
        ks = core.Block.version_for(1)
        fast = [core.Block(i, "00" * 32, 1000 + i, start, [], version=ks) for i in range(1, 62)]
        slow = [core.Block(i, "00" * 32, 1000 + 90 * i, start, [], version=ks) for i in range(1, 62)]
        self.assertLess(core.next_target(fast, net, 1), S.target_from_bits(start))
        self.assertGreater(core.next_target(slow, net, 1), S.target_from_bits(start))
        # each algorithm has its own difficulty: KS blocks don't change Scrypt's
        self.assertEqual(core.next_target(fast, net, 0), S.target_from_bits(S.compact(net.pow_limit[0])))
        # with two algorithms active, each aims for a block every 60 s (30 s overall)
        mixed = [core.Block(i, "00" * 32, 1000 + 30 * i, start, [], version=core.Block.version_for(i % 2))
                 for i in range(1, 62)]
        self.assertEqual(core.active_algos(mixed, 0), 2)

    def test_supply(self):
        total = sum((params.INITIAL_REWARD >> e) * params.HALVING_INTERVAL
                    for e in range(params.MAX_HALVINGS))
        self.assertLessEqual(total, params.MAX_SUPPLY)

    def test_chain_reload_fee_payout_and_bad_work(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            c = Blockchain(d, "regtest")
            w = Wallet.create()
            for _ in range(params.DEV_FEE_INTERVAL):
                mine(c, w.address)
            self.assertEqual(c.tip.txs[1].to, params.DEVELOPER_ADDRESS)
            self.assertEqual(c.tip.txs[1].amount, params.DEV_FEE)
            self.assertEqual(Blockchain(d, "regtest").tip.hash, c.tip.hash)
            b = c.block_template(w.address)
            while b.pow <= b.target:
                b.nonce += 1
                b.reset()
            with self.assertRaises(core.ValidationError):
                c.add_block(b)
            b = c.block_template(w.address)          # changing who is paid breaks the work
            b.txs[0].to = params.DEVELOPER_ADDRESS
            self.assertNotEqual(b.header(), c.block_template(w.address).header())


class CodeSeal(unittest.TestCase):
    def test_only_the_developer_signature_unlocks_changed_code(self):
        import shutil
        from crimcoin import release
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            copy = os.path.join(d, "CRIMCOIN")
            shutil.copytree(root, copy, ignore=shutil.ignore_patterns("__pycache__", "data*", "pool_data*"))
            for f in (release.CHECKSUMS, release.SIGNATURE):
                if os.path.exists(os.path.join(copy, f)):
                    os.remove(os.path.join(copy, f))
            self.assertFalse(release.seal_check(copy)[0])                     # never signed
            dev, other = Wallet.create(), Wallet.create()
            real = params.DEVELOPER_ADDRESS
            params.DEVELOPER_ADDRESS = dev.address
            try:
                with self.assertRaises(PermissionError):
                    release.sign(copy, other)                                 # nobody else can sign
                release.sign(copy, dev)
                self.assertTrue(release.seal_check(copy)[0])
                with open(os.path.join(copy, "POOL_LOG.txt"), "w") as f:      # logs are fine
                    f.write("log")
                self.assertTrue(release.seal_check(copy)[0])
                node_py = os.path.join(copy, "crimcoin", "node.py")
                with open(node_py, "a") as f:                                 # a changed program file
                    f.write("\n# changed\n")
                ok, why, lines = release.seal_check(copy)
                self.assertFalse(ok)
                self.assertIn("MODIFIED crimcoin/node.py", lines)
                release.sign(copy, dev)                                       # Bruce approves it
                self.assertTrue(release.seal_check(copy)[0])
                with open(os.path.join(copy, "crimcoin", "evil.py"), "w") as f:   # an added program file
                    f.write("x = 1\n")
                self.assertFalse(release.seal_check(copy)[0])
                os.remove(os.path.join(copy, "crimcoin", "evil.py"))
                sig = os.path.join(copy, release.SIGNATURE)                  # a forged signature
                with open(sig) as f:
                    data = json.load(f)
                data["public_key"] = other.public_key.hex()
                with open(sig, "w") as f:
                    json.dump(data, f)
                self.assertFalse(release.seal_check(copy)[0])
            finally:
                params.DEVELOPER_ADDRESS = real


class NetGuard(unittest.TestCase):
    def test_peer_addresses_and_limits(self):
        from crimcoin import netguard
        for bad in ("http://127.0.0.1:29420", "http://192.168.1.1", "http://10.0.0.5:80", "ftp://8.8.8.8",
                    "http://169.254.169.254/latest", "http://user:pw@8.8.8.8", "http://[::1]:80", "nonsense"):
            self.assertEqual(netguard.public_peer_url(bad), "", bad)
        self.assertEqual(netguard.public_peer_url("http://8.8.8.8:29420/"), "http://8.8.8.8:29420")
        g = netguard.Guard(log=quiet)
        self.assertTrue(all(g.allow("127.0.0.1", True) for _ in range(500)))  # this PC is never limited
        allowed = sum(g.allow("203.0.113.9", True) for _ in range(200))
        self.assertLess(allowed, 60)
        for _ in range(netguard.STRIKES_TO_BLOCK):
            g.strike("203.0.113.9", "bad block")
        self.assertTrue(g.blocked_now("203.0.113.9"))
        self.assertFalse(g.blocked_now("127.0.0.1"))

    def test_node_refuses_oversized_and_bad_requests(self):
        import urllib.error
        import urllib.request
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            port = free_port()
            n = Node(d, "regtest", "127.0.0.1", port, log=quiet)
            n.start(block=False)
            try:
                url = f"http://127.0.0.1:{port}"
                req = urllib.request.Request(url + "/tx", data=b"x", method="POST",
                                             headers={"Content-Length": str(50 * 1024 * 1024)})
                with self.assertRaises(urllib.error.HTTPError) as e:
                    urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=5)
                self.assertEqual(e.exception.code, 413)
                with self.assertRaises(RuntimeError):
                    http_json(url + "/submit", {"height": "nonsense"})
                self.assertEqual(http_json(url + "/info")["height"], 0)       # still fine
            finally:
                n.stop()


class AsicPool(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.nodes, self.pool, self.asic = [], None, None

    def tearDown(self):
        if self.asic:
            self.asic.close()
        if self.pool:
            self.pool.stop()
        for n in self.nodes:
            n.stop()
        self.tmp.cleanup()

    def node(self, name, stats_port, peers=()):
        port = free_port()
        n = Node(os.path.join(self.tmp.name, name), "regtest", "127.0.0.1", port, peers,
                 log=quiet, stats_port=stats_port)
        n.start(block=False)
        self.nodes.append(n)
        return n, f"http://127.0.0.1:{port}"

    def start_pool(self, url, stats, **kw):
        self.pool = Pool(Wallet.create(), node_url=url, data_dir=os.path.join(self.tmp.name, "pool"),
                         net_name="regtest", host="127.0.0.1", ports={a: 0 for a in params.ALGOS},
                         stats_port=stats, min_payout=10 * params.COIN, payout_interval=1, accounting_seconds=0.2,
                         max_submits_per_second=1000, public_host="118.82.186.227", log=quiet, **kw)
        self.pool.start(block=False)
        return self.pool.cfg["ports"]

    def mine_until(self, node, miner, n, deadline=60):
        end = time.time() + deadline
        start = node.chain.height
        while node.chain.height < start + n and time.time() < end:
            r = miner.call("mining.submit", miner.solve())
            self.assertTrue(r.get("result") or (r.get("error") or [0])[0] == 21, r)
        self.assertGreaterEqual(node.chain.height, start + n)

    def test_every_asic_family_mines_gets_paid_and_peer_syncs(self):
        stats = free_port()
        node, url = self.node("a", stats)
        ports = self.start_pool(url, stats)
        self.assertEqual(self.pool.stratum_url(1), f"stratum+tcp://118.82.186.227:{ports[1]}")
        owners = [Wallet.create() for _ in range(4)]
        self.miners = [FakeAsic(ports[0]), FakeKS(ports[1]), FakeAL(ports[2]),
                       FakeAsic(ports[3], P.sha512_256d_value, 0xFFFF << 208)]
        for m, w in zip(self.miners, owners):
            self.assertTrue(m.connect(w.address + ".rig1"))
        for m in self.miners:
            self.mine_until(node, m, 4)
        self.assertEqual({b.algo for b in node.chain.blocks.values() if b.height}, {0, 1, 2, 3})
        # a KS miner that isn't IceRiver firmware gets the normal job format and an extranonce
        ks2 = FakeKS(ports[1])
        self.assertTrue(ks2.connect(owners[1].address + ".rig2", agent="lolMiner/1.88"))
        self.assertIsInstance(ks2.job[1], list)
        r = ks2.call("mining.submit", ks2.solve(short=True))                          # short Kaspa nonce
        self.assertTrue(r.get("result") or r["error"][0] == 21, r)
        ks2.close()

        deadline = time.time() + 40
        while time.time() < deadline and not all(node.chain.state.balance(w.address) for w in owners):
            mine(node.chain, params.DEVELOPER_ADDRESS)        # confirm blocks and payments
            time.sleep(0.3)
        for w in owners:
            self.assertGreater(node.chain.state.balance(w.address), 0)
        st = http_json(url + "/pool")
        self.assertTrue(st["running"])
        self.assertEqual(len(st["algos"]), 4)
        info = http_json(url + "/info")
        self.assertEqual([a["name"] for a in info["algos"]], ["Scrypt", "kHeavyHash", "Blake3", "SHA512/256d"])

        other, _ = self.node("b", free_port(), [url])
        other.sync_with(url)
        self.assertEqual(other.chain.tip.hash, node.chain.tip.hash)
        for m in self.miners:
            m.sock.close()

    def test_old_loan_password_keeps_all_earnings(self):
        stats = free_port()
        node, url = self.node("a", stats)
        ports = self.start_pool(url, stats)
        lender, borrower = Wallet.create(), Wallet.create()
        self.asic = FakeKS(ports[1])
        self.assertTrue(self.asic.connect(lender.address + ".rig1", "x,loanto=" + borrower.address))
        self.mine_until(node, self.asic, 3)
        w = self.pool.ledger.window_weights(1 << 40)
        self.assertGreater(w[lender.address], 0)
        self.assertNotIn(borrower.address, w)
        self.assertNotIn("loans", http_json(url + "/pool"))
        ks = http_json(url + "/api/v1/pool/crim-kheavyhash")              # tracker-site format
        self.assertGreaterEqual(ks["pool"]["miners"], 1)
        self.assertGreater(ks["pool"]["hashrate"], 0)
        self.assertEqual((ks["pool"]["fee_percent"], ks["pool"]["payout_scheme"]), (1.0, "PPLNS"))
        self.assertIn("last_block_at", ks["pool"])
        self.assertEqual(http_json(url + "/api/v1/pool/crim-scrypt")["pool"]["miners"], 0)
        self.assertTrue(http_json(url + "/api/stats")["pool"]["online"])

    def test_iceriver_big_job_and_wrong_job_id(self):
        stats = free_port()
        node, url = self.node("a", stats)
        ports = self.start_pool(url, stats)
        ks = self.asic = FakeKS(ports[1])
        self.assertTrue(ks.connect(Wallet.create().address + ".ks0"))
        self.assertIsInstance(ks.job[1], str)                  # big job format
        self.assertEqual(ks.en, "")                            # no extranonce for IceRiver
        old = ks.job
        self.pool.refresh_job(force=True)                       # a newer job arrives (same block)
        while ks.job[0] == old[0]:
            ks.read()
        share = ks.solve(job=ks.job)
        share[1] = old[0]                                       # firmware labels it with the old job id
        r = ks.call("mining.submit", share)
        self.assertTrue(r.get("result"), r)
        # the same share again is a harmless duplicate: rejected, but never counted toward a drop
        for _ in range(60):
            r = ks.call("mining.submit", share)
            self.assertIn(r["error"][0], (21, 22))      # stale or duplicate: both harmless
        sess = next(iter(self.pool.sessions.values()))
        self.assertTrue(sess.alive)
        self.assertEqual(sess.invalid_streak, 0)
        # after settling in, IceRiver's difficulty holds steady: small swings don't change it
        self.assertTrue(sess.steady)
        import time as _t
        sess.retargets, d0 = 5, sess.diff
        sess.last_retarget, sess.shares_since_retarget = _t.time() - 30, 50      # 50 shares in 30 s
        self.pool._retarget(sess, _t.time())
        self.assertEqual(sess.diff, d0)                                          # too soon to change
        sess.last_retarget, sess.shares_since_retarget = _t.time() - 700, 80     # ~1.3x the target rate
        self.pool._retarget(sess, _t.time())
        self.assertEqual(sess.diff, d0)                                          # not 2x off: unchanged
        # a difficulty change alone sends set_difficulty but not the same job again
        before = ks.job
        self.pool._send_job(sess, clean=False)
        self.assertEqual(ks.job, before)

    def test_solo_block_goes_to_the_finder_only(self):
        stats = free_port()
        node, url = self.node("a", stats)
        ports = self.start_pool(url, stats)
        pooled, solo = Wallet.create(), Wallet.create()
        self.pool.ledger.add_share(pooled.address, 1 << 32, 1 << 32)      # a pool miner with work already in
        self.asic = FakeKS(ports[1])
        self.assertTrue(self.asic.connect(solo.address + ".rig1", "solo"))
        self.mine_until(node, self.asic, 2)
        self.assertNotIn(solo.address, self.pool.ledger.window_weights(1 << 40))   # not in the shared window
        for b in self.pool.ledger.blocks:
            self.assertTrue(b["solo"])
            self.assertEqual(b["miners_paid"], 1)
        for rec in self.pool.ledger.pending:
            self.assertEqual(list(rec["credits"]), [solo.address])
            self.assertEqual(rec["credits"][solo.address], rec["reward"] - rec["reward"] // 100)
        st = http_json(url + "/pool")
        self.assertTrue(st["pool"]["solo_supported"])
        self.assertEqual([(m["address"], m["solo"]) for m in st["miner_list"]], [(solo.address, True)])

    def test_share_tallies_survive_disconnect_and_show_in_stats(self):
        stats = free_port()
        node, url = self.node("a", stats)
        ports = self.start_pool(url, stats)
        w = Wallet.create()
        ks = FakeKS(ports[1])
        self.assertTrue(ks.connect(w.address + ".rigA"))
        self.mine_until(node, ks, 3)
        # a share for a job that does not exist is counted as stale on that worker
        stale_before = http_json(url + "/pool")["shares"]["stale"]    # mining itself can leave a few stale shares
        bad = ks.call("mining.submit", [ks.login, "no-such-job", "0" * 16])
        self.assertEqual(bad["error"][0], 21)
        st = http_json(url + "/pool")
        wl = [x for x in st["worker_list"] if x["worker"] == "rigA"]
        self.assertEqual(len(wl), 1)
        self.assertGreaterEqual(wl[0]["accepted"], 3)
        self.assertEqual(st["shares"]["stale"], stale_before + 1)
        self.assertEqual(wl[0]["stale"], st["shares"]["stale"])
        self.assertGreater(wl[0]["reject_percent"], 0)
        self.assertEqual(st["shares"]["accepted"], wl[0]["accepted"])
        self.assertIsInstance(st["history"], list)
        miner = [m for m in st["miner_list"] if m["address"] == w.address][0]
        self.assertEqual((miner["accepted"], miner["stale"]), (wl[0]["accepted"], wl[0]["stale"]))
        accepted, stale = wl[0]["accepted"], wl[0]["stale"]
        # after the rig disconnects its tally stays in the pool totals
        ks.close()
        deadline = time.time() + 10
        while time.time() < deadline and self.pool.sessions:
            time.sleep(0.1)
        tallies = self.pool._worker_tallies()
        self.assertEqual(tallies[(1, w.address + ".rigA")][0], accepted)
        self.assertEqual(tallies[(1, w.address + ".rigA")][2], stale)

    def test_pool_history_samples_hashrate(self):
        stats = free_port()
        node, url = self.node("a", stats)
        self.start_pool(url, stats)
        self.pool.history.extend([(1000, 5.0, 10, 0), (1030, 6.0, 20, 1), (1060, 7.0, 30, 1)])
        h = self.pool.history_report()
        self.assertEqual([p["reject_percent"] for p in h], [0.0, round(100 * 1 / 11, 2), 0.0])
        self.assertEqual(h[-1]["hashrate"], 7.0)

    def test_bad_login_and_bad_share(self):
        stats = free_port()
        _, url = self.node("a", stats)
        ports = self.start_pool(url, stats, start_diff=1000)
        self.asic = FakeAsic(ports[0])
        self.assertFalse(self.asic.connect("not-an-address"))
        self.assertEqual(self.asic.call("mining.submit", ["x", "y", "0" * 8, "0" * 8, "0" * 8])["error"][0], 24)


if __name__ == "__main__":
    unittest.main()
