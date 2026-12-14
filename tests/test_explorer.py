import os
import sys
import tempfile
import unittest
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crimcoin import params                                  # noqa: E402
from crimcoin.chain import Blockchain                       # noqa: E402
from crimcoin.core import Transaction                       # noqa: E402
from crimcoin.explorer import Explorer                      # noqa: E402
from crimcoin.node import Node, http_json                   # noqa: E402
from crimcoin.wallet import Wallet                          # noqa: E402
from test_crimcoin import free_port, mine, quiet             # noqa: E402


def pay(chain, wallet, to, amount, fee=params.MIN_FEE):
    t = Transaction(wallet.public_key.hex(), to, amount, fee, chain.pending_nonce(wallet.address))
    t.sign(wallet.private_key, chain.network)
    chain.add_tx(t)
    return t.txid


class ExplorerIndex(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)

    def tearDown(self):
        self.tmp.cleanup()

    def chain(self, name):
        return Blockchain(os.path.join(self.tmp.name, name), "regtest")

    def test_address_history_tx_and_search(self):
        c = self.chain("a")
        ex = Explorer(c)
        a, b = Wallet.create(), Wallet.create()
        for _ in range(params.COINBASE_MATURITY + 2):
            mine(c, a.address)
        txid = pay(c, a, b.address, 5 * params.COIN)
        blk = mine(c, a.address)
        with c.lock:
            hb = ex.address(b.address)
            self.assertEqual(hb["tx_count"], 1)
            self.assertEqual(hb["balance"], 5 * params.COIN)
            self.assertEqual(hb["txs"][0]["direction"], "in")
            ha = ex.address(a.address)
            self.assertEqual(ha["txs"][0]["txid"], blk.txs[0].txid)      # newest first: the last reward
            sent = next(t for t in ha["txs"] if t["txid"] == txid)
            self.assertEqual(sent["direction"], "out")
            self.assertEqual(sent["change"], -(5 * params.COIN + params.MIN_FEE))
            t = ex.tx(txid)
            self.assertEqual((t["status"], t["height"], t["to"]), ("confirmed", blk.height, b.address))
            self.assertEqual(ex.search(str(blk.height)), {"type": "block", "id": str(blk.height)})
            self.assertEqual(ex.search(blk.hash), {"type": "block", "id": blk.hash})
            self.assertEqual(ex.search(txid.upper()), {"type": "tx", "id": txid})
            self.assertEqual(ex.search(b.address), {"type": "address", "id": b.address})
            self.assertIsNone(ex.search("hello"))
            self.assertIsNone(ex.search("9" * 9))
            d = ex.block(blk.height)
            self.assertEqual((d["hash"], len(d["txs"]), d["next_hash"]), (blk.hash, 2, None))
            self.assertEqual(ex.block(blk.height - 1)["next_hash"], blk.hash)
            rich = ex.richlist()
            self.assertEqual(rich["top"][0]["address"], a.address)

    def test_index_follows_a_reorganisation(self):
        c, other = self.chain("a"), self.chain("b")
        x, y = Wallet.create(), Wallet.create()
        base = [mine(c, x.address) for _ in range(3)]
        for blk in base:
            other.add_block(blk)
        ex = Explorer(c)
        mine(c, x.address)                                    # c: 4 blocks, last one pays x
        with c.lock:
            self.assertEqual(ex.address(x.address)["tx_count"], 4)
        side = [mine(other, y.address) for _ in range(3)]       # other: a longer branch paying y
        for blk in side:
            c.add_block(blk)
        self.assertEqual(c.tip.hash, side[-1].hash)
        with c.lock:
            self.assertEqual(ex.address(x.address)["tx_count"], 3)   # the replaced block is gone
            self.assertEqual(ex.address(y.address)["tx_count"], 3)
            self.assertEqual(len(ex.hashes), c.height + 1)


class KHeavyHashOnly(unittest.TestCase):
    def test_mainnet_accepts_only_kheavyhash_after_genesis(self):
        from crimcoin import core
        net = params.MAINNET
        self.assertEqual(params.allowed_algos(net), [1])
        self.assertEqual(params.allowed_algos(params.REGTEST), [0, 1, 2, 3])
        g = core.make_genesis(net)
        for algo in (0, 2, 3):
            b = core.Block(1, g.hash, g.timestamp + 30, core.compact(net.pow_limit[algo]), [],
                           version=core.Block.version_for(algo))
            with self.assertRaisesRegex(core.ValidationError, "not accepted"):
                core.check_header(b, [g], net, now=g.timestamp + 60, check_pow=False)
        ks = core.Block(1, g.hash, g.timestamp + 30, core.compact(core.next_target([g], net, 1)), [],
                        version=core.Block.version_for(1))
        core.check_header(ks, [g], net, now=g.timestamp + 60, check_pow=False)   # no error

    def test_real_mainnet_blocks_are_all_kheavyhash(self):
        """Bruce's chain on 14 Dec 2026 (if a copy is beside the tests) still loads under the rule."""
        path = os.environ.get("CRIM_REAL_CHAIN")
        if not path:
            self.skipTest("set CRIM_REAL_CHAIN to a mainnet data folder to run")
        c = Blockchain(path, "mainnet")
        self.assertGreater(c.height, 1000)
        self.assertTrue(all(c.block_at(h).algo == 1 for h in range(1, c.height + 1)))


class PublicPages(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.port = free_port()
        self.node = Node(os.path.join(self.tmp.name, "n"), "regtest", "127.0.0.1", self.port,
                         (), public_url="http://118.82.186.227:29420", log=quiet, stats_port=free_port())
        self.node.start(block=False)
        self.url = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.node.stop()
        self.tmp.cleanup()

    def raw(self, path):
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(self.url + path, timeout=10) as r:
            return r.headers.get("Content-Type"), r.read().decode()

    def test_explorer_logo_and_stats_api(self):
        w = Wallet.create()
        for _ in range(3):
            mine(self.node.chain, w.address)
        ctype, page = self.raw("/explorer")
        self.assertIn("text/html", ctype)
        self.assertIn("CRIM COIN explorer", page)
        ctype, svg = self.raw("/logo.svg")
        self.assertIn("image/svg+xml", ctype)
        self.assertIn("<svg", svg)
        self.assertIn('/logo.svg', self.raw("/")[1])

        s = http_json(self.url + "/api/stats")
        self.assertEqual((s["ticker"], s["height"]), ("CRIM", 3))
        self.assertFalse(s["pool"]["online"])                  # no pool running in this test
        self.assertEqual([a["stratum"] for a in s["algorithms"]],
                         [f"stratum+tcp://118.82.186.227:{a.port}" for a in params.ALGOS.values()])
        idx = http_json(self.url + "/api/v1/pools")
        self.assertEqual(len(idx["pools"]), 4)
        for p in idx["pools"]:
            self.assertTrue(p["url"].startswith("http://118.82.186.227:29420/api/v1/pool/crim-"))
            path = p["url"].split(":29420", 1)[1]
            d = http_json(self.url + path)
            self.assertEqual((d["spec"], d["coin"], d["network"]["height"]), ("miningboard-pool-v1", "CRIM", 3))
            self.assertIsInstance(d["pool"]["hashrate"], float)
            self.assertIsInstance(d["pool"]["miners"], int)
        self.assertEqual(http_json(self.url + "/api/v1/pool/crim-kheavyhash")["algorithm"], "kHeavyHash")

        d = http_json(self.url + "/address/" + w.address)
        self.assertEqual(d["tx_count"], 3)
        self.assertEqual(http_json(self.url + "/search?q=2")["type"], "block")
        self.assertEqual(http_json(self.url + "/xblock/2")["height"], 2)
        with self.assertRaises(RuntimeError):
            http_json(self.url + "/address/notanaddress")
        with self.assertRaises(RuntimeError):
            http_json(self.url + "/search?q=nothing")


if __name__ == "__main__":
    unittest.main()
