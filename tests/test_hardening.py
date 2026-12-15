import json
import os
import socket
import tempfile
import time
import unittest
from unittest import mock

from test_crimcoin import free_port, mine, quiet            # also sets the import path

from crimcoin import backup, core, params, pool as poolmod  # noqa: E402
from crimcoin.chain import Blockchain                       # noqa: E402
from crimcoin.node import Node                              # noqa: E402
from crimcoin.pool import Pool                              # noqa: E402
from crimcoin.wallet import Wallet                          # noqa: E402


class _B:
    def __init__(self, height, timestamp, target):
        self.height, self.timestamp, self.target, self.algo = height, timestamp, target, 1


def difficulty_after_faked_times(blocks=300):
    """Every second block is dated 14.5 minutes ahead. Returns difficulty as a fraction of the start."""
    net, start = params.MAINNET, params.MAINNET.pow_limit[1] >> 10
    anc = [_B(i, 1000 + 30 * i, start) for i in range(1, 70)]
    real = anc[-1].timestamp
    for i in range(blocks):
        target, real = core.next_target(anc, net, 1), real + 30
        stamp = real + 870 if i % 2 else max(core.median_time(anc) + 1, real)
        anc = (anc + [_B(anc[-1].height + 1, stamp, target)])[-244:]
    return start / core.next_target(anc, net, 1)


class Hardening(unittest.TestCase):
    def test_old_rule_was_exploitable(self):
        self.assertEqual(params.TIMEWARP_FIX_HEIGHT, 800)
        with mock.patch.object(params, "TIMEWARP_FIX_HEIGHT", None):
            self.assertLess(difficulty_after_faked_times(), 0.05)      # the old rule is exploitable

    def test_timewarp_fix_stops_faked_times_when_on(self):
        with mock.patch.object(params, "TIMEWARP_FIX_HEIGHT", 1):
            self.assertGreater(difficulty_after_faked_times(), 0.7)

    def test_split_raises_a_warning_and_restart_heals_it(self):
        a, b = Blockchain(tempfile.mkdtemp(), "regtest"), Blockchain(tempfile.mkdtemp(), "regtest")
        wa, wb = Wallet.create(), Wallet.create()
        for _ in range(11):
            mine(a, wa.address)
        for _ in range(20):
            mine(b, wb.address)
        for h in range(1, 21):
            a.add_block(b.block_at(h))
        self.assertNotEqual(a.tip.hash, b.tip.hash)
        self.assertEqual(a.fork_warning["blocks_replaced"], 11)
        self.assertEqual(Blockchain(a.data_dir, "regtest").tip.hash, b.tip.hash)

    def test_split_node_rejoins_the_seed_without_restart(self):
        a, b = Blockchain(tempfile.mkdtemp(), "regtest"), Blockchain(tempfile.mkdtemp(), "regtest")
        wa, wb = Wallet.create(), Wallet.create()
        for _ in range(11):
            mine(a, wa.address)
        for _ in range(20):
            mine(b, wb.address)
        for h in range(1, 21):
            a.add_block(b.block_at(h))
        self.assertTrue(a.follow(b.tip.hash))
        self.assertEqual((a.tip.hash, a.fork_warning), (b.tip.hash, None))
        self.assertFalse(a.follow(b.tip.hash))

    def test_kheavyhash_miners_get_fresh_work_often(self):
        node_port = free_port()
        node = Node(tempfile.mkdtemp(), "regtest", port=node_port, log=quiet)
        node.start(block=False)
        p = Pool(Wallet.create(), node_url=f"http://127.0.0.1:{node_port}", data_dir=tempfile.mkdtemp(),
                 net_name="regtest", log=quiet)
        try:
            p.refresh_job()
            first = {a: p.job[a] for a in p.algos}
            time.sleep(poolmod.KASPA_JOB_SECONDS + 0.2)
            p.refresh_job()
            self.assertGreater(p.job[1].block.timestamp, first[1].block.timestamp)
            self.assertIs(p.job[0], first[0])
        finally:
            node.stop()

    def test_fast_reload_gives_the_same_chain(self):
        a, w = Blockchain(tempfile.mkdtemp(), "regtest"), Wallet.create()
        for _ in range(30):
            mine(a, w.address)
        with mock.patch.dict(params.CHECKPOINTS, {"regtest": {20: a.main[20]}}):
            c = Blockchain(a.data_dir, "regtest")
        self.assertEqual((c.tip.hash, c.state.balances, c.state.supply),
                         (a.tip.hash, a.state.balances, a.state.supply))

    def test_auto_checkpoints_every_n_blocks(self):
        from crimcoin import chain as chainmod
        with mock.patch.object(params, "AUTO_CHECKPOINT_EVERY", 10):
            a, w = Blockchain(tempfile.mkdtemp(), "regtest"), Wallet.create()
            for _ in range(35):
                mine(a, w.address)
            self.assertEqual(a._read_auto(), {10: a.main[10], 20: a.main[20]})   # 30 not 10 deep yet
            c = Blockchain(a.data_dir, "regtest")                                  # fast restart
            self.assertEqual((c.trusted_up_to, c.tip.hash, c.state.balances), (20, a.tip.hash, a.state.balances))
            self.assertIsNone(c.verify_trusted())                                  # background re-check
            # a forged local checkpoint is caught: everything is checked again, same chain
            with open(a.auto_path, "w") as f:
                json.dump({"genesis": a.genesis.hash, "points": {"20": "00" * 32}}, f)
            d = Blockchain(a.data_dir, "regtest")
            self.assertEqual((d.trusted_up_to, d.tip.hash), (0, a.tip.hash))
            self.assertEqual(d._read_auto(), {10: a.main[10], 20: a.main[20]})    # noted again
            # a skipped block that fails its work is reported and the checkpoints are dropped
            e = Blockchain(a.data_dir, "regtest")
            real = chainmod.check_header
            def bad(b, *k, **kw):
                if b.height == 7:
                    raise chainmod.ValidationError("bad work")
                return real(b, *k, **kw)
            with mock.patch.object(chainmod, "check_header", bad):
                self.assertEqual(e.verify_trusted(), 7)
            self.assertFalse(os.path.exists(a.auto_path))

    def test_new_copy_uses_the_seed_node(self):
        n = Node(tempfile.mkdtemp(), "mainnet", log=quiet)
        self.assertEqual(n.peers, set(params.SEED_NODES["mainnet"]))
        n = Node(tempfile.mkdtemp(), "mainnet", peers=["http://example.org:1"], log=quiet)
        self.assertEqual(n.peers, {"http://example.org:1"})

    def test_node_does_not_count_itself(self):
        n = Node(tempfile.mkdtemp(), "mainnet", log=quiet)
        n.tracker.outbound_ok("http://me:1", {"node_id": n.tracker.node_id, "height": 1})
        self.assertEqual(n.tracker.connected(), [])

    def test_idle_stranger_is_disconnected(self):
        node_port = free_port()
        node = Node(tempfile.mkdtemp(), "regtest", port=node_port, log=quiet)
        node.start(block=False)
        ports = {a: free_port() for a in params.ALGOS}
        p = Pool(Wallet.create(), node_url=f"http://127.0.0.1:{node_port}", data_dir=tempfile.mkdtemp(),
                 net_name="regtest", host="127.0.0.1", ports=ports, port=ports[0], stats_port=free_port(),
                 log=quiet)
        try:
            with mock.patch.object(poolmod, "LOGIN_SECONDS", 1):
                p.start(block=False)
                s = socket.create_connection(("127.0.0.1", ports[0]), timeout=8)
                started = time.time()
                self.assertEqual(s.recv(100), b"")
                self.assertLess(time.time() - started, 5)
                s.close()
        finally:
            p.stop()
            node.stop()


if __name__ == "__main__":
    unittest.main()


class Backups(unittest.TestCase):
    def setUp(self):
        self.data, self.safe = tempfile.mkdtemp(), tempfile.mkdtemp()
        self.chain = Blockchain(self.data, "regtest")
        w = Wallet.create()
        for _ in range(30):
            mine(self.chain, w.address)
        self.assertTrue(backup.BlockBackup(self.chain, self.safe, quiet).save())
        with open(self.chain.path, encoding="utf-8") as f:
            self.lines = f.read().splitlines()

    def damage_then_restore(self, lines):
        with open(self.chain.path, "w", encoding="utf-8") as f:
            f.write("".join(x + "\n" for x in lines))
        c = Blockchain(self.data, "regtest")
        backup.BlockBackup(c, self.safe, quiet).restore()
        self.assertEqual((c.tip.hash, c.state.balances), (self.chain.tip.hash, self.chain.state.balances))
        self.assertEqual(Blockchain(self.data, "regtest").tip.hash, self.chain.tip.hash)   # file repaired

    def test_deleted_blocks_come_back(self):
        os.remove(self.chain.path)
        self.damage_then_restore([])

    def test_cut_short_and_edited_blocks_are_repaired(self):
        self.damage_then_restore(self.lines[:9])
        edited = json.loads(self.lines[4])
        edited["txs"][0]["to"] = Wallet.create().address
        self.damage_then_restore(self.lines[:4] + [json.dumps(edited)] + self.lines[5:])

    def test_a_short_chain_never_replaces_a_longer_backup(self):
        empty = Blockchain(tempfile.mkdtemp(), "regtest")
        mine(empty, Wallet.create().address)
        self.assertFalse(backup.BlockBackup(empty, self.safe, quiet).save())

    def test_audit_reports_a_healthy_chain_and_backup(self):
        b = backup.BlockBackup(self.chain, self.safe, quiet)
        b.save()
        a = b.audit()
        self.assertTrue(a["ok"])
        self.assertTrue(a["genesis_ok"] and a["official_checkpoints_ok"] and a["local_checkpoints_ok"])
        self.assertTrue(a["backup_ok"])
        self.assertEqual(a["backup_height"], self.chain.height)

    def test_audit_catches_a_forged_checkpoint_and_a_stale_backup(self):
        with mock.patch.object(params, "AUTO_CHECKPOINT_EVERY", 10):
            c = Blockchain(tempfile.mkdtemp(), "regtest")
            w = Wallet.create()
            for _ in range(30):
                mine(c, w.address)
            safe = tempfile.mkdtemp()
            b = backup.BlockBackup(c, safe, quiet)
            b.save()
            self.assertTrue(os.path.isfile(os.path.join(b.dir, "auto_checkpoints_latest.json")))  # checkpoints backed up
            self.assertEqual(json.load(open(os.path.join(b.dir, "auto_checkpoints_latest.json")))["points"],
                             {"10": c.main[10], "20": c.main[20]})
            self.assertTrue(b.audit()["ok"])
            with open(c.auto_path, "w") as f:
                json.dump({"genesis": c.genesis.hash, "points": {"10": "00" * 32}}, f)
            self.assertFalse(b.audit()["ok"])
            self.assertFalse(b.audit()["local_checkpoints_ok"])
            mine(c, w.address); mine(c, w.address)
            for _ in range(25):
                mine(c, w.address)
            self.assertFalse(b.audit()["backup_ok"])          # 27 blocks newer than the backup

    def test_pool_balances_are_copied(self):
        path = os.path.join(self.data, "pool_state.json")
        with open(path, "w") as f:
            f.write("{}")
        backup.save_pool_state(path, self.safe)
        self.assertTrue(os.path.isfile(os.path.join(self.safe, "pool", "pool_state_latest.json")))


class PublicZip(unittest.TestCase):
    def test_private_files_never_go_in(self):
        import make_public_zip as m
        for bad in ("settings.json", "wallets/a.json", "my_wallet.json", "data/mainnet/blocks.jsonl",
                    "pool_data/pool_state.json", "POOL_LOG.txt", "crimcoin/key.json"):
            self.assertFalse(m.is_program_file(bad), bad)
        for good in ("crim.py", "crimcoin/pool.py", "crimcoin/dashboard.html", "12_JOIN_NETWORK.bat"):
            self.assertTrue(m.is_program_file(good), good)
