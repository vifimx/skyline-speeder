import ipaddress
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import joint_config as cfg
import joint_worker as worker


class JointTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        ctx = patch.object(cfg, "STORE", Path(temp.name))
        ctx.start()
        self.addCleanup(ctx.stop)
        self.db = worker.database()
        self.addCleanup(self.db.close)
        self.now = time.time()
        self.config = dict(cfg.DEFAULT, exploration_pct=0)

    def sample(self, action, rate, ts=None, lanes=1, region="R", isp="I", usable=1):
        row = (
            self.now if ts is None else ts,
            "peer",
            region,
            isp,
            lanes,
            1,
            0,
            1,
            json.dumps(action),
            rate,
            1,
            100,
            0,
            100000,
            40000,
            0,
            usable,
            "v",
            rate,
            "v",
            "flow",
            0,
        )
        self.db.execute(
            "INSERT INTO samples VALUES(NULL," + ",".join("?" * len(row)) + ")", row
        )
        self.db.commit()

    def pick(self, lanes=1):
        return worker.choose(
            self.db, self.config, "v", ("peer", "R", "I", lanes, 1, 0, 1), self.now
        )

    def test_singleton_axes_preserve_distinct_gaps_at_equal_factors(self):
        self.config.update(
            data_factors=[4], retry_factors=[4], data_gaps_ms=[1], retry_gaps_ms=[7.5]
        )
        cfg.validate(self.config)
        self.assertEqual(self.pick(), (4, 4, 1, 7.5))
        self.assertEqual(self.pick(4), (4, 4, 1, 7.5))

    def test_separate_lanes_ignore_guarded_and_stale_data(self):
        self.sample([3, 3, 5, 5], 100, lanes=4)
        self.sample([5, 6, 3, 3], 70)
        self.sample([4, 6, 3, 3], 1)
        self.sample([4, 6, 3, 3], 9999, usable=0)
        self.sample([4, 6, 3, 3], 9999, ts=self.now - 10 * 86400)
        self.assertEqual(self.pick(), (5, 6, 3, 3))
        self.assertEqual(self.pick(4), (3, 3, 5, 5))

    def test_retention_paging_and_snapshot(self):
        self.sample([3, 3, 5, 5], 20, ts=self.now - 9 * 86400)
        for _ in range(112):
            self.sample([3, 3, 5, 5], 20)
        self.db.execute("INSERT INTO configs VALUES(?,?)", ("v", "{}"))
        worker.prune(self.db, dict(self.config, max_rows=100), self.now)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM samples").fetchone()[0], 100
        )
        one = cfg.history(search="R")
        two = cfg.history(one["next"], "I")
        self.assertEqual(len(one["rows"]), 20)
        self.assertGreater(one["rows"][-1]["id"], two["rows"][0]["id"])
        self.assertFalse(cfg.history(search="missing")["rows"])
        worker.prune(self.db, dict(self.config, retention_days=0), self.now + 1)
        self.assertFalse(cfg.history()["rows"])
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM configs").fetchone()[0], 0
        )

    def test_window_and_recovery_separate_anchors(self):
        ctx = ("peer", "R", "I", 1, 1, 0, 1)
        self.sample([5, 6, 5, 5], 150)
        self.assertEqual(
            worker.choose(self.db, self.config, "v", ctx, self.now, 8 * 1048576),
            (4, 4, 3, 3),
        )
        self.assertEqual(
            worker.choose(self.db, self.config, "v", ctx, self.now, 16 * 1048576, True),
            (4, 4, 3, 3),
        )
        self.config["retry_factors"] = [2]
        self.assertEqual(
            worker.choose(self.db, self.config, "v", ctx, self.now, 8 * 1048576, True),
            (4, 2, 3, 3),
        )

    def test_model_reuses_compatible_actions_after_retention_change(self):
        before = {"policy": {"mode": "joint", "learning": dict(cfg.DEFAULT)}}
        after = {
            "policy": {
                "mode": "joint",
                "learning": dict(cfg.DEFAULT, retention_days=3, data_factors=[2]),
            }
        }
        self.assertEqual(worker.model_key(before), worker.model_key(after))
        self.sample([5, 6, 3, 3], 100)
        self.config.update(data_factors=[2])
        self.assertEqual(self.pick()[0], 2)

    def test_retention_overrides(self):
        r = {"peer": "", "region": "R", "isp": "", "days": 14}
        self.config["keep_rules"] = [r, dict(r, isp="blocked", days=0)]
        self.sample([3, 3, 5, 5], 20, ts=self.now - 9 * 86400)
        self.sample([3, 3, 5, 5], 20, isp="blocked")
        self.sample([3, 3, 5, 5], 20, ts=self.now - 9 * 86400, region="other")
        worker.prune(self.db, self.config, self.now)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM samples").fetchone()[0], 1
        )
        self.assertEqual(worker.keep_days(self.config, ("peer", "R", "blocked")), 0)

    def test_network_labels_and_peer_privacy(self):
        geo = worker.Labels()
        self.config["routes"] = [
            dict(cidr="192.0.2.0/24", region="A", isp="X"),
            dict(cidr="192.0.2.0/25", region="B", isp="Y"),
        ]
        cfg.validate(self.config)
        geo.configure(self.config)
        a = ipaddress.ip_address("192.0.2.10")
        b = ipaddress.ip_address("192.0.2.30")
        self.assertEqual(geo.get(a, self.config)[1:], ("B", "Y"))
        self.assertNotEqual(geo.get(a, self.config)[0], geo.get(b, self.config)[0])
        self.assertEqual(
            cfg.resolve_peer(str(a))["address"], geo.get(a, self.config)[0]
        )
        self.assertEqual(cfg.resolve_peer("::ffff:" + str(a)), cfg.resolve_peer(str(a)))
        self.config["ip_scope"] = "prefix"
        self.assertEqual(geo.get(a, self.config)[0], geo.get(b, self.config)[0])
        self.config["ip_scope"] = "group"
        self.assertEqual(geo.get(a, self.config)[0], "")

    def test_negative_nan_and_invalid_candidates_rejected(self):
        for bad in ([-1], [3, 3], [float("nan")], [0.0001], []):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                cfg.validate(dict(self.config, retry_gaps_ms=bad))


if __name__ == "__main__":
    unittest.main()
