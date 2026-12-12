import unittest

import routes

CAT = {"regions": {"示例地区": ["192.0.2.0/24"]}, "isps": {"示例运营商": ["192.0.2.128/25"]}, "sources": {}}


def rule(region="", isp="", start=None, end=None, days=127, **values):
    return {"region": region, "isp": isp, "start": start, "end": end, "days": days,
            **dict.fromkeys(routes.FIELDS), **values}


class RouteRules(unittest.TestCase):
    def setUp(self):
        self.cfg = {"enabled": True, "prefixes": [], "rules": [
            rule(data_factor=1, retry_gap=0),
            rule(region="示例地区", data_factor=2),
            rule(isp="示例运营商", data_factor=3),
            rule(region="示例地区", isp="示例运营商", retry_factor=4),
            rule(isp="示例运营商", start=1200, end=120, days=64, data_gap=5000),
            rule(isp="示例运营商", start=30, end=60, days=1, data_gap=9000)]}

    def test_precedence_per_field_and_nested_midnight(self):
        for minute, gap in [(29, 5000), (30, 9000), (59, 9000), (60, 5000), (119, 5000), (120, None)]:
            data = routes.resolve(self.cfg, CAT, "示例地区", "示例运营商", minute)["fields"]
            self.assertEqual(data.get("data_gap"), gap)
            self.assertEqual((data["data_factor"], data["retry_factor"], data["retry_gap"]), (3, 4, 0))
        self.assertEqual(routes.resolve(self.cfg, CAT, "", "", 42)["fields"], {"data_factor": 1, "retry_gap": 0})
        self.assertEqual(routes.resolve(self.cfg, CAT, "示例地区", "", 42)["fields"]["data_factor"], 2)

    def test_mode_only_start_does_not_override_fixed(self):
        self.cfg["rules"].append(dict(rule(data_factor=2), use="auto"))
        self.cfg["rules"].append(dict(rule(retry_factor=4), use="fixed"))
        a=routes.resolve(self.cfg, CAT, "", "", 0, "auto")["fields"]
        b=routes.resolve(self.cfg, CAT, "", "", 0, "fixed")["fields"]
        self.assertEqual(a, {"data_factor": 2, "retry_gap": 0})
        self.assertEqual(b, {"data_factor": 1, "retry_gap": 0, "retry_factor": 4})

    def test_order_and_duplicates(self):
        a = routes.resolve(self.cfg, CAT, "", "示例运营商", 45)
        self.cfg["rules"].reverse()
        self.assertEqual(a, routes.resolve(self.cfg, CAT, "", "示例运营商", 45))
        self.cfg["rules"].append(rule(isp="示例运营商", start=45, end=75, days=1, retry_gap=99))
        with self.assertRaisesRegex(ValueError, "交叉"):
            routes.validate(self.cfg, CAT)

    def test_longest_prefix_and_dual_stack(self):
        self.cfg["prefixes"] = [{"cidr": "192.0.2.192/26", "region": "内层", "isp": ""}]
        self.assertEqual(routes.lookup_peer("::ffff:192.0.2.200", self.cfg, CAT),
                         {"region": "内层", "isp": "示例运营商"})
        self.assertEqual(routes.lookup_peer("2001:db8::1", self.cfg, CAT), {"region": "", "isp": ""})

    def test_automatic_defaults_skip_fixed_sockets(self):
        cfg = {"enabled": True, "rules": [dict(rule(data_factor=2), use="auto")]}
        word = routes.mode_mask(cfg)
        self.assertFalse(routes.applies(word, "fixed"))
        self.assertTrue(routes.applies(word, "auto"))
        self.assertTrue(routes.applies(1, "fixed"))
        self.assertFalse(routes.applies(routes.mode_mask({"enabled": True, "rules": []}), "auto"))

    def test_bank_abi_and_explicit_zero(self):
        self.assertEqual(routes.seed(rule(data_factor=1, data_gap=0)), (1, 0, 1, 0))
        self.assertEqual(routes.MAPS["route_scopes"][2], 4 * (5 + 16 * 7))

if __name__ == "__main__":
    unittest.main()
