import ipaddress
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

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

    def test_selected_prefixes_and_offline_preview_agree(self):
        cat = {**CAT, "countries": ["US", "JP"], "sources": {routes.COUNTRY_SOURCE: "a"*40}}
        cfg = {"enabled": True, "prefixes": [{"cidr": "192.0.2.240/28", "region": "US", "isp": ""}],
               "rules": [rule(region="US", data_factor=2)]}
        with tempfile.TemporaryDirectory() as directory, patch.object(routes, "CATALOG", Path(directory)/"catalog.gz"):
            db = sqlite3.connect(Path(directory)/("countries-" + "a"*40 + ".sqlite"))
            db.execute("CREATE TABLE prefixes (af, addr, plen, code, PRIMARY KEY(af,addr,plen)) WITHOUT ROWID")
            for cidr, country in [("192.0.0.0/16","US"), ("192.0.2.0/24","US"), ("192.0.2.128/25","JP"),
                                  ("2001:db8::/32","US"), ("2001:db8:1::/48","JP"), ("2001:db9::/32","JP")]:
                net = ipaddress.ip_network(cidr)
                db.execute("INSERT INTO prefixes VALUES(?,?,?,?)",
                           (net.version, net.network_address.packed, net.prefixlen, country))
            db.commit()
            db.close()
            active = list(routes.active_prefixes(cfg,cat,"region"))
            self.assertEqual(len(active), 5)
            for address, expected in [("192.0.1.8","US"), ("192.0.2.5","示例地区"), ("192.0.2.239","JP"),
                                      ("192.0.2.241","US"), ("2001:db8::4","US"), ("2001:db8:1::9","JP"),
                                      ("2001:db9::1","JP")]:
                actual = routes.lookup_peer(address,cfg,cat)["region"]
                self.assertEqual(actual,expected)
                ip = ipaddress.ip_address(address)
                match = [name for af,addr,plen,name in active if af == ip.version and
                         ip in ipaddress.ip_network((ipaddress.ip_address(addr),plen))]
                self.assertEqual(match[-1] if match else "", expected if expected == "US" else "")

    def test_legacy_preview_does_not_enable_realtime(self):
        req = {"op":"route-preview", "config":self.cfg, "minute":25, "mode":"auto", "probe":0}
        with patch.object(routes, "catalog", return_value=CAT):
            self.assertFalse(routes.handle(req,None)[1]["applicable"])
            self.assertTrue(routes.handle(dict(req,probe=2),None)[1]["applicable"])
            self.assertTrue(routes.handle(dict(req,mode="fixed"),None)[1]["applicable"])
            self.assertFalse(routes.handle(dict(req,mode="fixed",config=dict(self.cfg,enabled=False)),None)[1]["applicable"])

    def test_over_capacity_preserves_both_banks_and_saved_file(self):
        tiny = {"route_prefixes": ("lpm_trie",24,4,2,1)}
        with patch.dict(routes.MAPS,tiny), patch.object(routes,"live",return_value=(0,14,0,99)), \
                patch.object(routes,"Map",side_effect=AssertionError("unexpected kernel write")):
            with self.assertRaisesRegex(ValueError,"容量"):
                routes.install(self.cfg,CAT,lambda *_:self.fail("unexpected config write"))

    def test_bank_abi_and_explicit_zero(self):
        self.assertEqual(routes.seed(rule(data_factor=1, data_gap=0)), (1, 0, 1, 0))
        self.assertEqual(routes.MAPS["route_scopes"][2], 4 * (5 + 16 * 7))

if __name__ == "__main__":
    unittest.main()
