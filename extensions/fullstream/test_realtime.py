"""Check the wire layout consumed by existing pinned policy maps."""
import struct
import sys
import unittest
from unittest.mock import patch

if sys.platform == "win32":
    # The pure codec below doesn't acquire the Linux daemon's file lock.
    import types
    with patch.dict(sys.modules, {"fcntl": types.ModuleType("fcntl")}):
        import control
else:
    import control


class PolicyWire(unittest.TestCase):
    def packed(self, p):
        with patch.object(control, "command") as cli:
            control.put(p)
        args = list(cli.call_args.args)
        return bytes.fromhex(" ".join(args[args.index("value")+2:]))

    def decoded(self, wire):
        with patch.object(control, "bp", return_value=[{"value": list(wire)}]):
            return control.read_map()

    def test_extended_values_and_highest_schedule_coexist(self):
        p = dict(control.DEFAULT, mode="auto", factor=32, rt_data_gap_max_us=0,
                 rt_retry_gap_max_us=50000, rt_train_rtt_pct=40, rt_up_gain_pct=7,
                 rt_parallel_data_cap=0, rt_parallel_retry_cap=5, rt_retry_gap_min_us=2000,
                 rt_retry_minimum=3, probe=2,
                 schedules={"32": [[90, 2]]*31})
        raw = self.packed(p)
        self.assertEqual(len(raw), (19+2*32*32)*4)
        self.assertEqual(self.decoded(raw), p)

    def test_old_slot_defaults(self):
        raw = bytearray(self.packed(dict(control.DEFAULT, mode="auto", probe=1)))
        struct.pack_into("=64I", raw, 19*4, *([control.MAX, 0]*32))
        expected = dict(control.DEFAULT, mode="auto", probe=1)
        self.assertEqual(self.decoded(raw), expected)

    def test_invalid_limits(self):
        for field, bad in (("rt_parallel_data_cap", 33), ("rt_train_rtt_pct", 0),
                           ("rt_retry_gap_max_us", control.MAX), ("rt_data_gap_max_us", True)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                control.validate(dict(control.DEFAULT, **{field: bad}))
        with self.assertRaises(ValueError):
            control.validate(dict(control.DEFAULT, rt_data_gap_min_us=2001, rt_data_gap_max_us=2000))
        with self.assertRaises(ValueError):
            control.validate(dict(control.DEFAULT, mode="auto", probe=2, rt_retry_minimum=4, retrans_factor=2))


if __name__ == "__main__":
    unittest.main()
