#!/usr/bin/python3
"""Read or atomically replace the live full-stream policy and its boot settings."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time
import tomllib

import fq_limit
import routes

PIN = "/sys/fs/bpf/sky_multi_v2"
DIR = Path("/etc/skyline-speeder")
CONFIG = DIR / "fullstream.json"
FQ_CONFIG = DIR / "fq-flow-limit"
JOURNAL = DIR / ".fullstream-pending.json"
KEY = ["key", "hex", "00", "00", "00", "00"]
NAMES = "mode factor gap2_us gap3_us gap4_us low_bp two_bp three_bp four_bp sample_ms sparse_ms min_segments down_windows rtt_percent slack_us backoff_ms".split()
DEFAULT = dict(zip(NAMES, ["original", 3, None, None, None, 100, 200, 800, 1600, 1000, 4000, 16, 3, 150, 20000, 10000]))
LIMIT = 32
EXTRA = ["minimum", "retrans_factor", "probe"]
DEFAULT.update(minimum=1, retrans_factor=0, probe=0, schedules={})
RT_MAGIC = 0x52545031
RT_DEFAULT = dict(rt_data_gap_max_us=None, rt_retry_gap_max_us=None, rt_train_rtt_pct=25,
                  rt_up_gain_pct=5, rt_parallel_data_cap=1, rt_parallel_retry_cap=2,
                  rt_data_gap_min_us=0, rt_retry_gap_min_us=0, rt_retry_minimum=1)
DEFAULT.update(RT_DEFAULT)
WORDS = len(NAMES) + len(EXTRA) + 2 * LIMIT * LIMIT
CHANNEL_FILE = DIR / "fq-channels"
MODES = ["original", "fixed", "auto"]
MAX = 0xffffffff


def command(*args):
    p = subprocess.run(list(map(str, args)), capture_output=True, text=True, timeout=12)
    if p.returncode:
        raise RuntimeError(p.stderr.strip()[:250] or "Command failed")
    return p.stdout


def bp(*args):
    return json.loads(command("bpftool", "-j", *args))


def atomic(path, value):
    if value is None:
        path.unlink(missing_ok=True)
    else:
        with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as out:
            try:
                out.write(value)
                out.flush()
                os.fsync(out.fileno())
                os.replace(out.name, path)
            finally:
                Path(out.name).unlink(missing_ok=True)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def contents(p):
    return p.read_text() if p.exists() else None


def validate(p):
    if not isinstance(p, dict) or set(p) != set(DEFAULT) or p["mode"] not in MODES:
        raise ValueError("Invalid policy fields or mode")
    for k in NAMES[1:]:
        v = p[k]
        gap = k.startswith("gap")
        if gap and v is None:
            continue
        maximum = MAX // 3 if gap else (10000 if k.endswith("_bp") else MAX)
        if type(v) is not int or not 0 <= v <= maximum:
            raise ValueError("Invalid value: " + k)
    if not 1 <= p["factor"] <= LIMIT:
        raise ValueError("Factor must be within the advertised range")
    if not p["low_bp"] <= p["two_bp"] < p["three_bp"] < p["four_bp"]:
        raise ValueError("Retransmission thresholds must be ordered")
    if not 0 < p["sample_ms"] <= p["sparse_ms"] or min(p[k] for k in ("min_segments", "down_windows", "rtt_percent")) < 1:
        raise ValueError("Invalid observation or guard interval")

    for k, lo, hi in (("minimum", 1, LIMIT), ("retrans_factor", 0, LIMIT), ("probe", 0, 2)):
        if type(p[k]) is not int or not lo <= p[k] <= hi:
            raise ValueError("Invalid " + k)
    if p["mode"] == "auto" and p["minimum"] > p["factor"]:
        raise ValueError("Automatic minimum exceeds maximum")
    for k in ("rt_data_gap_max_us", "rt_retry_gap_max_us"):
        if p[k] is not None and (type(p[k]) is not int or not 0 <= p[k] < MAX):
            raise ValueError("Invalid " + k)
    for category in ("data", "retry"):
        lo, hi = (p[f"rt_{category}_gap_{end}_us"] for end in ("min", "max"))
        if type(lo) is not int or not 0 <= lo < MAX or (hi is not None and lo > hi):
            raise ValueError("Invalid automatic " + category + " gap range")
    for k, lo, hi in (("rt_train_rtt_pct", 1, 100), ("rt_up_gain_pct", 0, 100),
                      ("rt_parallel_data_cap", 0, LIMIT), ("rt_parallel_retry_cap", 0, LIMIT),
                      ("rt_retry_minimum", 1, LIMIT)):
        if type(p[k]) is not int or not lo <= p[k] <= hi:
            raise ValueError("Invalid " + k)
    if p["mode"] == "auto" and p["probe"] == 2 and p["rt_retry_minimum"] > (p["retrans_factor"] or p["factor"]):
        raise ValueError("Automatic retry minimum exceeds maximum")
    if not isinstance(p["schedules"], dict):
        raise ValueError("Expected a table of copy schedules")
    profiles = {str(i) for i in range(2, LIMIT + 1)}
    for key, steps in p["schedules"].items():
        if key not in profiles or not isinstance(steps, list) or len(steps) != int(key) - 1:
            raise ValueError("Expected one interval for each additional copy")
        for pair in steps:
            if not isinstance(pair, list) or len(pair) != 2:
                raise ValueError("Expected [microseconds, RTT basis points]")
            us, bp = pair
            if us is not None and (type(us) is not int or not 0 <= us < MAX):
                raise ValueError("Invalid copy interval")
            if type(bp) is not int or not 0 <= bp <= 10000:
                raise ValueError("RTT share must be from 0 to 100 percent")


def compatible_policy(p):
    p = {**DEFAULT, **p}
    p.pop("learning", None)
    if p["mode"] == "joint":
        p.update(mode="fixed", factor=1, retrans_factor=0, probe=0)
    return p


def put(p):
    p = compatible_policy(p)
    validate(p)
    vals = [MODES.index(p["mode"])] + [MAX if p[k] is None else p[k] for k in NAMES[1:]]
    vals.extend(p[k] for k in EXTRA)
    steps = [MAX, 0] * (LIMIT * LIMIT)
    steps[:1+len(RT_DEFAULT)] = [RT_MAGIC, *(MAX if p[k] is None else p[k] for k in RT_DEFAULT)]
    for key, pairs in p["schedules"].items():
        for i, (delay, rtt) in enumerate(pairs):
            pos = 2 * ((int(key) - 1) * LIMIT + i)
            steps[pos:pos + 2] = [MAX if delay is None else delay, rtt]
    vals.extend(steps)
    command("bpftool", "map", "update", "pinned", PIN, *KEY, "value", "hex",
            *[format(n, "02x") for n in struct.pack(f"={WORDS}I", *vals)])


def read_map():
    rows = bp("map", "dump", "pinned", PIN)
    if not rows:
        return DEFAULT.copy()
    raw = rows[0]["value"]
    vals = struct.unpack(f"={WORDS}I", bytes(int(v, 16) if isinstance(v, str) else v for v in raw))
    p = dict(zip(NAMES + EXTRA, vals))
    row = len(NAMES) + len(EXTRA)
    if vals[row] == RT_MAGIC:
        for i, name in enumerate(RT_DEFAULT, 1):
            value = vals[row+i]
            p[name] = None if name.endswith("_us") and value == MAX else value
    p["schedules"] = {}
    for n in range(2, LIMIT + 1):
        pos = len(NAMES) + len(EXTRA) + 2 * (n - 1) * LIMIT
        pairs = [[None if vals[j] == MAX else vals[j], vals[j + 1]]
                 for j in range(pos, pos + 2 * (n - 1), 2)]
        if any(pair != [None, 0] for pair in pairs):
            p["schedules"][str(n)] = pairs
    p["mode"] = "joint" if vals[0] == 3 else MODES[vals[0]]
    p = compatible_policy(p)
    for k in NAMES[2:5]:
        if p[k] == MAX:
            p[k] = None
    validate(p)
    return p


def state():
    with (DIR / "speeder.toml").open("rb") as f:
        conf = tomllib.load(f)
    filters = json.loads(command("tc", "-j", "filter", "show", "dev", conf["runtime"]["tc_interface"], "egress"))
    programs = [row.get("options", {}).get("prog", {}) for row in filters]
    prog, = [p for p in programs if p.get("name") == "skyline_tc_acco"]
    ids = bp("prog", "show", "id", prog["id"])["map_ids"]
    if bp("map", "show", "pinned", PIN)["id"] not in ids:
        raise RuntimeError("Attached Skyline object does not use the full-stream policy")
    policy = read_map()
    queues = fq_limit.leaves(fq_limit.snapshot())
    if not queues or any(r["kind"] != "fq" for r in queues):
        raise RuntimeError("Expected mq/fq leaf queues")
    limits = {r["options"]["flow_limit"] for r in queues}
    if len(limits) != 1:
        raise RuntimeError("Leaf queues have different per-flow limits")
    current, maximum = fq_limit.channels()
    live = dict(policy, fq_limit=limits.pop(), channels=current)
    saved = {**compatible_policy(json.loads(contents(CONFIG) or "{}")),
             "channels": int(CHANNEL_FILE.read_text()) if CHANNEL_FILE.exists() else None,
             "fq_limit": int(FQ_CONFIG.read_text()) if FQ_CONFIG.exists() else None}
    maps = [bp("map", "show", "id", i) for i in ids]
    cfg_id, = [m["id"] for m in maps if m["name"] == "redundancy_conf"]
    gate = bp("map", "lookup", "id", cfg_id, *KEY)["formatted"]["value"]
    levels_id, = [m["id"] for m in maps if m["name"] == "multi_levels"]
    rows = bp("map", "dump", "id", levels_id)
    levels = {row["formatted"]["key"]: sum(cpu["value"] for cpu in row["formatted"]["values"])
              for row in rows}
    rt_map = next((m for m in maps if m["name"] == "rt_totals"), None)
    totals = {}
    if rt_map:
        cpus = bp("map", "lookup", "id", rt_map["id"], *KEY)["formatted"]["values"]
        totals = {key: sum(cpu["value"][key] for cpu in cpus) for key in cpus[0]["value"]}
    route_supported = any(m["name"] == "route_control" for m in maps)
    _, route_word, _, route_generation = routes.live() if route_supported else (0, 0, 0, 0)
    route_auto = routes.applies(route_word, "auto")
    route_fixed = routes.applies(route_word, "fixed")
    # Older real-time programs switched to feedback whenever automatic rules
    # existed, including on legacy strategies. Report the attached behavior.
    extended = "rejected" in totals
    active_rules = (policy["mode"] == "fixed" and route_fixed) or (
        policy["mode"] == "auto" and route_auto and (policy["probe"] == 2 or not extended))
    copy_map = next((m for m in maps if m["name"] == "redundancy_stat"), None)
    copy_total = None
    if copy_map:
        entry = bp("map", "lookup", "id", copy_map["id"], *KEY)
        cpus = entry.get("formatted", {}).get("values", [])
        if cpus and all("bytes" in cpu["value"] for cpu in cpus):
            copy_total = sum(cpu["value"]["bytes"] for cpu in cpus)
    interface = conf["runtime"]["tc_interface"]
    try:
        tx = int((Path("/sys/class/net") / interface / "statistics/tx_bytes").read_text())
    except (OSError, ValueError):
        tx = None
    revision = hashlib.sha256(json.dumps([live, saved, prog["id"], gate], sort_keys=True).encode()).hexdigest()
    return dict(live=live, saved=saved, revision=revision, enabled=bool(gate["enabled"]),
                reference_us=gate["delay_us"], fq_max=min(r["options"]["limit"] for r in queues),
                queues=len(queues), max_channels=maximum, max_factor=LIMIT, program=prog["id"],
                level_bytes=levels, level_clock=time.monotonic(), realtime_supported=bool(rt_map), rt_totals=totals,
                routes_supported=route_supported, routes_enabled=bool(route_word),
                routes_auto=route_auto, routes_fixed=route_fixed,
                routes_current=bool(gate["enabled"] and active_rules), rt_options_supported=extended,
                routes_generation=str(route_generation), copy_bytes_total=copy_total,
                copy_counter_id=copy_map["id"] if copy_map else None, interface_tx_bytes=tx)


def restore(j):
    put({k: j["live"].get(k, DEFAULT[k]) for k in DEFAULT})
    if j["live"].get("channels") is not None:
        fq_limit.set_channels(j["live"]["channels"])
    fq_limit.apply(j["live"]["fq_limit"])
    atomic(CONFIG, j["config"])
    atomic(FQ_CONFIG, j["fq"])
    atomic(CHANNEL_FILE, j.get("channel_file"))
    atomic(JOURNAL, None)


def apply(req):
    before = state()
    if req.get("revision") != before["revision"]:
        return 409, {"error": "Settings changed. Reload before saving."}
    args = dict(req["values"])
    limit = args.pop("fq_limit")
    channels = args.pop("channels", before["live"]["channels"])
    for k in (*EXTRA, "schedules", *RT_DEFAULT):
        args.setdefault(k, before["live"][k])
    validate(args)
    if args["mode"] == "auto" and args["probe"] == 2 and not before["realtime_supported"]:
        raise ValueError("当前内核程序未加载实时调节功能")
    if not before["rt_options_supported"] and any(args[k] != before["live"][k] for k in RT_DEFAULT):
        raise ValueError("当前内核程序不支持修改实时调节参数")
    args["schedules"] = {n: pairs for n, pairs in args["schedules"].items()
                         if any(pair != [None, 0] for pair in pairs)}
    if channels is None and before["live"]["channels"] is not None:
        raise ValueError("Missing channel count")
    if channels is not None and (type(channels) is not int or not 1 <= channels <= (before["max_channels"] or 0)):
        raise ValueError("Unsupported channel count")
    if type(limit) is not int or not 1 <= limit <= before["fq_max"]:
        raise ValueError("Per-flow limit outside the live queue capacity")
    previous = dict(live=before["live"], config=contents(CONFIG), fq=contents(FQ_CONFIG), channel_file=contents(CHANNEL_FILE))
    atomic(JOURNAL, json.dumps(previous))
    try:
        if channels != before["live"]["channels"]:
            fq_limit.set_channels(channels)
        if channels != before["live"]["channels"] or limit != before["live"]["fq_limit"]:
            fq_limit.apply(limit)
        put(args)
        atomic(CONFIG, json.dumps(args, indent=2) + "\n")
        atomic(FQ_CONFIG, str(limit) + "\n")
        if channels is not None:
            atomic(CHANNEL_FILE, str(channels) + "\n")
        expected = dict(args, channels=channels, fq_limit=limit)
        after = state()
        if after["live"] != expected or after["saved"] != expected:
            raise RuntimeError("Post-apply verification failed")
        atomic(JOURNAL, None)
        return 200, after
    except BaseException:
        restore(previous)
        raise


def handle(req):
    if req.get("op") == "boot":
        if not Path(PIN).exists():
            command("bpftool", "map", "create", PIN, "type", "hash", "key", "4", "value", str(4*WORDS),
                    "entries", "1", "name", "sky_multi_v2")
        # Finish an interrupted transaction before the network and qdisc are ready.
        if JOURNAL.exists():
            j = json.loads(JOURNAL.read_text())
            atomic(CONFIG, j["config"])
            atomic(FQ_CONFIG, j["fq"])
            atomic(CHANNEL_FILE, j.get("channel_file"))
            atomic(JOURNAL, None)
        prior = json.loads(contents(CONFIG) or "{}")
        policy = compatible_policy(prior)
        put(policy)
        if "learning" in prior or prior.get("mode") == "joint":
            atomic(CONFIG, json.dumps(policy, indent=2) + "\n")
        routes.boot(atomic)
        return 200, {"ready": True}
    if JOURNAL.exists():
        restore(json.loads(JOURNAL.read_text()))
    if req.get("op") in ("route-state", "route-apply", "route-preview"):
        if req["op"] == "route-apply" and not state()["routes_supported"]:
            raise ValueError("当前运行程序不支持线路规则")
        return routes.handle(req, atomic)
    if req.get("op") == "state":
        return 200, state()
    if req.get("op") == "apply":
        return apply(req)
    raise ValueError("Unknown operation")


def main():
    arg = sys.argv[1] if len(sys.argv) > 1 else "status"
    with open("/run/lock/skyline-multicopy.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if arg == "bridge":
            line = sys.stdin.buffer.readline(262145)
            if len(line) > 262144:
                raise ValueError("Request too large")
            req = json.loads(line)
            if not isinstance(req, dict) or req.get("op") not in ("state", "apply", "route-state", "route-apply", "route-preview"):
                raise ValueError("Unknown operation")
        elif arg in ("status", "boot"):
            req = {"op":"state" if arg == "status" else "boot"}
        else:
            before = state()
            values = before["live"].copy()
            if arg == "original":
                values["mode"] = arg
            elif arg in [f"{m}-{n}" for m in ("fixed", "auto") for n in range(1,LIMIT+1)]:
                mode, n = arg.split("-")
                values.update(mode=mode, factor=int(n))
                if mode == "auto":
                    values["minimum"] = min(values["minimum"], int(n))
            else:
                raise ValueError("Expected status, original, fixed-N, auto-N, or boot")
            req = dict(op="apply", revision=before["revision"], values=values)
        status, response = handle(req)
        print(json.dumps({"status":status, "data":response} if arg == "bridge" else response))
        return status != 200


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        if sys.argv[1:] == ["bridge"]:
            print(json.dumps({"status":400 if isinstance(exc, (KeyError, TypeError, ValueError)) else 503, "data":{"error":str(exc)[:250]}}))
        else:
            raise
