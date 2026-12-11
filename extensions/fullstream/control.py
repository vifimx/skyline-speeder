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
import tomllib

import fq_limit

PIN = "/sys/fs/bpf/sky_multi_v1"
DIR = Path("/etc/skyline-speeder")
CONFIG = DIR / "fullstream.json"
FQ_CONFIG = DIR / "fq-flow-limit"
JOURNAL = DIR / ".fullstream-pending.json"
KEY = ["key", "hex", "00", "00", "00", "00"]
NAMES = "mode factor gap2_us gap3_us gap4_us low_bp two_bp three_bp four_bp sample_ms sparse_ms min_segments down_windows rtt_percent slack_us backoff_ms".split()
DEFAULT = dict(zip(NAMES, ["original", 3, None, None, None, 100, 200, 800, 1600, 1000, 4000, 16, 3, 150, 20000, 10000]))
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
    if not isinstance(p, dict) or set(p) != set(NAMES) or p["mode"] not in MODES:
        raise ValueError("Invalid policy fields or mode")
    for k in NAMES[1:]:
        v = p[k]
        gap = k.startswith("gap")
        if gap and v is None:
            continue
        maximum = MAX // 3 if gap else (10000 if k.endswith("_bp") else MAX)
        if type(v) is not int or not 0 <= v <= maximum:
            raise ValueError("Invalid value: " + k)
    if not 1 <= p["factor"] <= 4:
        raise ValueError("Factor must be 1 to 4")
    if not p["low_bp"] <= p["two_bp"] < p["three_bp"] < p["four_bp"]:
        raise ValueError("Retransmission thresholds must be ordered")
    if not 0 < p["sample_ms"] <= p["sparse_ms"] or min(p[k] for k in ("min_segments", "down_windows", "rtt_percent")) < 1:
        raise ValueError("Invalid observation or guard interval")


def put(p):
    validate(p)
    vals = [MODES.index(p["mode"])] + [MAX if p[k] is None else p[k] for k in NAMES[1:]]
    command("bpftool", "map", "update", "pinned", PIN, *KEY, "value", "hex",
            *[format(n, "02x") for n in struct.pack("=16I", *vals)])


def read_map():
    rows = bp("map", "dump", "pinned", PIN)
    if not rows:
        return DEFAULT.copy()
    raw = rows[0]["value"]
    vals = struct.unpack("=16I", bytes(int(v, 16) if isinstance(v, str) else v for v in raw))
    p = dict(zip(NAMES, vals))
    p["mode"] = MODES[vals[0]]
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
    live = dict(policy, fq_limit=limits.pop())
    saved = dict(json.loads(contents(CONFIG) or json.dumps(DEFAULT)), fq_limit=int(contents(FQ_CONFIG)) if FQ_CONFIG.exists() else None)
    cfg_id, = [i for i in ids if bp("map", "show", "id", i)["name"] == "redundancy_conf"]
    gate = bp("map", "lookup", "id", cfg_id, *KEY)["formatted"]["value"]
    revision = hashlib.sha256(json.dumps([live, saved, prog["id"], gate], sort_keys=True).encode()).hexdigest()
    return dict(live=live, saved=saved, revision=revision, enabled=bool(gate["enabled"]),
                reference_us=gate["delay_us"], fq_max=min(r["options"]["limit"] for r in queues),
                queues=len(queues), program=prog["id"])


def restore(j):
    put({k:j["live"][k] for k in NAMES})
    fq_limit.apply(j["live"]["fq_limit"])
    atomic(CONFIG, j["config"])
    atomic(FQ_CONFIG, j["fq"])
    atomic(JOURNAL, None)


def apply(req):
    before = state()
    if req.get("revision") != before["revision"]:
        return 409, {"error": "Settings changed. Reload before saving."}
    args = dict(req["values"])
    limit = args.pop("fq_limit")
    validate(args)
    if type(limit) is not int or not 1 <= limit <= before["fq_max"]:
        raise ValueError("Per-flow limit outside the live queue capacity")
    previous = dict(live=before["live"], config=contents(CONFIG), fq=contents(FQ_CONFIG))
    atomic(JOURNAL, json.dumps(previous))
    try:
        if limit != before["live"]["fq_limit"]:
            fq_limit.apply(limit)
        put(args)
        atomic(CONFIG, json.dumps(args, indent=2) + "\n")
        atomic(FQ_CONFIG, str(limit) + "\n")
        after = state()
        if after["live"] != req["values"] or after["saved"] != req["values"]:
            raise RuntimeError("Post-apply verification failed")
        atomic(JOURNAL, None)
        return 200, after
    except BaseException:
        restore(previous)
        raise


def handle(req):
    if req.get("op") == "boot":
        if not Path(PIN).exists():
            command("bpftool", "map", "create", PIN, "type", "hash", "key", "4", "value", "64",
                    "entries", "1", "name", "sky_multi_v1")
        # Finish an interrupted transaction before the network and qdisc are ready.
        if JOURNAL.exists():
            j = json.loads(JOURNAL.read_text())
            atomic(CONFIG, j["config"])
            atomic(FQ_CONFIG, j["fq"])
            atomic(JOURNAL, None)
        put(json.loads(contents(CONFIG) or json.dumps(DEFAULT)))
        return 200, {"ready": True}
    if JOURNAL.exists():
        restore(json.loads(JOURNAL.read_text()))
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
            line = sys.stdin.buffer.readline(8193)
            if len(line) > 8192:
                raise ValueError("Request too large")
            req = json.loads(line)
            if not isinstance(req, dict) or req.get("op") not in ("state", "apply"):
                raise ValueError("Unknown operation")
        elif arg in ("status", "boot"):
            req = {"op":"state" if arg == "status" else "boot"}
        else:
            before = state()
            values = before["live"].copy()
            if arg == "original":
                values["mode"] = arg
            elif arg in [f"{m}-{n}" for m in ("fixed", "auto") for n in range(1,5)]:
                mode, n = arg.split("-")
                values.update(mode=mode, factor=int(n))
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
