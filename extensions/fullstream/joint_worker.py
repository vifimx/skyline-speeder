#!/usr/bin/env python3
"""Select cookie-scoped TCP copy actions and retain bounded local training data."""

import ctypes as C
import ctypes.util
import datetime
import functools
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import secrets
import sqlite3
import struct
import subprocess
import time
import tomllib
from collections import Counter
from pathlib import Path
from zoneinfo import ZoneInfo

import control
import joint_config as jc

FMT = struct.Struct("=QQQQQIIII")
SS_FIELDS = re.compile(
    r"(?:^|\s)(sk|rtt|snd_wnd|bytes_acked|bytes_retrans|bytes_sent|busy|rwnd_limited|sndbuf_limited):([^\s]+)"
)
NUMBER = re.compile(r"[0-9.]+")


def sockets():
    out = subprocess.check_output(
        ["ss", "-HOntei", "state", "established"], text=True, timeout=3
    )
    result = {}
    for line in out.splitlines():
        if " skyline_cc " not in line:
            continue
        cols = line.split(None, 4)
        if len(cols) < 5:
            continue
        ip = ipaddress.ip_address(cols[3].rsplit(":", 1)[0].strip("[]").split("%")[0])
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if not ip.is_global:
            continue
        fields = dict(SS_FIELDS.findall(line))
        if not {"sk", "bytes_acked", "bytes_sent"} <= fields.keys():
            continue
        cookie = int(fields.pop("sk"), 16)
        row = {
            key: float(NUMBER.match(v).group())
            for key, v in fields.items()
            if NUMBER.match(v)
        }
        row.update(ip=ip, backlogged=int(cols[1]) > 0)
        result[cookie] = row
    return result


class Kernel:
    def __init__(self):
        self.lib = C.CDLL(
            ctypes.util.find_library("bpf") or "libbpf.so.1", use_errno=True
        )
        self.fd = -1
        self.program = None

    def reconnect(self):
        with (control.DIR / "speeder.toml").open("rb") as f:
            iface = tomllib.load(f)["runtime"]["tc_interface"]
        filt = json.loads(
            control.command("tc", "-j", "filter", "show", "dev", iface, "egress")
        )
        program = next(
            x["options"]["prog"]["id"]
            for x in filt
            if x.get("options", {}).get("prog", {}).get("name") == "skyline_tc_acco"
        )
        if program == self.program:
            return False
        ids = control.bp("prog", "show", "id", program)["map_ids"]
        mid = next(
            i
            for i in ids
            if control.bp("map", "show", "id", i)["name"] == "joint_actions"
        )
        fd = self.lib.bpf_map_get_fd_by_id(mid)
        if fd < 0:
            raise OSError(C.get_errno(), "Opening joint action map")
        if self.fd >= 0:
            os.close(self.fd)
        self.fd, self.program = fd, program
        return True

    def read(self, cookie):
        buf = C.create_string_buffer(FMT.size)
        rc = self.lib.bpf_map_lookup_elem(self.fd, C.byref(C.c_uint64(cookie)), buf)
        return FMT.unpack(buf.raw) if rc == 0 else None

    def write(self, cookie, action, epoch, blocked=0):
        n, r, g, h = action
        val = FMT.pack(
            time.monotonic_ns() + int((epoch * 2 + 5) * 1e9),
            blocked,
            0,
            0,
            0,
            n,
            r,
            round(g * 1000),
            round(h * 1000),
        )
        rc = self.lib.bpf_map_update_elem(
            self.fd,
            C.byref(C.c_uint64(cookie)),
            C.create_string_buffer(val),
            C.c_ulonglong(0),
        )
        if rc:
            raise OSError(C.get_errno(), "Installing joint action")

    def remove(self, cookie):
        self.lib.bpf_map_delete_elem(self.fd, C.byref(C.c_uint64(cookie)))


class Labels:
    def __init__(self):
        self.databases = []
        try:
            import maxminddb

            for key in ("SKYLINE_GEO_DB", "SKYLINE_ISP_DB"):
                path = os.getenv(key)
                if path:
                    self.databases.append(maxminddb.open_database(path))
        except (ImportError, OSError, ValueError):
            pass
        salt = jc.STORE / "peer.key"
        if not salt.exists():
            control.atomic(salt, secrets.token_hex(32))
        self.salt = bytes.fromhex(salt.read_text())

    @functools.lru_cache(maxsize=4096)
    def geo(self, address):
        region = isp = ""
        for db in self.databases:
            rec = db.get(str(address)) or {}
            loc = rec.get("location", {})
            names = [rec.get("country", {})] + (rec.get("subdivisions") or [])[-1:]
            inferred = "/".join(
                x.get("names", {}).get("zh-CN") or x.get("names", {}).get("en", "")
                for x in names
            ).strip("/")
            region = (
                inferred
                or region
                or "/".join(str(loc[k]) for k in ("country", "province") if loc.get(k))
            )
            isp = (
                rec.get("autonomous_system_organization")
                or rec.get("organization", {}).get("name")
                or isp
            )
        return region or "?", isp or "?"

    def get(self, address, cfg):
        region, isp = self.geo(address)
        for net, r, i in self.routes:
            if address.version == net.version and address in net:
                region, isp = r, i
                break
        return jc.peer_id(address, cfg["ip_scope"], self.salt), region, isp

    def configure(self, cfg):
        self.routes = sorted(
            [
                (ipaddress.ip_network(r["cidr"]), r["region"], r["isp"])
                for r in cfg["routes"]
            ],
            key=lambda x: -x[0].prefixlen,
        )


def model_key(snapshot):
    settings = {**snapshot}
    raw = dict(settings.pop("policy", {}))
    learning = {**jc.DEFAULT, **raw.pop("learning", {})}
    settings.pop("effective_learning", None)
    settings["policy"] = raw
    settings["grouping"] = {
        k: learning[k] for k in ("time_block_h", "timezone", "ip_scope", "routes")
    }
    return jc.digest(settings)


def database():
    db = sqlite3.connect(jc.STORE / "history.sqlite3")
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("""CREATE TABLE IF NOT EXISTS samples(id INTEGER PRIMARY KEY, ts REAL,peer TEXT,region TEXT,
                isp TEXT,lanes INTEGER,slot INTEGER,loss_bin INTEGER,speed_bin INTEGER,params TEXT,
                mbps REAL,retrans REAL,rtt REAL,limited REAL,normal_bytes INTEGER,retry_bytes INTEGER,
                brake_bytes INTEGER,usable INTEGER,revision TEXT)""")
    if "p10" not in {r[1] for r in db.execute("PRAGMA table_info(samples)")}:
        db.execute("ALTER TABLE samples ADD COLUMN p10 REAL")
    columns = {r[1] for r in db.execute("PRAGMA table_info(samples)")}
    if "model" not in columns:
        db.execute("ALTER TABLE samples ADD COLUMN model TEXT")
    if "flow" not in columns:
        db.execute("ALTER TABLE samples ADD COLUMN flow TEXT")
    if "wnd" not in columns:
        db.execute("ALTER TABLE samples ADD COLUMN wnd INTEGER")
    db.execute(
        "CREATE INDEX IF NOT EXISTS model_training ON samples(model,lanes,usable,ts)"
    )
    db.execute(
        "CREATE TABLE IF NOT EXISTS configs(revision TEXT PRIMARY KEY,settings TEXT)"
    )
    for revision, settings in db.execute(
        "SELECT revision,settings FROM configs WHERE revision IN (SELECT DISTINCT revision FROM samples WHERE model IS NULL)"
    ):
        db.execute(
            "UPDATE samples SET model=? WHERE revision=? AND model IS NULL",
            (model_key(json.loads(settings)), revision),
        )
    db.commit()
    return db


def retention_rules(cfg):
    return sorted(
        cfg["keep_rules"],
        key=lambda r: (
            bool(r["peer"]),
            sum(bool(r[k]) for k in ("peer", "region", "isp")),
        ),
        reverse=True,
    )


def keep_days(cfg, identity):
    if cfg["retention_days"] == 0:
        return 0
    for rule in retention_rules(cfg):
        if all(
            not rule[k] or rule[k] == v
            for k, v in zip(("peer", "region", "isp"), identity)
        ):
            return rule["days"]
    return cfg["retention_days"]


def prune(db, cfg, now):
    clauses = []
    args = []
    for rule in retention_rules(cfg) if cfg["retention_days"] else []:
        terms = []
        for k in ("peer", "region", "isp"):
            if rule[k]:
                terms.append(k + "=?")
                args.append(rule[k])
        clauses.append("WHEN " + " AND ".join(terms) + " THEN ?")
        args.append(now - rule["days"] * 86400)
    cutoff = "CASE " + " ".join(clauses) + " ELSE ? END" if clauses else "?"
    db.execute(
        "DELETE FROM samples WHERE ts<=" + cutoff,
        (*args, now - cfg["retention_days"] * 86400),
    )
    db.execute(
        "DELETE FROM samples WHERE id <= COALESCE((SELECT id FROM samples ORDER BY id DESC LIMIT 1 OFFSET ?),0)",
        (cfg["max_rows"],),
    )
    db.execute(
        "DELETE FROM configs WHERE revision NOT IN (SELECT DISTINCT revision FROM samples)"
    )
    db.commit()


def measure(first, last, seconds):
    def delta(k):
        return max(0, last.get(k, 0) - first.get(k, 0))

    mbps = delta("bytes_acked") * 8 / max(0.001, seconds) / 1e6
    retry = min(100, 100 * delta("bytes_retrans") / max(1, delta("bytes_sent")))
    limit = min(
        100,
        100 * (delta("rwnd_limited") + delta("sndbuf_limited")) / max(1, delta("busy")),
    )
    return mbps, retry, limit, delta("busy")


def bins(speed, retry):
    return sum(retry >= x for x in (2, 10, 30)), sum(speed >= x for x in (10, 40, 100))


def window_class(size, threshold):
    if not size:
        return 0
    return 1 if size <= threshold * 1048576 else 2


def choose(db, cfg, rev, ctx, now, wnd=0, recovering=False):
    peer, reg, isp, lanes, slot, loss, speed = ctx
    axes = [cfg[k] for k in jc.AXES]
    capped = lanes == 1 and window_class(wnd, cfg["small_window_mib"]) == 1
    seed = (
        (3, 3, 5, 5)
        if lanes != 1
        else (4, 4, 3, 3)
        if capped or recovering
        else (5, 6, 3, 3)
    )
    anchor = tuple(min(axis, key=lambda x: abs(x - v)) for axis, v in zip(axes, seed))
    if recovering:
        return anchor
    scores = {}
    rows = db.execute(
        """SELECT ts,peer,region,isp,slot,loss_bin,speed_bin,params,mbps,retry_bytes,p10,wnd,brake_bytes,normal_bytes
                       FROM samples WHERE model=? AND lanes=? AND usable=1 AND ts>?
                       ORDER BY ts DESC LIMIT 512""",
        (
            rev,
            lanes,
            now
            - max([cfg["retention_days"], *(r["days"] for r in cfg["keep_rules"])])
            * 86400,
        ),
    )
    for (
        ts,
        p,
        r,
        i,
        t,
        l,
        b,
        params,
        mbps,
        retries,
        p10,
        old_wnd,
        brake,
        normal,
    ) in rows:
        if lanes == 1 and window_class(wnd, cfg["small_window_mib"]) != window_class(
            old_wnd, cfg["small_window_mib"]
        ):
            continue
        if ts <= now - keep_days(cfg, (p, r, i)) * 86400:
            continue
        action = tuple(json.loads(params))
        if not all(v in axis for v, axis in zip(action, axes)):
            continue
        weight = 2 ** (-((now - ts) / 3600) / cfg["half_life_h"])
        weight *= (
            1
            if p == peer and peer
            else 0.7
            if (r, i) == (reg, isp) and isp != "?"
            else 0.35
        )
        weight *= (
            (1 if t == slot else 0.55)
            * (1 if l == loss else 0.7)
            * (1 if b == speed else 0.75)
        )
        weight *= 1 if retries else 0.65
        rate, count = scores.get(action, (0, 0))
        floor_weight = cfg["floor_weight_pct"] / 100
        reward = (1 - floor_weight) * math.log1p(mbps) + floor_weight * math.log1p(
            mbps if p10 is None else p10
        )
        reward -= 0.5 * brake / max(1, normal + retries + brake)
        scores[action] = (rate + weight * reward, count + weight)
    if not scores:
        return anchor
    prior = sum(v[0] for v in scores.values()) / max(
        0.001, sum(v[1] for v in scores.values())
    )

    def estimate(a):
        val, n = scores.get(a, (0, 0))
        return (val + 2 * prior) / (n + 2)

    best = max([anchor, *scores], key=estimate)
    # Explore one coordinate at a time around the incumbent. A singleton axis locks it.
    candidates = {best, anchor}
    for j, axis in enumerate(axes):
        idx = axis.index(best[j])
        for k in (idx - 1, idx + 1):
            if 0 <= k < len(axis):
                a = list(best)
                a[j] = axis[k]
                candidates.add(tuple(a))
    if cfg["exploration_pct"] and secrets.randbelow(100) < cfg["exploration_pct"]:
        return max(
            sorted(candidates, key=lambda a: hash((a, int(now) // cfg["epoch_s"]))),
            key=lambda a: (
                estimate(a)
                + 0.45
                * math.sqrt(
                    math.log(2 + sum(x[1] for x in scores.values()))
                    / (0.35 + scores.get(a, (0, 0))[1])
                )
            ),
        )
    return best


def configuration():
    raw = json.loads(control.contents(control.CONFIG) or "{}")
    cfg = jc.validate({**jc.DEFAULT, **raw.get("learning", {})})
    with (control.DIR / "speeder.toml").open("rb") as f:
        skyline = tomllib.load(f)
    snapshot = {
        "version": 3,
        "fq_limit": control.contents(control.FQ_CONFIG),
        "channels": control.contents(control.CHANNEL_FILE),
        "policy": raw,
        "skyline": {
            k: v for k, v in skyline.items() if k not in ("runtime", "generation")
        },
    }
    snapshot["effective_learning"] = cfg
    return raw.get("mode", "original"), cfg, jc.digest(snapshot), snapshot


def run():
    jc.STORE.mkdir(mode=0o700, exist_ok=True)
    db = database()
    labels = Labels()
    kernel = Kernel()
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    previous = {}
    decisions = {}
    recent_senders = {}
    rev = None
    next_detect = next_clean = 0
    while True:
        tick = time.monotonic()
        now = time.time()
        mode, cfg, current, snapshot = configuration()
        if rev != current:
            for cookie in decisions:
                kernel.remove(cookie)
            decisions.clear()
            previous.clear()
            recent_senders.clear()
            labels.configure(cfg)
            rev = current
            model = model_key(snapshot)
            next_clean = 0
        if tick >= next_clean:
            prune(db, cfg, now)
            next_clean = tick + 60
        active = []
        if mode == "joint":
            if tick >= next_detect:
                if kernel.reconnect():
                    decisions.clear()
                    previous.clear()
                next_detect = tick + 10
            rows = sockets()
            for cookie in decisions.keys() - rows.keys():
                kernel.remove(cookie)
                del decisions[cookie]
            hot = {}
            recent_senders = {
                c: last
                for c, last in recent_senders.items()
                if c in rows and tick - last <= 2.5
            }
            for cookie, row in rows.items():
                if cookie not in previous:
                    continue
                prior, last = previous[cookie]
                delta = measure(prior, row, tick - last)
                sent_rate = (
                    row.get("bytes_sent", 0) - prior.get("bytes_sent", 0)
                ) / max(0.1, tick - last)
                if delta[0] >= 0.3 or sent_rate >= 32768:
                    recent_senders[cookie] = tick
                if cookie in recent_senders:
                    hot[cookie] = delta
            peers = Counter(rows[c]["ip"] for c in hot)
            for cookie, (rate, retry, _, _) in hot.items():
                row = rows[cookie]
                old = decisions.get(cookie)
                seen = kernel.read(cookie) if old else None
                if old:
                    old["rates"].append(rate)
                lanes = 1 if peers[row["ip"]] == 1 else 4
                bounds = old and tick - old["start"] >= cfg["epoch_s"]
                concurrency_change = old and old["ctx"][3] != lanes
                settle_until = (
                    old["settle_until"] if old and not concurrency_change else 0
                )
                if old and (bounds or concurrency_change):
                    m, rt, limited, busy = measure(
                        old["first"], row, tick - old["start"]
                    )
                    if seen and sum(seen[2:5]):
                        normal, red, brake = seen[2:5]
                        new_brake = seen[1] > old["initial_block"] or (
                            brake > 0.25 * (normal + red + brake)
                            and old["initial_block"] <= old["start"] * 1e9
                        )
                        if new_brake and not concurrency_change:
                            settle_until = (
                                tick + cfg["recovery_windows"] * cfg["epoch_s"]
                            )
                        usable = int(
                            bounds
                            and not concurrency_change
                            and normal > 0
                            and (brake < 0.1 * (normal + red + brake) or new_brake)
                            and limited < 85
                            and busy >= 0.45 * (tick - old["start"]) * 1000
                        )
                        if keep_days(cfg, old["ctx"][:3]):
                            db.execute(
                                "INSERT OR IGNORE INTO configs VALUES (?,?)",
                                (rev, json.dumps(snapshot, ensure_ascii=False)),
                            )
                            rates = sorted(old["rates"])
                            p10 = round(
                                rates[max(0, math.ceil(len(rates) * 0.1) - 1)], 3
                            )
                            db.execute(
                                "INSERT INTO samples VALUES (NULL,"
                                + ",".join("?" * 22)
                                + ")",
                                (
                                    now,
                                    *old["ctx"],
                                    json.dumps(old["action"]),
                                    round(m, 3),
                                    round(rt, 2),
                                    row.get("rtt", 0),
                                    round(limited, 1),
                                    normal,
                                    red,
                                    brake,
                                    usable,
                                    rev,
                                    p10,
                                    model,
                                    old["flow"],
                                    old["wnd"],
                                ),
                            )
                            db.commit()
                if (
                    not old
                    or bounds
                    or concurrency_change
                    or not seen
                    or seen[0] <= time.monotonic_ns()
                ):
                    identity = labels.get(row["ip"], cfg)
                    slot = (
                        datetime.datetime.fromtimestamp(
                            now, ZoneInfo(cfg["timezone"])
                        ).hour
                        // cfg["time_block_h"]
                    )
                    ctx = (*identity, lanes, slot, *bins(rate, retry))
                    wnd = int(row.get("snd_wnd", 0))
                    action = choose(db, cfg, model, ctx, now, wnd, tick < settle_until)
                    kernel.write(cookie, action, cfg["epoch_s"], seen[1] if seen else 0)
                    flow = hmac.new(
                        labels.salt, f"{boot}:{cookie}".encode(), hashlib.sha256
                    ).hexdigest()[:10]
                    decisions[cookie] = {
                        "flow": flow,
                        "wnd": wnd,
                        "settle_until": settle_until,
                        "initial_block": seen[1] if seen else 0,
                        "action": action,
                        "first": row,
                        "start": tick,
                        "ctx": ctx,
                        "rates": [],
                    }
                    seen = kernel.read(cookie)
                decision = decisions[cookie]
                active.append(
                    dict(
                        flow=decision["flow"],
                        peer=decision["ctx"][0],
                        region=decision["ctx"][1],
                        isp=decision["ctx"][2],
                        lanes=peers[row["ip"]],
                        action=[seen[5], seen[6], seen[7] / 1000, seen[8] / 1000]
                        if seen
                        else decision["action"],
                        wnd=decision["wnd"],
                        recovering=tick < decision["settle_until"],
                        mbps=round(rate, 2),
                        retrans=round(retry, 2),
                        data_bytes=seen[2] if seen else 0,
                        retry_bytes=seen[3] if seen else 0,
                        brake_bytes=seen[4] if seen else 0,
                    )
                )
            previous = {k: (v, tick) for k, v in rows.items()}
        status = dict(
            time=now,
            mode=mode,
            revision=rev,
            settings_hash=jc.digest(cfg),
            program=kernel.program,
            geo_databases=len(labels.databases),
            flows=sorted(active, key=lambda f: -f["mbps"])[:20],
        )
        control.atomic(jc.STATUS, json.dumps(status, ensure_ascii=False))
        time.sleep(max(0.2, (1 if mode == "joint" else 4) - (time.monotonic() - tick)))


if __name__ == "__main__":
    run()
