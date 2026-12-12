"""Offline rules for new TCP sockets. This module stores configuration only."""
import ctypes
import errno
import gzip
import hashlib
import heapq
import ipaddress
import json
import os
from pathlib import Path
import sqlite3
import struct
import subprocess
import time

CONFIG = Path("/etc/skyline-speeder/routes.json")
CATALOG = Path("/var/lib/skyline-prefixes/catalog.json.gz")
PINS = Path("/sys/fs/bpf")
EMPTY = {"enabled": False, "rules": [], "prefixes": []}
FIELDS = ("data_factor", "retry_factor", "data_gap", "retry_gap")
DIMS = ("region", "isp")
MAPS = {
    "route_control": ("array", 4, 24, 1, 0),
    "route_prefixes": ("lpm_trie", 24, 4, 262144, 1),
    "route_scopes": ("hash", 12, 468, 2048, 1),
}
WEEK = 10080
MODES = {"both": 0, "fixed": 1, "auto": 2}


def catalog():
    if not CATALOG.exists():
        return {"regions": {}, "isps": {}, "sources": {}}
    with gzip.open(CATALOG, "rt") as f:
        return json.load(f)


def config():
    return json.loads(CONFIG.read_text()) if CONFIG.exists() else EMPTY.copy()


def integer(v, low, high):
    return type(v) is int and low <= v <= high


def label(v):
    return isinstance(v, str) and v == v.strip() and len(v) <= 64 and v.isprintable() if v else v == ""


def scope_name(r):
    return " + ".join(filter(None, [r["region"], r["isp"]])) or "默认"


def window(r):
    return (0, 1440) if r["start"] is None else (r["start"], r["end"])


def describe_window(r):
    if base_rule(r):
        return "基础"
    start, end = window(r)
    days = "每天" if r["days"] == 127 else " ".join("周" + day for i, day in enumerate("一二三四五六日") if r["days"] & (1 << i))
    return f"{days} {start // 60:02d}:{start % 60:02d}–{end // 60:02d}:{end % 60:02d}" + (" 次日" if start > end else "")


def base_rule(r):
    return r["start"] is None and r["days"] == 127


def intervals(r):
    start, end = window(r)
    duration = (end - start) % 1440 or 1440
    for day in range(7):
        if r["days"] & (1 << day):
            first = day * 1440 + start
            yield first, min(first + duration, WEEK)
            if first + duration > WEEK:
                yield 0, first + duration - WEEK


def validate(cfg, cat):
    if not isinstance(cfg, dict) or set(cfg) != set(EMPTY) or type(cfg["enabled"]) is not bool:
        raise ValueError("线路设置格式无效")
    if not isinstance(cfg["rules"], list) or len(cfg["rules"]) > 256 or not isinstance(cfg["prefixes"], list) or len(cfg["prefixes"]) > 512:
        raise ValueError("最多保存 256 条策略、512 个自定义网段")
    names = {dim: set(cat["regions" if dim == "region" else "isps"]) for dim in DIMS}
    names["region"].update(cat.get("countries", []))
    seen = set()
    for row in cfg["prefixes"]:
        if not isinstance(row, dict) or set(row) != {"cidr", *DIMS} or not any(row[d] for d in DIMS):
            raise ValueError("自定义网段至少需要一个地区或运营商")
        net = ipaddress.ip_network(row["cidr"], strict=True)
        if str(net) != row["cidr"] or net in seen:
            raise ValueError("请填写规范且唯一的 IPv4 或 IPv6 CIDR")
        seen.add(net)
        for d in DIMS:
            if not label(row[d]):
                raise ValueError("地区或运营商名称无效")
            if row[d]:
                names[d].add(row[d])
    groups = {}
    for r in cfg["rules"]:
        if not isinstance(r, dict) or set(r) - {"use"} != {*DIMS, *FIELDS, "days", "start", "end"}:
            raise ValueError("线路策略字段无效")
        for d in DIMS:
            if not label(r[d]) or (r[d] and r[d] not in names[d]):
                raise ValueError("该地区或运营商缺少网段，请选择已有名称或添加自定义网段")
        if not integer(r["days"], 1, 127):
            raise ValueError("至少选择一天")
        if (r["start"] is None) != (r["end"] is None):
            raise ValueError("时段的起止时间必须同时填写")
        if r["start"] is not None and not (integer(r["start"], 0, 1439) and integer(r["end"], 0, 1440) and r["start"] != r["end"]):
            raise ValueError("时段无效，全天可留空")
        if not any(r[f] is not None for f in FIELDS):
            raise ValueError("每条线路策略至少填写一个覆盖值")
        for f in FIELDS:
            if r[f] is not None and not (integer(r[f], 1, 32) if f.endswith("factor") else integer(r[f], 0, 0xfffffffe)):
                raise ValueError("倍率应为 1–32 份，间隔应为非负微秒")
        use = r.get("use", "both")
        if use not in MODES:
            raise ValueError("请选择固定、自动或两种模式")
        key = (r["region"], r["isp"], use)
        group = groups.setdefault(key, {"base": None, "windows": [], "masks": []})
        if base_rule(r):
            if group["base"]:
                raise ValueError(scope_name(r) + " 只能有一条全天基础规则")
            group["base"] = r
        else:
            if len(group["windows"]) >= 16:
                raise ValueError("同一范围最多支持 16 个时段")
            mask = sum(((1 << (b - a)) - 1) << a for a, b in intervals(r))
            for parent in group["masks"]:
                overlap = mask & parent
                if mask == parent or (overlap and overlap not in (mask, parent)):
                    raise ValueError(scope_name(r) + " 的时段重复或交叉，请用完全包含的子时段")
            group["masks"].append(mask)
            group["windows"].append(r)
    for group in groups.values():
        group["windows"].sort(key=lambda r: -sum(b - a for a, b in intervals(r)))
    return groups, names


def prefix_table(cfg, cat, dim):
    data = {}
    for name, nets in cat["regions" if dim == "region" else "isps"].items():
        for cidr in nets:
            # Conflicting published labels on an identical prefix are unknown.
            data[cidr] = name if data.get(cidr, name) == name else ""
    for row in cfg["prefixes"]:
        if row[dim]:
            data[row["cidr"]] = row[dim]
    return data


COUNTRY_SOURCE = "ipverse/country-ip-blocks"


def country_db(cat):
    version = cat["sources"][COUNTRY_SOURCE]
    if not isinstance(version, str) or len(version) != 40 or any(c not in "0123456789abcdef" for c in version):
        raise ValueError("无效的国家或地区前缀库版本")
    path = CATALOG.with_name("countries-" + version + ".sqlite")
    return sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)


def indexed_prefixes(cfg, cat, dim):
    # Later sources at the same prefix win: local metadata, then manual overrides.
    local = []
    for cidr, name in prefix_table(cfg, cat, dim).items():
        net = ipaddress.ip_network(cidr)
        local.append((net.version, net.network_address.packed, net.prefixlen, name))
    local.sort()
    if dim != "region" or not cat.get("countries"):
        yield from local
        return
    db = country_db(cat)
    try:
        world = db.execute("SELECT af, addr, plen, code FROM prefixes ORDER BY af, addr, plen")
        prev = None
        for entry in heapq.merge(world, local, key=lambda x: x[:3]):
            if prev is not None and prev[:3] != entry[:3]:
                yield prev
            prev = entry
        if prev is not None:
            yield prev
    finally:
        db.close()


def active_prefixes(cfg, cat, dim):
    selected = {r[dim] for r in cfg["rules"] if r[dim]}
    if not selected:
        return
    # A narrower unselected network must mask a selected parent. All other
    # unselected labels share ID zero and need no kernel entry.
    parents = []
    for af, addr, plen, name in indexed_prefixes(cfg, cat, dim):
        while parents and (af != parents[-1][0] or addr > parents[-1][1]):
            parents.pop()
        chosen = name if name in selected else ""
        inherited = parents[-1][2] if parents else ""
        if chosen == inherited:
            continue
        hostbits = len(addr)*8 - plen
        end = (int.from_bytes(addr, "big") + (1 << hostbits) - 1).to_bytes(len(addr), "big")
        parents.append((af, end, chosen))
        yield af, addr, plen, chosen


def lookup_peer(address, cfg, cat):
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    result = {}
    networks = [ipaddress.ip_network((ip, length), strict=False) for length in range(ip.max_prefixlen, -1, -1)]
    country = None
    if cat.get("countries"):
        db = country_db(cat)
        try:
            for net in networks:
                country = db.execute("SELECT plen, code FROM prefixes WHERE af=? AND addr=? AND plen=?",
                                     (ip.version, net.network_address.packed, net.prefixlen)).fetchone()
                if country:
                    break
        finally:
            db.close()
    for d in DIMS:
        entries = prefix_table(cfg, cat, d)
        result[d] = ""
        for net in networks:
            if d == "region" and country and country[0] > net.prefixlen:
                result[d] = country[1]
                break
            cidr = str(net)
            if cidr in entries:
                result[d] = entries[cidr]
                break
            if d == "region" and country and country[0] == net.prefixlen:
                result[d] = country[1]
                break
    return result


def resolve(cfg, cat, region, isp, minute, mode="auto"):
    if not integer(minute, 0, WEEK - 1):
        raise ValueError("请填写有效的北京时间和星期")
    if mode not in ("auto", "fixed"):
        raise ValueError("请选择自动或固定模式预览")
    groups, _ = validate(cfg, cat)
    fields, source, hits = {}, {}, []
    scopes = dict.fromkeys([("", ""), (region, ""), ("", isp), (region, isp)])
    for key in [(*scope, use) for scope in scopes for use in ("both", mode)]:
        group = groups.get(key)
        if not group:
            continue
        for r in [group["base"], *group["windows"]]:
            if r is None or (not base_rule(r) and not any(a <= minute < b for a, b in intervals(r))):
                continue
            use = {"auto": " · 自动", "fixed": " · 固定"}.get(r.get("use"), "")
            name = scope_name(r) + use + " · " + describe_window(r)
            hits.append(name)
            for f in FIELDS:
                if r[f] is not None:
                    fields[f], source[f] = r[f], name
    return dict(region=region, isp=isp, fields=fields, source=source, hits=hits)


def revision(cfg, cat):
    payload = json.dumps([cfg, cat["sources"]], ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


def seed(r):
    return tuple(0 if not r or r[f] is None else r[f] + int(f.endswith("gap")) for f in FIELDS)


class Map:
    def __init__(self, name):
        self.name = name
        self.lib = ctypes.CDLL("libbpf.so.1", use_errno=True)
        self.fd = self.lib.bpf_obj_get(os.fsencode(PINS / name))
        if self.fd < 0:
            raise OSError(ctypes.get_errno(), "缺少线路内核映射 " + name)

    def close(self):
        os.close(self.fd)

    def put(self, key, val):
        if self.lib.bpf_map_update_elem(self.fd, key, val, ctypes.c_ulonglong(0)):
            raise OSError(ctypes.get_errno(), "写入失败 " + self.name)

    def get(self, key):
        val = ctypes.create_string_buffer(MAPS[self.name][2])
        if self.lib.bpf_map_lookup_elem(self.fd, key, val):
            raise OSError(ctypes.get_errno(), "读取失败 " + self.name)
        return val.raw

    def clear_bank(self, bank, offset):
        buf = ctypes.create_string_buffer(MAPS[self.name][1])
        prev, keys = None, []
        while self.lib.bpf_map_get_next_key(self.fd, prev, buf) == 0:
            prev = buf.raw
            owner = (struct.unpack_from("=I", prev)[0] & 1) if self.name == "route_scopes" else prev[offset]
            if owner == bank:
                keys.append(prev)
        if ctypes.get_errno() != errno.ENOENT:
            raise OSError(ctypes.get_errno(), self.name)
        for key in keys:
            if self.lib.bpf_map_delete_elem(self.fd, key):
                raise OSError(ctypes.get_errno(), self.name)


def mode_mask(cfg):
    if not cfg["enabled"]:
        return 0
    uses = {r.get("use", "both") for r in cfg["rules"]}
    return 8 | (2 if uses & {"both", "fixed"} else 0) | (4 if uses & {"both", "auto"} else 0)


def applies(word, mode):
    return bool(word and (not word & 8 or word & (1 << MODES[mode])))


def live():
    if not (PINS / "route_control").exists():
        return 0, 0, 0, 0
    ctrl = Map("route_control")
    try:
        return struct.unpack("=IIqQ", ctrl.get(bytes(4)))
    finally:
        ctrl.close()


def state():
    cfg, cat = config(), catalog()
    _, names = validate(cfg, cat)
    bank, enabled, _, gen = live()
    rev = revision(cfg, cat)
    mask = mode_mask(cfg)
    matches = enabled == mask or (enabled == 1 and mask == 14)
    return dict(config=cfg, revision=rev, catalog={d: sorted(names[d]) for d in DIMS},
                countries=cat.get("countries", []), sources=cat["sources"], enabled=bool(enabled), generation=str(gen),
                synced=matches and (not enabled or gen == int(rev[:16], 16)))


def prepare(cfg, cat, bank):
    groups, names = validate(cfg, cat)
    if not cfg["enabled"]:
        return
    ids = {d: {name: i for i, name in enumerate(sorted(names[d]), 1)} for d in DIMS}
    record = struct.Struct("=IBBB16sxI")
    capacity = MAPS["route_prefixes"][3] // 2
    encoded = bytearray()
    for dim, d in enumerate(DIMS, 1):
        for af, addr, plen, name in active_prefixes(cfg, cat, d):
            if len(encoded) >= capacity * record.size:
                raise ValueError("所选地址范围超过内核线路表单次容量，请减少启用的地区或运营商")
            encoded.extend(record.pack(24 + plen, bank, af, dim, addr, ids[d].get(name, 0)))
    # Bounded 28 bytes per prospective entry. Reject oversized sets before
    # clearing even the inactive bank, then stream the packed keys to BPF.
    prefixes, scopes = Map("route_prefixes"), Map("route_scopes")
    try:
        prefixes.clear_bank(bank, 4)
        scopes.clear_bank(bank, 0)
        for key, value in struct.iter_unpack("=24s4s", encoded):
            prefixes.put(key, value)
        for (reg, isp, use), group in groups.items():
            key = struct.pack("=3I", bank | (MODES[use] << 8), ids["region"].get(reg, 0), ids["isp"].get(isp, 0))
            val = struct.pack("=5I", *seed(group["base"]), len(group["windows"]))
            for r in group["windows"]:
                val += struct.pack("=7I", r["days"], *window(r), *seed(r))
            scopes.put(key, val.ljust(MAPS["route_scopes"][2], b"\0"))
    finally:
        prefixes.close()
        scopes.close()


def install(cfg, cat, atomic, persist=True):
    validate(cfg, cat)
    prior = CONFIG.read_text() if CONFIG.exists() else None
    bank = 1 - live()[0]
    prepare(cfg, cat, bank)
    gen = int(revision(cfg, cat)[:16], 16) or 1
    # TAI follows wall-clock corrections. Subtract the host's TAI-UTC
    # difference once when publishing, then add the Beijing offset.
    local_tai_offset = 8 * 3600 - round(time.clock_gettime(time.CLOCK_TAI) - time.time())
    ctrl = Map("route_control")
    try:
        key = bytes(4)
        old_control = ctrl.get(key)
        next_control = struct.pack("=IIqQ", bank, mode_mask(cfg), local_tai_offset, gen)
        if persist:
            atomic(CONFIG, json.dumps(cfg, ensure_ascii=False, indent=2) + "\n")
        try:
            ctrl.put(key, next_control)
            if ctrl.get(key) != next_control:
                raise RuntimeError("线路规则内核回读不一致")
        except BaseException:
            try:
                ctrl.put(key, old_control)
            finally:
                if persist:
                    atomic(CONFIG, prior)
            raise
    finally:
        ctrl.close()


def boot(atomic):
    if not CONFIG.exists():
        return
    for name, (kind, key, value, entries, flags) in MAPS.items():
        if not (PINS / name).exists():
            subprocess.run(["bpftool", "map", "create", str(PINS / name), "type", kind, "key", str(key),
                            "value", str(value), "entries", str(entries), "name", name, "flags", str(flags)], check=True)
    install(config(), catalog(), atomic, persist=False)


def handle(req, atomic):
    if req["op"] == "route-state":
        return 200, state()
    cat = catalog()
    cfg = req.get("config")
    if req["op"] == "route-preview":
        validate(cfg, cat)
        peer = lookup_peer(req["address"], cfg, cat) if req.get("address") else {d: req.get(d, "") for d in DIMS}
        mode, probe = req.get("mode", "auto"), req.get("probe", 2)
        if not integer(probe, 0, 2):
            raise ValueError("自动策略无效")
        result = resolve(cfg, cat, peer["region"], peer["isp"], req["minute"], mode)
        result["applicable"] = cfg["enabled"] and (mode == "fixed" or probe == 2)
        return 200, result
    if req.get("revision") != revision(config(), cat):
        return 409, {"error": "线路设置已更新，请重新载入"}
    install(cfg, cat, atomic)
    return 200, state()
