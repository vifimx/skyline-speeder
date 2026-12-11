"""Shared validation and read-only status for joint tuning."""

import hashlib
import hmac
import ipaddress
import json
import math
import sqlite3
import time
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

STORE = Path("/var/lib/skyline-joint")
STATUS = Path("/run/skyline-joint/status.json")
AXES = ("data_factors", "retry_factors", "data_gaps_ms", "retry_gaps_ms")
DEFAULT = dict(
    data_factors=[2, 3, 4, 5, 6],
    retry_factors=[2, 3, 4, 5, 6],
    data_gaps_ms=[1, 3, 5],
    retry_gaps_ms=[1, 3, 5],
    retention_days=7,
    max_rows=100000,
    epoch_s=8,
    half_life_h=12,
    exploration_pct=15,
    floor_weight_pct=15,
    small_window_mib=9,
    recovery_windows=2,
    time_block_h=3,
    timezone="Asia/Shanghai",
    ip_scope="address",
    routes=[],
    keep_rules=[],
)


def validate(cfg):
    if not isinstance(cfg, dict) or set(cfg) != set(DEFAULT):
        raise ValueError("Invalid joint settings")
    for idx, key in enumerate(AXES):
        vals = cfg[key]
        if not isinstance(vals, list) or not 1 <= len(vals) <= 32:
            raise ValueError("Expected 1..32 candidates: " + key)
        for v in vals:
            if idx < 2:
                valid = type(v) is int and 1 <= v <= 32
            else:
                valid = (
                    type(v) in (int, float)
                    and math.isfinite(v)
                    and 0 <= v <= 1000
                    and abs(v * 1000 - round(v * 1000)) < 1e-6
                )
            if not valid:
                raise ValueError("Invalid candidate: " + key)
        if vals != sorted(set(vals)):
            raise ValueError("Candidates must be sorted and unique: " + key)
    bounds = dict(
        retention_days=(0, 3650),
        max_rows=(100, 1000000),
        epoch_s=(4, 300),
        half_life_h=(1, 8760),
        exploration_pct=(0, 100),
        floor_weight_pct=(0, 100),
        small_window_mib=(1, 256),
        recovery_windows=(0, 16),
        time_block_h=(1, 24),
    )
    for k, (low, high) in bounds.items():
        if type(cfg[k]) is not int or not low <= cfg[k] <= high:
            raise ValueError("Invalid " + k)
    if cfg["ip_scope"] not in ("address", "prefix", "group"):
        raise ValueError("Unknown IP scope")
    try:
        ZoneInfo(cfg["timezone"])
    except (ZoneInfoNotFoundError, ValueError, TypeError):
        raise ValueError("Unknown time zone")
    routes = cfg["routes"]
    if not isinstance(routes, list) or len(routes) > 64:
        raise ValueError("Expected up to 64 route labels")
    seen = set()
    for row in routes:
        if not isinstance(row, dict) or set(row) != {"cidr", "region", "isp"}:
            raise ValueError("Expected cidr, region, isp")
        net = ipaddress.ip_network(row["cidr"], strict=True)
        if net in seen:
            raise ValueError("Duplicate route")
        seen.add(net)
        if any(
            not isinstance(row[k], str) or not 1 <= len(row[k]) <= 64
            for k in ("region", "isp")
        ):
            raise ValueError("Invalid region or operator label")
    rules = cfg["keep_rules"]
    if not isinstance(rules, list) or len(rules) > 32:
        raise ValueError("Expected up to 32 retention rules")
    keys = set()
    for r in rules:
        if not isinstance(r, dict) or set(r) != {"peer", "region", "isp", "days"}:
            raise ValueError("Expected peer, region, isp, days")
        fields = tuple(r[k] for k in ("peer", "region", "isp"))
        if (
            any(not isinstance(x, str) or len(x) > 64 for x in fields)
            or not any(fields)
            or fields in keys
        ):
            raise ValueError("Invalid or duplicate retention filter")
        if r["peer"] and (
            len(r["peer"]) != 16 or any(c not in "0123456789abcdef" for c in r["peer"])
        ):
            raise ValueError("Use the private peer identifier shown in history")
        if type(r["days"]) is not int or not 0 <= r["days"] <= 3650:
            raise ValueError("Invalid retention days")
        keys.add(fields)
    return cfg


def digest(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()[:20]


def status():
    try:
        value = json.loads(STATUS.read_text())
    except (OSError, ValueError):
        return {"available": False, "flows": []}
    value["available"] = time.time() - value["time"] < 12
    if not value["available"]:
        value["flows"] = []
    return value


def peer_id(address, scope, salt):
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if scope == "group":
        return ""
    ident = (
        address
        if scope == "address"
        else ipaddress.ip_network(
            (address, 24 if address.version == 4 else 56), strict=False
        )
    )
    return hmac.new(salt, str(ident).encode(), hashlib.sha256).hexdigest()[:16]


def resolve_peer(value):
    if not isinstance(value, str) or len(value) > 45 or "%" in value:
        raise ValueError("Invalid IP address")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError("Invalid IP address") from None
    salt = bytes.fromhex((STORE / "peer.key").read_text())
    return {scope: peer_id(address, scope, salt) for scope in ("address", "prefix")}


def history(before=None, search="", revision=None):
    path = STORE / "history.sqlite3"
    if not path.exists():
        return {"rows": []}
    before = int(before or 2**62)
    if not isinstance(search, str) or len(search) > 96:
        raise ValueError("Invalid history filter")
    with sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=2) as db:
        db.row_factory = sqlite3.Row
        if revision is not None:
            if (
                not isinstance(revision, str)
                or len(revision) != 20
                or any(c not in "0123456789abcdef" for c in revision)
            ):
                raise ValueError("Invalid revision")
            row = db.execute(
                "SELECT settings FROM configs WHERE revision=?", (revision,)
            ).fetchone()
            return {"settings": json.loads(row[0]) if row else None}
        rows = db.execute(
            """SELECT id,ts,peer,region,isp,lanes,slot,params,mbps,retrans,rtt,limited,
                            normal_bytes,retry_bytes,brake_bytes,usable,revision,p10,loss_bin,speed_bin,flow,wnd
                            FROM samples WHERE id<? AND (instr(peer,?) OR instr(region,?) OR instr(isp,?))
                            ORDER BY id DESC LIMIT 20""",
            (before, search, search, search),
        ).fetchall()
        return {
            "rows": [dict(r) for r in rows],
            "next": rows[-1]["id"] if len(rows) == 20 else None,
        }
