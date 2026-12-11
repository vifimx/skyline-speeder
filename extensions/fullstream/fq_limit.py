#!/usr/bin/python3
"""Set the per-flow skb limit of the configured mq/fq layout."""
import json, os, re, subprocess, tomllib
from pathlib import Path

def interface():
    with open("/etc/skyline-speeder/speeder.toml","rb") as stream:
        return tomllib.load(stream)["runtime"]["tc_interface"]

def tc(*args):
    return subprocess.check_output(["/usr/sbin/tc",*args], text=True)
def snapshot():
    return json.loads(tc("-s","-j","qdisc","show","dev",interface()))
def leaves(rows):
    return [r for r in rows if r.get("parent") and r["kind"]!="clsact"]
def channels():
    try:
        proc = subprocess.run(["ethtool", "-l", interface()], capture_output=True,
                              text=True, env={**os.environ, "LC_ALL": "C"}, timeout=8)
    except FileNotFoundError:
        return None, None
    vals = re.findall(r"(?m)^Combined:\s*([0-9]+)[ \t]*$", proc.stdout)
    return (int(vals[1]), int(vals[0])) if len(vals) == 2 else (None, None)

def set_channels(count):
    current, maximum = channels()
    if current == count:
        return
    if type(count) is not int or not maximum or not 1 <= count <= maximum:
        raise ValueError("Invalid combined queue count")
    before = snapshot()
    if not any(r.get("root") and r["kind"] == "mq" for r in before):
        raise RuntimeError("Combined channels require mq root")
    prior = {r["parent"] for r in leaves(before)}
    subprocess.run(["ethtool", "-L", interface(), "combined", str(count)], check=True, timeout=10)
    if channels()[0] != count:
        raise RuntimeError("Channel count verification failed")
    for row in leaves(snapshot()):
        if row["parent"] not in prior and (row["kind"] != "fq" or row["handle"] == "0:"):
            idx = int(row["parent"].split(":")[1], 16)
            tc("qdisc", "replace", "dev", interface(), "parent", row["parent"],
               "handle", f"{256+idx:x}:", "fq")

def apply(limit):
    before=snapshot()
    root=next(r for r in before if r.get("root"))
    children=leaves(before)
    if root["kind"]!="mq" or not children or any(r["kind"]!="fq" for r in children):
        raise RuntimeError("Unexpected transmit queue topology")
    if not 1 <= limit <= min(r["options"]["limit"] for r in children):
        raise ValueError("Per-flow limit must fit each fq packet limit")
    if all(r["options"]["flow_limit"]==limit for r in children): return
    implicit=root["handle"]=="0:"
    previous={r["parent"].split(":")[1]:r["options"]["flow_limit"] for r in children}
    try:
        if implicit:
            tc("qdisc","replace","dev",interface(),"root","handle","1:","mq")
            for idx in previous:
                tc("qdisc","replace","dev",interface(),"parent","1:"+idx,"handle",hex(0x100+int(idx,16))[2:]+":","fq","flow_limit",str(limit))
        else:
            for r in children:
                tc("qdisc","change","dev",interface(),"parent",r["parent"],"handle",r["handle"],"fq","flow_limit",str(limit))
        actual=leaves(snapshot())
        if len(actual)!=len(children) or any(r["kind"]!="fq" or r["options"]["flow_limit"]!=limit for r in actual):
            raise RuntimeError("Queue verification failed")
    except BaseException:
        if implicit:
            current=next(r for r in snapshot() if r.get("root"))
            if current["kind"]=="mq" and current["handle"]=="1:":
                tc("qdisc","del","dev",interface(),"root")
        else:
            for r in children:
                tc("qdisc","change","dev",interface(),"parent",r["parent"],"handle",r["handle"],"fq","flow_limit",str(r["options"]["flow_limit"]))
        raise
if __name__=="__main__":
    import argparse, fcntl, tempfile
    parser=argparse.ArgumentParser()
    parser.add_argument("value",help="positive packet count, or boot")
    parser.add_argument("--save",action="store_true")
    args=parser.parse_args()
    config=Path("/etc/skyline-speeder/fq-flow-limit")
    with open("/run/lock/vps-fq-flow-limit.lock","w") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        value=(config.read_text().strip() if config.exists() else "100") if args.value=="boot" else args.value
        if not value.isascii() or not value.isdigit() or int(value) < 1: raise ValueError("Unexpected configured flow limit")
        if args.value == "boot":
            path = config.with_name("fq-channels")
            if path.exists():
                set_channels(int(path.read_text()))
        if args.save:
            previous=config.read_text() if config.exists() else None
            fd,tmp=tempfile.mkstemp(dir=config.parent)
            try:
                with os.fdopen(fd,"w") as f: f.write(value+"\n")
                os.replace(tmp,config)
                try: apply(int(value))
                except BaseException:
                    if previous is None: config.unlink()
                    else: config.write_text(previous)
                    raise
            finally:
                Path(tmp).unlink(missing_ok=True)
        else: apply(int(value))
        print([(r["parent"],r["options"]["flow_limit"]) for r in leaves(snapshot())])
