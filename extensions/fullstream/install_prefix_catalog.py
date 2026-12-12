#!/usr/bin/python3
"""Install an offline Chinese province and carrier prefix catalog. Run on demand."""
import concurrent.futures
import gzip
import ipaddress
import json
import os
from pathlib import Path
import tempfile
import urllib.request

DEST = Path("/var/lib/skyline-prefixes/catalog.json.gz")
PROVINCES = dict(zip(
    "11 12 13 14 15 21 22 23 31 32 33 34 35 36 37 41 42 43 44 45 46 50 51 52 53 54 61 62 63 64 65".split(),
    "北京 天津 河北 山西 内蒙古 辽宁 吉林 黑龙江 上海 江苏 浙江 安徽 福建 江西 山东 河南 湖北 湖南 广东 广西 海南 重庆 四川 贵州 云南 西藏 陕西 甘肃 青海 宁夏 新疆".split()))
CARRIERS = {"中国移动": "cmcc", "中国电信": "chinanet", "中国联通": "unicom"}


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Skyline-prefix-catalog"})
    with urllib.request.urlopen(req, timeout=45) as res:
        return res.read()


def main():
    refs = {repo: json.loads(fetch(f"https://api.github.com/repos/{repo}/commits/{branch}"))["sha"]
            for repo, branch in [("metowolf/iplist", "master"), ("gaoyifan/china-operator-ip", "ip-lists")]}
    def source(repo, file):
        return f"https://raw.githubusercontent.com/{repo}/{refs[repo]}/{file}"
    files = [("regions", name, source("metowolf/iplist", f"data/cncity/{code}0000.txt"))
             for code, name in PROVINCES.items()]
    files.extend(("isps", name, source("gaoyifan/china-operator-ip", code + suffix))
                 for name, code in CARRIERS.items() for suffix in (".txt", "6.txt"))
    def read_file(item):
        dim, name, url = item
        networks = [str(ipaddress.ip_network(line)) for line in fetch(url).decode().splitlines() if line.strip()]
        if not networks:
            raise ValueError("Empty catalog source: " + url)
        return dim, name, networks
    doc = {"sources": refs, "regions": {}, "isps": {}}
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        for dim, name, nets in pool.map(read_file, files):
            doc[dim].setdefault(name, []).extend(nets)
    DEST.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=DEST.parent, delete=False) as out:
        try:
            out.write(gzip.compress(json.dumps(doc, ensure_ascii=False).encode()))
            out.flush()
            os.fsync(out.fileno())
            os.replace(out.name, DEST)
        finally:
            Path(out.name).unlink(missing_ok=True)
    print(f"Installed {len(doc['regions'])} regions and {len(doc['isps'])} carriers. Reapply routing rules to use this catalog.")


if __name__ == "__main__":
    main()
