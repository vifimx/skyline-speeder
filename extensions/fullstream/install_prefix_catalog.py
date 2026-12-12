#!/usr/bin/python3
"""Install offline country, province and carrier prefix catalogs. Run on demand."""
import argparse
import concurrent.futures
import gzip
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import tempfile
import urllib.request
import zipfile

from routes import COUNTRY_SOURCE

DEST = Path("/var/lib/skyline-prefixes/catalog.json.gz")
PROVINCES = dict(zip(
    "11 12 13 14 15 21 22 23 31 32 33 34 35 36 37 41 42 43 44 45 46 50 51 52 53 54 61 62 63 64 65".split(),
    "北京 天津 河北 山西 内蒙古 辽宁 吉林 黑龙江 上海 江苏 浙江 安徽 福建 江西 山东 河南 湖北 湖南 广东 广西 海南 重庆 四川 贵州 云南 西藏 陕西 甘肃 青海 宁夏 新疆".split()))
CARRIERS = {"中国移动": "cmcc", "中国电信": "chinanet", "中国联通": "unicom"}


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Skyline-prefix-catalog"})
    with urllib.request.urlopen(req, timeout=45) as res:
        return res.read()


def ref(repo, branch):
    try:
        return json.loads(fetch(f"https://api.github.com/repos/{repo}/commits/{branch}"))["sha"]
    except urllib.error.HTTPError as err:
        if err.code not in (403, 429):
            raise
        output = subprocess.check_output(["git", "ls-remote", "https://github.com/" + repo + ".git",
                                          "refs/heads/" + branch], text=True, timeout=45)
        return output.split()[0]


def add_countries(doc, archive, destination):
    with zipfile.ZipFile(archive) as z:
        root = z.namelist()[0].split("/", 1)[0]
        m = re.fullmatch(r"country-ip-blocks-([a-f0-9]{40})", root)
        if not m:
            raise ValueError("Country archive must identify a full Git commit")
        sha = m[1]
        codes = set()
        with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as f:
            tmp = Path(f.name)
        try:
            db = sqlite3.connect(tmp)
            try:
                db.execute("CREATE TABLE prefixes (af INTEGER, addr BLOB, plen INTEGER, code TEXT, "
                           "PRIMARY KEY(af,addr,plen)) WITHOUT ROWID")
                for path in z.namelist():
                    item = re.fullmatch(re.escape(root) + r"/country/([a-z]{2})/ipv([46])-aggregated\.txt", path)
                    if not item or item[1] == "cn":
                        continue
                    code = item[1].upper()
                    rows = []
                    for line in z.read(path).decode().splitlines():
                        if not line or line.startswith("#"):
                            continue
                        net = ipaddress.ip_network(line)
                        if net.version != int(item[2]):
                            raise ValueError("Unexpected address family in " + path)
                        rows.append((net.version, net.network_address.packed, net.prefixlen, code))
                    if rows:
                        codes.add(code)
                        db.executemany("INSERT INTO prefixes VALUES(?,?,?,?) ON CONFLICT(af,addr,plen) "
                                       "DO UPDATE SET code='' WHERE code<>excluded.code", rows)
                if not {"US","JP","SG","DE"} <= codes:
                    raise ValueError("Incomplete country archive")
                db.commit()
            finally:
                db.close()
            os.replace(tmp, destination.with_name("countries-" + sha + ".sqlite"))
        finally:
            tmp.unlink(missing_ok=True)
    doc["sources"][COUNTRY_SOURCE] = sha
    doc["countries"] = sorted(codes)


def domestic_catalog():
    refs = {repo: ref(repo, branch) for repo, branch in
            [("metowolf/iplist", "master"), ("gaoyifan/china-operator-ip", "ip-lists")]}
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
    return doc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", type=Path, default=DEST)
    parser.add_argument("--countries-only", action="store_true", help="reuse the installed province/carrier catalog")
    parser.add_argument("--country-archive", type=Path, help="local ipverse archive from a full commit SHA")
    args = parser.parse_args()
    dest = args.destination
    dest.parent.mkdir(parents=True, exist_ok=True)
    if args.countries_only:
        with gzip.open(dest, "rt", encoding="utf-8") as src:
            doc = json.load(src)
    else:
        doc = domestic_catalog()
    archive = args.country_archive
    if not archive:
        sha = ref(COUNTRY_SOURCE, "master")
        archive = io.BytesIO(fetch(f"https://codeload.github.com/{COUNTRY_SOURCE}/zip/{sha}"))
    add_countries(doc, archive, dest)
    with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as out:
        tmp = Path(out.name)
    try:
        with tmp.open("wb") as out:
            out.write(gzip.compress(json.dumps(doc, ensure_ascii=False).encode()))
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, dest)
    finally:
        tmp.unlink(missing_ok=True)
    print(f"Installed {len(doc['countries'])} country/territory labels, {len(doc['regions'])} provinces "
          f"and {len(doc['isps'])} carriers. Reapply routing rules to use this catalog.")


if __name__ == "__main__":
    main()
