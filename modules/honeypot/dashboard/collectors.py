import http.client
import ipaddress
import json
import logging
import os
import re
import sqlite3
import socket
import struct
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit

DB = Path(os.getenv("HP_DB", "/var/lib/honeypot/bans.db")).resolve()
METRICS = os.getenv("HP_METRICS")
STATUS = os.getenv("HP_STUB_STATUS")
MMDB = os.getenv("HP_MMDB")
PORTS = {int(port) for port in os.getenv("HP_TCP_PORTS", "").split(",") if port}
CLOSE_SOCKET = os.getenv("HP_CLOSE_SOCKET")
SLOTS = 2016
ROW = struct.Struct("=10Q")


def counters(now):
    if not METRICS:
        return []
    with open(METRICS, "rb") as f:
        raw = f.read(SLOTS * ROW.size + 1)
    if len(raw) != SLOTS * ROW.size:
        raise ValueError("invalid metrics file size")
    result = []
    end = now // 300
    for epoch in range(end - SLOTS + 1, end + 1):
        cells = ROW.unpack_from(raw, epoch % SLOTS * ROW.size)
        values = [n & 0xffffffff if n >> 32 == epoch else 0 for n in cells]
        if any(values):
            result.append([epoch * 300, *values])
    return result


def bans(now):
    # A short read transaction gives both queries the same WAL snapshot.
    with closing(sqlite3.connect(DB.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN")
        valid = " FROM bans WHERE flags & 7 AND (expires=0 OR expires>?) AND length(addr)=16"
        totals = db.execute("""
            SELECT count(*) FILTER (WHERE flags & 1 AND NOT flags & 16),
                   count(*) FILTER (WHERE flags & 17 = 17),
                   count(*) FILTER (WHERE flags & 2),
                   count(*) FILTER (WHERE flags & 4),
                   count(*) FILTER (WHERE flags & 3 AND substr(addr,1,12)=x'00000000000000000000ffff'),
                   count(*) FILTER (WHERE flags & 3 AND substr(addr,1,12)<>x'00000000000000000000ffff')
        """ + valid, (now,)).fetchone()
        counts = dict(zip(("auto", "protocol", "manual", "white", "v4", "v6"), totals))
        recent = []
        for addr, flags, expires, touched in db.execute(
                "SELECT addr,flags,expires,touched" + valid +
                " AND flags & 3 ORDER BY touched DESC, slot DESC LIMIT 200", (now,)):
            ip = ipaddress.IPv6Address(addr)
            recent.append(dict(ip=str(ip.ipv4_mapped or ip), flags=flags,
                               expires=expires, touched=touched))
    return dict(counts=counts, recent=recent)


def nginx():
    url = urlsplit(STATUS)
    if url.scheme != "http" or not url.hostname or url.username or url.query or url.fragment:
        raise ValueError("invalid stub_status endpoint")
    with closing(http.client.HTTPConnection(url.hostname, url.port, timeout=2)) as conn:
        conn.request("GET", url.path or "/")
        response = conn.getresponse()
        data = response.read(1024)
        if response.status != 200:
            raise ValueError("stub_status unavailable")
    match = re.fullmatch(
        rb"\s*Active connections:\s*(\d+)\s+server accepts handled requests\s+"
        rb"(\d+)\s+(\d+)\s+(\d+)\s+Reading:\s*(\d+)\s+Writing:\s*(\d+)\s+Waiting:\s*(\d+)\s*", data)
    if not match:
        raise ValueError("unexpected stub_status response")
    return dict(zip(("active", "accepts", "handled", "requests", "reading",
                     "writing", "waiting"), map(int, match.groups())))


def tcp_address(addr):
    packed = b"".join(struct.pack("=I", int(addr[i:i+8], 16))
                      for i in range(0, len(addr), 8))
    ip = ipaddress.ip_address(packed)
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def connections():
    rows = []
    total = 0
    for name in ("tcp", "tcp6"):
        path = Path("/proc/net") / name
        if name == "tcp6" and not path.exists():
            continue
        with path.open() as f:
            next(f, None)
            for line in f:
                fields = line.split()
                port = int(fields[1].split(":")[1], 16)
                if fields[3] != "01" or port not in PORTS:
                    continue
                total += 1
                if total > 200:
                    continue
                addr, remote = fields[2].split(":")
                local = fields[1].split(":")[0]
                tx, rx = fields[4].split(":")
                rows.append(dict(ip=tcp_address(addr), local=tcp_address(local),
                                 id=f"{fields[9]}-{fields[1]}-{fields[2]}",
                                 inode=int(fields[9]), family=name,
                                 port=port, remote=int(remote, 16),
                                 tx=int(tx, 16), rx=int(rx, 16)))
    return dict(total=total, rows=rows)


def close_connection(params, current, lock):
    if not CLOSE_SOCKET:
        return 403, {"error": "未启用关闭连接功能"}
    ident = params.get("id")
    with lock:
        row = current.get(ident) if isinstance(ident, str) else None
    if not row or not row["inode"]:
        return 409, {"error": "连接已变化，请刷新列表"}
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(4)
            sock.connect(CLOSE_SOCKET)
            sock.sendall(json.dumps(row).encode() + b"\n")
            with sock.makefile("rb") as reply:
                result = json.loads(reply.readline(1024))
    except (OSError, ValueError):
        return 503, {"error": "连接管理服务不可用"}
    if result.get("ok") is not True:
        return 409, {"error": "连接已结束或不属于可管理的 Nginx 连接"}
    logging.info("admin close TCP inode=%d port=%d", row["inode"], row["port"])
    return 200, {"ok": True}


def geography(rows):
    import maxminddb

    def label(obj):
        names = obj.get("names", {})
        return names.get("zh-CN") or names.get("en", "")

    locations = {}
    with maxminddb.open_database(MMDB) as reader:
        for address in {row["ip"] for row in rows}:
            if not ipaddress.ip_address(address).is_global:
                continue
            record = reader.get(address)
            if not record:
                continue
            region = [label(record.get("country", {}))]
            region.extend(label(place) for place in record.get("subdivisions", []))
            region.append(label(record.get("city", {})))
            point = record.get("location", {})
            locations[address] = dict(name=" · ".join(dict.fromkeys(filter(None, region))),
                                      lat=point.get("latitude"), lon=point.get("longitude"))
    return locations
