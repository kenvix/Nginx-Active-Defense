"""Read-only HoneyPot console. Every HTTP request uses mutual TLS."""
import http.client
import ipaddress
import json
import logging
import os
import re
import sqlite3
import socket
import ssl
import struct
import sys
import threading
import time
from collections import deque
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import control

ROOT = Path(__file__).resolve().parent
DB = Path(os.getenv("HP_DB", "/var/lib/honeypot/bans.db")).resolve()
METRICS = os.getenv("HP_METRICS")
STATUS = os.getenv("HP_STUB_STATUS")
MMDB = os.getenv("HP_MMDB")
PORTS = {int(port) for port in os.getenv("HP_TCP_PORTS", "").split(",") if port}
HISTORY = deque(maxlen=361)
LOCK = threading.Lock()
CHANGED = threading.Event()
CLOSE_SOCKET = os.getenv("HP_CLOSE_SOCKET")
CURRENT = {}
CACHE = {}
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
            next(f)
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


def close_connection(params):
    if not CLOSE_SOCKET:
        return 403, {"error": "未启用关闭连接功能"}
    ident = params.get("id")
    with LOCK:
        row = CURRENT.get(ident) if isinstance(ident, str) else None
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


def sample():
    due = 0
    geo_error = None
    while True:
        now = int(time.time())
        result = dict(generated=now, nginx=None, metrics="off", buckets=[],
                      tcp=None, connections="off", geo={}, geoip="off",
                      status="off", database="ok")
        if STATUS:
            try:
                result["nginx"] = nginx()
                result["status"] = "ok"
            except (OSError, ValueError, http.client.HTTPException):
                result["status"] = "error"
            HISTORY.append([now, result["nginx"]])
        if METRICS:
            try:
                result["buckets"] = counters(now)
                result["metrics"] = "ok"
            except (OSError, ValueError):
                result["metrics"] = "error"
        if time.monotonic() >= due:
            try:
                records = bans(now)
                records["saved"] = now
            except (OSError, sqlite3.Error, ValueError, TypeError):
                records = dict(counts=None, recent=[], saved=None)
            due = time.monotonic() + 30
        result.update(records)
        if PORTS:
            try:
                result["tcp"] = connections()
                result["connections"] = "ok"
            except (OSError, ValueError, IndexError, StopIteration):
                result["connections"] = "error"
        if MMDB:
            try:
                peers = result["tcp"]["rows"] if result["tcp"] else []
                result["geo"] = geography(records["recent"] + peers)
                result["geoip"] = "ok"
                geo_error = None
            except Exception as exc:
                if geo_error != str(exc):
                    print(f"GeoIP unavailable: {exc}", file=sys.stderr)
                    geo_error = str(exc)
                result["geoip"] = "error"
        if not records["counts"]:
            result["database"] = "error"
        result["history"] = list(HISTORY)
        result["pause_until"] = control.pause_until()
        payload = json.dumps(result, separators=(",", ":")).encode()
        with LOCK:
            CURRENT.clear()
            if result["tcp"]:
                CURRENT.update((row["id"], row) for row in result["tcp"]["rows"])
            CACHE["/api/snapshot"] = ("application/json", payload)
        if CHANGED.wait(10):
            CHANGED.clear()
            time.sleep(.4)
            due = 0


class Handler(BaseHTTPRequestHandler):
    server_version = "HoneyPot"
    sys_version = ""

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def do_HEAD(self):
        self.do_GET()

    def reply(self, status, obj):
        payload = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def do_POST(self):
        if self.path != "/api/control":
            return self.send_error(404)
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 1024 or self.headers.get("Transfer-Encoding"):
                raise ValueError("请求格式不正确")
            body = self.rfile.read(length)
            if (not control.authorized(self) or
                    self.headers.get("X-HP-CSRF") != control.TOKEN or
                    self.headers.get("Sec-Fetch-Site", "same-origin") != "same-origin"):
                return self.reply(403, {"error": "没有管理权限或页面已过期，请刷新后重试"})
            if self.headers.get_content_type() != "application/json":
                raise ValueError("请求格式不正确")
            params = json.loads(body)
            if isinstance(params, dict) and params.get("action") == "close":
                status, result = close_connection(params)
            else:
                status, result = control.execute(params)
        except (json.JSONDecodeError, UnicodeError, RecursionError):
            return self.reply(400, {"error": "请求格式不正确"})
        except ValueError as exc:
            return self.reply(400, {"error": str(exc)})
        if status == 200 and params["action"] != "check":
            CHANGED.set()
        self.reply(status, result)

    def do_GET(self):
        if self.path == "/api/session":
            admin = control.authorized(self)
            return self.reply(200, {"admin": admin, "csrf": control.TOKEN if admin else "",
                                    "pause": admin and control.deadline is not None,
                                    "close": admin and bool(CLOSE_SOCKET)})
        with LOCK:
            asset = CACHE.get(self.path)
        if not asset:
            self.send_error(503 if self.path == "/api/snapshot" else 404)
            return
        mime, body = asset
        self.send_response(200)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Security-Policy", "default-src 'self'; object-src 'none'; "
                         "frame-ancestors 'none'; base-uri 'none'; form-action 'none'; "
                         "style-src 'self' 'unsafe-inline'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)


class Console(ThreadingHTTPServer):
    # Negotiate TLS inside a bounded worker, never on the accept thread.
    slots = threading.BoundedSemaphore(24)

    def process_request(self, request, address):
        if not self.slots.acquire(False):
            self.close_request(request)
            return
        try:
            super().process_request(request, address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            request.settimeout(5)
            with self.tls.wrap_socket(request, server_side=True) as session:
                self.finish_request(session, address)
        except OSError:
            pass
        finally:
            self.close_request(request)
            self.slots.release()


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.verify_mode = ssl.CERT_REQUIRED
    tls.load_cert_chain(os.environ["HP_TLS_CERT"], os.environ["HP_TLS_KEY"], password="")
    tls.load_verify_locations(cafile=os.environ["HP_CLIENT_CA"])
    for name, mime in (("index.html", "text/html"), ("land.json", "application/json"),
                       ("app.js", "text/javascript"), ("theme.js", "text/javascript"),
                       ("style.css", "text/css")):
        CACHE["/" if name == "index.html" else "/" + name] = (mime, (ROOT / name).read_bytes())
    bind = os.getenv("HP_BIND", "127.0.0.1")
    with Console((bind, int(os.getenv("HP_PORT", "9443"))), Handler) as server:
        server.tls = tls
        threading.Thread(target=sample, daemon=True).start()
        print(f"HoneyPot mTLS https://{bind}:{server.server_port}", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except (KeyError, OSError, ValueError) as error:
        sys.exit(f"Console startup failed: {error}")
