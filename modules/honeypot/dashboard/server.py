"""Read-only HoneyPot console. Every HTTP request uses mutual TLS."""
import http.client
import json
import logging
import os
import sqlite3
import ssl
import sys
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import control
from collectors import (CLOSE_SOCKET, METRICS, MMDB, PORTS, STATUS, bans, close_connection,
                        connections, counters, geography, nginx)

ROOT = Path(__file__).resolve().parent
HISTORY = deque(maxlen=361)
LOCK = threading.Lock()
CHANGED = threading.Event()
CURRENT = {}
CACHE = {}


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
                status, result = close_connection(params, CURRENT, LOCK)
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
