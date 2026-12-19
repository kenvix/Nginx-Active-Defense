import contextlib
import http.client
import http.server
import ipaddress
import json
import os
import socket
import sqlite3
import ssl
import struct
import subprocess as sp
import sys
import tempfile
import threading
import time
from pathlib import Path


os.nice(19)
server = Path(__file__).resolve().parents[1] / "dashboard" / "server.py"
if not server.is_file():
    raise SystemExit(f"missing dashboard server: {server}")
root = Path(tempfile.mkdtemp(prefix="hp-dashboard-test-"))


def openssl(*args):
    sp.run(["openssl", *map(str, args)], stdout=sp.DEVNULL, stderr=sp.PIPE, check=True)


def make_ca(name):
    key, cert = root / f"{name}.key", root / f"{name}.pem"
    openssl("req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes", "-days", "1",
            "-subj", f"/CN={name}", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", key, "-out", cert)
    return key, cert


def make_identity(name, ca, usage):
    key, csr, cert = (root / f"{name}.{suffix}" for suffix in ("key", "csr", "pem"))
    openssl("req", "-new", "-newkey", "rsa:2048", "-sha256", "-nodes", "-subj", f"/CN={name}",
            "-keyout", key, "-out", csr)
    extensions = root / f"{name}.ext"
    text = f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage={usage}\n"
    if usage == "serverAuth":
        text += "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
    extensions.write_text(text, encoding="ascii")
    openssl("x509", "-req", "-in", csr, "-CA", ca[1], "-CAkey", ca[0], "-CAcreateserial",
            "-days", "1", "-sha256", "-extfile", extensions, "-out", cert)
    return key, cert


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def request(port, context, path="/", method="GET", headers=None, body=None):
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=4)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        return response.status, {k.lower(): v for k, v in response.getheaders()}, response.read()
    finally:
        conn.close()


def no_store(fields):
    assert "no-store" in fields.get("cache-control", "").lower(), fields


def snapshot(port, context):
    status, fields, body = request(port, context, "/api/snapshot")
    assert status == 200 and "application/json" in fields.get("content-type", ""), (status, fields, body)
    no_store(fields)
    data = json.loads(body)
    assert abs(int(time.time()) - data["generated"]) < 60, data
    return data


def rejected_tls(port, context, path="/api/snapshot"):
    try:
        result = request(port, context, path)
    except (ssl.SSLError, ConnectionResetError, BrokenPipeError, http.client.RemoteDisconnected):
        return
    raise AssertionError(("client certificate was accepted", result))


def reject_plaintext(port):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        try:
            conn.request("GET", "/api/snapshot")
            response = conn.getresponse()
            assert response.status >= 400, (response.status, response.read())
        except (ssl.SSLError, ConnectionResetError, BrokenPipeError, http.client.RemoteDisconnected):
            pass
    finally:
        conn.close()


@contextlib.contextmanager
def service(env, context, credentials=None):
    port = int(env["HP_PORT"])
    log = root / f"service-{port}.log"
    with log.open("wb") as output:
        proc = sp.Popen([sys.executable, str(server)], env=env, stdout=output, stderr=output,
                        **(credentials or {}))
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError(("dashboard exited", proc.returncode, log.read_text()))
                try:
                    status, _, _ = request(port, context, "/")
                    api_status, _, _ = request(port, context, "/api/snapshot")
                    if status == 200 and api_status == 200:
                        break
                except (ConnectionRefusedError, ConnectionResetError, ssl.SSLError,
                        http.client.RemoteDisconnected):
                    pass
                time.sleep(0.03)
            else:
                raise RuntimeError(("dashboard startup timed out", log.read_text()))
            yield port
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=10)
            except sp.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


def packed(address):
    ip = ipaddress.ip_address(address)
    return ip.packed if ip.version == 6 else ipaddress.IPv6Address("::ffff:" + address).packed


def seed_database(now):
    records = [
        ("192.0.2.1", 1, 0, now - 1),
        ("2001:db8::2", 9, now + 3600, now - 2),
        ("192.0.2.3", 17, 0, now - 3),
        ("2001:db8::4", 25, 0, now - 4),
        ("192.0.2.5", 2, 0, now - 5),
        ("2001:db8::6", 2, now + 1800, now - 6),
        ("192.0.2.7", 4, 0, now - 7),
        ("2001:db8::8", 4, 0, now - 8),
        ("192.0.2.9", 1, now - 1, now - 9),
        ("2001:db8::10", 17, now - 1, now - 10),
        ("192.0.2.11", 2, now - 1, now - 11),
        ("2001:db8::12", 4, now - 1, now - 12),
    ]
    db = root / "bans.db"
    with sqlite3.connect(db) as conn:
        conn.execute("CREATE TABLE bans(slot INTEGER PRIMARY KEY,addr BLOB,flags INTEGER,expires INTEGER,touched INTEGER)")
        conn.executemany("INSERT INTO bans VALUES(?,?,?,?,?)", (
            (slot, packed(address), flags, expires, touched)
            for slot, (address, flags, expires, touched) in enumerate(records, 1)))
    conn.close()
    return db, records


def metrics_file(slot):
    data = bytearray(2016 * 10 * 8)
    for bucket, counts in ((slot, range(1, 11)), (slot - 1, range(11, 21)),
                           (slot - 2018, range(21, 31))):
        for column, count in enumerate(counts):
            offset = ((bucket % 2016) * 10 + column) * 8
            struct.pack_into("=Q", data, offset, (bucket << 32) | count)
    path = root / "metrics.bin"
    path.write_bytes(data)
    return path


class StubStatus(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = (b"Active connections: 3 \nserver accepts handled requests\n"
                b" 123 122 456 \nReading: 1 Writing: 1 Waiting: 1 \n")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def context(identity=None):
    ctx = ssl.create_default_context(cafile=str(ca[1]))
    if identity:
        ctx.load_cert_chain(str(identity[1]), str(identity[0]))
    return ctx


def setup_tls():
    global ca, other_ca, server_key, server_cert, client_key, client_cert
    global wrong_key, wrong_cert, valid, absent, wrong
    ca, other_ca = make_ca("test-ca"), make_ca("other-ca")
    server_key, server_cert = make_identity("localhost", ca, "serverAuth")
    client_key, client_cert = make_identity("client", ca, "clientAuth")
    wrong_key, wrong_cert = make_identity("wrong-client", other_ca, "clientAuth")
    valid = context((client_key, client_cert))
    absent = context()
    wrong = context((wrong_key, wrong_cert))


def main():
    setup_tls()
    now = int(time.time())
    db, records = seed_database(now)
    slot = now // 300
    metrics = metrics_file(slot)
    base_env = dict(os.environ, HP_TLS_CERT=str(server_cert), HP_TLS_KEY=str(server_key),
                    HP_CLIENT_CA=str(ca[1]), HP_DB=str(db), HP_BIND="127.0.0.1", HP_PORT=str(free_port()))
    for name in ("HP_METRICS", "HP_STUB_STATUS", "HP_TCP_PORTS", "HP_MMDB"):
        base_env.pop(name, None)

    for name in ("HP_TLS_CERT", "HP_TLS_KEY", "HP_CLIENT_CA"):
        for missing_value in (None, ""):
            env = dict(base_env)
            if missing_value is None:
                env.pop(name)
            else:
                env[name] = missing_value
            result = sp.run([sys.executable, str(server)], env=env, capture_output=True, timeout=5)
            assert result.returncode != 0, (name, missing_value, result.stdout, result.stderr)

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), StubStatus) as stub, contextlib.ExitStack() as sockets:
        listener = sockets.enter_context(socket.socket())
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        tcp_port = listener.getsockname()[1]
        client = sockets.enter_context(socket.create_connection(("127.0.0.1", tcp_port)))
        accepted, _ = listener.accept()
        sockets.enter_context(accepted)
        client.sendall(b"dashboard test")
        remote_port = client.getsockname()[1]
        thread = threading.Thread(target=stub.serve_forever, daemon=True)
        thread.start()
        try:
            configured = dict(base_env, HP_METRICS=str(metrics), HP_TCP_PORTS=str(tcp_port),
                              HP_STUB_STATUS=f"http://127.0.0.1:{stub.server_port}/status")
            with service(configured, valid) as port:
                rejected_tls(port, absent)
                rejected_tls(port, wrong)
                rejected_tls(port, absent, "/theme.js")
                rejected_tls(port, wrong, "/theme.js")
                reject_plaintext(port)
                status, fields, body = request(port, valid, "/")
                assert status == 200 and "text/html" in fields.get("content-type", "") and body, (status, fields)
                no_store(fields)
                head_status, head_fields, head_body = request(port, valid, "/", "HEAD")
                assert head_status == 200 and head_body == b"", (head_status, head_fields, head_body)
                no_store(head_fields)
                assert int(head_fields["content-length"]) == len(body), head_fields
                status, fields, body = request(port, valid, "/theme.js")
                assert status == 200 and "javascript" in fields.get("content-type", "") and body, (status, fields)
                no_store(fields)
                head_status, head_fields, head_body = request(port, valid, "/theme.js", "HEAD")
                assert head_status == 200 and head_body == b"", (head_status, head_fields, head_body)
                assert int(head_fields["content-length"]) == len(body), head_fields
                no_store(head_fields)
                status, fields, body = request(port, valid, "/unknown")
                assert status == 404, (status, fields, body)
                no_store(fields)
                status, fields, body = request(port, valid, "/unknown", "HEAD")
                assert status == 404 and body == b"", (status, fields, body)
                no_store(fields)
                status, fields, body = request(port, valid, "/api/snapshot", "HEAD")
                assert status == 200 and body == b"", (status, fields, body)
                no_store(fields)
                assert int(fields["content-length"]) > 0, fields

                data = snapshot(port, valid)
                assert data["counts"] == {"auto": 2, "protocol": 2, "manual": 2, "white": 2, "v4": 3, "v6": 3}, data
                expected = [{"ip": ip, "flags": flags, "expires": expires, "touched": touched}
                            for ip, flags, expires, touched in records[:6]]
                assert data["recent"] == expected, data["recent"]
                assert data["nginx"] == {"active": 3, "accepts": 123, "handled": 122, "requests": 456,
                                         "reading": 1, "writing": 1, "waiting": 1}, data["nginx"]
                assert data["connections"] == "ok", data
                tcp = data["tcp"]
                assert tcp["total"] == 1 and len(tcp["rows"]) == 1, tcp
                row = tcp["rows"][0]
                assert (row["ip"], row["port"], row["remote"]) == ("127.0.0.1", tcp_port, remote_port), row
                assert isinstance(row["tx"], int) and row["tx"] >= 0, row
                assert isinstance(row["rx"], int) and row["rx"] >= 0, row
                buckets = data["buckets"]
                assert all(len(row) == 11 and all(isinstance(value, int) for value in row) for row in buckets), buckets
                by_time = {row[0]: row[1:] for row in buckets}
                assert by_time[slot * 300] == list(range(1, 11)), by_time
                assert by_time[(slot - 1) * 300] == list(range(11, 21)), by_time
                assert not any(by_time.get((slot - 2018) * 300, [])), by_time

            extra = [(str(ipaddress.IPv4Address(int(ipaddress.IPv4Address("198.18.0.1")) + i)),
                      1, 0, now - 20 - i) for i in range(205)]
            with sqlite3.connect(db) as conn:
                conn.executemany("INSERT INTO bans VALUES(?,?,?,?,?)", (
                    (slot_id, packed(ip), flags, expires, touched)
                    for slot_id, (ip, flags, expires, touched) in enumerate(extra, 100)))
            conn.close()
            with service(dict(base_env, HP_PORT=str(free_port())), valid) as port:
                data = snapshot(port, valid)
                assert data["counts"] == {"auto": 207, "protocol": 2, "manual": 2, "white": 2,
                                          "v4": 208, "v6": 3}, data["counts"]
                assert len(data["recent"]) == 200, len(data["recent"])
                permitted = {ip: (flags, expires, touched) for ip, flags, expires, touched in records[:6] + extra}
                for row in data["recent"]:
                    assert row["ip"] in permitted, row
                    assert (row["flags"], row["expires"], row["touched"]) == permitted[row["ip"]], row
                assert data["buckets"] == [] and data["nginx"] is None, data
                assert data["tcp"] is None and data["connections"] == "off", data

            with socket.socket() as unavailable:
                unavailable.bind(("127.0.0.1", 0))
                missing_db = root / "missing.db"
                missing_metrics = root / "missing.metrics"
                missing_mmdb = root / "missing.mmdb"
                broken = dict(base_env, HP_PORT=str(free_port()), HP_DB=str(missing_db),
                              HP_METRICS=str(missing_metrics), HP_MMDB=str(missing_mmdb),
                              HP_STUB_STATUS=f"http://127.0.0.1:{unavailable.getsockname()[1]}/status")
                with service(broken, valid) as port:
                    data = snapshot(port, valid)
                    assert data["database"] == "error" and data["counts"] is None, data
                    assert data["recent"] == [] and data["saved"] is None, data
                    assert data["metrics"] == data["status"] == data["geoip"] == "error", data
                    assert data["buckets"] == [] and data["nginx"] is None and data["geo"] == {}, data
                assert not any(path.exists() for path in (missing_db, missing_metrics, missing_mmdb))

            denied_db, denied_metrics = root / "denied.db", root / "denied.metrics"
            with sqlite3.connect(denied_db) as conn:
                conn.execute("CREATE TABLE bans(slot INTEGER PRIMARY KEY,addr BLOB,flags INTEGER,expires INTEGER,touched INTEGER)")
            conn.close()
            denied_metrics.write_bytes(b"unreadable")
            denied_db.chmod(0)
            denied_metrics.chmod(0)
            credentials = None
            if os.getuid() == 0:
                import pwd
                nobody = pwd.getpwnam("nobody")
                root.chmod(0o711)
                os.chown(server_key, nobody.pw_uid, nobody.pw_gid)
                credentials = dict(user=nobody.pw_uid, group=nobody.pw_gid, extra_groups=())
            denied = dict(base_env, HP_PORT=str(free_port()), HP_DB=str(denied_db), HP_METRICS=str(denied_metrics))
            with service(denied, valid, credentials) as port:
                data = snapshot(port, valid)
                assert data["database"] == "error" and data["counts"] is None, data
                assert data["metrics"] == "error" and data["buckets"] == [], data
        finally:
            stub.shutdown()

    print(f"PASS dashboard TLS, configuration, HTTP responses, bans, metrics and Nginx status, {root}")


if __name__ == "__main__":
    main()
