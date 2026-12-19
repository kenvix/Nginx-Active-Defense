import argparse
import json
import os
import re
import socket
import socketserver
import struct
import subprocess as sp
import threading
import time
from pathlib import Path
from urllib.parse import quote

import dashboard as kit


os.nice(19)
parser = argparse.ArgumentParser()
parser.add_argument("nginx_source", nargs="?", type=Path)
args = parser.parse_args()
ctl_path = os.getenv("HP_CTL")
if not ctl_path and args.nginx_source:
    ctl_path = str(args.nginx_source.resolve() / "objs" / "honeypotctl")
if not ctl_path or not Path(ctl_path).is_file():
    parser.error("set HP_CTL or supply NGINX_SOURCE_DIRECTORY containing objs/honeypotctl")
ctl = Path(ctl_path).resolve()


def json_request(port, identity, path, method="GET", headers=None, body=None, expected=200):
    status, fields, payload = kit.request(port, identity, path, method, headers, body)
    kit.no_store(fields)
    assert status == expected, (path, method, expected, status, fields, payload)
    assert "application/json" in fields.get("content-type", ""), fields
    return json.loads(payload)


def forwarded(cert):
    return {"X-HP-Client-Cert": quote(cert.read_text(encoding="ascii"), safe="")}


def session(port, identity, cert=None, admin=False):
    headers = forwarded(cert) if cert else None
    result = json_request(port, identity, "/api/session", headers=headers)
    assert result["admin"] is admin and isinstance(result["csrf"], str), result
    assert bool(result["csrf"]) is admin, result
    return result["csrf"]


def control(port, identity, token, params, cert=None, expected=200, extra_headers=None):
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["X-HP-CSRF"] = token
    if cert:
        headers.update(forwarded(cert))
    headers.update(extra_headers or {})
    body = params if isinstance(params, bytes) else json.dumps(params).encode()
    return json_request(port, identity, "/api/control", "POST", headers, body, expected)


def test_close_socket(env, viewer):
    received = []

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            line = self.rfile.readline(4097)
            assert line.endswith(b"\n") and len(line) <= 4096, line
            received.append(json.loads(line))
            self.wfile.write(json.dumps({"ok": self.server.connection_alive}).encode() + b"\n")

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        tcp_port = listener.getsockname()[1]
        with socket.create_connection(("127.0.0.1", tcp_port)) as client:
            accepted, _ = listener.accept()
            with accepted:
                inode = os.fstat(accepted.fileno()).st_ino
                remote = client.getsockname()[1]
                path = str(kit.root / "close.sock")
                with socketserver.UnixStreamServer(path, Handler) as mock:
                    mock.connection_alive = True
                    thread = threading.Thread(target=mock.serve_forever, daemon=True)
                    thread.start()
                    try:
                        close_env = dict(env, HP_PORT=str(kit.free_port()), HP_TCP_PORTS=str(tcp_port),
                                         HP_CLOSE_SOCKET=path)
                        with kit.service(close_env, kit.valid) as port:
                            token = session(port, kit.valid, admin=True)
                            tcp = kit.snapshot(port, kit.valid)["tcp"]
                            assert tcp["total"] == 1 and len(tcp["rows"]) == 1, tcp
                            row = tcp["rows"][0]
                            assert isinstance(row["id"], str) and row["id"], row
                            assert (row["inode"], row["port"], row["remote"], row["ip"]) == (
                                inode, tcp_port, remote, "127.0.0.1"), row
                            action = {"action": "close", "id": row["id"]}
                            control(port, viewer, token, action, expected=403)
                            control(port, kit.valid, None, action, expected=403)
                            control(port, kit.valid, "incorrect", action, expected=403)
                            control(port, kit.valid, token, {"action": "close", "id": "unknown"}, expected=409)
                            assert not received, received
                            result = control(port, kit.valid, token, action)
                            assert result["ok"] is True, result
                            assert len(received) == 1, received
                            message = received[0]
                            assert (message["inode"], message["port"], message["remote"], message["ip"]) == (
                                inode, tcp_port, remote, "127.0.0.1"), message
                            mock.connection_alive = False
                            client.shutdown(socket.SHUT_RDWR)
                            client.close()
                            accepted.close()
                            control(port, kit.valid, token, action, expected=409)
                    finally:
                        mock.shutdown()
                        thread.join()


def test_pause_file(env, viewer):
    path = kit.root / "pause"
    path.write_bytes(struct.pack("=I", 0))
    pause_env = dict(env, HP_PAUSE_FILE=str(path), HP_PORT=str(kit.free_port()))

    def stored():
        data = path.read_bytes()
        assert len(data) == 4, data
        return struct.unpack("=I", data)[0]

    def snapshot_until(port, expected):
        deadline = time.monotonic() + 13
        while time.monotonic() < deadline:
            value = kit.snapshot(port, kit.valid)["pause_until"]
            if value == expected:
                return
            time.sleep(.1)
        raise AssertionError(("snapshot pause_until", expected, value))

    with kit.service(pause_env, kit.valid) as port:
        admin_session = json_request(port, kit.valid, "/api/session")
        viewer_session = json_request(port, viewer, "/api/session")
        assert admin_session["admin"] and admin_session["pause"], admin_session
        assert not viewer_session["admin"] and not viewer_session["pause"], viewer_session
        token = admin_session["csrf"]
        assert token and stored() == 0
        control(port, viewer, token, {"action": "pause", "seconds": 300}, expected=403)
        control(port, kit.valid, "incorrect", {"action": "pause", "seconds": 300}, expected=403)
        assert stored() == 0
        for seconds in (300, 900, 1800, 3600):
            before = int(time.time())
            result = control(port, kit.valid, token, {"action": "pause", "seconds": seconds})
            after = int(time.time())
            until = result["pause_until"]
            assert result["ok"] and before + seconds <= until <= after + seconds, result
            assert stored() == until, (stored(), result)
        snapshot_until(port, until)
        for seconds in (-1, 0, 1, 299, 301, 3601, True, "300", 300.0, None):
            control(port, kit.valid, token, {"action": "pause", "seconds": seconds}, expected=400)
            assert stored() == until, (seconds, stored())
        for seconds in (1, -1, False, "0", None):
            control(port, kit.valid, token, {"action": "resume", "seconds": seconds}, expected=400)
            assert stored() == until, (seconds, stored())
        control(port, viewer, token, {"action": "resume"}, expected=403)
        assert stored() == until

        expired = int(time.time()) - 1
        with path.open("r+b", buffering=0) as file:
            assert file.write(struct.pack("=I", expired)) == 4
        assert stored() == expired and expired < int(time.time())
        snapshot_until(port, expired)
        result = control(port, kit.valid, token, {"action": "resume"})
        assert result == {"ok": True, "pause_until": 0} and stored() == 0, result
        snapshot_until(port, 0)


def main():
    kit.setup_tls()
    gateway_key, gateway_cert = kit.make_identity("gateway", kit.ca, "clientAuth")
    viewer_key, viewer_cert = kit.make_identity("viewer", kit.ca, "clientAuth")
    gateway = kit.context((gateway_key, gateway_cert))
    viewer = kit.context((viewer_key, viewer_cert))
    table_library = kit.root / "libhptable.so"
    table_source = Path(__file__).resolve().parents[1] / "table.c"
    sp.run(["cc", "-std=gnu17", "-O2", "-fPIC", "-shared", "-pthread",
            str(table_source), "-o", str(table_library)], check=True)
    env = dict(os.environ, HP_TLS_CERT=str(kit.server_cert), HP_TLS_KEY=str(kit.server_key),
               HP_CLIENT_CA=str(kit.ca[1]), HP_ADMIN_CERT=str(kit.client_cert),
               HP_TABLE=str(kit.root / "table"), HP_DB=str(kit.root / "bans.db"),
               HP_CAP="64", HP_TABLE_LIB=str(table_library), HP_BIND="127.0.0.1", HP_PORT=str(kit.free_port()))
    for name in ("HP_GATEWAY_CERT", "HP_CTL", "HP_MUSL", "HP_METRICS", "HP_STUB_STATUS", "HP_TCP_PORTS", "HP_MMDB", "HP_CLOSE_SOCKET", "HP_PAUSE_FILE"):
        env.pop(name, None)
    sp.run([ctl, "init"], env=env, check=True)

    def check(address, expected):
        actual = sp.check_output([ctl, "check", address], env=env, text=True).strip()
        assert actual == str(expected), (address, expected, actual)

    def action(name, address="", seconds=0, **kwargs):
        return dict(action=name, ip=address, seconds=seconds, **kwargs)

    with kit.service(env, kit.valid) as port:
        kit.rejected_tls(port, kit.wrong, "/api/session")
        token = session(port, kit.valid, admin=True)
        assert not json_request(port, kit.valid, "/api/session")["pause"]
        control(port, kit.valid, token, {"action": "pause", "seconds": 300}, expected=409)
        session(port, viewer)
        session(port, viewer, kit.client_cert)
        session(port, kit.valid, viewer_cert, admin=True)
        control(port, viewer, token, action("ban", "192.0.2.10"), kit.client_cert, expected=403)
        control(port, kit.valid, None, action("ban", "192.0.2.10"), expected=403)
        control(port, kit.valid, "incorrect", action("ban", "192.0.2.10"), expected=403)
        control(port, kit.valid, token, action("ban", "192.0.2.10"), expected=403,
                extra_headers={"Sec-Fetch-Site": "cross-site"})
        check("192.0.2.10", 0)
        result = control(port, kit.valid, token, action("ban", "192.0.2.10"))
        assert result["ok"] is True and result["flags"] == 2, result
        check("192.0.2.10", 2)
        assert control(port, kit.valid, token, action("check", "192.0.2.10"))["flags"] == 2
        result = control(port, kit.valid, token, action("unban", "192.0.2.10"))
        assert result["ok"] is True and result["flags"] == 0, result
        check("192.0.2.10", 0)
        session(port, gateway, kit.client_cert)
        control(port, gateway, token, action("ban", "192.0.2.10"), kit.client_cert, expected=403)

    proxy_env = dict(env, HP_GATEWAY_CERT=str(gateway_cert), HP_PORT=str(kit.free_port()))
    with kit.service(proxy_env, kit.valid) as port:
        direct_token = session(port, kit.valid, viewer_cert, admin=True)
        session(port, viewer, kit.client_cert)
        session(port, gateway)
        session(port, gateway, viewer_cert)
        token = session(port, gateway, kit.client_cert, admin=True)
        control(port, viewer, direct_token, action("ban", "192.0.2.10"), kit.client_cert, expected=403)
        control(port, gateway, token, action("ban", "192.0.2.10"), viewer_cert, expected=403)
        check("192.0.2.10", 0)
        assert control(port, kit.valid, direct_token, action("ban", "192.0.2.10"))["flags"] == 2
        assert control(port, gateway, token, action("allow", "192.0.2.20"), kit.client_cert)["flags"] == 4
        result = control(port, gateway, token, action("ban", "2001:db8::30", 60), kit.client_cert)
        assert result["ok"] is True and result["flags"] == 2, result
        check("2001:db8::30", 2)
        listing = sp.check_output([ctl, "list", "--raw"], env=env, text=True)
        match = re.search(r"2001:db8::30 flags=2 expires=(\d+) touched=(\d+)", listing)
        assert match and 55 <= int(match[1]) - int(time.time()) <= 60, listing
        assert control(port, gateway, token, action("check", "192.0.2.20"), kit.client_cert)["flags"] == 4

        for params in (
            [], action("unknown", "192.0.2.10"), action("ban", "invalid"), action("ban"),
            action("ban", "192.0.2.10", -1), action("ban", "192.0.2.10", "60"),
            action("ban", "192.0.2.10", True), action("unban-all"),
            action("unban-all", confirm="wrong"), action("unban-all", "192.0.2.10", confirm="UNBAN ALL"),
        ):
            control(port, gateway, token, params, kit.client_cert, expected=400)
        control(port, gateway, token, b"{", kit.client_cert, expected=400)
        control(port, gateway, token, action("check", "192.0.2.10"), kit.client_cert, expected=400,
                extra_headers={"Content-Type": "text/plain"})
        check("192.0.2.10", 2)
        check("2001:db8::30", 2)
        check("192.0.2.20", 4)
        result = control(port, gateway, token, action("unban-all", confirm="UNBAN ALL"), kit.client_cert)
        assert result["ok"] is True and result["removed"] == 2, result
        check("192.0.2.10", 0)
        check("2001:db8::30", 0)
        check("192.0.2.20", 4)
        result = control(port, kit.valid, direct_token, action("unban-all", confirm="UNBAN ALL"))
        assert result["ok"] is True and result["removed"] == 0, result
        assert control(port, kit.valid, direct_token, action("ban", "192.0.2.10"))["flags"] == 2
        assert control(port, kit.valid, direct_token, action("unban", "192.0.2.10"))["flags"] == 0
    test_close_socket(env, viewer)
    test_pause_file(env, viewer)
    print(f"PASS dashboard admin direct/proxy mTLS, CSRF, validation, honeypotctl, mock close socket and pause file, {kit.root}")


if __name__ == "__main__":
    main()
