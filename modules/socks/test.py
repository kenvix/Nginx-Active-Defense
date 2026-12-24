import http.client
import os
from pathlib import Path
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time


TARGET = ("192.0.2.1", 8080)
USERNAME = b"test-user"
PASSWORD = b"test-password"


def recv_exact(sock, length):
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise RuntimeError("SOCKS client closed the connection early")
        data.extend(chunk)
    return bytes(data)


def recv_http_request(sock, allow_eof=False):
    data = bytearray()
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            if allow_eof and not data:
                return None
            raise RuntimeError("SOCKS client closed before sending HTTP headers")
        data.extend(chunk)

    header, body = bytes(data).split(b"\r\n\r\n", 1)
    headers = {}
    for line in header.split(b"\r\n")[1:]:
        name, separator, value = line.partition(b":")
        if separator:
            headers[name.strip().lower()] = value.strip()

    content_length = int(headers.get(b"content-length", b"0"))
    while len(body) < content_length:
        chunk = sock.recv(min(4096, content_length - len(body)))
        if not chunk:
            raise RuntimeError("SOCKS client closed before sending the HTTP body")
        body += chunk
    return header, body[:content_length]


def send_fragmented(sock, response):
    for offset in range(0, len(response), 2):
        sock.sendall(response[offset:offset + 2])
        time.sleep(0.01)


class SocksHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        server = self.server
        connection_index = len(server.connection_requests)
        server.connection_requests.append(0)
        try:
            version, method_count = recv_exact(self.request, 2)
            if version != 5:
                raise AssertionError("client did not send a SOCKS5 greeting")
            methods = recv_exact(self.request, method_count)
            server.greetings.append(methods)

            if server.mode == "reject":
                self.request.sendall(b"\x05\xff")
                return

            selected_method = 2 if server.mode in ("auth", "identity") else 0
            if selected_method not in methods:
                self.request.sendall(b"\x05\xff")
                return
            greeting_reply = bytes((5, selected_method))
            if server.mode in ("persistent", "identity", "no_reuse"):
                send_fragmented(self.request, greeting_reply)
            else:
                self.request.sendall(greeting_reply)

            if selected_method == 2:
                auth_version, username_length = recv_exact(self.request, 2)
                username = recv_exact(self.request, username_length)
                password_length = recv_exact(self.request, 1)[0]
                password = recv_exact(self.request, password_length)
                server.auth_attempts.append((auth_version, username, password))
                auth_status = 0 if (
                    server.mode == "identity"
                    or (username, password) == (USERNAME, PASSWORD)
                ) else 1
                self.request.sendall(bytes((1, auth_status)))
                if auth_status:
                    return

            version, command, reserved, address_type = recv_exact(self.request, 4)
            if address_type == 1:
                address = socket.inet_ntoa(recv_exact(self.request, 4))
            elif address_type == 3:
                address_length = recv_exact(self.request, 1)[0]
                address = recv_exact(self.request, address_length).decode("ascii")
            elif address_type == 4:
                address = socket.inet_ntop(socket.AF_INET6, recv_exact(self.request, 16))
            else:
                raise AssertionError("SOCKS request used an unknown address type")
            port = struct.unpack("!H", recv_exact(self.request, 2))[0]
            if (version, command, reserved) != (5, 1, 0):
                raise AssertionError("SOCKS request was not a SOCKS5 CONNECT")

            connect_reply = b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            if server.mode in ("persistent", "identity", "no_reuse"):
                send_fragmented(self.request, connect_reply)
            else:
                self.request.sendall(connect_reply)
            if server.mode == "tls":
                self.request = server.context.wrap_socket(self.request, server_side=True)
            while True:
                try:
                    received = recv_http_request(
                        self.request,
                        allow_eof=server.mode in ("persistent", "identity", "no_reuse"),
                    )
                except socket.timeout:
                    if server.mode in ("persistent", "identity", "no_reuse"):
                        return
                    raise
                if received is None:
                    return
                header, body = received
                server.requests.append({"destination": (address, port), "header": header, "body": body})
                server.connection_requests[connection_index] += 1
                response_body = b"mock-response:" + body
                close_response = server.mode not in ("persistent", "identity", "no_reuse")
                if server.mode == "persistent" and len(server.requests) >= 3:
                    close_response = True
                connection_header = b"Connection: close" if close_response else b"Connection: keep-alive"
                response = (
                    b"HTTP/1.1 200 OK\r\nContent-Length: "
                    + str(len(response_body)).encode("ascii")
                    + b"\r\n"
                    + connection_header
                    + b"\r\n\r\n"
                    + response_body
                )
                self.request.sendall(response)
                if close_response or server.mode == "tls":
                    return
        except Exception as error:
            server.errors.append(repr(error))


class SocksServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, mode):
        super().__init__(("127.0.0.1", 0), SocksHandler)
        self.mode = mode
        self.greetings = []
        self.auth_attempts = []
        self.requests = []
        self.connection_requests = []
        self.errors = []


def free_loopback_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def make_nginx_config(
    module_path,
    port,
    plain_port,
    auth_port,
    reject_port,
    persistent_port,
    identity_port,
    no_reuse_port,
    tls_location,
):
    load_module = ""
    if module_path.is_file():
        escaped_path = str(module_path).replace("\\", "\\\\").replace('"', '\\"')
        load_module = 'load_module "' + escaped_path + '";\n'

    return f"""{load_module}
daemon off;
master_process off;
error_log logs/error.log notice;
pid logs/nginx.pid;
events {{ worker_connections 64; }}
http {{
    access_log off;
    client_body_temp_path logs/client_body;
    proxy_temp_path logs/proxy;
    server {{
        listen 127.0.0.1:{port};
        {tls_location}
        location /plain/ {{
            proxy_pass http://192.0.2.1:8080;
            socks_pass socks5://127.0.0.1:{plain_port};
            proxy_connect_timeout 2s;
            proxy_read_timeout 2s;
            proxy_send_timeout 2s;
        }}
        location /auth/ {{
            proxy_pass http://192.0.2.1:8080;
            socks_pass socks5://127.0.0.1:{auth_port};
            proxy_set_header Host origin.example;
            socks_username test-user;
            socks_password test-password;
            proxy_connect_timeout 2s;
            proxy_read_timeout 2s;
            proxy_send_timeout 2s;
        }}
        location /reject/ {{
            proxy_pass http://192.0.2.1:8080;
            socks_pass socks5://127.0.0.1:{reject_port};
            proxy_connect_timeout 2s;
            proxy_read_timeout 2s;
            proxy_send_timeout 2s;
        }}
        location /persistent/ {{
            proxy_pass http://192.0.2.1:8080;
            socks_pass socks5://127.0.0.1:{persistent_port};
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            socks_keepalive 4;
            proxy_connect_timeout 2s;
            proxy_read_timeout 2s;
            proxy_send_timeout 2s;
        }}
        location /identity-a/ {{
            proxy_pass http://192.0.2.1:8080;
            socks_pass socks5://127.0.0.1:{identity_port};
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            socks_keepalive 4;
            socks_username identity-a;
            socks_password password-a;
            proxy_connect_timeout 2s;
            proxy_read_timeout 2s;
            proxy_send_timeout 2s;
        }}
        location /identity-b/ {{
            proxy_pass http://192.0.2.1:8080;
            socks_pass socks5://127.0.0.1:{identity_port};
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            socks_keepalive 4;
            socks_username identity-b;
            socks_password password-b;
            proxy_connect_timeout 2s;
            proxy_read_timeout 2s;
            proxy_send_timeout 2s;
        }}
        location /no-reuse/ {{
            proxy_pass http://192.0.2.1:8080;
            socks_pass socks5://127.0.0.1:{no_reuse_port};
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            socks_keepalive 0;
            proxy_connect_timeout 2s;
            proxy_read_timeout 2s;
            proxy_send_timeout 2s;
        }}
    }}
}}
"""


def wait_for_nginx(process, port, error_log):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if process.poll() is not None:
            detail = error_log.read_text(errors="replace") if error_log.exists() else ""
            raise RuntimeError("Nginx exited before accepting requests:\n" + detail)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.2)
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.03)
    detail = error_log.read_text(errors="replace") if error_log.exists() else ""
    raise RuntimeError("Nginx did not start listening:\n" + detail)


def post_many(port, prefix, bodies):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        for index, body in enumerate(bodies):
            connection.request(
                "POST",
                prefix + str(index),
                body=body,
                headers={"Content-Type": "application/octet-stream"},
            )
            response = connection.getresponse()
            response_body = response.read()
            check(response.status == 200, f"{prefix} request returned HTTP {response.status}")
            check(
                response_body == b"mock-response:" + body,
                f"{prefix} response body did not match the SOCKS mock response",
            )
    finally:
        connection.close()


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: python3 modules/socks/test.py NGINX_SOURCE_DIRECTORY")
    if hasattr(os, "nice"):
        os.nice(19)

    nginx_source = Path(sys.argv[1]).resolve()
    nginx = nginx_source / "objs" / "nginx"
    module = nginx_source / "objs" / "ngx_http_socks_module.so"
    if not nginx.is_file():
        raise SystemExit(f"Nginx executable not found: {nginx}")

    servers = [
        SocksServer("plain"),
        SocksServer("auth"),
        SocksServer("reject"),
        SocksServer("persistent"),
        SocksServer("identity"),
        SocksServer("no_reuse"),
    ]
    root = Path(tempfile.mkdtemp(prefix="socks-test-"))
    tls_location = ""
    build = subprocess.check_output([str(nginx), "-V"], stderr=subprocess.STDOUT)
    if b"--with-http_ssl_module" in build:
        cert, key = root / "cert.pem", root / "key.pem"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=origin.test",
            "-addext", "subjectAltName=DNS:origin.test",
        ], check=True, stderr=subprocess.PIPE)
        tls = SocksServer("tls")
        tls.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.context.load_cert_chain(cert, key)
        names = []
        tls.context.set_servername_callback(lambda _, name, ctx: names.append(name))
        servers.append(tls)
        tls_location = f"""
        location /tls/ {{
            set $origin origin.test;
            proxy_pass https://$origin;
            socks_pass socks5://127.0.0.1:{tls.server_address[1]};
            proxy_ssl_server_name on;
            proxy_ssl_verify on;
            proxy_ssl_trusted_certificate "{cert}";
        }}
        """
    threads = [
        threading.Thread(target=server.serve_forever, daemon=True)
        for server in servers
    ]
    for thread in threads:
        thread.start()

    (root / "logs").mkdir()
    config = root / "nginx.conf"
    listen_port = free_loopback_port()
    config.write_text(
        make_nginx_config(
            module,
            listen_port,
            servers[0].server_address[1],
            servers[1].server_address[1],
            servers[2].server_address[1],
            servers[3].server_address[1],
            servers[4].server_address[1],
            servers[5].server_address[1],
            tls_location,
        ),
        encoding="utf-8",
    )

    process = None
    try:
        process = subprocess.Popen(
            [str(nginx), "-p", str(root), "-c", str(config)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        wait_for_nginx(process, listen_port, root / "logs" / "error.log")

        if tls_location:
            post_many(listen_port, "/tls/", [b"secure"])
            check(not tls.errors, f"TLS mock failed: {tls.errors}")
            check(names == ["origin.test"], f"unexpected TLS SNI: {names}")
            check(tls.requests[0]["destination"] == ("origin.test", 443),
                  "SOCKS CONNECT did not preserve the HTTPS destination")
        post_many(listen_port, "/plain/", [b"plain-one", b"plain-two"])
        post_many(listen_port, "/auth/", [b"auth-one", b"auth-two"])
        post_many(
            listen_port,
            "/persistent/",
            [b"persistent-one", b"persistent-two", b"persistent-three", b"persistent-four"],
        )
        post_many(listen_port, "/identity-a/", [b"identity-a"])
        post_many(listen_port, "/identity-b/", [b"identity-b"])
        post_many(listen_port, "/no-reuse/", [b"no-reuse-one", b"no-reuse-two"])

        connection = http.client.HTTPConnection("127.0.0.1", listen_port, timeout=5)
        try:
            connection.request("POST", "/reject/fail", body=b"rejected")
            response = connection.getresponse()
            response.read()
            check(response.status == 502, f"rejected SOCKS handshake returned HTTP {response.status}, expected 502")
        finally:
            connection.close()

        for server, expected_count in ((servers[0], 2), (servers[1], 2)):
            check(not server.errors, f"SOCKS mock failed: {server.errors}")
            check(len(server.requests) == expected_count, "SOCKS mock did not receive every request")
            check(
                all(request["destination"] == TARGET for request in server.requests),
                "Nginx sent a SOCKS CONNECT request to the wrong destination",
            )
            expected_host = b"192.0.2.1:8080" if server.mode == "plain" else b"origin.example"
            for request in server.requests:
                hosts = [line.split(b":", 1)[1].strip()
                         for line in request["header"].split(b"\r\n")
                         if line.lower().startswith(b"host:")]
                check(hosts == [expected_host], f"unexpected upstream Host headers: {hosts}")
        for server in servers:
            check(not server.errors, f"SOCKS mock failed: {server.errors}")
        persistent, identity, no_reuse = servers[3:6]
        check(
            len(persistent.greetings) == 2
            and persistent.connection_requests == [3, 1],
            f"persistent SOCKS tunnel was not reused and reopened as expected: "
            f"{persistent.connection_requests}",
        )
        check(
            [request["body"] for request in persistent.requests]
            == [b"persistent-one", b"persistent-two", b"persistent-three", b"persistent-four"],
            "persistent SOCKS tunnel did not preserve all HTTP request bodies",
        )
        check(
            identity.auth_attempts == [
                (1, b"identity-a", b"password-a"),
                (1, b"identity-b", b"password-b"),
            ],
            f"SOCKS locations with different credentials shared a tunnel: {identity.auth_attempts}",
        )
        check(
            len(identity.greetings) == 2 and identity.connection_requests == [1, 1],
            f"different SOCKS credentials did not negotiate separate tunnels: "
            f"{identity.connection_requests}",
        )
        check(
            len(no_reuse.greetings) == 2 and no_reuse.connection_requests == [1, 1],
            f"socks_keepalive 0 reused a SOCKS tunnel: {no_reuse.connection_requests}",
        )
        for server in (persistent, identity, no_reuse):
            check(
                all(request["destination"] == TARGET for request in server.requests),
                "Nginx sent a SOCKS CONNECT request to the wrong destination",
            )
        check(servers[0].greetings and servers[0].greetings == [b"\x00"] * 2,
              "unauthenticated SOCKS requests did not offer no-authentication")
        check(servers[1].greetings and all(b"\x02" in methods for methods in servers[1].greetings),
              "authenticated SOCKS requests did not offer username/password authentication")
        check(
            servers[1].auth_attempts == [(1, USERNAME, PASSWORD)] * 2,
            f"SOCKS username/password authentication did not match: {servers[1].auth_attempts}",
        )
        check(
            [request["body"] for request in servers[0].requests] == [b"plain-one", b"plain-two"],
            "unauthenticated SOCKS requests did not preserve their HTTP bodies",
        )
        check(
            [request["body"] for request in servers[1].requests] == [b"auth-one", b"auth-two"],
            "authenticated SOCKS requests did not preserve their HTTP bodies",
        )
        check(servers[2].greetings == [b"\x00"], "rejected handshake was not attempted")
        check(not servers[2].requests, "Nginx sent an HTTP request after SOCKS rejected the handshake")
        print("SOCKS5 integration tests passed")
        print("Nginx test directory: " + str(root))
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        for server in servers:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    main()
