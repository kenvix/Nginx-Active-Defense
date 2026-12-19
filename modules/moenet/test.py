import http.client
import http.server
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time

os.nice(19)
objs = Path(sys.argv[1]).resolve() / "objs"
module = os.getenv("MOENET_SO", str(objs / "ngx_http_moenet_module.so"))
load = f"load_module {module};" if module else ""


class Echo(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        data = json.dumps({k.lower(): v for k, v in self.headers.items()}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


with http.server.HTTPServer(("127.0.0.1", 0), Echo) as backend:
    threading.Thread(target=backend.serve_forever, daemon=True).start()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    root = Path(tempfile.mkdtemp())
    (root / "logs").mkdir()
    conf = root / "nginx.conf"
    conf.write_text(f"""
{load}
daemon off;
master_process off;
events {{}}
http {{
 moenet on;
 moenet_key old;
 moenet_key good;
 set_real_ip_from 127.0.0.1;
 set_real_ip_from 192.0.2.0/24;
 real_ip_header X-Forwarded-For;
 server {{ listen 127.0.0.1:{port}; server_name original.test; return 200 "$remote_addr"; }}
 server {{
 listen 127.0.0.1:{port};
 server_name target.test *.example.test ~^regex[0-9]+[.]test$;
 location = /redirect {{ rewrite ^ / last; }}
 location / {{
 proxy_set_header Host $host;
 proxy_set_header X-Real-IP $remote_addr;
 proxy_set_header X-Forwarded-For $remote_addr;
 proxy_set_header Peer $realip_remote_addr;
 proxy_pass http://127.0.0.1:{backend.server_port};
 }}
 }}
}}
""")
    proc = subprocess.Popen([objs / "nginx", "-p", root, "-c", conf])
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        for _ in range(100):
            try:
                conn.connect()
                break
            except ConnectionRefusedError:
                assert proc.poll() is None, (root / "logs/error.log").read_text()
                time.sleep(.03)
        peer = conn.sock
        def request(status=200, domain="target.test", token=None, ip=None, path="/"):
            headers = {"Host": "original.test", "X-Forwarded-For": "198.51.100.7",
                       "MoeNet-Site-Domain": domain, "MoeNet-Gateway-Token": token,
                       "MoeNet-Gateway-Real-Guest-IP": ip,
                       "moenet-Gateway-Real-Guest-Country": "CN", "MoeNet-Other": "x"}
            conn.request("GET", path, headers={k:v for k,v in headers.items() if v is not None})
            res = conn.getresponse()
            body = res.read()
            assert res.status == status, (res.status, body, root)
            if status != 200:
                return
            if domain is None:
                assert body == b"198.51.100.7", body
                return
            out = json.loads(body)
            assert out["host"] == domain.lower(), out
            assert out["peer"] == "127.0.0.1", out
            assert out["x-real-ip"] == out["x-forwarded-for"] == (ip if ip and token else "198.51.100.7"), out
            assert {k:v for k,v in out.items() if k.startswith("moenet-")} == (
                {"moenet-gateway-real-guest-country":"CN"} if token else {}), out
        request(token="good", ip="192.0.2.1", path="/redirect")
        request(domain=None)
        assert conn.sock is peer
        request(token="old", ip="2001:db8::1")
        request(ip="192.0.2.2")
        request(domain="ABC.example.test")
        request(domain="regex2.test",token="good")
        request(403, token="wrong")
        request(400, token="good", ip="bad")
        request(421, domain="unknown.test")
        request(400, domain="")
        for headers, guest in (
            (["MoeNet-Site-Domain: target.test", "MoeNet-Gateway-Token: good",
              "MoeNet-Gateway-Real-Guest-IP: 192.0.2.44"], "192.0.2.44"),
            (["MoeNet-Gateway-Token: good", "MoeNet-Gateway-Real-Guest-IP: 2001:db8::44",
              "MoeNet-Site-Domain: target.test"], "2001:db8::44"),
            (["MoeNet-Site-Domain: target.test", "MoeNet-Gateway-Real-Guest-IP: 192.0.2.45",
              "MoeNet-Gateway-Token: good"], "192.0.2.45"),
        ):
            with socket.create_connection(("127.0.0.1", port), timeout=3) as raw:
                raw.sendall(("GET / HTTP/1.0\r\n" + "\r\n".join(headers) + "\r\n\r\n").encode())
                res = http.client.HTTPResponse(raw)
                res.begin()
                body = res.read()
                assert res.status == 200, (res.status, body, headers)
                out = json.loads(body)
                assert out["host"] == "target.test" and out["peer"] == "127.0.0.1", out
                assert out["x-real-ip"] == out["x-forwarded-for"] == guest, out
                assert not any(k.startswith("moenet-") for k in out), out
        print("MoeNet integration tests passed")
    finally:
        proc.terminate()
        proc.wait(timeout=5)
        backend.shutdown()
