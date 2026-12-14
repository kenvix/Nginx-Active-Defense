"""Exercise MoeNet request isolation over concurrent HTTP/2 streams."""
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlsplit

os.nice(19)

base = Path(sys.argv[1]).resolve()
binary = base / "objs/nginx" if base.is_dir() else base
module = os.getenv("MOENET_SO", str(binary.parent / "ngx_http_moenet_module.so"))
load = f'load_module "{module}";' if module else ""
extra_module = os.getenv("MOENET_EXTRA_SO", "")
if extra_module:
    load += f'\nload_module "{extra_module}";'


class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.active_requests = 0
        self.max_active_requests = 0
        self.active_lock = threading.Lock()


class Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        delay = float(parse_qs(urlsplit(self.path).query).get("delay", ["0"])[0])
        with self.server.active_lock:
            self.server.active_requests += 1
            self.server.max_active_requests = max(
                self.server.max_active_requests, self.server.active_requests
            )
        try:
            time.sleep(delay)
            data = json.dumps(
                {key.lower(): value for key, value in self.headers.items()}
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        finally:
            with self.server.active_lock:
                self.server.active_requests -= 1

    def log_message(self, *_args):
        pass


NODE_CLIENT = r"""
const http2 = require('node:http2');
let input = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', chunk => input += chunk);
process.stdin.on('end', async () => {
  const {port, requests} = JSON.parse(input);
  const client = http2.connect(`http://127.0.0.1:${port}`);
  try {
    const results = await Promise.all(requests.map(spec => new Promise((resolve, reject) => {
      const stream = client.request({
        ':method': 'GET',
        ':scheme': 'http',
        ':authority': 'original.test',
        ':path': spec.path,
        ...spec.headers,
      });
      let status;
      const chunks = [];
      stream.on('response', headers => status = headers[':status']);
      stream.on('data', chunk => chunks.push(chunk));
      stream.on('end', () => resolve({id: spec.id, status, body: Buffer.concat(chunks).toString()}));
      stream.on('error', reject);
      stream.end();
    })));
    client.close();
    process.stdout.write(JSON.stringify(results));
  } catch (error) {
    client.destroy();
    process.stderr.write(String(error.stack || error));
    process.exitCode = 1;
  }
});
"""


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def check_case(case, response):
    assert response["status"] == 200, (case["id"], response)
    headers = json.loads(response["body"])
    expected_geo = case["geo"]
    actual_geo = {
        key: value for key, value in headers.items()
        if key.startswith("moenet-gateway-real-guest-")
    }
    assert headers.get("host") == case["host"], (case["id"], headers)
    assert headers.get("x-real-ip") == case["ip"], (case["id"], headers)
    assert headers.get("x-forwarded-for") == case["ip"], (case["id"], headers)
    assert headers.get("peer") == "127.0.0.1", (case["id"], headers)
    assert actual_geo == expected_geo, (case["id"], actual_geo, expected_geo, headers)
    assert not any(key.startswith("moenet-") and key not in expected_geo
                   for key in headers), (case["id"], headers)


def run_http2(port, request_specs):
    node = shutil.which("node")
    if node:
        result = subprocess.run(
            [node, "-e", NODE_CLIENT],
            input=json.dumps({"port": port, "requests": request_specs}),
            capture_output=True,
            text=True,
            timeout=20,
            check=True,
        )
        return json.loads(result.stdout)

    try:
        import h2.config
        import h2.connection
        import h2.events
    except ImportError:
        package_dir = Path(tempfile.mkdtemp(prefix="moenet-http2-h2-"))
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "--quiet",
             "--disable-pip-version-check", "--target", str(package_dir), "h2"],
            check=True,
            timeout=120,
        )
        sys.path.insert(0, str(package_dir))
        import h2.config
        import h2.connection
        import h2.events

    h2_connection = h2.connection.H2Connection(
        config=h2.config.H2Configuration(client_side=True, header_encoding="utf-8")
    )
    h2_connection.initiate_connection()
    results = {}
    active = set()
    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        sock.settimeout(10)
        sock.sendall(h2_connection.data_to_send())
        for spec in request_specs:
            stream_id = h2_connection.get_next_available_stream_id()
            active.add(stream_id)
            results[stream_id] = {"id": spec["id"], "status": None, "body": bytearray()}
            headers = [
                (":method", "GET"),
                (":scheme", "http"),
                (":authority", "original.test"),
                (":path", spec["path"]),
            ]
            headers.extend(spec["headers"].items())
            h2_connection.send_headers(stream_id, headers, end_stream=True)
        sock.sendall(h2_connection.data_to_send())

        while active:
            data = sock.recv(65535)
            if not data:
                raise ConnectionError(f"HTTP/2 connection closed with streams {active} active")
            for event in h2_connection.receive_data(data):
                if isinstance(event, h2.events.ResponseReceived):
                    headers = dict(event.headers)
                    results[event.stream_id]["status"] = int(headers[":status"])
                elif isinstance(event, h2.events.DataReceived):
                    results[event.stream_id]["body"].extend(event.data)
                    h2_connection.acknowledge_received_data(
                        event.flow_controlled_length, event.stream_id
                    )
                elif isinstance(event, h2.events.StreamEnded):
                    active.discard(event.stream_id)
                elif isinstance(event, h2.events.StreamReset):
                    raise RuntimeError(
                        f"HTTP/2 stream {event.stream_id} reset: {event.error_code}"
                    )
            pending = h2_connection.data_to_send()
            if pending:
                sock.sendall(pending)

    return [
        {"id": item["id"], "status": item["status"],
         "body": bytes(item["body"]).decode()}
        for item in results.values()
    ]


root = Path(tempfile.mkdtemp(prefix="moenet-http2-"))
(root / "logs").mkdir()
backend = ThreadedHTTPServer(("127.0.0.1", 0), Echo)
threading.Thread(target=backend.serve_forever, daemon=True).start()
front_port = free_port()
error_log = root / "logs/error.log"
conf = root / "nginx.conf"
conf.write_text(f"""
{load}
daemon off;
master_process off;
events {{}}
http {{
    access_log off;
    error_log {error_log} notice;
    moenet on;
    moenet_key h2-test;
    set_real_ip_from 127.0.0.1;
    real_ip_header X-Forwarded-For;
    server {{
        listen 127.0.0.1:{front_port} http2;
        server_name original.test alpha.test beta.test gamma.test;
        location / {{
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header Peer $realip_remote_addr;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_pass http://127.0.0.1:{backend.server_port};
        }}
    }}
}}
""")

requests = [
    {
        "id": "cn-v4",
        "path": "/?delay=0.55",
        "host": "alpha.test",
        "ip": "192.0.2.11",
        "geo": {
            "moenet-gateway-real-guest-country": "CN",
            "moenet-gateway-real-guest-province": "ZJ",
            "moenet-gateway-real-guest-city": "HZ",
        },
        "headers": {
            "moenet-site-domain": "alpha.test",
            "moenet-gateway-token": "h2-test",
            "moenet-gateway-real-guest-ip": "192.0.2.11",
            "moenet-gateway-real-guest-country": "CN",
            "moenet-gateway-real-guest-province": "ZJ",
            "moenet-gateway-real-guest-city": "HZ",
            "moenet-other": "remove-me",
            "x-forwarded-for": "198.51.100.7",
        },
    },
    {
        "id": "us-v6",
        "path": "/?delay=0.08",
        "host": "beta.test",
        "ip": "2001:db8::2",
        "geo": {
            "moenet-gateway-real-guest-country": "US",
            "moenet-gateway-real-guest-province": "CA",
            "moenet-gateway-real-guest-city": "SF",
        },
        "headers": {
            "moenet-site-domain": "beta.test",
            "moenet-gateway-token": "h2-test",
            "moenet-gateway-real-guest-ip": "2001:db8::2",
            "moenet-gateway-real-guest-country": "US",
            "moenet-gateway-real-guest-province": "CA",
            "moenet-gateway-real-guest-city": "SF",
            "moenet-other": "remove-me",
            "x-forwarded-for": "198.51.100.7",
        },
    },
    {
        "id": "no-token",
        "path": "/?delay=0.30",
        "host": "gamma.test",
        "ip": "198.51.100.7",
        "geo": {},
        "headers": {
            "moenet-site-domain": "gamma.test",
            "moenet-gateway-real-guest-ip": "203.0.113.99",
            "moenet-gateway-real-guest-country": "XX",
            "moenet-other": "remove-me",
            "x-forwarded-for": "198.51.100.7",
        },
    },
    {
        "id": "plain",
        "path": "/?delay=0.18",
        "host": "original.test",
        "ip": "198.51.100.7",
        "geo": {},
        "headers": {"x-forwarded-for": "198.51.100.7"},
    },
]

proc = subprocess.Popen(
    [str(binary), "-p", str(root), "-c", str(conf)],
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
try:
    for _ in range(150):
        if proc.poll() is not None:
            raise RuntimeError(f"nginx exited during startup: {error_log.read_text()}")
        try:
            with socket.create_connection(("127.0.0.1", front_port), timeout=0.2):
                break
        except OSError:
            time.sleep(0.03)
    else:
        raise TimeoutError(f"nginx did not listen on port {front_port}: {error_log.read_text()}")

    node_requests = [
        {"id": case["id"], "path": case["path"], "headers": {
            "x-forwarded-for": case["headers"].get("x-forwarded-for", "198.51.100.7"),
            **{key: value for key, value in case["headers"].items()
               if key != "x-forwarded-for"},
        }}
        for case in requests
    ]
    result = run_http2(front_port, node_requests)
    responses = {item["id"]: item for item in result}
    assert set(responses) == {case["id"] for case in requests}, responses
    for case in requests:
        check_case(case, responses[case["id"]])
    assert backend.max_active_requests >= 2, backend.max_active_requests
    print("MoeNet HTTP/2 multiplexing test passed (4 streams, one h2c connection; "
          f"backend overlap {backend.max_active_requests})")
finally:
    proc.terminate()
    proc.wait(timeout=5)
    backend.shutdown()
    backend.server_close()
