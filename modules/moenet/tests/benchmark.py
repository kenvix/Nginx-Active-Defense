"""Run four local proxy scenarios against a statically linked Nginx."""
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time

os.nice(19)
binary = Path(sys.argv[1]).resolve() / "objs/nginx"
for mode in ("static", "map", "domain", "authenticated"):
    root = Path(tempfile.mkdtemp())
    (root / "logs").mkdir()
    with socket.socket() as a, socket.socket() as b:
        for sock in (a, b):
            sock.bind(("127.0.0.1", 0))
        front, back = a.getsockname()[1], b.getsockname()[1]
    settings = ""
    host, target = "$host", "origin"
    if mode == "map":
        settings = """
        map $http_moenet_site_domain $site { default original.test; target.test target.test; }
        map $http_moenet_site_domain $backend { default origin; target.test origin; }
        """
        host, target = "$site", "$backend"
    if mode in ("domain", "authenticated"):
        settings = "moenet on; moenet_key bench;"
    proxy = f"""location / {{
        proxy_set_header Host {host};
        proxy_set_header Connection "";
        proxy_http_version 1.1;
        proxy_pass http://{target};
    }}"""
    conf = root / "nginx.conf"
    conf.write_text(f"""
    daemon off;
    master_process off;
    events {{}}
    http {{
        access_log off;
        {settings}
        upstream origin {{ server 127.0.0.1:{back}; keepalive 64; }}
        server {{ listen 127.0.0.1:{back}; return 200 "OK"; }}
        server {{ listen 127.0.0.1:{front}; server_name original.test; {proxy} }}
        server {{ listen 127.0.0.1:{front}; server_name target.test; {proxy} }}
    }}
    """)
    proc = subprocess.Popen([binary, "-p", root, "-c", conf])
    try:
        time.sleep(.15)
        args = ["ab", "-q", "-k", "-n", "10000", "-c", "16", "-H",
                "Host: target.test" if mode == "static" else "Host: original.test",
                "-H", "MoeNet-Site-Domain: target.test"]
        if mode == "authenticated":
            args += ["-H", "MoeNet-Gateway-Token: bench", "-H", "MoeNet-Gateway-Real-Guest-IP: 192.0.2.1"]
        output = subprocess.check_output(args + [f"http://127.0.0.1:{front}/"], text=True)
        print(mode, *(line.strip() for line in output.splitlines() if re.match(
            r"^(Failed requests|Requests per second|Non-2xx| +(?:50|95|99)%)", line)))
    finally:
        proc.terminate()
        _, status, usage = os.wait4(proc.pid, 0)
        proc.returncode = os.waitstatus_to_exitcode(status)
        print("CPU seconds", round(usage.ru_utime + usage.ru_stime, 4))
