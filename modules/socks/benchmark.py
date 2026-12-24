"""Compare native HTTP proxying with two dynamic SOCKS5 clients on Linux loopback."""

import argparse
import contextlib
import csv
import os
import pathlib
import random
import re
import socket
import subprocess
import tempfile
import time

host = "127.0.0.1"


def port():
    for _ in range(200):
        with socket.socket() as sk:
            try:
                sk.bind((host, random.randrange(42000, 58000)))
            except OSError:
                continue
            return sk.getsockname()[1]
    raise RuntimeError("no port")


def wait(p, n, socks=False):
    for i in range(300):
        if p.poll() is not None:
            raise RuntimeError(f"Server exit {p.returncode}. See {p.logpath}")
        with socket.socket() as sk:
            if not sk.connect_ex((host, n)):
                if socks:
                    sk.settimeout(3)
                    sk.sendall(b"\x05\x01\x00")
                    if sk.recv(2, socket.MSG_WAITALL) != b"\x05\x00":
                        raise RuntimeError("MicroSocks handshake failed at startup")
                return
        time.sleep(0.01)
    raise RuntimeError("startup")


@contextlib.contextmanager
def serve(cmd, n, socks=False):
    logpath = pathlib.Path(tempfile.mkdtemp(dir=work)) / "process.log"
    with logpath.open("wb") as out:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=out)
    proc.logpath = logpath
    try:
        wait(proc, n, socks)
        yield proc
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(5)


def nginx(n, conf, so=""):
    d = pathlib.Path(tempfile.mkdtemp(dir=work))
    (d / "logs").mkdir()
    (d / "nginx.conf").write_text(
        so
        + "\ndaemon off; master_process off; error_log logs/error.log warn; events {worker_connections 8192;} http { access_log off; keepalive_requests 100000; "
        + conf
        + " }"
    )
    return serve([exe, "-p", d, "-c", d / "nginx.conf"], n)


def ticks(p):
    t = pathlib.Path(f"/proc/{p.pid}/stat").read_text().split()
    return int(t[13]) + int(t[14])


def trial(label, size, c, count, opts="", idle=None, warm=0):
    origin = port()
    with contextlib.ExitStack() as stack:
        path = "small"
        if size < 4096:
            body = 'return 200 "' + "x" * size + '";'
        else:
            path = "file-" + str(size)
            f = work / path
            if not f.exists():
                with f.open("xb") as h:
                    block = bytes(range(256)) * 4096
                    for _ in range(size // len(block)):
                        h.write(block)
                    h.write(block[: size % len(block)])
            assert f.stat().st_size == size
            body = f'root "{work}"; sendfile on;'
        backend = stack.enter_context(
            nginx(
                origin,
                f"server {{ listen 127.0.0.1:{origin} backlog=4096; location / {{ {body} }} }}",
            )
        )
        relay = None
        with_socks = label != "direct"
        if with_socks:
            pr = port()
            binary = args.microsocks
            relay = stack.enter_context(
                serve([binary, "-i", host, "-p", str(pr)], pr, socks=True)
            )
        frontend = port()
        upstream = (
            ""
            if with_socks
            else f"upstream backend {{server 127.0.0.1:{origin}; keepalive 32; }}"
        )
        dst = f"127.0.0.1:{origin}" if with_socks else "backend"
        pool = f"socks_keepalive {idle};" if idle is not None else ""
        via = f"socks_pass socks5://127.0.0.1:{pr}; {pool}" if with_socks else ""
        so = f'load_module "{getattr(args, label)}";' if with_socks else ""
        conf = (
            upstream
            + f'server {{listen 127.0.0.1:{frontend} backlog=4096; location / {{proxy_connect_timeout 5s; proxy_read_timeout 10s; proxy_http_version 1.1; proxy_set_header Host origin.test; proxy_set_header Connection ""; proxy_pass http://{dst}; {via} {opts} }} }}'
        )
        proc = stack.enter_context(nginx(frontend, conf, so))

        def ab(n):
            cmd = [
                "ab",
                "-q",
                "-k",
                "-c",
                str(c),
                "-n",
                str(n),
                f"http://127.0.0.1:{frontend}/{path}",
            ]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
            if result.returncode:
                raise Exception(result.stderr[-450:] + result.stdout[-400:])
            return result.stdout

        if warm:
            warmup = ab(warm)
            if (
                "Non-2xx responses:" in warmup
                or not re.search(r"Failed requests:\s+0\b", warmup)
                or (relay and relay.poll() is not None)
            ):
                raise RuntimeError(f"Warmup failed for {label}. See {work}\n{warmup}")

        ps = [proc, backend] + ([relay] if relay else [])

        def handshakes():
            return relay.logpath.read_bytes().count(b"connected to") if relay else 0

        initial = handshakes()
        start = [ticks(p) for p in ps]
        output = ab(count)
        cpu = [
            round((ticks(p) - t) / os.sysconf("SC_CLK_TCK"), 3)
            for p, t in zip(ps, start)
        ]

        def val(p):
            return re.search(p, output)[1]

        rate = float(val(r"Requests per second:\s+([\d.]+)"))
        fails = int(val(r"Failed requests:\s+(\d+)"))
        non2xx = int(val(r"Non-2xx responses:\s+(\d+)")) if "Non-2xx" in output else 0
        length = int(val(r"Document Length:\s+(\d+)"))
        total = int(val(r"HTML transferred:\s+(\d+)"))
        p95 = int(val(r"95%\s+(\d+)"))
        p99 = int(val(r"99%\s+(\d+)"))
        ok = (
            int(val(r"Complete requests:\s+(\d+)")) == count
            and length == size
            and total == size * count
            and not (fails + non2xx)
        )
        rec = dict(
            connects=handshakes() - initial,
            case=label,
            size=size,
            c=c,
            n=count,
            warm=warm,
            idle=idle,
            opts=opts,
            rps=rate,
            mib=round(
                total / (2**20) / float(val(r"Time taken for tests:\s+([\d.]+)")), 1
            ),
            p95=p95,
            p99=p99,
            cpu=cpu,
            failed=fails,
            non2xx=non2xx,
            ok=ok,
        )
        print(
            cycle + 1,
            label,
            size,
            c,
            count,
            idle,
            opts,
            rate,
            rec["mib"],
            p95,
            p99,
            cpu,
            ok,
            fails,
            non2xx,
            rec["connects"],
            flush=True,
        )
        rec["round"] = cycle + 1
        rec["frontend_cpu_s"], rec["origin_cpu_s"] = cpu[:2]
        rec["relay_cpu_s"] = cpu[2] if relay else 0
        del rec["cpu"]
        if log.tell() == 0:
            csv.DictWriter(log, fieldnames=rec).writeheader()
        csv.DictWriter(log, fieldnames=rec).writerow(rec)
        log.flush()
        return rec


if __name__ == "__main__":
    os.nice(19)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("old", "new", "nginx", "output"):
        parser.add_argument("--" + name, type=pathlib.Path, required=True)
    parser.add_argument("--microsocks", default="microsocks")
    parser.add_argument("--rounds", type=int, default=3)
    args = parser.parse_args()
    exe = args.nginx.resolve(strict=True)
    args.old = args.old.resolve(strict=True)
    args.new = args.new.resolve(strict=True)
    work = pathlib.Path(tempfile.mkdtemp(prefix="socks-benchmark-"))
    print("Benchmark directory:", work, flush=True)
    cases = [
        (1024, 16, 24000, 256, None, ""),
        (1024, 256, 24000, 1024, None, ""),
        (1024, 512, 24000, 2048, None, ""),
        (1024, 16, 1000, 0, 0, ""),
        (64 * 1024 * 1024, 4, 8, 4, None, ""),
        (64 * 1024 * 1024, 4, 8, 4, None, "proxy_max_temp_file_size 0;"),
        (
            64 * 1024 * 1024,
            4,
            8,
            4,
            None,
            "proxy_max_temp_file_size 0; socks_read_lowat 16k;",
        ),
    ]
    with args.output.open("x", newline="", encoding="utf-8") as log:
        for cycle in range(args.rounds):
            for i, (size, c, n, warm, idle, opts) in enumerate(cases):
                labels = ["old", "new"]
                if (cycle + i) % 2:
                    labels.reverse()
                if idle is None and "socks_read_lowat" not in opts:
                    labels.insert(cycle % 3, "direct")
                for label in labels:
                    result = trial(label, size, c, n, opts, idle, warm)
                    if not result["ok"]:
                        raise RuntimeError(result)
