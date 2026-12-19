"""Compare the old Nginx realip rules and the MoeNet real IP implementation.

Run on Linux or WSL with Python 3 and a C compiler. Both modules must be
built for the same Nginx binary, with http_realip and http_v2 enabled.
The script uses only loopback listeners and keeps its work directory.
"""

import argparse
import http.client
import json
import os
from pathlib import Path
import random
import signal
import socket
import statistics
import subprocess
import tempfile
import time


# A small local HTTP/1.1 client measures complete response latency in
# nanoseconds. Each thread owns a persistent connection. Destinations and
# source addresses are restricted to loopback.
CLIENT = r"""
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    int port, family, trusted, expected, failed;
    size_t count;
    const char *request;
    size_t request_len;
    uint64_t *latencies;
} job;
static pthread_barrier_t barrier;

static uint64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000ULL + t.tv_nsec;
}

static int connect_local(job *j) {
    int fd = socket(j->family, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    struct timeval timeout = { 10, 0 };
    if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) ||
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)))
        goto fail;
    if (j->family == AF_INET6) {
        struct sockaddr_in6 src = { .sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT };
        struct sockaddr_in6 dst = src;
        dst.sin6_port = htons(j->port);
        if (bind(fd, (struct sockaddr *)&src, sizeof(src)) ||
            connect(fd, (struct sockaddr *)&dst, sizeof(dst))) goto fail;
    } else {
        struct sockaddr_in src = { .sin_family = AF_INET };
        struct sockaddr_in dst = { .sin_family = AF_INET, .sin_port = htons(j->port) };
        src.sin_addr.s_addr = htonl(j->trusted ? 0x7f000002 : 0x7f000001);
        dst.sin_addr.s_addr = htonl(0x7f000001);
        if (bind(fd, (struct sockaddr *)&src, sizeof(src)) ||
            connect(fd, (struct sockaddr *)&dst, sizeof(dst))) goto fail;
    }
    return fd;
fail:
    close(fd);
    return -1;
}

static int exchange(int fd, job *j) {
    size_t sent = 0, used = 0, header_len = 0, body_len = 0;
    char buf[8192];
    while (sent < j->request_len) {
        ssize_t n = send(fd, j->request + sent, j->request_len - sent, MSG_NOSIGNAL);
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    while (!header_len) {
        if (used == sizeof(buf) - 1) return -1;
        ssize_t n = recv(fd, buf + used, sizeof(buf) - 1 - used, 0);
        if (n <= 0) return -1;
        used += (size_t)n;
        buf[used] = '\0';
        char *end = strstr(buf, "\r\n\r\n");
        if (!end) continue;
        header_len = (size_t)(end - buf) + 4;
        int status = 0;
        char *len = strcasestr(buf, "\r\nContent-Length:");
        if (sscanf(buf, "HTTP/1.%*d %d", &status) != 1 ||
            status != j->expected || !len || len >= end) return -1;
        body_len = (size_t)strtoul(len + strlen("\r\nContent-Length:"), NULL, 10);
        if (body_len > 65536) return -1;
    }
    size_t received = used - header_len;
    while (received < body_len) {
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) return -1;
        received += (size_t)n;
    }
    return received == body_len ? 0 : -1;
}

static void *run(void *arg) {
    job *j = arg;
    int fd = connect_local(j);
    pthread_barrier_wait(&barrier);
    if (fd < 0) { j->failed = 1; return NULL; }
    for (size_t i = 0; i < j->count; i++) {
        uint64_t start = now_ns();
        if (exchange(fd, j)) { j->failed = 1; break; }
        j->latencies[i] = now_ns() - start;
    }
    close(fd);
    return NULL;
}

static int compare(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

int main(int argc, char **argv) {
    if (argc != 8) return 2;
    int port = atoi(argv[1]), family = atoi(argv[2]) ? AF_INET6 : AF_INET;
    int trusted = atoi(argv[3]), expected = atoi(argv[4]);
    size_t count = strtoull(argv[5], NULL, 10), threads = strtoull(argv[6], NULL, 10);
    if (!count || !threads || threads > count) return 2;
    FILE *file = fopen(argv[7], "rb");
    char request[4096];
    if (!file) return 2;
    size_t request_len = fread(request, 1, sizeof(request), file);
    fclose(file);
    if (!request_len || request_len == sizeof(request)) return 2;
    uint64_t *lat = calloc(count, sizeof(*lat));
    job *jobs = calloc(threads, sizeof(*jobs));
    pthread_t *ids = calloc(threads, sizeof(*ids));
    if (!lat || !jobs || !ids || pthread_barrier_init(&barrier, NULL, threads + 1)) return 2;
    size_t offset = 0;
    for (size_t i = 0; i < threads; i++) {
        size_t n = count / threads + (i < count % threads);
        jobs[i] = (job){ port, family, trusted, expected, 0, n, request, request_len, lat + offset };
        offset += n;
        if (pthread_create(&ids[i], NULL, run, &jobs[i])) return 2;
    }
    uint64_t start = now_ns();
    pthread_barrier_wait(&barrier);
    int failed = 0;
    for (size_t i = 0; i < threads; i++) {
        pthread_join(ids[i], NULL);
        failed |= jobs[i].failed;
    }
    uint64_t elapsed = now_ns() - start;
    if (failed) {
        fprintf(stderr, "local connection or HTTP response failed\n");
        return 1;
    }
    qsort(lat, count, sizeof(*lat), compare);
    printf("%llu %llu\n", (unsigned long long)elapsed,
           (unsigned long long)lat[(99 * count + 99) / 100 - 1]);
    return 0;
}
"""


SCENARIOS = {
    "direct": {"ip": "127.0.0.1"},
    "trusted_xff4": {"ip": "198.51.100.7", "trusted": True, "xff": "198.51.100.7"},
    "untrusted_xff_428": {"status": 428, "xff": "198.51.100.7"},
    "moenet4": {"ip": "198.51.100.7", "auth": True, "guest": "198.51.100.7"},
    "trusted_xff6": {"ip": "2001:db8::7", "trusted": True, "xff": "2001:db8::7"},
    "moenet6": {"ip": "2001:db8::7", "auth": True, "guest": "2001:db8::7"},
    "ipv6_direct": {"ip": "::1", "ipv6": True},
    "moenet_no_ip": {"ip": "127.0.0.1", "auth": True},
    "moenet_site_lower": {"ip": "127.0.0.1", "host": "original.test", "site": "bench.test"},
    "moenet_site_mixed": {"ip": "127.0.0.1", "host": "original.test", "site": "BeNcH.TeSt"},
}
SITE_SCENARIOS = {"moenet_site_lower", "moenet_site_mixed"}
REDIRECT_BASES = ("direct", "trusted_xff4", "moenet4", "moenet_no_ip")
REDIRECT_SCENARIOS = {name + "_redirect" for name in REDIRECT_BASES}
for name in REDIRECT_BASES:
    SCENARIOS[name + "_redirect"] = {**SCENARIOS[name], "redirect": True}


def quote(path):
    return '"' + str(path).replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$") + '"'


def free_port():
    with socket.socket(socket.AF_INET) as v4, socket.socket(socket.AF_INET6) as v6:
        v4.bind(("127.0.0.1", 0))
        port = v4.getsockname()[1]
        v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        v6.bind(("::1", port))
        return port


def config(root, port, module, mode, baseline_mode):
    if mode == "old" and baseline_mode == "geo":
        settings = r"""
        moenet on;
        moenet_key test;
        set_real_ip_from 127.0.0.2/32;
        set_real_ip_from 2001:db8::/32;
        real_ip_header X-Forwarded-For;
        real_ip_recursive on;
        geo $realip_remote_addr $trusted_ip {
            default 0;
            127.0.0.2/32 1;
            2001:db8::/32 1;
        }
        map "$realip_remote_addr:$remote_addr" $via_gateway {
            ~^(.+):\1$ 0;
            default 1;
        }
        map "$trusted_ip:$via_gateway:$http_x_forwarded_for" $access_denied {
            default 0;
            ~^0:0:.+ 1;
        }
        map $via_gateway $direct_log { 0 1; default 0; }
        """
        direct, gateway = "$direct_log", "$via_gateway"
        reject = "if ($access_denied) { return 428; }"
    else:
        settings = """
        moenet on;
        moenet_key test;
        moenet_real_ip on;
        moenet_reject_untrusted_xff on;
        moenet_trusted_proxy 127.0.0.2/32;
        moenet_trusted_proxy 2001:db8::/32;
        """
        direct, gateway = "$moenet_direct", "$moenet_via_gateway"
        reject = ""
    return f"""
    load_module {quote(module)};
    daemon off;
    worker_processes 1;
    pid {quote(root / 'nginx.pid')};
    error_log {quote(root / 'error.log')} warn;
    events {{ worker_connections 2048; }}
    http {{
        {settings}
        keepalive_requests 100000000;
        keepalive_timeout 60s;
        log_format bench '$remote_addr "$request" $status';
        access_log /dev/null bench if={direct};
        access_log /dev/null bench if={gateway};
        server {{
            listen 127.0.0.1:{port};
            listen [::1]:{port} ipv6only=on;
            server_name bench.test;
            {reject}
            location = /verify {{
                add_header X-Bench-Direct {direct} always;
                add_header X-Bench-Gateway {gateway} always;
                add_header X-Bench-Host $host always;
                return 200 "$remote_addr";
            }}
            location = /verify-redirect {{ error_page 418 = /verify; return 418; }}
            location = /redirect {{ error_page 418 = /; return 418; }}
            location / {{ return 200 "$remote_addr"; }}
        }}
        server {{
            listen 127.0.0.1:{port};
            listen [::1]:{port};
            server_name original.test;
            return 409;
        }}
    }}
    """


def headers(spec):
    result = {"Host": spec.get("host", "bench.test"), "Connection": "keep-alive"}
    if "site" in spec:
        result["MoeNet-Site-Domain"] = spec["site"]
    if "xff" in spec:
        result["X-Forwarded-For"] = spec["xff"]
    if spec.get("auth"):
        result["MoeNet-Gateway-Token"] = "test"
    if "guest" in spec:
        result["MoeNet-Gateway-Real-Guest-IP"] = spec["guest"]
    return result


def worker_pid(master, deadline):
    children = Path(f"/proc/{master}/task/{master}/children")
    while time.monotonic() < deadline:
        try:
            for child in children.read_text().split():
                if b"worker process" in Path(f"/proc/{child}/cmdline").read_bytes():
                    return int(child)
        except (FileNotFoundError, ProcessLookupError):
            pass
        time.sleep(0.02)
    raise RuntimeError("Nginx worker did not start")


def cpu_ns(pid):
    # Linux scheduler accounting includes both user and system CPU time.
    value = int(Path(f"/proc/{pid}/schedstat").read_text().split()[0])
    if not value:
        raise RuntimeError("per-process scheduler CPU accounting is unavailable")
    return value


def verify(port, mode, baseline_mode, names):
    for name in names:
        spec = SCENARIOS[name]
        ipv6 = spec.get("ipv6", False)
        host = "::1" if ipv6 else "127.0.0.1"
        source = "::1" if ipv6 else ("127.0.0.2" if spec.get("trusted") else "127.0.0.1")
        conn = http.client.HTTPConnection(host, port, timeout=5, source_address=(source, 0))
        try:
            path = "/verify-redirect" if spec.get("redirect") else "/verify"
            conn.request("GET", path, headers=headers(spec))
            response = conn.getresponse()
            body = response.read().decode()
            status = spec.get("status", 200)
            if response.status != status:
                raise RuntimeError(f"{mode}/{name}: status {response.status}, expected {status}")
            if status == 200:
                gateway = bool(spec.get("trusted") or spec.get("guest"))
                if (mode == "new" or baseline_mode == "moenet") and spec.get("auth"):
                    gateway = True
                actual = (body, response.getheader("X-Bench-Direct"),
                          response.getheader("X-Bench-Gateway"))
                expected = (spec["ip"], str(int(not gateway)), str(int(gateway)))
                if actual != expected:
                    raise RuntimeError(f"{mode}/{name}: {actual!r}, expected {expected!r}")
                if "site" in spec and response.getheader("X-Bench-Host") != "bench.test":
                    raise RuntimeError(f"{mode}/{name}: site name was not normalized")
        finally:
            conn.close()


def start_nginx(binary, module, mode, root, worker_cpu, baseline_mode, verify_names):
    root.mkdir()
    (root / "logs").mkdir()
    port = free_port()
    conf = root / "nginx.conf"
    conf.write_text(config(root, port, module, mode, baseline_mode))
    command = [str(binary), "-p", str(root) + "/", "-c", str(conf)]
    check = subprocess.run(command + ["-t"], capture_output=True, text=True)
    if check.returncode:
        raise RuntimeError(f"{mode} nginx configuration failed:\n{check.stderr}")
    log = (root / "process.log").open("w")
    pin = None if worker_cpu is None else lambda: os.sched_setaffinity(0, {worker_cpu})
    try:
        process = subprocess.Popen(command, stdout=log, stderr=log, preexec_fn=pin)
    finally:
        log.close()
    try:
        worker = worker_pid(process.pid, time.monotonic() + 8)
        if worker_cpu is not None and os.sched_getaffinity(worker) != {worker_cpu}:
            raise RuntimeError(f"{mode}: worker CPU affinity was not applied")
        verify(port, mode, baseline_mode, verify_names)
        return process, worker, port
    except BaseException:
        process.terminate()
        process.wait(timeout=5)
        raise


def stop_nginx(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def measure(client, root, mode, name, port, worker, count, connections):
    spec = SCENARIOS[name]
    before = cpu_ns(worker)
    result = subprocess.run(
        [str(client), str(port), str(int(bool(spec.get("ipv6")))),
         str(int(bool(spec.get("trusted")))), str(spec.get("status", 200)),
         str(count), str(min(count, connections)), str(root / f"{name}.request")],
        capture_output=True, text=True, check=True,
    )
    after = cpu_ns(worker)
    elapsed_ns, p99_ns = map(int, result.stdout.split())
    if after <= before:
        raise RuntimeError(f"{mode}/{name}: worker CPU did not advance")
    return {"mode": mode, "scenario": name, "requests": count,
            "rps": count * 1e9 / elapsed_ns, "p99_us": p99_ns / 1000,
            "cpu_us_per_request": (after - before) / count / 1000}


def summary(rows):
    result = {}
    for metric in ("rps", "p99_us", "cpu_us_per_request"):
        values = [row[metric] for row in rows]
        median = statistics.median(values)
        mad = statistics.median(abs(value - median) for value in values)
        result[metric] = {"median": median, "mad_percent": 100 * mad / median if median else 0,
                          "min": min(values), "max": max(values)}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, required=True, help="Nginx executable")
    parser.add_argument("--old-module", type=Path, required=True)
    parser.add_argument("--new-module", type=Path, required=True)
    parser.add_argument("--baseline-mode", choices=("geo", "moenet"), default="geo",
                        help="Use geo/map rules or MoeNet rules for the old module")
    parser.add_argument("--requests", type=int, default=50000)
    parser.add_argument("--connections", type=int, default=16)
    parser.add_argument("--rounds", type=int, default=9)
    parser.add_argument("--site-rounds", type=int, help="Rounds for site selection scenarios")
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--measure-sites-only", action="store_true",
                           help="Verify all scenarios but measure only site selection")
    selection.add_argument("--redirect-comparison", action="store_true",
                           help="Measure ordinary requests and internal redirects")
    selection.add_argument("--xff-comparison", action="store_true",
                           help="Verify and measure trusted XFF requests and internal redirects")
    selection.add_argument("--xff-redirect-only", action="store_true",
                           help="Verify and measure trusted XFF internal redirects")
    parser.add_argument("--warmup", type=int, default=3000)
    parser.add_argument("--seed", type=int, default=1789)
    parser.add_argument("--worker-cpu", type=int, help="CPU shared by both Nginx workers")
    parser.add_argument("--client-cpu", type=int, nargs="+", help="CPUs for the client and controller")
    parser.add_argument("--work-dir", type=Path, help="Parent directory for retained artifacts")
    args = parser.parse_args()
    if not hasattr(os, "nice") or not Path("/proc/self/schedstat").is_file():
        parser.error("Linux or WSL with /proc scheduler accounting is required")
    site_rounds = args.site_rounds if args.site_rounds is not None else args.rounds
    if min(args.requests, args.connections, args.rounds, args.warmup, site_rounds) < 1:
        parser.error("request, connection, round and warmup counts must be positive")
    if args.requests > 100_000_000 or args.connections > 256:
        parser.error("requests must be <= 100000000 and connections <= 256")
    if (args.worker_cpu is None) != (args.client_cpu is None):
        parser.error("--worker-cpu and --client-cpu must be supplied together")
    if args.worker_cpu is not None:
        allowed = os.sched_getaffinity(0)
        client_cpus = set(args.client_cpu)
        if args.worker_cpu in client_cpus or not ({args.worker_cpu} | client_cpus) <= allowed:
            parser.error("worker and client CPUs must be distinct and available")
    os.nice(19)
    if args.client_cpu is not None:
        os.sched_setaffinity(0, set(args.client_cpu))
    binary = args.nginx.resolve(strict=True)
    modules = {"old": args.old_module.resolve(strict=True),
               "new": args.new_module.resolve(strict=True)}
    root = Path(tempfile.mkdtemp(prefix="moenet-realip-results-", dir=args.work_dir))
    print(f"Artifacts: {root}", flush=True)
    source, client = root / "client.c", root / "client"
    source.write_text(CLIENT)
    subprocess.run(["cc", "-O3", "-std=gnu17", "-pthread", str(source), "-o", str(client)], check=True)
    for name, spec in SCENARIOS.items():
        path = "/redirect" if spec.get("redirect") else "/"
        lines = [f"GET {path} HTTP/1.1"] + [f"{k}: {v}" for k, v in headers(spec).items()]
        (root / f"{name}.request").write_bytes(("\r\n".join(lines) + "\r\n\r\n").encode())
    running = {}
    rows = []
    if args.xff_redirect_only:
        measured = ["trusted_xff4_redirect"]
    elif args.xff_comparison:
        measured = ["trusted_xff4", "trusted_xff4_redirect"]
    elif args.redirect_comparison:
        measured = [name for name in SCENARIOS if name in REDIRECT_BASES or name in REDIRECT_SCENARIOS]
    else:
        measured = [name for name in SCENARIOS if name not in REDIRECT_SCENARIOS
                    and (not args.measure_sites_only or name in SITE_SCENARIOS)]
    try:
        for mode, module in modules.items():
            running[mode] = start_nginx(binary, module, mode, root / mode,
                                        args.worker_cpu, args.baseline_mode,
                                        measured if args.xff_comparison or args.xff_redirect_only else SCENARIOS)
        for name in measured:
            for mode in modules:
                _, worker, port = running[mode]
                measure(client, root, mode, name, port, worker, args.warmup, args.connections)
        rng = random.Random(args.seed)
        for round_index in range(max(args.rounds, site_rounds)):
            names = [name for name in measured
                     if round_index < (site_rounds if name in SITE_SCENARIOS else args.rounds)]
            rng.shuffle(names)
            for index, name in enumerate(names):
                order = ("old", "new") if (round_index + index) % 2 == 0 else ("new", "old")
                for mode in order:
                    _, worker, port = running[mode]
                    row = measure(client, root, mode, name, port, worker, args.requests, args.connections)
                    row["round"] = round_index + 1
                    rows.append(row)
            print(f"Round {round_index + 1}/{max(args.rounds, site_rounds)} completed", flush=True)
    finally:
        for process, _, _ in running.values():
            stop_nginx(process)
    summaries = {name: {mode: summary([r for r in rows if r["scenario"] == name and r["mode"] == mode])
                        for mode in modules} for name in measured}
    report = {"nginx": str(binary), "modules": {k: str(v) for k, v in modules.items()},
              "baseline_mode": args.baseline_mode,
              "requests": args.requests, "connections": args.connections, "rounds": args.rounds,
              "site_rounds": site_rounds,
              "measure_sites_only": args.measure_sites_only,
              "redirect_comparison": args.redirect_comparison,
              "xff_comparison": args.xff_comparison,
              "xff_redirect_only": args.xff_redirect_only,
              "warmup": args.warmup, "seed": args.seed, "worker_cpu": args.worker_cpu,
              "client_cpu": args.client_cpu, "runs": rows, "summary": summaries}
    (root / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    print("Scenario / mode     RPS (MAD%)         p99 us (MAD%)       worker us/req (MAD%)")
    for name, modes in summaries.items():
        for mode, metrics in modes.items():
            values = [f"{metrics[k]['median']:.2f} ({metrics[k]['mad_percent']:.1f}%)"
                      for k in ("rps", "p99_us", "cpu_us_per_request")]
            print(f"{name:20} {mode:3}  {values[0]:20} {values[1]:20} {values[2]}")
    print(f"Raw runs and noise ranges: {root / 'results.json'}")


if __name__ == "__main__":
    main()
