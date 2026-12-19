import argparse
import ctypes
import ipaddress
import os
import re
import signal
import socket
import sqlite3
import statistics
import subprocess as sp
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


os.nice(19)
parser = argparse.ArgumentParser()
parser.add_argument("nginx_source", type=Path)
parser.add_argument("--benchmark", action="store_true")
parser.add_argument("--baseline-store", type=Path)
args = parser.parse_args()
if args.baseline_store and not args.benchmark:
    parser.error("--baseline-store requires --benchmark")
src = Path(__file__).resolve().parents[1]
ctl = args.nginx_source.resolve() / "objs" / "honeypotctl"
if not ctl.is_file():
    raise SystemExit(f"missing build artifact: {ctl}")
root = Path(tempfile.mkdtemp(prefix="hp-store-sparse-", dir="/dev/shm"))


def environment(name):
    folder = root / name
    folder.mkdir()
    return dict(os.environ, HP_TABLE=str(folder / "table"), HP_DB=str(folder / "bans.db"),
                HP_CAP="1000000", NOTIFY_SOCKET=str(folder / "notify.sock"))


def start_service(binary, env):
    init_env = dict(env)
    init_env.pop("NOTIFY_SOCKET", None)
    sp.run([binary, "init"], env=init_env, check=True, timeout=30)
    notify = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    notify.bind(env["NOTIFY_SOCKET"])
    notify.settimeout(30)
    proc = sp.Popen([binary, "serve"], env=env)
    try:
        assert notify.recv(128) == b"READY=1"
    except BaseException:
        proc.terminate()
        proc.wait(timeout=5)
        raise
    finally:
        notify.close()
    return proc


def stop_service(proc):
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
    assert proc.wait(timeout=10) == 0


def wait_for_rows(db, expected):
    deadline = time.monotonic() + 10
    with sqlite3.connect(f"file:{db}?mode=ro", uri=True, isolation_level=None) as conn:
        while time.monotonic() < deadline:
            actual = {bytes(addr): (flags, expires, touched) for addr, flags, expires, touched
                      in conn.execute("SELECT addr,flags,expires,touched FROM bans")}
            if actual == expected:
                return
            time.sleep(0.005)
    raise AssertionError(("database did not match table", expected, actual))


def packed_address(value):
    address = ipaddress.ip_address(value)
    if address.version == 4:
        address = ipaddress.IPv6Address("::ffff:" + str(address))
    return address.packed


def snapshot(binary, env):
    text = sp.check_output([binary, "list", "--raw"], env=env, text=True)
    result = {}
    for line in text.splitlines():
        match = re.fullmatch(r"(\S+) flags=(\d+) expires=(\d+) touched=(\d+)", line)
        assert match, line
        address, flags, expires, touched = match.groups()
        result[packed_address(address)] = (int(flags), int(expires), int(touched))
    return result


class IP(ctypes.Structure):
    _fields_ = [("a", ctypes.c_uint64), ("b", ctypes.c_uint64)]


def correctness():
    library = root / "table-test.so"
    sp.run(["cc", "-std=gnu17", "-O2", "-shared", "-fPIC", "-pthread",
            str(src / "table.c"), "-o", str(library)], check=True)
    lib = ctypes.CDLL(str(library))
    lib.attach_table.argtypes = [ctypes.c_char_p, ctypes.c_uint]
    lib.attach_table.restype = ctypes.c_void_p
    lib.change.argtypes = [ctypes.c_void_p, IP, ctypes.c_uint, ctypes.c_uint, ctypes.c_uint]
    lib.change.restype = ctypes.c_int
    lib.lookup.argtypes = [ctypes.c_void_p, IP, ctypes.c_uint, ctypes.c_int]
    lib.lookup.restype = ctypes.c_uint
    env = environment("correctness")
    proc = start_service(ctl, env)
    try:
        table = lib.attach_table(os.fsencode(env["HP_TABLE"]), 0)
        assert table
        now = int(time.time())
        old = now - 120

        def key(i):
            packed = ipaddress.IPv6Address(int(ipaddress.IPv6Address("2001:db8::")) + i).packed
            return IP.from_buffer_copy(packed)

        def change(i, flags, stamp):
            assert lib.change(table, key(i), flags, 0, stamp) == 0

        def touch(i):
            assert lib.lookup(table, key(i), now, 1) == 1

        change(1, 1, old)
        wait_for_rows(env["HP_DB"], {bytes(key(1)): (1, 0, old)})
        for i in range(2, 22):
            change(i, 1 if i % 3 == 0 else 2 if i % 3 == 1 else 4, old)

        barrier = threading.Barrier(3)

        def worker(kind):
            barrier.wait(timeout=5)
            for j in range(40):
                i = 100 + kind * 100 + j
                if kind == 0:
                    change(i, 1, old)
                    touch(i)
                    if j % 2 == 0:
                        change(i, 0, now)
                elif kind == 1:
                    change(i, 2, now)
                    if j % 2 == 0:
                        change(i, 0, now)
                else:
                    change(i, 4, now)

        with ThreadPoolExecutor(max_workers=3) as pool:
            list(pool.map(worker, range(3)))
        expected = snapshot(ctl, env)
        for j in range(40):
            auto = bytes(key(100 + j))
            manual = bytes(key(200 + j))
            white = bytes(key(300 + j))
            assert (auto not in expected) if j % 2 == 0 else expected[auto] == (1, 0, now)
            assert (manual not in expected) if j % 2 == 0 else expected[manual][0] == 2
            assert expected[white][0] == 4
        wait_for_rows(env["HP_DB"], expected)
    finally:
        stop_service(proc)
    wait_for_rows(env["HP_DB"], expected)
    restored = dict(env, HP_TABLE=str(root / "correctness" / "restored-table"))
    sp.run([ctl, "init"], env=restored, check=True, timeout=30)
    assert snapshot(ctl, restored) == expected
    wait_for_rows(env["HP_DB"], expected)
    print(f"PASS sparse persistence, concurrent ban/unban/touch and restore ({len(expected)} records), {root}")


def benchmark():
    old_store = root / "store-baseline.c"
    if args.baseline_store:
        old_store.write_bytes(args.baseline_store.read_bytes())
    else:
        repo = src.parents[1]
        old_store.write_bytes(sp.check_output(["git", "-C", str(repo), "show", "HEAD:modules/honeypot/store.c"]))
    table_obj = root / "table.o"
    sp.run(["cc", "-std=gnu17", "-O3", "-c", str(src / "table.c"), "-o", str(table_obj)], check=True)
    ready_src, ready_obj = root / "baseline-ready.c", root / "baseline-ready.o"
    ready_src.write_text("__attribute__((weak)) int storage_ready(void) { return 1; }\n")
    sp.run(["cc", "-O3", "-c", str(ready_src), "-o", str(ready_obj)], check=True)
    libc = ctypes.CDLL(None, use_errno=True)
    libc.clock_getcpuclockid.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_int)]
    libc.clock_getcpuclockid.restype = ctypes.c_int
    for label, source in (("baseline", old_store), ("current", src / "store.c")):
        store_obj = root / f"store-{label}.o"
        binary = root / f"honeypotctl-{label}"
        sp.run(["cc", "-std=gnu17", "-O3", "-I", str(src), "-c", str(source), "-o", str(store_obj)], check=True)
        command = ["rustc", "--edition=2021", "-O", str(src / "main.rs"),
                   "-C", f"link-arg={table_obj}", "-C", f"link-arg={store_obj}"]
        if label == "baseline":
            command += ["-C", f"link-arg={ready_obj}"]
        command += ["-C", "link-arg=-lsqlite3", "-o", str(binary)]
        sp.run(command, check=True)
        env = environment(label)
        proc = start_service(binary, env)
        try:
            clock = ctypes.c_int()
            assert libc.clock_getcpuclockid(proc.pid, ctypes.byref(clock)) == 0
            samples = []
            expected = set()
            with sqlite3.connect(f"file:{env['HP_DB']}?mode=ro", uri=True, isolation_level=None) as conn:
                for i in range(10, 18):
                    address = f"192.0.2.{i}"
                    expected.add(packed_address(address))
                    before = time.clock_gettime_ns(clock.value)
                    sp.run([binary, "ban", address], env=env, check=True)
                    deadline = time.monotonic() + 10
                    while True:
                        actual = {bytes(row[0]) for row in conn.execute("SELECT addr FROM bans")}
                        if actual == expected:
                            break
                        if time.monotonic() >= deadline:
                            raise AssertionError((label, expected, actual))
                        time.sleep(0.001)
                    samples.append((time.clock_gettime_ns(clock.value) - before) / 1000)
            print(f"{label}: worker CPU microseconds per committed change {samples}; "
                  f"median {statistics.median(samples):.1f}")
        finally:
            stop_service(proc)
    print(f"Benchmark files: {root}")


if args.benchmark:
    benchmark()
else:
    correctness()
