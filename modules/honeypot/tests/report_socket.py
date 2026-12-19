import ipaddress
import os
import re
import signal
import socket
import sqlite3
import stat
import subprocess as sp
import tempfile
import time
from contextlib import closing
from pathlib import Path


os.nice(19)
source = Path(__file__).resolve().parents[1]
build = Path(tempfile.mkdtemp(prefix="hp-report-build-"))
root = Path(tempfile.mkdtemp(prefix="hp-report-socket-", dir="/dev/shm"))
ctl = build / "honeypotctl"
for name in ("table", "store"):
    sp.run(["cc", "-std=gnu17", "-Wall", "-Wextra", "-Werror", "-O3", "-pthread",
            "-c", source / f"{name}.c", "-o", build / f"{name}.o"], check=True)
sp.run(["rustc", "--edition=2021", "-O", source / "main.rs",
        "-C", f"link-arg={build / 'table.o'}", "-C", f"link-arg={build / 'store.o'}",
        "-C", "link-arg=-lsqlite3", "-C", "link-arg=-pthread", "-o", ctl], check=True)

report_path = root / "report.sock"
db = root / "bans.db"
env = dict(os.environ, HP_TABLE=str(root / "table"), HP_DB=str(db), HP_CAP="64",
           HP_REPORT_SOCKET=str(report_path))
env.pop("NOTIFY_SOCKET", None)


def command(*args, environment=env):
    return sp.check_output([ctl, *args], env=environment, text=True).strip()


def packed(address):
    ip = ipaddress.ip_address(address)
    return ipaddress.IPv6Address(f"::ffff:{address}").packed if ip.version == 4 else ip.packed


def table_rows(environment):
    rows = {}
    for line in command("list", "--raw", environment=environment).splitlines():
        match = re.fullmatch(r"(\S+) flags=(\d+) expires=(\d+) touched=(\d+)", line)
        assert match, line
        address, flags, expires, touched = match.groups()
        rows[packed(address)] = int(flags), int(expires), int(touched)
    return rows


def database_rows():
    with closing(sqlite3.connect(f"file:{db}?mode=ro", uri=True)) as conn:
        return {bytes(address): (flags, expires, touched) for address, flags, expires, touched
                in conn.execute("SELECT addr,flags,expires,touched FROM bans")}


def wait_until(predicate, description, proc, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        if proc.poll() is not None:
            raise AssertionError((description, "service exited", proc.returncode))
        time.sleep(0.02)
    raise AssertionError((description, "timed out"))


def stop(proc):
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
    assert proc.wait(timeout=10) == 0


command("init")
command("allow", "192.0.2.30", "7200")
command("ban", "192.0.2.31", "7200")
initial = table_rows(env)
assert initial[packed("192.0.2.30")][0] == 4
assert initial[packed("192.0.2.31")][0] == 2

with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify, (root / "service.log").open("ab") as log:
    notify.bind(str(root / "ready.sock"))
    notify.settimeout(10)

    def start(environment):
        proc = sp.Popen([ctl, "serve"], env=dict(environment, NOTIFY_SOCKET=str(root / "ready.sock")),
                        stdout=sp.DEVNULL, stderr=log)
        try:
            assert notify.recv(128) == b"READY=1"
            assert stat.S_IMODE(report_path.stat().st_mode) == 0o660
            return proc
        except BaseException:
            stop(proc)
            raise

    proc = start(env)
    try:
        wal = Path(f"{db}-wal")
        wal_size = wal.stat().st_size
        before = int(time.time())
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sender:
            for address in ("192.0.2.10", "2001:db8::10", "192.0.2.30", "192.0.2.31"):
                sender.sendto(packed(address), str(report_path))
            malformed = packed("2001:db8::99")
            for payload in (b"", malformed[:1], malformed[:15], malformed + b"x", malformed * 2):
                sender.sendto(payload, str(report_path))
            sender.sendto(packed("2001:db8::20"), str(report_path))

        expected_keys = set(initial) | {packed(a) for a in ("192.0.2.10", "2001:db8::10", "2001:db8::20")}
        wait_until(lambda: packed("2001:db8::20") in table_rows(env), "report processing", proc)
        after = int(time.time())
        rows = table_rows(env)
        assert set(rows) == expected_keys, rows
        for address in ("192.0.2.10", "2001:db8::10", "2001:db8::20"):
            flags, expires, touched = rows[packed(address)]
            assert flags == 1 and before <= touched <= after and expires == touched + 3600, (address, rows)
        for address in ("192.0.2.30", "192.0.2.31"):
            assert rows[packed(address)] == initial[packed(address)], rows
        wait_until(lambda: wal.stat().st_size > wal_size, "background database sync", proc)
    finally:
        stop(proc)
    assert database_rows() == rows, (database_rows(), rows)

    restored = dict(env, HP_TABLE=str(root / "restored-table"))
    proc = start(restored)
    try:
        assert table_rows(restored) == rows, table_rows(restored)
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sender:
            sender.sendto(packed("2001:db8::21"), str(report_path))
        wait_until(lambda: command("check", "2001:db8::21", environment=restored) == "1",
                   "report after restart", proc)
        restarted_rows = table_rows(restored)
    finally:
        stop(proc)
    assert database_rows() == restarted_rows, (database_rows(), restarted_rows)

print(f"PASS report socket IPv4, IPv6, duration, malformed packets, manual records and restart: {root}, {build}")
