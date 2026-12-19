import ipaddress
import os
import re
import signal
import socket
import sqlite3
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path


os.nice(19)
if len(sys.argv) != 2:
    raise SystemExit("usage: python3 modules/honeypot/tests/service_ready.py NGINX_SOURCE_DIRECTORY")
ctl = Path(sys.argv[1]).resolve() / "objs" / "honeypotctl"
if not ctl.is_file():
    raise SystemExit(f"missing build artifact: {ctl}")
root = Path(tempfile.mkdtemp(prefix="hp-service-ready-", dir="/dev/shm"))
db = root / "bans.db"
env = dict(os.environ, HP_TABLE=str(root / "table"), HP_DB=str(db), HP_CAP="256")
env.pop("NOTIFY_SOCKET", None)


def command(*args, environment=env):
    return sp.check_output([ctl, *args], env=environment, text=True).strip()


def table_rows(environment):
    result = {}
    for line in command("list", "--raw", environment=environment).splitlines():
        match = re.fullmatch(r"(\S+) flags=(\d+) expires=(\d+) touched=(\d+)", line)
        assert match, line
        address, flags, expires, touched = match.groups()
        ip = ipaddress.ip_address(address)
        packed = ip.packed if ip.version == 6 else ipaddress.IPv6Address("::ffff:" + address).packed
        result[packed] = int(flags), int(expires), int(touched)
    return result


def database_rows(conn):
    return {bytes(address): (flags, expires, touched) for address, flags, expires, touched
            in conn.execute("SELECT addr,flags,expires,touched FROM bans")}


def wait_until(predicate, description, proc, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        if proc.poll() is not None:
            raise AssertionError((description, "service exited", proc.returncode))
        time.sleep(0.01)
    raise AssertionError((description, "timed out"))


def stop(proc):
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
    assert proc.wait(timeout=10) == 0


command("init")
command("ban", "192.0.2.1")
command("allow", "192.0.2.2")
command("ban", "192.0.2.3")
conn = sqlite3.connect(db, timeout=0, isolation_level=None)
conn.execute("BEGIN IMMEDIATE")
log = root / "service.log"
with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify, log.open("wb") as output:
    notify.bind(str(root / "notify.sock"))
    service_env = dict(env, NOTIFY_SOCKET=str(root / "notify.sock"))
    proc = sp.Popen([ctl, "serve"], env=service_env, stdout=sp.DEVNULL, stderr=output)
    try:
        wait_until(lambda: b"database snapshot pending" in log.read_bytes(), "initial sync failure", proc)
        notify.settimeout(0.35)
        try:
            message = notify.recv(128)
        except socket.timeout:
            pass
        else:
            raise AssertionError(("unexpected readiness while database is locked", message))
        command("unban", "192.0.2.3")
        command("ban", "192.0.2.4")
        expected = table_rows(env)
        conn.execute("ROLLBACK")
        notify.settimeout(10)
        assert notify.recv(128) == b"READY=1"
        assert database_rows(conn) == expected
        assert b"database snapshots resumed" in log.read_bytes()
        command("ban", "2001:db8::5")
        expected = table_rows(env)
        wait_until(lambda: database_rows(conn) == expected, "post-readiness sync", proc)
    finally:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        stop(proc)
        conn.close()

restored = dict(env, HP_TABLE=str(root / "restored-table"))
with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
    notify.bind(str(root / "restored-notify.sock"))
    notify.settimeout(10)
    proc = sp.Popen([ctl, "serve"], env=dict(restored, NOTIFY_SOCKET=str(root / "restored-notify.sock")),
                    stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    try:
        assert notify.recv(128) == b"READY=1"
        assert table_rows(restored) == expected
    finally:
        stop(proc)
print(f"PASS service readiness after database failure, retry, and restart, {root}")
