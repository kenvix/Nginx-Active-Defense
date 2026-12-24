"""Exercise honeypotctl JSON connection, close, and metrics commands on Linux."""

import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess as sp
import tempfile
import threading
import time


os.nice(19)
source = Path(__file__).resolve().parents[1]
build = Path(tempfile.mkdtemp(prefix="hp-ctl-connection-build-"))
root = Path(tempfile.mkdtemp(prefix="hp-ctl-connection-", dir="/dev/shm"))
ctl = build / "honeypotctl"
for name in ("table", "store"):
    sp.run(["cc", "-std=gnu17", "-Wall", "-Wextra", "-Werror", "-O3", "-pthread",
            "-c", source / f"{name}.c", "-o", build / f"{name}.o"], check=True)
sp.run(["rustc", "--edition=2021", "-O", source / "main.rs",
        "-C", f"link-arg={build / 'table.o'}", "-C", f"link-arg={build / 'store.o'}",
        "-C", "link-arg=-lsqlite3", "-C", "link-arg=-pthread", "-o", ctl], check=True)

metrics = root / "metrics"
close_path = root / "close.sock"
stale_close_path = root / "stale-close.sock"
env = dict(os.environ, HP_TABLE=str(root / "table"), HP_DB=str(root / "bans.db"),
           HP_CAP="64", HP_METRICS=str(metrics), HP_CLOSE_SOCKET=str(close_path))
for name in ("HP_TCP_PORTS", "HP_PAUSE_FILE", "HP_MMDB", "HP_STUB_STATUS"):
    env.pop(name, None)


def command(*args, environment=env):
    return sp.run([ctl, *args], env=environment, text=True, capture_output=True)


def json_command(*args, environment=env):
    result = command(*args, environment=environment)
    assert result.returncode == 0, (args, result.returncode, result.stderr)
    return json.loads(result.stdout)


sp.run([ctl, "init"], env=env, check=True, stdout=sp.DEVNULL)

# Keep a single established loopback socket whose local port is selected by the test.
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    tcp_env = dict(env, HP_TCP_PORTS=str(port))
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.connect(("127.0.0.1", port))
        accepted, _ = listener.accept()
        with accepted:
            data = json_command("connections", "--json", environment=tcp_env)
            assert data["total"] == 1, data
            assert len(data["rows"]) == 1, data
            row = data["rows"][0]
            assert row["port"] == port and row["local"] == "127.0.0.1", row
            assert row["ip"] == "127.0.0.1" and row["remote"] > 0, row
            assert row["inode"] > 0 and re.fullmatch(
                r"[1-9]\d*-[A-F0-9]{8}:[A-F0-9]{4}-[A-F0-9]{8}:[A-F0-9]{4}", row["id"]), row

            calls = []
            calls_lock = threading.Lock()
            stop_server = threading.Event()
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as mock:
                mock.bind(str(close_path))
                mock.listen()
                mock.settimeout(0.1)

                def serve_mock():
                    while not stop_server.is_set():
                        try:
                            peer, _ = mock.accept()
                        except socket.timeout:
                            continue
                        with peer:
                            with peer.makefile("rb") as request:
                                received = json.loads(request.readline(4096))
                            with calls_lock:
                                calls.append(received)
                            peer.sendall(b'{"ok":true}\n')

                thread = threading.Thread(target=serve_mock, daemon=True)
                thread.start()
                try:
                    closed = command("close", row["id"], environment=tcp_env)
                    assert closed.returncode == 0, (closed.returncode, closed.stderr)
                    assert "连接已关闭" in closed.stdout, closed.stdout
                    assert client.getpeername() == ("127.0.0.1", port)
                    assert accepted.getpeername() == client.getsockname()
                    with calls_lock:
                        assert len(calls) == 1 and calls[0]["id"] == row["id"], calls
                        assert calls[0]["inode"] == row["inode"], calls
                    stale_id = row["id"]
                finally:
                    stop_server.set()
                    thread.join(timeout=2)

# The mock acknowledges requests without touching the established TCP socket.
# After it ends, closing the TCP endpoints makes the captured ID stale.
deadline = time.monotonic() + 3
while time.monotonic() < deadline:
    current = json_command("connections", "--json", environment=tcp_env)
    if current["total"] == 0:
        break
    time.sleep(0.02)
assert current["total"] == 0, current

# Any stale or unknown ID must be rejected before connecting to the close handler.
stale_env = dict(tcp_env, HP_CLOSE_SOCKET=str(stale_close_path))
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as mock:
    mock.bind(str(stale_close_path))
    mock.listen()
    mock.settimeout(0.2)
    unexpected = []
    stop_server = threading.Event()

    def reject_invalid_calls():
        while not stop_server.is_set():
            try:
                peer, _ = mock.accept()
            except socket.timeout:
                continue
            unexpected.append(peer.recv(4096))
            peer.close()

    thread = threading.Thread(target=reject_invalid_calls, daemon=True)
    thread.start()
    try:
        stale = command("close", stale_id, environment=stale_env)
        assert stale.returncode != 0 and "连接已变化" in stale.stderr, (stale.returncode, stale.stderr)
        unknown_id = "1-0100007F:0050-0100007F:0001"
        unknown = command("close", unknown_id, environment=stale_env)
        assert unknown.returncode != 0 and "连接已变化" in unknown.stderr, (unknown.returncode, unknown.stderr)
        time.sleep(0.25)
        assert not unexpected, unexpected
    finally:
        stop_server.set()
        thread.join(timeout=2)

# Write all ten counters into the current five-minute metrics bucket.
slots = 2016
columns = 10
now_epoch = int(time.time()) // 300
values = list(range(1, columns + 1))
cells = [0] * (slots * columns)
offset = (now_epoch % slots) * columns
cells[offset:offset + columns] = [(now_epoch << 32) | value for value in values]
metrics.write_bytes(struct.pack(f"={slots * columns}Q", *cells))
stats = json_command("stats", "--json")
assert stats["hours"] == 24, stats
assert stats["rules"] is not None and list(stats["rules"].values()) == values, stats
assert stats["hits"] == sum(values[:8]), stats
assert stats["buckets"] == [[now_epoch * 300, *values]], stats
assert stats["counts"] == dict(auto=0, protocol=0, manual=0, white=0, v4=0, v6=0), stats

print(f"PASS honeypotctl connections JSON, mocked close validation, and stats JSON: {root}, {build}")
