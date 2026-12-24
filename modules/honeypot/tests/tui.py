import ast
import unicodedata
import errno
import fcntl
import http.server
import json
import os
import pty
import select
import signal
import struct
import subprocess as sp
import tempfile
import termios
import threading
import time
from pathlib import Path


os.nice(19)
SRC = Path(__file__).resolve().parents[1]
WORK = Path(tempfile.mkdtemp(prefix="hp-tui-"))
CTL = WORK / "honeypotctl"
TABLE = WORK / "table"
DB = WORK / "bans.db"
PAUSE = WORK / "pause"
PAUSE.write_bytes(struct.pack("=I", 0))


class StubStatus(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = (b"Active connections: 3 \nserver accepts handled requests\n"
                b" 10 10 17 \nReading: 1 Writing: 2 Waiting: 0 \n")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def compile_ctl():
    table_obj = WORK / "table.o"
    store_obj = WORK / "store.o"
    sp.run(["cc", "-std=gnu17", "-Wall", "-Wextra", "-Werror", "-O3", "-c",
            str(SRC / "table.c"), "-o", str(table_obj)], check=True)
    sp.run(["cc", "-std=gnu17", "-Wall", "-Wextra", "-Werror", "-O3", "-c",
            str(SRC / "store.c"), "-o", str(store_obj)], check=True)
    sp.run(["rustc", "--edition=2021", "-O", str(SRC / "main.rs"),
            "-C", f"link-arg={table_obj}", "-C", f"link-arg={store_obj}",
            "-C", "link-arg=-lsqlite3", "-o", str(CTL)], check=True)


ENV = dict(os.environ, HP_TABLE=str(TABLE), HP_DB=str(DB), HP_CAP="100",
           HP_PAUSE_FILE=str(PAUSE), TERM="xterm-256color")


def cli(*args, timeout=10):
    return sp.run([str(CTL), *args], env=ENV, text=True, capture_output=True,
                  check=True, timeout=timeout).stdout


def assert_record(address, present):
    listing = cli("list", "--raw")
    actual = any(line.startswith(address + " ") for line in listing.splitlines())
    assert actual == present, (address, present, listing)


class TerminalSession:
    def __init__(self, args=(), rows=30, cols=110):
        self.master, self.slave = pty.openpty()
        fcntl.ioctl(self.slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        self.original_modes = termios.tcgetattr(self.slave)
        self.output = bytearray()
        self.closed = False
        self.pid = os.fork()
        if self.pid == 0:
            try:
                os.close(self.master)
                os.setsid()
                fcntl.ioctl(self.slave, termios.TIOCSCTTY, 0)
                for fd in (0, 1, 2):
                    os.dup2(self.slave, fd)
                if self.slave > 2:
                    os.close(self.slave)
                os.tcsetpgrp(0, os.getpgrp())
                argv = [str(CTL), *args]
                os.execve(str(CTL), argv, ENV)
            except BaseException as exc:
                os.write(2, f"could not start terminal test process: {exc}\n".encode())
                os._exit(127)

    def write(self, value):
        if isinstance(value, str):
            value = value.encode()
        os.write(self.master, value)

    def read_available(self, timeout=0.1):
        ready, _, _ = select.select([self.master], [], [], timeout)
        if not ready:
            return b""
        try:
            chunk = os.read(self.master, 65536)
        except OSError as exc:
            if exc.errno == errno.EIO:
                return b""
            raise
        self.output.extend(chunk)
        return chunk

    def text(self):
        return self.output.decode("utf-8", "replace")

    def wait_for(self, needle, timeout=5, start=0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            text = self.output[start:].decode("utf-8", "replace")
            if needle in text:
                return text
            self.read_available(min(0.1, max(0.0, deadline - time.monotonic())))
        raise AssertionError(f"terminal output did not contain {needle!r}: {self.text()[-5000:]}")

    def settle(self, timeout=0.4):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if not self.read_available(min(0.1, max(0.0, deadline - time.monotonic()))):
                return

    def wait_exit(self, timeout=5):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.read_available(0.05)
            waited, status = os.waitpid(self.pid, os.WNOHANG)
            if waited:
                self.pid = 0
                self.read_available(0)
                if os.WIFEXITED(status):
                    return os.WEXITSTATUS(status)
                if os.WIFSIGNALED(status):
                    return -os.WTERMSIG(status)
                raise AssertionError(("unexpected child wait status", status))
        raise AssertionError(f"terminal child did not exit: {self.text()[-3000:]}")

    def assert_restored(self):
        current = termios.tcgetattr(self.slave)
        assert current == self.original_modes, (self.original_modes, current)

    def close(self):
        if self.closed:
            return
        self.closed = True
        if self.pid:
            try:
                os.killpg(self.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                os.waitpid(self.pid, 0)
            except ChildProcessError:
                pass
            self.pid = 0
        os.close(self.master)
        os.close(self.slave)


def enter_confirmed_action(session, key, value, yes=True):
    start = len(session.output)
    session.write(key)
    session.wait_for("IP [秒数]", start=start)
    session.write(value + "\r")
    session.wait_for("[y/N]", start=start)
    session.write("y" if yes else "n")
    session.settle()


def check_help_return(session, help_key, return_key):
    start = len(session.output)
    session.write(help_key)
    session.wait_for("Esc / q / ? 返回", start=start)
    start = len(session.output)
    session.write(return_key)
    session.wait_for("1 封禁与白名单", start=start)


def json_command(*args):
    output = cli(*args).strip()
    value = json.loads(output)
    assert isinstance(value, (dict, list)), (args, value)
    return value


def check_columns():
    tree = ast.parse((SRC / "terminal.py").read_text(encoding="utf-8"))
    names = {"cell_width", "cells", "fit", "grid", "label", "stamp", "row_table"}
    tree.body = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
    scope = dict(unicodedata=unicodedata, time=time)
    exec(compile(tree, "terminal.py", "exec"), scope)
    cells = scope["cells"]
    for width in (64, 79, 109):
        rows = [dict(ip=addr, flags=flag, expires=expires, region="中国 · 上海", remote=12345,
                     port=443, tx=123, rx=456) for addr, flag, expires in
                [("192.0.2.1", 4, 0), ("2001:db8:1111:2222:3333:4444:5555:6666", 2, 2000000000)]]
        for tcp in (False, True):
            header, lines = scope["row_table"](rows, width, tcp)
            assert all(cells(line) == cells(header) <= width for line in lines)
            for line, tag in zip(lines, ("白名单", "手动封禁")):
                col = "12345" if tcp else tag
                assert cells(line.split(col)[0]) == cells(header.split("对端  " if tcp else "类型")[0])
                if "地区" in header:
                    assert cells(line.split("中国")[0]) == cells(header.split("地区")[0])


def main():
    check_columns()
    compile_ctl()
    cli("init")

    # A non-terminal invocation keeps the one-shot status behavior.
    status = sp.run([str(CTL)], env=ENV, text=True, capture_output=True,
                    check=True, timeout=10).stdout
    assert "自动封禁" in status, status

    # Exercise the read-only JSON commands. Nginx status uses a local stub.
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), StubStatus)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    ENV["HP_STUB_STATUS"] = f"http://127.0.0.1:{server.server_port}/status"
    try:
        stats = json_command("stats", "--json")
        assert stats["table"]["capacity"] == 100, stats
        assert stats["counts"]["auto"] == 0 and stats["counts"]["white"] == 0, stats
        nginx = json_command("nginx", "--json")
        assert nginx["active"] == 3 and nginx["requests"] == 17, nginx
        connections = json_command("connections", "--json")
        assert isinstance(connections["total"], int) and isinstance(connections["rows"], list), connections
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)

    # Pause writes the shared four-byte file; resume restores four zero bytes.
    before = int(time.time())
    cli("pause", "300")
    deadline = int(cli("pause-status").strip().split("=", 1)[1])
    assert before + 290 <= deadline <= int(time.time()) + 300, deadline
    assert len(PAUSE.read_bytes()) == 4
    cli("resume")
    assert PAUSE.read_bytes() == struct.pack("=I", 0)
    assert cli("pause-status").strip() == "pause_until=0"

    # The default TTY mode supports ban, allow, cancellation, filtering, removal,
    # unban-all, pause, resume, and q while restoring the original terminal modes.
    session = TerminalSession()
    try:
        session.wait_for("HoneyPot")
        session.wait_for("4 连接管理")
        for key, marker in [("\t", "封禁概况与规则分布"), ("3", "每 10 秒刷新连接和请求统计"),
                            ("4", "管理连接"), ("\x1b", "详情")]:
            start = len(session.output)
            session.write(key)
            session.wait_for(marker, start=start)
        check_help_return(session, "?", "\x1b")
        check_help_return(session, b"\x1bOP", "q")
        enter_confirmed_action(session, "b", "203.0.113.10 60")
        assert_record("203.0.113.10", True)
        enter_confirmed_action(session, "a", "198.51.100.20 60")
        assert_record("198.51.100.20", True)
        enter_confirmed_action(session, "b", "192.0.2.99 60", yes=False)
        assert_record("192.0.2.99", False)

        start = len(session.output)
        session.write("/")
        session.wait_for("搜索（留空重置）", start=start)
        session.write("203.0.113.10\r")
        session.wait_for("/203.0.113.10", start=start)
        session.settle()
        start = len(session.output)
        session.write("u")
        session.wait_for("[y/N]", start=start)
        session.write("y")
        session.wait_for("已移除记录", start=start)
        assert_record("203.0.113.10", False)
        assert_record("198.51.100.20", True)

        enter_confirmed_action(session, "b", "192.0.2.30 60")
        start = len(session.output)
        session.write("X")
        session.wait_for("输入 YES 确认", start=start)
        session.write("YES\r")
        session.settle()
        assert_record("192.0.2.30", False)
        assert_record("198.51.100.20", True)

        start = len(session.output)
        session.write("p")
        session.wait_for("300 / 900 / 1800 / 3600", start=start)
        session.write("300\r")
        session.wait_for("[y/N]", start=start)
        session.write("y")
        session.settle()
        assert int(cli("pause-status").strip().split("=", 1)[1]) > int(time.time())

        start = len(session.output)
        session.write("R")
        session.wait_for("恢复拦截 [y/N]", start=start)
        session.write("y")
        session.settle()
        assert cli("pause-status").strip() == "pause_until=0"
        assert PAUSE.read_bytes() == struct.pack("=I", 0)

        session.write("q")
        assert session.wait_exit() == 0
        session.assert_restored()
    finally:
        session.close()

    # The help page must scroll on a short terminal and return with q.
    session = TerminalSession(rows=16)
    try:
        session.wait_for("HoneyPot")
        start = len(session.output)
        session.write("?")
        first_page = session.wait_for("Esc / q / ? 返回", start=start)
        assert "操作帮助" in first_page, first_page
        assert "浏览与查询" in first_page, first_page
        assert "y 确认操作" not in first_page, first_page
        start = len(session.output)
        session.write(b"\x1b[6~")
        session.wait_for("y 确认操作", start=start)
        start = len(session.output)
        session.write("q")
        session.wait_for("1 封禁与白名单", start=start)
        session.write("q")
        assert session.wait_exit() == 0
        session.assert_restored()
    finally:
        session.close()

    # Explicit tui mode also starts on a terminal, and Ctrl-C restores termios.
    session = TerminalSession(("tui",))
    try:
        session.wait_for("F1 帮助")
        session.write(b"\x03")
        assert session.wait_exit() == 0
        session.assert_restored()
    finally:
        session.close()

    print(f"PASS honeypotctl TUI, pause file, and JSON CLI checks; files retained at {WORK}")


if __name__ == "__main__":
    main()
