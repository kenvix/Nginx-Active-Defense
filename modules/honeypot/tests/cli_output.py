import ipaddress
import os
import pwd
import re
import sqlite3
import subprocess as sp
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path


os.nice(19)
if len(sys.argv) != 2:
    raise SystemExit("usage: python3 modules/honeypot/tests/cli_output.py NGINX_SOURCE_DIRECTORY")

obj = Path(sys.argv[1]).resolve() / "objs"
ctl = obj / "honeypotctl"
if not ctl.is_file():
    raise SystemExit(f"missing build artifact: {ctl}")

root = Path(tempfile.mkdtemp(prefix="hp-cli-output-"))
if os.getuid() == 0:
    nobody = pwd.getpwnam("nobody").pw_uid
    os.chown(root, nobody, -1)

db = root / "bans.db"
table = root / "table-empty"
os.environ.update(HP_TABLE=str(table), HP_DB=str(db), HP_CAP="32")


def run(*args):
    return sp.check_output([ctl, *args], text=True).strip()


run("init")
if os.getuid() == 0:
    os.chown(table, nobody, -1)

empty_status = run("status")
for label in ("自动封禁", "手动封禁", "白名单", "变更次数"):
    assert label in empty_status, (label, empty_status)
empty_raw_status = run("status", "--raw")
assert re.fullmatch(r"automatic=0 capacity=32 changes=\d+", empty_raw_status), empty_raw_status
empty_list = run("list")
assert "IP 地址" in empty_list and "共 0 条有效记录" in empty_list, empty_list
assert run("list", "--raw") == ""

now = int(time.time())
expires = now + 24 * 60 * 60
touched = now - 30
records = (
    (1, ipaddress.IPv6Address("::ffff:192.0.2.10").packed, 1, expires, touched),
    (2, ipaddress.IPv6Address("::ffff:198.51.100.20").packed, 2, 0, now - 20),
    (3, ipaddress.IPv6Address("2001:db8:1234:5678:9abc:def0:1234:5678").packed,
     4, expires, now - 10),
)
with sqlite3.connect(db) as conn:
    conn.executemany("INSERT INTO bans VALUES (?,?,?,?,?)", records)

restored_table = root / "table-restored"
os.environ["HP_TABLE"] = str(restored_table)
run("init")
if os.getuid() == 0:
    os.chown(restored_table, nobody, -1)

status = run("status")
for label in ("自动封禁", "手动封禁", "白名单", "变更次数"):
    assert label in status, (label, status)
raw_status = run("status", "--raw")
assert re.fullmatch(r"automatic=1 capacity=32 changes=\d+", raw_status), raw_status

listing = run("list")
for label in ("IP 地址", "类型", "可同步", "到期时间", "最近活动", "永久", "UTC",
              "192.0.2.10", "198.51.100.20", "2001:db8:1234:5678:9abc:def0:1234:5678",
              "自动封禁", "手动封禁", "白名单"):
    assert label in listing, (label, listing)
assert datetime.fromtimestamp(expires, timezone.utc).strftime("%Y-%m-%d %H:%M:%S") in listing
assert datetime.fromtimestamp(touched, timezone.utc).strftime("%Y-%m-%d %H:%M:%S") in listing

lines = listing.splitlines()
typed_rows = [line for line in lines if any(
    label in line for label in ("自动封禁", "手动封禁", "白名单")
)]
assert len(typed_rows) == 3, typed_rows
type_columns = [min(line.index(label) for label in ("自动封禁", "手动封禁", "白名单")
                     if label in line) for line in typed_rows]
assert len(set(type_columns)) == 1, (type_columns, typed_rows)

raw_list = run("list", "--raw").splitlines()
assert len(raw_list) == 3, raw_list
raw_records = {line.split(" flags=", 1)[0]: line for line in raw_list}
assert raw_records["192.0.2.10"].startswith("192.0.2.10 flags=1 "), raw_records
assert raw_records["198.51.100.20"].startswith("198.51.100.20 flags=2 "), raw_records
assert raw_records["2001:db8:1234:5678:9abc:def0:1234:5678"].startswith(
    "2001:db8:1234:5678:9abc:def0:1234:5678 flags=4 "
), raw_records

print("PASS honeypotctl Chinese and raw status/list output, empty table, UTC dates, and IPv4/IPv6 columns")
