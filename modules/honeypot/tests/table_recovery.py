import argparse
import ctypes
import multiprocessing
import os
import sqlite3
import subprocess as sp
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import threading


os.nice(19)
parser = argparse.ArgumentParser()
parser.add_argument("--records", type=int, default=1_000_000)
parser.add_argument("--batches", type=int, default=3000)
parser.add_argument("--rounds", type=int, default=30000)
args = parser.parse_args()
if not 128 <= args.records <= 2_000_000 or min(args.batches, args.rounds) < 1:
    raise SystemExit("invalid record, batch, or round count")

src = Path(__file__).resolve().parents[1]
root = Path(tempfile.mkdtemp(prefix="hp-table-recovery-", dir="/dev/shm"))
library = root / "test.so"
sp.run(["cc", "-std=gnu17", "-O3", "-shared", "-fPIC", "-pthread", "-I", str(src),
        str(src / "table.c"), str(src / "store.c"), str(src / "tests" / "table_test.c"),
        "-Wl,--wrap=sqlite3_exec", "-lsqlite3", "-o", str(library)], check=True)
lib = ctypes.CDLL(str(library))


class IP(ctypes.Structure):
    _fields_ = [("a", ctypes.c_uint64), ("b", ctypes.c_uint64)]


class Row(ctypes.Structure):
    _fields_ = [("key", IP), ("flags", ctypes.c_uint), ("until", ctypes.c_uint),
                ("touched", ctypes.c_uint)]


lib.attach_table.argtypes = [ctypes.c_char_p, ctypes.c_uint]
lib.attach_table.restype = ctypes.c_void_p
lib.change.argtypes = [ctypes.c_void_p, IP, ctypes.c_uint, ctypes.c_uint, ctypes.c_uint]
lib.change.restype = ctypes.c_int
lib.lookup.argtypes = [ctypes.c_void_p, IP, ctypes.c_uint, ctypes.c_int]
lib.lookup.restype = ctypes.c_uint
lib.snapshot_row.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.POINTER(Row)]
lib.snapshot_row.restype = ctypes.c_int
lib.start.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint, ctypes.c_int]
lib.start.restype = ctypes.c_int
lib.sync_db.restype = ctypes.c_int
lib.test_sequence.argtypes = [ctypes.c_void_p]
lib.test_sequence.restype = ctypes.c_uint
lib.test_abandon_lock.argtypes = [ctypes.c_void_p]
lib.test_failed_commits.restype = ctypes.c_uint


def key(number):
    return IP.from_buffer_copy((int.from_bytes(bytes.fromhex("20010db8000000000000000000000000"), "big")
                               + number).to_bytes(16, "big"))


def row_at(table, slot):
    row = Row()
    assert lib.snapshot_row(table, slot, ctypes.byref(row)) == 1
    return bytes(row.key), row.flags, row.until, row.touched


def run_child(function, timeout=180):
    proc = multiprocessing.get_context("fork").Process(target=function)
    proc.start()
    proc.join(timeout)
    if proc.is_alive():
        proc.terminate()
        proc.join(5)
        raise TimeoutError(function.__name__)
    assert proc.exitcode == 0, (function.__name__, proc.exitcode)


def seed_restore():
    db = root / "large.db"
    now = int(time.time())
    base = int.from_bytes(bytes(key(0)), "big")
    with sqlite3.connect(db) as conn:
        conn.execute("CREATE TABLE bans(slot INTEGER PRIMARY KEY,addr BLOB,flags INTEGER,expires INTEGER,touched INTEGER)")
        conn.executemany("INSERT INTO bans VALUES(?,?,?,?,?)", (
            (i + 1, (base + i).to_bytes(16, "big"), 1, 0, now - 1000 + i % 97)
            for i in range(args.records)))
        conn.executemany("INSERT INTO bans VALUES(?,?,?,?,?)", (
            (args.records + 1, bytes(key(2_000_001)), 2, 0, now),
            (args.records + 2, bytes(key(2_000_002)), 4, 0, now),
            (args.records + 3, bytes(key(2_000_003)), 1, now - 1, now - 100),
        ))
    conn.close()
    table_path = root / "large.table"

    def restore():
        assert lib.start(os.fsencode(db), os.fsencode(table_path), args.records, 0) == 0
        table = lib.attach_table(os.fsencode(table_path), 0)
        assert table
        seen = bytearray(args.records)
        for slot in range(1, args.records + 1):
            address, flags, until, touched = row_at(table, slot)
            i = int.from_bytes(address, "big") - base
            assert 0 <= i < args.records and not seen[i], (slot, i)
            assert (flags, until, touched) == (1, 0, now - 1000 + i % 97)
            seen[i] = 1
        assert all(seen)
        assert lib.lookup(table, key(2_000_001), now, 0) == 2
        assert lib.lookup(table, key(2_000_002), now, 0) == 4
        assert lib.lookup(table, key(2_000_003), now, 0) == 0
        for i in range(2_000_004, 2_004_098):
            assert lib.change(table, key(i), 2 if i % 2 else 4, 0, now) == 0
        assert lib.change(table, key(2_004_100), 2, 0, now) != 0
        assert lib.change(table, key(args.records - 1), 2, 0, now) != 0
        assert lib.lookup(table, key(args.records - 1), now, 0) == 1
        assert lib.change(table, key(2_000_001), 0, 0, now) == 0
        assert lib.change(table, key(args.records - 1), 2, 0, now) == 0
        assert lib.lookup(table, key(args.records - 1), now, 0) == 2
        assert lib.lookup(table, key(2_000_002), now, 0) == 4
        assert lib.change(table, key(2_004_101), 1, 0, now) == 0
        assert lib.lookup(table, key(2_004_101), now, 0) == 1
        print(f"PASS restored {args.records} automatic records and manual slot capacity", flush=True)

    run_child(restore)


def concurrent_table():
    table = lib.attach_table(os.fsencode(root / "concurrent.table"), 1)
    assert table
    now = int(time.time())
    first, second = key(10), key(20)
    a = (bytes(first), 1, now + 3600, now - 120)
    b = (bytes(second), 1, now + 7200, now - 240)
    assert lib.change(table, first, 1, a[2], a[3]) == 0
    barrier = threading.Barrier(4)

    def writer():
        barrier.wait()
        for i in range(args.rounds):
            key_value, state = (second, b) if i % 2 == 0 else (first, a)
            assert lib.change(table, key_value, 1, state[2], state[3]) == 0

    def reader():
        barrier.wait()
        for _ in range(args.rounds):
            assert row_at(table, 1) in (a, b)
            assert lib.lookup(table, first, now, 0) in (0, 1)

    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(writer)] + [pool.submit(reader) for _ in range(3)]
        for future in futures:
            future.result()
    assert lib.snapshot_row(table, 0, ctypes.byref(Row())) == 0
    assert lib.snapshot_row(table, 4098, ctypes.byref(Row())) == 0
    before = row_at(table, 1)
    run_child(lambda: lib.test_abandon_lock(table), timeout=10)
    assert lib.test_sequence(table) & 1
    assert row_at(table, 1) == before
    assert not lib.test_sequence(table) & 1
    assert lib.change(table, key(30), 1, 0, now) == 0
    assert lib.lookup(table, key(30), now, 0) == 1
    print(f"PASS {args.rounds} concurrent snapshot rounds and robust-lock recovery", flush=True)


def db_rows(conn):
    return {slot: (bytes(address), flags, expires, touched)
            for slot, address, flags, expires, touched in conn.execute(
                "SELECT slot,addr,flags,expires,touched FROM bans")}


def table_rows(table, cap):
    rows = {}
    for slot in range(1, cap + 4097):
        row = row_at(table, slot)
        if row[1]:
            rows[slot] = row
    return rows


def store_failures():
    db, path = root / "retry.db", root / "retry.table"
    assert lib.start(os.fsencode(db), os.fsencode(path), 128, 1) == 0
    assert lib.sync_db() == 0
    table = lib.attach_table(os.fsencode(path), 0)
    assert table
    now = int(time.time())

    def change(number, flags):
        assert lib.change(table, key(number), flags, 0, now) == 0

    conn = sqlite3.connect(db, timeout=0, isolation_level=None)
    try:
        change(100, 2)
        change(101, 4)
        assert lib.sync_db() == 0
        original = db_rows(conn)
        assert original == table_rows(table, 128)
        change(100, 0)
        change(102, 2)
        lib.test_fail_commit()
        assert lib.sync_db() == -1
        assert lib.test_failed_commits() == 1
        assert db_rows(conn) == original
        assert lib.sync_db() == 0
        assert db_rows(conn) == table_rows(table, 128)

        conn.execute("CREATE TRIGGER fail_insert BEFORE INSERT ON bans WHEN NEW.flags=4 "
                     "BEGIN SELECT RAISE(ABORT,'test insert failure'); END")
        previous = db_rows(conn)
        change(103, 4)
        assert lib.sync_db() == -1
        assert db_rows(conn) == previous
        conn.execute("DROP TRIGGER fail_insert")
        assert lib.sync_db() == 0
        assert db_rows(conn) == table_rows(table, 128)

        conn.execute("BEGIN IMMEDIATE")
        change(104, 2)
        assert lib.sync_db() == -1
        conn.execute("ROLLBACK")
        assert lib.sync_db() == 0
        assert db_rows(conn) == table_rows(table, 128)

        samples = []
        for batch in range(args.batches):
            for j in range(8):
                change(200 + j, 2 if (batch + j) % 2 else 4)
            assert lib.sync_db() == 0
            if (batch + 1) % 500 == 0:
                assert db_rows(conn) == table_rows(table, 128)
                rss = int(Path("/proc/self/statm").read_text().split()[1]) * os.sysconf("SC_PAGE_SIZE")
                samples.append((len(os.listdir("/proc/self/fd")), rss))
        assert db_rows(conn) == table_rows(table, 128)
        if len(samples) >= 2:
            assert max(fd for fd, _ in samples) == min(fd for fd, _ in samples), samples
            assert samples[-1][1] - samples[0][1] < 16 * 1024 * 1024, samples
        print(f"PASS SQLite commit/execute/lock retry and {args.batches} batches; "
              f"(FD, RSS bytes) {samples}", flush=True)
    finally:
        conn.close()


def restore_after_retry():
    conn = sqlite3.connect(root / "retry.db")
    try:
        expected = {(addr, flags, expires, touched) for addr, flags, expires, touched in conn.execute(
            "SELECT addr,flags,expires,touched FROM bans")}
    finally:
        conn.close()
    path = root / "retry-restored.table"
    assert lib.start(os.fsencode(root / "retry.db"), os.fsencode(path), 128, 0) == 0
    table = lib.attach_table(os.fsencode(path), 0)
    assert table
    assert set(table_rows(table, 128).values()) == expected
    print(f"PASS persisted restart after retries ({len(expected)} records)", flush=True)


seed_restore()
run_child(concurrent_table)
run_child(store_failures)
run_child(restore_after_retry)
print(f"PASS table recovery suite, {root}")
