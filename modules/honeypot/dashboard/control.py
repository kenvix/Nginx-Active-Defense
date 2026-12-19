"""Manage the same mapped table as Nginx and the persistence service."""
import ctypes as ct
import ipaddress
import logging
import mmap
import os
import secrets
import ssl
import threading
import time
from pathlib import Path
from urllib.parse import unquote

TOKEN = secrets.token_urlsafe(32)
WRITER = threading.Lock()


def certificate(name):
    path = os.getenv(name)
    return ssl.PEM_cert_to_DER_cert(Path(path).read_text("ascii")) if path else None


ADMIN = certificate("HP_ADMIN_CERT")
GATEWAY = certificate("HP_GATEWAY_CERT")
deadline = None


def authorized(request):
    if not ADMIN:
        return False
    peer = request.connection.getpeercert(binary_form=True)
    if GATEWAY and peer == GATEWAY:
        fields = request.headers.get_all("X-HP-Client-Cert", [])
        if len(fields) != 1 or len(fields[0]) > 16384:
            return False
        try:
            peer = ssl.PEM_cert_to_DER_cert(unquote(fields[0]))
        except (ValueError, UnicodeError):
            return False
    return peer == ADMIN


class IP(ct.Structure):
    _fields_ = [("a", ct.c_uint64), ("b", ct.c_uint64)]


if ADMIN:
    lib = ct.CDLL(os.getenv("HP_TABLE_LIB", "/opt/honeypot/libhptable.so"))
    lib.attach_table.argtypes = [ct.c_char_p, ct.c_uint]
    lib.attach_table.restype = ct.c_void_p
    lib.lookup.argtypes = [ct.c_void_p, IP, ct.c_uint, ct.c_int]
    lib.lookup.restype = ct.c_uint
    lib.change.argtypes = [ct.c_void_p, IP, ct.c_uint, ct.c_uint, ct.c_uint]
    lib.change.restype = ct.c_int
    lib.unban_all.argtypes = [ct.c_void_p]
    lib.unban_all.restype = ct.c_uint
    table = lib.attach_table(os.fsencode(os.environ["HP_TABLE"]), 0)
    if not table:
        raise RuntimeError("Cannot attach the configured HoneyPot table")
    if os.getenv("HP_PAUSE_FILE"):
        fd = os.open(os.environ["HP_PAUSE_FILE"], os.O_RDWR | os.O_NOFOLLOW)
        try:
            if os.fstat(fd).st_size != 4:
                raise ValueError("HP_PAUSE_FILE must contain exactly four bytes")
            mapping = mmap.mmap(fd, 4)
        finally:
            os.close(fd)
        deadline = ct.pointer(ct.c_uint32.from_buffer(mapping))
        lib.hp_pause_get.argtypes = [ct.POINTER(ct.c_uint32)]
        lib.hp_pause_get.restype = ct.c_uint32
        lib.hp_pause_set.argtypes = [ct.POINTER(ct.c_uint32), ct.c_uint32]
        lib.hp_pause_set.restype = None


def pause_until():
    return lib.hp_pause_get(deadline) if deadline is not None else 0


def execute(params):
    if not isinstance(params, dict):
        raise ValueError("请求格式不正确")
    action = params.get("action")
    if action in ("pause", "resume"):
        if deadline is None:
            return 409, {"error": "未配置暂停功能"}
        duration = params.get("seconds", 0)
        if type(duration) is not int or duration not in ((300, 900, 1800, 3600) if action == "pause" else (0,)):
            raise ValueError("暂停时长无效")
        until = int(time.time()) + duration if duration else 0
        with WRITER:
            lib.hp_pause_set(deadline, until)
            logging.info("admin action=%s until=%d", action, until)
        return 200, {"ok": True, "pause_until": until}
    if action not in ("check", "ban", "allow", "unban", "unban-all"):
        raise ValueError("不支持此操作")
    seconds = params.get("seconds", 0)
    if type(seconds) is not int or not 0 <= seconds <= 315360000:
        raise ValueError("有效期须为 0 到 315360000 秒")
    address = params.get("ip", "")
    if action == "unban-all":
        if params.get("confirm") != "UNBAN ALL" or address or seconds:
            raise ValueError("请确认解除全部封禁")
    else:
        if not isinstance(address, str) or "%" in address:
            raise ValueError("请输入单个 IPv4 或 IPv6 地址")
        try:
            parsed = ipaddress.ip_address(address)
            address = str(parsed)
            packed = parsed.packed
            if parsed.version == 4:
                packed = bytes(10) + b"\xff\xff" + packed
            key = IP.from_buffer_copy(packed)
        except ValueError:
            raise ValueError("请输入单个 IPv4 或 IPv6 地址") from None
    if not WRITER.acquire(blocking=False):
        return 409, {"error": "正在处理其他操作，请稍后重试"}
    try:
        if action == "unban-all":
            removed = lib.unban_all(table)
            logging.info("admin action=%s removed=%d", action, removed)
            return 200, {"ok": True, "removed": removed}
        now = int(time.time())
        if action != "check":
            flags = {"ban": 2, "allow": 4, "unban": 0}[action]
            if lib.change(table, key, flags, now + seconds if seconds else 0, now):
                return 409, {"error": "手动封禁和白名单已满"}
            logging.info("admin action=%s address=%s seconds=%d", action, address, seconds)
        return 200, {"ok": True, "ip": address, "flags": lib.lookup(table, key, now, 0)}
    finally:
        WRITER.release()
