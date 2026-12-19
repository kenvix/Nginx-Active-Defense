"""Socket-activated local handler for a single Nginx TCP connection."""
import ipaddress
import json
import re
import subprocess
import sys


def close(row):
    port, remote, inode = row["port"], row["remote"], row["inode"]
    if any(type(n) is not int for n in (port, remote, inode)):
        return False
    if port not in (80, 443) or not 1 <= remote <= 65535 or inode <= 0:
        return False
    family = {"tcp": "-4", "tcp6": "-6"}[row["family"]]

    def endpoint(value):
        if "%" in value:
            raise ValueError
        ip = ipaddress.ip_address(value)
        if family == "-6" and ip.version == 4:
            ip = ipaddress.IPv6Address("::ffff:" + str(ip))
        return str(ip)

    local, peer = endpoint(row["local"]), endpoint(row["ip"])
    match = ["state", "established", "src", local, "sport", "=", str(port),
             "dst", peer, "dport", "=", str(remote)]

    def inspect(options):
        return subprocess.run(["/usr/bin/ss", family, options, *match],
                              text=True, capture_output=True, timeout=1,
                              check=True).stdout.splitlines()

    lines = inspect("-Hntpe")
    if len(lines) != 1 or '("nginx",pid=' not in lines[0]:
        return False
    if not re.search(r"\bino:" + str(inode) + r"\b", lines[0]):
        return False
    inspect("-HntK")
    return not inspect("-Hnt")


if __name__ == "__main__":
    try:
        ok = close(json.loads(sys.stdin.buffer.readline(1024)))
    except (KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError):
        ok = False
    print(json.dumps({"ok": ok}))
