"""Terminal front end. The build embeds dashboard collectors before this file."""
import signal
import subprocess
import sys
import threading
import time
import unicodedata
from collections import deque

STATE = Path(os.getenv("HP_TABLE", "/run/honeypot/table")).parent
STATUS = os.getenv("HP_STUB_STATUS", "http://127.0.0.1:9081/status")
if "HP_TCP_PORTS" not in os.environ:
    PORTS = {80, 443}
METRICS = METRICS or str(STATE / "metrics")
CLOSE_SOCKET = CLOSE_SOCKET or "/run/hp-connection/control.sock"
CTL = [os.environ["HP_CTL_EXE"]]
if Path(CTL[0]).name.startswith("ld-musl-"):
    CTL += ["--library-path", str(Path(CTL[0]).parent), os.environ["HP_CTL_BINARY"]]
RULES = ["自定义路径", "PHP 路径", "敏感文件", "管理与调试入口", "ThinkPHP",
         "随机诱饵", "robots.txt 诱饵", "异常协议", "重复拦截", "观察命中"]
NGINX = ["活跃连接", "已接受", "已处理", "请求数", "读取中", "写入中", "等待中"]
ERRORS = (ValueError, OSError, RuntimeError, sqlite3.Error, http.client.HTTPException)


def native(*args):
    result = subprocess.run([*CTL, *args], text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(result.stderr.splitlines()[0] if result.stderr else "操作失败")
    return result.stdout.strip()


def spark(values):
    peak = max(values, default=0) or 1
    return "".join("·▁▂▃▄▅▆▇█"[(n * 8 + peak - 1) // peak] for n in values)


def stats(hours):
    now = int(time.time())
    result = dict(hours=hours, status=native("status"), counts=None, rules=None,
                  pause_until=None, generated=now)
    result["table"] = {k: int(v) for k, v in
                       (field.split("=") for field in native("status", "--raw").split())}
    if os.getenv("HP_PAUSE_FILE"):
        result["pause_until"] = int(native("pause-status").split("=")[1])
    try:
        result["counts"] = bans(now)["counts"]
    except (OSError, sqlite3.Error, ValueError):
        pass
    try:
        start = now // 300 * 300 + 300 - hours * 3600
        series = [r for r in counters(now) if r[0] >= start]
        values = [sum(r[i] for r in series) for i in range(1, 11)]
        result.update(rules=dict(zip(RULES, values)), hits=sum(values[:8]), buckets=series)
    except (OSError, ValueError):
        pass
    return result


def stat_lines(data):
    table = data["table"]
    yield grid(("自动封禁占用", f"{table['automatic']:,} / {table['capacity']:,}",
                "变更次数", f"{table['changes']:,}"), (12, 19, 8, 14))
    counts = data["counts"]
    if counts:
        yield grid(("自动", "协议", "手动", "白名单", "IPv4", "IPv6"), (8,)*6)
        yield grid([counts[k] for k in ("auto", "protocol", "manual", "white", "v4", "v6")], (8,)*6)
    else:
        yield "数据库统计不可用"
    if data["rules"] is None:
        yield "规则统计不可用 · 请检查 HP_METRICS"
        return
    bins = [0] * 12
    end = data["generated"] // 300
    for epoch, *values in data["buckets"]:
        bins[11 - (end - epoch // 300) // data["hours"]] += sum(values[:8])
    yield f"近 {data['hours']} 小时命中 {data['hits']:,}    趋势 {spark(bins)}"
    yield grid(("规则", "    命中次数", "相对数量"), (16, 12, 20))
    peak = max(data["rules"].values()) or 1
    for name, n in data["rules"].items():
        yield grid((name, f"{n:>12,}", "█" * round(n * 20 / peak)), (16, 12, 20))


def locate(rows):
    if MMDB:
        try:
            geo = geography(rows)
            for r in rows:
                r["region"] = geo.get(r["ip"], {}).get("name", "")
        except (ImportError, OSError, ValueError, RuntimeError):
            return False
    return bool(MMDB)


def tcp():
    data = connections()
    data["geoip"] = locate(data["rows"])
    return data


def disconnect(ident):
    current = {r["id"]: r for r in connections()["rows"]}
    code, reply = close_connection({"id": ident}, current, threading.Lock())
    if code != 200:
        raise RuntimeError(reply["error"])
    return "连接已关闭"


def endpoint(r):
    peer = f"[{r['ip']}]" if ":" in r["ip"] else r["ip"]
    return f"{peer}:{r['remote']} → :{r['port']}"


def records(offset, size, query):
    rows = []
    with subprocess.Popen([*CTL, "list", "--raw"], stdout=subprocess.PIPE,
                          text=True, stderr=subprocess.DEVNULL) as proc:
        for line in proc.stdout:
            addr, *fields = line.split()
            if query not in addr.lower():
                continue
            if offset:
                offset -= 1
                continue
            rows.append(dict(ip=addr, **{k: int(v) for k, v in
                                         (field.split("=") for field in fields)}))
            if len(rows) > size:
                proc.terminate()
                break
        if proc.wait() and len(rows) <= size:
            raise RuntimeError("无法读取封禁表")
    locate(rows)
    return rows


def label(flags):
    return ("白名单" if flags & 4 else "手动封禁" if flags & 2 else
            "协议封禁" if flags & 16 else "自动封禁" if flags & 1 else "无记录")


def stamp(n):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(n)) if n else "永久"


def cell_width(ch):
    if unicodedata.combining(ch):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in "WF" else 1


def cells(text):
    return sum(cell_width(ch) for ch in text)


def grid(values, widths):
    fields = []
    for value, width in zip(values, widths):
        text = str(value)
        if cells(text) > width:
            text = fit(text, width - 1) + "…"
        fields.append(text + " " * (width - cells(text)))
    return "  ".join(fields)


def row_table(rows, width, tcp_view):
    ip_width = min(max([15] + [len(row["ip"]) for row in rows]),
                   max(15, width - (46 if tcp_view else 36)))
    if tcp_view:
        widths = [ip_width, 6, 6, 9, 9]
        labels = ["对端 IP", "对端", "本地", "发送(B)", "接收(B)"]
        values = [(r["ip"], r["remote"], r["port"], r["tx"], r["rx"]) for r in rows]
    else:
        widths = [ip_width, 8, 16]
        labels = ["IP 地址", "类型", "到期时间（本地）"]
        values = [(r["ip"], label(r["flags"]), stamp(r["expires"])) for r in rows]
    spare = width - sum(widths) - 2 * len(widths)
    if spare >= 4:
        widths.append(spare)
        labels.append("地区")
        values = [(*v, r.get("region") or "-") for v, r in zip(values, rows)]
    return grid(labels, widths), [grid(v, widths) for v in values]


def fit(text, width):
    out = []
    for ch in text:
        if not ch.isprintable():
            ch = " "
        width -= cell_width(ch)
        if width < 0:
            break
        out.append(ch)
    return "".join(out)


def screen(win):
    import curses as c
    c.raw()
    c.curs_set(0)
    c.set_escdelay(40)
    accent = c.A_BOLD
    if c.has_colors():
        c.use_default_colors()
        c.init_pair(1, c.COLOR_CYAN, -1)
        accent |= c.color_pair(1)

    def read_key():
        key = win.get_wch()
        if key == "\x03":
            raise KeyboardInterrupt
        return key

    def put(y, s, style=0):
        h, w = win.getmaxyx()
        if 0 <= y < h:
            win.addstr(y, 0, fit(s, w - 1), style)

    def help_page():
        guide = [
            "浏览与查询",
            "1 封禁与白名单    2 威胁统计    3 Nginx    4 连接管理",
            "Tab 切换页面，Esc 返回封禁列表，回车查看选中记录。",
            "↑ ↓ 或 k j 选择记录    ← → 或 PgUp PgDn 翻页",
            "/ 搜索 IP 或连接端口，清空后回车可重置搜索",
            "h 切换统计时段（1 小时、24 小时、7 天）",
            "r 立即刷新。主界面空闲时每 10 秒刷新一次。",
            "地址管理",
            "i 查询 IP    b 手动封禁    a 加入白名单",
            "直接回车使用所选 IP，也可以输入其他 IP。",
            "在 IP 后加有效秒数，例如 192.0.2.1 300。",
            "省略秒数或填 0 表示永久有效。",
            "u 移除所选封禁或白名单记录",
            "X 解除全部封禁，保留白名单。输入 YES 确认。",
            "拦截与连接",
            "p 暂停拦截 300、900、1800 或 3600 秒    R 提前恢复",
            "暂停需配置 HP_PAUSE_FILE，已有记录会保留。",
            "x 关闭所选 TCP 连接，需启用宿主机连接管理服务。",
            "y 确认操作    Esc 取消输入    主界面按 q 退出",
        ]
        top = 0
        win.timeout(-1)
        while True:
            height, _ = win.getmaxyx()
            page = max(1, height - 3)
            top = min(top, max(0, len(guide) - page))
            win.erase()
            put(0, "HoneyPot 操作帮助", accent)
            for n, line in enumerate(guide[top:top+page], top):
                put(n-top+1, line, accent if n in (0, 7, 14) else 0)
            put(height-1, "↑↓ 滚动   PgUp/PgDn 翻页   Esc / q / ? 返回", accent)
            key = read_key()
            if key in ("q", "?", "\x1b", c.KEY_F1, "\n", "\r"):
                return
            if key in (c.KEY_DOWN, "j", c.KEY_NPAGE, c.KEY_RIGHT):
                top += 1 if key in (c.KEY_DOWN, "j") else page
            if key in (c.KEY_UP, "k", c.KEY_PPAGE, c.KEY_LEFT):
                top = max(0, top - (1 if key in (c.KEY_UP, "k") else page))

    def ask(title, confirm=False):
        win.timeout(-1)
        buf = ""
        while True:
            y = win.getmaxyx()[0] - 1
            win.move(y, 0)
            win.clrtoeol()
            put(y, title + (" [y/N]" if confirm else " " + buf + "▏"), accent)
            key = read_key()
            if confirm:
                return key in ("y", "Y") and len(fit(title + " [y/N]", win.getmaxyx()[1]-1)) == len(title)+6
            if key in ("\n", "\r", c.KEY_ENTER):
                return buf.strip()
            if key in ("\x1b", c.KEY_RESIZE):
                return None
            if key in (c.KEY_BACKSPACE, "\x7f", "\b"):
                buf = buf[:-1]
            elif isinstance(key, str) and key.isascii() and key.isprintable() and len(buf) < 80:
                buf += key

    tab = index = offset = 0
    hours = 24
    history = deque(maxlen=48)
    query = message = ""
    refresh = True
    rows = []
    while True:
        height, width = win.getmaxyx()
        size = max(1, height - 8)
        win.erase()
        put(0, "HoneyPot", accent)
        if width >= 65 and height >= 12:
            xpos = 10
            for n, name in enumerate(("1 封禁与白名单", "2 威胁统计", "3 Nginx", "4 连接管理")):
                win.addstr(0, xpos, " " + name + " ", c.A_REVERSE | c.A_BOLD if n == tab else accent)
                xpos += cells(name) + 3
        if height < 12 or width < 65:
            put(1, "请将终端调整至至少 65 × 12，按 q 退出")
            if read_key() == "q":
                return
            refresh = True
            continue
        if refresh:
            rows, lines, title, heading = [], [], "", ""
            try:
                if tab == 0:
                    summary = dict(f.split("=") for f in native("status", "--raw").split())
                    try:
                        since = (int(time.time()) // 300 - 287) * 300
                        hits = sum(sum(b[1:9]) for b in counters(int(time.time())) if b[0] >= since)
                    except (OSError, ValueError):
                        hits = "-"
                    try:
                        total = connections()["total"]
                    except (OSError, ValueError):
                        total = "-"
                    title = f"自动封禁 {summary['automatic']}   24h 命中 {hits}   TCP 连接 {total}"
                    if query:
                        title += "  /" + query
                    rows = records(offset, size, query)
                    heading, lines = row_table(rows, width - 1, False)
                elif tab == 1:
                    lines = list(stat_lines(stats(hours)))
                    title = f"威胁统计   最近 {hours} 小时   h 切换时段"
                    heading = "封禁概况与规则分布"
                elif tab == 2:
                    sample = nginx()
                    tick = time.monotonic()
                    if not history or tick - history[-1][0] >= 1:
                        history.append((tick, sample))
                    heading = grid(("指标", "          当前值"), (14, 16))
                    lines = [grid((k, f"{v:>16,}"), (14, 16)) for k, v in zip(NGINX, sample.values())]
                    lines.append(grid(("活跃连接趋势", spark([d["active"] for _, d in history])), (14, 48)))
                    if len(history) > 1:
                        last, prev = history[-2]
                        if sample["requests"] >= prev["requests"]:
                            rate = (sample["requests"] - prev["requests"]) / (tick - last)
                            lines.append(grid(("每秒请求", f"{rate:>16.2f}"), (14, 16)))
                    title = "Nginx · stub_status"
                else:
                    data = tcp()
                    matches = [r for r in data["rows"] if query in endpoint(r).lower()]
                    title = f"TCP 已建立 {data['total']}   显示 {len(matches)}"
                    title += "   " + ("可关闭连接" if Path(CLOSE_SOCKET).is_socket() else "关闭服务未启用")
                    if query:
                        title += "   /" + query
                    rows = matches[offset:]
                    heading, lines = row_table(rows, width - 1, True)
                if tab in (1, 2):
                    lines = lines[offset:]
                if offset and not lines:
                    index = offset = 0
                    continue
                if os.getenv("HP_PAUSE_FILE"):
                    deadline = int(native("pause-status").split("=")[1])
                    if deadline > time.time():
                        title = "暂停至 " + stamp(deadline) + "   " + title
            except ERRORS as exc:
                title = str(exc)
            refresh = False
        index = min(index, max(0, min(size, len(lines)) - 1))
        selected = rows[index] if rows else None
        put(1, title)
        put(2, heading, accent)
        for i, line in enumerate(lines[:size] or ["暂无记录"]):
            put(i + 3, line, c.A_REVERSE if i == index and selected else 0)
        put(height-5, f"第 {offset//size+1} 页   ↑↓ 选择   ←→ 翻页   Tab 切换   r 刷新   q 退出", accent)
        put(height-4, ("回车 详情   b 封禁   a 白名单   u 移除   / 搜索   X 全部解封",
                       "h 切换时段   1 小时 / 24 小时 / 7 天   Esc 返回",
                       "每 10 秒刷新连接和请求统计   Esc 返回",
                       "回车 管理连接   x 关闭连接   b 封禁 IP   a 白名单   / 搜索")[tab])
        put(height-3, "? / F1 帮助   p 暂停   R 恢复   i 查询 IP", accent)
        put(height-2, message or (selected["ip"] if selected else ""))
        win.timeout(10000)
        try:
            key = read_key()
        except c.error:
            refresh = True
            continue
        message = ""
        try:
            if key == "q":
                return
            if key in ("?", c.KEY_F1):
                help_page()
                refresh = True
                continue
            if key == "\t":
                key = str((tab + 1) % 4 + 1)
            elif key == "\x1b":
                key = "1"
            elif key in ("\n", "\r", c.KEY_ENTER) and selected:
                win.erase()
                put(0, "连接管理" if tab == 3 else "记录详情", accent)
                put(2, "IP      " + selected["ip"])
                put(3, "地区    " + (selected.get("region") or "-"))
                if tab == 3:
                    put(4, f"端口    对端 {selected['remote']}   本地 {selected['port']}")
                    put(5, f"队列    发送 {selected['tx']} B   接收 {selected['rx']} B")
                    put(6, "本地    " + selected["local"])
                    put(7, "x 关闭此连接" if Path(CLOSE_SOCKET).is_socket() else "关闭服务未启用", accent)
                else:
                    put(4, "类型    " + label(selected["flags"]))
                    put(5, "到期    " + stamp(selected["expires"]))
                    put(6, "活动    " + stamp(selected["touched"]))
                    put(7, "u 移除此记录", accent)
                put(9, "b 封禁 IP   a 加入白名单   i 查询 IP   Esc 返回", accent)
                win.timeout(-1)
                key = read_key()
                if key not in ("a", "b", "i", "x" if tab == 3 else "u"):
                    continue
            if key in ("1", "2", "3", "4", c.KEY_RESIZE):
                if key != c.KEY_RESIZE:
                    tab = int(key)-1
                query = ""
                offset = index = 0
            elif key in ("j", c.KEY_DOWN, "k", c.KEY_UP):
                index = max(0, index + (1 if key in ("j", c.KEY_DOWN) else -1))
                continue
            elif key in (c.KEY_RIGHT, c.KEY_NPAGE) and len(lines) > size:
                offset += size
                index = 0
            elif key in (c.KEY_LEFT, c.KEY_PPAGE):
                offset, index = max(0, offset-size), 0
            elif key == "/" and tab in (0, 3):
                value = ask("搜索（留空重置）")
                if value is not None:
                    query, offset, index = value.lower(), 0, 0
            elif key == "h" and tab == 1:
                hours = {1: 24, 24: 168, 168: 1}[hours]
                offset = 0
            elif key in ("b", "a", "i"):
                default = selected["ip"] if selected else ""
                value = ask("IP [秒数]  默认 " + default)
                if value is None:
                    continue
                parts = (value or default).split()
                if len(parts) not in (1, 2) or "%" in parts[0]:
                    raise ValueError("请输入 IP 和可选的有效秒数")
                addr = str(ipaddress.ip_address(parts[0]))
                if key == "i":
                    message = addr + "  " + label(int(native("check", addr)))
                    continue
                seconds = int(parts[1]) if len(parts) == 2 else 0
                if not 0 <= seconds <= 315360000:
                    raise ValueError("有效期超出范围")
                action = "ban" if key == "b" else "allow"
                if ask(f"{action} {addr} {str(seconds)+'s' if seconds else '永久'}", True):
                    native(action, addr, str(seconds))
                    message = "已更新 " + addr
            elif key == "u" and selected and tab == 0:
                if ask("移除" + label(selected["flags"]) + " " + selected["ip"], True):
                    native("unban", selected["ip"])
                    message = "已移除记录"
            elif key == "X" and ask("解除所有封禁，保留白名单。输入 YES 确认") == "YES":
                count = native("unban-all").split("=")[1]
                message = f"已解除 {count} 条封禁，白名单已保留"
            elif key == "p":
                duration = ask("暂停秒数 300 / 900 / 1800 / 3600")
                if duration and ask("暂停拦截 " + duration + " 秒", True):
                    until = int(native("pause", duration).split("=")[1])
                    message = "暂停至 " + stamp(until)
            elif key == "R" and ask("恢复拦截", True):
                native("resume")
                message = "已恢复拦截"
            elif key == "x" and tab == 3 and selected:
                if not Path(CLOSE_SOCKET).is_socket():
                    message = "未启用宿主机连接管理服务"
                elif ask("关闭 " + endpoint(selected), True):
                    message = disconnect(selected["id"])
        except ERRORS as exc:
            message = str(exc)
        refresh = True


def main():
    cmd, *args = sys.argv[1:]
    if cmd == "tui" and not args:
        import curses
        def stop(*_):
            raise KeyboardInterrupt
        for sig in (signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, stop)
        curses.wrapper(screen)
        return
    if cmd == "close" and len(args) == 1 and re.fullmatch(r"[1-9]\d*-[A-F0-9]+:[A-F0-9]{4}-[A-F0-9]+:[A-F0-9]{4}", args[0]):
        print(disconnect(args[0]))
        return
    raw = "--json" in args
    if raw:
        args.remove("--json")
    if cmd == "stats" and args in ([], ["1"], ["24"], ["168"]):
        data = stats(int(args[0]) if args else 24)
        lines = stat_lines(data)
    elif cmd == "nginx" and not args:
        data = nginx()
        lines = (f"{k}  {v}" for k, v in zip(NGINX, data.values()))
    elif cmd == "connections" and not args:
        data = tcp()
        rows = data["rows"]
        region = max([4] + [cells(r.get("region", "")) for r in rows])
        widths = [max([15] + [len(r["ip"]) for r in rows]), 6, 6, 10, 10, region]
        lines = [f"已建立 {data['total']}  列出 {len(rows)}",
                 grid(("对端 IP", "对端", "本地", "发送(B)", "接收(B)", "地区"), widths) + "  ID"]
        lines += [grid((r["ip"], r["remote"], r["port"], r["tx"], r["rx"],
                        r.get("region") or "-"), widths) + "  " + r["id"] for r in rows]
    else:
        raise ValueError("参数错误，请查看 honeypotctl --help")
    print(json.dumps(data, ensure_ascii=False) if raw else "\n".join(lines))


try:
    main()
except KeyboardInterrupt:
    pass
except ERRORS + (ImportError,) as exc:
    sys.exit(str(exc))
