use super::*;
fn feed(text: &str, apply: bool) {
    if !apply {
        print!("{text}");
        return;
    }
    let mut cmd = Command::new("/usr/sbin/ipset")
        .args(["-exist", "restore"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    cmd.stdin
        .take()
        .unwrap()
        .write_all(text.as_bytes())
        .unwrap();
    assert!(cmd.wait().unwrap().success());
}
pub fn sync(
    cur: &Entries,
    last: &Entries,
    initial: bool,
    protected: &[(IpAddr, u8)],
    now: u64,
    apply: bool,
) {
    for (v4, num, family, exe) in [
        (true, 4, "inet", "/usr/sbin/iptables"),
        (false, 6, "inet6", "/usr/sbin/ip6tables"),
    ] {
        let live = format!("nhp_block{num}");
        let safe = format!("nhp_safe{num}");
        let stage = format!("nhp_stage{num}");
        let mut text = String::new();
        if initial {
            text+=&format!("create {safe} hash:net family {family}\ncreate nhp_tmp{num} hash:net family {family}\nflush nhp_tmp{num}\n");
            for (ip, width) in protected.iter().filter(|(ip, _)| ip.is_ipv4() == v4) {
                text += &format!("add nhp_tmp{num} {ip}/{width}\n");
            }
            text+=&format!("swap nhp_tmp{num} {safe}\ncreate {live} hash:ip family {family} maxelem 2100000 timeout 0\ncreate {stage} hash:ip family {family} maxelem 2100000 timeout 0\nflush {stage}\n");
        } else {
            for ip in last
                .keys()
                .filter(|ip| ip.is_ipv4() == v4 && !cur.contains_key(ip))
            {
                text += &format!("del {live} {ip}\n");
            }
        }
        let set = if initial { &stage } else { &live };
        for (ip, end) in cur {
            if ip.is_ipv4() != v4 || (!initial && last.get(ip) == Some(end)) {
                continue;
            }
            let ttl = if *end == 0 { 0 } else { (end - now).min(86400) };
            text += &format!("add {set} {ip} timeout {ttl}\n");
        }
        if initial {
            text += &format!("swap {stage} {live}\nflush {stage}\n");
        }
        if !text.is_empty() {
            feed(&text, apply);
        }
        if initial {
            let args = [
                "-m",
                "set",
                "--match-set",
                &live,
                "src",
                "-m",
                "set",
                "!",
                "--match-set",
                &safe,
                "src",
                "-m",
                "addrtype",
                "!",
                "--src-type",
                "LOCAL",
                "--dst-type",
                "LOCAL",
                "-m",
                "conntrack",
                "--ctdir",
                "ORIGINAL",
                "-j",
                "DROP",
            ];
            if !apply {
                println!("{exe} -t mangle -I PREROUTING {}", args.join(" "));
                continue;
            }
            let invoke = |action: &str| {
                Command::new(exe)
                    .args(["-w", "5", "-t", "mangle", action, "PREROUTING"])
                    .args(args)
                    .output()
                    .unwrap()
            };
            if !invoke("-C").status.success() {
                let out = invoke("-I");
                assert!(
                    out.status.success(),
                    "{}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
    }
}
