mod ipset;
use std::collections::BTreeMap;
use std::{
    env,
    io::Write,
    net::IpAddr,
    process::{Command, Stdio},
    thread,
    time::Duration,
};
fn run(data: &str) {
    let mut p = Command::new("/usr/sbin/nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    p.stdin.take().unwrap().write_all(data.as_bytes()).unwrap();
    assert!(p.wait().unwrap().success());
}
type Entries = BTreeMap<IpAddr, u64>;
extern "C" {
    fn read_bans(
        path: *const std::ffi::c_char,
        force: i32,
        ctx: *mut std::ffi::c_void,
        emit: extern "C" fn(*mut std::ffi::c_void, *const [u8; 16], u64),
    ) -> i32;
}
extern "C" fn emit(ctx: *mut std::ffi::c_void, ptr: *const [u8; 16], end: u64) {
    let v6 = std::net::Ipv6Addr::from(unsafe { *ptr });
    let ip = v6
        .to_ipv4_mapped()
        .map(IpAddr::V4)
        .unwrap_or(IpAddr::V6(v6));
    unsafe { &mut *ctx.cast::<Entries>() }.insert(ip, end);
}
fn main() {
    let db =
        std::ffi::CString::new(env::var("HP_DB").unwrap_or("/var/lib/honeypot/bans.db".into()))
            .unwrap();
    let args: Vec<_> = env::args().collect();
    let legacy = args.iter().any(|s| s == "--iptables");
    let mut protected = Vec::new();
    let apply = args.iter().any(|v| v == "--apply");
    let follow = args.iter().any(|v| v == "--watch");
    let protect =
        env::var("HP_PROTECT").expect("HP_PROTECT must include management and proxy networks");
    assert!(!protect.is_empty());
    let mut initial=String::from("add table inet nhp_managed\nadd chain inet nhp_managed inbound { type filter hook prerouting priority -149; policy accept; }\nadd set inet nhp_managed banned4 { type ipv4_addr; flags timeout; }\nadd set inet nhp_managed banned6 { type ipv6_addr; flags timeout; }\nflush chain inet nhp_managed inbound\nflush set inet nhp_managed banned4\nflush set inet nhp_managed banned6\nadd rule inet nhp_managed inbound fib saddr type local return\n");
    for network in protect
        .split(',')
        .chain(["127.0.0.0/8", "::1", "0.0.0.0", "::"])
    {
        let mut parts = network.split('/');
        let addr = parts.next().unwrap().parse::<IpAddr>().unwrap();
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let width = parts
            .next()
            .map(|s| s.parse::<u8>().unwrap())
            .unwrap_or(max);
        assert!(parts.next().is_none() && width <= max && width > 0);
        protected.push((addr, width));
        let family = if max == 32 { "ip" } else { "ip6" };
        initial +=
            &format!("add rule inet nhp_managed inbound {family} saddr {addr}/{width} return\n");
    }
    for (family, num) in [("ip", 4), ("ip6", 6)] {
        initial+=&format!("add rule inet nhp_managed inbound {family} saddr @banned{num} fib daddr type local ct direction original drop\n");
    }
    let mut last = Entries::new();
    let mut tick = 0;
    loop {
        let mut commands = String::new();
        if tick % 3000 == 0 {
            commands += &initial;
            last.clear();
        }
        let mut cur = Entries::new();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let result = unsafe {
            read_bans(
                db.as_ptr(),
                (tick % 3000 == 0) as i32,
                (&mut cur as *mut Entries).cast(),
                emit,
            )
        };
        if result < 0 {
            panic!("cannot read active bans")
        }
        if result == 0 {
            thread::sleep(Duration::from_millis(100));
            tick += 1;
            continue;
        }
        cur.retain(|_, end| *end == 0 || *end > now);
        if legacy {
            ipset::sync(&cur, &last, tick % 3000 == 0, &protected, now, apply);
            if !follow {
                break;
            }
            last = cur;
            tick += 1;
            thread::sleep(Duration::from_millis(100));
            continue;
        }
        for (ip, end) in &last {
            if cur.get(ip) != Some(end) && *end == 0 {
                let num = if ip.is_ipv4() { 4 } else { 6 };
                commands += &format!("delete element inet nhp_managed banned{num} {{ {ip} }}\n");
            }
        }
        if last
            .iter()
            .any(|(ip, end)| *end != 0 && cur.get(ip) != Some(end))
        {
            commands = initial.clone();
            last.clear();
        }
        for (ip, end) in &cur {
            if last.get(ip) == Some(end) {
                continue;
            }
            let num = if ip.is_ipv4() { 4 } else { 6 };
            let ttl = if *end == 0 {
                String::new()
            } else {
                format!(" timeout {}s", (*end - now).min(86400))
            };
            commands += &format!("add element inet nhp_managed banned{num} {{ {ip}{ttl} }}\n");
        }
        if !commands.is_empty() {
            if apply {
                run(&commands)
            } else {
                print!("{commands}")
            }
        }
        if !follow {
            break;
        }
        last = cur;
        tick += 1;
        thread::sleep(Duration::from_millis(100));
    }
}
