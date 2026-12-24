use std::{
    env,
    ffi::{c_char, CString},
    thread,
    time::{Duration, Instant},
};
extern "C" {
    fn start(file: *const c_char, path: *const c_char, cap: u32, create: i32) -> i32;
    fn report_ip(bytes: *const u8) -> i32;
    fn stopped() -> i32;
    fn backup_db(path: *const c_char, dest: *const c_char) -> i32;
    fn sync_db() -> i32;
    fn storage_ready() -> i32;
    fn control(path: *const c_char, cmd: *const c_char, val: *const c_char, sec: u32) -> i32;
}
fn report_socket() -> std::io::Result<Option<std::os::unix::net::UnixDatagram>> {
    use std::os::unix::{fs::{FileTypeExt, PermissionsExt}, net::UnixDatagram};
    use std::{fs, path::PathBuf};
    let Some(path) = env::var_os("HP_REPORT_SOCKET").map(PathBuf::from) else {
        return Ok(None);
    };
    let parent = path.parent().filter(|_| path.is_absolute()).expect("absolute HP_REPORT_SOCKET");
    assert_eq!(fs::metadata(parent)?.permissions().mode() & 0o022, 0, "unsafe report directory");
    if let Ok(meta) = fs::symlink_metadata(&path) {
        assert!(meta.file_type().is_socket(), "expected a socket");
        let probe = UnixDatagram::unbound()?;
        match probe.connect(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => fs::remove_file(&path)?,
            _ => return Err(std::io::ErrorKind::AddrInUse.into()),
        }
    }
    let sock = UnixDatagram::bind(&path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
    sock.set_nonblocking(true)?;
    Ok(Some(sock))
}

fn main() {
    use std::io::IsTerminal;
    use std::os::unix::process::CommandExt;
    let args: Vec<_> = env::args().collect();
    let path = CString::new(env::var("HP_TABLE").unwrap_or("/run/honeypot/table".into())).unwrap();
    let tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let cmd = args.get(1).map(String::as_str).unwrap_or(if tty { "tui" } else { "status" });
    if matches!(cmd, "tui" | "stats" | "connections" | "close" | "nginx") {
        if cmd == "tui" && !tty {
            eprintln!("交互界面需要终端");
            std::process::exit(1);
        }
        let exe = env::current_exe().expect("honeypotctl executable");
        let mut python = std::process::Command::new("/usr/bin/python3");
        python.args(["-I", "-c", concat!(include_str!("dashboard/collectors.py"),
                                        "\n", include_str!("terminal.py")), cmd])
              .args(args.iter().skip(2)).env("HP_CTL_EXE", &exe);
        if exe.file_name().unwrap().to_string_lossy().starts_with("ld-musl-") {
            python.env("HP_CTL_BINARY", &args[0]);
        }
        eprintln!("无法启动 Python 3: {}", python.exec());
        std::process::exit(1);
    }
    if (cmd == "pause" && (args.len() != 3 || !matches!(args[2].as_str(), "300"|"900"|"1800"|"3600")))
        || (matches!(cmd, "resume" | "pause-status") && args.len() != 2) {
        eprintln!("用法：pause 300|900|1800|3600 或 resume 或 pause-status");
        std::process::exit(1);
    }
    if matches!(cmd, "pause" | "resume" | "pause-status") {
        let op = CString::new(cmd).unwrap();
        let duration = CString::new(args.get(2).map(String::as_str).unwrap_or("")).unwrap();
        std::process::exit(unsafe { control(path.as_ptr(), op.as_ptr(), duration.as_ptr(), 0) });
    }
    if matches!(cmd, "-h" | "--help" | "help") {
        println!("honeypotctl 命令\n\
  tui                   交互界面（终端默认）\n\
  status [--raw]        查看封禁表概况（非终端默认）\n\
  stats [1|24|168] [--json]  防护统计（小时）\n\
  nginx [--json]        Nginx 状态\n\
  connections [--json]  当前 TCP 连接\n\
  close ID              关闭指定的 Nginx 连接\n\
  pause 300|900|1800|3600    暂停拦截（秒）\n\
  resume / pause-status 恢复拦截或查询暂停期限\n\
  list [--raw]          列出有效记录\n\
  check IP              查询地址的标志值\n\
  ban IP [秒数]         手动封禁\n\
  allow IP [秒数]       加入白名单\n\
  unban IP              移除指定记录\n\
  unban-all             解除所有封禁，保留白名单\n\
  backup 文件           备份数据库\n\
  init / serve          初始化或运行保存服务");
        return;
    }
    if matches!(cmd, "status" | "list")
        && args.len() > 2 && (args.len() != 3 || args[2] != "--raw") {
        eprintln!("用法：honeypotctl {} [--raw]", cmd);
        std::process::exit(1);
    }
    if cmd == "backup" {
        let file =
            CString::new(env::var("HP_DB").unwrap_or("/var/lib/honeypot/bans.db".into())).unwrap();
        let dest = CString::new(args.get(2).expect("new destination path").as_str()).unwrap();
        std::process::exit(unsafe { backup_db(file.as_ptr(), dest.as_ptr()) })
    }
    if cmd == "serve" || cmd == "init" {
        let file =
            CString::new(env::var("HP_DB").unwrap_or("/var/lib/honeypot/bans.db".into())).unwrap();
        let cap: u32 = env::var("HP_CAP")
            .unwrap_or("1000000".into())
            .parse()
            .unwrap();
        assert!((1..=2_000_000).contains(&cap));
        let rc = unsafe { start(file.as_ptr(), path.as_ptr(), cap, (cmd == "init") as i32) };
        if rc != 0 {
            eprintln!("storage initialization failed: {rc}");
            std::process::exit(rc)
        }
        let reports = if cmd == "serve" { report_socket().expect("HP_REPORT_SOCKET") } else { None };
        let mut ready = false;
        let mut retry_ms = 100u64;
        let mut sync_failed = false;
        let mut last_report = Instant::now();
        loop {
            if let Some(sock) = &reports {
                let mut bytes = [0u8; 17];
                for _ in 0..128 {
                    match sock.recv(&mut bytes) {
                        Ok(16) => {
                            if unsafe { report_ip(bytes.as_ptr()) } != 0 {
                                eprintln!("could not apply reported IP");
                            }
                        }
                        Ok(_) => continue,
                        Err(_) => break,
                    }
                }
            }
            let synced = unsafe { sync_db() } == 0;
            if !synced {
                if !sync_failed || last_report.elapsed() >= Duration::from_secs(30) {
                    eprintln!("database snapshot pending");
                    last_report = Instant::now();
                }
                if cmd == "init" {
                    std::process::exit(1)
                }
                sync_failed = true;
                retry_ms = (retry_ms * 2).min(5000);
            } else {
                if sync_failed {
                    eprintln!("database snapshots resumed");
                }
                sync_failed = false;
                retry_ms = 100;
            }
            if !ready && cmd == "serve" && synced && unsafe { storage_ready() != 0 } {
                if let Some(path) = env::var_os("NOTIFY_SOCKET") {
                    let sock = std::os::unix::net::UnixDatagram::unbound().expect("notify socket");
                    sock.send_to(b"READY=1", path).expect("notify systemd");
                }
                ready = true;
            }
            if unsafe { stopped() } != 0 {
                std::process::exit(if unsafe { sync_db() } == 0 { 0 } else { 1 })
            }
            if cmd == "init" {
                return;
            }
            thread::sleep(Duration::from_millis(retry_ms));
        }
    }
    if cmd == "unban-all" && args.len() != 2 {
        eprintln!("usage: honeypotctl unban-all");
        std::process::exit(1);
    }
    let val = CString::new(args.get(2).map(String::as_str).unwrap_or("")).unwrap();
    let sec = args
        .get(3)
        .map(|s| s.parse::<u32>().expect("duration in seconds"))
        .unwrap_or(0);
    let c = CString::new(cmd).unwrap();
    let rc = unsafe { control(path.as_ptr(), c.as_ptr(), val.as_ptr(), sec) };
    if rc != 0 {
        eprintln!("usage: honeypotctl status|list|check|allow|ban|unban|unban-all [IP] [seconds]");
        std::process::exit(1)
    }
}
