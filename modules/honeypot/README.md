# Nginx HoneyPot

Linux 上的 Nginx 动态模块。在虚拟主机中设置检测级别，所有使用同一份共享表的站点执行同一份 IP 封禁策略。直连请求命中后关闭连接，代理请求返回带有 `Cache-Control: no-store` 的 403。

[实施计划](docs/PLAN.md) · [实施及测试台账](docs/LEDGER.md) · [代理配置示例](examples/proxy.conf)

## 编译

在 Linux 中准备与目标 Nginx 匹配的源码、C 编译器、Rust 1.75 或更新版本、Python 3、SQLite、PCRE2 和 zlib 开发文件。使用 Nginx 原有的配置参数，加入 `--with-compat`、`--with-http_realip_module` 和 `--add-dynamic-module=仓库绝对路径/modules/honeypot`。在已配置的构建目录生成 `objs/nginx`。完整示例见 [CI](../../.github/workflows/ci.yml)。

在仓库根目录执行下列统一构建与测试命令，其中路径为已配置的 Nginx 源码目录。

```powershell
python3 build.py /opt/src/nginx
python3 test.py /opt/src/nginx
```

产物位于该源码目录的 `objs` 下，包括动态模块、`honeypotctl` 和 `honeypot-fw`。后台进程使用 `honeypotctl serve` 启动。

## 启动顺序

1. 建立运行目录 `/run/honeypot` 和持久化目录 `/var/lib/honeypot`。运行目录应位于 tmpfs。为后台服务和 Nginx 工作进程配置专用共享组，运行目录设置组继承，创建文件时使用 umask 0007。仅后台服务需要写数据库。
2. 首次部署执行 `honeypotctl init`。正常启动执行 `honeypotctl serve`，确认 `honeypotctl status` 可读。生产运行期间只启动一个保存进程。可参考 [systemd 后台服务](packaging/honeypotd.service) 和 [防火墙服务](packaging/honeypot-fw.service)。容器需要共享同一个运行目录和同一套权限。
3. 加载动态模块并运行 `nginx -t`，再启动或平滑重载 Nginx。Worker 在启动时映射表，映射失败时记录 alert 并继续业务。修复路径和权限后重载 Nginx。
4. 按需单独开启 nftables。网站检测与拒绝不依赖防火墙进程。

| 环境变量 | 默认值 | 用途 |
| --- | --- | --- |
| HP_TABLE | /run/honeypot/table | CLI 和服务共用的表文件，须与 Nginx 的 honeypot_table 一致 |
| HP_DB | /var/lib/honeypot/bans.db | SQLite 数据库 |
| HP_CAP | 1000000 | 自动记录数，范围 1 至 2000000。已有表的容量不能直接修改 |
| HP_PROTECT | 无 | 防火墙排除的管理和代理网段，以逗号分隔 |

不要在仍有进程映射时截断或替换表文件。修改容量前先确认持久化完成，停用所有使用旧表的进程，在新路径由数据库恢复，并同步修改 Nginx 配置。

## 站点配置

```nginx
load_module modules/ngx_http_honeypot_module.so;
events {}
http {
    honeypot_table /run/honeypot/table;
    server {
        listen 8080;
        server_name example.org;
        honeypot strong;
    }
}
```

| 级别 | 检测行为 |
| --- | --- |
| off / 0 | 仅执行已有封禁 |
| observe / 1 | 按最高级别记录规则命中，不新增封禁 |
| standard / 2 | ThinkPHP 组合特征，模拟环境配置文件并检查后续访问 |
| strong / 3 | 敏感配置、源码仓库及备份文件首次访问即封禁 |
| strict / 4 | 增加 CMS、管理和诊断页面 |
| extreme / 5 | 外部 PHP 路径及其附加路径首次访问即封禁，忽略字母大小写 |

默认不设时间期限。使用 `honeypot_ban_duration 24h;` 可指定期限，`0` 表示不按时间到期。自动记录仍可因容量达到上限而被淘汰。手动封禁和白名单共用独立的 4096 个位置。

使用 `honeypot_exclude /internal/;` 排除路径前缀，`honeypot_direct /private-demo;` 增加精确诱饵路径。排除路径不绕过已有封禁。子级首次声明同类列表时替换父级列表。

`honeypot_headers off;` 关闭技术标识。可选的 `honeypot_profile` 包括 thinkphp、php、laravel、wordpress 和 none。默认在启用防护的站点发送 ThinkPHP 标识。

## 接入已有代理脚本

支持在 http 或 server 中配置。

```nginx
honeypot_proxy $is_reverse_proxy;
honeypot_client_ip $resolved_visitor_ip;
```

如果现有脚本在 rewrite 阶段填充变量，可按以下方式引用。两个变量均须在配置解析时已定义。

```nginx
honeypot_after_rewrite on;
honeypot_proxy $is_reverse_proxy;
honeypot_client_ip $resolved_visitor_ip;
```

如果所有请求都经代理转发，可以在仅向受信代理开放的虚拟主机中使用固定开关。

```nginx
honeypot_proxy on;
honeypot_trusted_proxy 192.0.2.0/24;
honeypot_client_ip $http_x_real_ip;
```

- `honeypot_proxy` 支持 auto、on、off 和 Nginx 变量。变量值可为 1、0、true、false、on、off、auto。默认按可信网段和 RealIP 的地址替换情况判断。
- `honeypot_client_ip` 只在代理分支读取，要求单个 IPv4 或 IPv6 地址，不接受地址列表、端口和空值。未指定时使用 RealIP 处理后的地址。直连分支忽略这个变量。
- 对外开放的监听地址应同时配置 `honeypot_trusted_proxy`，以原始 TCP 对端的 CIDR 限制代理来源。多个网段可重复声明。代理必须覆盖访客提交的地址头。不要用访客可以任意填写的请求头作为代理标志。
- 使用 `map` 或 `geo` 时保持默认执行顺序。使用 rewrite 阶段的 `set` 时增加 `honeypot_after_rewrite on;`。此模式在 PREACCESS 阶段读取变量，之前已经通过 return 结束的请求无法进入检查。应优先采用 map。
- 标志无法解释、可信来源与标志冲突或代理地址无效时，跳过该请求的 IP 检查，不封禁代理节点。此时已有封禁也无法按真实 IP 执行。代理入口应在转发前校验访客地址。

## 管理

```powershell
honeypotctl status
honeypotctl backup /var/backups/honeypot-new.db
honeypotctl list
honeypotctl check 192.0.2.10
honeypotctl ban 192.0.2.10 3600
honeypotctl allow 192.0.2.11
honeypotctl unban 192.0.2.10
```

`backup` 使用 SQLite 在线备份接口，目标必须是尚不存在的文件。只备份已提交的数据。`serve` 独占数据库写入权，接收到 SIGTERM 时再次提交待保存的变更。

`check` 返回位标志。0 表示无记录，1 表示自动封禁，2 表示手动封禁，4 表示放行，8 表示可同步到宿主机，16 表示协议错误。组合值为各标志之和。`unban` 也可解除放行。手动操作直接变更内存，由后台服务异步写入 SQLite。

## nftables 和 iptables

`honeypot-fw` 默认输出预览。先配置 HP_PROTECT 并检查预览，确保管理网段和所有代理网段均被排除。确认独占表名 `inet nhp_managed` 后，使用具有网络管理权限的独立账户运行 `honeypot-fw --apply --watch`。只有此进程需要网络管理权限。

使用 iptables 时安装 iptables、ip6tables 和 ipset，先运行 `honeypot-fw --iptables` 查看预览。使用 `--iptables --apply --watch` 将变更写入独立的 nhp_block4、nhp_block6 地址集合及配套保护集合。两种后端只选一种。

规则覆盖指向本机的主动入站流量，使用连接跟踪方向区分应答。手动封禁和代理访客不会自动加入内核集合。退出同步进程不会清除已安装的规则。运行前应准备独立的本机管理通道。

## 性能边界

模块只检查路径和前 8192 字节查询参数，不解析正文。自动记录按 Nginx 可见命中更新使用时间，更新间隔 60 秒。内核拒绝的数据包不会刷新时间。规则匹配使用静态路径表及有限字符串比较。100 万条配置使用约 65.4 MiB 的共享映射。容器建议为表所在的 tmpfs 至少分配 128 MiB，尤其需要检查默认大小为 64 MiB 的挂载点。实际容量和测试范围见台账。
