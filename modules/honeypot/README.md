# Nginx HoneyPot

Linux 上的 Nginx 动态模块。在虚拟主机中设置检测级别，所有使用同一份共享表的站点执行同一份 IP 封禁策略。直连请求命中后关闭连接，代理请求返回带有 `Cache-Control: no-store` 的 403。模块还可直接提供 robots.txt 诱饵规则，并可将拒绝响应改为高压缩比的主动防御载荷。

[实施计划](docs/PLAN.md) · [实施及测试台账](docs/LEDGER.md) · [代理配置示例](examples/proxy.conf)

## Web 控制台

[控制台部署说明](dashboard/README.md)介绍了双向 TLS、Nginx 状态采集、GeoIP 城市库和 Docker Compose 配置。控制台展示规则趋势、连接、地址分布和封禁记录。所有访问都要求有效的客户端证书。启用管理模式后，指定的管理员证书可用于维护封禁表和白名单。

在 `http` 中配置 `honeypot_metrics /run/honeypot/metrics;` 后，Nginx 工作进程按 5 分钟汇总最近 7 天的命中次数。默认不采集。控制台独立运行，不占用业务站点的监听端口。

## 默认错误页

`honeypot_error_pages on|off` 默认开启，独立于蜜罐检测级别。可在 `http` 中统一设置，在 `server` 中单独覆盖。

```nginx
http {
    honeypot_error_pages on;

    server {
        server_name api.example.com;
        honeypot_error_pages off;
    }
}
```

- `on` 使用中英文错误页，自动适应浅色和深色模式。普通 406 提示所需的响应格式不可用，压缩检查触发的 406 列出客户端需要支持的格式。
- `off` 仅返回 HTTP 状态码和响应头，正文长度为 0。压缩检查仍然生效。

开关适用于 Nginx 自带的 HTML 错误页和模块的压缩提示页。自定义 `error_page`、显式指定的 `return` 正文、直接转发的上游响应和重定向沿用站点配置。原本没有正文的错误响应保持为空。

## 客户端压缩能力检查

开启错误页后，压缩检查的 406 页面提供中英文浏览器升级提示和重试按钮。

在 `http` 或 `server` 中设置 `honeypot_require_encoding`。虚拟主机默认继承全局设置，可单独修改或关闭。

| 取值 | 客户端须接受的响应编码 |
| --- | --- |
| `off`（默认） | 不检查 |
| `gzip_or_zstd_or_br` | gzip、zstd、br 中至少一种 |
| `zstd_or_br` | zstd、br 中至少一种 |

启用后，模块仅检查直连客户端主请求的 `Accept-Encoding`，检查顺序早于查询封禁表和检测诱饵。请求头缺失、为空或没有可接受的指定编码时，模块返回 `406 Not Acceptable`，不新增封禁。响应带有 `Vary: Accept-Encoding` 和 `Cache-Control: no-store`。此项检查独立于 `honeypot` 级别，不要求实际响应必须压缩。

编码名称不区分大小写。权重为零的编码不可用，通配符 `*` 只匹配未单独列出的编码。例如，`gzip, br;q=0, zstd;q=0` 只满足第一档要求。

以下任一条件成立时，HoneyPot 跳过压缩能力检查，其他防护规则照常执行。

- HoneyPot 识别出反向代理。
- RealIP 已接管客户端地址。
- MoeNet 已验证 `MoeNet-Gateway-Token`，即使请求没有携带访客 IP。
- HTTP/1.1 请求包含非空的 `Upgrade` 头，且 `Connection` 列表包含 `upgrade`。WebSocket 握手适用此规则。
- `Accept` 明确接受 `text/event-stream`（SSE）。权重为零或仅声明通配符时仍检查压缩能力。

仅使用 PROXY protocol 或发送未经信任的 `X-Forwarded-For` 不会获得豁免。若代理变量在 rewrite 阶段赋值，请同时设置 `honeypot_after_rewrite on;`，并注意提前执行的 `return` 会结束请求。

## 编译

在 Linux 中准备与目标 Nginx 匹配的源码、C 编译器、Rust 1.75 或更新版本、Python 3、SQLite、PCRE2 和 zlib 开发文件；集成测试另需 `zstd` 和 `brotli` 命令。使用 Nginx 原有的配置参数，加入 `--with-compat`、`--with-http_realip_module` 和 `--add-dynamic-module=仓库绝对路径/modules/honeypot`。在已配置的构建目录生成 `objs/nginx`。完整示例见 [CI](../../.github/workflows/ci.yml)。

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

`honeypot_response active_defense;` 启用主动防御（Active Defense），默认值 `default` 保持现有拒绝行为：直连关闭连接，代理返回禁止缓存的 403。启用主动防御后，直连请求只要会因检测命中或已有封禁被拒绝，就改为返回状态 200、`Cache-Control: no-store`、按 `Accept-Encoding` 选择 `Content-Encoding: gzip`、`zstd` 或 `br` 的高压缩比响应，解压后默认得到 4 GiB 全 `0xFF` 字节，用于占用攻击者的网络与解压资源。它不改变检测规则、封禁写入、协议错误处理和 `.env` 在 standard 级别下的明文诱饵。压缩模板在配置初始化时按 `http {}` 构建一次并由所有启用站点共享，只有存在启用站点时才构建；模板占用固定的小块内存，不随配置的解压预算增长，每个请求只组装指向只读模板的输出链，不复制或重新压缩载荷。

`Accept-Encoding` 中质量值最高的已启用方法优先；质量值相同时按 `br`、`zstd`、`gzip` 的压缩倍率优先。请求没有可接受的已启用方法时，依次回退到 `gzip`、`zstd`、`br` 中第一个已启用的方法。

预算只能在 `http {}` 中设置，表示该方法解压后的目标字节数，取值须为 `1m` 的整数倍、范围为 `1m` 至 `65536m`（64 GiB），也可写 `off` 或 `0` 禁用该方法。Nginx 的尺寸解析函数只识别 `k` 和 `m` 后缀，**没有 `g`**，应写 `1024m`、`4096m` 或直接写字节数；`k` 必须凑满 1 MiB，`512k` 同样不合法。

- `honeypot_active_defense_size`：未单独设置预算的方法使用的默认解压预算，默认 4 GiB；
- `honeypot_active_defense_gzip_budget`：gzip 预算；
- `honeypot_active_defense_zstd_budget`：zstd 预算；
- `honeypot_active_defense_br_budget`：Brotli（br）预算。

各方法均使用其格式允许的最高膨胀倍率构造：gzip 使用 9 级可重复 deflate 块；zstd 使用 128 KiB RLE 块，压缩后每块仅 4 字节；br 使用质量 11、24 位窗口的 16 MiB 元块模板，1 至 15 MiB 使用精确小模板，16 MiB 及以上按 16 MiB 向下取整（例如 `20010m` 实际解压 `20000m`）。`zstd` 和 `br` 显著减小同等解压预算下的出站和模板开销。

代理/CDN 识别沿用现有的可信代理配置（`honeypot_trusted_proxy`、`honeypot_proxy`、`honeypot_client_ip` 和 RealIP 等）。只要请求进入代理分支，就不受主动防御影响，仍收到原有的空 403 和 `no-store`，不会把高压缩比响应发给 CDN 边缘或写入共享缓存。仅以下情况可豁免主动防御响应：HoneyPot 识别为反向代理、RealIP 已接管客户端地址、MoeNet Key 验证通过（无需提供访客 IP）。仅使用 PROXY protocol 而未满足上述条件时不会豁免主动防御，仍按实际 TCP 对端执行检测和封禁。未配置可信代理的直连站点会忽略任何转发头。主动防御会增加拒绝路径的出站流量，启用前应结合部署环境评估该开销。

HTTP/1.x 的主动防御响应直接构造并发送响应头与响应体，绕过全部 Nginx 响应头/响应体过滤器，不执行 `add_header`、`add_trailer`、`gzip`、`gunzip`、`ssi` 或 `sub_filter` 等后处理，条件请求头也不会把响应改成 304 或 412。HTTP/2 与 HTTP/3 需要由 Nginx 的协议过滤器完成分帧：HTTP/2 响应体直接写入连接的发送链；HTTP/3 在生成响应头后清除内置内容转换过滤器的请求上下文，再交给 HTTP/3 分帧过滤器。HTTP/2 与 HTTP/3 的响应体不会经过内置内容转换过滤器。响应禁用 keep-alive：HTTP/1.x 返回 `Connection: close`，输出完毕后关闭连接。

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

在交互终端中运行 `honeypotctl` 或 `honeypotctl tui` 打开管理界面。标准输入或输出经过重定向时，无参数运行会输出 `status`。使用 `honeypotctl --help` 查看命令。自动封禁占用表示已使用的自动记录槽位和总容量。过期记录在回收前仍可能占用槽位。变更次数统计共享表的更新，包括记录的添加、刷新和移除。

| 按键 | 操作 |
|---|---|
| `?` / `F1` | 打开操作帮助，按方向键滚动、PgUp/PgDn 翻页，Esc 或 q 返回 |
| `1` / `2` / `3` / `4` | 查看封禁与白名单、威胁统计、Nginx 状态、连接管理 |
| Tab / Esc | 切换页面、返回封禁列表 |
| 回车 | 查看记录详情或管理选中的 TCP 连接。按 `x` 关闭连接，按 `b` 封禁对端 IP |
| ↑ ↓ / ← → | 选择记录、翻页 |
| `/` / `h` | 搜索地址或端口、在统计页切换 1 小时、24 小时和 7 天 |
| `b` / `a` / `i` | 封禁、加入白名单、查询 IP。直接回车使用所选 IP。封禁和白名单可在 IP 后加空格和有效秒数 |
| `u` / `X` | 移除所选记录、解除全部封禁。全部解封需输入 `YES`，保留白名单 |
| `p` / `R` / `x` | 暂停拦截、恢复拦截、关闭所选 TCP 连接 |
| `r` / `q` | 刷新、退出。空闲时每 10 秒刷新 |

### 统计和连接管理

```text
honeypotctl stats 24 --json
honeypotctl nginx
honeypotctl connections --json
honeypotctl close <连接列表中的完整 ID>
honeypotctl pause 300
honeypotctl pause-status
honeypotctl resume
```

`stats`、`nginx` 和 `connections` 均可加 `--json`。统计时段可选 1、24（默认）、168 小时。共享表显示实时占用，分类汇总取自 SQLite，规则趋势按 5 分钟采样。连接列表取自当前网络命名空间，最多列出 200 条已建立的 TCP 连接。关闭前重新检查连接 ID，宿主机服务再核实套接字归属。

安装时需将 `terminal.py` 和 `dashboard/collectors.py` 放在相对于 `main.rs` 的原位置，编译时会嵌入二进制文件。终端界面、统计和连接命令使用本机 `/usr/bin/python3`，交互需要 curses 和 UTF-8 终端。原有 CLI、暂停和恢复命令直接运行。宿主机客户端使用宿主机路径，访问权限由本地文件和 Unix 套接字权限控制。Web 控制台继续使用 mTLS。

| 环境变量 | 用途 |
|---|---|
| `HP_METRICS` | Nginx 的 `honeypot_metrics` 文件，默认使用共享表同目录的 `metrics` |
| `HP_STUB_STATUS` | 默认读取 `http://127.0.0.1:9081/status` |
| `HP_TCP_PORTS` | 默认 `80,443` |
| `HP_MMDB` | 可选城市数据库路径，需安装 Python 的 `maxminddb` |
| `HP_PAUSE_FILE` | 指向 Nginx 配置的 4 字节暂停文件。暂停时长可选 300、900、1800、3600 秒 |
| `HP_CLOSE_SOCKET` | 默认 `/run/hp-connection/control.sock`，需启用[连接管理服务](dashboard/README.md) |

### 封禁记录

`list` 仅列出有效记录，时间均为 UTC。最近活动表示该记录上次更新时间。永久表示没有设置到期时间，自动封禁仍可在容量不足时被淘汰。可同步表示该地址符合宿主机防火墙的同步条件，实际同步还需启用防火墙服务。

脚本读取原始字段时使用 `honeypotctl status --raw` 和 `honeypotctl list --raw`。`check` 继续返回数字标志。

```powershell
honeypotctl status
honeypotctl backup /var/backups/honeypot-new.db
honeypotctl list
honeypotctl check 192.0.2.10
honeypotctl ban 192.0.2.10 3600
honeypotctl allow 192.0.2.11
honeypotctl unban 192.0.2.10
honeypotctl unban-all
```

`honeypotctl unban-all` 分批解除当前实例的自动和手动封禁，保留白名单，输出移除的记录数。扫描期间仍可新增封禁。使用 Compose 部署时，在对应目录执行 `docker compose exec -T honeypotd honeypotctl unban-all`。

`backup` 使用 SQLite 在线备份接口，目标必须是尚不存在的文件。只备份已提交的数据。`serve` 独占数据库写入权，接收到 SIGTERM 时再次提交待保存的变更。

`check` 返回位标志。0 表示无记录，1 表示自动封禁，2 表示手动封禁，4 表示放行，8 表示可同步到宿主机，16 表示协议错误。组合值为各标志之和。`unban` 也可解除放行。手动操作直接变更内存，由后台服务异步写入 SQLite。

## nftables 和 iptables

`honeypot-fw` 默认输出预览。先配置 HP_PROTECT 并检查预览，确保管理网段和所有代理网段均被排除。确认独占表名 `inet nhp_managed` 后，使用具有网络管理权限的独立账户运行 `honeypot-fw --apply --watch`。只有此进程需要网络管理权限。

使用 iptables 时安装 iptables、ip6tables 和 ipset，先运行 `honeypot-fw --iptables` 查看预览。使用 `--iptables --apply --watch` 将变更写入独立的 nhp_block4、nhp_block6 地址集合及配套保护集合。两种后端只选一种。

规则覆盖指向本机的主动入站流量，使用连接跟踪方向区分应答。手动封禁和代理访客不会自动加入内核集合。退出同步进程不会清除已安装的规则。运行前应准备独立的本机管理通道。

## robots.txt

在 `http` 中设置全局默认值，各个 `server` 只需指定要覆盖的选项。例如，普通站点继承全站禁抓和诱饵设置，Gitea 站点使用标准检测并自行提供抓取规则。

```nginx
http {
    honeypot strong;
    honeypot_robots both;

    server {
        server_name www.example.org;
    }

    server {
        server_name git.example.org;
        honeypot standard;
        honeypot_robots off;
    }
}
```

各指令独立继承。设置 `honeypot_robots_source off;` 可取消继承的源文件，继续使用自动生成的规则。站点自行配置 `honeypot_exclude`、`honeypot_direct` 或 `honeypot_trusted_proxy` 时，会替换对应的全局列表。所有站点仍共用 `http` 中配置的封禁表。

已有站点只需添加一行 `honeypot_robots both;`，无需创建或读取实际文件。模块直接返回以下内容。

```text
User-agent: *
Disallow: /
Disallow: /.git
Disallow: /.htaccess
Disallow: /phpinfo.php
Disallow: /php.ini
Disallow: /wp-config.php.bak
Disallow: /.svn/entries
Disallow: /.hg/requires
Disallow: /.env.local
Disallow: /.env.production
Disallow: /.aws/credentials
Disallow: /.docker/config.json
Disallow: /.idea/workspace.xml
Disallow: /backup.sql
Disallow: /dump.sql
Disallow: /backup.zip
Disallow: /config.php.bak
Disallow: /.htpasswd
Disallow: /docker-compose.yml
```

模式可在 `http` 或 `server` 中配置。启用后，模块直接响应根路径 `/robots.txt` 的 GET 和 HEAD 请求。读取规则本身不会触发封禁。

| 模式 | 返回的规则 | 新增诱饵 |
| --- | --- | --- |
| `off`（默认） | 由站点自行处理 | 无 |
| `bait` | 只列出 18 条诱饵规则 | 有 |
| `disallow` | 禁止所有爬虫抓取全站 | 无 |
| `both` | 禁止抓取全站，同时列出 18 条诱饵规则 | 有 |

保留已有静态规则时，指定公开的 UTF-8 文本文件。模块在加载配置时读取该文件，在末尾另起一组 `User-agent: *` 并追加诱饵规则。文件变更后需重新加载 Nginx。文件大小上限为 499 KiB。省略文件路径时直接生成规则。

```nginx
honeypot standard;
honeypot_robots bait;
honeypot_robots_source /srv/www/public/robots.txt;
```

要禁止全站抓取并列出诱饵，使用 `honeypot_robots both;`。全站模式忽略源文件，避免其中的放行规则影响结果。模块不会修改磁盘文件，也不会合并上游动态响应。

模块精确匹配上述诱饵路径，并匹配 `/.git/` 下的所有路径。命中时，`observe` 仅记录，`standard` 及以上级别执行全局封禁。`honeypot off` 时仍可输出规则，站点不会新增封禁。若站点公开提供某个资源，可用 `honeypot_exclude /phpinfo.php;` 这样的前缀规则同时排除展示和检测。

根据 [Google 的说明](https://developers.google.com/search/docs/crawling-indexing/robots/intro)，禁止抓取后，搜索引擎仍可能收录其他页面引用的网址。若要禁止收录，应让爬虫能够访问页面并读取 `X-Robots-Tag: noindex`。

## 性能边界

模块只检查路径和前 8192 字节查询参数，不解析正文。自动记录按 Nginx 可见命中更新使用时间，更新间隔 60 秒。内核拒绝的数据包不会刷新时间。规则匹配使用静态路径表及有限字符串比较。100 万条配置使用约 65.4 MiB 的共享映射。容器建议为表所在的 tmpfs 至少分配 128 MiB，尤其需要检查默认大小为 64 MiB 的挂载点。实际容量和测试范围见台账。

## 接收 FrpX 封禁报告

为 honeypotd 设置 `HP_REPORT_SOCKET=/run/frpx-reports/ban.sock`，为 frps 设置 `FRPX_HP_SOCKET=/run/frpx-reports/ban.sock`、`FRPX_REPORT_KEY_FILE=/etc/frp/report.key`。frps 需启用 `honeypotEnabled` 并只读挂载同一份封禁表。两个进程共享套接字目录，honeypotd 需要目录写权限，frps 可以只读挂载该目录。目录应由 honeypotd 所有，权限设为 0750。套接字权限为 0660，所属组只应包含受信任的上报进程。

每条 Unix 数据报仅携带一个按网络字节序编码的 16 字节 IPv6 地址。IPv4 使用 IPv4 映射地址。honeypotd 每轮最多处理 128 条报告，将有效地址自动封禁一小时，保留白名单和已有的手动封禁。报告不触发宿主机防火墙操作。未设置 HP_REPORT_SOCKET 时不创建套接字。
