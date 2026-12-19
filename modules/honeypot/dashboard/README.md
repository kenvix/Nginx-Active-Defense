# HoneyPot Web 控制台

控制台是独立的 HTTPS 服务，默认只读。页面、静态资源和数据接口均要求客户端证书。控制台不提供明文端口、密码登录或跳过证书验证的选项。

右上角的显示器、太阳和月亮按钮分别选择跟随系统、浅色和深色。首次访问时跟随系统，系统切换外观后页面会同步更新。浏览器为每个控制台地址分别保存选择，同一地址的多个标签页会同步切换。

## 1. 配置 Nginx

在现有 `http` 块中加入以下配置。示例适用于 Nginx 与控制台都使用宿主机网络的 Linux 环境。

```nginx
honeypot_metrics /run/honeypot/metrics;

server {
    listen 127.0.0.1:9081;
    server_name localhost;
    access_log off;
    honeypot off;
    honeypot_robots off;
    honeypot_require_encoding off;

    location = /status {
        stub_status;
        allow 127.0.0.1;
        deny all;
    }
    location / { return 404; }
}
```

使用包含指标指令的 Nginx 构建。工作进程需要对指标目录具有写权限。检查配置并重新加载 Nginx。在宿主机上访问 `http://127.0.0.1:9081/status`，确认能读到 `Active connections`。此地址仅用于本机采集，不对外开放。

## 2. 准备证书和数据

将以下三个文件放在仅供控制台读取的独立目录。客户端私钥和 CA 私钥留在该目录之外。

| 文件 | 用途 |
| --- | --- |
| `server.pem` | 服务器证书和中间证书链，SAN 包含控制台访问域名或 IP |
| `server.key` | 匹配的 PEM 私钥，服务启动时直接读取 |
| `client-ca.pem` | 专门用于签发控制台客户端证书的受信 CA |

浏览器需要信任服务器证书的签发机构，并导入自己的客户端证书及私钥。客户端证书应具有 `clientAuth` 用途。所有通过该 CA 验证的客户端都可以查看全部数据。更新证书后重启控制台。

控制台通过只读挂载访问以下目录：

- `HP_STATE_DIR` 包含 `bans.db`、运行中的 SQLite WAL 和共享内存文件、`metrics`。默认路径为 `/home/config/nad-state`。如果数据库和指标分别存放，分别挂载并调整 `HP_DB`、`HP_METRICS`。
- `HP_GEOIP_DIR` 包含 `city.mmdb`，默认指向模块的 `build/geoip`。可复用 GeoLite2 City、GeoIP2 City 或下载 [DB-IP City Lite 的 MMDB 版本](https://db-ip.com/db/download/ip-to-city-lite)，解压后命名为 `city.mmdb`。更新数据库时在同一目录内用新文件替换旧文件，避免原地截断正在读取的文件。

## 3. 启动服务

在本目录运行 Docker Compose。先按实际环境设置变量。示例在宿主机回环地址监听，远程访问时改为管理网地址。运行用户需要对证书、状态文件及城市库有读取权限，对各级目录有遍历权限。

```dotenv
HP_TLS_DIR=/home/config/honeypot-console/tls
HP_STATE_DIR=/home/config/nad-state
HP_GEOIP_DIR=/home/config/geoip
HP_BIND=127.0.0.1
HP_PORT=9443
HP_UID=65532
HP_GID=65532
HP_TCP_PORTS=80,443
```

```text
docker compose up -d --build dashboard
```

打开与证书匹配的地址，例如 `https://console.example.com:9443/`，并选择客户端证书。也可使用以下命令读取数据：

```text
curl --cacert server-ca.pem --cert client.pem --key client.key https://console.example.com:9443/api/snapshot
```

独立运行时安装 Python 3.11 以上版本及 `maxminddb`，按 [compose.yaml](compose.yaml) 的 `environment` 设置文件路径，运行 `python3 server.py`。必须配置 `HP_TLS_CERT`、`HP_TLS_KEY` 和 `HP_CLIENT_CA`。默认监听 `127.0.0.1:9443`。未设置 `HP_METRICS`、`HP_STUB_STATUS`、`HP_TCP_PORTS` 或 `HP_MMDB` 时，对应数据源关闭。

### 使用 Nginx 的 443 端口

将控制台绑定到 `127.0.0.1:9443`。在独立虚拟主机上启用 `ssl_verify_client on`，通过 `ssl_client_certificate` 指定浏览器客户端 CA。仅对验证成功的请求执行反向代理。

内部连接使用独立的双向 TLS。为 Nginx 配置 `proxy_ssl_certificate` 和 `proxy_ssl_certificate_key`，控制台的 `HP_CLIENT_CA` 只信任该代理的身份。启用 `proxy_ssl_verify on`，将 `proxy_ssl_trusted_certificate` 指向控制台的签发机构，`proxy_ssl_name` 设置为控制台证书中的主机名。更新证书后重新加载 Nginx 并重启控制台。

## 地址管理

启用管理功能时，使用与 Nginx 和保存服务相同的 libc、CPU 架构和封禁表布局。下方示例适用于 Alpine 3.24 上的 musl 部署。在本目录使用 `docker compose -f compose.yaml -f compose.admin.yaml up -d --build dashboard`。将管理员的公开客户端证书保存为 `HP_TLS_DIR` 目录中的 `admin.pem`。控制台用户需要对共享表文件具有读写权限。SQLite 目录保持只读。若更换共享表文件，重新创建控制台容器以映射新文件。

控制台直接调用 `table.c` 的共享表接口。管理员证书必须与 `HP_ADMIN_CERT` 指向的公开证书完全一致。其他通过验证的客户端保持只读。证书轮换后更新公开证书文件并重启控制台。

使用反向代理时，还需将 `HP_GATEWAY_CERT` 设为代理向控制台出示的客户端叶证书路径。只有当该证书与内部 TLS 对端完全匹配时，控制台才使用代理转发的浏览器证书。Nginx 必须先验证客户端证书，再通过 `proxy_set_header X-HP-Client-Cert $ssl_client_escaped_cert;` 覆盖同名请求头。允许传递 POST 请求正文、Content-Type、X-HP-CSRF 和 Sec-Fetch-Site。

在“封禁记录”或“当前连接”中选择“管理 IP”，在弹窗内查询、封禁、加入白名单或移除记录。点击背景、右上角 × 或按 Esc 可关闭弹窗。操作针对实例内所有站点。TCP 对端可能是代理或 CDN，修改地址记录不会直接关闭已建立的连接。“解除全部封禁”保留白名单。

### 单独关闭 TCP 连接

在使用宿主机网络的 Linux 系统中，可选启用“关闭连接”。宿主机需要 systemd、Python 3、支持 `ss -K` 的 iproute2 和启用了 `CONFIG_INET_DIAG_DESTROY` 的内核。把 `close_connection.py` 安装到 `/opt/hp-connection/`，将 `hp-connection.socket` 和 `hp-connection@.service` 安装到 `/etc/systemd/system/`，文件归 root 管理。将 ExecStartPost 中的 65532 设为控制台运行用户的 UID。运行 `systemctl daemon-reload` 和 `systemctl enable --now hp-connection.socket`。

为控制台只读挂载 `/run/hp-connection:/run/hp-connection:ro`，设置 `HP_CLOSE_SOCKET=/run/hp-connection/control.sock` 并重新创建控制台容器。管理员确认后，宿主机服务核对本地 80 或 443 端口、对端地址和端口、Nginx 进程及套接字 inode，随后按两端地址和端口关闭连接。关闭可能中断同一 HTTP/2 连接上的多个请求，客户端仍能重新连接。

### 定时暂停 IP 拦截

此功能需要支持 `honeypot_pause_file` 的 Nginx 模块和管理版控制台。首次配置时创建一个内容为四个零字节的普通文件。让 Nginx 工作进程可读、控制台用户可读写。两端必须映射同一个文件，运行期间不要截断或替换该文件。

在 Nginx 的 `http` 块中设置 `honeypot_pause_file /run/honeypot/pause;`，检查配置并重新加载。确认工作进程日志中没有文件映射错误后，在控制台设置 `HP_PAUSE_FILE=/run/honeypot/pause`，并将同一文件单独以读写方式挂载到该路径。未配置时不提供暂停按钮。

管理员可选择暂停 5、15、30 或 60 分钟，也可提前恢复。共享该文件的站点在暂停期间跳过 IP 拦截、规则检测和协议自动封禁。已有记录保留，原有到期时间继续生效。压缩检查、robots.txt 和 Nginx 自身的访问控制保持生效。恢复由 Nginx 按服务器时间判定，无需浏览器或后台定时任务。

## 数据含义

“当前连接”和“封禁记录”共用每页条数设置，可选 10、15、20、30、50、100 或 200 条。浏览器会记住选择。点击页码可直接翻页，也可在“前往”中输入页码并按回车。切换筛选条件时回到第一页，刷新后保留当前页或调整到最后一个有效页。

点击数据列表的表头可切换升序和降序。排序应用于当前快照内所有符合筛选条件的记录，翻页、自动刷新和导出 CSV 时保持排序。

- **威胁态势**按 5 分钟汇总七类规则和异常协议，单独统计已封禁地址的重复访问与观察模式事件。时间范围作用于规则及事件图表。计数从启用采集时开始，最多保留 7 天，不保存请求正文、参数或逐次访问日志。
- **Nginx 状态**约每 10 秒采集一次 `stub_status`。每秒请求量使用相邻两次累计请求数之差除以采样间隔。首次采样、计数重置或采集中断时不计算速率。最近一小时曲线保存在控制台进程内存中。
- **当前连接**统计控制台所在网络命名空间内，指定本地端口处于 ESTABLISHED 状态的 TCP 连接。列出最多 200 条，队列单位为字节。对端可能是 CDN 或网关。HTTP/2 可在单个连接上承载多个请求，HTTP/3 使用 UDP，不在 TCP 列表内。
- **封禁记录**约每 30 秒从只读 SQLite 快照中统计当前有效记录，列出最近活动的 200 条封禁。手动封禁、自动封禁、协议封禁与白名单分开统计。自动封禁的活动时间按共享表更新频率记录。筛选和 CSV 导出作用于已列出的记录。
- **地图**在封禁样本和 TCP 对端样本间切换，按近似坐标聚合。点击表格中已定位的地址可查看单独位置。两张地图均支持滚轮、双击、双指缩放和拖动平移。键盘聚焦地图后可使用加减键缩放、方向键平移、Home 复位。自动刷新时保留视角。非公网地址、未命中数据库的地址或缺少坐标的记录不绘制定位点。所有查询均在本机完成。

地图使用 [Natural Earth 1:110m 陆地轮廓](https://github.com/nvkelso/natural-earth-vector/blob/master/geojson/ne_110m_land.geojson)，坐标保留两位小数。城市库可选用 [DB-IP](https://db-ip.com) 提供的 [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) 数据。
