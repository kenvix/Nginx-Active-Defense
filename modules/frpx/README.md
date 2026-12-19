# FrpX 网站转发

Nginx 终止 TLS，按请求域名查询 frps 发布的共享路由表，再通过 Unix 域套接字将 HTTP 请求转发给 frps。frps 负责路径匹配、身份验证、负载均衡和隧道转发。frpc 可以注册任意域名。已有的 Nginx 虚拟主机仍按 `server_name` 优先匹配。

## 共享目录

在同一台 Linux 主机上创建专用目录 `/run/frpx`，属主为 frps 运行用户，属组为 Nginx 工作进程所在的专用组。建议目录权限为 `2750`，frps 的 umask 为 `0027`。容器部署时，将同一个目录挂载给两个容器，frps 可读写，Nginx 只读。请确保容器内的数字 GID 一致。只有可信进程可以连接套接字，因为 frps 会采用 Nginx 传入的客户端地址。

在 `frps.toml` 的首个表头之前设置以下选项。

```toml
nginxBridge = "/run/frpx"
```

此功能默认关闭。启用后无需设置 `vhostHTTPPort`。若配置了该端口，普通 TCP 监听仍会独立运行。每个目录只能供一个 frps 实例写入。

## Nginx

将本目录的 `http.conf` 和 `location.conf` 放在 `/etc/nginx/frpx/`。动态编译时，在主配置开头加载 `ngx_http_frpx_module.so`。静态编译时直接使用指令。

```nginx
http {
    include /etc/nginx/frpx/http.conf;

    server {
        listen 80 default_server;
        listen 443 ssl default_server;
        server_name _;
        ssl_certificate     /etc/nginx/tls/fullchain.pem;
        ssl_certificate_key /etc/nginx/tls/key.pem;
        include /etc/nginx/frpx/location.conf;
    }
}
```

请替换证书路径。已有默认虚拟主机时，将转发规则合并到原有配置中，避免重复声明 `default_server` 或 `location /`。新域名需要解析到 Nginx，HTTPS 还需要现有证书覆盖该域名。

## 客户端

将下列代理追加到已配置身份验证的 `frpc.toml`。

```toml
[[proxies]]
name = "app"
type = "http"
customDomains = ["app.example.com"]
localIP = "127.0.0.1"
localPort = 8080
```

外部访问使用 HTTPS 时，代理类型仍为 `http`。Nginx 会向 frps 传入原始协议和地址。增删网站时无需重载 Nginx。

## 启动和恢复

每个 Nginx 工作进程首次使用有效路由表时，都会连接同一目录下的 `watch.sock`。控制连接独立于 HTTP 连接池。frps 退出时，Nginx 收到连接关闭事件后停止转发，并在后续请求到达时尝试重连。正常关闭空闲 HTTP 连接不会触发此行为。控制连接尚未断开但发布线程停止更新时，Nginx 仍会检查共享表中的心跳。

| 情况 | 行为 |
| --- | --- |
| Nginx 先启动 | 未找到共享表时返回 404，下次请求立即重新检查。控制连接正常后，每个工作进程每秒最多核对一次文件标识 |
| frps 先启动 | Nginx 首次处理请求时读取已有路由 |
| Nginx 重启或重载 | 新工作进程重新映射共享表，frpc 无需重连 |
| frps 重启 | 先清空旧表并重新绑定套接字，随后按客户端重新注册的结果发布域名 |
| frps 异常退出 | Nginx 处理断开事件后返回 404。退出瞬间已开始转发的请求可能收到 502。心跳超过五秒未更新时也会停止转发 |
| 共享表文件更换 | Nginx 检测到新文件后重新映射。不要截断运行中的共享表，也不要单独挂载文件 |

客户端需保持自动重连。若 frpc 在首次登录失败后退出，请配置 `loginFailExit = false` 或由服务管理器重启。服务重启期间已中断的请求和 WebSocket 连接需要客户端重新建立。

共享表最多保存 65,536 个不同的 HTTP 域名。同一域名下的多个路径和后端共用一条记录。新增域名时，frps 在返回注册结果前将索引标记为更新中，随后合并五毫秒内的变更，只写入内容有变化的记录。更新期间或超出容量时，Nginx 将请求交给 frps 判断。frps 始终按当前路由表选择应用。

Nginx 直接用已规范化的主机名在共享表中进行二分查找。精确匹配成功时无需复制域名。精确匹配失败后，如果根据排序可以排除通配符，Nginx 会直接返回未匹配的结果。只有需要检查通配域名时才会在栈上构造候选名称。

## 联调

在 Linux 上准备启用 HTTP SSL 的 Nginx、与之匹配的 FrpX 动态模块、FrpX 服务端和客户端，以及 Python 3 和 OpenSSL。将下列路径替换为本机构建产物的位置。

```text
python3 modules/frpx/tests/integration.py --nginx /opt/nginx/sbin/nginx --module /opt/nginx/modules/ngx_http_frpx_module.so --frps /opt/frpx/nfrp-server --frpc /opt/frpx/nfrp-client
```

测试使用本机回环地址和临时端口。运行时会打印测试目录，便于查阅 Nginx、frps 和 frpc 的日志。
