# 通过 SOCKS5 访问上游服务

Nginx 先连接 `socks_pass` 指定的 SOCKS5 服务器，通过 CONNECT 建立隧道，再访问 `proxy_pass` 指定的 HTTP 或 HTTPS 服务。模块以非阻塞方式协商认证和目标地址，Nginx 自带的 HTTP 代理模块负责处理请求、响应、重试和 TLS 握手。

本模块沿用 [dannote/socks-nginx-module](https://github.com/dannote/socks-nginx-module) 的配置语法和部分实现。动态模块需要与本次构建生成的 Nginx 主程序配套使用。

## 配置

动态构建时，在 `nginx.conf` 顶层添加 `load_module modules/ngx_http_socks_module.so;`。静态构建时可直接使用以下配置。

```nginx
location /api/ {
    proxy_pass https://api.example.com;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_ssl_server_name on;
    proxy_ssl_verify on;
    proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
    socks_pass socks5://127.0.0.1:1080;
}
```

在同一个 `location` 中，先写 `proxy_pass`，再写 `socks_pass`。SOCKS5 默认端口为 1080。请根据系统环境设置 CA 证书文件路径。

如果需要用户名和密码认证，可以在该 `location` 中添加以下指令。

```nginx
socks_username myuser;
socks_password mypassword;
```

用户名与密码需要同时配置，各占 1 至 255 字节。配置后，客户端只接受用户名和密码认证。SOCKS5 的用户名和密码认证采用明文传输，请在可信网络中使用。也可以将凭据写入静态地址，如 `socks_pass socks5://myuser:mypassword@127.0.0.1:1080;`。请限制配置文件的读取权限。

如果希望由 SOCKS5 服务器解析目标域名，可将域名保存在变量中。

```nginx
location / {
    set $origin origin.example.com;
    proxy_pass http://$origin:8080;
    socks_pass socks5://127.0.0.1:1080;
}
```

## 复用 SOCKS5 隧道

每个工作进程为每个 `location` 单独管理空闲隧道。默认情况下，前 32 条空闲隧道最多保留 60 秒。并发请求集中结束时，超出 32 条的部分最多保留 1 秒，供下一批请求使用。默认空闲隧道总数上限为 `worker_connections` 的八分之一，最低 32 条，最高 512 条。

显式配置 `socks_keepalive 128;` 后，空闲隧道上限固定为 128 条，每条最多保留 60 秒。这个上限只适用于空闲隧道。设置 `socks_keepalive 0;` 即可关闭复用。

使用 HTTP/1.1 访问上游时，建议像第一个示例一样清空发往上游的 `Connection` 请求头。上游必须允许长连接。收到完整响应后，Nginx 会保留可复用的隧道。下一次请求可以省去 TCP 连接、SOCKS5 协商和 HTTPS 握手。上游返回 `Connection: close` 时，Nginx 会关闭该隧道。

同一 `location` 中，只有 SOCKS5 服务器地址、目标地址、目标端口和 TLS 使用情况都相同的请求才能复用隧道。可在 `proxy_pass` 中使用变量指定目标。若 `socks_pass`、`proxy_bind` 或 HTTPS 的 `proxy_ssl_name`、客户端证书路径、私钥路径含有变量，模块会为每次请求新建隧道。

同一个 SOCKS5 服务器可以连接多个 HTTPS 目标。模块会保留可复用的 TLS 连接，建立新隧道时会重新协商 TLS，避免按 SOCKS5 服务器地址跨目标复用 TLS 会话。默认使用目标主机名进行 SNI 和证书验证，`proxy_ssl_name` 可以覆盖该名称。

连接处理完 1,000 次请求或存续满 1 小时后，Nginx 会在当前请求结束时关闭连接。空闲连接数达到上限时，优先关闭最久未使用的隧道。

## 大文件下载

在 Linux 上，可以在专门用于大文件下载的 `location` 中设置 `socks_read_lowat 16k;`，让内核在接收缓冲区积累一定量的数据后再通知 Nginx 读取。该指令的默认值为 `0`，最大值为 `64k`。增大这个值可以减少读取次数和 CPU 开销，也可能增加慢速上游的等待时间。

该设置仅用于开启 `proxy_buffering`、未设置上游读取限速、已知正文长度且至少为 1 MiB 的明文 HTTP 响应。接近文件末尾时，模块会恢复正常读取。HTTPS、分块传输和流式响应沿用原有的读取方式。

```nginx
location /downloads/ {
    proxy_pass http://files.example.com;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_buffering on;
    socks_pass socks5://127.0.0.1:1080;
    socks_read_lowat 16k;
}
```

## 构建与测试

构建需要 Python 3 和 Nginx 自带的 HTTP 代理模块。配置 Nginx 时，动态构建使用 `--add-dynamic-module=/path/to/modules/socks`，静态构建使用 `--add-module=/path/to/modules/socks`。访问 HTTPS 上游还需添加 `--with-http_ssl_module`。仓库的统一构建脚本和 Docker、Windows 构建流程会处理所需文件。

配置阶段，`prepare.py` 读取当前版本的 `src/http/ngx_http_upstream.c`，在构建目录生成 `ngx_http_upstream_transport.c`。Nginx 编译这份文件后，可以在发起上游连接时调用 SOCKS5 客户端。原始源码保持不变。如果新版 Nginx 改动了相关函数，脚本会在无法识别插入位置时终止配置。更新 Nginx 源码或 `prepare.py` 后需重新运行配置和编译。

动态部署时同时更新 Nginx 主程序和 `ngx_http_socks_module.so`。仅向常规 Nginx 安装目录复制这个模块会导致加载失败。更换主程序后需重启 Nginx，单独重载配置不会更新运行中的主程序。

在仓库根目录运行 `python3 modules/socks/test.py /path/to/nginx-source`。测试需要 PCRE，所有网络请求都在本机回环接口上完成。启用 HTTP SSL 模块时，测试还会调用 OpenSSL 生成临时证书，检查 SNI 和证书验证结果。

## 性能对比

在 Linux 上安装 ApacheBench（`ab`）和 MicroSocks。保留用相同 Nginx 版本和兼容编译参数构建的旧版动态模块。以下命令用同一个 Nginx 主程序测试直连、旧版客户端和新版客户端。

```text
python3 modules/socks/benchmark.py --nginx /path/to/objs/nginx --old /path/to/old.so --new /path/to/objs/ngx_http_socks_module.so --output results.csv
```

默认交替测试三轮。每次先启动本地 HTTP 源站和前端 Nginx，通过 SOCKS5 转发时另启动一个 MicroSocks 进程。脚本分别测试 1 KiB 响应、关闭隧道复用和 64 MiB 文件下载。大文件测试包括默认缓冲配置、关闭临时文件和关闭临时文件后设置 `socks_read_lowat 16k` 三种情况。

CSV 文件逐次记录吞吐量、延迟、各进程的 CPU 时间和错误数。`connects` 按 MicroSocks 在测量期间输出的 `connected to` 日志计数，排除预热请求。脚本会检查 HTTP 状态、响应长度和传输总字节数。输出文件需使用新文件名，测试目录和日志路径会打印到终端。
