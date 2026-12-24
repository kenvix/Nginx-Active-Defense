# 通过 SOCKS5 访问上游服务

本模块基于 [dannote/socks-nginx-module v2.1](https://github.com/dannote/socks-nginx-module) 开发。Nginx 先连接 `socks_pass` 指定的 SOCKS5 服务器，再通过隧道访问 `proxy_pass` 指定的 HTTP 或 HTTPS 服务。

## 配置

动态构建时，在 `nginx.conf` 顶层添加 `load_module modules/ngx_http_socks_module.so;`。静态构建时可直接使用以下配置。

```nginx
location /api/ {
    proxy_pass https://api.example.com;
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

也可以将凭据写入地址，如 `socks_pass socks5://myuser:mypassword@127.0.0.1:1080;`。请限制配置文件的读取权限。

如果希望由 SOCKS5 服务器解析目标域名，可将域名保存在变量中。

```nginx
location / {
    set $origin origin.example.com;
    proxy_pass http://$origin:8080;
    socks_pass socks5://127.0.0.1:1080;
}
```

## 构建与测试

使用 Nginx 自带的 HTTP 代理模块和 PCRE2。配置 Nginx 时，动态构建使用 `--add-dynamic-module=/path/to/modules/socks`，静态构建使用 `--add-module=/path/to/modules/socks`。访问 HTTPS 上游还需添加 `--with-http_ssl_module`。

编译完成后，在仓库根目录运行 `python3 modules/socks/test.py /path/to/nginx-source`。测试只连接本机的模拟 SOCKS5 服务。启用 HTTP SSL 模块时，测试还会调用 OpenSSL 生成临时证书，检查 TLS 服务器名称和证书验证结果。
