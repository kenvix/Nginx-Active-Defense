# MoeNet HTTP 网关模块

构建 Nginx 时启用 `--with-http_realip_module`，并添加 `--add-module=/path/to/modules/moenet`。动态构建改用 `--add-dynamic-module=/path/to/modules/moenet`，在 nginx.conf 顶层使用 `load_module modules/ngx_http_moenet_module.so;`。模块与 Nginx 应使用相同版本和编译选项。

## 配置

参见 [nginx.conf](examples/nginx.conf)。仅在 http 块中使用 `moenet on;` 和 `moenet_key <密钥>;`。默认关闭。启用时至少配置一个非空密钥。替换示例密钥并限制文件读取权限。轮换时可同时配置新旧密钥，重载后更新网关，再移除旧密钥并重载。

## 请求处理

同时启用 HoneyPot 时，通过密钥验证的请求可跳过 `honeypot_require_encoding` 检查，并豁免主动防御响应，无需提供访客 IP。验证结果仅对当前请求有效。升级时需同时更新两个模块。

- 任意客户端均可通过 MoeNet-Site-Domain 选择当前监听地址上的站点。该字段只接受不含端口的主机名。未匹配返回 421。缺少该字段时沿用原站点。HTTP 协议检查和 TLS 握手先于选站。
- MoeNet-Gateway-Token 非空且错误时返回 403。密钥正确且 MoeNet-Gateway-Real-Guest-IP 有值时直接采用该 IPv4 或 IPv6 地址，非法地址返回 400。任一字段为空或缺失时沿用 realip 配置。重复的域名、密钥或 IP 字段返回 400。
- 仅在密钥正确时保留 MoeNet-Gateway-Real-Guest- 前缀下除 IP 外的所有字段，包括 Country、Province 和 City。其余 MoeNet 请求头均移除。使用 [proxy.conf](examples/proxy.conf) 向后端传递标准请求头。
- 模块使用 Nginx realip 的内部上下文布局。升级 Nginx 时运行 `python3 modules/moenet/test.py /path/to/nginx`。静态构建时将环境变量 MOENET_SO 设为空字符串，动态构建可用该变量指定模块路径。

## 测试

`test.py` 随统一测试入口自动执行，覆盖选站、密钥、访客地址和请求头裁剪。以下脚本需单独运行。

- `tests/http2.py`：并发 HTTP/2 流之间的站点选择与访客地址隔离。需以 `--with-http_v2_module` 构建，并用 MOENET_SO 指定动态模块，`MOENET_EXTRA_SO` 可附加额外模块。缺少 `h2` 包时会自动安装到临时目录。
- `tests/benchmark.py`：使用 `ab` 对比关闭、`map`、选站和鉴权四种转发方式的吞吐与 CPU 时间。
