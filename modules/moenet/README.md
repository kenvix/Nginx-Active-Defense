# MoeNet HTTP 网关模块

构建 Nginx 时启用 `--with-http_realip_module`，并添加 `--add-module=/path/to/modules/moenet`。动态构建改用 `--add-dynamic-module=/path/to/modules/moenet`，在 nginx.conf 顶层使用 `load_module modules/ngx_http_moenet_module.so;`。模块与 Nginx 应使用相同版本和编译选项。

## 配置

参见 [nginx.conf](examples/nginx.conf)。仅在 http 块中使用 `moenet on;` 和 `moenet_key <密钥>;`。默认关闭。启用时至少配置一个非空密钥。替换示例密钥并限制文件读取权限。轮换时可同时配置新旧密钥，重载后更新网关，再移除旧密钥并重载。

## 由 MoeNet 解析客户端地址

以下指令放在 `http` 中。默认使用原有的 RealIP 配置。启用 `moenet_real_ip` 前，移除同一 HTTP 实例中各级的 `set_real_ip_from`，避免两个模块重复改写地址。仍需编译 Nginx RealIP 模块。

```nginx
moenet on;
include moenet_keys.conf;
moenet_real_ip on;
moenet_reject_untrusted_xff on;
moenet_trusted_proxy 192.0.2.10/32;
moenet_trusted_proxy 2001:db8:1::/64;
moenet_x_real_ip on;
```

将示例网段替换为实际代理地址。只信任会正确覆盖或追加访客地址的代理。接管模式按以下顺序选取地址。

1. MoeNet 密钥验证通过且提供了访客 IP 时，使用该 IP。非空密钥错误时返回 403。
2. 仅在专用监听端口设置 `listen 8443 proxy_protocol;`。Nginx 在 HTTP 处理前解析 PROXY protocol。MoeNet 仅在实际连接对端属于可信网段或当前请求通过密钥验证时采用协议提供的源地址和端口，否则返回 403。普通 HTTP 客户端需使用其他监听端口。
3. 对可信对端，按从右到左的顺序解析 `X-Forwarded-For`，跳过连续的可信代理。遇到第一个非可信地址即停止。需要解析的地址无效时返回 400。
4. `moenet_x_real_ip on` 时，可信对端没有发送 XFF 才会采用 `X-Real-IP`。该头只接受单个 IPv4 或 IPv6 地址，重复或无效时返回 400。默认关闭。
5. 其余请求沿用实际连接地址。开启 `moenet_reject_untrusted_xff` 后，非可信对端携带 XFF 或已启用的 X-Real-IP 时返回 428。通过密钥验证的请求和 `moenet_allow_xff_from` 指定的来源可携带这些头，单凭这一豁免不能改写地址。拒绝开关默认关闭。

### 日志变量

| 变量 | 含义 |
| --- | --- |
| `$remote_addr` | 最终采用的客户端地址 |
| `$realip_remote_addr` | 连接对端的原始地址 |
| `$moenet_ip_source` | `direct`、`moenet`、`proxy_protocol`、`xff` 或 `x_real_ip` |
| `$moenet_authenticated` | 当前请求通过密钥验证时为 1，否则为 0 |
| `$moenet_via_gateway` | 当前请求通过验证或 MoeNet 采用转发地址时为 1，否则为 0 |
| `$moenet_direct` | 与 `$moenet_via_gateway` 取值相反 |

只有密钥而没有访客 IP 的请求仍属于已认证网关请求。若没有可采用的转发地址，地址来源为 `direct`。仅当 MoeNet 接管地址解析时，来源变量才包含 XFF、X-Real-IP 和 PROXY protocol 的解析结果。

```nginx
access_log /var/log/nginx/direct.log combined if=$moenet_direct;
access_log /var/log/nginx/gateway.log combined if=$moenet_via_gateway;
```

若原配置还根据 URI 过滤日志，保留该过滤条件，将原来的网关判断变量替换为 `$moenet_via_gateway`。

## 请求处理

同时启用 HoneyPot 时，通过密钥验证的请求可跳过 `honeypot_require_encoding` 检查，并豁免主动防御响应，无需提供访客 IP。验证结果仅对当前请求有效。升级时需同时更新两个模块。

- 任意客户端均可通过 MoeNet-Site-Domain 选择当前监听地址上的站点。该字段只接受不含端口的主机名。未匹配返回 421。缺少该字段时沿用原站点。HTTP 协议检查和 TLS 握手先于选站。
- MoeNet-Gateway-Token 非空且错误时返回 403。密钥正确且 MoeNet-Gateway-Real-Guest-IP 有值时直接采用该 IPv4 或 IPv6 地址，非法地址返回 400。任一字段为空或缺失时按所选模式解析地址。重复的域名、密钥或 IP 字段返回 400。
- 仅在密钥正确时保留 MoeNet-Gateway-Real-Guest- 前缀下除 IP 外的所有字段，包括 Country、Province 和 City。其余 MoeNet 请求头均移除。使用 [proxy.conf](examples/proxy.conf) 向后端传递标准请求头。
- 模块使用 Nginx realip 的内部上下文布局。升级 Nginx 时运行 `python3 modules/moenet/test.py /path/to/nginx`。静态构建时将环境变量 MOENET_SO 设为空字符串，动态构建可用该变量指定模块路径。

## 测试

关闭 MoeNet 时，仅在配置实际引用变量时分配相应变量槽。内部跳转沿用当前请求的认证结果，仅对已改写地址的请求恢复原始连接地址上下文。

[实施与测试台账](LEDGER.md) 记录了地址解析方式、对比环境和逐项测量结果。

`test.py` 随统一测试入口自动执行，覆盖选站、密钥、访客地址和请求头裁剪。以下脚本需单独运行。

- `python3 modules/moenet/tests/realip.py nginx-src` 检查可信网段、请求头优先级、日志变量、长连接和配置冲突。CI 在两个 Nginx 版本上运行此脚本。
- `python3 modules/moenet/tests/realip_benchmark.py --nginx /path/to/nginx --old-module /path/to/old.so --new-module /path/to/new.so` 使用同一个 Nginx 可执行文件分别加载两个版本的模块。旧配置使用 RealIP、geo 和 map，新配置由 MoeNet 处理。测试先核对地址、状态码和日志分类，再交错测量吞吐量、P99 延迟和每次请求的工作进程 CPU 时间。两套配置均向 `/dev/null` 写入相同格式的日志。测试需要 Linux、C 编译器和 IPv6 回环地址。
- `tests/http2.py`：并发 HTTP/2 流之间的站点选择与访客地址隔离。需以 `--with-http_v2_module` 构建，并用 MOENET_SO 指定动态模块，`MOENET_EXTRA_SO` 可附加额外模块。缺少 `h2` 包时会自动安装到临时目录。
- `tests/benchmark.py`：使用 `ab` 对比关闭、`map`、选站和鉴权四种转发方式的吞吐与 CPU 时间。
