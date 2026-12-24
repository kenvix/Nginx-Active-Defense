# Nginx 模块集合

[FrpX 网站转发](modules/frpx/README.md) 使用共享内存查询已注册的域名，通过 Unix 域套接字把请求转发到 frps。Nginx 负责 TLS，frpc 注册或注销网站后无需重载 Nginx。

[SOCKS5 代理](modules/socks/README.md) 可让 Nginx 通过指定的 SOCKS5 服务器访问 `proxy_pass` 指定的 HTTP 或 HTTPS 服务。

## Windows x64 安装包

[Windows 构建脚本](windows/build.ps1) 从 Nginx 上游源码构建主程序，静态编入 MoeNet 和 SOCKS5。此版本使用 HTTP，未编入 OpenSSL。HoneyPot 和 FrpX 依赖 Unix 接口，未包含在 Windows 安装包中。

双击 MSI 并授予安装程序管理员权限。安装完成后，Windows 自动启动 `NginxActiveDefense` 服务，并在每次开机时启动它。服务使用内置账户 `NT AUTHORITY\NetworkService`。默认只监听 [127.0.0.1:18080](http://127.0.0.1:18080/)，访问首页应返回 `nginx ready`。

安装目录为 `%ProgramFiles%\Nginx Active Defense`。服务账户可以读取配置，只能在安装目录下的 `logs` 和 `temp` 中写入文件。以管理员身份编辑 `conf\nginx.conf` 后，在管理员 PowerShell 中检查配置并重启服务。

```powershell
Set-Location -LiteralPath "$env:ProgramFiles\Nginx Active Defense"
.\nginx.exe -t
if ($LASTEXITCODE -eq 0) { Restart-Service -Name NginxActiveDefense }
```

在 Windows 设置的“已安装的应用”中卸载 Nginx Active Defense。卸载程序会停止并注销服务，移除程序文件，保留 `conf\nginx.conf`、日志及运行时生成的文件。再次安装时沿用已有的主配置。

### 从源码构建 MSI

安装 PowerShell 7.3 或更高版本、Visual Studio 的“使用 C++ 的桌面开发”工作负载、MSYS2 和 WiX Toolset 3.14。将 WiX 的 `bin` 目录加入 PATH，或通过 `-WixBin` 指定目录。在仓库根目录运行以下命令。

```powershell
pwsh -File .\windows\build.ps1 -Bash C:\msys64\usr\bin\bash.exe
```

脚本下载 Nginx、PCRE2 和 zlib 源码，用 MSYS2 Bash 执行上游配置脚本，再用 MSVC 和 WiX 生成 `build\NginxActiveDefense-1.30.9-x64.msi`。

### 自动发布

当 `main` 分支上的 `windows/`、`modules/moenet/`、`modules/socks/` 或 [Windows 工作流](.github/workflows/windows.yml) 有变更时，GitHub Actions 会构建 MSI，测试安装、服务账户、HTTP 响应、重启和卸载。测试通过后，工作流将同一份 MSI 发布到 [GitHub Releases](https://github.com/kenvix/Nginx-Active-Defense/releases/latest)，并自动生成发行说明。标签格式为 `windows-v<Nginx 版本>-<工作流运行编号>`。

在 Actions 中选择 Windows installer 并从 `main` 手动运行，也会发布新版本。拉取请求只构建和测试。

## Docker Hub 镜像

使用 `docker pull kenvix/nginx:latest` 获取 Linux amd64 和 arm64 镜像。Docker 会按宿主机架构自动选择版本。镜像沿用 [macbre/docker-nginx-http3](https://github.com/macbre/docker-nginx-http3) 的运行环境和默认配置，静态链接 HoneyPot、[MoeNet](modules/moenet/README.md)、[FrpX](modules/frpx/README.md) 和 [SOCKS5](modules/socks/README.md) 模块，并包含 `/usr/local/bin/honeypotctl`。Nginx 和管理程序使用同一版本的 musl。

Nginx 和保存服务均可使用 `kenvix/nginx:latest`。在 Compose 的 `honeypotd` 服务中设置 `entrypoint: ["/usr/local/bin/honeypotctl"]` 和 `command: ["serve"]`。两个服务需使用相同架构，并对挂载到 `/run/honeypot` 的同一目录具有读写权限。将 `HP_DB` 指向持久化目录中的数据库文件。首次创建数据库时执行 `docker compose run --rm --no-deps honeypotd init`。运行期间只启动一个保存进程。使用 `docker compose exec -T honeypotd honeypotctl status` 查询状态。

[发布工作流](.github/workflows/docker.yml) 每周一北京时间 03:23、主分支模块或发布流程变更时，以及手动触发时，读取上游默认分支的最新提交，在 amd64 与 arm64 的原生运行器上分别构建、校验后再合并为多架构清单。上游提交记录在工作流摘要及镜像标签 `io.kenvix.nginx.upstream` 中。

### 两个容器的权限

两个服务使用同一镜像，各自的权限由运行用户、Linux capabilities、网络模式和挂载范围决定。Compose 的 `user` 控制容器启动用户，Nginx 配置中的 `user` 控制工作进程的用户。

| 服务 | 所需权限 |
| --- | --- |
| `nginx` | 监听业务端口，读取站点配置、证书和静态文件，写入日志，读写共享表 |
| `honeypotd` | 读写共享表、SQLite 数据库及同目录下的 WAL 和共享内存文件。无需访问站点、证书或网络 |

若两个容器均以 root 启动，且 Nginx 工作进程也以 root 运行，两者的用户权限相同。使用宿主机网络并挂载站点和证书的 Nginx 可访问更多资源。保存服务无需 `NET_ADMIN` 或特权模式。

以下示例为保存服务使用独立的非 root 用户。请按宿主机实际情况选择 UID 和 GID，预先创建挂载目录并授予相应权限。Nginx 工作进程也必须能读写共享表。已有部署应先检查目录、表文件和数据库的属主与权限，再切换运行用户。

```yaml
services:
  honeypotd:
    image: kenvix/nginx:latest
    entrypoint: ["/usr/local/bin/honeypotctl"]
    command: ["serve"]
    user: "65532:65532"
    network_mode: none
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    restart: unless-stopped
    environment:
      HP_DB: /var/lib/honeypot/bans.db
    volumes:
      - ./table:/run/honeypot
      - ./database:/var/lib/honeypot
```

在 Nginx 服务中挂载 `./table:/run/honeypot`，数据库目录仅挂载给保存服务。以上示例适用于新部署。升级时保留原有的 `HP_DB`、`HP_TABLE`、容量和挂载路径，不要重新初始化。两个服务均使用 `kenvix/nginx:latest` 时，执行一次 `docker compose pull nginx` 即可拉取镜像，然后执行 `docker compose up -d --pull never honeypotd nginx`。用 `docker compose exec -T nginx nginx -t` 检查配置，用 `docker compose exec -T honeypotd honeypotctl status` 确认共享表可读。

本仓库以 `modules/<模块名>` 组织独立的 Nginx 动态模块。各模块的配置和测试见 [HoneyPot](modules/honeypot/README.md)、[MoeNet](modules/moenet/README.md)、[FrpX](modules/frpx/README.md) 和 [SOCKS5](modules/socks/README.md)。

## 统一构建

准备与目标 Nginx 版本匹配的源码、C 编译器，以及各模块所需的开发工具和依赖。配置 Nginx 时，为 `modules/` 下每个含有 `config` 文件的目录添加 `--add-dynamic-module` 参数。然后在仓库根目录运行：

```text
python3 build.py /path/to/nginx-source
```

统一构建脚本会在同一份 Nginx 源码中构建所有已配置的动态模块，再依次运行各模块自己的 `build.py`，用于生成该模块附带的程序。构建产物写入 Nginx 源码的 `objs` 目录。启用 [SOCKS5 客户端](modules/socks/README.md) 时，配置阶段需要 Python 3，统一构建脚本还会编译配套的 Nginx 主程序。部署时需同时更新主程序和 SOCKS5 动态模块。

## 统一测试

```text
python3 test.py /path/to/nginx-source
```

统一测试脚本会依次运行每个模块目录中的 `test.py`。各模块可按自身需求设置隔离测试环境和依赖。

GitHub Actions 会自动发现 `modules/` 下含有 `config` 文件的目录，并将这些模块加入同一次 Nginx 配置与构建流程。新增模块如需额外系统依赖，应同时更新 `.github/workflows/ci.yml`。

## 添加模块

在 `modules/<模块名>` 下保存 Nginx `config` 文件、模块源码和该模块的文档。需要额外构建辅助程序时添加 `build.py`，需要自动测试时添加 `test.py`。构建脚本接收 Nginx 源码目录作为唯一参数，测试脚本接收同一 Nginx 构建目录作为唯一参数。没有辅助程序或测试的模块可以省略对应脚本。

## 目录结构

- `.github/workflows/ci.yml`：多版本 Linux 构建和集成测试
- `.github/workflows/docker.yml`：Docker Hub 镜像构建与发布
- `build.py`、`test.py`：仓库统一构建与测试入口
- `modules/honeypot/`：HoneyPot Nginx 模块及其全部文档、测试和部署文件
- `modules/moenet/`：MoeNet Nginx 网关模块及其文档、示例和测试
- `modules/socks/`：SOCKS5 代理模块、配置示例和集成测试
