# Nginx 模块集合

本仓库以 `modules/<模块名>` 组织独立的 Nginx 动态模块。当前包含 [HoneyPot 蜜罐模块](modules/honeypot/README.md)，其设计计划、实施台账、示例、部署文件和测试均保存在对应目录中。

## 统一构建

准备与目标 Nginx 版本匹配的源码、C 编译器，以及各模块所需的开发工具和依赖。配置 Nginx 时，为 `modules/` 下每个含有 `config` 文件的目录添加 `--add-dynamic-module` 参数。然后在仓库根目录运行：

```text
python3 build.py /path/to/nginx-source
```

统一构建脚本会在同一份 Nginx 源码中构建所有已配置的动态模块，再依次运行各模块自己的 `build.py`，用于生成该模块附带的程序。构建产物写入 Nginx 源码的 `objs` 目录。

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
- `build.py`、`test.py`：仓库统一构建与测试入口
- `modules/honeypot/`：HoneyPot Nginx 模块及其全部文档、测试和部署文件