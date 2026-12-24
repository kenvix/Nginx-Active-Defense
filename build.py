import os
import subprocess as sp
import sys
from pathlib import Path

if hasattr(os, "nice"):
    os.nice(19)

root = Path(__file__).resolve().parent
if len(sys.argv) != 2:
    raise SystemExit("usage: python3 build.py NGINX_SOURCE_DIRECTORY")

nginx = Path(sys.argv[1]).resolve()
if not (nginx / "objs" / "Makefile").is_file():
    raise SystemExit(f"Nginx is not configured for building: {nginx}")

modules_dir = root / "modules"
modules = sorted(
    path for path in modules_dir.iterdir()
    if path.is_dir() and (path / "config").is_file()
)
if not modules:
    raise SystemExit(f"No Nginx modules found under {modules_dir}")

targets = ["modules"]
if "ngx_http_upstream_transport.c" in (nginx / "objs" / "Makefile").read_text():
    targets.append("objs/nginx")
sp.run(["make", "-f", "objs/Makefile", *targets], cwd=nginx, check=True)
for module in modules:
    builder = module / "build.py"
    if builder.is_file():
        sp.run([sys.executable, str(builder), str(nginx)], cwd=module, check=True)