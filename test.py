import os
import subprocess as sp
import sys
from pathlib import Path

if hasattr(os, "nice"):
    os.nice(19)

root = Path(__file__).resolve().parent
if len(sys.argv) != 2:
    raise SystemExit("usage: python3 test.py NGINX_BUILD_DIRECTORY")

nginx = Path(sys.argv[1]).resolve()
modules_dir = root / "modules"
modules = sorted(
    path for path in modules_dir.iterdir()
    if path.is_dir() and (path / "config").is_file()
)
test_scripts = [module / "test.py" for module in modules if (module / "test.py").is_file()]
if not test_scripts:
    raise SystemExit(f"No module test scripts found under {modules_dir}")

for test_script in test_scripts:
    module = test_script.parent
    sp.run([sys.executable, str(test_script), str(nginx)], cwd=module, check=True)