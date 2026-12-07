"""Switch the demo-app between the vulnerable and the fixed version:  python scripts/switch.py bad|good"""
import shutil, sys
from pathlib import Path
v = {"bad": "vulnerable", "good": "fixed"}.get(sys.argv[1] if len(sys.argv) > 1 else "")
if not v: raise SystemExit("usage: python scripts/switch.py bad|good")
dst = Path("demo-app")
if dst.exists(): shutil.rmtree(dst)
shutil.copytree(Path("demo-variants") / v, dst)
print("demo-app is now the %s version" % v)
