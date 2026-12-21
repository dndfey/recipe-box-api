"""Set up the separate practice environment and run its local examples."""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def run():
    if sys.version_info < (3, 10):
        raise SystemExit("Use Python 3.10 or newer.")
    env = ROOT / ".venv"
    exe = env / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if not exe.exists():
        print("Creating a local practice environment.", flush=True)
        subprocess.run([sys.executable, "-m", "venv", str(env)], cwd=ROOT, check=True)

    def python(*args):
        subprocess.run([str(exe), *args], cwd=ROOT, check=True)

    print("Installing the practice dependencies into .venv.", flush=True)
    python("-m", "pip", "install", "--disable-pip-version-check", "-r", "requirements.txt")
    python("-m", "unittest", "-v", "test_api")
    python("check_access.py")


if __name__ == "__main__":
    run()
