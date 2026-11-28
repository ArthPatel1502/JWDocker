import os
import shutil
import sys

BASE = "/var/lib/mydocker/containers"


def prepare(container_id):
    root = os.path.join(BASE, container_id)
    for name in ("upper", "work", "merged"):
        os.makedirs(os.path.join(root, name), exist_ok=True)
    return root


def options(root, lower_dirs):
    lower = ":".join(os.path.abspath(d) for d in lower_dirs)
    return f"lowerdir={lower},upperdir={root}/upper,workdir={root}/work"


def cleanup(root):
    def report(func, path, exc):
        print(f"[mydocker] cleanup failed: {path}: {exc}", file=sys.stderr)
    shutil.rmtree(root, onexc=report)
