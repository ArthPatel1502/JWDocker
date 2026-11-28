import json
import os
import shutil
import time

import state

ROOT = "/var/lib/mydocker/volumes"


def valid(name):
    ok = all(c.isalnum() or c in "-_." for c in name)
    return bool(name) and ok and not name.startswith(".")


def data_path(name):
    return os.path.join(ROOT, name, "_data")


def create(name):
    if not valid(name):
        raise RuntimeError(f"invalid volume name: {name}")
    base = os.path.join(ROOT, name)
    os.makedirs(os.path.join(base, "_data"), exist_ok=True)
    meta = os.path.join(base, "meta.json")
    if not os.path.exists(meta):
        with open(meta, "w") as f:
            json.dump({"created": time.time()}, f)


def dir_size(path):
    total = 0
    for current, _, files in os.walk(path):
        for name in files:
            try:
                total += os.lstat(os.path.join(current, name)).st_size
            except OSError:
                pass
    return total


def list_all():
    rows = []
    if os.path.isdir(ROOT):
        for name in sorted(os.listdir(ROOT)):
            base = os.path.join(ROOT, name)
            try:
                with open(os.path.join(base, "meta.json")) as f:
                    created = json.load(f)["created"]
            except (OSError, ValueError, KeyError):
                created = time.time()
            rows.append({"name": name, "created": created,
                         "size": dir_size(os.path.join(base, "_data"))})
    return rows


def in_use(name):
    for c in state.all_containers():
        if name not in (c.get("volume_names") or []):
            continue
        if c.get("status") in ("running", "starting", "restarting") and state.alive(c.get("monitor")):
            return c["id"]
    return None


def remove(name):
    base = os.path.join(ROOT, name)
    if not valid(name) or not os.path.isdir(base):
        raise RuntimeError(f"no such volume: {name}")
    user = in_use(name)
    if user:
        raise RuntimeError(f"volume {name} is in use by container {user}")
    shutil.rmtree(base)
