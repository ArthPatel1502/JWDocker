import json
import os

BASE = "/var/lib/mydocker/state"
LOGS = "/var/lib/mydocker/logs"


def path(container_id):
    return os.path.join(BASE, f"{container_id}.json")


def log_path(container_id):
    return os.path.join(LOGS, f"{container_id}.log")


def stop_marker(container_id):
    return os.path.join(BASE, f"{container_id}.stop")


def save(data):
    os.makedirs(BASE, exist_ok=True)
    tmp = path(data["id"]) + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f)
    os.replace(tmp, path(data["id"]))


def load(container_id):
    with open(path(container_id)) as f:
        return json.load(f)


def all_containers():
    found = []
    if os.path.isdir(BASE):
        for name in os.listdir(BASE):
            if name.endswith(".json"):
                try:
                    found.append(load(name[:-5]))
                except (OSError, ValueError):
                    pass
    return sorted(found, key=lambda c: c["created"])


def find(ref):
    containers = all_containers()
    exact = [c for c in containers if c["id"] == ref or c.get("name") == ref]
    if exact:
        return exact[0]
    prefix = [c for c in containers if c["id"].startswith(ref)]
    if len(prefix) == 1:
        return prefix[0]
    raise SystemExit(f"no such container (or ambiguous): {ref}")


def remove(container_id):
    for target in (path(container_id), log_path(container_id), stop_marker(container_id)):
        try:
            os.remove(target)
        except OSError:
            pass


def alive(pid):
    if not pid:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True
