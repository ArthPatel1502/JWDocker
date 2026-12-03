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
        with open(f"/proc/{pid}/stat") as f:
            fields = f.read().rsplit(")", 1)[-1].split()
    except OSError:
        return False
    return bool(fields) and fields[0] != "Z"


EXIT = "/var/lib/mydocker/exit"


def boot_id():
    try:
        with open("/proc/sys/kernel/random/boot_id") as f:
            return f.read().strip()
    except OSError:
        return ""


def write_exit(container_id, code):
    os.makedirs(EXIT, exist_ok=True)
    tmp = os.path.join(EXIT, f"{container_id}.tmp")
    with open(tmp, "w") as f:
        f.write(str(code))
    os.replace(tmp, os.path.join(EXIT, container_id))


def read_exit(container_id):
    try:
        with open(os.path.join(EXIT, container_id)) as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return None


def clear_exit(container_id):
    try:
        os.remove(os.path.join(EXIT, container_id))
    except OSError:
        pass
