import os
import time

ROOT = "/sys/fs/cgroup"
BASE = os.path.join(ROOT, "mydocker")


def write(path, value):
    with open(path, "w") as f:
        f.write(str(value))


def init():
    os.makedirs(BASE, exist_ok=True)
    for parent in (ROOT, BASE):
        for controller in ("cpu", "memory", "pids"):
            try:
                write(os.path.join(parent, "cgroup.subtree_control"), f"+{controller}")
            except OSError:
                pass


def parse_size(text):
    units = {"k": 1024, "m": 1024 ** 2, "g": 1024 ** 3}
    text = text.lower()
    if text[-1] in units:
        return int(float(text[:-1]) * units[text[-1]])
    return int(text)


def create(name, memory=None, cpus=None, pids=None):
    init()
    path = os.path.join(BASE, name)
    os.makedirs(path, exist_ok=True)
    if memory:
        write(f"{path}/memory.max", parse_size(memory))
        if os.path.exists(f"{path}/memory.swap.max"):
            write(f"{path}/memory.swap.max", 0)
        write(f"{path}/memory.oom.group", 1)
    if cpus:
        period = 100000
        write(f"{path}/cpu.max", f"{int(float(cpus) * period)} {period}")
    if pids:
        write(f"{path}/pids.max", pids)
    return path


def join(path):
    write(f"{path}/cgroup.procs", 0)


def oom_kills(path):
    try:
        with open(f"{path}/memory.events") as f:
            for line in f:
                key, value = line.split()
                if key == "oom_kill":
                    return int(value)
    except OSError:
        pass
    return 0


def destroy(path):
    for _ in range(50):
        try:
            os.rmdir(path)
            return
        except OSError:
            time.sleep(0.05)
