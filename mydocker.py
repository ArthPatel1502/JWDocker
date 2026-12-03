import os, sys, ctypes, platform, stat, argparse, uuid, signal, time, subprocess

import json, shlex, socket, warnings
import cgroups
import storage
import network
import state
import ports
import images
import builder
import security
import volumes as volstore
import terminal

warnings.filterwarnings("ignore", category=DeprecationWarning)

CLONE_NEWNS  = 0x00020000
CLONE_NEWUTS = 0x04000000
CLONE_NEWPID = 0x20000000
CLONE_NEWNET = 0x40000000

MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC = 0x1, 0x2, 0x4, 0x8
MS_REMOUNT = 0x20
MS_BIND, MS_REC, MS_PRIVATE = 0x1000, 0x4000, 0x40000
MS_STRICTATIME = 1 << 24
MNT_DETACH = 2

DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
SYS_PIVOT_ROOT = {"aarch64": 41, "x86_64": 155}[platform.machine()]

libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                       ctypes.c_ulong, ctypes.c_char_p]
libc.umount2.argtypes = [ctypes.c_char_p, ctypes.c_int]


def check(ret, what):
    if ret != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"{what}: {os.strerror(err)}")


def enc(s):
    return s.encode() if isinstance(s, str) else s


def mount(src, target, fstype, flags=0, data=None):
    check(libc.mount(enc(src), enc(target), enc(fstype), flags, enc(data)),
          f"mount {target}")


def pivot_root(new_root):
    mount(new_root, new_root, None, MS_BIND | MS_REC)
    put_old = os.path.join(new_root, ".old_root")
    os.makedirs(put_old, exist_ok=True)
    check(libc.syscall(ctypes.c_long(SYS_PIVOT_ROOT), enc(new_root), enc(put_old)),
          "pivot_root")
    os.chdir("/")
    check(libc.umount2(b"/.old_root", MNT_DETACH), "umount old root")
    os.rmdir("/.old_root")


def setup_dev():
    mount("tmpfs", "/dev", "tmpfs", MS_NOSUID | MS_STRICTATIME,
          "mode=755,size=65536k")
    devices = {
        "null": (1, 3), "zero": (1, 5), "full": (1, 7),
        "random": (1, 8), "urandom": (1, 9), "tty": (5, 0),
    }
    for name, (major, minor) in devices.items():
        path = f"/dev/{name}"
        os.mknod(path, 0o666 | stat.S_IFCHR, os.makedev(major, minor))
        os.chmod(path, 0o666)
    os.mkdir("/dev/pts")
    mount("devpts", "/dev/pts", "devpts", MS_NOSUID | MS_NOEXEC,
          "newinstance,ptmxmode=0666,mode=620")
    os.symlink("/dev/pts/ptmx", "/dev/ptmx")
    os.mkdir("/dev/shm")
    mount("shm", "/dev/shm", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC,
          "mode=1777,size=65536k")
    os.symlink("/proc/self/fd", "/dev/fd")
    os.symlink("/proc/self/fd/0", "/dev/stdin")
    os.symlink("/proc/self/fd/1", "/dev/stdout")
    os.symlink("/proc/self/fd/2", "/dev/stderr")


def resolve(name, path):
    if "/" in name:
        return name
    for directory in path.split(":"):
        candidate = os.path.join(directory, name)
        if os.access(candidate, os.X_OK):
            return candidate
    raise FileNotFoundError(name)


def make_env(hostname, extra):
    env = {
        "PATH": DEFAULT_PATH,
        "HOME": "/root",
        "HOSTNAME": hostname,
        "TERM": os.environ.get("TERM", "xterm"),
    }
    for item in extra:
        key, _, value = item.partition("=")
        env[key] = value
    return env


def parse_volume(spec):
    parts = spec.split(":")
    if len(parts) < 2:
        raise ValueError(f"bad volume spec (use host:container[:ro]): {spec}")
    read_only = len(parts) > 2 and parts[2] == "ro"
    source = parts[0]
    if source.startswith(("/", ".", "~")):
        src = os.path.abspath(os.path.expanduser(source))
        if not os.path.exists(src):
            os.makedirs(src)
        return (src, parts[1], read_only, None)
    volstore.create(source)
    return (volstore.data_path(source), parts[1], read_only, source)


MASKED_PATHS = [
    "/proc/kcore", "/proc/keys", "/proc/latency_stats", "/proc/timer_list",
    "/proc/timer_stats", "/proc/sched_debug", "/proc/scsi", "/sys/firmware",
]
READONLY_PATHS = [
    "/proc/asound", "/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys",
    "/proc/sysrq-trigger",
]


def mask_paths():
    for path in MASKED_PATHS:
        if not os.path.exists(path):
            continue
        if os.path.isdir(path):
            mount("tmpfs", path, "tmpfs",
                  MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=4k")
        else:
            mount("/dev/null", path, None, MS_BIND)
    for path in READONLY_PATHS:
        if not os.path.exists(path):
            continue
        mount(path, path, None, MS_BIND | MS_REC)
        mount(None, path, None,
              MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC)


def child(cfg, ready_w, go_r):
    try:
        cgroups.join(cfg["cgroup"])
        flags = CLONE_NEWNS | CLONE_NEWUTS
        if cfg["network_mode"] != "host":
            flags |= CLONE_NEWNET
        check(libc.unshare(flags), "unshare")

        os.write(ready_w, b"1")
        os.close(ready_w)
        os.read(go_r, 1)
        os.close(go_r)

        hostname = cfg["hostname"].encode()
        check(libc.sethostname(hostname, len(hostname)), "sethostname")
        mount(None, "/", None, MS_REC | MS_PRIVATE)

        merged = os.path.join(cfg["root"], "merged")
        mount("overlay", merged, "overlay", 0,
              storage.options(cfg["root"], cfg["layers"]))
        for src, dst, read_only, vol in cfg["volumes"]:
            target = merged + dst
            if os.path.isfile(src):
                os.makedirs(os.path.dirname(target), exist_ok=True)
                if not os.path.exists(target):
                    open(target, "w").close()
            else:
                os.makedirs(target, exist_ok=True)
            if vol and os.path.isdir(target) and not os.listdir(src):
                subprocess.run(["cp", "-a", target + "/.", src], capture_output=True)
            mount(src, target, None, MS_BIND)
            if read_only:
                mount(None, target, None, MS_BIND | MS_REMOUNT | MS_RDONLY)
        pivot_root(merged)

        mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC)
        mount("sysfs", "/sys", "sysfs", MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC)
        setup_dev()
        mount("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777")

        with open("/etc/resolv.conf", "w") as f:
            f.write(cfg["resolv"])
        hosts_line = f"{cfg['ip']} {cfg['hostname']}\n" if cfg["ip"] else ""
        with open("/etc/hosts", "w") as f:
            f.write(f"127.0.0.1 localhost\n{hosts_line}")

        sec = cfg["security"]
        if not sec["privileged"]:
            mask_paths()
        if cfg["read_only"]:
            mount(None, "/", None, MS_BIND | MS_REMOUNT | MS_RDONLY)
        env = cfg["env"]
        workdir = cfg.get("workdir") or "/"
        os.makedirs(workdir, exist_ok=True)
        os.chdir(workdir)
        if cfg.get("tty_fd") is not None:
            terminal.attach_pty(socket.socket(fileno=cfg["tty_fd"]))
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
        security.harden(sec, env)
        os.execve(resolve(cfg["cmd"][0], env["PATH"]), cfg["cmd"], env)
    except BaseException as exc:
        os.write(2, f"[mydocker] {exc}\n".encode())
    os._exit(127)


def shim_main(cfg, ready_r, ready_w, go_r, go_w, pid_r, pid_w):
    code = 1
    try:
        os.close(ready_r)
        os.close(go_w)
        os.close(pid_r)
        check(libc.unshare(CLONE_NEWPID), "unshare")
        init = os.fork()
        if init == 0:
            os.close(pid_w)
            child(cfg, ready_w, go_r)
        os.write(pid_w, f"{init:010d}".encode())
        os.close(pid_w)
        os.close(ready_w)
        os.close(go_r)
        _, status = os.waitpid(init, 0)
        code = os.waitstatus_to_exitcode(status)
        code = code if code >= 0 else 128 - code
    except BaseException as exc:
        print(f"[mydocker] {exc}", file=sys.stderr)
    finally:
        os._exit(code)


SNAPSHOT_KEYS = (
    "name", "rootfs", "cmd", "publish", "volume", "env", "memory", "cpus", "pids",
    "user", "read_only", "cap_add", "cap_drop", "privileged", "network",
    "image_key", "image_env", "workdir", "layers", "rm", "restart", "labels", "aliases",
)


def snapshot(args):
    return {key: getattr(args, key, None) for key in SNAPSHOT_KEYS}


def should_restart(policy, code, count):
    kind, _, limit = (policy or "no").partition(":")
    if kind in ("always", "unless-stopped"):
        return True
    if kind == "on-failure":
        if code == 0:
            return False
        return not limit or count < int(limit)
    return False


def pause(seconds, marker):
    end = time.time() + seconds
    while time.time() < end and not os.path.exists(marker):
        time.sleep(0.1)


def run_once(args, container_id, data):
    servers = []
    cgroup_path = root = ip = host_if = net = None
    tty_parent = tty_child = None
    code = 1
    data.update(status="starting", error=None, exit_code=None, pid=None)
    state.save(data)
    try:
        publish = [ports.parse(spec) for spec in args.publish]
        if publish and args.network in ("host", "none"):
            raise ValueError("-p needs a bridge network")
        volumes = [parse_volume(spec) for spec in args.volume]
        data["volume_names"] = [v[3] for v in volumes if v[3]]
        for host_port, _ in publish:
            servers.append(ports.bind(host_port))

        cgroup_path = cgroups.create(container_id, args.memory, args.cpus, args.pids)
        data["cgroup"] = cgroup_path
        root = storage.prepare(container_id)
        net = network.prepare(args.network)
        ip = network.allocate_ip(net, container_id) if net else None
        data["ip"] = ip

        if getattr(args, "tty", False) and not args.detach:
            tty_parent, tty_child = socket.socketpair()

        cfg = {
            "root": root,
            "layers": args.layers,
            "cmd": args.cmd,
            "cgroup": cgroup_path,
            "ip": ip,
            "hostname": container_id,
            "env": make_env(container_id, args.image_env + args.env),
            "volumes": volumes,
            "workdir": args.workdir,
            "security": security.from_args(args),
            "read_only": getattr(args, "read_only", False),
            "network_mode": args.network,
            "resolv": network.resolv_conf(net, args.network),
            "tty_fd": tty_child.fileno() if tty_child else None,
        }
        data["env"] = cfg["env"]
        data["security"] = cfg["security"]

        ready_r, ready_w = os.pipe()
        go_r, go_w = os.pipe()
        pid_r, pid_w = os.pipe()

        shim = os.fork()
        if shim == 0:
            shim_main(cfg, ready_r, ready_w, go_r, go_w, pid_r, pid_w)

        if tty_child:
            tty_child.close()
        os.close(ready_w)
        os.close(go_r)
        os.close(pid_w)

        failure = None
        init_pid = None
        try:
            init_pid = int(os.read(pid_r, 10))
            if os.read(ready_r, 1) != b"1":
                raise RuntimeError("container failed to start")
            host_if = network.attach(net, args.network, container_id, init_pid, ip)
            data.update(pid=init_pid, status="running")
            state.save(data)
            for server, (_, container_port) in zip(servers, publish):
                ports.serve(server, ip, container_port)
            os.write(go_w, b"1")
        except Exception as exc:
            failure = exc
            try:
                os.kill(init_pid or shim, signal.SIGKILL)
            except OSError:
                pass
        finally:
            for fd in (pid_r, ready_r, go_w):
                os.close(fd)

        if tty_parent is not None and failure is None:
            status = terminal.interact(tty_parent, shim)
        else:
            _, status = os.waitpid(shim, 0)
        code = os.waitstatus_to_exitcode(status)
        if failure is not None:
            raise failure
    except Exception as exc:
        code = 1
        data["error"] = str(exc)
        print(f"[mydocker] {exc}", file=sys.stderr)
    finally:
        if tty_parent is not None:
            tty_parent.close()
        for server in servers:
            server.close()
        if cgroup_path and cgroups.oom_kills(cgroup_path):
            print(f"[mydocker] container {container_id} was OOM-killed", file=sys.stderr)
        if ip:
            network.detach(net, host_if, ip)
        if cgroup_path:
            cgroups.destroy(cgroup_path)
        capture = getattr(args, "capture", None)
        if root and capture and code == 0:
            upper = os.path.join(root, "upper")
            for leaf in ("hosts", "resolv.conf"):
                try:
                    os.remove(os.path.join(upper, "etc", leaf))
                except OSError:
                    pass
            os.rename(upper, capture)
    return code


def lifecycle(args, container_id):
    try:
        data = state.load(container_id)
    except (OSError, ValueError):
        data = {"id": container_id, "created": time.time()}
    data.setdefault("restart_count", 0)
    data.update({
        "name": args.name,
        "rootfs": args.rootfs,
        "cmd": args.cmd,
        "status": "starting",
        "monitor": os.getpid(),
        "pid": None,
        "ip": None,
        "cgroup": None,
        "hostname": container_id,
        "ports": args.publish,
        "exit_code": None,
        "error": None,
        "image": args.image_key,
        "env": None,
        "workdir": args.workdir,
        "network": args.network,
        "volume_names": [],
        "restart": getattr(args, "restart", None) or "no",
        "labels": getattr(args, "labels", None) or {},
        "aliases": getattr(args, "aliases", None) or [],
        "args": snapshot(args),
        "boot": state.boot_id(),
    })
    data.pop("finished", None)
    state.clear_exit(container_id)
    marker = state.stop_marker(container_id)
    try:
        os.remove(marker)
    except OSError:
        pass
    state.save(data)

    policy = getattr(args, "restart", None) or "no"
    delay = 0.1
    while True:
        started = time.time()
        code = run_once(args, container_id, data)
        if os.path.exists(marker) or not should_restart(policy, code, data["restart_count"]):
            break
        if time.time() - started > 10:
            delay = 0.1
        data.update(status="restarting", exit_code=code, pid=None, ip=None)
        state.save(data)
        pause(delay, marker)
        if os.path.exists(marker):
            break
        delay = min(delay * 2, 60)
        data["restart_count"] += 1

    data.update(status="exited", exit_code=code, finished=time.time(), pid=None, ip=None)
    state.save(data)
    if os.environ.get("MYDOCKER_WAIT"):
        state.write_exit(container_id, code)
    removing = getattr(args, "rm", False)
    if removing:
        state.remove(container_id)
    if removing or getattr(args, "capture", None):
        storage.cleanup(os.path.join(storage.BASE, container_id))
    return code


RUN_DEFAULTS = {
    "name": None, "detach": False, "rm": False, "publish": [], "volume": [],
    "env": [], "memory": None, "cpus": None, "pids": None, "user": None,
    "read_only": False, "cap_add": [], "cap_drop": [], "privileged": False,
    "network": "bridge", "interactive": False, "tty": False, "restart": None,
    "rootfs": "", "cmd": [], "entrypoint": None, "workdir_override": None,
    "labels": {}, "aliases": [],
}


def args_defaults():
    return {k: (list(v) if isinstance(v, list) else dict(v) if isinstance(v, dict) else v)
            for k, v in RUN_DEFAULTS.items()}


def make_run_args(body):
    values = args_defaults()
    values.update({k: v for k, v in body.items() if k in RUN_DEFAULTS})
    return argparse.Namespace(**values)


def pull_or_exit(ref):
    try:
        return images.pull(ref)
    except (RuntimeError, OSError) as exc:
        sys.exit(f"pull failed: {exc}")


def normalize_run_args(args):
    labels = getattr(args, "labels", None) or {}
    if isinstance(labels, list):
        labels = dict(item.split("=", 1) if "=" in item else (item, "") for item in labels)
    args.labels = dict(labels)
    args.aliases = list(getattr(args, "aliases", None) or [])
    entrypoint = getattr(args, "entrypoint", None)
    if isinstance(entrypoint, str):
        entrypoint = shlex.split(entrypoint)
    args.entrypoint = entrypoint
    args.workdir_override = getattr(args, "workdir_override", None)


def prepare_image(args, allow_pull=True):
    normalize_run_args(args)
    args.image_key = None
    args.image_env = []
    args.workdir = args.workdir_override or "/"
    if os.path.isdir(args.rootfs.split(":")[0]):
        args.layers = args.rootfs.split(":")
        command = (args.entrypoint or []) + (args.cmd or [])
        if not command:
            sys.exit("no command given")
        args.cmd = command
        return
    entry = images.lookup(args.rootfs)
    if entry is None:
        if not allow_pull:
            raise LookupError(args.rootfs)
        print(f"Unable to find image '{args.rootfs}' locally", file=sys.stderr)
        entry = pull_or_exit(args.rootfs)
    config = entry["config"]
    if args.entrypoint is None:
        command = (config.get("Entrypoint") or []) + (args.cmd or config.get("Cmd") or [])
    else:
        command = args.entrypoint + (args.cmd or [])
    if not command:
        sys.exit("no command given and the image defines none")
    args.cmd = command
    args.image_key = entry["key"]
    args.image_env = config.get("Env") or []
    args.workdir = args.workdir_override or config.get("WorkingDir") or "/"
    args.layers = images.layer_paths(entry)
    if not args.user and config.get("User"):
        args.user = config["User"]


def launch_detached(args, container_id, existing=None):
    os.makedirs(state.LOGS, exist_ok=True)
    if existing is not None:
        existing.update(status="starting", error=None)
        state.save(existing)
    pid = os.fork()
    if pid == 0:
        code = 1
        try:
            os.setsid()
            devnull = os.open(os.devnull, os.O_RDONLY)
            log_fd = os.open(state.log_path(container_id),
                             os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
            os.dup2(devnull, 0)
            os.dup2(log_fd, 1)
            os.dup2(log_fd, 2)
            os.close(devnull)
            os.close(log_fd)
            code = lifecycle(args, container_id)
        finally:
            os._exit(code)

    deadline = time.time() + 15
    current = None
    while time.time() < deadline:
        try:
            current = state.load(container_id)
            if current["status"] != "starting":
                break
        except (OSError, ValueError):
            pass
        time.sleep(0.1)
    if current and current.get("error"):
        sys.exit(f"error: {current['error']}")


def run_cmd(args):
    if args.name and any(c.get("name") == args.name for c in state.all_containers()):
        sys.exit(f"name already in use: {args.name}")
    policy = args.restart or "no"
    kind, _, limit = policy.partition(":")
    if kind not in ("no", "always", "unless-stopped", "on-failure") or (limit and not limit.isdigit()):
        sys.exit(f"invalid restart policy: {policy}")
    if args.rm and kind != "no":
        sys.exit("--rm cannot be combined with a restart policy")
    prepare_image(args)
    container_id = uuid.uuid4().hex[:12]
    if args.detach:
        args.tty = False
        launch_detached(args, container_id)
        print(container_id)
        return
    sys.exit(lifecycle(args, container_id))


def ago(timestamp):
    seconds = int(time.time() - timestamp)
    if seconds < 60:
        return f"{seconds}s ago"
    if seconds < 3600:
        return f"{seconds // 60}m ago"
    if seconds < 86400:
        return f"{seconds // 3600}h ago"
    return f"{seconds // 86400}d ago"


def status_of(c):
    if c["status"] in ("running", "restarting", "starting") and not state.alive(c.get("monitor")):
        return "dead"
    if c["status"] == "exited":
        return f"exited ({c['exit_code']})"
    if c["status"] == "restarting":
        return f"restarting ({c.get('restart_count', 0)})"
    return c["status"]


def ps_cmd(args):
    rows = []
    for c in state.all_containers():
        status = status_of(c)
        if not args.all and not status.startswith(("running", "starting", "restarting")):
            continue
        rows.append((c["id"], c.get("name") or "-", " ".join(c["cmd"])[:28],
                     ago(c["created"]), status, c.get("ip") or "-",
                     ",".join(c.get("ports") or []) or "-"))
    header = ("CONTAINER ID", "NAME", "COMMAND", "CREATED", "STATUS", "IP", "PORTS")
    table = [header] + rows
    widths = [max(len(str(row[i])) for row in table) for i in range(len(header))]
    for row in table:
        print("  ".join(str(v).ljust(w) for v, w in zip(row, widths)).rstrip())


def wait_exit(container_id, timeout):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if state.load(container_id)["status"] == "exited":
                return True
        except (OSError, ValueError):
            return True
        time.sleep(0.1)
    return False


def terminate(c, timeout):
    pid = c.get("pid")
    if not pid or not state.alive(pid):
        return
    if timeout > 0:
        os.kill(pid, signal.SIGTERM)
        if wait_exit(c["id"], timeout):
            return
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    wait_exit(c["id"], 10)


def stop_container(c, timeout):
    open(state.stop_marker(c["id"]), "w").close()
    if c["status"] == "running":
        terminate(c, timeout)
    else:
        wait_exit(c["id"], 30)


def stop_cmd(args):
    c = state.find(args.container)
    if c["status"] not in ("running", "restarting") or not state.alive(c.get("monitor")):
        sys.exit("container is not running")
    stop_container(c, args.time)
    print(c["id"])


def rm_cmd(args):
    for ref in args.containers:
        c = state.find(ref)
        if c["status"] in ("running", "restarting") and state.alive(c.get("monitor")):
            if not args.force:
                sys.exit(f"container {c['id']} is running: stop it first or use -f")
            stop_container(c, 0)
        state.remove(c["id"])
        storage.cleanup(os.path.join(storage.BASE, c["id"]))
        print(c["id"])


def start_one(ref):
    c = state.find(ref)
    if status_of(c) in ("running", "restarting", "starting"):
        return c["id"]
    saved = c.get("args")
    if not saved:
        sys.exit(f"container {c['id']} has no saved configuration")
    args = argparse.Namespace(**saved)
    args.detach = True
    args.tty = False
    launch_detached(args, c["id"], c)
    return c["id"]


def start_cmd(args):
    for ref in args.containers:
        print(start_one(ref))


def restart_cmd(args):
    for ref in args.containers:
        c = state.find(ref)
        if c["status"] in ("running", "restarting") and state.alive(c.get("monitor")):
            stop_container(c, args.time)
        print(start_one(ref))


def kill_cmd(args):
    c = state.find(args.container)
    if status_of(c) != "running":
        sys.exit("container is not running")
    spec = args.signal.upper()
    try:
        number = int(spec) if spec.isdigit() else int(signal.Signals[spec if spec.startswith("SIG") else "SIG" + spec])
    except KeyError:
        sys.exit(f"invalid signal: {args.signal}")
    os.kill(c["pid"], number)
    print(c["id"])


def inspect_cmd(args):
    for ref in args.targets:
        try:
            c = dict(state.find(ref))
            c["status_text"] = status_of(c)
            print(json.dumps(c, indent=2))
            continue
        except SystemExit:
            pass
        entry = images.lookup(ref)
        if entry is None:
            sys.exit(f"no such object: {ref}")
        print(json.dumps(entry, indent=2))


def logs_cmd(args):
    c = state.find(args.container)
    try:
        f = open(state.log_path(c["id"]), "rb")
    except OSError:
        sys.exit("no logs (only containers started with -d have logs)")
    with f:
        while True:
            chunk = f.read(65536)
            if chunk:
                sys.stdout.buffer.write(chunk)
                sys.stdout.buffer.flush()
                continue
            if not args.follow:
                return
            try:
                finished = state.load(c["id"])["status"] == "exited"
            except (OSError, ValueError):
                return
            if finished:
                chunk = f.read()
                if chunk:
                    sys.stdout.buffer.write(chunk)
                    sys.stdout.buffer.flush()
                return
            time.sleep(0.3)


def exec_cmd(args):
    c = state.find(args.container)
    pid = c.get("pid")
    if status_of(c) != "running" or not state.alive(pid):
        sys.exit("container is not running")

    ns = {name: os.open(f"/proc/{pid}/ns/{name}", os.O_RDONLY)
          for name in ("pid", "net", "uts", "mnt")}
    root_fd = os.open(f"/proc/{pid}/root", os.O_RDONLY)
    env = dict(c.get("env") or make_env(c["hostname"], []))
    env["TERM"] = os.environ.get("TERM", env.get("TERM", "xterm"))
    tty_parent = tty_child = None
    if args.tty:
        tty_parent, tty_child = socket.socketpair()

    os.setns(ns["pid"], CLONE_NEWPID)
    child_pid = os.fork()
    if child_pid == 0:
        try:
            if tty_parent:
                tty_parent.close()
            cgroups.join(c["cgroup"])
            os.setns(ns["net"], CLONE_NEWNET)
            os.setns(ns["uts"], CLONE_NEWUTS)
            os.setns(ns["mnt"], CLONE_NEWNS)
            os.fchdir(root_fd)
            os.chroot(".")
            os.chdir(c.get("workdir") or "/")
            if tty_child:
                terminal.attach_pty(tty_child)
            signal.signal(signal.SIGPIPE, signal.SIG_DFL)
            if c.get("security"):
                security.harden(c["security"], env)
            os.execve(resolve(args.cmd[0], env["PATH"]), args.cmd, env)
        except BaseException as exc:
            os.write(2, f"[mydocker] {exc}\n".encode())
        os._exit(127)

    if tty_child:
        tty_child.close()
    if tty_parent is not None:
        status = terminal.interact(tty_parent, child_pid)
    else:
        _, status = os.waitpid(child_pid, 0)
    code = os.waitstatus_to_exitcode(status)
    sys.exit(code if code >= 0 else 128 - code)


def print_table(table):
    widths = [max(len(str(row[i])) for row in table) for i in range(len(table[0]))]
    for row in table:
        print("  ".join(str(v).ljust(w) for v, w in zip(row, widths)).rstrip())


def pull_cmd(args):
    entry = pull_or_exit(args.image)
    print(f"{entry['key']}  {entry['id']}")


def images_cmd(args):
    table = [("REPOSITORY", "TAG", "IMAGE ID", "PULLED", "SIZE")]
    for e in images.all_images():
        repo, _, tag = e["key"].rpartition(":")
        repo = repo.removeprefix("library/")
        table.append((repo, tag, e["id"], ago(e["pulled"]), f"{e['size'] / 1e6:.1f}MB"))
    print_table(table)


def rmi_cmd(args):
    for ref in args.images:
        entry = images.lookup(ref)
        if entry is None:
            sys.exit(f"no such image: {ref}")
        users = [c for c in state.all_containers() if c.get("image") == entry["key"]]
        if users:
            sys.exit(f"image {ref} is used by container {users[0]['id']}")
        images.remove(entry)
        print(f"Untagged: {entry['key']}")


def build_cmd(args):
    dockerfile = args.file or os.path.join(args.context, "Dockerfile")
    try:
        build_args = dict(item.split("=", 1) for item in args.build_arg)
    except ValueError:
        sys.exit("--build-arg must look like NAME=value")
    try:
        builder.build(dockerfile, args.context, args.tag or "build:latest",
                      build_args, lifecycle, pull_or_exit)
    except (RuntimeError, OSError) as exc:
        sys.exit(f"build failed: {exc}")


def network_cmd(args):
    try:
        if args.action == "create":
            net = network.create(args.name, args.subnet)
            print(f"{net['name']}  {net['subnet']}  gateway {net['gateway']}")
        elif args.action == "ls":
            table = [("NAME", "SUBNET", "GATEWAY", "BRIDGE")]
            for n in network.all_networks():
                table.append((n["name"], n["subnet"], n["gateway"], n["bridge"]))
            print_table(table)
        else:
            for name in args.names:
                network.remove(name)
                print(name)
    except (RuntimeError, ValueError, OSError) as exc:
        sys.exit(f"network {args.action} failed: {exc}")


def volume_cmd(args):
    try:
        if args.action == "create":
            volstore.create(args.name)
            print(args.name)
        elif args.action == "ls":
            table = [("NAME", "CREATED", "SIZE")]
            for v in volstore.list_all():
                table.append((v["name"], ago(v["created"]), f"{v['size'] / 1e3:.1f}KB"))
            print_table(table)
        else:
            for name in args.names:
                volstore.remove(name)
                print(name)
    except (RuntimeError, OSError) as exc:
        sys.exit(f"volume {args.action} failed: {exc}")


def build_parser():
    parser = argparse.ArgumentParser(prog="mydocker")
    sub = parser.add_subparsers(dest="command", required=True)

    r = sub.add_parser("run")
    r.add_argument("-d", "--detach", action="store_true")
    r.add_argument("--rm", action="store_true")
    r.add_argument("--name")
    r.add_argument("-p", "--publish", action="append", default=[])
    r.add_argument("-v", "--volume", action="append", default=[])
    r.add_argument("-e", "--env", action="append", default=[])
    r.add_argument("--memory")
    r.add_argument("--cpus")
    r.add_argument("--pids", type=int)
    r.add_argument("-u", "--user")
    r.add_argument("--read-only", action="store_true")
    r.add_argument("--cap-add", action="append", default=[])
    r.add_argument("--cap-drop", action="append", default=[])
    r.add_argument("--privileged", action="store_true")
    r.add_argument("--network", default="bridge")
    r.add_argument("-i", "--interactive", action="store_true")
    r.add_argument("-t", "--tty", action="store_true")
    r.add_argument("--restart")
    r.add_argument("--entrypoint")
    r.add_argument("-w", "--workdir", dest="workdir_override")
    r.add_argument("-l", "--label", dest="labels", action="append", default=[])
    r.add_argument("--network-alias", dest="aliases", action="append", default=[])
    r.add_argument("rootfs")
    r.add_argument("cmd", nargs="*")

    p = sub.add_parser("ps")
    p.add_argument("-a", "--all", action="store_true")

    x = sub.add_parser("exec")
    x.add_argument("-i", "--interactive", action="store_true")
    x.add_argument("-t", "--tty", action="store_true")
    x.add_argument("container")
    x.add_argument("cmd", nargs="+")

    s = sub.add_parser("stop")
    s.add_argument("-t", "--time", type=int, default=10)
    s.add_argument("container")

    m = sub.add_parser("rm")
    m.add_argument("-f", "--force", action="store_true")
    m.add_argument("containers", nargs="+")

    lg = sub.add_parser("logs")
    lg.add_argument("-f", "--follow", action="store_true")
    lg.add_argument("container")

    pl = sub.add_parser("pull")
    pl.add_argument("image")

    sub.add_parser("images")

    ri = sub.add_parser("rmi")
    ri.add_argument("images", nargs="+")

    b = sub.add_parser("build")
    b.add_argument("-t", "--tag")
    b.add_argument("-f", "--file")
    b.add_argument("--build-arg", action="append", default=[])
    b.add_argument("context")

    n = sub.add_parser("network")
    nsub = n.add_subparsers(dest="action", required=True)
    nc = nsub.add_parser("create")
    nc.add_argument("--subnet")
    nc.add_argument("name")
    nsub.add_parser("ls")
    nr = nsub.add_parser("rm")
    nr.add_argument("names", nargs="+")

    v = sub.add_parser("volume")
    vsub = v.add_subparsers(dest="action", required=True)
    vc = vsub.add_parser("create")
    vc.add_argument("name")
    vsub.add_parser("ls")
    vr = vsub.add_parser("rm")
    vr.add_argument("names", nargs="+")

    st = sub.add_parser("start")
    st.add_argument("containers", nargs="+")

    rs = sub.add_parser("restart")
    rs.add_argument("-t", "--time", type=int, default=10)
    rs.add_argument("containers", nargs="+")

    kl = sub.add_parser("kill")
    kl.add_argument("-s", "--signal", default="KILL")
    kl.add_argument("container")

    ins = sub.add_parser("inspect")
    ins.add_argument("targets", nargs="+")

    mon = sub.add_parser("_monitor")
    mon.add_argument("container")
    mon.add_argument("argsfile")
    import compose
    compose.add_parser(sub)
    return parser


def monitor_cmd(args):
    with open(args.argsfile) as f:
        data = json.load(f)
    try:
        os.remove(args.argsfile)
    except OSError:
        pass
    sys.exit(lifecycle(argparse.Namespace(**data), args.container))


def local_handlers():
    return {
        "run": run_cmd, "ps": ps_cmd, "exec": exec_cmd,
        "stop": stop_cmd, "rm": rm_cmd, "logs": logs_cmd,
        "pull": pull_cmd, "images": images_cmd, "rmi": rmi_cmd,
        "build": build_cmd, "network": network_cmd, "volume": volume_cmd,
        "start": start_cmd, "restart": restart_cmd, "kill": kill_cmd,
        "inspect": inspect_cmd,
    }


def main():
    args = build_parser().parse_args()
    if getattr(args, "cmd", None) and args.cmd[0] == "--":
        args.cmd = args.cmd[1:]
    if args.command == "exec" and not args.cmd:
        sys.exit("no command given")
    if args.command == "_monitor":
        monitor_cmd(args)
    elif args.command == "compose":
        import compose
        compose.dispatch(args)
    elif os.environ.get("MYDOCKER_DIRECT"):
        local_handlers()[args.command](args)
    else:
        import remote
        remote.dispatch(args)


if __name__ == "__main__":
    main()
