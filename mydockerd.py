import argparse
import json
import os
import re
import shutil
import signal
import socket
import socketserver
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler

import cgroups
import images
import mydocker
import network
import remote
import state
import storage
import volumes as volstore

HERE = os.path.dirname(os.path.abspath(__file__))
SELF = os.path.join(HERE, "mydocker.py")
SOCKET = remote.SOCKET
RUN_DIR = "/var/lib/mydocker/run"
PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
LOCK = threading.Lock()
NAME_LOCK = threading.Lock()
TASKS = {}
PROCS = []


def log(message):
    print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {message}", file=sys.stderr, flush=True)


class ApiError(Exception):
    def __init__(self, status, message, code=None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.code = code


def spawn(argv, stdin, stdout, stderr, extra_env=None):
    env = dict(os.environ)
    env["PATH"] = PATH + ":" + env.get("PATH", "")
    env.update(extra_env or {})
    return subprocess.Popen([sys.executable, SELF, *argv], stdin=stdin, stdout=stdout,
                            stderr=stderr, env=env, cwd="/", start_new_session=True,
                            close_fds=True)


def track(proc):
    with LOCK:
        PROCS.append(proc)


def register_task(task_id, proc):
    with LOCK:
        TASKS[task_id] = {"proc": proc, "code": None, "done": None}


def size_file(name):
    return os.path.join(RUN_DIR, f"winsz-{name}")


def write_size(name, rows, cols):
    os.makedirs(RUN_DIR, exist_ok=True)
    with open(size_file(name), "w") as f:
        f.write(f"{int(rows)} {int(cols)}")


def write_args(cid, data):
    os.makedirs(RUN_DIR, exist_ok=True)
    path = os.path.join(RUN_DIR, f"{cid}.args.json")
    with open(path, "w") as f:
        json.dump(data, f)
    return path


def placeholder(cid, data):
    state.save({
        "id": cid, "name": data.get("name"), "rootfs": data["rootfs"],
        "cmd": data["cmd"], "created": time.time(), "status": "starting",
        "monitor": os.getpid(), "pid": None, "ip": None,
        "ports": data.get("publish") or [], "image": data.get("image_key"),
        "hostname": cid, "exit_code": None, "error": None,
        "restart": data.get("restart") or "no", "restart_count": 0,
        "labels": data.get("labels") or {}, "aliases": data.get("aliases") or [],
    })


def find_container(ref):
    try:
        return state.find(ref)
    except SystemExit as exc:
        raise ApiError(404, str(exc.code))


def wait_started(cid, proc):
    deadline = time.time() + 30
    while time.time() < deadline:
        try:
            current = state.load(cid)
        except (OSError, ValueError):
            current = None
        if current and current.get("status") != "starting":
            if current.get("error"):
                raise ApiError(500, current["error"])
            return current
        if proc.poll() is not None:
            raise ApiError(500, "container failed to start (see the container log)")
        time.sleep(0.1)
    raise ApiError(504, "timed out waiting for the container to start")


def start_container(c):
    saved = c.get("args")
    if not saved:
        raise ApiError(400, f"container {c['id']} has no saved configuration")
    data = mydocker.args_defaults()
    data.update(saved)
    data.update(detach=True, tty=False, interactive=False)
    cid = c["id"]
    state.clear_exit(cid)
    c.update(status="starting", error=None, monitor=os.getpid())
    state.save(c)
    path = write_args(cid, data)
    os.makedirs(state.LOGS, exist_ok=True)
    logf = open(state.log_path(cid), "ab")
    proc = spawn(["_monitor", cid, path], subprocess.DEVNULL, logf, logf)
    logf.close()
    track(proc)
    return proc


def task_stream(h, argv, hijack=False, forward_stdin=False, tty=False, size=None, term=None):
    task_id = uuid.uuid4().hex[:12]
    headers = {"X-Task-Id": task_id}
    conn = h.hijack(headers) if hijack else h.open_stream(headers)
    fd = conn.fileno()
    env = {"MYDOCKER_DIRECT": "1"}
    if tty:
        env["MYDOCKER_SIZE_FILE"] = size_file(task_id)
        if size:
            write_size(task_id, size[0], size[1])
    if term:
        env["TERM"] = term
    proc = spawn(argv, fd if forward_stdin else subprocess.DEVNULL, fd, fd, env)
    register_task(task_id, proc)


def h_ping(h, q):
    h.send_json(200, {"status": "OK"})


def h_ps(h, q):
    rows = []
    for c in state.all_containers():
        status = mydocker.status_of(c)
        if q.get("all") != "1" and not status.startswith(("running", "starting", "restarting")):
            continue
        item = dict(c)
        item["status_text"] = status
        rows.append(item)
    h.send_json(200, rows)


def h_container_inspect(h, q, ref):
    c = dict(find_container(ref))
    c["status_text"] = mydocker.status_of(c)
    h.send_json(200, c)


def h_run(h, q):
    body = h.read_json()
    args = mydocker.make_run_args(body)
    kind, _, limit = (args.restart or "no").partition(":")
    if kind not in ("no", "always", "unless-stopped", "on-failure") or (limit and not limit.isdigit()):
        raise ApiError(400, f"invalid restart policy: {args.restart}")
    if args.rm and kind != "no":
        raise ApiError(400, "--rm cannot be combined with a restart policy")
    if not args.rootfs:
        raise ApiError(400, "no image given")
    try:
        mydocker.prepare_image(args, allow_pull=False)
    except LookupError:
        raise ApiError(404, f"no such image: {args.rootfs}", "image_missing")
    except SystemExit as exc:
        raise ApiError(400, str(exc.code))

    attached = not args.detach
    cid = uuid.uuid4().hex[:12]
    data = dict(vars(args))
    with NAME_LOCK:
        if args.name and any(c.get("name") == args.name for c in state.all_containers()):
            raise ApiError(409, f"name already in use: {args.name}")
        placeholder(cid, data)
    try:
        if attached:
            if body.get("size"):
                write_size(cid, *body["size"])
            path = write_args(cid, data)
            conn = h.hijack({"X-Container-Id": cid})
            fd = conn.fileno()
            env = {"MYDOCKER_WAIT": "1", "MYDOCKER_SIZE_FILE": size_file(cid)}
            if body.get("term"):
                env["TERM"] = body["term"]
            stdin = fd if (args.interactive or args.tty) else subprocess.DEVNULL
            proc = spawn(["_monitor", cid, path], stdin, fd, fd, env)
        else:
            data.update(detach=True, tty=False)
            path = write_args(cid, data)
            os.makedirs(state.LOGS, exist_ok=True)
            logf = open(state.log_path(cid), "ab")
            proc = spawn(["_monitor", cid, path], subprocess.DEVNULL, logf, logf)
            logf.close()
    except Exception:
        state.remove(cid)
        raise
    track(proc)
    if not attached:
        wait_started(cid, proc)
        h.send_json(200, {"id": cid})


def h_stop(h, q, ref):
    c = find_container(ref)
    if c["status"] not in ("running", "restarting") or not state.alive(c.get("monitor")):
        raise ApiError(409, "container is not running")
    mydocker.stop_container(c, int(q.get("t", 10)))
    h.send_json(200, {"id": c["id"]})


def h_start(h, q, ref):
    c = find_container(ref)
    if mydocker.status_of(c) in ("running", "restarting", "starting"):
        h.send_json(200, {"id": c["id"]})
        return
    proc = start_container(c)
    wait_started(c["id"], proc)
    h.send_json(200, {"id": c["id"]})


def h_restart(h, q, ref):
    c = find_container(ref)
    if c["status"] in ("running", "restarting") and state.alive(c.get("monitor")):
        mydocker.stop_container(c, int(q.get("t", 10)))
        c = find_container(ref)
    proc = start_container(c)
    wait_started(c["id"], proc)
    h.send_json(200, {"id": c["id"]})


def h_kill(h, q, ref):
    c = find_container(ref)
    if mydocker.status_of(c) != "running":
        raise ApiError(409, "container is not running")
    spec = q.get("signal", "KILL").upper()
    try:
        name = spec if spec.startswith("SIG") else "SIG" + spec
        number = int(spec) if spec.isdigit() else int(signal.Signals[name])
    except KeyError:
        raise ApiError(400, f"invalid signal: {spec}")
    os.kill(c["pid"], number)
    h.send_json(200, {"id": c["id"]})


def h_rm(h, q, ref):
    c = find_container(ref)
    if c["status"] in ("running", "restarting") and state.alive(c.get("monitor")):
        if q.get("force") != "1":
            raise ApiError(409, f"container {c['id']} is running: stop it first or use -f")
        mydocker.stop_container(c, 0)
    state.remove(c["id"])
    storage.cleanup(os.path.join(storage.BASE, c["id"]))
    h.send_json(200, {"id": c["id"]})


def h_wait(h, q, ref):
    first = True
    while True:
        code = state.read_exit(ref)
        if code is not None:
            break
        try:
            c = state.load(ref)
        except (OSError, ValueError):
            if first:
                raise ApiError(404, f"no such container: {ref}")
            code = 255
            break
        first = False
        alive = state.alive(c.get("monitor"))
        if c["status"] == "exited" and not alive:
            code = c.get("exit_code")
            break
        if c["status"] != "exited" and not alive:
            code = 255
            break
        time.sleep(0.1)
    if not os.path.exists(state.path(ref)):
        state.clear_exit(ref)
    h.send_json(200, {"StatusCode": 255 if code is None else code})


def h_resize(h, q, ref):
    c = find_container(ref)
    write_size(c["id"], q.get("h", 24), q.get("w", 80))
    try:
        os.kill(c["monitor"], signal.SIGWINCH)
    except (OSError, TypeError):
        pass
    h.send_json(200, {})


def h_exec(h, q, ref):
    body = h.read_json()
    c = find_container(ref)
    if mydocker.status_of(c) != "running":
        raise ApiError(409, "container is not running")
    cmd = body.get("cmd") or []
    if not cmd:
        raise ApiError(400, "no command given")
    tty = bool(body.get("tty"))
    argv = ["exec"] + (["-t"] if tty else []) + [c["id"], "--"] + cmd
    task_stream(h, argv, hijack=True, forward_stdin=tty or bool(body.get("interactive")),
                tty=tty, size=body.get("size"), term=body.get("term"))


def h_logs(h, q, ref):
    c = find_container(ref)
    path = state.log_path(c["id"])
    if not os.path.exists(path):
        raise ApiError(404, "no logs (only containers started with -d have logs)")
    follow = q.get("follow") == "1"
    h.open_stream({})
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if chunk:
                h.wfile.write(chunk)
                h.wfile.flush()
                continue
            if not follow:
                return
            try:
                current = state.load(c["id"])
            except (OSError, ValueError):
                return
            if current["status"] == "exited" and not state.alive(current.get("monitor")):
                rest = f.read()
                if rest:
                    h.wfile.write(rest)
                    h.wfile.flush()
                return
            time.sleep(0.3)


def h_task(h, q, task_id):
    with LOCK:
        task = TASKS.get(task_id)
        info = None if task is None else {"running": task["code"] is None,
                                          "exit_code": task["code"]}
    if info is None:
        raise ApiError(404, f"no such task: {task_id}")
    h.send_json(200, info)


def h_task_resize(h, q, task_id):
    with LOCK:
        task = TASKS.get(task_id)
    if task is None:
        raise ApiError(404, f"no such task: {task_id}")
    write_size(task_id, q.get("h", 24), q.get("w", 80))
    if task["code"] is None:
        try:
            os.kill(task["proc"].pid, signal.SIGWINCH)
        except OSError:
            pass
    h.send_json(200, {})


def h_images(h, q):
    h.send_json(200, images.all_images())


def h_image_inspect(h, q, ref):
    entry = images.lookup(ref)
    if entry is None:
        raise ApiError(404, f"no such image: {ref}")
    h.send_json(200, entry)


def h_pull(h, q):
    ref = q.get("fromImage")
    if not ref:
        raise ApiError(400, "fromImage is required")
    task_stream(h, ["pull", ref])


def h_rmi(h, q, ref):
    entry = images.lookup(ref)
    if entry is None:
        raise ApiError(404, f"no such image: {ref}")
    users = [c for c in state.all_containers() if c.get("image") == entry["key"]]
    if users:
        raise ApiError(409, f"image {ref} is used by container {users[0]['id']}")
    images.remove(entry)
    h.send_json(200, {"untagged": entry["key"]})


def h_build(h, q):
    body = h.read_json()
    context = body.get("context") or ""
    if not os.path.isdir(context):
        raise ApiError(400, f"build context not found on the daemon host: {context}")
    argv = ["build"]
    if body.get("tag"):
        argv += ["-t", body["tag"]]
    if body.get("file"):
        argv += ["-f", body["file"]]
    for item in body.get("build_arg") or []:
        argv += ["--build-arg", item]
    argv.append(context)
    task_stream(h, argv)


def h_networks(h, q):
    h.send_json(200, network.all_networks())


def h_network_create(h, q):
    body = h.read_json()
    try:
        net = network.create(body.get("name", ""), body.get("subnet"))
    except (RuntimeError, ValueError, OSError) as exc:
        raise ApiError(400, str(exc))
    h.send_json(200, net)


def h_network_rm(h, q, name):
    try:
        network.remove(name)
    except (RuntimeError, ValueError, OSError) as exc:
        raise ApiError(409, str(exc))
    h.send_json(200, {"name": name})


def h_volumes(h, q):
    h.send_json(200, volstore.list_all())


def h_volume_create(h, q):
    body = h.read_json()
    try:
        volstore.create(body.get("name", ""))
    except (RuntimeError, OSError) as exc:
        raise ApiError(400, str(exc))
    h.send_json(200, {"name": body["name"]})


def h_volume_rm(h, q, name):
    try:
        volstore.remove(name)
    except (RuntimeError, OSError) as exc:
        raise ApiError(409, str(exc))
    h.send_json(200, {"name": name})


ROUTES = [
    ("GET", r"/_ping", h_ping),
    ("GET", r"/containers/json", h_ps),
    ("POST", r"/containers/run", h_run),
    ("GET", r"/containers/([^/]+)/json", h_container_inspect),
    ("POST", r"/containers/([^/]+)/stop", h_stop),
    ("POST", r"/containers/([^/]+)/start", h_start),
    ("POST", r"/containers/([^/]+)/restart", h_restart),
    ("POST", r"/containers/([^/]+)/kill", h_kill),
    ("POST", r"/containers/([^/]+)/wait", h_wait),
    ("POST", r"/containers/([^/]+)/resize", h_resize),
    ("POST", r"/containers/([^/]+)/exec", h_exec),
    ("GET", r"/containers/([^/]+)/logs", h_logs),
    ("DELETE", r"/containers/([^/]+)", h_rm),
    ("GET", r"/tasks/([^/]+)", h_task),
    ("POST", r"/tasks/([^/]+)/resize", h_task_resize),
    ("GET", r"/images/json", h_images),
    ("GET", r"/images/([^/]+)/json", h_image_inspect),
    ("POST", r"/images/create", h_pull),
    ("DELETE", r"/images/([^/]+)", h_rmi),
    ("POST", r"/build", h_build),
    ("GET", r"/networks", h_networks),
    ("POST", r"/networks/create", h_network_create),
    ("DELETE", r"/networks/([^/]+)", h_network_rm),
    ("GET", r"/volumes", h_volumes),
    ("POST", r"/volumes/create", h_volume_create),
    ("DELETE", r"/volumes/([^/]+)", h_volume_rm),
]


class Handler(BaseHTTPRequestHandler):
    server_version = "mydockerd/1"
    protocol_version = "HTTP/1.0"
    started = False

    def log_message(self, *args):
        pass

    def read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        try:
            return json.loads(self.rfile.read(length))
        except ValueError:
            raise ApiError(400, "invalid JSON body")

    def send_json(self, status, obj):
        payload = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
        self.started = True

    def hijack(self, headers):
        lines = ["HTTP/1.1 101 UPGRADED", "Connection: Upgrade", "Upgrade: mydocker-stream"]
        lines += [f"{key}: {value}" for key, value in headers.items()]
        self.connection.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        self.started = True
        self.server.skip_shutdown.add(self.connection)
        return self.connection

    def open_stream(self, headers):
        lines = ["HTTP/1.0 200 OK", "Content-Type: application/octet-stream"]
        lines += [f"{key}: {value}" for key, value in headers.items()]
        self.connection.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        self.started = True
        if headers:
            self.server.skip_shutdown.add(self.connection)
        return self.connection

    def dispatch(self):
        parts = urllib.parse.urlsplit(self.path)
        query = {k: v[-1] for k, v in urllib.parse.parse_qs(parts.query).items()}
        log(f"{self.command} {parts.path}")
        try:
            for method, pattern, fn in ROUTES:
                if method != self.command:
                    continue
                match = re.fullmatch(pattern, parts.path)
                if match:
                    fn(self, query, *[urllib.parse.unquote(g) for g in match.groups()])
                    return
            raise ApiError(404, f"unknown endpoint: {self.command} {parts.path}")
        except ApiError as exc:
            self.fail(exc.status, exc.message, exc.code)
        except SystemExit as exc:
            self.fail(400, str(exc.code))
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:
            log(traceback.format_exc())
            self.fail(500, f"{type(exc).__name__}: {exc}")

    def fail(self, status, message, code=None):
        if self.started:
            log(f"error after response started: {message}")
            return
        try:
            self.send_json(status, {"message": message, "code": code})
        except OSError:
            pass

    do_GET = do_POST = do_DELETE = dispatch


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, *args, **kwargs):
        self.skip_shutdown = set()
        super().__init__(*args, **kwargs)

    def shutdown_request(self, request):
        if request in self.skip_shutdown:
            self.skip_shutdown.discard(request)
            self.close_request(request)
            return
        super().shutdown_request(request)


def release_ips(live_ids):
    if not os.path.isdir(network.IP_DIR):
        return
    for net_name in os.listdir(network.IP_DIR):
        directory = os.path.join(network.IP_DIR, net_name)
        if not os.path.isdir(directory):
            continue
        for ip in os.listdir(directory):
            path = os.path.join(directory, ip)
            try:
                with open(path) as f:
                    owner = f.read().strip()
            except OSError:
                continue
            if owner not in live_ids:
                try:
                    os.remove(path)
                except OSError:
                    pass


def cleanup_dead(c):
    cgroup = c.get("cgroup")
    if cgroup and os.path.isdir(cgroup):
        try:
            cgroups.write(f"{cgroup}/cgroup.kill", 1)
        except OSError:
            pass
        cgroups.destroy(cgroup)
    subprocess.run(["ip", "link", "del", f"vh{c['id'][:8]}"], capture_output=True)


def reconcile():
    boot = state.boot_id()
    live_ids = set()
    revive = []
    for c in state.all_containers():
        if c.get("status") not in ("running", "starting", "restarting"):
            continue
        if state.alive(c.get("monitor")) and c.get("boot", boot) == boot:
            live_ids.add(c["id"])
            continue
        log(f"container {c['id']}: monitor is gone, cleaning up")
        cleanup_dead(c)
        c.update(status="exited", exit_code=255, error="monitor process lost",
                 pid=None, ip=None, finished=time.time())
        state.save(c)
        policy = (c.get("restart") or "no").split(":")[0]
        if policy in ("always", "unless-stopped") and c.get("args") \
                and not os.path.exists(state.stop_marker(c["id"])):
            revive.append(c)
    release_ips(live_ids)
    for c in revive:
        log(f"container {c['id']}: restarting after daemon start")
        try:
            start_container(c)
        except ApiError as exc:
            log(f"container {c['id']}: {exc.message}")


def prune():
    cutoff = time.time() - 3600
    for directory in (state.EXIT, RUN_DIR):
        if not os.path.isdir(directory):
            continue
        for name in os.listdir(directory):
            path = os.path.join(directory, name)
            try:
                if os.path.getmtime(path) < cutoff:
                    os.remove(path)
            except OSError:
                pass


def reaper():
    last_prune = 0
    while True:
        time.sleep(0.4)
        try:
            with LOCK:
                now = time.time()
                for task in TASKS.values():
                    if task["code"] is None:
                        code = task["proc"].poll()
                        if code is not None:
                            task["code"] = code if code >= 0 else 128 - code
                            task["done"] = now
                PROCS[:] = [p for p in PROCS if p.poll() is None]
                for task_id in [t for t, v in TASKS.items() if v["done"] and now - v["done"] > 600]:
                    TASKS.pop(task_id)
            if now - last_prune > 600:
                last_prune = now
                prune()
        except Exception:
            log(traceback.format_exc())


def main():
    parser = argparse.ArgumentParser(prog="mydockerd")
    parser.add_argument("--group")
    opts = parser.parse_args()
    if os.geteuid() != 0:
        sys.exit("mydockerd must run as root")
    os.environ["PATH"] = PATH + ":" + os.environ.get("PATH", "")

    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        probe.connect(SOCKET)
    except OSError:
        pass
    else:
        sys.exit("mydockerd is already running")
    finally:
        probe.close()
    try:
        os.remove(SOCKET)
    except OSError:
        pass
    for directory in (os.path.dirname(SOCKET), RUN_DIR, state.BASE, state.LOGS):
        os.makedirs(directory, exist_ok=True)

    server = Server(SOCKET, Handler)
    os.chmod(SOCKET, 0o660)
    if opts.group:
        shutil.chown(SOCKET, group=opts.group)
    reconcile()
    threading.Thread(target=reaper, daemon=True).start()

    def stop(*_):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    log(f"mydockerd listening on {SOCKET}")
    try:
        server.serve_forever()
    finally:
        server.server_close()
        try:
            os.remove(SOCKET)
        except OSError:
            pass
        log("mydockerd stopped (running containers keep running)")


if __name__ == "__main__":
    main()
