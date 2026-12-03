import http.client
import json
import os
import select
import shlex
import signal
import socket
import sys
import termios
import time
import tty
import urllib.parse

SOCKET = os.environ.get("MYDOCKER_HOST", "/run/mydocker.sock")


class DaemonDown(Exception):
    pass


class APIError(Exception):
    def __init__(self, status, message, code=None):
        super().__init__(message)
        self.status = status
        self.code = code


def connect():
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.connect(SOCKET)
    except OSError as exc:
        sock.close()
        raise DaemonDown(
            f"cannot connect to mydockerd at {SOCKET} ({exc.strerror}); "
            "start it with: sudo python3 mydockerd.py") from None
    return sock


class UnixConnection(http.client.HTTPConnection):
    def __init__(self):
        super().__init__("localhost")

    def connect(self):
        self.sock = connect()


def quote(value):
    return urllib.parse.quote(value, safe="")


def error_from(status, raw):
    try:
        data = json.loads(raw)
        return APIError(status, data.get("message", raw.decode()), data.get("code"))
    except (ValueError, AttributeError):
        return APIError(status, raw.decode(errors="replace") or f"HTTP {status}")


def request(method, path, body=None):
    conn = UnixConnection()
    payload = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    conn.request(method, path, body=payload, headers=headers)
    return conn, conn.getresponse()


def call(method, path, body=None):
    conn, response = request(method, path, body)
    try:
        raw = response.read()
    finally:
        conn.close()
    if response.status >= 400:
        raise error_from(response.status, raw)
    return json.loads(raw) if raw else None


def best_effort(method, path):
    try:
        call(method, path)
    except (APIError, DaemonDown, OSError):
        pass


def stream(method, path, body=None):
    conn, response = request(method, path, body)
    if response.status >= 400:
        raw = response.read()
        conn.close()
        raise error_from(response.status, raw)
    return conn, response


def write_all(fd, data):
    while data:
        written = os.write(fd, data)
        data = data[written:]


def pump(response):
    while True:
        chunk = response.read1(65536)
        if not chunk:
            return
        write_all(1, chunk)


def hijack(path, body):
    sock = connect()
    payload = json.dumps(body).encode()
    head = (f"POST {path} HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\n"
            f"Upgrade: mydocker-stream\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\n\r\n").encode()
    sock.sendall(head + payload)
    buffer = b""
    while b"\r\n\r\n" not in buffer:
        chunk = sock.recv(4096)
        if not chunk:
            sock.close()
            raise APIError(502, "connection closed by the daemon")
        buffer += chunk
    header, _, rest = buffer.partition(b"\r\n\r\n")
    lines = header.decode("latin-1").split("\r\n")
    status = int(lines[0].split()[1])
    headers = {}
    for line in lines[1:]:
        key, _, value = line.partition(":")
        headers[key.strip().lower()] = value.strip()
    if status != 101:
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            rest += chunk
        sock.close()
        raise error_from(status, rest)
    return sock, headers, rest


def term_size():
    try:
        size = os.get_terminal_size(0)
        return size.lines, size.columns
    except OSError:
        return 24, 80


def size_query():
    rows, cols = term_size()
    return urllib.parse.urlencode({"h": rows, "w": cols})


def attach(sock, leftover, tty_mode, forward_stdin, on_resize=None):
    raw_mode = tty_mode and os.isatty(0)
    saved = previous = None
    resized = []
    if raw_mode:
        saved = termios.tcgetattr(0)
        tty.setraw(0)
        previous = signal.signal(signal.SIGWINCH, lambda *_: resized.append(1))
    stdin_open = forward_stdin
    try:
        if leftover:
            write_all(1, leftover)
        while True:
            watch = [sock] + ([0] if stdin_open else [])
            ready, _, _ = select.select(watch, [], [], 0.2)
            if resized:
                del resized[:]
                if on_resize:
                    on_resize()
            if sock in ready:
                try:
                    data = sock.recv(65536)
                except OSError:
                    data = b""
                if not data:
                    break
                write_all(1, data)
            if stdin_open and 0 in ready:
                data = os.read(0, 4096)
                if data:
                    try:
                        sock.sendall(data)
                    except OSError:
                        stdin_open = False
                else:
                    stdin_open = False
                    try:
                        sock.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
    finally:
        if raw_mode:
            termios.tcsetattr(0, termios.TCSADRAIN, saved)
            signal.signal(signal.SIGWINCH, previous)
        sock.close()


def wait_task(task):
    while True:
        info = call("GET", f"/tasks/{task}")
        if not info["running"]:
            code = info["exit_code"]
            return 1 if code is None else code
        time.sleep(0.1)


def ago(timestamp):
    seconds = int(time.time() - timestamp)
    if seconds < 60:
        return f"{seconds}s ago"
    if seconds < 3600:
        return f"{seconds // 60}m ago"
    if seconds < 86400:
        return f"{seconds // 3600}h ago"
    return f"{seconds // 86400}d ago"


def print_table(table):
    widths = [max(len(str(row[i])) for row in table) for i in range(len(table[0]))]
    for row in table:
        print("  ".join(str(v).ljust(w) for v, w in zip(row, widths)).rstrip())


def abs_rootfs(rootfs):
    parts = rootfs.split(":")
    if os.path.isdir(parts[0]):
        return ":".join(os.path.abspath(p) for p in parts)
    return rootfs


def abs_volume(spec):
    parts = spec.split(":")
    if parts[0].startswith((".", "~", "/")):
        parts[0] = os.path.abspath(os.path.expanduser(parts[0]))
    return ":".join(parts)


def pull_image(ref):
    conn, response = stream("POST", "/images/create?fromImage=" + quote(ref))
    task = response.getheader("X-Task-Id")
    pump(response)
    conn.close()
    code = wait_task(task)
    if code != 0:
        sys.exit(code)


def run_attached(args, body):
    sock, headers, rest = hijack("/containers/run", body)
    cid = headers.get("x-container-id")
    if not args.tty:
        def forward(signum, _frame):
            name = signal.Signals(signum).name
            best_effort("POST", f"/containers/{cid}/kill?signal={name}")
        signal.signal(signal.SIGINT, forward)
        signal.signal(signal.SIGTERM, forward)
    resize = None
    if args.tty:
        def resize():
            best_effort("POST", f"/containers/{cid}/resize?{size_query()}")
    attach(sock, rest, args.tty, args.tty or args.interactive, resize)
    result = call("POST", f"/containers/{cid}/wait")
    sys.exit(result["StatusCode"])


def run(args):
    body = {
        "name": args.name, "detach": args.detach, "rm": args.rm,
        "publish": args.publish, "volume": [abs_volume(v) for v in args.volume],
        "env": args.env, "memory": args.memory, "cpus": args.cpus, "pids": args.pids,
        "user": args.user, "read_only": args.read_only, "cap_add": args.cap_add,
        "cap_drop": args.cap_drop, "privileged": args.privileged,
        "network": args.network, "interactive": args.interactive, "tty": args.tty,
        "restart": args.restart, "rootfs": abs_rootfs(args.rootfs), "cmd": args.cmd,
        "entrypoint": shlex.split(args.entrypoint) if args.entrypoint else None,
        "workdir_override": args.workdir_override,
        "labels": dict(i.split("=", 1) if "=" in i else (i, "") for i in args.labels),
        "aliases": args.aliases,
        "term": os.environ.get("TERM"),
    }
    if args.tty and os.isatty(0):
        body["size"] = list(term_size())
    for attempt in (1, 2):
        try:
            if args.detach:
                result = call("POST", "/containers/run", body)
                print(result["id"])
                return
            run_attached(args, body)
        except APIError as exc:
            if exc.code == "image_missing" and attempt == 1:
                print(f"Unable to find image '{args.rootfs}' locally", file=sys.stderr)
                pull_image(args.rootfs)
                continue
            raise


def exec_(args):
    body = {"cmd": args.cmd, "tty": args.tty, "interactive": args.interactive,
            "term": os.environ.get("TERM")}
    if args.tty and os.isatty(0):
        body["size"] = list(term_size())
    sock, headers, rest = hijack(f"/containers/{quote(args.container)}/exec", body)
    task = headers.get("x-task-id")
    resize = None
    if args.tty:
        def resize():
            best_effort("POST", f"/tasks/{task}/resize?{size_query()}")
    attach(sock, rest, args.tty, args.tty or args.interactive, resize)
    sys.exit(wait_task(task))


def ps(args):
    rows = call("GET", "/containers/json" + ("?all=1" if args.all else ""))
    table = [("CONTAINER ID", "NAME", "COMMAND", "CREATED", "STATUS", "IP", "PORTS")]
    for c in rows:
        table.append((c["id"], c.get("name") or "-", " ".join(c["cmd"])[:28],
                      ago(c["created"]), c["status_text"], c.get("ip") or "-",
                      ",".join(c.get("ports") or []) or "-"))
    print_table(table)


def stop(args):
    result = call("POST", f"/containers/{quote(args.container)}/stop?t={args.time}")
    print(result["id"])


def rm(args):
    for ref in args.containers:
        result = call("DELETE", f"/containers/{quote(ref)}" + ("?force=1" if args.force else ""))
        print(result["id"])


def start(args):
    for ref in args.containers:
        print(call("POST", f"/containers/{quote(ref)}/start")["id"])


def restart(args):
    for ref in args.containers:
        print(call("POST", f"/containers/{quote(ref)}/restart?t={args.time}")["id"])


def kill(args):
    result = call("POST", f"/containers/{quote(args.container)}/kill?signal={quote(args.signal)}")
    print(result["id"])


def logs(args):
    conn, response = stream("GET", f"/containers/{quote(args.container)}/logs"
                            + ("?follow=1" if args.follow else ""))
    pump(response)
    conn.close()


def inspect_(args):
    for ref in args.targets:
        try:
            data = call("GET", f"/containers/{quote(ref)}/json")
        except APIError:
            data = call("GET", f"/images/{quote(ref)}/json")
        print(json.dumps(data, indent=2))


def pull(args):
    pull_image(args.image)


def images_(args):
    table = [("REPOSITORY", "TAG", "IMAGE ID", "PULLED", "SIZE")]
    for e in call("GET", "/images/json"):
        repo, _, tag = e["key"].rpartition(":")
        table.append((repo.removeprefix("library/"), tag, e["id"], ago(e["pulled"]),
                      f"{e['size'] / 1e6:.1f}MB"))
    print_table(table)


def rmi(args):
    for ref in args.images:
        print("Untagged:", call("DELETE", f"/images/{quote(ref)}")["untagged"])


def build(args):
    body = {"tag": args.tag, "file": os.path.abspath(args.file) if args.file else None,
            "build_arg": args.build_arg, "context": os.path.abspath(args.context)}
    conn, response = stream("POST", "/build", body)
    task = response.getheader("X-Task-Id")
    pump(response)
    conn.close()
    sys.exit(wait_task(task))


def network_(args):
    if args.action == "create":
        net = call("POST", "/networks/create", {"name": args.name, "subnet": args.subnet})
        print(f"{net['name']}  {net['subnet']}  gateway {net['gateway']}")
    elif args.action == "ls":
        table = [("NAME", "SUBNET", "GATEWAY", "BRIDGE")]
        for n in call("GET", "/networks"):
            table.append((n["name"], n["subnet"], n["gateway"], n["bridge"]))
        print_table(table)
    else:
        for name in args.names:
            print(call("DELETE", f"/networks/{quote(name)}")["name"])


def volume_(args):
    if args.action == "create":
        print(call("POST", "/volumes/create", {"name": args.name})["name"])
    elif args.action == "ls":
        table = [("NAME", "CREATED", "SIZE")]
        for v in call("GET", "/volumes"):
            table.append((v["name"], ago(v["created"]), f"{v['size'] / 1e3:.1f}KB"))
        print_table(table)
    else:
        for name in args.names:
            print(call("DELETE", f"/volumes/{quote(name)}")["name"])


def dispatch(args):
    handlers = {
        "run": run, "ps": ps, "exec": exec_, "stop": stop, "rm": rm, "logs": logs,
        "pull": pull, "images": images_, "rmi": rmi, "build": build,
        "network": network_, "volume": volume_, "start": start, "restart": restart,
        "kill": kill, "inspect": inspect_,
    }
    try:
        handlers[args.command](args)
    except DaemonDown as exc:
        sys.exit(str(exc))
    except APIError as exc:
        sys.exit(f"error: {exc}")
    except BrokenPipeError:
        sys.exit(0)
    except KeyboardInterrupt:
        sys.exit(130)
