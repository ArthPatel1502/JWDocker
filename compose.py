import argparse
import hashlib
import json
import os
import re
import shlex
import sys
import threading
import time

import remote
from remote import APIError, call, quote

FILES = ["mydocker-compose.yml", "mydocker-compose.yaml", "compose.yaml", "compose.yml",
         "docker-compose.yml", "docker-compose.yaml"]
SUPPORTED = {
    "image", "build", "command", "entrypoint", "environment", "env_file", "ports",
    "volumes", "depends_on", "restart", "networks", "working_dir", "user", "read_only",
    "cap_add", "cap_drop", "privileged", "mem_limit", "cpus", "pids_limit",
    "container_name", "labels", "tty", "stdin_open",
}
VAR = re.compile(r"\$(\$|\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-?])([^}]*))?\}|([A-Za-z_][A-Za-z0-9_]*))")


class ComposeError(Exception):
    pass


class Project:
    def __init__(self, name, base, path, networks, volumes):
        self.name = name
        self.base = base
        self.path = path
        self.networks = networks
        self.volumes = volumes
        self.services = {}

    def network_name(self, key):
        cfg = self.networks.get(key) or {}
        if cfg.get("external"):
            return str(cfg.get("name") or key)
        return str(cfg.get("name") or f"{self.name}_{key}")

    def network_external(self, key):
        return bool((self.networks.get(key) or {}).get("external"))

    def volume_name(self, key):
        cfg = self.volumes.get(key) or {}
        if cfg.get("external"):
            return str(cfg.get("name") or key)
        return str(cfg.get("name") or f"{self.name}_{key}")

    def volume_external(self, key):
        return bool((self.volumes.get(key) or {}).get("external"))


def say(text):
    print(text, flush=True)


def scalar(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def as_map(value):
    if value is None:
        return {}
    if isinstance(value, dict):
        return {str(k): v for k, v in value.items()}
    if isinstance(value, list):
        return {str(k): None for k in value}
    raise ComposeError("networks and volumes must be mappings")


def interpolate(value, env, warned):
    if isinstance(value, str):
        def replace(match):
            if match.group(1) == "$":
                return "$"
            name = match.group(2) or match.group(5)
            op, arg = match.group(3), match.group(4)
            current = env.get(name)
            if op in ("-", ":-"):
                if current is None or (op == ":-" and current == ""):
                    return arg
                return current
            if op in ("?", ":?"):
                if current is None or (op == ":?" and current == ""):
                    raise ComposeError(f"required variable {name} is missing: {arg}")
                return current
            if current is None:
                if name not in warned:
                    warned.add(name)
                    print(f"warning: variable {name} is not set, using an empty string",
                          file=sys.stderr)
                return ""
            return current
        return VAR.sub(replace, value)
    if isinstance(value, list):
        return [interpolate(v, env, warned) for v in value]
    if isinstance(value, dict):
        return {k: interpolate(v, env, warned) for k, v in value.items()}
    return value


def read_env_file(path, required):
    values = {}
    try:
        with open(path) as f:
            lines = f.read().splitlines()
    except OSError:
        if required:
            raise ComposeError(f"env file not found: {path}")
        return values
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if key.startswith("export "):
            key = key[7:].strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key] = value
    return values


def find_file(path):
    if path:
        if not os.path.isfile(path):
            raise ComposeError(f"compose file not found: {path}")
        return os.path.abspath(path)
    for name in FILES:
        if os.path.isfile(name):
            return os.path.abspath(name)
    raise ComposeError("no compose file found (looked for " + ", ".join(FILES) + ")")


def project_name(explicit, data, path):
    raw = explicit or os.environ.get("COMPOSE_PROJECT_NAME") or data.get("name") \
        or os.path.basename(os.path.dirname(path))
    name = re.sub(r"[^a-z0-9_-]", "", str(raw).lower())
    if not name or not name[0].isalnum():
        raise ComposeError(f"invalid project name: {raw}")
    return name


def env_pairs(value, host_env):
    pairs = []
    if isinstance(value, dict):
        for key, item in value.items():
            if item is None:
                if str(key) in host_env:
                    pairs.append(f"{key}={host_env[str(key)]}")
            else:
                pairs.append(f"{key}={scalar(item)}")
        return pairs
    for item in as_list(value):
        item = str(item)
        if "=" in item:
            pairs.append(item)
        elif item in host_env:
            pairs.append(f"{item}={host_env[item]}")
    return pairs


def split_command(value):
    if value is None:
        return None
    if isinstance(value, str):
        return shlex.split(value)
    return [str(v) for v in value]


def parse_labels(value):
    if isinstance(value, dict):
        return {str(k): scalar(v) for k, v in value.items()}
    labels = {}
    for item in as_list(value):
        key, _, val = str(item).partition("=")
        labels[key] = val
    return labels


def parse_ports(name, items):
    result = []
    for item in as_list(items):
        try:
            if isinstance(item, dict):
                host, container = item["published"], item["target"]
            elif isinstance(item, int):
                raise ComposeError(f"service '{name}': quote port mappings such as \"{item}:{item}\"")
            else:
                parts = str(item).split("/")[0].split(":")
                if len(parts) < 2:
                    raise ComposeError(f"service '{name}': ports need host:container, got '{item}'")
                host, container = parts[-2], parts[-1]
            result.append(f"{int(host)}:{int(container)}")
        except (KeyError, ValueError):
            raise ComposeError(f"service '{name}': unsupported port mapping '{item}'")
    return result


def parse_volumes(project, name, items):
    result = []
    for item in as_list(items):
        if isinstance(item, dict):
            source, target = item.get("source"), item.get("target")
            read_only = bool(item.get("read_only"))
        else:
            parts = str(item).split(":")
            if len(parts) < 2:
                print(f"warning: service '{name}': ignoring anonymous volume '{item}'",
                      file=sys.stderr)
                continue
            source, target = parts[0], parts[1]
            read_only = len(parts) > 2 and "ro" in parts[2].split(",")
        if not source or not target:
            print(f"warning: service '{name}': ignoring incomplete volume entry", file=sys.stderr)
            continue
        source = str(source)
        if source.startswith((".", "/", "~")):
            source = os.path.abspath(os.path.join(project.base, os.path.expanduser(source)))
        else:
            if source not in project.volumes:
                raise ComposeError(f"service '{name}' uses undefined volume '{source}'")
            source = project.volume_name(source)
        result.append(":".join([source, str(target)] + (["ro"] if read_only else [])))
    return result


def normalize_service(project, name, spec, host_env):
    if not isinstance(spec, dict):
        raise ComposeError(f"service '{name}' must be a mapping")
    for key in spec:
        if key not in SUPPORTED:
            print(f"warning: service '{name}': ignoring unsupported key '{key}'", file=sys.stderr)

    build = spec.get("build")
    if isinstance(build, str):
        build = {"context": build}
    if build is not None:
        if not isinstance(build, dict):
            raise ComposeError(f"service '{name}': invalid build section")
        context = os.path.abspath(os.path.join(project.base, str(build.get("context") or ".")))
        build_args = build.get("args") or {}
        if isinstance(build_args, list):
            build_args = dict(str(a).split("=", 1) for a in build_args if "=" in str(a))
        build = {
            "context": context,
            "file": os.path.join(context, str(build.get("dockerfile") or "Dockerfile")),
            "args": [f"{k}={scalar(v)}" for k, v in build_args.items()],
        }
    image = spec.get("image")
    if not image and build is None:
        raise ComposeError(f"service '{name}' needs an image or a build section")

    env_values = []
    for item in as_list(spec.get("env_file")):
        for key, val in read_env_file(os.path.join(project.base, str(item)), True).items():
            env_values.append(f"{key}={val}")
    env_values += env_pairs(spec.get("environment"), host_env)

    nets = spec.get("networks")
    if isinstance(nets, dict):
        nets = list(nets)
    nets = [str(n) for n in as_list(nets)] or ["default"]
    for key in nets:
        if key != "default" and key not in project.networks:
            raise ComposeError(f"service '{name}' uses undefined network '{key}'")
    if len(nets) > 1:
        print(f"warning: service '{name}': only one network is supported, using '{nets[0]}'",
              file=sys.stderr)

    deps = spec.get("depends_on")
    if isinstance(deps, dict):
        depends = {str(k): str((v or {}).get("condition", "service_started"))
                   for k, v in deps.items()}
    else:
        depends = {str(d): "service_started" for d in as_list(deps)}
    for dep, condition in depends.items():
        if condition == "service_healthy":
            print(f"warning: service '{name}': healthchecks are not supported, "
                  f"treating '{dep}' as started", file=sys.stderr)
            depends[dep] = "service_started"

    restart = spec.get("restart")
    if restart is False:
        restart = "no"
    elif restart is not None:
        restart = str(restart)

    memory = spec.get("mem_limit")
    if memory is not None:
        memory = re.sub(r"(?i)([kmg])b$", r"\1", str(memory).strip())

    return {
        "name": name,
        "image": str(image) if image else f"{project.name}-{name}",
        "build": build,
        "command": split_command(spec.get("command")) or [],
        "entrypoint": split_command(spec.get("entrypoint")),
        "env": env_values,
        "ports": parse_ports(name, spec.get("ports")),
        "volumes": parse_volumes(project, name, spec.get("volumes")),
        "network_key": nets[0],
        "network": project.network_name(nets[0]),
        "depends": depends,
        "restart": restart,
        "workdir": spec.get("working_dir"),
        "user": str(spec["user"]) if spec.get("user") is not None else None,
        "read_only": bool(spec.get("read_only")),
        "cap_add": [str(c) for c in as_list(spec.get("cap_add"))],
        "cap_drop": [str(c) for c in as_list(spec.get("cap_drop"))],
        "privileged": bool(spec.get("privileged")),
        "memory": memory,
        "cpus": str(spec["cpus"]) if spec.get("cpus") is not None else None,
        "pids": int(spec["pids_limit"]) if spec.get("pids_limit") is not None else None,
        "container_name": str(spec.get("container_name") or f"{project.name}-{name}-1"),
        "labels": parse_labels(spec.get("labels")),
    }


def load(file_arg, project_arg):
    try:
        import yaml
    except ImportError:
        raise ComposeError("PyYAML is required: sudo apt-get install -y python3-yaml")
    path = find_file(file_arg)
    base = os.path.dirname(path)
    env = read_env_file(os.path.join(base, ".env"), False)
    env.update(os.environ)
    try:
        with open(path) as f:
            data = yaml.safe_load(f)
    except yaml.YAMLError as exc:
        raise ComposeError(f"invalid YAML in {path}: {exc}")
    if not isinstance(data, dict) or not isinstance(data.get("services"), dict) \
            or not data["services"]:
        raise ComposeError("the compose file must define at least one service")
    data = interpolate(data, env, set())
    project = Project(project_name(project_arg, data, path), base, path,
                      as_map(data.get("networks")), as_map(data.get("volumes")))
    for service, spec in data["services"].items():
        project.services[str(service)] = normalize_service(project, str(service), spec, env)
    for svc in project.services.values():
        for dep in svc["depends"]:
            if dep not in project.services:
                raise ComposeError(f"service '{svc['name']}' depends on undefined service '{dep}'")
    return project


def select(project, names):
    if not names:
        return list(project.services)
    for name in names:
        if name not in project.services:
            raise ComposeError(f"no such service: {name}")
    return list(names)


def order(services, selected):
    wanted = set()

    def collect(name):
        if name in wanted:
            return
        wanted.add(name)
        for dep in services[name]["depends"]:
            collect(dep)

    for name in selected:
        collect(name)
    result = []
    marks = {}

    def visit(name, trail):
        if marks.get(name) == 2:
            return
        if marks.get(name) == 1:
            raise ComposeError("dependency cycle: " + " -> ".join(trail + [name]))
        marks[name] = 1
        for dep in services[name]["depends"]:
            visit(dep, trail + [name])
        marks[name] = 2
        result.append(name)

    for name in services:
        if name in wanted:
            visit(name, [])
    return result


def label(container, key):
    return (container.get("labels") or {}).get(key)


def project_containers(project, all_=True):
    rows = call("GET", "/containers/json" + ("?all=1" if all_ else ""))
    return [c for c in rows if label(c, "compose.project") == project.name]


def service_container(rows, service):
    for c in rows:
        if label(c, "compose.service") == service:
            return c
    return None


def image_id(ref):
    try:
        return call("GET", f"/images/{quote(ref)}/json")["id"]
    except APIError as exc:
        if exc.status == 404:
            return None
        raise


def build_service(svc):
    body = {"tag": svc["image"], "file": svc["build"]["file"],
            "build_arg": svc["build"]["args"], "context": svc["build"]["context"]}
    conn, response = remote.stream("POST", "/build", body)
    task = response.getheader("X-Task-Id")
    remote.pump(response)
    conn.close()
    if remote.wait_task(task) != 0:
        raise ComposeError(f"build of service '{svc['name']}' failed")


def ensure_image(svc, force_build):
    ref = svc["image"]
    if svc["build"]:
        if image_id(ref) is None or force_build:
            say(f" Building {svc['name']}")
            build_service(svc)
        return image_id(ref)
    current = image_id(ref)
    if current is None:
        say(f" Pulling {ref}")
        remote.pull_image(ref)
        current = image_id(ref)
    return current


def ensure_network(project, key):
    name = project.network_name(key)
    if name in {n["name"] for n in call("GET", "/networks")}:
        return
    if project.network_external(key):
        raise ComposeError(f"external network '{name}' not found")
    subnet = None
    try:
        subnet = ((project.networks.get(key) or {}).get("ipam") or {})["config"][0]["subnet"]
    except (KeyError, IndexError, TypeError):
        pass
    call("POST", "/networks/create", {"name": name, "subnet": subnet})
    say(f" Network {name}  Created")


def run_body(project, svc):
    labels = dict(svc["labels"])
    labels.update({"compose.project": project.name, "compose.service": svc["name"],
                   "compose.container-number": "1"})
    return {
        "name": svc["container_name"], "detach": True, "rm": False,
        "publish": svc["ports"], "volume": svc["volumes"], "env": svc["env"],
        "memory": svc["memory"], "cpus": svc["cpus"], "pids": svc["pids"],
        "user": svc["user"], "read_only": svc["read_only"], "cap_add": svc["cap_add"],
        "cap_drop": svc["cap_drop"], "privileged": svc["privileged"],
        "network": svc["network"], "restart": svc["restart"], "rootfs": svc["image"],
        "cmd": svc["command"], "entrypoint": svc["entrypoint"],
        "workdir_override": svc["workdir"], "labels": labels, "aliases": [svc["name"]],
        "interactive": False, "tty": False, "term": None,
    }


def stop_container(c):
    if not c["status_text"].startswith(("running", "restarting")):
        return
    try:
        call("POST", f"/containers/{c['id']}/stop?t=10")
    except APIError as exc:
        if exc.status != 409:
            raise
    say(f" Container {c['name']}  Stopped")


def remove_container(c):
    try:
        if c["status_text"].startswith(("running", "restarting", "starting")):
            call("POST", f"/containers/{c['id']}/stop?t=10")
    except APIError:
        pass
    call("DELETE", f"/containers/{c['id']}?force=1")


def wait_for(project, dep, condition, timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        c = service_container(project_containers(project), dep)
        if c:
            status = c["status_text"]
            if condition == "service_completed_successfully":
                if status.startswith("exited"):
                    if c.get("exit_code") == 0:
                        return
                    raise ComposeError(f"service '{dep}' exited with code {c.get('exit_code')}")
            elif status.startswith(("running", "exited")):
                return
            elif status == "dead":
                raise ComposeError(f"dependency '{dep}' is not running")
        time.sleep(0.3)
    raise ComposeError(f"timed out waiting for dependency '{dep}'")


def up_service(project, svc, rows, current_image, force):
    body = run_body(project, svc)
    digest = hashlib.sha256((json.dumps(body, sort_keys=True)
                             + str(current_image)).encode()).hexdigest()[:16]
    body["labels"]["compose.hash"] = digest
    name = svc["container_name"]
    existing = service_container(rows, svc["name"])
    if existing:
        if label(existing, "compose.hash") == digest and not force:
            if existing["status_text"].startswith(("running", "restarting")):
                say(f" Container {name}  Running (up to date)")
            else:
                call("POST", f"/containers/{existing['id']}/start")
                say(f" Container {name}  Started")
            return
        say(f" Container {name}  Recreating")
        remove_container(existing)
    call("POST", "/containers/run", body)
    say(f" Container {name}  Started")


def follow_logs(containers, follow):
    if not containers:
        return
    width = max(len(c["name"]) for c in containers)
    lock = threading.Lock()

    def emit(prefix, line):
        with lock:
            sys.stdout.write(f"{prefix}  | {line}\n")
            sys.stdout.flush()

    def worker(c):
        prefix = c["name"].ljust(width)
        path = f"/containers/{c['id']}/logs" + ("?follow=1" if follow else "")
        try:
            conn, response = remote.stream("GET", path)
        except (APIError, remote.DaemonDown, OSError):
            return
        buffer = b""
        try:
            while True:
                chunk = response.read1(65536)
                if not chunk:
                    break
                buffer += chunk
                *lines, buffer = buffer.split(b"\n")
                for line in lines:
                    emit(prefix, line.decode(errors="replace"))
            if buffer:
                emit(prefix, buffer.decode(errors="replace"))
        except OSError:
            pass
        finally:
            conn.close()

    threads = [threading.Thread(target=worker, args=(c,), daemon=True) for c in containers]
    for thread in threads:
        thread.start()
    while any(t.is_alive() for t in threads):
        time.sleep(0.2)


def cmd_up(args):
    project = load(args.file, args.project_name)
    names = order(project.services, select(project, args.services))
    keys = []
    for name in names:
        key = project.services[name]["network_key"]
        if key not in keys:
            keys.append(key)
    for key in keys:
        ensure_network(project, key)
    images = {}
    for name in names:
        images[name] = ensure_image(project.services[name], args.build)
    for name in names:
        svc = project.services[name]
        for dep, condition in svc["depends"].items():
            wait_for(project, dep, condition)
        up_service(project, svc, project_containers(project), images[name], args.force_recreate)
    if args.detach:
        return
    wanted = set(names)
    rows = [c for c in project_containers(project) if label(c, "compose.service") in wanted]
    try:
        follow_logs(rows, True)
    except KeyboardInterrupt:
        say("\nStopping...")
        for name in reversed(names):
            c = service_container(project_containers(project), name)
            if c:
                stop_container(c)
        sys.exit(130)


def cmd_down(args):
    project = load(args.file, args.project_name)
    rows = project_containers(project)
    done = set()
    for name in reversed(order(project.services, list(project.services))):
        c = service_container(rows, name)
        if c:
            remove_container(c)
            done.add(c["id"])
            say(f" Container {c['name']}  Removed")
    for c in rows:
        if c["id"] not in done:
            remove_container(c)
            say(f" Container {c['name']}  Removed")
    existing = {n["name"] for n in call("GET", "/networks")}
    for key in ["default"] + [k for k in project.networks if k != "default"]:
        if project.network_external(key):
            continue
        net = project.network_name(key)
        if net in existing:
            try:
                call("DELETE", f"/networks/{quote(net)}")
                say(f" Network {net}  Removed")
            except APIError as exc:
                say(f" Network {net}  {exc}")
    if args.volumes:
        existing = {v["name"] for v in call("GET", "/volumes")}
        for key in project.volumes:
            if project.volume_external(key):
                continue
            vol = project.volume_name(key)
            if vol in existing:
                try:
                    call("DELETE", f"/volumes/{quote(vol)}")
                    say(f" Volume {vol}  Removed")
                except APIError as exc:
                    say(f" Volume {vol}  {exc}")


def cmd_ps(args):
    project = load(args.file, args.project_name)
    rows = project_containers(project, all_=args.all)
    table = [("NAME", "SERVICE", "STATUS", "PORTS", "IP")]
    for c in rows:
        table.append((c["name"], label(c, "compose.service") or "-", c["status_text"],
                      ",".join(c.get("ports") or []) or "-", c.get("ip") or "-"))
    remote.print_table(table)


def cmd_logs(args):
    project = load(args.file, args.project_name)
    wanted = set(select(project, args.services))
    rows = [c for c in project_containers(project) if label(c, "compose.service") in wanted]
    follow_logs(rows, args.follow)


def cmd_stop(args):
    project = load(args.file, args.project_name)
    names = order(project.services, select(project, args.services))
    for name in reversed(names):
        c = service_container(project_containers(project), name)
        if c:
            stop_container(c)


def cmd_start(args):
    project = load(args.file, args.project_name)
    for name in order(project.services, select(project, args.services)):
        c = service_container(project_containers(project), name)
        if c is None:
            raise ComposeError(f"service '{name}' has no container, run 'compose up' first")
        if not c["status_text"].startswith(("running", "restarting")):
            call("POST", f"/containers/{c['id']}/start")
            say(f" Container {c['name']}  Started")


def cmd_restart(args):
    cmd_stop(args)
    cmd_start(args)


def cmd_build(args):
    project = load(args.file, args.project_name)
    for name in select(project, args.services):
        svc = project.services[name]
        if svc["build"]:
            say(f" Building {name}")
            build_service(svc)


def cmd_exec(args):
    project = load(args.file, args.project_name)
    if args.service not in project.services:
        raise ComposeError(f"no such service: {args.service}")
    c = service_container(project_containers(project, all_=False), args.service)
    if c is None or not c["status_text"].startswith("running"):
        raise ComposeError(f"service '{args.service}' is not running")
    remote.exec_(argparse.Namespace(container=c["id"], cmd=args.cmd, tty=args.tty,
                                    interactive=args.interactive))


def cmd_config(args):
    project = load(args.file, args.project_name)
    print(json.dumps({"name": project.name, "services": project.services,
                      "networks": project.networks, "volumes": project.volumes}, indent=2))


def add_parser(sub):
    c = sub.add_parser("compose")
    c.add_argument("-f", "--file")
    c.add_argument("-p", "--project-name")
    actions = c.add_subparsers(dest="action", required=True)

    up = actions.add_parser("up")
    up.add_argument("-d", "--detach", action="store_true")
    up.add_argument("--build", action="store_true")
    up.add_argument("--force-recreate", action="store_true")
    up.add_argument("services", nargs="*")

    down = actions.add_parser("down")
    down.add_argument("-v", "--volumes", action="store_true")

    ps = actions.add_parser("ps")
    ps.add_argument("-a", "--all", action="store_true")

    logs = actions.add_parser("logs")
    logs.add_argument("-f", "--follow", action="store_true")
    logs.add_argument("services", nargs="*")

    for name in ("start", "stop", "restart", "build"):
        p = actions.add_parser(name)
        p.add_argument("services", nargs="*")

    ex = actions.add_parser("exec")
    ex.add_argument("-t", "--tty", action="store_true")
    ex.add_argument("-i", "--interactive", action="store_true")
    ex.add_argument("service")
    ex.add_argument("cmd", nargs="+")

    actions.add_parser("config")


def dispatch(args):
    handlers = {
        "up": cmd_up, "down": cmd_down, "ps": cmd_ps, "logs": cmd_logs,
        "start": cmd_start, "stop": cmd_stop, "restart": cmd_restart,
        "build": cmd_build, "exec": cmd_exec, "config": cmd_config,
    }
    try:
        handlers[args.action](args)
    except ComposeError as exc:
        sys.exit(f"error: {exc}")
    except remote.DaemonDown as exc:
        sys.exit(str(exc))
    except APIError as exc:
        sys.exit(f"error: {exc}")
    except BrokenPipeError:
        sys.exit(0)
    except KeyboardInterrupt:
        sys.exit(130)
