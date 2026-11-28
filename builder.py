import argparse
import copy
import glob
import hashlib
import json
import os
import re
import shlex
import shutil
import time
import uuid

import images

IGNORED = {"HEALTHCHECK", "VOLUME", "STOPSIGNAL", "SHELL", "ONBUILD", "MAINTAINER"}


class BuildError(RuntimeError):
    pass


def parse(text):
    logical = []
    buffer = ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if stripped.startswith("#"):
            continue
        if not buffer and not stripped:
            continue
        if stripped.endswith("\\"):
            buffer += stripped[:-1].rstrip() + " "
            continue
        buffer += stripped
        logical.append(buffer.strip())
        buffer = ""
    if buffer.strip():
        logical.append(buffer.strip())
    steps = []
    for line in logical:
        word, _, rest = line.partition(" ")
        steps.append((word.upper(), rest.strip(), line))
    return steps


def parse_command(rest):
    rest = rest.strip()
    if rest.startswith("["):
        try:
            value = json.loads(rest)
            if isinstance(value, list) and all(isinstance(v, str) for v in value):
                return value
        except ValueError:
            pass
    return ["/bin/sh", "-c", rest]


def parse_list(rest):
    rest = rest.strip()
    if rest.startswith("["):
        try:
            value = json.loads(rest)
            if isinstance(value, list) and all(isinstance(v, str) for v in value):
                return value
        except ValueError:
            pass
    return shlex.split(rest)


def parse_env(rest):
    tokens = shlex.split(rest)
    if tokens and "=" in tokens[0]:
        pairs = []
        for token in tokens:
            if "=" not in token:
                raise BuildError(f"bad ENV pair: {token}")
            key, value = token.split("=", 1)
            pairs.append((key, value))
        return pairs
    key, _, value = rest.partition(" ")
    if not key:
        raise BuildError("ENV needs a name")
    return [(key, value.strip())]


def env_dict(items):
    result = {}
    for item in items or []:
        key, _, value = item.partition("=")
        result[key] = value
    return result


def dir_size(path):
    total = 0
    for current, _, files in os.walk(path):
        for name in files:
            try:
                total += os.lstat(os.path.join(current, name)).st_size
            except OSError:
                pass
    return total


def digest_path(hasher, root, path):
    stat_result = os.lstat(path)
    hasher.update(f"{os.path.relpath(path, root)}:{stat_result.st_mode}".encode())
    if os.path.islink(path):
        hasher.update(os.readlink(path).encode())
    elif os.path.isfile(path):
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                hasher.update(chunk)


def hash_context(context, matches):
    hasher = hashlib.sha256()
    for match in matches:
        digest_path(hasher, context, match)
        if os.path.isdir(match) and not os.path.islink(match):
            for current, dirs, files in os.walk(match):
                dirs.sort()
                for name in sorted(dirs + files):
                    digest_path(hasher, context, os.path.join(current, name))
    return hasher.hexdigest()


def copy_into(layer_dir, workdir, matches, dest):
    target = dest if dest.startswith("/") else os.path.join(workdir, dest)
    as_dir = dest.endswith("/") or len(matches) > 1
    inside = layer_dir + os.path.normpath(target)
    for match in matches:
        if os.path.isdir(match) and not os.path.islink(match):
            os.makedirs(inside, exist_ok=True)
            shutil.copytree(match, inside, symlinks=True, dirs_exist_ok=True)
        elif as_dir:
            os.makedirs(inside, exist_ok=True)
            shutil.copy2(match, os.path.join(inside, os.path.basename(match)),
                         follow_symlinks=False)
        else:
            os.makedirs(os.path.dirname(inside), exist_ok=True)
            shutil.copy2(match, inside, follow_symlinks=False)


class Builder:
    def __init__(self, context, build_args, runner, puller):
        self.context = os.path.abspath(context)
        self.build_args = build_args
        self.runner = runner
        self.puller = puller
        self.layers = []
        self.config = {}
        self.arg_values = {}
        self.chain = ""
        self.size = 0
        self.started = False
        self.cmd_set = False

    def env(self):
        return env_dict(self.config.get("Env"))

    def workdir(self):
        return self.config.get("WorkingDir") or "/"

    def expand(self, text):
        values = dict(self.arg_values)
        values.update(self.env())
        return re.sub(r"\$\{(\w+)\}|\$(\w+)",
                      lambda m: values.get(m.group(1) or m.group(2), ""), text)

    def advance(self, line, extra=""):
        self.chain = hashlib.sha256(f"{self.chain}\n{line}\n{extra}".encode()).hexdigest()
        return self.chain

    def cached(self, key):
        path = os.path.join(images.LAYERS, key)
        if not os.path.isdir(path):
            return False
        print("---> Using cache")
        self.layers.append(key)
        self.size += dir_size(path)
        return True

    def commit(self, key, staged):
        final = os.path.join(images.LAYERS, key)
        os.rename(staged, final)
        self.layers.append(key)
        self.size += dir_size(final)
        print(f"---> {key[:12]}")

    def step(self, word, rest, line):
        if word in IGNORED:
            print(f"---> ignoring {word} (not supported)")
            return
        handler = getattr(self, f"do_{word}", None)
        if handler is None:
            raise BuildError(f"unknown instruction: {word}")
        handler(rest, line)

    def do_FROM(self, rest, line):
        if self.started:
            raise BuildError("multi-stage builds are not supported")
        self.started = True
        parts = shlex.split(rest)
        if not parts:
            raise BuildError("FROM needs an image")
        name = self.expand(parts[0])
        if name == "scratch":
            self.layers, self.config = [], {}
            self.chain = hashlib.sha256(b"scratch").hexdigest()
            return
        entry = images.lookup(name) or self.puller(name)
        self.layers = list(entry["layers"])
        self.config = copy.deepcopy(entry["config"])
        self.size = entry["size"]
        self.chain = hashlib.sha256(entry["id"].encode()).hexdigest()

    def do_ARG(self, rest, line):
        name, _, default = rest.partition("=")
        name = name.strip()
        tokens = shlex.split(default)
        self.arg_values[name] = self.build_args.get(name, tokens[0] if tokens else "")
        self.advance(line)

    def do_ENV(self, rest, line):
        env = self.env()
        for key, value in parse_env(rest):
            env[key] = self.expand(value)
        self.config["Env"] = [f"{k}={v}" for k, v in env.items()]
        self.advance(line)

    def do_WORKDIR(self, rest, line):
        path = self.expand(rest.strip())
        if not path.startswith("/"):
            path = os.path.join(self.workdir(), path)
        self.config["WorkingDir"] = os.path.normpath(path)
        self.advance(line)

    def do_CMD(self, rest, line):
        self.config["Cmd"] = parse_command(rest)
        self.cmd_set = True
        self.advance(line)

    def do_ENTRYPOINT(self, rest, line):
        self.config["Entrypoint"] = parse_command(rest)
        if not self.cmd_set:
            self.config["Cmd"] = None
        self.advance(line)

    def do_EXPOSE(self, rest, line):
        ports = self.config.setdefault("ExposedPorts", {})
        for token in shlex.split(self.expand(rest)):
            ports[token if "/" in token else f"{token}/tcp"] = {}
        self.advance(line)

    def do_USER(self, rest, line):
        self.config["User"] = self.expand(rest.strip())
        self.advance(line)

    def do_LABEL(self, rest, line):
        labels = self.config.setdefault("Labels", {})
        for token in shlex.split(rest):
            if "=" in token:
                key, value = token.split("=", 1)
                labels[key] = self.expand(value)
        self.advance(line)

    def do_RUN(self, rest, line):
        if not self.layers:
            raise BuildError("RUN needs a base image with a shell")
        command = parse_command(rest)
        key = self.advance(line, json.dumps(self.arg_values, sort_keys=True))
        if self.cached(key):
            return
        os.makedirs(images.LAYERS, exist_ok=True)
        capture = os.path.join(images.LAYERS, key + ".part")
        shutil.rmtree(capture, ignore_errors=True)
        env = list(self.config.get("Env") or [])
        env += [f"{k}={v}" for k, v in self.arg_values.items()]
        namespace = argparse.Namespace(
            name=None, rootfs="build", cmd=command, publish=[], volume=[], env=[],
            memory=None, cpus=None, pids=None, detach=False, rm=True,
            image_key=None, image_env=env, workdir=self.workdir(),
            layers=images.layer_paths({"layers": self.layers}), capture=capture,
            user=self.config.get("User") or None,
            network="bridge",
        )
        code = self.runner(namespace, uuid.uuid4().hex[:12])
        if code != 0:
            shutil.rmtree(capture, ignore_errors=True)
            raise BuildError(f"command exited with code {code}: {rest}")
        self.commit(key, capture)

    def do_COPY(self, rest, line):
        parts = parse_list(rest)
        flags = [p for p in parts if p.startswith("--")]
        if any(flag.startswith("--from") for flag in flags):
            raise BuildError("COPY --from (multi-stage) is not supported")
        parts = [self.expand(p) for p in parts if not p.startswith("--")]
        if len(parts) < 2:
            raise BuildError("COPY needs a source and a destination")
        sources, dest = parts[:-1], parts[-1]
        matches = []
        for pattern in sources:
            if "://" in pattern:
                raise BuildError("remote sources are not supported")
            found = sorted(glob.glob(os.path.join(self.context, pattern.lstrip("/"))))
            if not found:
                raise BuildError(f"no source files matched: {pattern}")
            for path in found:
                absolute = os.path.abspath(path)
                if absolute != self.context and not absolute.startswith(self.context + os.sep):
                    raise BuildError(f"source outside the build context: {pattern}")
                matches.append(path)
        key = self.advance(line, hash_context(self.context, matches))
        if self.cached(key):
            return
        os.makedirs(images.LAYERS, exist_ok=True)
        staged = os.path.join(images.LAYERS, key + ".part")
        shutil.rmtree(staged, ignore_errors=True)
        os.makedirs(staged)
        copy_into(staged, self.workdir(), matches, dest)
        self.commit(key, staged)

    do_ADD = do_COPY


def build(dockerfile, context, tag, build_args, runner, puller):
    with open(dockerfile) as f:
        steps = parse(f.read())
    if not steps or steps[0][0] != "FROM":
        raise BuildError("the Dockerfile must start with FROM")
    builder = Builder(context, build_args, runner, puller)
    for number, (word, rest, line) in enumerate(steps, 1):
        print(f"Step {number}/{len(steps)} : {line}")
        builder.step(word, rest, line)

    name, tag_name = images.parse_ref(tag)
    key = f"{name}:{tag_name}"
    entry = {
        "key": key,
        "id": builder.chain[:12],
        "layers": builder.layers,
        "config": builder.config,
        "pulled": time.time(),
        "size": builder.size,
    }
    db = images.load_db()
    old = db.get(key)
    db[key] = entry
    images.save_db(db)
    if old:
        keep = {h for e in db.values() for h in e["layers"]}
        for h in set(old["layers"]) - keep:
            shutil.rmtree(os.path.join(images.LAYERS, h), ignore_errors=True)
    print(f"Successfully built {entry['id']}")
    print(f"Successfully tagged {key}")
    return entry
