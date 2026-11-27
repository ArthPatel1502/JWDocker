import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = "/var/lib/mydocker"
BLOBS = f"{ROOT}/blobs"
LAYERS = f"{ROOT}/layers"
DB = f"{ROOT}/images.json"
REGISTRY = "https://registry-1.docker.io"
AUTH = "https://auth.docker.io/token"
ARCH = {"aarch64": "arm64", "x86_64": "amd64"}[platform.machine()]
MANIFEST_TYPES = ",".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])


class DropAuthOnRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            old_host = urllib.parse.urlparse(req.full_url).netloc
            if urllib.parse.urlparse(newurl).netloc != old_host:
                new.headers.pop("Authorization", None)
        return new


opener = urllib.request.build_opener(DropAuthOnRedirect)


class Registry:
    def __init__(self, name):
        self.name = name
        self.token = None

    def login(self):
        query = urllib.parse.urlencode({
            "service": "registry.docker.io",
            "scope": f"repository:{self.name}:pull",
        })
        with opener.open(f"{AUTH}?{query}", timeout=30) as response:
            self.token = json.load(response)["token"]

    def open(self, path, accept=None, retry=True):
        if self.token is None:
            self.login()
        request = urllib.request.Request(f"{REGISTRY}/v2/{self.name}/{path}")
        request.add_header("Authorization", f"Bearer {self.token}")
        if accept:
            request.add_header("Accept", accept)
        try:
            return opener.open(request, timeout=60)
        except urllib.error.HTTPError as err:
            if err.code == 401 and retry:
                self.login()
                return self.open(path, accept, retry=False)
            raise


def parse_ref(ref):
    if "@" in ref:
        raise RuntimeError("digest references are not supported")
    name, tag = ref, "latest"
    if ":" in ref.rsplit("/", 1)[-1]:
        name, tag = ref.rsplit(":", 1)
    for prefix in ("docker.io/", "index.docker.io/", "registry-1.docker.io/"):
        if name.startswith(prefix):
            name = name[len(prefix):]
    first = name.split("/")[0]
    if "/" in name and ("." in first or ":" in first):
        raise RuntimeError("only Docker Hub images are supported")
    if "/" not in name:
        name = "library/" + name
    return name, tag


def load_db():
    try:
        with open(DB) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_db(db):
    os.makedirs(ROOT, exist_ok=True)
    tmp = DB + ".tmp"
    with open(tmp, "w") as f:
        json.dump(db, f)
    os.replace(tmp, DB)


def lookup(ref):
    db = load_db()
    try:
        name, tag = parse_ref(ref)
    except RuntimeError:
        return None
    key = f"{name}:{tag}"
    if key in db:
        return db[key]
    for entry in db.values():
        if entry["id"].startswith(ref):
            return entry
    return None


def all_images():
    return sorted(load_db().values(), key=lambda e: e["pulled"])


def layer_paths(entry):
    return [os.path.join(LAYERS, h) for h in reversed(entry["layers"])]


def fetch_json(reg, path, accept=None):
    with reg.open(path, accept) as response:
        return json.load(response)


def fetch_blob(reg, digest, label=None):
    algo, _, hexdigest = digest.partition(":")
    if algo != "sha256":
        raise RuntimeError(f"unsupported digest: {digest}")
    os.makedirs(BLOBS, exist_ok=True)
    path = os.path.join(BLOBS, hexdigest)
    tmp = path + ".part"
    hasher = hashlib.sha256()
    done = 0
    with reg.open(f"blobs/{digest}") as response, open(tmp, "wb") as f:
        total = int(response.headers.get("Content-Length") or 0)
        while True:
            chunk = response.read(1 << 20)
            if not chunk:
                break
            hasher.update(chunk)
            f.write(chunk)
            done += len(chunk)
            if label:
                print(f"\r{label}: Downloading {done / 1e6:.1f}/{total / 1e6:.1f} MB",
                      end="", file=sys.stderr, flush=True)
    if label:
        print(file=sys.stderr)
    if hasher.hexdigest() != hexdigest:
        os.remove(tmp)
        raise RuntimeError(f"digest mismatch for {digest}")
    os.replace(tmp, path)
    return path


def convert_whiteouts(root):
    for current, _, files in os.walk(root):
        for name in files:
            full = os.path.join(current, name)
            if name == ".wh..wh..opq":
                os.setxattr(current, "trusted.overlay.opaque", b"y")
                os.remove(full)
            elif name.startswith(".wh."):
                os.remove(full)
                try:
                    os.mknod(os.path.join(current, name[4:]),
                             stat.S_IFCHR, os.makedev(0, 0))
                except FileExistsError:
                    pass


def extract_layer(blob, media_type, hexdigest):
    dest = os.path.join(LAYERS, hexdigest)
    if os.path.isdir(dest):
        return
    tmp = dest + ".part"
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp)
    flag = []
    if media_type.endswith("zstd"):
        flag = ["--zstd"]
    elif media_type.endswith("gzip"):
        flag = ["-z"]
    result = subprocess.run(
        ["tar", "-xpf", blob, "-C", tmp, "--numeric-owner", *flag],
        capture_output=True,
    )
    if result.returncode != 0:
        shutil.rmtree(tmp, ignore_errors=True)
        raise RuntimeError(f"extract failed: {result.stderr.decode().strip()}")
    convert_whiteouts(tmp)
    os.rename(tmp, dest)


def pull(ref):
    name, tag = parse_ref(ref)
    key = f"{name}:{tag}"
    reg = Registry(name)
    print(f"{tag}: Pulling from {name}", file=sys.stderr)
    try:
        manifest = fetch_json(reg, f"manifests/{tag}", MANIFEST_TYPES)
        if "manifests" in manifest:
            chosen = None
            for item in manifest["manifests"]:
                platform_info = item.get("platform", {})
                if platform_info.get("os") == "linux" and platform_info.get("architecture") == ARCH:
                    chosen = item
                    break
            if chosen is None:
                raise RuntimeError(f"no linux/{ARCH} variant of {key}")
            manifest = fetch_json(reg, f"manifests/{chosen['digest']}", MANIFEST_TYPES)
        config_blob = fetch_blob(reg, manifest["config"]["digest"])
        with open(config_blob) as f:
            config = json.load(f)
        os.remove(config_blob)

        layer_hexes = []
        size = 0
        for layer in manifest["layers"]:
            hexdigest = layer["digest"].split(":", 1)[1]
            short = hexdigest[:12]
            if os.path.isdir(os.path.join(LAYERS, hexdigest)):
                print(f"{short}: Already exists", file=sys.stderr)
            else:
                blob = fetch_blob(reg, layer["digest"], short)
                print(f"{short}: Extracting", file=sys.stderr)
                extract_layer(blob, layer["mediaType"], hexdigest)
                os.remove(blob)
            layer_hexes.append(hexdigest)
            size += layer.get("size", 0)
    except urllib.error.HTTPError as err:
        if err.code in (401, 404):
            raise RuntimeError(f"image not found: {ref}")
        if err.code == 429:
            raise RuntimeError("rate limited by Docker Hub, try again later")
        raise RuntimeError(f"registry error {err.code}")

    entry = {
        "key": key,
        "id": manifest["config"]["digest"].split(":", 1)[1][:12],
        "layers": layer_hexes,
        "config": config.get("config") or {},
        "pulled": time.time(),
        "size": size,
    }
    db = load_db()
    db[key] = entry
    save_db(db)
    print(f"Pulled {key} ({entry['id']})", file=sys.stderr)
    return entry


def remove(entry):
    db = load_db()
    db.pop(entry["key"], None)
    save_db(db)
    keep = {h for e in db.values() for h in e["layers"]}
    for h in set(entry["layers"]) - keep:
        shutil.rmtree(os.path.join(LAYERS, h), ignore_errors=True)
