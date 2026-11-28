import hashlib
import ipaddress
import json
import os
import shutil
import signal
import subprocess
import time
import traceback

import dns
import state

ROOT = "/var/lib/mydocker"
NET_DIR = f"{ROOT}/networks"
IP_DIR = f"{ROOT}/ips"
DEFAULT = {"name": "bridge", "bridge": "mydocker0", "subnet": "10.10.0.0/24",
           "gateway": "10.10.0.1", "dns": False, "dns_pid": None}


def sh(*cmd):
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: {result.stderr.strip()}")
    return result


def ok(*cmd):
    return subprocess.run(cmd, capture_output=True).returncode == 0


def net_path(name):
    return os.path.join(NET_DIR, f"{name}.json")


def read_net(path):
    with open(path) as f:
        return json.load(f)


def save(net):
    os.makedirs(NET_DIR, exist_ok=True)
    tmp = net_path(net["name"]) + ".tmp"
    with open(tmp, "w") as f:
        json.dump(net, f)
    os.replace(tmp, net_path(net["name"]))


def load(name):
    if name == "bridge":
        return dict(DEFAULT)
    try:
        return read_net(net_path(name))
    except (OSError, ValueError):
        raise RuntimeError(f"no such network: {name}")


def all_networks():
    nets = [dict(DEFAULT)]
    if os.path.isdir(NET_DIR):
        for fname in sorted(os.listdir(NET_DIR)):
            if fname.endswith(".json"):
                try:
                    nets.append(read_net(os.path.join(NET_DIR, fname)))
                except (OSError, ValueError):
                    pass
    return nets


def valid_name(name):
    good = all(c.isalnum() or c in "-_." for c in name)
    if not name or not good or name in ("bridge", "host", "none"):
        raise RuntimeError(f"invalid network name: {name}")


def pick_subnet(used):
    for third in range(20, 250):
        candidate = ipaddress.ip_network(f"10.{third}.0.0/24")
        if not any(candidate.overlaps(ipaddress.ip_network(u)) for u in used):
            return str(candidate)
    raise RuntimeError("no free subnet")


def rules_for(net):
    bridge = net["bridge"]
    return [
        ("nat", "POSTROUTING", ["-s", net["subnet"], "!", "-o", bridge,
                                "-j", "MASQUERADE"]),
        ("filter", "FORWARD", ["-i", bridge, "-j", "ACCEPT"]),
        ("filter", "FORWARD", ["-o", bridge, "-m", "conntrack",
                               "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"]),
    ]


def isolation_rules(net):
    rules = []
    for other in all_networks():
        if other["bridge"] == net["bridge"]:
            continue
        for src, dst in ((net["bridge"], other["bridge"]),
                         (other["bridge"], net["bridge"])):
            rules.append(("filter", "FORWARD", ["-i", src, "-o", dst, "-j", "DROP"]))
    return rules


def apply_rule(table, chain, spec):
    if not ok("iptables", "-t", table, "-C", chain, *spec):
        sh("iptables", "-t", table, "-I", chain, "1", *spec)


def delete_rule(table, chain, spec):
    while ok("iptables", "-t", table, "-C", chain, *spec):
        sh("iptables", "-t", table, "-D", chain, *spec)


def dns_alive(pid):
    if not pid:
        return False
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return b"mydocker" in f.read()
    except OSError:
        return False


def ensure_dns(net):
    if dns_alive(net.get("dns_pid")):
        return
    pid = os.fork()
    if pid == 0:
        try:
            os.setsid()
            os.closerange(3, 4096)
            devnull = os.open(os.devnull, os.O_RDONLY)
            log = os.open(os.path.join(NET_DIR, f"{net['name']}.log"),
                          os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
            os.dup2(devnull, 0)
            os.dup2(log, 1)
            os.dup2(log, 2)
            dns.serve(net["gateway"], net["name"])
        except BaseException:
            traceback.print_exc()
        finally:
            os._exit(0)
    net["dns_pid"] = pid
    save(net)
    time.sleep(0.3)


def ensure(net):
    bridge = net["bridge"]
    prefix = ipaddress.ip_network(net["subnet"]).prefixlen
    if not ok("ip", "link", "show", bridge):
        sh("ip", "link", "add", bridge, "type", "bridge")
        sh("ip", "addr", "add", f"{net['gateway']}/{prefix}", "dev", bridge)
    sh("ip", "link", "set", bridge, "up")
    with open("/proc/sys/net/ipv4/ip_forward", "w") as f:
        f.write("1")
    for table, chain, spec in rules_for(net):
        apply_rule(table, chain, spec)
    for table, chain, spec in isolation_rules(net):
        apply_rule(table, chain, spec)
    if net.get("dns"):
        ensure_dns(net)


def create(name, subnet=None):
    valid_name(name)
    if os.path.exists(net_path(name)):
        raise RuntimeError(f"network already exists: {name}")
    used = [n["subnet"] for n in all_networks()]
    if subnet:
        try:
            parsed = ipaddress.ip_network(subnet, strict=False)
        except ValueError:
            raise RuntimeError(f"invalid subnet: {subnet}")
        if parsed.version != 4 or parsed.prefixlen > 29:
            raise RuntimeError("subnet must be IPv4 and /29 or larger")
        if any(parsed.overlaps(ipaddress.ip_network(u)) for u in used):
            raise RuntimeError("subnet overlaps an existing network")
        subnet = str(parsed)
    else:
        subnet = pick_subnet(used)
    gateway = str(next(ipaddress.ip_network(subnet).hosts()))
    bridge = "md-" + hashlib.sha1(name.encode()).hexdigest()[:8]
    net = {"name": name, "bridge": bridge, "subnet": subnet, "gateway": gateway,
           "dns": True, "dns_pid": None}
    save(net)
    try:
        ensure(net)
    except Exception:
        remove(name, force=True)
        raise
    return net


def prepare(mode):
    if mode in ("none", "host"):
        return None
    net = load(mode)
    ensure(net)
    return net


def resolv_conf(net, mode):
    if mode == "none":
        return ""
    if mode == "host":
        try:
            with open("/etc/resolv.conf") as f:
                return f.read()
        except OSError:
            return "nameserver 8.8.8.8\n"
    if net.get("dns"):
        return f"nameserver {net['gateway']}\n"
    return "nameserver 8.8.8.8\nnameserver 1.1.1.1\n"


def allocate_ip(net, container_id):
    directory = os.path.join(IP_DIR, net["name"])
    os.makedirs(directory, exist_ok=True)
    for host in ipaddress.ip_network(net["subnet"]).hosts():
        ip = str(host)
        if ip == net["gateway"]:
            continue
        try:
            fd = os.open(os.path.join(directory, ip),
                         os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            continue
        os.write(fd, container_id.encode())
        os.close(fd)
        return ip
    raise RuntimeError("no free IP addresses")


def attach(net, mode, container_id, pid, ip):
    if mode == "host":
        return None
    ns = ["nsenter", "-t", str(pid), "-n"]
    sh(*ns, "ip", "link", "set", "lo", "up")
    if mode == "none":
        return None
    host_if = f"vh{container_id[:8]}"
    peer_if = f"vc{container_id[:8]}"
    prefix = ipaddress.ip_network(net["subnet"]).prefixlen
    sh("ip", "link", "add", host_if, "type", "veth", "peer", "name", peer_if)
    sh("ip", "link", "set", host_if, "master", net["bridge"])
    sh("ip", "link", "set", host_if, "up")
    sh("ip", "link", "set", peer_if, "netns", str(pid))
    sh(*ns, "ip", "link", "set", peer_if, "name", "eth0")
    sh(*ns, "ip", "addr", "add", f"{ip}/{prefix}", "dev", "eth0")
    sh(*ns, "ip", "link", "set", "eth0", "up")
    sh(*ns, "ip", "route", "add", "default", "via", net["gateway"])
    return host_if


def detach(net, host_if, ip):
    if host_if:
        subprocess.run(["ip", "link", "del", host_if], capture_output=True)
    if net and ip:
        try:
            os.remove(os.path.join(IP_DIR, net["name"], ip))
        except OSError:
            pass


def remove(name, force=False):
    if name == "bridge":
        raise RuntimeError("cannot remove the default network")
    net = load(name)
    if not force:
        for c in state.all_containers():
            busy = c.get("status") in ("running", "starting", "restarting")
            if c.get("network") == name and busy and state.alive(c.get("monitor")):
                raise RuntimeError(f"network {name} is in use by container {c['id']}")
    pid = net.get("dns_pid")
    if dns_alive(pid):
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    subprocess.run(["ip", "link", "del", net["bridge"]], capture_output=True)
    for table, chain, spec in rules_for(net) + isolation_rules(net):
        delete_rule(table, chain, spec)
    for path in (net_path(name), os.path.join(NET_DIR, f"{name}.log")):
        try:
            os.remove(path)
        except OSError:
            pass
    shutil.rmtree(os.path.join(IP_DIR, name), ignore_errors=True)
