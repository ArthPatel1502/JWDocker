import os
import subprocess

BRIDGE = "mydocker0"
SUBNET = "10.10.0.0/24"
GATEWAY = "10.10.0.1"
IP_DIR = "/var/lib/mydocker/ips"


def sh(*cmd):
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: {result.stderr.strip()}")
    return result


def ok(*cmd):
    return subprocess.run(cmd, capture_output=True).returncode == 0


def setup_host():
    if not ok("ip", "link", "show", BRIDGE):
        sh("ip", "link", "add", BRIDGE, "type", "bridge")
        sh("ip", "addr", "add", f"{GATEWAY}/24", "dev", BRIDGE)
    sh("ip", "link", "set", BRIDGE, "up")
    with open("/proc/sys/net/ipv4/ip_forward", "w") as f:
        f.write("1")
    rules = [
        ("nat", "POSTROUTING", ["-s", SUBNET, "!", "-o", BRIDGE, "-j", "MASQUERADE"]),
        ("filter", "FORWARD", ["-i", BRIDGE, "-j", "ACCEPT"]),
        ("filter", "FORWARD", ["-o", BRIDGE, "-m", "conntrack",
                               "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"]),
    ]
    for table, chain, spec in rules:
        if not ok("iptables", "-t", table, "-C", chain, *spec):
            sh("iptables", "-t", table, "-I", chain, "1", *spec)


def allocate_ip(container_id):
    os.makedirs(IP_DIR, exist_ok=True)
    for host in range(2, 255):
        ip = f"10.10.0.{host}"
        try:
            fd = os.open(os.path.join(IP_DIR, ip), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            continue
        os.write(fd, container_id.encode())
        os.close(fd)
        return ip
    raise RuntimeError("no free IP addresses")


def attach(container_id, pid, ip):
    host_if = f"vh{container_id[:8]}"
    peer_if = f"vc{container_id[:8]}"
    ns = ["nsenter", "-t", str(pid), "-n"]
    sh("ip", "link", "add", host_if, "type", "veth", "peer", "name", peer_if)
    sh("ip", "link", "set", host_if, "master", BRIDGE)
    sh("ip", "link", "set", host_if, "up")
    sh("ip", "link", "set", peer_if, "netns", str(pid))
    sh(*ns, "ip", "link", "set", "lo", "up")
    sh(*ns, "ip", "link", "set", peer_if, "name", "eth0")
    sh(*ns, "ip", "addr", "add", f"{ip}/24", "dev", "eth0")
    sh(*ns, "ip", "link", "set", "eth0", "up")
    sh(*ns, "ip", "route", "add", "default", "via", GATEWAY)
    return host_if


def detach(host_if, ip):
    if host_if:
        subprocess.run(["ip", "link", "del", host_if], capture_output=True)
    try:
        os.remove(os.path.join(IP_DIR, ip))
    except OSError:
        pass
