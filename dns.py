import socket
import struct
import threading

import state

UPSTREAMS = ["8.8.8.8", "1.1.1.1"]


def parse_question(data):
    if len(data) < 12 or struct.unpack(">H", data[4:6])[0] != 1:
        return None
    pos = 12
    labels = []
    while True:
        if pos >= len(data):
            return None
        length = data[pos]
        if length == 0:
            pos += 1
            break
        if length & 0xC0:
            return None
        labels.append(data[pos + 1:pos + 1 + length].decode("ascii", "ignore").lower())
        pos += 1 + length
    if pos + 4 > len(data):
        return None
    qtype, qclass = struct.unpack(">HH", data[pos:pos + 4])
    return ".".join(labels), qtype, qclass, pos + 4


def lookup(network, name):
    for c in state.all_containers():
        if c.get("network") != network or c.get("status") != "running":
            continue
        if not c.get("ip") or not state.alive(c.get("monitor")):
            continue
        names = {c["id"].lower()}
        if c.get("name"):
            names.add(c["name"].lower())
        names.update(str(a).lower() for a in c.get("aliases") or [])
        if name in names:
            return c["ip"]
    return None


def answer(query, end, ip):
    count = b"\x00\x01" if ip else b"\x00\x00"
    header = query[:2] + b"\x81\x80" + query[4:6] + count + b"\x00\x00\x00\x00"
    body = query[12:end]
    if ip:
        body += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 5, 4) + socket.inet_aton(ip)
    return header + body


def forward(query):
    for upstream in UPSTREAMS:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(2)
        try:
            sock.sendto(query, (upstream, 53))
            data, _ = sock.recvfrom(4096)
            return data
        except OSError:
            continue
        finally:
            sock.close()
    return None


def handle(sock, data, addr, network):
    reply = None
    parsed = parse_question(data)
    if parsed:
        name, qtype, qclass, end = parsed
        ip = lookup(network, name)
        if ip is not None:
            reply = answer(data, end, ip if qtype == 1 else None)
    if reply is None:
        reply = forward(data)
    if reply:
        try:
            sock.sendto(reply, addr)
        except OSError:
            pass


def serve(bind_ip, network):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind_ip, 53))
    while True:
        try:
            data, addr = sock.recvfrom(4096)
        except OSError:
            continue
        threading.Thread(target=handle, args=(sock, data, addr, network),
                         daemon=True).start()


if __name__ == "__main__":
    import sys
    serve(sys.argv[1], sys.argv[2])
