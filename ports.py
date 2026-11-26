import socket
import threading


def parse(spec):
    host, _, container = spec.partition(":")
    if not container:
        raise ValueError(f"bad port spec (use host:container): {spec}")
    return int(host), int(container)


def bind(host_port):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", host_port))
    server.listen(128)
    return server


def pipe(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for sock in (src, dst):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def handle(client, ip, port):
    try:
        upstream = socket.create_connection((ip, port), timeout=5)
        upstream.settimeout(None)
    except OSError:
        client.close()
        return
    threading.Thread(target=pipe, args=(client, upstream), daemon=True).start()
    pipe(upstream, client)
    client.close()
    upstream.close()


def serve(server, ip, port):
    def loop():
        while True:
            try:
                client, _ = server.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(client, ip, port), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
