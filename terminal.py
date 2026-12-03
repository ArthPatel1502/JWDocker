import fcntl
import os
import select
import signal
import socket
import struct
import sys
import termios
import tty

SIZE_FILE = os.environ.get("MYDOCKER_SIZE_FILE")


def write_all(fd, data):
    while data:
        try:
            written = os.write(fd, data)
        except BlockingIOError:
            select.select([], [fd], [], 1)
            continue
        data = data[written:]


def attach_pty(sock):
    master, slave = os.openpty()
    socket.send_fds(sock, [b"p"], [master])
    os.close(master)
    sock.close()
    os.setsid()
    fcntl.ioctl(slave, getattr(termios, "TIOCSCTTY", 0x540E), 0)
    for fd in (0, 1, 2):
        os.dup2(slave, fd)
    if slave > 2:
        os.close(slave)


def drain(master, out):
    while True:
        ready, _, _ = select.select([master], [], [], 0.05)
        if not ready:
            return
        try:
            data = os.read(master, 65536)
        except OSError:
            return
        if not data:
            return
        try:
            write_all(out, data)
        except OSError:
            return


def relay(master, pid):
    stdin_fd = sys.stdin.fileno()
    stdout_fd = sys.stdout.fileno()
    is_tty = os.isatty(stdin_fd)
    saved = None

    def sync_size(*_):
        try:
            if is_tty:
                size = fcntl.ioctl(stdout_fd, termios.TIOCGWINSZ, b"\0" * 8)
            elif SIZE_FILE:
                with open(SIZE_FILE) as f:
                    rows, cols = [int(v) for v in f.read().split()[:2]]
                size = struct.pack("HHHH", rows, cols, 0, 0)
            else:
                return
            fcntl.ioctl(master, termios.TIOCSWINSZ, size)
        except (OSError, ValueError):
            pass

    if is_tty:
        saved = termios.tcgetattr(stdin_fd)
        tty.setraw(stdin_fd)
    previous = signal.signal(signal.SIGWINCH, sync_size)
    sync_size()

    status = None
    stdin_open = True
    gone = False
    try:
        while True:
            watch = [master]
            if stdin_open and not gone:
                watch.append(stdin_fd)
            ready, _, _ = select.select(watch, [], [], 0.2)
            if master in ready:
                try:
                    data = os.read(master, 65536)
                except OSError:
                    data = b""
                if not data:
                    break
                if not gone:
                    try:
                        write_all(stdout_fd, data)
                    except OSError:
                        gone = True
            if stdin_fd in ready and stdin_open and not gone:
                try:
                    data = os.read(stdin_fd, 4096)
                except OSError:
                    data = b""
                if data:
                    write_all(master, data)
                else:
                    stdin_open = False
                    write_all(master, b"\x04")
            finished, result = os.waitpid(pid, os.WNOHANG)
            if finished:
                status = result
                if not gone:
                    drain(master, stdout_fd)
                break
    finally:
        if is_tty:
            termios.tcsetattr(stdin_fd, termios.TCSADRAIN, saved)
        signal.signal(signal.SIGWINCH, previous)
    if status is None:
        _, status = os.waitpid(pid, 0)
    return status


def interact(sock, pid):
    sock.settimeout(10)
    fds = []
    try:
        _, fds, _, _ = socket.recv_fds(sock, 16, 1)
    except OSError:
        pass
    finally:
        sock.close()
    if not fds:
        _, status = os.waitpid(pid, 0)
        return status
    master = fds[0]
    try:
        return relay(master, pid)
    finally:
        os.close(master)
