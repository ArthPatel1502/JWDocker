import ctypes
import os
import platform

libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong,
                       ctypes.c_ulong, ctypes.c_ulong]
libc.prctl.restype = ctypes.c_int
libc.syscall.restype = ctypes.c_long

MACHINE = platform.machine()
INDEX = {"aarch64": 0, "x86_64": 1}[MACHINE]
AUDIT_ARCH = {"aarch64": 0xC00000B7, "x86_64": 0xC000003E}[MACHINE]
SYS_CAPSET = {"aarch64": 91, "x86_64": 126}[MACHINE]

CAPS = {
    "CHOWN": 0, "DAC_OVERRIDE": 1, "DAC_READ_SEARCH": 2, "FOWNER": 3, "FSETID": 4,
    "KILL": 5, "SETGID": 6, "SETUID": 7, "SETPCAP": 8, "LINUX_IMMUTABLE": 9,
    "NET_BIND_SERVICE": 10, "NET_BROADCAST": 11, "NET_ADMIN": 12, "NET_RAW": 13,
    "IPC_LOCK": 14, "IPC_OWNER": 15, "SYS_MODULE": 16, "SYS_RAWIO": 17,
    "SYS_CHROOT": 18, "SYS_PTRACE": 19, "SYS_PACCT": 20, "SYS_ADMIN": 21,
    "SYS_BOOT": 22, "SYS_NICE": 23, "SYS_RESOURCE": 24, "SYS_TIME": 25,
    "SYS_TTY_CONFIG": 26, "MKNOD": 27, "LEASE": 28, "AUDIT_WRITE": 29,
    "AUDIT_CONTROL": 30, "SETFCAP": 31, "MAC_OVERRIDE": 32, "MAC_ADMIN": 33,
    "SYSLOG": 34, "WAKE_ALARM": 35, "BLOCK_SUSPEND": 36, "AUDIT_READ": 37,
    "PERFMON": 38, "BPF": 39, "CHECKPOINT_RESTORE": 40,
}

DEFAULT_CAPS = [
    "CHOWN", "DAC_OVERRIDE", "FSETID", "FOWNER", "MKNOD", "NET_RAW", "SETGID",
    "SETUID", "SETFCAP", "SETPCAP", "NET_BIND_SERVICE", "SYS_CHROOT", "KILL",
    "AUDIT_WRITE",
]

DENY = {
    "kexec_load": (104, 246), "kexec_file_load": (294, 320),
    "init_module": (105, 175), "finit_module": (273, 313),
    "delete_module": (106, 176), "reboot": (142, 169),
    "swapon": (224, 167), "swapoff": (225, 168), "acct": (89, 163),
    "settimeofday": (170, 164), "clock_settime": (112, 227),
    "clock_adjtime": (266, 305), "adjtimex": (171, 159),
    "quotactl": (60, 179), "lookup_dcookie": (18, 212),
    "bpf": (280, 321), "perf_event_open": (241, 298),
    "userfaultfd": (282, 323), "keyctl": (219, 250),
    "add_key": (217, 248), "request_key": (218, 249),
    "mount": (40, 165), "umount2": (39, 166), "pivot_root": (41, 155),
    "unshare": (97, 272), "setns": (268, 308),
    "open_by_handle_at": (265, 304), "name_to_handle_at": (264, 303),
    "fanotify_init": (262, 300), "process_vm_readv": (270, 310),
    "process_vm_writev": (271, 311), "kcmp": (272, 312),
    "mbind": (235, 237), "set_mempolicy": (237, 238),
    "get_mempolicy": (236, 239), "move_pages": (239, 279),
    "syslog": (116, 103),
    "open_tree": (428, 428), "move_mount": (429, 429), "fsopen": (430, 430),
    "fsconfig": (431, 431), "fsmount": (432, 432), "fspick": (433, 433),
    "mount_setattr": (442, 442),
    "iopl": (None, 172), "ioperm": (None, 173), "create_module": (None, 174),
    "get_kernel_syms": (None, 177), "query_module": (None, 178),
    "nfsservctl": (None, 180), "uselib": (None, 134), "_sysctl": (None, 156),
}


class SockFilter(ctypes.Structure):
    _fields_ = [("code", ctypes.c_uint16), ("jt", ctypes.c_uint8),
                ("jf", ctypes.c_uint8), ("k", ctypes.c_uint32)]


class SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.POINTER(SockFilter))]


class CapHeader(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]


class CapData(ctypes.Structure):
    _fields_ = [("effective", ctypes.c_uint32), ("permitted", ctypes.c_uint32),
                ("inheritable", ctypes.c_uint32)]


def check(ret, what):
    if ret != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"{what}: {os.strerror(err)}")


def last_cap():
    try:
        with open("/proc/sys/kernel/cap_last_cap") as f:
            return int(f.read())
    except (OSError, ValueError):
        return 40


def cap_number(name):
    key = name.upper().removeprefix("CAP_")
    if key not in CAPS:
        raise RuntimeError(f"unknown capability: {name}")
    return CAPS[key]


def compute_caps(add, drop, privileged):
    if privileged:
        return list(range(last_cap() + 1))
    caps = {CAPS[name] for name in DEFAULT_CAPS}
    for name in drop:
        if name.upper() == "ALL":
            caps.clear()
        else:
            caps.discard(cap_number(name))
    for name in add:
        if name.upper() == "ALL":
            caps = set(range(last_cap() + 1))
        else:
            caps.add(cap_number(name))
    return sorted(caps)


def from_args(args):
    privileged = bool(getattr(args, "privileged", False))
    return {
        "caps": compute_caps(getattr(args, "cap_add", None) or [],
                             getattr(args, "cap_drop", None) or [], privileged),
        "privileged": privileged,
        "user": getattr(args, "user", None),
    }


def drop_bounding(keep):
    for cap in range(last_cap() + 1):
        if cap not in keep:
            check(libc.prctl(24, cap, 0, 0, 0), f"capbset_drop {cap}")


def set_caps(keep):
    mask = 0
    for cap in keep:
        mask |= 1 << cap
    header = CapHeader(0x20080522, 0)
    data = (CapData * 2)()
    for i in range(2):
        part = (mask >> (32 * i)) & 0xFFFFFFFF
        data[i].effective = part
        data[i].permitted = part
        data[i].inheritable = part
    check(libc.syscall(ctypes.c_long(SYS_CAPSET), ctypes.byref(header),
                       ctypes.byref(data)), "capset")


def no_new_privs():
    check(libc.prctl(38, 1, 0, 0, 0), "no_new_privs")


def load_seccomp():
    numbers = sorted({v[INDEX] for v in DENY.values() if v[INDEX] is not None})
    count = len(numbers)
    program = [
        (0x20, 0, 0, 4),
        (0x15, 1, 0, AUDIT_ARCH),
        (0x06, 0, 0, 0x80000000),
        (0x20, 0, 0, 0),
    ]
    for position, number in enumerate(numbers):
        program.append((0x15, count - position, 0, number))
    program.append((0x06, 0, 0, 0x7FFF0000))
    program.append((0x06, 0, 0, 0x00050000 | 1))
    filters = (SockFilter * len(program))(*[SockFilter(*item) for item in program])
    prog = SockFprog(len(program), filters)
    check(libc.prctl(22, 2, ctypes.addressof(prog), 0, 0), "seccomp")


def read_rows(path):
    rows = []
    try:
        with open(path) as f:
            for line in f:
                parts = line.rstrip("\n").split(":")
                if len(parts) >= 3:
                    rows.append(parts)
    except OSError:
        pass
    return rows


def resolve_user(spec):
    user, _, group = spec.partition(":")
    uid = gid = home = name = None
    for row in read_rows("/etc/passwd"):
        if row[0] == user or row[2] == user:
            name = row[0]
            uid = int(row[2])
            gid = int(row[3])
            home = row[5] if len(row) > 5 else "/"
            break
    if uid is None:
        if not user.isdigit():
            raise RuntimeError(f"unknown user: {user}")
        uid, gid, home = int(user), 0, "/"
    groups = []
    group_rows = read_rows("/etc/group")
    if group:
        if group.isdigit():
            gid = int(group)
        else:
            match = [r for r in group_rows if r[0] == group]
            if not match:
                raise RuntimeError(f"unknown group: {group}")
            gid = int(match[0][2])
    groups.append(gid)
    if name:
        for row in group_rows:
            if len(row) > 3 and name in row[3].split(","):
                groups.append(int(row[2]))
    return uid, gid, home, sorted(set(groups))


def harden(sec, env):
    keep = set(sec["caps"])
    drop_bounding(keep)
    uid = 0
    if sec.get("user"):
        uid, gid, home, groups = resolve_user(sec["user"])
        os.setgroups(groups)
        os.setgid(gid)
        os.setuid(uid)
        if home:
            env["HOME"] = home
    if uid == 0:
        set_caps(keep)
    if not sec["privileged"]:
        no_new_privs()
        load_seccomp()
