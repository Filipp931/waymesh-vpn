# Invoked only by the explicit owner-key action, with isolated Python and
# the requested OpenSSH line on stdin. Never execute or print user data.
import fcntl
import ipaddress
import os
import pwd
import re
import stat
import subprocess
import sys

HOME = "/root"
OWNER = 0
NAME = "authorized_keys"
LIMIT = 256 * 1024
DIRECTORY = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY


def require(ok):
    if not ok:
        raise ValueError()


def check_policy():
    # Resolve Match for this connection. Only support the standard local
    # OpenSSH configuration and refuse additional key sources.
    require(os.geteuid() == OWNER and pwd.getpwuid(OWNER).pw_dir == HOME)
    peer, _, local, port = os.environ["SSH_CONNECTION"].split()
    peer, local = ipaddress.ip_address(peer), ipaddress.ip_address(local)
    require(0 < int(port) <= 65535)
    spec = f"user=root,addr={peer},host={peer},laddr={local},lport={int(port)}"
    policy = subprocess.check_output(
        ["/usr/sbin/sshd", "-T", "-C", spec], stdin=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, timeout=5,
    ).decode("ascii").splitlines()
    settings = {}
    for line in policy:
        name, _, value = line.partition(" ")
        settings.setdefault(name, []).append(value)
    for name, allowed in {
        "usedns": ("no",),
        "strictmodes": ("yes",),
        "pubkeyauthentication": ("yes",),
        "permitrootlogin": ("yes", "without-password", "prohibit-password"),
        "authenticationmethods": ("any", "publickey"),
        "authorizedkeysfile": (".ssh/authorized_keys", ".ssh/authorized_keys .ssh/authorized_keys2"),
        "authorizedkeyscommand": ("none",),
        "trustedusercakeys": ("none",),
        "revokedkeys": ("none",),
        "forcecommand": ("none",),
        "chrootdirectory": ("none",),
    }.items():
        value, = settings[name]
        require(value in allowed)
    algorithms, = settings["pubkeyacceptedalgorithms"]
    require("ssh-ed25519" in algorithms.split(","))


def inspect(fd, directory):
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    info = os.fstat(fd)
    require(info.st_uid == OWNER)
    if directory:
        require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700)
    else:
        require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600)
        require(info.st_nlink == 1 and info.st_size <= LIMIT)
    require(not any(x.startswith("system.posix_acl_") for x in os.listxattr(fd)))
    return info


def child(parent, name):
    try:
        return os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return None


def fingerprints(lines):
    # The OpenSSH parser must recognize every ordinary, option-free key.
    # Reject restricted entries even when the restriction looks unrelated.
    require(0 < len(lines) <= 512)
    records = []
    for line in lines:
        require(len(line) <= 8192)
        # OpenSSH separates fields with horizontal space or tab only.
        # bytes.split() would normalize malformed keys into valid records.
        kind, blob, *_ = re.split(rb"[ \t]+", line.lstrip(b" \t"), maxsplit=2)
        require(kind in (b"ssh-ed25519", b"ssh-rsa", b"ecdsa-sha2-nistp256",
                         b"ecdsa-sha2-nistp384", b"ecdsa-sha2-nistp521"))
        require(re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", blob))
        records.append(kind + b" " + blob + b"\n")
    report = subprocess.check_output(
        ["/usr/bin/ssh-keygen", "-l", "-E", "sha256", "-f", "-"],
        input=b"".join(records), stderr=subprocess.DEVNULL, timeout=5,
    ).splitlines()
    require(len(report) == len(lines))
    return [line.split()[1] for line in report]


def update(key):
    require(re.fullmatch(rb"ssh-ed25519 [A-Za-z0-9+/]{68}\n", key))
    wanted, = fingerprints([key[:-1]])
    check_policy()
    os.umask(0o077)
    home = os.open(HOME, DIRECTORY)
    inspect(home, True)
    if child(home, ".ssh") is None:
        os.mkdir(".ssh", 0o700, dir_fd=home)
        os.fsync(home)
    folder = os.open(".ssh", DIRECTORY, dir_fd=home)
    inspect(folder, True)
    require(child(folder, "authorized_keys2") is None)
    current = child(folder, NAME)
    flags = os.O_NOFOLLOW | os.O_RDWR | os.O_APPEND | os.O_NONBLOCK
    if current is None:
        flags |= os.O_CREAT | os.O_EXCL
    else:
        require(stat.S_ISREG(current.st_mode))
    fd = os.open(NAME, flags, 0o600, dir_fd=folder)
    info = inspect(fd, False)
    data = os.read(fd, LIMIT + 1)
    require(len(data) == info.st_size and b"\0" not in data and b"\r" not in data)
    lines = [s for s in data.split(b"\n")
             if s.strip(b" \t") and not s.lstrip(b" \t").startswith(b"#")]
    existing = fingerprints(lines) if lines else []
    require(len(set(existing)) == len(existing))
    require(os.path.samestat(os.stat(HOME, follow_symlinks=False), os.fstat(home)))
    require(os.path.samestat(child(home, ".ssh"), os.fstat(folder)))
    require(child(folder, "authorized_keys2") is None)
    require(os.path.samestat(child(folder, NAME), info))
    require(os.fstat(fd).st_ctime_ns == info.st_ctime_ns)
    if wanted in existing:
        return "unchanged"
    suffix = (b"\n" if data and not data.endswith(b"\n") else b"") + key
    require(len(data) + len(suffix) <= LIMIT and len(lines) < 512)
    # Write once with O_APPEND. Never truncate or replace an existing file,
    # even if a concurrent administrator or a disk error interrupts the write.
    try:
        require(os.write(fd, suffix) == len(suffix))
        os.fsync(fd)
        os.fsync(folder)
        require(os.pread(fd, LIMIT + 1, 0) == data + suffix)
        require(os.path.samestat(child(folder, NAME), inspect(fd, False)))
        require(os.path.samestat(child(home, ".ssh"), os.fstat(folder)))
    except Exception:
        sys.exit(51)
    return "added"


try:
    result = update(sys.stdin.buffer.read(128))
except Exception:
    sys.exit(50)
print(result)
