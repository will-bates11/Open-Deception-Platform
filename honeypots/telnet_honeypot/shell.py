"""A small emulated Linux shell for the Telnet honeypot.

The shell keeps a working directory and a tiny in-memory filesystem per
session, understands command lists (``;``, ``&&``, ``||``) and simple
pipelines, and emulates the tools that automated intruders run first:
``cd``, ``ls``, ``cat``, ``echo``, ``busybox``, and the download tools.

Nothing here touches the real system. In particular the download tools never
open a network connection: they record the requested address and print the
output a successful transfer would have produced.
"""

import ipaddress
import posixpath
import re
from datetime import datetime, timedelta, timezone
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

# Size reported for a file that an emulated download or copy created.
DOWNLOADED_FILE_SIZE = 1842
# Bounds on what one session can make the emulated filesystem hold.
MAX_SESSION_FILES = 64
MAX_COMMANDS_PER_LINE = 32

_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
    "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
    "sshd:x:74:74:Privilege-separated SSH:/var/empty/sshd:/sbin/nologin\n"
    "{extra_user}"
)
_PASSWD_USER_LINE = "{user}:x:1000:1000:{user},,,:/home/{user}:/bin/bash\n"

_PS = (
    "USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
    "root         1  0.0  0.1 169344 11200 ?        Ss   Jan10   0:03 /sbin/init\n"
    "root         2  0.0  0.0      0     0 ?        S    Jan10   0:00 [kthreadd]\n"
    "root       412  0.0  0.1  72296  6544 ?        Ss   Jan10   0:00 /usr/sbin/sshd -D\n"
    "root       533  0.0  0.0  14888  1948 tty1     Ss+  Jan10   0:00 /sbin/agetty\n"
    "{user}    1024  0.0  0.1  21476  5120 pts/0    Ss   08:30   0:00 -bash\n"
    "{user}    1052  0.0  0.0  38376  3456 pts/0    R+   08:31   0:00 ps aux\n"
)

_IFCONFIG = (
    "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
    "        inet 192.168.1.100  netmask 255.255.255.0  broadcast 192.168.1.255\n"
    "        inet6 fe80::a00:27ff:fe4e:66a1  prefixlen 64  scopeid 0x20<link>\n"
    "        ether 08:00:27:4e:66:a1  txqueuelen 1000  (Ethernet)\n"
    "        RX packets 12345  bytes 1234567 (1.2 MB)\n"
    "        TX packets 6789  bytes 567890 (567.8 KB)\n"
    "\n"
    "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
    "        inet 127.0.0.1  netmask 255.0.0.0\n"
    "        loop  txqueuelen 1000  (Local Loopback)\n"
)

_NETSTAT = (
    "Active Internet connections (only servers)\n"
    "Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n"
    "tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      412/sshd\n"
    "tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN      650/nginx\n"
    "tcp        0      0 127.0.0.1:3306          0.0.0.0:*               LISTEN      720/mysqld\n"
    "tcp6       0      0 :::22                   :::*                    LISTEN      412/sshd\n"
)

_UPTIME = " 08:31:42 up 2 days,  4:31,  1 user,  load average: 0.08, 0.03, 0.01\n"

_W = (
    " 08:31:42 up 2 days,  4:31,  1 user,  load average: 0.08, 0.03, 0.01\n"
    "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
    "{user}   pts/0    192.168.1.50     08:30    0.00s  0.01s  0.00s w\n"
)

_MOUNTS = (
    "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n"
    "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"
    "udev /dev devtmpfs rw,nosuid,relatime,size=1988140k,nr_inodes=497035,mode=755 0 0\n"
    "tmpfs /run tmpfs rw,nosuid,noexec,relatime,size=403912k,mode=755 0 0\n"
    "/dev/sda1 / ext4 rw,relatime,errors=remount-ro 0 0\n"
    "tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n"
    "tmpfs /tmp tmpfs rw,nosuid,nodev 0 0\n"
)

_CPUINFO = (
    "processor\t: 0\n"
    "vendor_id\t: GenuineIntel\n"
    "cpu family\t: 6\n"
    "model\t\t: 85\n"
    "model name\t: Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz\n"
    "cpu MHz\t\t: 2499.998\n"
    "cache size\t: 36608 KB\n"
    "bogomips\t: 4999.99\n"
    "\n"
)

_BUSYBOX_BANNER = (
    "BusyBox v1.30.1 (Ubuntu 1:1.30.1-4ubuntu6.4) multi-call binary.\n"
    "BusyBox is copyrighted by many authors between 1998-2015.\n"
    "Licensed under GPLv2. See source distribution for detailed\n"
    "copyright notices.\n"
    "\n"
    "Usage: busybox [function [arguments]...]\n"
    "   or: busybox --list[-full]\n"
    "   or: function [arguments]...\n"
    "\n"
    "\tBusyBox is a multi-call binary that combines many common Unix\n"
    "\tutilities into a single executable.\n"
)

_DF = (
    "Filesystem     1K-blocks    Used Available Use% Mounted on\n"
    "udev             1988140       0   1988140   0% /dev\n"
    "tmpfs             403912    1032    402880   1% /run\n"
    "/dev/sda1       40593708 6204312  34372952  16% /\n"
    "tmpfs            2019548       0   2019548   0% /dev/shm\n"
)

_FREE = (
    "              total        used        free      shared  buff/cache   available\n"
    "Mem:        4039100      412300     2718540        1032      908260     3380412\n"
    "Swap:             0           0           0\n"
)

# Directories of the emulated system. Each entry is (name, is_directory).
# The paths below name directories of that emulated system. Nothing is read
# from or written to the real filesystem, so the temporary directory warnings
# of the security linter do not apply to them.
_SYSTEM_TREE: Dict[str, List[Tuple[str, bool]]] = {
    "/": [
        (name, True)
        for name in "bin boot dev etc home lib lib64 media mnt opt proc root run sbin srv sys tmp usr var".split()
    ],
    "/bin": [(name, False) for name in "bash busybox cat chmod cp echo ls mkdir mv ps rm sh".split()],
    "/boot": [("grub", True), ("vmlinuz-5.4.0-150-generic", False)],
    "/dev": [("null", False), ("shm", True), ("urandom", False), ("zero", False)],
    "/dev/shm": [],  # nosec B108
    "/etc": [(name, False) for name in "hostname hosts passwd resolv.conf shadow".split()],
    "/home": [],
    "/media": [],
    "/mnt": [],
    "/opt": [],
    "/proc": [("cpuinfo", False), ("meminfo", False), ("mounts", False), ("version", False)],
    "/run": [],
    "/sbin": [(name, False) for name in "ifconfig init reboot".split()],
    "/srv": [],
    "/sys": [],
    "/tmp": [],  # nosec B108
    "/usr": [("bin", True), ("lib", True), ("local", True), ("sbin", True), ("share", True)],
    "/usr/bin": [(name, False) for name in "curl id tftp uptime wget whoami".split()],
    "/var": [("log", True), ("run", True), ("tmp", True), ("www", True)],
    "/var/log": [("auth.log", False), ("syslog", False)],
    "/var/run": [],
    "/var/tmp": [],  # nosec B108
    "/var/www": [("html", True)],
    "/var/www/html": [("index.html", False)],
}
_HOME_ENTRIES: List[Tuple[str, bool, int]] = [
    (".bash_history", False, 220),
    (".bashrc", False, 3771),
    (".profile", False, 0),
    (".ssh", True, 4096),
    ("Documents", True, 4096),
    ("Downloads", True, 4096),
]
# Directories a session may write into.
_WRITABLE_PREFIXES = ("/tmp", "/var/tmp", "/var/run", "/dev/shm", "/mnt")  # nosec B108

_SEPARATORS = re.compile(r"(\|\||&&|;|\||\n)")


class ShellSession:
    """State and command handling for one emulated login session."""

    def __init__(self, hostname: str, username: str, on_download: Optional[Callable[[Dict[str, str]], None]] = None):
        self.hostname = hostname
        self.username = username
        self.is_root = username == "root"
        self.home = "/root" if self.is_root else f"/home/{username}"
        self.cwd = self.home
        self._on_download = on_download
        # Files the session created, by absolute path, with their size.
        self._created: Dict[str, int] = {}
        self._started = datetime.now(timezone.utc)

    # -- prompt and paths ---------------------------------------------------

    def prompt(self) -> str:
        location = "~" + self.cwd[len(self.home) :] if self._inside(self.cwd, self.home) else self.cwd
        return f"{self.username}@{self.hostname}:{location}{'#' if self.is_root else '$'} "

    @staticmethod
    def _inside(path: str, parent: str) -> bool:
        return path == parent or path.startswith(parent.rstrip("/") + "/")

    def _resolve(self, path: str) -> str:
        if path == "~" or path.startswith("~/"):
            path = self.home + path[1:]
        return posixpath.normpath(posixpath.join(self.cwd, path))

    def _directory(self, path: str) -> Optional[List[Tuple[str, bool, int]]]:
        """Return the entries of a directory, or None when it does not exist."""
        if path == self.home:
            entries = list(_HOME_ENTRIES)
        elif path == "/home":
            entries = [] if self.is_root else [(self.username, True, 4096)]
        elif path in _SYSTEM_TREE:
            entries = [(name, is_dir, 4096 if is_dir else 1024) for name, is_dir in _SYSTEM_TREE[path]]
        elif self._inside(path, self.home) and posixpath.dirname(path) == self.home:
            name = posixpath.basename(path)
            if not any(entry[0] == name and entry[1] for entry in _HOME_ENTRIES):
                return None
            entries = []
        else:
            return None
        prefix = path.rstrip("/") + "/"
        for created, size in self._created.items():
            if created.startswith(prefix) and "/" not in created[len(prefix) :]:
                entries.append((created[len(prefix) :], False, size))
        return sorted(entries)

    def _is_file(self, path: str) -> bool:
        if path in self._created:
            return True
        parent = self._directory(posixpath.dirname(path)) or []
        return any(name == posixpath.basename(path) and not is_dir for name, is_dir, _ in parent)

    def _create(self, path: str, size: int = DOWNLOADED_FILE_SIZE) -> bool:
        """Record a file the session created. Returns False where writing is not possible."""
        parent = posixpath.dirname(path)
        writable = self._inside(parent, self.home) or any(self._inside(parent, prefix) for prefix in _WRITABLE_PREFIXES)
        if self._directory(parent) is None or not (writable or self.is_root):
            return False
        if path in self._created or len(self._created) < MAX_SESSION_FILES:
            self._created[path] = size
        return True

    # -- command lists ------------------------------------------------------

    def run(self, line: str) -> str:
        """Run a command line and return everything it would have printed."""
        output: List[str] = []
        status = 0
        operator = ";"
        pipeline: List[str] = []
        pieces = [piece for piece in _SEPARATORS.split(line) if piece is not None][: MAX_COMMANDS_PER_LINE * 2]
        pieces.append(";")
        for piece in pieces:
            if piece == "|":
                continue
            if piece not in ("||", "&&", ";", "\n"):
                pipeline.append(piece)
                continue
            if pipeline:
                should_run = (
                    operator in (";", "\n") or (operator == "&&" and status == 0) or (operator == "||" and status != 0)
                )
                if should_run:
                    text, status = self._run_pipeline(pipeline)
                    output.append(text)
            pipeline = []
            operator = piece
        return "".join(output)

    def _run_pipeline(self, stages: List[str]) -> Tuple[str, int]:
        text, status = self._run_simple(stages[0])
        for stage in stages[1:]:
            words = stage.split()
            name = posixpath.basename(words[0]) if words else ""
            if name == "busybox" and len(words) > 1:
                name, words = words[1], words[1:]
            if name in ("sh", "bash", "ash"):
                # The left side is fed to a shell; nothing is shown.
                text = ""
            elif name == "grep" and len(words) > 1:
                needle = words[-1].strip("'\"")
                text = "".join(row for row in text.splitlines(keepends=True) if needle in row)
                status = 0 if text else 1
            elif name in ("wc",):
                text = f"{len(text.splitlines())}\n"
            elif name in ("head", "tail", "cat", "sort", "uniq", "tee"):
                pass
            else:
                extra, status = self._run_simple(stage)
                text = extra
        return text, status

    def _run_simple(self, command: str) -> Tuple[str, int]:
        command = command.strip().strip("()").strip()
        if command.endswith("&"):
            command = command[:-1].strip()
        # Output redirected to a file is not shown; the file then exists.
        redirect = re.search(r"\s*\d?>>?\s*(\S+)\s*$", command)
        target = None
        if redirect and not redirect.group(1).startswith("&"):
            target = redirect.group(1)
            command = command[: redirect.start()].strip()
        elif redirect:
            command = command[: redirect.start()].strip()
        words = command.split()
        if not words:
            return "", 0
        text, status = self._dispatch(words, command)
        if target is not None and target != "/dev/null":
            if not self._create(self._resolve(target), size=len(text.encode())):
                return f"bash: {target}: Permission denied\n", 1
            return "", status
        if target == "/dev/null":
            return "", status
        return text, status

    # -- commands -----------------------------------------------------------

    def _dispatch(self, words: List[str], command: str) -> Tuple[str, int]:
        name = words[0]
        # Tools are often called by full path, as in /bin/busybox.
        if name.startswith("/") and posixpath.dirname(name) in ("/bin", "/sbin", "/usr/bin", "/usr/sbin"):
            name = posixpath.basename(name)
        lowered = command.lower()

        if name == "busybox":
            return self._busybox(words)
        if name == "cd":
            return self._cd(words)
        if name == "ls":
            return self._ls(words)
        if name == "pwd":
            return f"{self.cwd}\n", 0
        if name == "whoami":
            return f"{self.username}\n", 0
        if name == "id":
            numeric = 0 if self.is_root else 1000
            return (
                f"uid={numeric}({self.username}) gid={numeric}({self.username}) groups={numeric}({self.username})\n",
                0,
            )
        if name == "uname":
            return f"Linux {self.hostname} 5.4.0-150-generic #167-Ubuntu SMP x86_64 GNU/Linux\n", 0
        if name == "cat":
            return self._cat(words)
        if name == "ps":
            return _PS.format(user=self.username), 0
        if name == "ifconfig" or lowered.startswith("ip addr"):
            return _IFCONFIG, 0
        if name == "netstat":
            return _NETSTAT, 0
        if name == "hostname":
            return f"{self.hostname}\n", 0
        if name == "uptime":
            return _UPTIME, 0
        if name == "w" and len(words) == 1:
            return _W.format(user=self.username), 0
        if name == "who":
            return f"{self.username}   pts/0    2024-01-12 08:30 (192.168.1.50)\n", 0
        if name == "echo":
            return self._echo(words), 0
        if name in ("wget", "curl", "tftp", "ftpget"):
            return self._download(name, words)
        if name in ("chmod", "chown", "touch", "mkdir", "rm", "mv", "cp", "dd"):
            return self._file_tool(name, words)
        if name == "df":
            return _DF, 0
        if name == "free":
            return _FREE, 0
        if name == "nproc":
            return "1\n", 0
        if name == "mount":
            return "".join(
                f"{row.split()[0]} on {row.split()[1]} type {row.split()[2]} ({row.split()[3]})\n"
                for row in _MOUNTS.splitlines()
            ), 0
        if name == "which":
            found = [f"/usr/bin/{word}\n" for word in words[1:] if word in ("wget", "curl", "tftp", "id", "whoami")]
            found += [f"/bin/{word}\n" for word in words[1:] if word in ("sh", "bash", "busybox", "ls", "cat", "echo")]
            return "".join(found), 0 if found else 1
        if name in (
            "sh",
            "bash",
            "ash",
            "enable",
            "export",
            "unset",
            "set",
            "history",
            "sync",
            "sleep",
            "kill",
            "killall",
            "true",
            ":",
        ):
            return "", 0
        if name == "false":
            return "", 1
        if name.startswith("./") or name.startswith("/"):
            path = self._resolve(name)
            if self._is_file(path):
                # A program the session placed here; it produces nothing.
                return "", 0
            return f"bash: {name}: No such file or directory\n", 127
        return f"bash: {name}: command not found\n", 127

    def _busybox(self, words: List[str]) -> Tuple[str, int]:
        if len(words) == 1:
            return _BUSYBOX_BANNER, 0
        applet = words[1]
        text, status = self._dispatch(words[1:], " ".join(words[1:]))
        if status == 127 and "command not found" in text:
            # BusyBox reports unknown applets in its own words. Botnet loaders
            # send a made-up applet name and look for exactly this reply.
            return f"{applet}: applet not found\n", 127
        return text, status

    def _cd(self, words: List[str]) -> Tuple[str, int]:
        target = self._resolve(words[1]) if len(words) > 1 else self.home
        if self._directory(target) is None:
            reason = "Not a directory" if self._is_file(target) else "No such file or directory"
            return f"bash: cd: {words[1]}: {reason}\n", 1
        self.cwd = target
        return "", 0

    def _ls(self, words: List[str]) -> Tuple[str, int]:
        flags = "".join(word[1:] for word in words[1:] if word.startswith("-"))
        targets = [word for word in words[1:] if not word.startswith("-")] or ["."]
        long_format, show_hidden = "l" in flags, "a" in flags
        blocks: List[str] = []
        status = 0
        for target in targets:
            path = self._resolve(target)
            entries = self._directory(path)
            if entries is None:
                if self._is_file(path):
                    blocks.append(
                        self._ls_line(posixpath.basename(path), False, self._created.get(path, 1024), target)
                        if long_format
                        else f"{target}\n"
                    )
                else:
                    blocks.append(f"ls: cannot access '{target}': No such file or directory\n")
                    status = 2
                continue
            visible = [entry for entry in entries if show_hidden or not entry[0].startswith(".")]
            if long_format:
                rows = []
                if show_hidden:
                    rows.append(self._ls_line(".", True, 4096))
                    rows.append(self._ls_line("..", True, 4096, owner="root" if path in ("/", self.home) else None))
                rows.extend(self._ls_line(name, is_dir, size) for name, is_dir, size in visible)
                text = f"total {4 * len(rows)}\n" + "".join(rows)
            else:
                names = ([".", ".."] if show_hidden else []) + [name for name, _, _ in visible]
                text = "  ".join(names) + "\n" if names else ""
            blocks.append(f"{target}:\n{text}" if len(targets) > 1 else text)
        return "\n".join(blocks) if len(targets) > 1 else "".join(blocks), status

    def _ls_line(
        self, name: str, is_dir: bool, size: int, shown: Optional[str] = None, owner: Optional[str] = None
    ) -> str:
        owner = owner or (
            self.username if self._inside(self.cwd, self.home) or name in self._names_created() else "root"
        )
        mode = "drwxr-xr-x" if is_dir else ("-rw-------" if name == ".bash_history" else "-rw-r--r--")
        # Dates follow the clock, so a listing is not identical on every visit.
        stamp = (
            self._started
            if name in self._names_created() or name == "."
            else self._started - timedelta(days=2, hours=3)
        )
        return (
            f"{mode}  {2 if is_dir else 1} {owner} {owner} {size:>5} {stamp.strftime('%b %d %H:%M')} {shown or name}\n"
        )

    def _names_created(self) -> List[str]:
        return [posixpath.basename(path) for path in self._created]

    def _cat(self, words: List[str]) -> Tuple[str, int]:
        output: List[str] = []
        status = 0
        for word in words[1:]:
            if word.startswith("-"):
                continue
            path = self._resolve(word)
            if path == "/etc/passwd":
                output.append(
                    _PASSWD.format(extra_user="" if self.is_root else _PASSWD_USER_LINE.format(user=self.username))
                )
            elif path == "/etc/shadow":
                output.append("cat: /etc/shadow: Permission denied\n")
                status = 1
            elif path == "/etc/hostname":
                output.append(f"{self.hostname}\n")
            elif path == "/proc/mounts":
                output.append(_MOUNTS)
            elif path == "/proc/cpuinfo":
                output.append(_CPUINFO)
            elif path == "/proc/version":
                output.append(
                    "Linux version 5.4.0-150-generic (buildd@lcy02-amd64-103) (gcc version 9.4.0) #167-Ubuntu SMP\n"
                )
            elif self._directory(path) is not None:
                output.append(f"cat: {word}: Is a directory\n")
                status = 1
            elif self._is_file(path):
                # Contents of other files are not emulated.
                pass
            else:
                output.append(f"cat: {word}: No such file or directory\n")
                status = 1
        return "".join(output), status

    @staticmethod
    def _echo(words: List[str]) -> str:
        arguments = words[1:]
        newline, escapes = True, False
        while arguments and re.fullmatch(r"-[neE]+", arguments[0]):
            newline = newline and "n" not in arguments[0]
            escapes = escapes or "e" in arguments[0]
            arguments = arguments[1:]
        text = " ".join(arguments)
        if len(text) >= 2 and text[0] == text[-1] and text[0] in "'\"":
            text = text[1:-1]
        if escapes:
            # Loaders print a marker with hexadecimal escapes and wait for it.
            text = re.sub(r"\\x([0-9a-fA-F]{1,2})", lambda match: chr(int(match.group(1), 16)), text)
            text = text.replace("\\n", "\n").replace("\\t", "\t").replace("\\r", "\r").replace("\\\\", "\\")
        return text + ("\n" if newline else "")

    def _file_tool(self, name: str, words: List[str]) -> Tuple[str, int]:
        operands = [word for word in words[1:] if not word.startswith("-") and "=" not in word]
        if name in ("touch", "mkdir"):
            for operand in operands:
                if not self._create(self._resolve(operand), size=0):
                    return (
                        f"{name}: cannot {'touch' if name == 'touch' else 'create directory'} '{operand}': Permission denied\n",
                        1,
                    )
            return "", 0
        if name in ("cp", "mv") and len(operands) >= 2:
            destination = self._resolve(operands[-1])
            if self._directory(destination) is not None:
                destination = posixpath.join(destination, posixpath.basename(operands[0]))
            if not self._create(destination):
                return f"{name}: cannot create regular file '{operands[-1]}': Permission denied\n", 1
            return "", 0
        if name == "rm":
            for operand in operands:
                self._created.pop(self._resolve(operand), None)
            return "", 0
        if name == "chmod" and len(operands) >= 2:
            missing = [
                operand
                for operand in operands[1:]
                if not self._is_file(self._resolve(operand)) and self._directory(self._resolve(operand)) is None
            ]
            if missing:
                return f"chmod: cannot access '{missing[0]}': No such file or directory\n", 1
        return "", 0

    # -- download emulation -------------------------------------------------

    def _download(self, tool: str, words: List[str]) -> Tuple[str, int]:
        """Record a requested transfer and print what a successful one prints.

        No connection is made. The sensor must never fetch an address that an
        intruder supplies: it would run their request from this network and
        reveal the sensor to them.
        """
        arguments = words[1:]
        url = next(
            (word.strip("'\"") for word in arguments if re.match(r"(?i)^(https?|ftp|tftp)://", word.strip("'\""))), None
        )
        # The option that names the local file differs per tool. For curl,
        # -O takes no value and keeps the remote name.
        output_name = None
        for flag in {"wget": ("-O",), "curl": ("-o",), "tftp": ("-l", "-r")}.get(tool, ()):
            if flag in arguments and arguments.index(flag) + 1 < len(arguments):
                candidate = arguments[arguments.index(flag) + 1]
                if not candidate.startswith("-"):
                    output_name = output_name or candidate

        if tool in ("tftp", "ftpget") and url is None:
            # These take a host and file names instead of an address.
            valued = {"tftp": ("-l", "-r", "-b"), "ftpget": ("-u", "-p", "-P")}[tool]
            positional: List[str] = []
            option_values: Dict[str, str] = {}
            index = 0
            while index < len(arguments):
                word = arguments[index]
                if word in valued and index + 1 < len(arguments):
                    option_values[word] = arguments[index + 1]
                    index += 2
                    continue
                if not word.startswith("-"):
                    positional.append(word)
                index += 1
            if tool == "tftp":
                remote = (
                    option_values.get("-r")
                    or option_values.get("-l")
                    or (positional[-1] if len(positional) > 1 else None)
                )
                output_name = option_values.get("-l") or remote
            else:
                remote = positional[2] if len(positional) > 2 else (positional[1] if len(positional) > 1 else None)
                output_name = positional[1] if len(positional) > 1 else None
            if positional and remote:
                url = f"{'tftp' if tool == 'tftp' else 'ftp'}://{positional[0]}/{remote.lstrip('/')}"
        if url is None:
            if tool == "wget":
                return "wget: missing URL\nUsage: wget [OPTION]... [URL]...\n\nTry `wget --help' for more options.\n", 1
            if tool == "curl":
                return "curl: try 'curl --help' or 'curl --manual' for more information\n", 2
            return (
                f"BusyBox v1.30.1 (Ubuntu 1:1.30.1-4ubuntu6.4) multi-call binary.\n\nUsage: {tool} [OPTIONS] HOST [PORT]\n",
                1,
            )

        parts = urlsplit(url)
        host = parts.hostname or ""
        filename = output_name or posixpath.basename(parts.path) or "index.html"
        if filename == "-" or (tool == "curl" and output_name is None and "-O" not in arguments):
            # The body goes to the terminal and no file is written.
            filename = ""
        saved_as = self._resolve(filename) if filename else ""
        if self._on_download is not None:
            self._on_download({"tool": tool, "url": url[:2000], "host": host[:255], "saved_as": saved_as[:500]})

        try:
            ipaddress.ip_address(host)
            resolvable = True
        except ValueError:
            # Names are not looked up, so a name behaves as if it did not resolve.
            resolvable = False
        if not resolvable:
            if tool == "wget":
                return f"wget: unable to resolve host address '{host}'\n", 4
            if tool == "curl":
                return f"curl: (6) Could not resolve host: {host}\n", 6
            return f"{tool}: bad address '{host}'\n", 1

        if saved_as and not self._create(saved_as):
            return f"{tool}: {filename}: Permission denied\n", 1
        size = DOWNLOADED_FILE_SIZE
        if tool == "wget":
            if "-q" in arguments:
                return "", 0
            now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            port = parts.port or (443 if parts.scheme == "https" else 80)
            return (
                f"--{now}--  {url}\n"
                f"Connecting to {host}:{port}... connected.\n"
                "HTTP request sent, awaiting response... 200 OK\n"
                f"Length: {size} (1.8K) [application/octet-stream]\n"
                f"Saving to: '{filename}'\n\n"
                "     0K .                                                     100% 4.21M=0s\n\n"
                f"{now} (4.21 MB/s) - '{filename}' saved [{size}/{size}]\n\n"
            ), 0
        if tool == "curl":
            if not saved_as:
                return "", 0
            if any(re.fullmatch(r"-[a-zA-Z]*s[a-zA-Z]*", word) for word in arguments):
                return "", 0
            return (
                "  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n"
                "                                 Dload  Upload   Total   Spent    Left  Speed\n"
                f"100  {size}  100  {size}    0     0  18420      0 --:--:-- --:--:-- --:--:-- 18420\n"
            ), 0
        return "", 0
