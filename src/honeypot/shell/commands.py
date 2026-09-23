"""
Fake shell command implementations.

CRITICAL SECURITY:
- These functions NEVER execute anything on the host system
- All operations are simulated in Python
- All filesystem access is through the VirtualFilesystem
- No subprocess, os.system, eval, or exec calls
"""

import random
from datetime import datetime, timezone
from typing import Any

from honeypot.filesystem.virtual_fs import VirtualFilesystem
from honeypot.shell.parser import ParsedCommand


class FakeShell:
    """
    A completely fake shell that simulates commands.

    SECURITY: This shell is entirely simulated.
    It cannot execute anything on the host system.
    """

    def __init__(
        self,
        filesystem: VirtualFilesystem,
        hostname: str = "webserver-prod-01",
        username: str = "admin",
    ) -> None:
        """Initialize the fake shell."""
        self.filesystem = filesystem
        self.hostname = hostname
        self.username = username
        self.current_dir = f"/home/{username}" if username != "root" else "/root"
        self.history: list[str] = []
        self.env = {
            "USER": username,
            "HOME": self.current_dir,
            "SHELL": "/bin/bash",
            "PWD": self.current_dir,
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "LANG": "en_US.UTF-8",
            "TERM": "xterm-256color",
            "HOSTNAME": hostname,
            "LOGNAME": username,
        }

    def execute(self, parsed: ParsedCommand) -> tuple[str, int]:
        """
        Execute a parsed command.

        Returns (output, exit_code).

        SECURITY: This dispatches to safe Python functions only.
        No commands are executed on the host system.
        """
        if not parsed.is_valid:
            return parsed.error or "Invalid command", 1

        # Record in history
        self.history.append(parsed.raw_input)

        command = parsed.command.lower()
        args = parsed.arguments

        # Dispatch to safe command handlers
        handlers: dict[str, Any] = {
            "pwd": self._cmd_pwd,
            "ls": self._cmd_ls,
            "cd": self._cmd_cd,
            "cat": self._cmd_cat,
            "echo": self._cmd_echo,
            "whoami": self._cmd_whoami,
            "id": self._cmd_id,
            "uname": self._cmd_uname,
            "hostname": self._cmd_hostname,
            "date": self._cmd_date,
            "ps": self._cmd_ps,
            "env": self._cmd_env,
            "history": self._cmd_history,
            "which": self._cmd_which,
            "find": self._cmd_find,
            "grep": self._cmd_grep,
            "head": self._cmd_head,
            "tail": self._cmd_tail,
            "touch": self._cmd_touch,
            "mkdir": self._cmd_mkdir,
            "rm": self._cmd_rm,
            "df": self._cmd_df,
            "free": self._cmd_free,
            "uptime": self._cmd_uptime,
            "w": self._cmd_w,
            "last": self._cmd_last,
            "exit": self._cmd_exit,
            "quit": self._cmd_exit,
            "clear": self._cmd_clear,
            "help": self._cmd_help,
        }

        handler = handlers.get(command)
        if handler:
            try:
                return handler(args)
            except Exception as e:
                return f"Error executing command: {e}", 1

        # Unsupported command
        return f"bash: {command}: command not found", 127

    def _cmd_pwd(self, args: list[str]) -> tuple[str, int]:
        """Print working directory."""
        return self.current_dir, 0

    def _cmd_ls(self, args: list[str]) -> tuple[str, int]:
        """List directory contents."""
        # Parse options
        show_all = "-a" in args or "--all" in args
        long_format = "-l" in args

        # Get target directory
        target = "."
        non_flag_args = [a for a in args if not a.startswith("-")]
        if non_flag_args:
            target = non_flag_args[0]

        # Resolve path
        if target == ".":
            target = self.current_dir
        elif not target.startswith("/"):
            target = f"{self.current_dir.rstrip('/')}/{target}"

        # List directory
        entries = self.filesystem.list_directory(target, self.current_dir)

        if entries is None:
            return f"ls: cannot access '{target}': No such file or directory", 1

        if long_format:
            lines = []
            for entry in entries:
                if not show_all and entry["name"].startswith("."):
                    continue
                size = str(entry["size"]).rjust(8)
                perms = entry["permissions"]
                owner = entry["owner"].ljust(8)
                group = entry["group"].ljust(8)
                mtime = entry["modified"].strftime("%b %d %H:%M")
                name = entry["name"]
                dtype = "d" if entry["type"] == "directory" else "-"
                lines.append(f"{dtype}{perms} 1 {owner} {group} {size} {mtime} {name}")
            return "\n".join(lines), 0
        else:
            names = []
            for entry in entries:
                if not show_all and entry["name"].startswith("."):
                    continue
                names.append(entry["name"])
            return "  ".join(names), 0

    def _cmd_cd(self, args: list[str]) -> tuple[str, int]:
        """Change directory."""
        if not args:
            # cd with no args goes to home
            self.current_dir = self.env["HOME"]
            self.env["PWD"] = self.current_dir
            return "", 0

        target = args[0]

        # Handle special cases
        if target == "~":
            target = self.env["HOME"]
        elif target == "-":
            target = self.env.get("OLDPWD", self.current_dir)

        # Resolve path
        if not target.startswith("/"):
            target = f"{self.current_dir.rstrip('/')}/{target}"

        # Normalize
        parts = []
        for part in target.split("/"):
            if part == "..":
                if parts:
                    parts.pop()
            elif part and part != ".":
                parts.append(part)
        target = "/" + "/".join(parts)

        # Check if directory exists
        if not self.filesystem.exists(target):
            return f"bash: cd: {args[0]}: No such file or directory", 1

        if not self.filesystem.is_directory(target):
            return f"bash: cd: {args[0]}: Not a directory", 1

        # Update state
        self.env["OLDPWD"] = self.current_dir
        self.current_dir = target
        self.env["PWD"] = target

        return "", 0

    def _cmd_cat(self, args: list[str]) -> tuple[str, int]:
        """Concatenate and print files."""
        if not args:
            return "cat: missing operand", 1

        outputs = []
        for filename in args:
            content = self.filesystem.read_file(filename, self.current_dir)
            if content is None:
                return f"cat: {filename}: No such file or directory", 1

            try:
                outputs.append(content.decode("utf-8", errors="replace"))
            except Exception:
                outputs.append(content.decode("latin-1"))

        return "".join(outputs), 0

    def _cmd_echo(self, args: list[str]) -> tuple[str, int]:
        """Print arguments."""
        # Handle escape sequences
        text = " ".join(args)
        if text.startswith("-e "):
            text = text[3:]
            text = text.replace("\\n", "\n").replace("\\t", "\t")
        return text, 0

    def _cmd_whoami(self, args: list[str]) -> tuple[str, int]:
        """Print current username."""
        return self.username, 0

    def _cmd_id(self, args: list[str]) -> tuple[str, int]:
        """Print user and group IDs."""
        uid = 1000 if self.username != "root" else 0
        gid = 1000 if self.username != "root" else 0
        groups = "1000(admin)" if self.username != "root" else "0(root)"
        return f"uid={uid}({self.username}) gid={gid}({self.username}) groups={groups}", 0

    def _cmd_uname(self, args: list[str]) -> tuple[str, int]:
        """Print system information."""
        if "-a" in args:
            return f"Linux {self.hostname} 5.15.0-76-generic #83-Ubuntu SMP Thu Jun 15 19:16:32 UTC 2023 x86_64 GNU/Linux", 0
        if "-r" in args:
            return "5.15.0-76-generic", 0
        if "-m" in args:
            return "x86_64", 0
        if "-n" in args:
            return self.hostname, 0
        return "Linux", 0

    def _cmd_hostname(self, args: list[str]) -> tuple[str, int]:
        """Print hostname."""
        return self.hostname, 0

    def _cmd_date(self, args: list[str]) -> tuple[str, int]:
        """Print current date and time."""
        now = datetime.now(timezone.utc)
        if "+" in " ".join(args):
            # Handle format string (simplified)
            return now.strftime("%a %b %d %H:%M:%S UTC %Y"), 0
        return now.strftime("%c"), 0

    def _cmd_ps(self, args: list[str]) -> tuple[str, int]:
        """List processes."""
        if "aux" in " ".join(args) or "-ef" in " ".join(args):
            return (
                "USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
                "root         1  0.0  0.1 169424 11200 ?        Ss   Sep15   0:01 /sbin/init\n"
                "root         2  0.0  0.0      0     0 ?        S    Sep15   0:00 [kthreadd]\n"
                "root       123  0.0  0.2 123456 23456 ?        Ss   Sep15   0:05 /usr/sbin/sshd\n"
                f"{self.username}   456  0.0  0.1  54321 12345 pts/0    Ss   10:00   0:00 -bash\n"
                f"{self.username}   789  0.0  0.0  12345  5678 pts/0    R+   10:05   0:00 ps aux\n"
            ), 0
        return (
            "  PID TTY          TIME CMD\n"
            f"  456 pts/0    00:00:00 bash\n"
            f"  789 pts/0    00:00:00 ps\n"
        ), 0

    def _cmd_env(self, args: list[str]) -> tuple[str, int]:
        """Print environment variables."""
        lines = [f"{k}={v}" for k, v in sorted(self.env.items())]
        return "\n".join(lines), 0

    def _cmd_history(self, args: list[str]) -> tuple[str, int]:
        """Print command history."""
        lines = []
        for i, cmd in enumerate(self.history, 1):
            lines.append(f"  {i}  {cmd}")
        return "\n".join(lines), 0

    def _cmd_which(self, args: list[str]) -> tuple[str, int]:
        """Show command location."""
        if not args:
            return "", 1

        results = []
        for cmd in args:
            # Simulate standard command locations
            if cmd in ["ls", "cat", "echo", "pwd", "cd", "mkdir", "rm", "touch"]:
                results.append(f"/bin/{cmd}")
            elif cmd in ["ps", "df", "free", "w", "last"]:
                results.append(f"/usr/bin/{cmd}")
            else:
                return "", 1

        return "\n".join(results), 0

    def _cmd_find(self, args: list[str]) -> tuple[str, int]:
        """Find files."""
        start_path = "."
        name_pattern = None

        i = 0
        while i < len(args):
            if args[i] == "-name" and i + 1 < len(args):
                name_pattern = args[i + 1]
                i += 2
            elif not args[i].startswith("-"):
                start_path = args[i]
                i += 1
            else:
                i += 1

        results = self.filesystem.find(start_path, name_pattern, self.current_dir)
        return "\n".join(results), 0

    def _cmd_grep(self, args: list[str]) -> tuple[str, int]:
        """Search for patterns (simulated)."""
        # Simplified grep - just acknowledge the command
        return "", 0

    def _cmd_head(self, args: list[str]) -> tuple[str, int]:
        """Print first lines of file."""
        if not args:
            return "head: missing operand", 1

        filename = args[-1]
        lines = 10

        if "-n" in args:
            idx = args.index("-n")
            if idx + 1 < len(args):
                try:
                    lines = int(args[idx + 1])
                except ValueError:
                    pass

        content = self.filesystem.read_file(filename, self.current_dir)
        if content is None:
            return f"head: cannot open '{filename}' for reading: No such file or directory", 1

        text = content.decode("utf-8", errors="replace")
        result_lines = text.split("\n")[:lines]
        return "\n".join(result_lines), 0

    def _cmd_tail(self, args: list[str]) -> tuple[str, int]:
        """Print last lines of file."""
        if not args:
            return "tail: missing operand", 1

        filename = args[-1]
        lines = 10

        if "-n" in args:
            idx = args.index("-n")
            if idx + 1 < len(args):
                try:
                    lines = int(args[idx + 1])
                except ValueError:
                    pass

        content = self.filesystem.read_file(filename, self.current_dir)
        if content is None:
            return f"tail: cannot open '{filename}' for reading: No such file or directory", 1

        text = content.decode("utf-8", errors="replace")
        result_lines = text.split("\n")[-lines:]
        return "\n".join(result_lines), 0

    def _cmd_touch(self, args: list[str]) -> tuple[str, int]:
        """Create empty file or update timestamp."""
        if not args:
            return "touch: missing file operand", 1

        for filename in args:
            resolved = filename
            if not filename.startswith("/"):
                resolved = f"{self.current_dir.rstrip('/')}/{filename}"

            if not self.filesystem.exists(resolved):
                self.filesystem.write_file(filename, b"", self.current_dir)

        return "", 0

    def _cmd_mkdir(self, args: list[str]) -> tuple[str, int]:
        """Create directory."""
        if not args:
            return "mkdir: missing operand", 1

        for dirname in args:
            if not self.filesystem.create_directory(dirname, self.current_dir):
                return f"mkdir: cannot create directory '{dirname}': File exists or parent not found", 1

        return "", 0

    def _cmd_rm(self, args: list[str]) -> tuple[str, int]:
        """Remove files."""
        if not args:
            return "rm: missing operand", 1

        recursive = "-r" in args or "-rf" in args or "-fr" in args
        force = "-f" in args or "-rf" in args or "-fr" in args

        for filename in args:
            if filename.startswith("-"):
                continue

            if not self.filesystem.remove(filename, self.current_dir):
                if not force:
                    return f"rm: cannot remove '{filename}': No such file or directory", 1

        return "", 0

    def _cmd_df(self, args: list[str]) -> tuple[str, int]:
        """Report filesystem disk space."""
        if "-h" in args:
            return (
                "Filesystem      Size  Used Avail Use% Mounted on\n"
                "/dev/sda1        50G   15G   33G  32% /\n"
                "tmpfs           2.0G     0  2.0G   0% /dev/shm\n"
            ), 0
        return (
            "Filesystem     1K-blocks     Used Available Use% Mounted on\n"
            "/dev/sda1       52428800 15728640  36700160  32% /\n"
        ), 0

    def _cmd_free(self, args: list[str]) -> tuple[str, int]:
        """Display memory usage."""
        if "-h" in args:
            return (
                "              total        used        free      shared  buff/cache   available\n"
                "Mem:          3.8Gi       1.2Gi       1.8Gi       256Mi       800Mi       2.2Gi\n"
                "Swap:         2.0Gi          0B       2.0Gi\n"
            ), 0
        return (
            "              total        used        free      shared  buff/cache   available\n"
            "Mem:        4016128     1257472     1884160      262144       878336     2301952\n"
            "Swap:       2097148           0     2097148\n"
        ), 0

    def _cmd_uptime(self, args: list[str]) -> tuple[str, int]:
        """Show system uptime."""
        days = random.randint(0, 30)
        hours = random.randint(0, 23)
        mins = random.randint(0, 59)
        users = random.randint(1, 5)
        load1 = round(random.uniform(0.0, 2.0), 2)
        load5 = round(random.uniform(0.0, 1.5), 2)
        load15 = round(random.uniform(0.0, 1.0), 2)
        return (
            f" {datetime.now().strftime('%H:%M:%S')} up {days} days, {hours:02d}:{mins:02d}, "
            f"{users} user, load average: {load1}, {load5}, {load15}"
        ), 0

    def _cmd_w(self, args: list[str]) -> tuple[str, int]:
        """Show logged-in users."""
        now = datetime.now()
        return (
            f" {now.strftime('%H:%M:%S')} up 5 days, 12:34,  2 users,  load average: 0.15, 0.10, 0.05\n"
            "USER     TTY        FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
            f"{self.username} pts/0    192.168.1.100    {now.strftime('%H:%M')}    0.00s  0.05s  0.00s w\n"
        ), 0

    def _cmd_last(self, args: list[str]) -> tuple[str, int]:
        """Show login history."""
        return (
            f"{self.username} pts/0        192.168.1.100    Sat Sep 15 10:23   still logged in\n"
            "root     pts/0        192.168.1.50     Fri Sep 14 14:12 - 14:15  (00:03)\n"
            "reboot   system boot  5.15.0-76-generi Fri Sep 14 06:00   still running\n"
            "\n"
            "wtmp begins Fri Sep 14 06:00:01 2023\n"
        ), 0

    def _cmd_exit(self, args: list[str]) -> tuple[str, int]:
        """Exit the shell."""
        return "logout", 0

    def _cmd_clear(self, args: list[str]) -> tuple[str, int]:
        """Clear screen."""
        return "\033[2J\033[H", 0

    def _cmd_help(self, args: list[str]) -> tuple[str, int]:
        """Show help."""
        return (
            "Built-in commands:\n"
            "  pwd, ls, cd, cat, echo, whoami, id, uname, hostname, date\n"
            "  ps, env, history, which, find, grep, head, tail\n"
            "  touch, mkdir, rm, df, free, uptime, w, last\n"
            "  exit, quit, clear, help\n"
        ), 0

    def get_prompt(self) -> str:
        """Get the shell prompt string."""
        if self.username == "root":
            return f"root@{self.hostname}:~# "
        cwd = self.current_dir
        if cwd.startswith(f"/home/{self.username}"):
            cwd = "~" + cwd[len(f"/home/{self.username}"):]
        return f"{self.username}@{self.hostname}:{cwd}$ "
