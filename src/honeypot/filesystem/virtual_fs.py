"""
Virtual filesystem implementation.

CRITICAL SECURITY NOTES:
- This filesystem is ENTIRELY in-memory and synthetic
- NO operations access the real host filesystem
- ALL paths are normalized and validated
- Path traversal attacks are prevented
- This module NEVER uses os.path operations on real paths
"""

import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import PurePosixPath
from typing import Any


@dataclass
class VirtualNode:
    """Base class for filesystem nodes."""

    name: str
    permissions: str = "rw-r--r--"
    owner: str = "root"
    group: str = "root"
    modified_time: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    accessed_time: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class VirtualFile(VirtualNode):
    """A virtual file with content."""

    content: bytes = b""
    permissions: str = "rw-r--r--"


@dataclass
class VirtualDirectory(VirtualNode):
    """A virtual directory."""

    children: dict[str, VirtualNode] = field(default_factory=dict)
    permissions: str = "rwxr-xr-x"


class VirtualFilesystem:
    """
    A completely synthetic in-memory filesystem.

    SECURITY: This filesystem is isolated from the host system.
    No operations here touch the real filesystem.
    """

    def __init__(
        self,
        hostname: str = "webserver-prod-01",
        os_version: str = "Ubuntu 22.04.3 LTS",
    ) -> None:
        """Initialize the virtual filesystem with fake content."""
        self.hostname = hostname
        self.os_version = os_version
        self._root = VirtualDirectory(name="/")
        self._setup_default_filesystem()

    def _setup_default_filesystem(self) -> None:
        """Create the default fake filesystem structure."""
        # Create directory structure
        self._mkdir("/bin")
        self._mkdir("/etc")
        self._mkdir("/home")
        self._mkdir("/home/admin")
        self._mkdir("/tmp")
        self._mkdir("/var")
        self._mkdir("/var/log")
        self._mkdir("/var/www")
        self._mkdir("/usr")
        self._mkdir("/usr/bin")
        self._mkdir("/root")

        # Create fake files
        self._create_file("/etc/hostname", f"{self.hostname}\n")
        self._create_file(
            "/etc/hosts",
            "127.0.0.1   localhost\n"
            "127.0.1.1   {self.hostname}\n"
            "::1         localhost ip6-localhost ip6-loopback\n",
        )
        self._create_file(
            "/etc/os-release",
            'PRETTY_NAME="Ubuntu 22.04.3 LTS"\n'
            'NAME="Ubuntu"\n'
            'VERSION_ID="22.04"\n'
            'VERSION="22.04.3 LTS (Jammy Jellyfish)"\n'
            'ID=ubuntu\n'
            'ID_LIKE=debian\n'
            'HOME_URL="https://www.ubuntu.com/"\n',
        )
        self._create_file(
            "/etc/passwd",
            "root:x:0:0:root:/root:/bin/bash\n"
            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
            "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
            "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
            "sync:x:4:65534:sync:/bin:/bin/sync\n"
            "games:x:5:60:games:/usr/games:/usr/sbin/nologin\n"
            "man:x:6:12:man:/var/cache/man:/usr/sbin/nologin\n"
            "lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin\n"
            "mail:x:8:8:mail:/var/mail:/usr/sbin/nologin\n"
            "news:x:9:9:news:/var/spool/news:/usr/sbin/nologin\n"
            "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
            "admin:x:1000:1000:Admin User:/home/admin:/bin/bash\n",
        )
        self._create_file(
            "/etc/shadow",
            "root:*:19000:0:99999:7:::\n"
            "daemon:*:19000:0:99999:7:::\n"
            "admin:*:19000:0:99999:7:::\n",
        )
        self._create_file(
            "/var/log/auth.log",
            "Sep 15 10:23:45 webserver sshd[1234]: Accepted password for admin from 192.168.1.100 port 52431 ssh2\n"
            "Sep 15 10:25:12 webserver sudo: admin : TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/bin/ls\n",
        )

        # Home directory files
        self._create_file(
            "/home/admin/.bash_history",
            "ls -la\n"
            "cd /var/www\n"
            "cat /etc/passwd\n"
            "sudo -l\n"
            "ps aux\n"
            "netstat -tunlp\n",
            owner="admin",
            group="admin",
        )
        self._create_file(
            "/home/admin/notes.txt",
            "TODO:\n"
            "- Update Apache to latest version\n"
            "- Check SSL certificate expiry\n"
            "- Review firewall rules\n",
            owner="admin",
            group="admin",
        )

        # Web content
        self._create_file(
            "/var/www/html/index.html",
            "<!DOCTYPE html>\n"
            "<html><head><title>Welcome</title></head>\n"
            "<body><h1>It works!</h1></body></html>\n",
            owner="www-data",
            group="www-data",
        )

    def _normalize_path(self, path: str) -> str:
        """
        Normalize and validate a path.

        SECURITY: This method prevents path traversal attacks.
        """
        if not path:
            return "/"

        # Remove null bytes
        path = path.replace("\x00", "")

        # Use PurePosixPath for safe path manipulation
        try:
            pure_path = PurePosixPath(path)
        except Exception:
            return "/"

        # Get the normalized path as string
        normalized = str(pure_path)

        # Additional safety checks
        if ".." in normalized:
            # Re-normalize to resolve any remaining ..
            parts = []
            for part in normalized.split("/"):
                if part == "..":
                    if parts:
                        parts.pop()
                elif part and part != ".":
                    parts.append(part)
            normalized = "/" + "/".join(parts)

        # Ensure path starts with /
        if not normalized.startswith("/"):
            normalized = "/" + normalized

        return normalized or "/"

    def _resolve_path(self, path: str, current_dir: str = "/") -> str:
        """Resolve a relative path against current directory."""
        if path.startswith("/"):
            return self._normalize_path(path)

        # Combine with current directory
        combined = f"{current_dir.rstrip('/')}/{path}"
        return self._normalize_path(combined)

    def _get_node(self, path: str) -> VirtualNode | None:
        """Get a node by absolute path."""
        normalized = self._normalize_path(path)

        if normalized == "/":
            return self._root

        parts = [p for p in normalized.split("/") if p]
        current = self._root

        for part in parts:
            if not isinstance(current, VirtualDirectory):
                return None
            if part not in current.children:
                return None
            current = current.children[part]

        return current

    def _create_file(
        self,
        path: str,
        content: str | bytes,
        owner: str = "root",
        group: str = "root",
        permissions: str = "rw-r--r--",
    ) -> bool:
        """Create a file in the virtual filesystem."""
        normalized = self._normalize_path(path)
        parent_path = str(PurePosixPath(normalized).parent)
        filename = PurePosixPath(normalized).name

        parent = self._get_node(parent_path)
        if not isinstance(parent, VirtualDirectory):
            return False

        content_bytes = content.encode() if isinstance(content, str) else content
        parent.children[filename] = VirtualFile(
            name=filename,
            content=content_bytes,
            owner=owner,
            group=group,
            permissions=permissions,
        )
        return True

    def _mkdir(self, path: str, owner: str = "root", group: str = "root") -> bool:
        """Create a directory in the virtual filesystem."""
        normalized = self._normalize_path(path)
        parent_path = str(PurePosixPath(normalized).parent)
        dirname = PurePosixPath(normalized).name

        if normalized == "/":
            return True

        parent = self._get_node(parent_path)
        if not isinstance(parent, VirtualDirectory):
            return False

        parent.children[dirname] = VirtualDirectory(
            name=dirname,
            owner=owner,
            group=group,
        )
        return True

    def read_file(self, path: str, current_dir: str = "/") -> bytes | None:
        """
        Read a file from the virtual filesystem.

        SECURITY: This only reads from the in-memory virtual filesystem,
        never from the real host filesystem.
        """
        resolved = self._resolve_path(path, current_dir)
        node = self._get_node(resolved)

        if isinstance(node, VirtualFile):
            node.accessed_time = datetime.now(timezone.utc)
            return node.content

        return None

    def write_file(
        self,
        path: str,
        content: bytes,
        current_dir: str = "/",
    ) -> bool:
        """Write to a file in the virtual filesystem."""
        resolved = self._resolve_path(path, current_dir)
        node = self._get_node(resolved)

        if isinstance(node, VirtualFile):
            node.content = content
            node.modified_time = datetime.now(timezone.utc)
            return True

        # Create new file if parent directory exists
        parent_path = str(PurePosixPath(resolved).parent)
        parent = self._get_node(parent_path)

        if isinstance(parent, VirtualDirectory):
            filename = PurePosixPath(resolved).name
            parent.children[filename] = VirtualFile(
                name=filename,
                content=content,
            )
            return True

        return False

    def list_directory(self, path: str, current_dir: str = "/") -> list[dict[str, Any]] | None:
        """List contents of a directory."""
        resolved = self._resolve_path(path, current_dir)
        node = self._get_node(resolved)

        if not isinstance(node, VirtualDirectory):
            return None

        result = []
        for name, child in node.children.items():
            entry = {
                "name": name,
                "type": "directory" if isinstance(child, VirtualDirectory) else "file",
                "permissions": child.permissions,
                "owner": child.owner,
                "group": child.group,
                "size": len(child.content) if isinstance(child, VirtualFile) else 4096,
                "modified": child.modified_time,
            }
            result.append(entry)

        return result

    def stat(self, path: str, current_dir: str = "/") -> dict[str, Any] | None:
        """Get file/directory stats."""
        resolved = self._resolve_path(path, current_dir)
        node = self._get_node(resolved)

        if node is None:
            return None

        return {
            "name": node.name,
            "type": "directory" if isinstance(node, VirtualDirectory) else "file",
            "permissions": node.permissions,
            "owner": node.owner,
            "group": node.group,
            "size": len(node.content) if isinstance(node, VirtualFile) else 4096,
            "modified": node.modified_time,
            "accessed": node.accessed_time,
        }

    def exists(self, path: str, current_dir: str = "/") -> bool:
        """Check if path exists."""
        resolved = self._resolve_path(path, current_dir)
        return self._get_node(resolved) is not None

    def is_directory(self, path: str, current_dir: str = "/") -> bool:
        """Check if path is a directory."""
        resolved = self._resolve_path(path, current_dir)
        node = self._get_node(resolved)
        return isinstance(node, VirtualDirectory)

    def is_file(self, path: str, current_dir: str = "/") -> bool:
        """Check if path is a file."""
        resolved = self._resolve_path(path, current_dir)
        node = self._get_node(resolved)
        return isinstance(node, VirtualFile)

    def create_directory(self, path: str, current_dir: str = "/") -> bool:
        """Create a new directory."""
        resolved = self._resolve_path(path, current_dir)
        return self._mkdir(resolved)

    def remove(self, path: str, current_dir: str = "/") -> bool:
        """Remove a file or empty directory."""
        resolved = self._resolve_path(path, current_dir)
        parent_path = str(PurePosixPath(resolved).parent)
        name = PurePosixPath(resolved).name

        parent = self._get_node(parent_path)
        if not isinstance(parent, VirtualDirectory):
            return False

        node = parent.children.get(name)
        if node is None:
            return False

        # Don't allow removing non-empty directories
        if isinstance(node, VirtualDirectory) and node.children:
            return False

        del parent.children[name]
        return True

    def find(
        self,
        start_path: str,
        name_pattern: str | None = None,
        current_dir: str = "/",
    ) -> list[str]:
        """Find files/directories matching a pattern."""
        resolved = self._resolve_path(start_path, current_dir)
        results: list[str] = []

        def search(node: VirtualNode, path: str) -> None:
            if name_pattern is None or name_pattern in node.name:
                results.append(path)

            if isinstance(node, VirtualDirectory):
                for child_name, child in node.children.items():
                    search(child, f"{path}/{child_name}")

        start_node = self._get_node(resolved)
        if start_node:
            search(start_node, resolved)

        return results

    def get_hostname(self) -> str:
        """Get the fake hostname."""
        return self.hostname

    def get_os_version(self) -> str:
        """Get the fake OS version."""
        return self.os_version
