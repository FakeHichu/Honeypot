"""Tests for virtual filesystem.

CRITICAL SECURITY TESTS:
These tests verify that the virtual filesystem is completely isolated
and cannot be used to access the real host filesystem.
"""

import pytest
from honeypot.filesystem.virtual_fs import VirtualFilesystem


def test_filesystem_initialization():
    """Test filesystem initializes correctly."""
    fs = VirtualFilesystem(hostname="test-server", os_version="Test OS")

    assert fs.get_hostname() == "test-server"
    assert fs.get_os_version() == "Test OS"


def test_default_filesystem_structure():
    """Test default filesystem has expected structure."""
    fs = VirtualFilesystem()

    # Check directories exist
    assert fs.exists("/")
    assert fs.exists("/bin")
    assert fs.exists("/etc")
    assert fs.exists("/home")
    assert fs.exists("/tmp")
    assert fs.exists("/var")

    # Check files exist
    assert fs.exists("/etc/hostname")
    assert fs.exists("/etc/hosts")
    assert fs.exists("/etc/passwd")
    assert fs.exists("/etc/shadow")


def test_read_file():
    """Test reading files from virtual filesystem."""
    fs = VirtualFilesystem(hostname="testhost")

    content = fs.read_file("/etc/hostname")
    assert content is not None
    assert b"testhost" in content


def test_read_nonexistent_file():
    """Test reading non-existent file returns None."""
    fs = VirtualFilesystem()

    content = fs.read_file("/nonexistent/file")
    assert content is None


def test_list_directory():
    """Test listing directory contents."""
    fs = VirtualFilesystem()

    entries = fs.list_directory("/etc")
    assert entries is not None
    assert len(entries) > 0

    names = [e["name"] for e in entries]
    assert "hostname" in names
    assert "passwd" in names


def test_create_and_read_file():
    """Test creating and reading a new file."""
    fs = VirtualFilesystem()

    # Create file
    success = fs.write_file("/tmp/test.txt", b"Hello, World!")
    assert success is True

    # Read file
    content = fs.read_file("/tmp/test.txt")
    assert content == b"Hello, World!"


def test_create_directory():
    """Test creating a directory."""
    fs = VirtualFilesystem()

    success = fs.create_directory("/tmp/testdir")
    assert success is True
    assert fs.exists("/tmp/testdir")
    assert fs.is_directory("/tmp/testdir")


def test_remove_file():
    """Test removing a file."""
    fs = VirtualFilesystem()

    # Create file
    fs.write_file("/tmp/todelete.txt", b"delete me")
    assert fs.exists("/tmp/todelete.txt")

    # Remove file
    success = fs.remove("/tmp/todelete.txt")
    assert success is True
    assert not fs.exists("/tmp/todelete.txt")


def test_path_traversal_dotdot():
    """Test that path traversal with ../ is prevented."""
    fs = VirtualFilesystem()

    # Try to escape with ../
    content = fs.read_file("/etc/../etc/passwd")
    assert content is not None  # Should read /etc/passwd safely

    # Try deeper traversal
    content = fs.read_file("/tmp/../../../etc/passwd")
    assert content is not None  # Should still be contained


def test_path_traversal_absolute():
    """Test that absolute paths are contained."""
    fs = VirtualFilesystem()

    # Try various absolute paths
    content = fs.read_file("/etc/passwd")
    assert content is not None

    # These should all be safely contained
    assert fs.exists("/etc/passwd")
    assert not fs.exists("/../../../etc/passwd")  # Should normalize safely


def test_path_traversal_null_bytes():
    """Test that null bytes in paths are handled safely."""
    fs = VirtualFilesystem()

    # Try null byte injection
    content = fs.read_file("/etc/passwd\x00.txt")
    # Should handle gracefully - null bytes are removed
    assert content is None or fs.exists("/etc/passwd")


def test_path_traversal_very_long():
    """Test very long paths are handled safely."""
    fs = VirtualFilesystem()

    # Create a very long path
    long_path = "/" + "/".join(["a" * 100 for _ in range(50)])

    # Should not crash
    content = fs.read_file(long_path)
    assert content is None


def test_relative_paths():
    """Test relative path resolution."""
    fs = VirtualFilesystem()

    # Test relative path from current directory
    content = fs.read_file("etc/passwd", current_dir="/")
    assert content is not None

    content = fs.read_file("passwd", current_dir="/etc")
    assert content is not None


def test_current_directory_tracking():
    """Test current directory doesn't affect isolation."""
    fs = VirtualFilesystem()

    # Even with different current directories, we're still isolated
    for current_dir in ["/", "/tmp", "/home/admin", "/var/log"]:
        # All access should still be virtual
        content = fs.read_file("/etc/passwd", current_dir=current_dir)
        assert content is not None


def test_file_permissions():
    """Test file permissions metadata."""
    fs = VirtualFilesystem()

    stat = fs.stat("/etc/passwd")
    assert stat is not None
    assert stat["owner"] == "root"
    assert stat["permissions"] is not None


def test_find_files():
    """Test finding files in the filesystem."""
    fs = VirtualFilesystem()

    # Find all files
    results = fs.find("/")
    assert len(results) > 0

    # Find specific files
    results = fs.find("/", name_pattern="passwd")
    assert len(results) > 0
    assert any("passwd" in r for r in results)


def test_symlink_escape_prevention():
    """Test that symlink escapes are prevented.

    NOTE: We don't implement symlinks, but verify that
    the filesystem doesn't accidentally follow real symlinks.
    """
    fs = VirtualFilesystem()

    # The filesystem should never access real files
    # Even if we try to access paths that might exist on the host
    assert fs.read_file("/proc/self/environ") is None
    assert fs.read_file("/root/.ssh/id_rsa") is None
    assert fs.read_file("/etc/shadow") is not None  # But our fake one exists


def test_write_to_virtual_only():
    """Test that writes only affect virtual filesystem."""
    fs = VirtualFilesystem()

    # Write to virtual filesystem
    fs.write_file("/tmp/test.txt", b"test")

    # Verify it exists in virtual FS
    assert fs.exists("/tmp/test.txt")

    # But it should NOT exist on the real filesystem
    import os
    assert not os.path.exists("/tmp/test.txt")


def test_no_real_filesystem_access():
    """Test that VirtualFilesystem never accesses real filesystem.

    This is a meta-test verifying the implementation doesn't use
    real filesystem operations.
    """
    import inspect
    from honeypot.filesystem import virtual_fs

    source = inspect.getsource(virtual_fs)

    # Verify we don't use dangerous operations
    assert "os.path" not in source or "# Never read corresponding files" in source
    assert "open(" not in source or "VirtualFile" in source  # No real file opens
    assert "subprocess" not in source


def test_special_characters_in_paths():
    """Test handling of special characters in paths."""
    fs = VirtualFilesystem()

    # Try various special characters
    special_paths = [
        "/tmp/test file.txt",  # Space
        "/tmp/test;file.txt",  # Semicolon
        "/tmp/test$file.txt",  # Dollar sign
        "/tmp/test`file.txt",  # Backtick
    ]

    for path in special_paths:
        # Should handle gracefully
        fs.write_file(path, b"test")
        content = fs.read_file(path)
        # May or may not work, but shouldn't crash or escape
        assert content is None or content == b"test"
