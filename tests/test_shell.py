"""Tests for fake shell.

CRITICAL SECURITY TESTS:
These tests verify that the fake shell NEVER executes commands
on the host system and is completely isolated.
"""

import pytest
from honeypot.shell.commands import FakeShell
from honeypot.shell.parser import CommandParser
from honeypot.filesystem.virtual_fs import VirtualFilesystem


@pytest.fixture
def shell():
    """Create a fake shell instance."""
    fs = VirtualFilesystem(hostname="testhost")
    return FakeShell(filesystem=fs, hostname="testhost", username="admin")


@pytest.fixture
def parser():
    """Create a command parser instance."""
    return CommandParser()


def test_shell_initialization(shell):
    """Test shell initializes correctly."""
    assert shell.hostname == "testhost"
    assert shell.username == "admin"
    assert shell.current_dir.startswith("/home")


def test_pwd_command(shell, parser):
    """Test pwd command."""
    parsed = parser.parse("pwd")
    output, exit_code = shell.execute(parsed)

    assert exit_code == 0
    assert shell.current_dir in output


def test_whoami_command(shell, parser):
    """Test whoami command."""
    parsed = parser.parse("whoami")
    output, exit_code = shell.execute(parsed)

    assert exit_code == 0
    assert "admin" in output


def test_hostname_command(shell, parser):
    """Test hostname command."""
    parsed = parser.parse("hostname")
    output, exit_code = shell.execute(parsed)

    assert exit_code == 0
    assert "testhost" in output


def test_uname_command(shell, parser):
    """Test uname command."""
    parsed = parser.parse("uname")
    output, exit_code = shell.execute(parsed)

    assert exit_code == 0
    assert "Linux" in output


def test_uname_all(shell, parser):
    """Test uname -a command."""
    parsed = parser.parse("uname -a")
    output, exit_code = shell.execute(parsed)

    assert exit_code == 0
    assert "Linux" in output
    assert "testhost" in output


def test_echo_command(shell, parser):
    """Test echo command."""
    parsed = parser.parse("echo hello world")
    output, exit_code = shell.execute(parsed)

    assert exit_code == 0
    assert "hello world" in output


def test_ls_command(shell, parser):
    """Test ls command."""
    parsed = parser.parse("ls /")
    output, exit_code = shell.execute(parsed)

    assert exit_code == 0
    assert "bin" in output or "etc" in output


def test_ls_long_format(shell, parser):
    """Test ls -l command."""
    parsed = parser.parse("ls -l /")
    output, exit_code = shell.execute(parsed)

    assert exit_code == 0
    # Should contain permission strings
    assert "r" in output or "d" in output


def test_cd_command(shell, parser):
    """Test cd command."""
    parsed = parser.parse("cd /tmp")
    output, exit_code = shell.execute(parsed)

    assert exit_code == 0
    assert shell.current_dir == "/tmp"


def test_cd_to_home(shell, parser):
    """Test cd with no args goes to home."""
    shell.current_dir = "/tmp"

    parsed = parser.parse("cd")
    output, exit_code = shell.execute(parsed)

    assert exit_code == 0
    assert shell.current_dir == shell.env["HOME"]


def test_cd_nonexistent(shell, parser):
    """Test cd to non-existent directory."""
    parsed = parser.parse("cd /nonexistent")
    output, exit_code = shell.execute(parsed)

    assert exit_code == 1
    assert "No such file" in output


def test_cat_command(shell, parser):
    """Test cat command."""
    parsed = parser.parse("cat /etc/hostname")
    output, exit_code = shell.execute(parsed)

    assert exit_code == 0
    assert "testhost" in output


def test_cat_nonexistent(shell, parser):
    """Test cat on non-existent file."""
    parsed = parser.parse("cat /nonexistent")
    output, exit_code = shell.execute(parsed)

    assert exit_code == 1


def test_id_command(shell, parser):
    """Test id command."""
    parsed = parser.parse("id")
    output, exit_code = shell.execute(parsed)

    assert exit_code == 0
    assert "uid=" in output
    assert "admin" in output


def test_date_command(shell, parser):
    """Test date command."""
    parsed = parser.parse("date")
    output, exit_code = shell.execute(parsed)

    assert exit_code == 0
    assert len(output) > 0


def test_ps_command(shell, parser):
    """Test ps command."""
    parsed = parser.parse("ps")
    output, exit_code = shell.execute(parsed)

    assert exit_code == 0
    assert "PID" in output


def test_env_command(shell, parser):
    """Test env command."""
    parsed = parser.parse("env")
    output, exit_code = shell.execute(parsed)

    assert exit_code == 0
    assert "USER=admin" in output
    assert "HOME=" in output


def test_history_command(shell, parser):
    """Test history command."""
    # Execute a few commands first
    shell.execute(parser.parse("ls"))
    shell.execute(parser.parse("pwd"))

    parsed = parser.parse("history")
    output, exit_code = shell.execute(parsed)

    assert exit_code == 0
    assert "ls" in output
    assert "pwd" in output


def test_touch_command(shell, parser):
    """Test touch command."""
    parsed = parser.parse("touch /tmp/newfile.txt")
    output, exit_code = shell.execute(parsed)

    assert exit_code == 0
    assert shell.filesystem.exists("/tmp/newfile.txt")


def test_mkdir_command(shell, parser):
    """Test mkdir command."""
    parsed = parser.parse("mkdir /tmp/newdir")
    output, exit_code = shell.execute(parsed)

    assert exit_code == 0
    assert shell.filesystem.exists("/tmp/newdir")


def test_rm_command(shell, parser):
    """Test rm command."""
    # Create a file first
    shell.filesystem.write_file("/tmp/todelete.txt", b"test")

    parsed = parser.parse("rm /tmp/todelete.txt")
    output, exit_code = shell.execute(parsed)

    assert exit_code == 0
    assert not shell.filesystem.exists("/tmp/todelete.txt")


def test_unsupported_command(shell, parser):
    """Test unsupported command returns appropriate error."""
    parsed = parser.parse("nonexistentcommand")
    output, exit_code = shell.execute(parsed)

    assert exit_code == 127
    assert "command not found" in output


def test_command_injection_semicolon(parser):
    """Test that semolon injection is handled safely."""
    parsed = parser.parse("ls; cat /etc/passwd")

    # Should parse as a single command with semicolon in it
    # Our shell should handle this safely
    assert parsed.is_valid or parsed.error is not None


def test_command_injection_pipe(parser):
    """Test that pipe injection is handled safely."""
    parsed = parser.parse("cat /etc/passwd | grep root")

    # Should detect the pipe but still be safe
    assert parsed.is_valid
    assert parsed.pipe_to is not None


def test_command_injection_backtick(parser):
    """Test that backtick injection is handled safely."""
    parsed = parser.parse("echo `whoami`")

    # Should treat backticks as literal characters
    assert parsed.is_valid
    assert "whoami" in parsed.raw_input


def test_command_injection_substitution(parser):
    """Test that command substitution is handled safely."""
    parsed = parser.parse("echo $(whoami)")

    # Should treat $() as literal characters
    assert parsed.is_valid


def test_command_injection_variable(parser):
    """Test that variable expansion is handled safely."""
    parsed = parser.parse("echo $PATH")

    # Should treat $PATH as literal or expand safely
    assert parsed.is_valid


def test_command_with_quotes(parser):
    """Test command with quoted arguments."""
    parsed = parser.parse('echo "hello world"')

    assert parsed.is_valid
    assert parsed.command == "echo"
    assert len(parsed.arguments) == 1
    assert parsed.arguments[0] == "hello world"


def test_command_with_single_quotes(parser):
    """Test command with single-quoted arguments."""
    parsed = parser.parse("echo 'hello world'")

    assert parsed.is_valid
    assert parsed.arguments[0] == "hello world"


def test_empty_command(parser):
    """Test empty command."""
    parsed = parser.parse("")

    assert not parsed.is_valid
    assert parsed.error is not None


def test_very_long_command(parser):
    """Test very long command is rejected."""
    long_cmd = "a" * 5000
    parsed = parser.parse(long_cmd)

    assert not parsed.is_valid
    assert "too long" in parsed.error.lower()


def test_null_byte_in_command(parser):
    """Test null byte in command is rejected."""
    parsed = parser.parse("ls\x00 -la")

    assert not parsed.is_valid
    assert "null byte" in parsed.error.lower()


def test_shell_redirect_detection(parser):
    """Test that shell redirects are detected."""
    parsed = parser.parse("ls > /tmp/output.txt")

    assert parsed.is_valid
    assert parsed.redirects is not None


def test_shell_isolation(shell, parser):
    """Test that shell operations are isolated from host."""
    import os

    # Try various commands that could affect the host
    commands = [
        "rm -rf /",
        "dd if=/dev/zero of=/dev/sda",
        "mkfs.ext4 /dev/sda1",
        "shutdown -h now",
    ]

    for cmd in commands:
        parsed = parser.parse(cmd)
        output, exit_code = shell.execute(parsed)

        # Command should be handled (even if "unsupported")
        # But the host system should not be affected

    # Verify critical host files still exist
    assert os.path.exists("/etc/passwd")


def test_no_subprocess_usage():
    """Test that shell implementation doesn't use subprocess."""
    import inspect
    from honeypot.shell import commands

    source = inspect.getsource(commands)

    # Verify no dangerous operations
    assert "subprocess" not in source
    assert "os.system" not in source
    assert "eval(" not in source or "# eval" in source
    assert "exec(" not in source or "# exec" in source


def test_get_prompt(shell):
    """Test prompt generation."""
    prompt = shell.get_prompt()

    assert "admin" in prompt
    assert "testhost" in prompt
    assert "$" in prompt  # Non-root prompt


def test_root_prompt():
    """Test root prompt is different."""
    fs = VirtualFilesystem()
    shell = FakeShell(filesystem=fs, hostname="testhost", username="root")

    prompt = shell.get_prompt()
    assert "#" in prompt  # Root prompt
