"""Tests for SSH honeypot service.

These tests verify the SSH service handles connections safely
and never executes commands on the host system.
"""

import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from honeypot.services.ssh import HoneypotSSHServer, SSHHoneypot
from honeypot.config import Config
from honeypot.session import SessionManager
from honeypot.database import Database


@pytest.fixture
def config():
    """Create test configuration."""
    config = Config()
    config.ssh.enabled = True
    config.ssh.port = 2222
    config.filesystem.fake_credentials = [
        {"username": "admin", "password": "admin123", "allowed": True},
        {"username": "root", "password": "toor", "allowed": True},
    ]
    return config


@pytest.mark.asyncio
async def test_ssh_honeypot_disabled():
    """Test SSH honeypot can be disabled."""
    config = Config()
    config.ssh.enabled = False

    db = Database(":memory:")
    await db.connect()

    session_manager = SessionManager(config)

    honeypot = SSHHoneypot(config, session_manager, db)

    # Start should return early without starting server
    await honeypot.start()

    assert honeypot._server is None

    await db.disconnect()


@pytest.mark.asyncio
async def test_password_validation_accepts_configured(config):
    """Test that configured credentials are accepted."""
    db = Database(":memory:")
    await db.connect()

    session_manager = SessionManager(config)

    server = HoneypotSSHServer(config, session_manager, db)
    server.session_id = "test-session"

    # Test valid credentials
    result = server.validate_password("admin", "admin123")
    assert result is True
    assert server.authenticated is True


@pytest.mark.asyncio
async def test_password_validation_rejects_invalid(config):
    """Test that invalid credentials are rejected."""
    db = Database(":memory:")
    await db.connect()

    session_manager = SessionManager(config)

    server = HoneypotSSHServer(config, session_manager, db)
    server.session_id = "test-session"

    # Test invalid credentials
    result = server.validate_password("admin", "wrongpassword")
    assert result is False
    assert server.authenticated is False


@pytest.mark.asyncio
async def test_connection_tracking(config):
    """Test that connections are tracked."""
    db = Database(":memory:")
    await db.connect()

    session_manager = SessionManager(config)

    server = HoneypotSSHServer(config, session_manager, db)

    # Mock connection
    conn = MagicMock()
    conn.get_extra_info.return_value = ("192.168.1.100", 54321)

    server.connection_made(conn)

    # Wait for async session creation
    import asyncio
    await asyncio.sleep(0.1)

    assert server.source_ip == "192.168.1.100"


@pytest.mark.asyncio
async def test_public_key_auth_rejected(config):
    """Test that public key auth is rejected to encourage passwords."""
    db = Database(":memory:")
    await db.connect()

    session_manager = SessionManager(config)

    server = HoneypotSSHServer(config, session_manager, db)
    server.session_id = "test-session"

    # Mock key
    key = MagicMock()
    key.algorithm_name = "ssh-rsa"

    result = server.validate_public_key("admin", key)
    assert result is False


@pytest.mark.asyncio
async def test_exec_rejected(config):
    """Test that exec requests are rejected for safety."""
    db = Database(":memory:")
    await db.connect()

    session_manager = SessionManager(config)

    server = HoneypotSSHServer(config, session_manager, db)

    # Exec should be rejected
    result = server.exec_requested("ls -la")
    assert result is False


@pytest.mark.asyncio
async def test_subsystem_rejected(config):
    """Test that subsystem requests are rejected."""
    db = Database(":memory:")
    await db.connect()

    session_manager = SessionManager(config)

    server = HoneypotSSHServer(config, session_manager, db)

    # Subsystems like SFTP should be rejected
    result = server.subsystem_requested("sftp")
    assert result is False


def test_no_real_shell_usage():
    """Test that SSH service doesn't invoke real shells."""
    import inspect
    from honeypot.services import ssh

    source = inspect.getsource(ssh)

    # Verify no dangerous operations
    assert "subprocess" not in source
    assert "os.system" not in source
    assert "os.popen" not in source

    # Verify we use FakeShell
    assert "FakeShell" in source


def test_no_real_filesystem_access():
    """Test that SSH service uses virtual filesystem only."""
    import inspect
    from honeypot.services import ssh

    source = inspect.getsource(ssh)

    # Verify we use VirtualFilesystem
    assert "VirtualFilesystem" in source


@pytest.mark.asyncio
async def test_auth_attempt_recording(config):
    """Test that authentication attempts are recorded."""
    db = Database(":memory:")
    await db.connect()

    session_manager = SessionManager(config)

    server = HoneypotSSHServer(config, session_manager, db)

    # Create session
    session = await session_manager.create_session(
        source_ip="192.168.1.100",
        source_port=54321,
        destination_port=2222,
        protocol="ssh",
    )
    server.session_id = session.session_id

    # Make auth attempt
    server.validate_password("admin", "wrong")

    # Wait for async operations
    import asyncio
    await asyncio.sleep(0.1)

    # Check that attempt was recorded
    assert len(session.authentication_attempts) > 0


@pytest.mark.asyncio
async def test_session_closed_on_disconnect(config):
    """Test that sessions are closed when connection ends."""
    db = Database(":memory:")
    await db.connect()

    session_manager = SessionManager(config)

    server = HoneypotSSHServer(config, session_manager, db)

    # Create session
    session = await session_manager.create_session(
        source_ip="192.168.1.100",
        source_port=54321,
        destination_port=2222,
        protocol="ssh",
    )
    server.session_id = session.session_id

    # Simulate connection lost
    server.connection_lost(None)

    # Wait for async operations
    import asyncio
    await asyncio.sleep(0.1)

    # Session should be closed
    assert session.end_time is not None
