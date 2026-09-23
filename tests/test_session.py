"""Tests for session management."""

import pytest
from honeypot.session import SessionManager
from honeypot.config import Config
from honeypot.models import Protocol


@pytest.mark.asyncio
async def test_create_session():
    """Test session creation."""
    config = Config()
    manager = SessionManager(config)

    session = await manager.create_session(
        source_ip="192.168.1.100",
        source_port=54321,
        destination_port=2222,
        protocol=Protocol.SSH,
    )

    assert session.session_id is not None
    assert session.source_ip == "192.168.1.100"
    assert session.source_port == 54321
    assert session.destination_port == 2222
    assert session.protocol == Protocol.SSH
    assert session.end_time is None


@pytest.mark.asyncio
async def test_get_session():
    """Test session retrieval."""
    config = Config()
    manager = SessionManager(config)

    session = await manager.create_session(
        source_ip="192.168.1.100",
        source_port=54321,
        destination_port=2222,
        protocol=Protocol.SSH,
    )

    retrieved = await manager.get_session(session.session_id)
    assert retrieved is not None
    assert retrieved.session_id == session.session_id


@pytest.mark.asyncio
async def test_close_session():
    """Test session closure."""
    config = Config()
    manager = SessionManager(config)

    session = await manager.create_session(
        source_ip="192.168.1.100",
        source_port=54321,
        destination_port=2222,
        protocol=Protocol.SSH,
    )

    assert session.end_time is None

    await manager.close_session(session.session_id)

    assert session.end_time is not None


@pytest.mark.asyncio
async def test_get_active_sessions():
    """Test getting active sessions."""
    config = Config()
    manager = SessionManager(config)

    # Create multiple sessions
    session1 = await manager.create_session(
        source_ip="192.168.1.100",
        source_port=54321,
        destination_port=2222,
        protocol=Protocol.SSH,
    )

    session2 = await manager.create_session(
        source_ip="192.168.1.101",
        source_port=54322,
        destination_port=2222,
        protocol=Protocol.SSH,
    )

    # Close one session
    await manager.close_session(session2.session_id)

    active = await manager.get_active_sessions()
    assert len(active) == 1
    assert active[0].session_id == session1.session_id


@pytest.mark.asyncio
async def test_get_sessions_by_ip():
    """Test getting sessions by IP."""
    config = Config()
    manager = SessionManager(config)

    # Create sessions from same IP
    session1 = await manager.create_session(
        source_ip="192.168.1.100",
        source_port=54321,
        destination_port=2222,
        protocol=Protocol.SSH,
    )

    session2 = await manager.create_session(
        source_ip="192.168.1.100",
        source_port=54322,
        destination_port=8080,
        protocol=Protocol.HTTP,
    )

    sessions = await manager.get_sessions_by_ip("192.168.1.100")
    assert len(sessions) == 2


@pytest.mark.asyncio
async def test_session_isolation():
    """Test that sessions are isolated from each other."""
    config = Config()
    manager = SessionManager(config)

    session1 = await manager.create_session(
        source_ip="192.168.1.100",
        source_port=54321,
        destination_port=2222,
        protocol=Protocol.SSH,
    )

    session2 = await manager.create_session(
        source_ip="192.168.1.101",
        source_port=54322,
        destination_port=2222,
        protocol=Protocol.SSH,
    )

    # Modify session1
    session1.username = "attacker1"
    session1.authenticated = True

    # Verify session2 is not affected
    assert session2.username is None
    assert session2.authenticated is False


@pytest.mark.asyncio
async def test_session_stats():
    """Test session statistics."""
    config = Config()
    manager = SessionManager(config)

    # Create sessions
    await manager.create_session(
        source_ip="192.168.1.100",
        source_port=54321,
        destination_port=2222,
        protocol=Protocol.SSH,
    )

    await manager.create_session(
        source_ip="192.168.1.101",
        source_port=54322,
        destination_port=8080,
        protocol=Protocol.HTTP,
    )

    stats = await manager.get_stats()

    assert stats["total_sessions"] == 2
    assert stats["active_sessions"] == 2
    assert stats["ssh_sessions"] == 1
    assert stats["http_sessions"] == 1
    assert stats["unique_source_ips"] == 2
