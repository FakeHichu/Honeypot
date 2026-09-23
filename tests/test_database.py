"""Tests for database operations."""

import pytest
from honeypot.database import Database
from honeypot.models import (
    Session,
    AuthenticationAttempt,
    CommandRecord,
    HTTPRequest,
    SecurityEvent,
    EventType,
    Severity,
    Protocol,
    AuthenticationMethod,
    AuthenticationResult,
)
from datetime import datetime, timezone


@pytest.fixture
async def db():
    """Create in-memory database for testing."""
    database = Database(":memory:")
    await database.connect()
    yield database
    await database.disconnect()


@pytest.mark.asyncio
async def test_database_connection(db):
    """Test database connects successfully."""
    assert db._db is not None


@pytest.mark.asyncio
async def test_save_session(db):
    """Test saving a session."""
    session = Session.create(
        source_ip="192.168.1.100",
        source_port=54321,
        destination_port=2222,
        protocol=Protocol.SSH,
    )

    await db.save_session(session)

    # Retrieve session
    retrieved = await db.get_session(session.session_id)
    assert retrieved is not None
    assert retrieved["session_id"] == session.session_id
    assert retrieved["source_ip"] == "192.168.1.100"


@pytest.mark.asyncio
async def test_save_auth_attempt(db):
    """Test saving authentication attempt."""
    session = Session.create(
        source_ip="192.168.1.100",
        source_port=54321,
        destination_port=2222,
        protocol=Protocol.SSH,
    )

    await db.save_session(session)

    attempt = AuthenticationAttempt(
        timestamp=datetime.now(timezone.utc),
        username="admin",
        method=AuthenticationMethod.PASSWORD,
        result=AuthenticationResult.FAILED,
        source_ip="192.168.1.100",
        session_id=session.session_id,
    )

    await db.save_auth_attempt(attempt)

    # Verify it was saved (would need a get_auth_attempts method)


@pytest.mark.asyncio
async def test_save_command(db):
    """Test saving command record."""
    session = Session.create(
        source_ip="192.168.1.100",
        source_port=54321,
        destination_port=2222,
        protocol=Protocol.SSH,
    )

    await db.save_session(session)

    command = CommandRecord(
        timestamp=datetime.now(timezone.utc),
        raw_command="ls -la",
        parsed_command="ls",
        arguments=["-la"],
        response="file1\nfile2",
        exit_code=0,
        session_id=session.session_id,
    )

    await db.save_command(command)


@pytest.mark.asyncio
async def test_save_http_request(db):
    """Test saving HTTP request."""
    session = Session.create(
        source_ip="192.168.1.100",
        source_port=54321,
        destination_port=8080,
        protocol=Protocol.HTTP,
    )

    await db.save_session(session)

    request = HTTPRequest(
        timestamp=datetime.now(timezone.utc),
        method="GET",
        path="/admin",
        query_params={},
        headers={"User-Agent": "Mozilla/5.0"},
        user_agent="Mozilla/5.0",
        cookies={},
        body_size=0,
        status_code=403,
        source_ip="192.168.1.100",
        session_id=session.session_id,
        request_id="req-123",
    )

    await db.save_http_request(request)


@pytest.mark.asyncio
async def test_save_security_event(db):
    """Test saving security event."""
    session = Session.create(
        source_ip="192.168.1.100",
        source_port=54321,
        destination_port=2222,
        protocol=Protocol.SSH,
    )

    await db.save_session(session)

    event = SecurityEvent.create(
        session_id=session.session_id,
        source_ip="192.168.1.100",
        severity=Severity.HIGH,
        event_type=EventType.BRUTE_FORCE_DETECTED,
        description="Brute force attack detected",
    )

    await db.save_security_event(event)


@pytest.mark.asyncio
async def test_get_sessions(db):
    """Test retrieving sessions with filters."""
    # Create multiple sessions
    for i in range(5):
        session = Session.create(
            source_ip=f"192.168.1.{100 + i}",
            source_port=54321 + i,
            destination_port=2222,
            protocol=Protocol.SSH,
        )
        await db.save_session(session)

    # Get all sessions
    sessions = await db.get_sessions()
    assert len(sessions) == 5

    # Filter by IP
    sessions = await db.get_sessions(source_ip="192.168.1.100")
    assert len(sessions) == 1


@pytest.mark.asyncio
async def test_get_security_events(db):
    """Test retrieving security events."""
    session = Session.create(
        source_ip="192.168.1.100",
        source_port=54321,
        destination_port=2222,
        protocol=Protocol.SSH,
    )

    await db.save_session(session)

    # Create multiple events
    for i in range(3):
        event = SecurityEvent.create(
            session_id=session.session_id,
            source_ip="192.168.1.100",
            severity=Severity.HIGH,
            event_type=EventType.SUSPICIOUS_COMMAND,
            description=f"Suspicious command {i}",
        )
        await db.save_security_event(event)

    events = await db.get_security_events()
    assert len(events) == 3

    events = await db.get_security_events(severity="high")
    assert len(events) == 3


@pytest.mark.asyncio
async def test_database_stats(db):
    """Test database statistics."""
    # Create some data
    session = Session.create(
        source_ip="192.168.1.100",
        source_port=54321,
        destination_port=2222,
        protocol=Protocol.SSH,
    )

    await db.save_session(session)

    stats = await db.get_stats()

    assert stats["total_sessions"] == 1
    assert stats["unique_ips"] == 1


@pytest.mark.asyncio
async def test_concurrent_writes(db):
    """Test concurrent database writes."""
    import asyncio

    async def create_session(i):
        session = Session.create(
            source_ip=f"192.168.1.{i}",
            source_port=54321 + i,
            destination_port=2222,
            protocol=Protocol.SSH,
        )
        await db.save_session(session)

    # Create 10 sessions concurrently
    await asyncio.gather(*[create_session(i) for i in range(10)])

    sessions = await db.get_sessions()
    assert len(sessions) == 10
