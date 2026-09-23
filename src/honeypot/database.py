"""Database management for the honeypot."""

import asyncio
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import aiosqlite

from honeypot.logging import get_logger
from honeypot.models import (
    AuthenticationAttempt,
    AuthenticationMethod,
    AuthenticationResult,
    CommandRecord,
    HTTPRequest,
    SecurityEvent,
    Session,
)


class Database:
    """Async SQLite database manager for honeypot data."""

    def __init__(self, db_path: str) -> None:
        """Initialize database."""
        self.db_path = db_path
        self._db: aiosqlite.Connection | None = None
        self._lock = asyncio.Lock()

    async def connect(self) -> None:
        """Connect to database and create tables."""
        # Ensure directory exists
        db_file = Path(self.db_path)
        db_file.parent.mkdir(parents=True, exist_ok=True)

        self._db = await aiosqlite.connect(self.db_path)
        self._db.row_factory = aiosqlite.Row

        await self._create_tables()

    async def disconnect(self) -> None:
        """Disconnect from database."""
        if self._db:
            await self._db.close()
            self._db = None

    async def _create_tables(self) -> None:
        """Create database tables."""
        if not self._db:
            raise RuntimeError("Database not connected")

        await self._db.executescript("""
            -- Sessions table
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                source_ip TEXT NOT NULL,
                source_port INTEGER NOT NULL,
                destination_port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                start_time TEXT NOT NULL,
                end_time TEXT,
                username TEXT,
                authenticated INTEGER DEFAULT 0,
                metadata TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            );

            CREATE INDEX IF NOT EXISTS idx_sessions_source_ip ON sessions(source_ip);
            CREATE INDEX IF NOT EXISTS idx_sessions_start_time ON sessions(start_time);
            CREATE INDEX IF NOT EXISTS idx_sessions_protocol ON sessions(protocol);

            -- Authentication attempts table
            CREATE TABLE IF NOT EXISTS authentication_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                username TEXT NOT NULL,
                method TEXT NOT NULL,
                result TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                metadata TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (session_id) REFERENCES sessions(session_id)
            );

            CREATE INDEX IF NOT EXISTS idx_auth_session_id ON authentication_attempts(session_id);
            CREATE INDEX IF NOT EXISTS idx_auth_username ON authentication_attempts(username);
            CREATE INDEX IF NOT EXISTS idx_auth_source_ip ON authentication_attempts(source_ip);

            -- Commands table
            CREATE TABLE IF NOT EXISTS commands (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                raw_command TEXT NOT NULL,
                parsed_command TEXT NOT NULL,
                arguments TEXT,
                response TEXT,
                exit_code INTEGER DEFAULT 0,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (session_id) REFERENCES sessions(session_id)
            );

            CREATE INDEX IF NOT EXISTS idx_commands_session_id ON commands(session_id);
            CREATE INDEX IF NOT EXISTS idx_commands_timestamp ON commands(timestamp);

            -- HTTP requests table
            CREATE TABLE IF NOT EXISTS http_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                request_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                query_params TEXT,
                headers TEXT,
                user_agent TEXT,
                cookies TEXT,
                body_size INTEGER DEFAULT 0,
                status_code INTEGER DEFAULT 200,
                source_ip TEXT NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (session_id) REFERENCES sessions(session_id)
            );

            CREATE INDEX IF NOT EXISTS idx_http_session_id ON http_requests(session_id);
            CREATE INDEX IF NOT EXISTS idx_http_path ON http_requests(path);
            CREATE INDEX IF NOT EXISTS idx_http_timestamp ON http_requests(timestamp);

            -- Security events table
            CREATE TABLE IF NOT EXISTS security_events (
                event_id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                severity TEXT NOT NULL,
                event_type TEXT NOT NULL,
                description TEXT NOT NULL,
                metadata TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (session_id) REFERENCES sessions(session_id)
            );

            CREATE INDEX IF NOT EXISTS idx_events_session_id ON security_events(session_id);
            CREATE INDEX IF NOT EXISTS idx_events_source_ip ON security_events(source_ip);
            CREATE INDEX IF NOT EXISTS idx_events_severity ON security_events(severity);
            CREATE INDEX IF NOT EXISTS idx_events_type ON security_events(event_type);
            CREATE INDEX IF NOT EXISTS idx_events_timestamp ON security_events(timestamp);
        """)

        await self._db.commit()

    async def save_session(self, session: Session) -> None:
        """Save or update a session."""
        if not self._db:
            raise RuntimeError("Database not connected")

        async with self._lock:
            try:
                await self._db.execute(
                    """
                    INSERT OR REPLACE INTO sessions
                    (session_id, source_ip, source_port, destination_port,
                     protocol, start_time, end_time, username, authenticated, metadata)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        session.session_id,
                        session.source_ip,
                        session.source_port,
                        session.destination_port,
                        session.protocol.value,
                        session.start_time.isoformat(),
                        session.end_time.isoformat() if session.end_time else None,
                        session.username,
                        1 if session.authenticated else 0,
                        str(session.metadata) if session.metadata else None,
                    ),
                )
                await self._db.commit()
            except Exception as e:
                get_logger().error(
                    f"Failed to save session: {e}",
                    session_id=session.session_id,
                    metadata={"error": str(e)},
                )

    async def save_auth_attempt(self, attempt: AuthenticationAttempt) -> None:
        """Save an authentication attempt."""
        if not self._db:
            raise RuntimeError("Database not connected")

        async with self._lock:
            try:
                await self._db.execute(
                    """
                    INSERT INTO authentication_attempts
                    (session_id, timestamp, username, method, result, source_ip, metadata)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        attempt.session_id,
                        attempt.timestamp.isoformat(),
                        attempt.username,
                        attempt.method.value,
                        attempt.result.value,
                        attempt.source_ip,
                        str(attempt.metadata) if attempt.metadata else None,
                    ),
                )
                await self._db.commit()
            except Exception as e:
                get_logger().error(
                    f"Failed to save auth attempt: {e}",
                    session_id=attempt.session_id,
                    metadata={"error": str(e)},
                )

    async def save_command(self, command: CommandRecord) -> None:
        """Save a command record."""
        if not self._db:
            raise RuntimeError("Database not connected")

        async with self._lock:
            try:
                await self._db.execute(
                    """
                    INSERT INTO commands
                    (session_id, timestamp, raw_command, parsed_command,
                     arguments, response, exit_code)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        command.session_id,
                        command.timestamp.isoformat(),
                        command.raw_command,
                        command.parsed_command,
                        str(command.arguments) if command.arguments else None,
                        command.response,
                        command.exit_code,
                    ),
                )
                await self._db.commit()
            except Exception as e:
                get_logger().error(
                    f"Failed to save command: {e}",
                    session_id=command.session_id,
                    metadata={"error": str(e)},
                )

    async def save_http_request(self, request: HTTPRequest) -> None:
        """Save an HTTP request."""
        if not self._db:
            raise RuntimeError("Database not connected")

        async with self._lock:
            try:
                await self._db.execute(
                    """
                    INSERT INTO http_requests
                    (session_id, request_id, timestamp, method, path,
                     query_params, headers, user_agent, cookies,
                     body_size, status_code, source_ip)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        request.session_id,
                        request.request_id,
                        request.timestamp.isoformat(),
                        request.method,
                        request.path,
                        str(request.query_params) if request.query_params else None,
                        str(request.headers) if request.headers else None,
                        request.user_agent,
                        str(request.cookies) if request.cookies else None,
                        request.body_size,
                        request.status_code,
                        request.source_ip,
                    ),
                )
                await self._db.commit()
            except Exception as e:
                get_logger().error(
                    f"Failed to save HTTP request: {e}",
                    session_id=request.session_id,
                    metadata={"error": str(e)},
                )

    async def save_security_event(self, event: SecurityEvent) -> None:
        """Save a security event."""
        if not self._db:
            raise RuntimeError("Database not connected")

        async with self._lock:
            try:
                await self._db.execute(
                    """
                    INSERT INTO security_events
                    (event_id, session_id, timestamp, source_ip,
                     severity, event_type, description, metadata)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event.event_id,
                        event.session_id,
                        event.timestamp.isoformat(),
                        event.source_ip,
                        event.severity.value,
                        event.event_type.value,
                        event.description,
                        str(event.metadata) if event.metadata else None,
                    ),
                )
                await self._db.commit()
            except Exception as e:
                get_logger().error(
                    f"Failed to save security event: {e}",
                    session_id=event.session_id,
                    metadata={"error": str(e)},
                )

    async def get_session(self, session_id: str) -> dict[str, Any] | None:
        """Get a session by ID."""
        if not self._db:
            raise RuntimeError("Database not connected")

        async with self._lock:
            cursor = await self._db.execute(
                "SELECT * FROM sessions WHERE session_id = ?",
                (session_id,),
            )
            row = await cursor.fetchone()
            return dict(row) if row else None

    async def get_sessions(
        self,
        source_ip: str | None = None,
        protocol: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Get sessions with optional filtering."""
        if not self._db:
            raise RuntimeError("Database not connected")

        query = "SELECT * FROM sessions WHERE 1=1"
        params: list[Any] = []

        if source_ip:
            query += " AND source_ip = ?"
            params.append(source_ip)

        if protocol:
            query += " AND protocol = ?"
            params.append(protocol)

        query += " ORDER BY start_time DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        async with self._lock:
            cursor = await self._db.execute(query, params)
            rows = await cursor.fetchall()
            return [dict(row) for row in rows]

    async def get_security_events(
        self,
        source_ip: str | None = None,
        severity: str | None = None,
        event_type: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Get security events with optional filtering."""
        if not self._db:
            raise RuntimeError("Database not connected")

        query = "SELECT * FROM security_events WHERE 1=1"
        params: list[Any] = []

        if source_ip:
            query += " AND source_ip = ?"
            params.append(source_ip)

        if severity:
            query += " AND severity = ?"
            params.append(severity)

        if event_type:
            query += " AND event_type = ?"
            params.append(event_type)

        query += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        async with self._lock:
            cursor = await self._db.execute(query, params)
            rows = await cursor.fetchall()
            return [dict(row) for row in rows]

    async def get_stats(self) -> dict[str, Any]:
        """Get database statistics."""
        if not self._db:
            raise RuntimeError("Database not connected")

        async with self._lock:
            stats = {}

            # Count sessions
            cursor = await self._db.execute("SELECT COUNT(*) FROM sessions")
            stats["total_sessions"] = (await cursor.fetchone())[0]

            # Count auth attempts
            cursor = await self._db.execute("SELECT COUNT(*) FROM authentication_attempts")
            stats["total_auth_attempts"] = (await cursor.fetchone())[0]

            # Count commands
            cursor = await self._db.execute("SELECT COUNT(*) FROM commands")
            stats["total_commands"] = (await cursor.fetchone())[0]

            # Count HTTP requests
            cursor = await self._db.execute("SELECT COUNT(*) FROM http_requests")
            stats["total_http_requests"] = (await cursor.fetchone())[0]

            # Count security events
            cursor = await self._db.execute("SELECT COUNT(*) FROM security_events")
            stats["total_security_events"] = (await cursor.fetchone())[0]

            # Unique IPs
            cursor = await self._db.execute(
                "SELECT COUNT(DISTINCT source_ip) FROM sessions"
            )
            stats["unique_ips"] = (await cursor.fetchone())[0]

            return stats

    async def cleanup_old_data(self, days: int = 30) -> dict[str, int]:
        """Remove data older than specified days."""
        if not self._db:
            raise RuntimeError("Database not connected")

        cutoff = datetime.now(timezone.utc).timestamp() - (days * 86400)
        cutoff_iso = datetime.fromtimestamp(cutoff, tz=timezone.utc).isoformat()

        removed = {
            "sessions": 0,
            "auth_attempts": 0,
            "commands": 0,
            "http_requests": 0,
            "security_events": 0,
        }

        async with self._lock:
            # Delete in order of foreign key dependencies
            await self._db.execute(
                "DELETE FROM security_events WHERE timestamp < ?",
                (cutoff_iso,),
            )
            removed["security_events"] = self._db.rowcount

            await self._db.execute(
                "DELETE FROM http_requests WHERE timestamp < ?",
                (cutoff_iso,),
            )
            removed["http_requests"] = self._db.rowcount

            await self._db.execute(
                "DELETE FROM commands WHERE timestamp < ?",
                (cutoff_iso,),
            )
            removed["commands"] = self._db.rowcount

            await self._db.execute(
                "DELETE FROM authentication_attempts WHERE timestamp < ?",
                (cutoff_iso,),
            )
            removed["auth_attempts"] = self._db.rowcount

            await self._db.execute(
                "DELETE FROM sessions WHERE end_time < ?",
                (cutoff_iso,),
            )
            removed["sessions"] = self._db.rowcount

            await self._db.commit()

        return removed
