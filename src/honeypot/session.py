"""Session management for the honeypot."""

import asyncio
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from honeypot.config import Config
from honeypot.models import EventType, Protocol, SecurityEvent, Session, Severity


class SessionManager:
    """Manages honeypot sessions with thread-safe operations."""

    def __init__(self, config: Config) -> None:
        """Initialize session manager."""
        self._config = config
        self._sessions: dict[str, Session] = {}
        self._sessions_by_ip: dict[str, list[str]] = defaultdict(list)
        self._lock = asyncio.Lock()

    async def create_session(
        self,
        source_ip: str,
        source_port: int,
        destination_port: int,
        protocol: Protocol,
    ) -> Session:
        """Create and register a new session."""
        session = Session.create(
            source_ip=source_ip,
            source_port=source_port,
            destination_port=destination_port,
            protocol=protocol,
        )

        async with self._lock:
            self._sessions[session.session_id] = session
            self._sessions_by_ip[source_ip].append(session.session_id)

        return session

    async def get_session(self, session_id: str) -> Session | None:
        """Get a session by ID."""
        async with self._lock:
            return self._sessions.get(session_id)

    async def close_session(self, session_id: str) -> None:
        """Close and unregister a session."""
        async with self._lock:
            session = self._sessions.get(session_id)
            if session:
                session.close()
                # Remove from IP index
                if session.source_ip in self._sessions_by_ip:
                    try:
                        self._sessions_by_ip[session.source_ip].remove(session_id)
                    except ValueError:
                        pass

    async def get_active_sessions(self) -> list[Session]:
        """Get all active (non-closed) sessions."""
        async with self._lock:
            return [s for s in self._sessions.values() if s.end_time is None]

    async def get_sessions_by_ip(self, source_ip: str) -> list[Session]:
        """Get all sessions from a specific IP."""
        async with self._lock:
            session_ids = self._sessions_by_ip.get(source_ip, [])
            return [self._sessions[sid] for sid in session_ids if sid in self._sessions]

    async def get_all_sessions(self) -> list[Session]:
        """Get all sessions."""
        async with self._lock:
            return list(self._sessions.values())

    async def cleanup_old_sessions(self, max_age_hours: int = 24) -> int:
        """Remove sessions older than max_age_hours."""
        cutoff = datetime.now(timezone.utc).timestamp() - (max_age_hours * 3600)
        removed = 0

        async with self._lock:
            to_remove = []
            for session_id, session in self._sessions.items():
                if session.end_time and session.end_time.timestamp() < cutoff:
                    to_remove.append(session_id)
                elif not session.end_time and session.start_time.timestamp() < cutoff:
                    # Force close stale sessions
                    session.close()
                    to_remove.append(session_id)

            for session_id in to_remove:
                session = self._sessions.pop(session_id, None)
                if session:
                    removed += 1
                    if session.source_ip in self._sessions_by_ip:
                        try:
                            self._sessions_by_ip[session.source_ip].remove(session_id)
                        except ValueError:
                            pass

        return removed

    async def get_stats(self) -> dict[str, Any]:
        """Get session statistics."""
        async with self._lock:
            total = len(self._sessions)
            active = sum(1 for s in self._sessions.values() if s.end_time is None)
            ssh_sessions = sum(1 for s in self._sessions.values() if s.protocol == Protocol.SSH)
            http_sessions = sum(1 for s in self._sessions.values() if s.protocol == Protocol.HTTP)
            unique_ips = len(self._sessions_by_ip)

            return {
                "total_sessions": total,
                "active_sessions": active,
                "ssh_sessions": ssh_sessions,
                "http_sessions": http_sessions,
                "unique_source_ips": unique_ips,
            }

    async def check_brute_force(
        self,
        source_ip: str,
        threshold: int,
        window_seconds: int,
    ) -> bool:
        """Check if source IP is attempting brute force attack."""
        cutoff = datetime.now(timezone.utc).timestamp() - window_seconds

        async with self._lock:
            session_ids = self._sessions_by_ip.get(source_ip, [])
            failed_attempts = 0

            for session_id in session_ids:
                session = self._sessions.get(session_id)
                if not session:
                    continue

                for attempt in session.authentication_attempts:
                    if (
                        attempt.result.value == "failed"
                        and attempt.timestamp.timestamp() > cutoff
                    ):
                        failed_attempts += 1

                        if failed_attempts >= threshold:
                            return True

        return False

    async def record_security_event(
        self,
        session_id: str,
        event_type: EventType,
        severity: Severity,
        description: str,
        metadata: dict[str, Any] | None = None,
    ) -> SecurityEvent | None:
        """Record a security event for a session."""
        session = await self.get_session(session_id)
        if not session:
            return None

        event = SecurityEvent.create(
            session_id=session_id,
            source_ip=session.source_ip,
            severity=severity,
            event_type=event_type,
            description=description,
            metadata=metadata,
        )

        session.add_security_event(event)
        return event
