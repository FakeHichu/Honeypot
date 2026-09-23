"""
Detection engine for the honeypot.

Identifies suspicious patterns and attack behaviors from collected telemetry.
"""

from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from honeypot.config import Config
from honeypot.database import Database
from honeypot.logging import get_logger
from honeypot.models import EventType, SecurityEvent, Session, Severity
from honeypot.session import SessionManager


class DetectionEngine:
    """
    Analyzes honeypot data to detect attack patterns.

    Does not attempt to identify real-world attacker identities.
    """

    def __init__(
        self,
        config: Config,
        session_manager: SessionManager,
        database: Database,
    ) -> None:
        """Initialize the detection engine."""
        self.config = config
        self.session_manager = session_manager
        self.database = database
        self.logger = get_logger()

        # In-memory tracking for rate limiting
        self._auth_attempts: dict[str, list[float]] = defaultdict(list)
        self._http_requests: dict[str, list[float]] = defaultdict(list)
        self._command_counts: dict[str, int] = defaultdict(int)

        # Suspicious command patterns
        self._suspicious_commands = {
            "nmap",
            "nc",
            "netcat",
            "wget",
            "curl",
            "chmod",
            "chown",
            "passwd",
            "shutdown",
            "reboot",
            "init",
            "dd",
            "mkfs",
            "fdisk",
            "useradd",
            "usermod",
            "visudo",
            "crontab",
        }

        # Reconnaissance command patterns
        self._recon_commands = {
            "whoami",
            "id",
            "uname",
            "hostname",
            "cat /etc/passwd",
            "cat /etc/shadow",
            "netstat",
            "ifconfig",
            "ip addr",
            "route",
            "arp",
            "env",
            "history",
        }

    async def analyze_session(self, session: Session) -> list[SecurityEvent]:
        """Analyze a session for suspicious activity."""
        events: list[SecurityEvent] = []

        if not self.config.detection.enabled:
            return events

        # Check for brute force
        brute_force_event = await self._check_brute_force(session)
        if brute_force_event:
            events.append(brute_force_event)

        # Check for suspicious commands
        command_events = await self._check_commands(session)
        events.extend(command_events)

        # Check for HTTP reconnaissance
        http_events = await self._check_http_requests(session)
        events.extend(http_events)

        # Check for excessive connections
        connection_event = await self._check_connection_patterns(session)
        if connection_event:
            events.append(connection_event)

        # Save events to database
        for event in events:
            await self.database.save_security_event(event)

        return events

    async def _check_brute_force(self, session: Session) -> SecurityEvent | None:
        """Check for brute force authentication attempts."""
        source_ip = session.source_ip
        now = datetime.now(timezone.utc).timestamp()
        window = self.config.detection.brute_force_window
        threshold = self.config.detection.brute_force_threshold

        # Record this attempt
        self._auth_attempts[source_ip].append(now)

        # Clean old attempts
        cutoff = now - window
        self._auth_attempts[source_ip] = [
            t for t in self._auth_attempts[source_ip] if t > cutoff
        ]

        # Check threshold
        attempt_count = len(self._auth_attempts[source_ip])

        if attempt_count >= threshold:
            return SecurityEvent.create(
                session_id=session.session_id,
                source_ip=source_ip,
                severity=Severity.HIGH,
                event_type=EventType.BRUTE_FORCE_DETECTED,
                description=f"Brute force attack detected: {attempt_count} attempts in {window}s window",
                metadata={
                    "attempt_count": attempt_count,
                    "window_seconds": window,
                    "threshold": threshold,
                },
            )

        return None

    async def _check_commands(self, session: Session) -> list[SecurityEvent]:
        """Analyze commands for suspicious patterns."""
        events: list[SecurityEvent] = []

        for cmd in session.commands:
            command_lower = cmd.raw_command.lower()

            # Check for suspicious commands
            for suspicious in self._suspicious_commands:
                if suspicious in command_lower:
                    event = SecurityEvent.create(
                        session_id=session.session_id,
                        source_ip=session.source_ip,
                        severity=Severity.MEDIUM,
                        event_type=EventType.SUSPICIOUS_COMMAND,
                        description=f"Suspicious command executed: {cmd.raw_command}",
                        metadata={
                            "command": cmd.raw_command,
                            "category": "suspicious",
                        },
                    )
                    events.append(event)
                    break

            # Check for reconnaissance
            for recon in self._recon_commands:
                if recon in command_lower:
                    event = SecurityEvent.create(
                        session_id=session.session_id,
                        source_ip=session.source_ip,
                        severity=Severity.LOW,
                        event_type=EventType.RECONNAISSANCE,
                        description=f"Reconnaissance command: {cmd.raw_command}",
                        metadata={
                            "command": cmd.raw_command,
                            "category": "reconnaissance",
                        },
                    )
                    events.append(event)
                    break

        return events

    async def _check_http_requests(self, session: Session) -> list[SecurityEvent]:
        """Analyze HTTP requests for enumeration patterns."""
        events: list[SecurityEvent] = []

        source_ip = session.source_ip
        now = datetime.now(timezone.utc).timestamp()
        window = self.config.detection.request_rate_window
        threshold = self.config.detection.request_rate_threshold

        # Record request
        self._http_requests[source_ip].append(now)

        # Clean old requests
        cutoff = now - window
        self._http_requests[source_ip] = [
            t for t in self._http_requests[source_ip] if t > cutoff
        ]

        # Check rate
        request_count = len(self._http_requests[source_ip])

        if request_count >= threshold:
            event = SecurityEvent.create(
                session_id=session.session_id,
                source_ip=source_ip,
                severity=Severity.MEDIUM,
                event_type=EventType.HTTP_RATE_LIMIT,
                description=f"High request rate: {request_count} requests in {window}s",
                metadata={
                    "request_count": request_count,
                    "window_seconds": window,
                    "threshold": threshold,
                },
            )
            events.append(event)

        # Check for enumeration patterns
        paths = [req.path for req in session.http_requests]
        unique_paths = set(paths)

        if len(unique_paths) > 20:  # Arbitrary threshold
            event = SecurityEvent.create(
                session_id=session.session_id,
                source_ip=source_ip,
                severity=Severity.MEDIUM,
                event_type=EventType.ENUMERATION,
                description=f"Directory enumeration detected: {len(unique_paths)} unique paths",
                metadata={
                    "path_count": len(unique_paths),
                    "paths": list(unique_paths)[:50],  # Limit stored paths
                },
            )
            events.append(event)

        return events

    async def _check_connection_patterns(self, session: Session) -> SecurityEvent | None:
        """Check for unusual connection patterns."""
        # Get all sessions from this IP
        sessions = await self.session_manager.get_sessions_by_ip(session.source_ip)

        # Check for multiple protocol usage (could indicate scanning)
        protocols = set(s.protocol for s in sessions if s.protocol)

        if len(protocols) >= 2:
            return SecurityEvent.create(
                session_id=session.session_id,
                source_ip=session.source_ip,
                severity=Severity.LOW,
                event_type=EventType.RECONNAISSANCE,
                description=f"Multiple protocols used from same source: {protocols}",
                metadata={
                    "protocols": [p.value for p in protocols],
                },
            )

        return None

    async def record_auth_attempt(self, source_ip: str) -> None:
        """Record an authentication attempt for rate tracking."""
        now = datetime.now(timezone.utc).timestamp()
        self._auth_attempts[source_ip].append(now)

    async def get_threat_summary(self) -> dict[str, Any]:
        """Get summary of detected threats."""
        # Get events from database
        events = await self.database.get_security_events(limit=1000)

        summary = {
            "total_events": len(events),
            "by_severity": defaultdict(int),
            "by_type": defaultdict(int),
            "top_source_ips": defaultdict(int),
            "recent_high_severity": [],
        }

        for event in events:
            summary["by_severity"][event.get("severity", "unknown")] += 1
            summary["by_type"][event.get("event_type", "unknown")] += 1
            summary["top_source_ips"][event.get("source_ip", "unknown")] += 1

            if event.get("severity") in ["high", "critical"]:
                summary["recent_high_severity"].append(event)

        # Sort and limit
        summary["top_source_ips"] = dict(
            sorted(
                summary["top_source_ips"].items(),
                key=lambda x: x[1],
                reverse=True,
            )[:10]
        )

        return summary

    def clear_tracking_data(self, max_age_hours: int = 24) -> None:
        """Clear old tracking data."""
        cutoff = datetime.now(timezone.utc).timestamp() - (max_age_hours * 3600)

        for ip in list(self._auth_attempts.keys()):
            self._auth_attempts[ip] = [
                t for t in self._auth_attempts[ip] if t > cutoff
            ]
            if not self._auth_attempts[ip]:
                del self._auth_attempts[ip]

        for ip in list(self._http_requests.keys()):
            self._http_requests[ip] = [
                t for t in self._http_requests[ip] if t > cutoff
            ]
            if not self._http_requests[ip]:
                del self._http_requests[ip]
