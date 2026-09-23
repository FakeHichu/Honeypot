"""Data models for the honeypot."""

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Protocol(str, Enum):
    """Supported protocols."""

    SSH = "ssh"
    HTTP = "http"


class AuthenticationMethod(str, Enum):
    """Authentication methods."""

    PASSWORD = "password"
    PUBLICKEY = "publickey"
    KEYBOARD_INTERACTIVE = "keyboard-interactive"


class AuthenticationResult(str, Enum):
    """Authentication results."""

    SUCCESS = "success"
    FAILED = "failed"
    NONE = "none"


class Severity(str, Enum):
    """Event severity levels."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EventType(str, Enum):
    """Types of security events."""

    # Connection events
    CONNECTION_NEW = "connection_new"
    CONNECTION_CLOSED = "connection_closed"
    CONNECTION_TIMEOUT = "connection_timeout"

    # Authentication events
    AUTH_ATTEMPT = "auth_attempt"
    AUTH_SUCCESS = "auth_success"
    AUTH_FAILED = "auth_failed"
    BRUTE_FORCE_DETECTED = "brute_force_detected"

    # Command events
    COMMAND_EXECUTED = "command_executed"
    SUSPICIOUS_COMMAND = "suspicious_command"

    # HTTP events
    HTTP_REQUEST = "http_request"
    HTTP_SUSPICIOUS_PATH = "http_suspicious_path"
    HTTP_RATE_LIMIT = "http_rate_limit"

    # Detection events
    RECONNAISSANCE = "reconnaissance"
    ENUMERATION = "enumeration"
    MALFORMED_REQUEST = "malformed_request"
    PROTOCOL_VIOLATION = "protocol_violation"

    # Resource events
    RATE_LIMIT_EXCEEDED = "rate_limit_exceeded"
    MAX_CONNECTIONS_EXCEEDED = "max_connections_exceeded"


@dataclass
class AuthenticationAttempt:
    """Represents an authentication attempt."""

    timestamp: datetime
    username: str
    method: AuthenticationMethod
    result: AuthenticationResult
    source_ip: str
    session_id: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class CommandRecord:
    """Represents a command executed in the honeypot."""

    timestamp: datetime
    raw_command: str
    parsed_command: str
    arguments: list[str]
    response: str
    exit_code: int
    session_id: str


@dataclass
class HTTPRequest:
    """Represents an HTTP request to the honeypot."""

    timestamp: datetime
    method: str
    path: str
    query_params: dict[str, str]
    headers: dict[str, str]
    user_agent: str
    cookies: dict[str, str]
    body_size: int
    status_code: int
    source_ip: str
    session_id: str
    request_id: str


@dataclass
class SecurityEvent:
    """Represents a security event detected by the honeypot."""

    event_id: str
    timestamp: datetime
    session_id: str
    source_ip: str
    severity: Severity
    event_type: EventType
    description: str
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def create(
        cls,
        session_id: str,
        source_ip: str,
        severity: Severity,
        event_type: EventType,
        description: str,
        metadata: dict[str, Any] | None = None,
    ) -> "SecurityEvent":
        """Create a new security event with auto-generated ID and timestamp."""
        return cls(
            event_id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc),
            session_id=session_id,
            source_ip=source_ip,
            severity=severity,
            event_type=event_type,
            description=description,
            metadata=metadata or {},
        )


@dataclass
class Session:
    """Represents a honeypot session."""

    session_id: str
    source_ip: str
    source_port: int
    destination_port: int
    protocol: Protocol
    start_time: datetime
    end_time: datetime | None = None
    username: str | None = None
    authenticated: bool = False
    authentication_attempts: list[AuthenticationAttempt] = field(default_factory=list)
    commands: list[CommandRecord] = field(default_factory=list)
    http_requests: list[HTTPRequest] = field(default_factory=list)
    security_events: list[SecurityEvent] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def create(
        cls,
        source_ip: str,
        source_port: int,
        destination_port: int,
        protocol: Protocol,
    ) -> "Session":
        """Create a new session with auto-generated ID and timestamp."""
        return cls(
            session_id=str(uuid.uuid4()),
            source_ip=source_ip,
            source_port=source_port,
            destination_port=destination_port,
            protocol=protocol,
            start_time=datetime.now(timezone.utc),
        )

    def add_auth_attempt(self, attempt: AuthenticationAttempt) -> None:
        """Add an authentication attempt to this session."""
        self.authentication_attempts.append(attempt)

    def add_command(self, command: CommandRecord) -> None:
        """Add a command record to this session."""
        self.commands.append(command)

    def add_http_request(self, request: HTTPRequest) -> None:
        """Add an HTTP request to this session."""
        self.http_requests.append(request)

    def add_security_event(self, event: SecurityEvent) -> None:
        """Add a security event to this session."""
        self.security_events.append(event)

    def close(self) -> None:
        """Mark the session as closed."""
        self.end_time = datetime.now(timezone.utc)

    @property
    def duration_seconds(self) -> float | None:
        """Get session duration in seconds."""
        if self.end_time is None:
            return None
        return (self.end_time - self.start_time).total_seconds()

    def to_dict(self) -> dict[str, Any]:
        """Convert session to dictionary for serialization."""
        return {
            "session_id": self.session_id,
            "source_ip": self.source_ip,
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "protocol": self.protocol.value,
            "start_time": self.start_time.isoformat(),
            "end_time": self.end_time.isoformat() if self.end_time else None,
            "username": self.username,
            "authenticated": self.authenticated,
            "authentication_attempts": len(self.authentication_attempts),
            "commands": len(self.commands),
            "http_requests": len(self.http_requests),
            "security_events": len(self.security_events),
            "metadata": self.metadata,
        }
