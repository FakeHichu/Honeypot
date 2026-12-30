"""Pydantic models for dashboard API responses."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class SummaryStats(BaseModel):
    """Summary statistics for dashboard overview."""

    total_sessions: int = 0
    active_sessions: int = 0
    ssh_sessions: int = 0
    http_sessions: int = 0
    unique_source_ips: int = 0
    total_events: int = 0
    detected_attacks: int = 0
    alerts_generated: int = 0
    failed_auth_attempts: int = 0
    successful_auth_attempts: int = 0


class ActivityEvent(BaseModel):
    """Single activity event for live feed."""

    timestamp: datetime
    source_ip: str
    protocol: str
    source_port: int
    destination_port: int
    session_id: str
    event_type: str
    username: str | None = None
    command: str | None = None
    path: str | None = None
    detection_result: str | None = None
    severity: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class SessionSummary(BaseModel):
    """Session summary for list view."""

    session_id: str
    start_time: datetime
    end_time: datetime | None
    duration_seconds: float | None
    source_ip: str
    protocol: str
    username: str | None
    authenticated: bool
    event_count: int
    command_count: int
    http_request_count: int
    detection_count: int
    max_severity: str | None = None
    detection_status: str  # "clean", "suspicious", "malicious"


class SessionDetail(BaseModel):
    """Full session detail."""

    session_id: str
    source_ip: str
    source_port: int
    destination_port: int
    protocol: str
    start_time: datetime
    end_time: datetime | None
    duration_seconds: float | None
    username: str | None
    authenticated: bool
    authentication_attempts: list[dict[str, Any]]
    commands: list[dict[str, Any]]
    http_requests: list[dict[str, Any]]
    security_events: list[dict[str, Any]]
    metadata: dict[str, Any] = Field(default_factory=dict)


class AttackerSummary(BaseModel):
    """Attacker/source IP summary."""

    source_ip: str
    first_seen: datetime
    last_seen: datetime
    session_count: int
    event_count: int
    ssh_sessions: int
    http_sessions: int
    auth_attempts: int
    detection_count: int
    max_severity: str | None
    most_recent_activity: datetime


class DetectionAnalytics(BaseModel):
    """Detection analytics data."""

    by_rule: dict[str, int] = Field(default_factory=dict)
    by_event_type: dict[str, int] = Field(default_factory=dict)
    by_severity: dict[str, int] = Field(default_factory=dict)
    by_protocol: dict[str, int] = Field(default_factory=dict)
    by_source_ip: dict[str, int] = Field(default_factory=dict)
    timeseries_events: list[dict[str, Any]] = Field(default_factory=list)
    timeseries_sessions: list[dict[str, Any]] = Field(default_factory=list)
    timeseries_detections: list[dict[str, Any]] = Field(default_factory=list)
    top_commands: list[dict[str, Any]] = Field(default_factory=list)
    top_http_paths: list[dict[str, Any]] = Field(default_factory=list)
    auth_attempts: dict[str, int] = Field(default_factory=dict)


class AlertSummary(BaseModel):
    """Alert summary."""

    timestamp: datetime
    severity: str
    source_ip: str
    session_id: str
    detection: str
    destination: str
    status: str


class TimeRange(BaseModel):
    """Time range for queries."""

    start: datetime | None = None
    end: datetime | None = None
    preset: str | None = None  # "15m", "1h", "6h", "24h", "7d"


class PaginatedResponse(BaseModel):
    """Generic paginated response."""

    items: list[Any]
    total: int
    page: int
    page_size: int
    total_pages: int


class SearchResult(BaseModel):
    """Search result item."""

    type: str  # "session", "event", "command", "http_request"
    id: str
    title: str
    description: str
    timestamp: datetime
    source_ip: str
    session_id: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class DashboardSearchResponse(BaseModel):
    """Search response."""

    results: list[SearchResult]
    total: int
    query: str
    took_ms: float