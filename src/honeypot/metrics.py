"""
Prometheus metrics for the honeypot.

Exposes metrics endpoint bound to localhost by default.
"""

from typing import Any

from prometheus_client import Counter, Gauge, Histogram, start_http_server

from honeypot.config import Config
from honeypot.logging import get_logger


class MetricsManager:
    """
    Manages Prometheus metrics for the honeypot.

    SECURITY: Metrics endpoint binds to localhost by default.
    Management interfaces are not publicly exposed.
    """

    def __init__(self, config: Config) -> None:
        """Initialize the metrics manager."""
        self.config = config
        self.logger = get_logger()
        self._started = False

        # Define metrics
        self._sessions_total = Counter(
            "honeypot_sessions_total",
            "Total number of sessions",
            ["protocol"],
        )

        self._sessions_active = Gauge(
            "honeypot_sessions_active",
            "Number of active sessions",
        )

        self._auth_attempts_total = Counter(
            "honeypot_auth_attempts_total",
            "Total authentication attempts",
            ["method", "result"],
        )

        self._commands_total = Counter(
            "honeypot_commands_total",
            "Total commands executed",
        )

        self._http_requests_total = Counter(
            "honeypot_http_requests_total",
            "Total HTTP requests",
            ["method", "path"],
        )

        self._security_events_total = Counter(
            "honeypot_security_events_total",
            "Total security events",
            ["severity", "event_type"],
        )

        self._errors_total = Counter(
            "honeypot_errors_total",
            "Total errors",
            ["type"],
        )

        self._database_errors_total = Counter(
            "honeypot_database_errors_total",
            "Total database errors",
        )

        self._session_duration = Histogram(
            "honeypot_session_duration_seconds",
            "Session duration in seconds",
        )

    async def start(self) -> None:
        """Start the metrics HTTP server."""
        if not self.config.metrics.enabled:
            self.logger.info("Metrics are disabled")
            return

        try:
            # Bind to localhost only for security
            start_http_server(
                port=self.config.metrics.port,
                addr=self.config.metrics.host,
            )
            self._started = True
            self.logger.info(
                f"Metrics server started on {self.config.metrics.host}:{self.config.metrics.port}"
            )
        except Exception as e:
            self.logger.error(f"Failed to start metrics server: {e}", exc_info=True)

    def record_session_start(self, protocol: str) -> None:
        """Record a new session."""
        self._sessions_total.labels(protocol=protocol).inc()
        self._sessions_active.inc()

    def record_session_end(self) -> None:
        """Record a session end."""
        self._sessions_active.dec()

    def record_session_duration(self, duration: float) -> None:
        """Record session duration."""
        self._session_duration.observe(duration)

    def record_auth_attempt(self, method: str, result: str) -> None:
        """Record an authentication attempt."""
        self._auth_attempts_total.labels(method=method, result=result).inc()

    def record_command(self) -> None:
        """Record a command execution."""
        self._commands_total.inc()

    def record_http_request(self, method: str, path: str) -> None:
        """Record an HTTP request."""
        # Normalize path to prevent label explosion
        normalized_path = self._normalize_path(path)
        self._http_requests_total.labels(method=method, path=normalized_path).inc()

    def record_security_event(self, severity: str, event_type: str) -> None:
        """Record a security event."""
        self._security_events_total.labels(severity=severity, event_type=event_type).inc()

    def record_error(self, error_type: str) -> None:
        """Record an error."""
        self._errors_total.labels(type=error_type).inc()

    def record_database_error(self) -> None:
        """Record a database error."""
        self._database_errors_total.inc()

    def _normalize_path(self, path: str) -> str:
        """Normalize path to prevent label explosion."""
        # Limit to first 50 chars
        if len(path) > 50:
            return path[:47] + "..."

        # Replace dynamic segments
        import re

        # Replace UUIDs
        path = re.sub(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
            "{uuid}",
            path,
            flags=re.IGNORECASE,
        )

        # Replace numbers
        path = re.sub(r"/\d+", "/{id}", path)

        return path

    def get_metrics_summary(self) -> dict[str, Any]:
        """Get summary of collected metrics."""
        return {
            "sessions": {
                "total": self._sessions_total._value.sum() if hasattr(self._sessions_total, '_value') else 0,
                "active": self._sessions_active._value._value if hasattr(self._sessions_active, '_value') else 0,
            },
            "started": self._started,
        }
