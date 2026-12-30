"""Dashboard configuration."""

from honeypot.config import DashboardConfig as BaseDashboardConfig


class DashboardConfig(BaseDashboardConfig):
    """Extended dashboard configuration with computed properties."""

    @property
    def is_separate_port(self) -> bool:
        """Check if dashboard runs on a separate port."""
        return self.port is not None

    @property
    def bind_host(self) -> str:
        """Get the bind host for the dashboard."""
        return self.host or "127.0.0.1"

    @property
    def bind_port(self) -> int:
        """Get the bind port for the dashboard."""
        return self.port or 8080  # Default to HTTP port