"""Dashboard module for the honeypot."""

from honeypot.dashboard.config import DashboardConfig
from honeypot.dashboard.routes import setup_dashboard_routes

__all__ = ["DashboardConfig", "setup_dashboard_routes"]