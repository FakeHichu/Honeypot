"""Configuration management for the honeypot."""

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, field_validator


class SSHConfig(BaseModel):
    """SSH service configuration."""

    enabled: bool = True
    host: str = "0.0.0.0"
    port: int = Field(default=2222, ge=1, le=65535)
    max_connections: int = Field(default=100, ge=1)
    connection_timeout: int = Field(default=300, ge=1)
    authentication_timeout: int = Field(default=30, ge=1)
    server_version: str = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1"


class HTTPConfig(BaseModel):
    """HTTP service configuration."""

    enabled: bool = True
    host: str = "0.0.0.0"
    port: int = Field(default=8080, ge=1, le=65535)
    max_connections: int = Field(default=200, ge=1)
    request_timeout: int = Field(default=30, ge=1)
    max_request_size: int = Field(default=1048576, ge=1024)


class DatabaseConfig(BaseModel):
    """Database configuration."""

    path: str = "data/honeypot.db"


class LoggingConfig(BaseModel):
    """Logging configuration."""

    directory: str = "logs"
    level: str = "INFO"
    retention_days: int = Field(default=30, ge=1)
    max_file_size: int = Field(default=104857600, ge=1048576)

    @field_validator("level")
    @classmethod
    def validate_level(cls, v: str) -> str:
        """Validate log level."""
        valid_levels = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        if v.upper() not in valid_levels:
            raise ValueError(f"Invalid log level: {v}. Must be one of {valid_levels}")
        return v.upper()


class DetectionConfig(BaseModel):
    """Detection engine configuration."""

    enabled: bool = True
    brute_force_threshold: int = Field(default=5, ge=1)
    brute_force_window: int = Field(default=300, ge=10)
    request_rate_threshold: int = Field(default=100, ge=10)
    request_rate_window: int = Field(default=60, ge=10)


class AlertsConfig(BaseModel):
    """Alerting configuration."""

    enabled: bool = False
    webhook_url: str = ""
    timeout: int = Field(default=10, ge=1)
    max_retries: int = Field(default=3, ge=0)


class MetricsConfig(BaseModel):
    """Metrics configuration."""

    enabled: bool = True
    host: str = "127.0.0.1"
    port: int = Field(default=9090, ge=1, le=65535)


class DashboardAuthConfig(BaseModel):
    """Dashboard authentication configuration."""

    enabled: bool = False
    username: str = "admin"
    password_hash: str = ""


class DashboardConfig(BaseModel):
    """Dashboard configuration."""

    enabled: bool = True
    # Dashboard is served on the same HTTP port under /dashboard path
    # Set host/port only if running on separate port (not recommended)
    host: str | None = None
    port: int | None = None
    auth: DashboardAuthConfig = Field(default_factory=DashboardAuthConfig)
    session_timeout: int = Field(default=3600, ge=60)
    auto_refresh_interval: int = Field(default=5, ge=1, le=300)


class FakeUser(BaseModel):
    """Fake user configuration."""

    name: str
    uid: int = Field(ge=0)
    gid: int = Field(ge=0)
    home: str
    shell: str = "/bin/bash"


class FakeCredential(BaseModel):
    """Fake credential for honeypot authentication."""

    username: str
    password: str
    allowed: bool = True


class FilesystemConfig(BaseModel):
    """Virtual filesystem configuration."""

    hostname: str = "webserver-prod-01"
    operating_system: str = "Ubuntu 22.04.3 LTS"
    users: list[FakeUser] = []
    fake_credentials: list[FakeCredential] = []


class ServerConfig(BaseModel):
    """Server-level configuration."""

    hostname: str = "webserver-prod-01"
    timezone: str = "UTC"


class Config(BaseModel):
    """Root configuration model."""

    server: ServerConfig = Field(default_factory=ServerConfig)
    ssh: SSHConfig = Field(default_factory=SSHConfig)
    http: HTTPConfig = Field(default_factory=HTTPConfig)
    database: DatabaseConfig = Field(default_factory=DatabaseConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    detection: DetectionConfig = Field(default_factory=DetectionConfig)
    alerts: AlertsConfig = Field(default_factory=AlertsConfig)
    metrics: MetricsConfig = Field(default_factory=MetricsConfig)
    dashboard: DashboardConfig = Field(default_factory=DashboardConfig)
    filesystem: FilesystemConfig = Field(default_factory=FilesystemConfig)

    def validate_paths(self, base_dir: Path) -> list[str]:
        """Validate all file paths in configuration."""
        errors = []

        # Check database directory
        db_path = base_dir / self.database.path
        db_dir = db_path.parent
        if not db_dir.exists():
            try:
                db_dir.mkdir(parents=True, exist_ok=True)
            except OSError as e:
                errors.append(f"Cannot create database directory {db_dir}: {e}")

        # Check log directory
        log_dir = base_dir / self.logging.directory
        if not log_dir.exists():
            try:
                log_dir.mkdir(parents=True, exist_ok=True)
            except OSError as e:
                errors.append(f"Cannot create log directory {log_dir}: {e}")

        return errors


def load_config(config_path: str | Path | None = None) -> Config:
    """Load configuration from YAML file."""
    if config_path is None:
        config_path = Path("config/honeypot.yaml")

    config_path = Path(config_path)

    if not config_path.exists():
        raise FileNotFoundError(f"Configuration file not found: {config_path}")

    with open(config_path) as f:
        data = yaml.safe_load(f)

    if data is None:
        raise ValueError(f"Configuration file is empty: {config_path}")

    return Config(**data)


def validate_config(config: Config, base_dir: Path | None = None) -> list[str]:
    """Validate configuration and return any errors."""
    errors = []

    # Pydantic validation already happened during construction
    # Now validate paths and other runtime concerns

    if base_dir is None:
        base_dir = Path.cwd()

    # Validate paths
    path_errors = config.validate_paths(base_dir)
    errors.extend(path_errors)

    # Validate alert webhook URL if alerts are enabled
    if config.alerts.enabled:
        if not config.alerts.webhook_url:
            errors.append("Alerts are enabled but webhook_url is empty")
        elif not config.alerts.webhook_url.startswith(("http://", "https://")):
            errors.append(f"Invalid webhook_url: {config.alerts.webhook_url}")

    # Validate at least one service is enabled
    if not config.ssh.enabled and not config.http.enabled:
        errors.append("At least one service (SSH or HTTP) must be enabled")

    # Validate port conflicts
    if config.ssh.enabled and config.http.enabled:
        if config.ssh.port == config.http.port:
            errors.append(f"SSH and HTTP services cannot use the same port: {config.ssh.port}")

    # Check metrics port conflicts
    if config.metrics.enabled:
        if config.ssh.enabled and config.metrics.port == config.ssh.port:
            errors.append(f"Metrics and SSH services cannot use the same port: {config.metrics.port}")
        if config.http.enabled and config.metrics.port == config.http.port:
            errors.append(f"Metrics and HTTP services cannot use the same port: {config.metrics.port}")

    # Check dashboard port conflicts (if using separate port)
    if config.dashboard.enabled and config.dashboard.port:
        if config.ssh.enabled and config.dashboard.port == config.ssh.port:
            errors.append(f"Dashboard and SSH services cannot use the same port: {config.dashboard.port}")
        if config.http.enabled and config.dashboard.port == config.http.port:
            errors.append(f"Dashboard and HTTP services cannot use the same port: {config.dashboard.port}")
        if config.metrics.enabled and config.dashboard.port == config.metrics.port:
            errors.append(f"Dashboard and Metrics services cannot use the same port: {config.dashboard.port}")

    return errors
