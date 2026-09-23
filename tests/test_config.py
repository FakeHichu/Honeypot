"""Tests for configuration management."""

import pytest
from pathlib import Path
from honeypot.config import Config, load_config, validate_config, SSHConfig, HTTPConfig


def test_load_default_config():
    """Test loading default configuration."""
    config = load_config("config/honeypot.yaml")

    assert config.server.hostname == "webserver-prod-01"
    assert config.ssh.enabled is True
    assert config.ssh.port == 2222
    assert config.http.enabled is True
    assert config.http.port == 8080


def test_config_defaults():
    """Test configuration defaults."""
    config = Config()

    assert config.ssh.port == 2222
    assert config.http.port == 8080
    assert config.logging.level == "INFO"
    assert config.detection.enabled is True


def test_invalid_log_level():
    """Test that invalid log levels are rejected."""
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        from honeypot.config import LoggingConfig
        LoggingConfig(level="INVALID")


def test_ssh_port_validation():
    """Test SSH port validation."""
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        SSHConfig(port=70000)  # Invalid port

    with pytest.raises(ValidationError):
        SSHConfig(port=0)  # Invalid port


def test_http_port_validation():
    """Test HTTP port validation."""
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        HTTPConfig(port=-1)  # Invalid port


def test_validate_config():
    """Test configuration validation."""
    config = load_config("config/honeypot.yaml")
    errors = validate_config(config, Path.cwd())

    assert len(errors) == 0


def test_validate_config_no_services():
    """Test validation fails when no services enabled."""
    config = Config()
    config.ssh.enabled = False
    config.http.enabled = False

    errors = validate_config(config)
    assert any("At least one service" in e for e in errors)


def test_validate_config_port_conflict():
    """Test validation detects port conflicts."""
    config = Config()
    config.ssh.enabled = True
    config.http.enabled = True
    config.ssh.port = 2222
    config.http.port = 2222  # Same port

    errors = validate_config(config)
    assert any("same port" in e for e in errors)


def test_missing_config_file():
    """Test error handling for missing config file."""
    with pytest.raises(FileNotFoundError):
        load_config("nonexistent.yaml")
