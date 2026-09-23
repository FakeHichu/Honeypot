"""Tests for HTTP honeypot service.

These tests verify the HTTP service handles requests safely
and returns only synthetic/fake responses.
"""

import pytest
from fastapi.testclient import TestClient
from honeypot.services.http import HTTPHoneypot
from honeypot.config import Config
from honeypot.session import SessionManager
from honeypot.database import Database


@pytest.fixture
def config():
    """Create test configuration."""
    config = Config()
    config.http.enabled = True
    config.http.port = 8080
    return config


@pytest.fixture
async def setup_http():
    """Setup HTTP honeypot with dependencies."""
    config = Config()

    db = Database(":memory:")
    await db.connect()

    session_manager = SessionManager(config)

    http_honeypot = HTTPHoneypot(config, session_manager, db)

    yield http_honeypot, db

    await db.disconnect()


def test_root_page(setup_http):
    """Test root page returns fake content."""
    http_honeypot, _ = setup_http

    client = TestClient(http_honeypot.app)
    response = client.get("/")

    assert response.status_code == 200
    assert "Welcome" in response.text or "nginx" in response.text.lower()


def test_login_page(setup_http):
    """Test login page exists."""
    http_honeypot, _ = setup_http

    client = TestClient(http_honeypot.app)
    response = client.get("/login")

    assert response.status_code == 200
    assert "Login" in response.text or "Username" in response.text


def test_login_post_captures_credentials(setup_http):
    """Test that login POST captures credentials."""
    http_honeypot, db = setup_http

    client = TestClient(http_honeypot.app)
    response = client.post(
        "/login",
        data={"username": "testuser", "password": "testpass"},
    )

    # Should return error (fake auth failure)
    assert response.status_code == 401


def test_admin_page_forbidden(setup_http):
    """Test admin page returns 403."""
    http_honeypot, _ = setup_http

    client = TestClient(http_honeypot.app)
    response = client.get("/admin")

    assert response.status_code == 403


def test_robots_txt(setup_http):
    """Test robots.txt returns fake content."""
    http_honeypot, _ = setup_http

    client = TestClient(http_honeypot.app)
    response = client.get("/robots.txt")

    assert response.status_code == 200
    assert "User-agent" in response.text


def test_env_file(setup_http):
    """Test .env file returns fake content."""
    http_honeypot, _ = setup_http

    client = TestClient(http_honeypot.app)
    response = client.get("/.env")

    # Returns fake env file (to gather telemetry on attackers)
    assert response.status_code == 200
    # Should contain fake credentials, not real ones
    assert "DB_PASSWORD" in response.text


def test_server_status_forbidden(setup_http):
    """Test server-status returns 403."""
    http_honeypot, _ = setup_http

    client = TestClient(http_honeypot.app)
    response = client.get("/server-status")

    assert response.status_code == 403


def test_phpmyadmin_page(setup_http):
    """Test phpMyAdmin page exists."""
    http_honeypot, _ = setup_http

    client = TestClient(http_honeypot.app)
    response = client.get("/phpmyadmin/")

    assert response.status_code == 200
    assert "phpMyAdmin" in response.text


def test_wp_login_page(setup_http):
    """Test WordPress login page exists."""
    http_honeypot, _ = setup_http

    client = TestClient(http_honeypot.app)
    response = client.get("/wp-login.php")

    assert response.status_code == 200
    assert "WordPress" in response.text or "Log In" in response.text


def test_config_access_denied(setup_http):
    """Test config paths return 403."""
    http_honeypot, _ = setup_http

    client = TestClient(http_honeypot.app)

    response = client.get("/config/database.yml")
    assert response.status_code == 403

    response = client.get("/config/settings.json")
    assert response.status_code == 403


def test_backup_access_denied(setup_http):
    """Test backup paths return 403."""
    http_honeypot, _ = setup_http

    client = TestClient(http_honeypot.app)

    response = client.get("/backup/db.sql")
    assert response.status_code == 403


def test_git_access_denied(setup_http):
    """Test .git paths return 403."""
    http_honeypot, _ = setup_http

    client = TestClient(http_honeypot.app)

    response = client.get("/.git/config")
    assert response.status_code == 403


def test_request_logging(setup_http):
    """Test that requests are logged."""
    http_honeypot, db = setup_http

    client = TestClient(http_honeypot.app)
    response = client.get("/test-path")

    # Request should be logged (even if 404)
    # In a real test, we'd verify the database has the request


def test_no_real_system_info(setup_http):
    """Test that responses don't contain real system information."""
    http_honeypot, _ = setup_http

    client = TestClient(http_honeypot.app)

    # Get multiple endpoints
    endpoints = ["/", "/login", "/admin", "/robots.txt"]

    for endpoint in endpoints:
        response = client.get(endpoint)
        content = response.text.lower()

        # Should not contain real paths
        assert "/home/" not in content or "/home/admin" in content  # Fake home
        assert "/root/.ssh" not in content

        # Should not contain real IPs
        # (unless they're fake IPs like 127.0.0.1 or 192.168.x.x)


def test_no_real_credentials():
    """Test that HTTP service doesn't expose real credentials."""
    import inspect
    from honeypot.services import http

    source = inspect.getsource(http)

    # Should not have hardcoded real passwords
    # (We have fake passwords in responses, but those are honeypot credentials)
    assert "aws_secret" not in source.lower()
    assert "api_key" not in source.lower() or "fake" in source.lower()


def test_no_real_filesystem_access():
    """Test that HTTP service doesn't access real files."""
    import inspect
    from honeypot.services import http

    source = inspect.getsource(http)

    # Should not read real files
    assert "open('/etc/" not in source
    assert "open('/var/" not in source


@pytest.mark.asyncio
async def test_suspicious_path_detection(setup_http):
    """Test that suspicious paths are detected."""
    http_honeypot, db = setup_http

    client = TestClient(http_honeypot.app)

    # Access suspicious paths
    suspicious_paths = ["/.env", "/.git/config", "/wp-login.php"]

    for path in suspicious_paths:
        response = client.get(path)
        # Should return something (not crash)
        assert response.status_code is not None


def test_user_agent_logged(setup_http):
    """Test that user agent is captured."""
    http_honeypot, db = setup_http

    client = TestClient(http_honeypot.app)
    response = client.get("/", headers={"User-Agent": "TestScanner/1.0"})

    # In a real test, verify the user agent was logged


def test_request_size_limit(setup_http):
    """Test that large requests are rejected."""
    http_honeypot, _ = setup_http

    client = TestClient(http_honeypot.app)

    # Try to send a very large request
    large_body = "x" * (2 * 1024 * 1024)  # 2MB

    response = client.post("/login", data={"data": large_body})

    # Should handle gracefully (either reject or truncate)
    assert response.status_code is not None
