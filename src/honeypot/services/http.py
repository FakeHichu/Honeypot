"""
HTTP Honeypot Service.

CRITICAL SECURITY:
- This HTTP server never returns real system information
- All responses are synthetic/fake
- No real credentials, secrets, or files are exposed
- Request data is recorded as honeypot telemetry
"""

import asyncio
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse

from honeypot.config import Config
from honeypot.database import Database
from honeypot.logging import get_logger
from honeypot.models import EventType, HTTPRequest, Protocol, Severity
from honeypot.session import SessionManager


class HTTPHoneypot:
    """
    HTTP Honeypot Service.

    SECURITY: This service provides fake responses.
    No real system information is exposed.
    """

    def __init__(
        self,
        config: Config,
        session_manager: SessionManager,
        database: Database,
    ) -> None:
        """Initialize the HTTP honeypot."""
        self.config = config
        self.session_manager = session_manager
        self.database = database
        self.logger = get_logger()
        self.app = FastAPI(title="Apache/2.4.52 (Ubuntu)")
        self._setup_routes()
        self._server: Any = None

    def _setup_routes(self) -> None:
        """Setup fake HTTP routes."""

        @self.app.middleware("http")
        async def log_request(request: Request, call_next: Any) -> Response:
            """Log all incoming requests."""
            # Get source IP
            source_ip = request.client.host if request.client else "unknown"
            source_port = request.client.port if request.client else 0

            # Create session for this connection
            session = await self.session_manager.create_session(
                source_ip=source_ip,
                source_port=source_port,
                destination_port=self.config.http.port,
                protocol=Protocol.HTTP,
            )

            # Parse request data
            request_id = str(uuid.uuid4())
            method = request.method
            path = str(request.url.path)
            query_params = dict(request.query_params)
            headers = dict(request.headers)
            user_agent = headers.get("user-agent", "Unknown")
            cookies = dict(request.cookies)

            # Get body size
            body = await request.body()
            body_size = len(body)

            # Process the request
            response = await call_next(request)

            # Record the HTTP request
            http_request = HTTPRequest(
                timestamp=datetime.now(timezone.utc),
                method=method,
                path=path,
                query_params=query_params,
                headers=headers,
                user_agent=user_agent,
                cookies=cookies,
                body_size=body_size,
                status_code=response.status_code,
                source_ip=source_ip,
                session_id=session.session_id,
                request_id=request_id,
            )

            session.add_http_request(http_request)
            await self.database.save_http_request(http_request)
            await self.database.save_session(session)

            # Check for suspicious paths
            await self._check_suspicious_path(session.session_id, path, source_ip)

            return response

        @self.app.get("/")
        async def root() -> HTMLResponse:
            """Fake root page."""
            return HTMLResponse(content=self._fake_root_page(), status_code=200)

        @self.app.get("/login")
        async def login_page() -> HTMLResponse:
            """Fake login page."""
            return HTMLResponse(content=self._fake_login_page(), status_code=200)

        @self.app.post("/login")
        async def login_post(request: Request) -> Response:
            """Handle fake login."""
            form = await request.form()
            username = form.get("username", "")
            password = form.get("password", "")

            # Record credentials as honeypot telemetry
            source_ip = request.client.host if request.client else "unknown"
            session_id = None

            # Find active session for this IP
            sessions = await self.session_manager.get_sessions_by_ip(source_ip)
            if sessions:
                session_id = sessions[-1].session_id

            self.logger.warning(
                f"HTTP login attempt captured - user: {username}, pass: {password}",
                session_id=session_id,
                source_ip=source_ip,
                metadata={"username": username, "form_type": "http_login"},
            )

            # Return fake error
            return HTMLResponse(
                content=self._fake_login_error(),
                status_code=401,
            )

        @self.app.get("/admin")
        async def admin_page() -> HTMLResponse:
            """Fake admin page."""
            return HTMLResponse(content=self._fake_admin_page(), status_code=403)

        @self.app.get("/admin/login")
        async def admin_login_page() -> HTMLResponse:
            """Fake admin login page."""
            return HTMLResponse(content=self._fake_admin_login_page(), status_code=200)

        @self.app.post("/admin/login")
        async def admin_login_post(request: Request) -> Response:
            """Handle fake admin login."""
            return await login_post(request)

        @self.app.get("/robots.txt")
        async def robots() -> Response:
            """Fake robots.txt."""
            content = (
                "User-agent: *\n"
                "Disallow: /admin/\n"
                "Disallow: /config/\n"
                "Disallow: /backup/\n"
                "Disallow: /.git/\n"
            )
            return Response(content=content, media_type="text/plain", status_code=200)

        @self.app.get("/.env")
        async def env_file(request: Request) -> Response:
            """Fake .env file - record suspicious access."""
            source_ip = request.client.host if request.client else "unknown"

            self.logger.warning(
                "Attempted access to .env file",
                source_ip=source_ip,
                metadata={"path": "/.env", "severity": "high"},
            )

            # Return fake env file
            content = (
                "APP_ENV=production\n"
                "APP_DEBUG=false\n"
                "DB_HOST=localhost\n"
                "DB_DATABASE=webapp\n"
                "DB_USERNAME=webapp_user\n"
                "DB_PASSWORD=super_secret_password_123\n"
            )
            return Response(content=content, media_type="text/plain", status_code=200)

        @self.app.get("/server-status")
        async def server_status(request: Request) -> Response:
            """Fake server status page."""
            source_ip = request.client.host if request.client else "unknown"

            self.logger.warning(
                "Attempted access to server-status",
                source_ip=source_ip,
                metadata={"path": "/server-status"},
            )

            return HTMLResponse(content=self._fake_server_status(), status_code=403)

        @self.app.get("/phpmyadmin/")
        async def phpmyadmin(request: Request) -> HTMLResponse:
            """Fake phpMyAdmin page."""
            return HTMLResponse(content=self._fake_phpmyadmin(), status_code=200)

        @self.app.post("/phpmyadmin/")
        async def phpmyadmin_post(request: Request) -> Response:
            """Handle fake phpMyAdmin login."""
            return await login_post(request)

        @self.app.get("/wp-login.php")
        async def wp_login(request: Request) -> HTMLResponse:
            """Fake WordPress login page."""
            return HTMLResponse(content=self._fake_wp_login(), status_code=200)

        @self.app.post("/wp-login.php")
        async def wp_login_post(request: Request) -> Response:
            """Handle fake WordPress login."""
            return await login_post(request)

        @self.app.get("/config/{path:path}")
        async def config_path(request: Request) -> Response:
            """Fake config files."""
            return Response(content="Access denied", status_code=403)

        @self.app.get("/backup/{path:path}")
        async def backup_path(request: Request) -> Response:
            """Fake backup files."""
            return Response(content="Access denied", status_code=403)

        @self.app.get("/.git/{path:path}")
        async def git_path(request: Request) -> Response:
            """Fake git directory access."""
            return Response(content="Access denied", status_code=403)

    async def _check_suspicious_path(
        self, session_id: str, path: str, source_ip: str
    ) -> None:
        """Check for suspicious paths and record events."""
        suspicious_patterns = [
            (r"\.env", "Attempted access to environment file"),
            (r"\.git", "Attempted access to git repository"),
            (r"wp-login\.php", "WordPress login attempt"),
            (r"phpmyadmin", "phpMyAdmin access attempt"),
            (r"admin", "Admin panel access attempt"),
            (r"\.bak", "Attempted access to backup file"),
            (r"\.sql", "Attempted access to SQL file"),
            (r"\.zip", "Attempted access to archive file"),
            (r"\.tar", "Attempted access to archive file"),
            (r"config", "Attempted access to config"),
            (r"backup", "Attempted access to backup"),
        ]

        import re

        for pattern, description in suspicious_patterns:
            if re.search(pattern, path, re.IGNORECASE):
                await self.session_manager.record_security_event(
                    session_id,
                    EventType.HTTP_SUSPICIOUS_PATH,
                    Severity.MEDIUM,
                    description,
                    metadata={"path": path, "pattern": pattern},
                )
                break

    def _fake_root_page(self) -> str:
        """Generate fake root page."""
        return """<!DOCTYPE html>
<html>
<head>
    <title>Welcome to nginx!</title>
    <style>
        body {
            width: 35em;
            margin: 0 auto;
            font-family: Tahoma, Verdana, Arial, sans-serif;
        }
    </style>
</head>
<body>
<h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and
working. Further configuration is required.</p>

<p>For online documentation and support please refer to
<a href="http://nginx.org/">nginx.org</a>.<br/>
Commercial support is available at
<a href="http://nginx.com/">nginx.com</a>.</p>

<p><em>Thank you for using nginx.</em></p>
</body>
</html>"""

    def _fake_login_page(self) -> str:
        """Generate fake login page."""
        return """<!DOCTYPE html>
<html>
<head>
    <title>Login</title>
    <style>
        body { font-family: Arial; margin: 50px; }
        .login { max-width: 400px; margin: 0 auto; padding: 20px; border: 1px solid #ccc; }
        input { width: 100%; padding: 10px; margin: 10px 0; }
        button { width: 100%; padding: 10px; background: #007bff; color: white; border: none; }
    </style>
</head>
<body>
    <div class="login">
        <h2>User Login</h2>
        <form method="post">
            <input type="text" name="username" placeholder="Username" required>
            <input type="password" name="password" placeholder="Password" required>
            <button type="submit">Login</button>
        </form>
    </div>
</body>
</html>"""

    def _fake_login_error(self) -> str:
        """Generate fake login error."""
        return """<!DOCTYPE html>
<html>
<head>
    <title>Login Error</title>
    <style>
        body { font-family: Arial; margin: 50px; }
        .error { color: red; text-align: center; }
    </style>
</head>
<body>
    <div class="error">
        <h2>Invalid credentials</h2>
        <p>Please check your username and password.</p>
        <a href="/login">Try again</a>
    </div>
</body>
</html>"""

    def _fake_admin_page(self) -> str:
        """Generate fake admin page."""
        return """<!DOCTYPE html>
<html>
<head>
    <title>Access Denied</title>
</head>
<body>
    <h1>403 Forbidden</h1>
    <p>You don't have permission to access this resource.</p>
</body>
</html>"""

    def _fake_admin_login_page(self) -> str:
        """Generate fake admin login page."""
        return """<!DOCTYPE html>
<html>
<head>
    <title>Admin Login</title>
    <style>
        body { font-family: Arial; margin: 50px; background: #1a1a1a; color: white; }
        .login { max-width: 400px; margin: 0 auto; padding: 20px; border: 1px solid #333; }
        input { width: 100%; padding: 10px; margin: 10px 0; }
        button { width: 100%; padding: 10px; background: #dc3545; color: white; border: none; }
    </style>
</head>
<body>
    <div class="login">
        <h2>Admin Panel</h2>
        <form method="post">
            <input type="text" name="username" placeholder="Admin Username" required>
            <input type="password" name="password" placeholder="Admin Password" required>
            <button type="submit">Login</button>
        </form>
    </div>
</body>
</html>"""

    def _fake_server_status(self) -> str:
        """Generate fake server status."""
        return """<!DOCTYPE html>
<html>
<head>
    <title>403 Forbidden</title>
</head>
<body>
    <h1>Forbidden</h1>
    <p>You don't have permission to access /server-status on this server.</p>
</body>
</html>"""

    def _fake_phpmyadmin(self) -> str:
        """Generate fake phpMyAdmin page."""
        return """<!DOCTYPE html>
<html>
<head>
    <title>phpMyAdmin</title>
    <style>
        body { font-family: Arial; margin: 50px; }
        .login { max-width: 400px; margin: 0 auto; padding: 20px; border: 1px solid #ccc; }
        input { width: 100%; padding: 10px; margin: 10px 0; }
        button { width: 100%; padding: 10px; background: #007bff; color: white; border: none; }
    </style>
</head>
<body>
    <div class="login">
        <h2>phpMyAdmin</h2>
        <form method="post">
            <input type="text" name="pma_username" placeholder="Username" required>
            <input type="password" name="pma_password" placeholder="Password" required>
            <button type="submit">Go</button>
        </form>
    </div>
</body>
</html>"""

    def _fake_wp_login(self) -> str:
        """Generate fake WordPress login page."""
        return """<!DOCTYPE html>
<html>
<head>
    <title>WordPress &rsaquo; Log In</title>
    <style>
        body { font-family: Arial; background: #f1f1f1; padding: 50px; }
        .login { max-width: 320px; margin: 0 auto; padding: 26px 24px; background: white; }
        input { width: 100%; padding: 3px; margin: 2px 0; font-size: 24px; }
        button { width: 100%; padding: 10px; background: #2271b1; color: white; border: none; }
    </style>
</head>
<body>
    <div class="login">
        <h1><a href="/">Powered by WordPress</a></h1>
        <form method="post">
            <p>
                <label>Username or Email Address</label>
                <input type="text" name="log" required>
            </p>
            <p>
                <label>Password</label>
                <input type="password" name="pwd" required>
            </p>
            <p><button type="submit">Log In</button></p>
        </form>
    </div>
</body>
</html>"""

    async def start(self) -> None:
        """Start the HTTP honeypot server."""
        if not self.config.http.enabled:
            self.logger.info("HTTP honeypot is disabled")
            return

        import uvicorn

        config = uvicorn.Config(
            self.app,
            host=self.config.http.host,
            port=self.config.http.port,
            log_level="error",
            access_log=False,
        )

        self._server = uvicorn.Server(config)

        self.logger.info(
            f"HTTP honeypot listening on {self.config.http.host}:{self.config.http.port}"
        )

        await self._server.serve()

    async def stop(self) -> None:
        """Stop the HTTP honeypot server."""
        if self._server:
            self._server.should_exit = True
            self.logger.info("HTTP honeypot stopped")
