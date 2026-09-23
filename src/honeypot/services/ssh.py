"""
SSH Honeypot Service.

CRITICAL SECURITY:
- This SSH server uses asyncssh to handle protocol details
- It NEVER executes commands on the host system
- All shell interactions use the FakeShell
- All filesystem access uses VirtualFilesystem
- No real OS users are created
"""

import asyncio
import os
import tempfile
from typing import Any

import asyncssh

from honeypot.config import Config
from honeypot.database import Database
from honeypot.filesystem.virtual_fs import VirtualFilesystem
from honeypot.logging import get_logger
from honeypot.models import (
    AuthenticationAttempt,
    AuthenticationMethod,
    AuthenticationResult,
    CommandRecord,
    EventType,
    Protocol,
    Severity,
)
from honeypot.session import SessionManager
from honeypot.shell.commands import FakeShell
from honeypot.shell.parser import CommandParser


class HoneypotSSHServer(asyncssh.SSHServer):
    """
    Custom SSH server for the honeypot.

    SECURITY: This server accepts connections but never
    executes anything on the host system.
    """

    def __init__(
        self,
        config: Config,
        session_manager: SessionManager,
        database: Database,
    ) -> None:
        """Initialize the SSH server."""
        self.config = config
        self.session_manager = session_manager
        self.database = database
        self.logger = get_logger()

        # Session state
        self.session_id: str | None = None
        self.source_ip: str = "unknown"
        self.username: str | None = None
        self.authenticated = False
        self.auth_attempts = 0

        # Get fake credentials from config
        self.fake_credentials: dict[str, str] = {}
        for cred in config.filesystem.fake_credentials:
            if cred.allowed:
                self.fake_credentials[cred.username] = cred.password

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        """Handle new connection."""
        # Get peer address
        peer = conn.get_extra_info("peername")
        if peer:
            self.source_ip = peer[0]
            source_port = peer[1]
        else:
            self.source_ip = "unknown"
            source_port = 0

        # Create session
        async def create_session_wrapper() -> None:
            session = await self.session_manager.create_session(
                source_ip=self.source_ip,
                source_port=source_port,
                destination_port=self.config.ssh.port,
                protocol=Protocol.SSH,
            )
            self.session_id = session.session_id

            self.logger.info(
                f"SSH connection from {self.source_ip}:{source_port}",
                session_id=self.session_id,
                source_ip=self.source_ip,
                metadata={"protocol": "ssh"},
            )

        # Schedule the async session creation
        asyncio.create_task(create_session_wrapper())

    def connection_lost(self, exc: Exception | None) -> None:
        """Handle connection close."""
        if self.session_id:
            async def close_session_wrapper() -> None:
                await self.session_manager.close_session(self.session_id)
                self.logger.info(
                    f"SSH connection closed from {self.source_ip}",
                    session_id=self.session_id,
                    source_ip=self.source_ip,
                )

            asyncio.create_task(close_session_wrapper())

    def begin_auth(self, username: str) -> bool:
        """Start authentication process."""
        self.username = username
        self.auth_attempts += 1
        return True

    def kbdint_auth_requested(self) -> list[str] | None:
        """Handle keyboard-interactive auth request."""
        return ["password"]

    def kbdint_challenge_received(
        self, name: str, instructions: str, lang: str, prompts: list[tuple[str, bool]]
    ) -> int | str | None:
        """Handle keyboard-interactive challenge."""
        return None

    def kbdint_auth_completed(self, auth: bool, responses: list[str]) -> bool:
        """Handle keyboard-interactive completion."""
        return False  # Not supported

    def password_auth_supported(self) -> bool:
        """Indicate password authentication is supported."""
        return True

    def validate_password(self, username: str, password: str) -> bool:
        """
        Validate password against fake credentials.

        SECURITY: This only checks against configured fake credentials.
        It never accesses real system passwords.
        """
        self.username = username
        self.auth_attempts += 1

        # Record the authentication attempt
        async def record_auth(result: AuthenticationResult) -> None:
            if self.session_id:
                attempt = AuthenticationAttempt(
                    timestamp=asyncio.get_event_loop().time(),
                    username=username,
                    method=AuthenticationMethod.PASSWORD,
                    result=result,
                    source_ip=self.source_ip,
                    session_id=self.session_id,
                    metadata={"attempt": self.auth_attempts},
                )

                session = await self.session_manager.get_session(self.session_id)
                if session:
                    session.add_auth_attempt(attempt)
                    await self.database.save_auth_attempt(attempt)

                    # Record security event
                    if result == AuthenticationResult.SUCCESS:
                        await self.session_manager.record_security_event(
                            self.session_id,
                            EventType.AUTH_SUCCESS,
                            Severity.MEDIUM,
                            f"Successful authentication for user '{username}'",
                            metadata={"method": "password"},
                        )
                    else:
                        await self.session_manager.record_security_event(
                            self.session_id,
                            EventType.AUTH_FAILED,
                            Severity.LOW,
                            f"Failed authentication for user '{username}'",
                            metadata={"method": "password", "attempt": self.auth_attempts},
                        )

        # Check if credentials match
        stored_password = self.fake_credentials.get(username)
        result = AuthenticationResult.FAILED

        if stored_password is not None:
            if stored_password == password:
                result = AuthenticationResult.SUCCESS
                self.authenticated = True

        # Record the attempt asynchronously
        asyncio.create_task(record_auth(result))

        self.logger.info(
            f"SSH auth attempt: {username} from {self.source_ip} - {'success' if result == AuthenticationResult.SUCCESS else 'failed'}",
            session_id=self.session_id,
            source_ip=self.source_ip,
            metadata={"username": username, "result": result.value},
        )

        return result == AuthenticationResult.SUCCESS

    def public_key_auth_supported(self) -> bool:
        """Indicate public key authentication is supported."""
        return True

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        """
        Validate public key.

        SECURITY: We accept any key to keep the attacker engaged,
        but this is just a honeypot - no real access is granted.
        """
        self.username = username
        self.auth_attempts += 1

        # For honeypot purposes, we can accept any key or reject all
        # Here we reject to encourage password attempts
        async def record_auth() -> None:
            if self.session_id:
                attempt = AuthenticationAttempt(
                    timestamp=asyncio.get_event_loop().time(),
                    username=username,
                    method=AuthenticationMethod.PUBLICKEY,
                    result=AuthenticationResult.FAILED,
                    source_ip=self.source_ip,
                    session_id=self.session_id,
                    metadata={"key_type": key.algorithm_name if key else "unknown"},
                )

                session = await self.session_manager.get_session(self.session_id)
                if session:
                    session.add_auth_attempt(attempt)
                    await self.database.save_auth_attempt(attempt)

        asyncio.create_task(record_auth())

        return False  # Reject public key auth to get passwords

    def session_requested(self) -> bool:
        """Handle session request after successful auth."""
        if self.session_id:
            async def update_session() -> None:
                session = await self.session_manager.get_session(self.session_id)
                if session:
                    session.authenticated = True
                    session.username = self.username
                    await self.database.save_session(session)

            asyncio.create_task(update_session())

        return True

    def shell_requested(self) -> bool:
        """Handle shell request."""
        return self.authenticated

    def exec_requested(self, command: str) -> bool:
        """
        Handle exec request.

        SECURITY: We reject exec requests to force interactive shell,
        which is safer to simulate.
        """
        return False

    def subsystem_requested(self, subsystem: str) -> bool:
        """Handle subsystem request (sftp, etc)."""
        return False


class HoneypotSSHSession(asyncssh.SSHServerSession):
    """
    SSH session handler for the honeypot.

    SECURITY: This session uses FakeShell for all commands.
    Nothing is executed on the host system.
    """

    def __init__(
        self,
        config: Config,
        session_id: str,
        source_ip: str,
        username: str,
        database: Database,
    ) -> None:
        """Initialize the SSH session."""
        self.config = config
        self.session_id = session_id
        self.source_ip = source_ip
        self.username = username
        self.database = database
        self.logger = get_logger()

        # Create virtual filesystem and fake shell
        self.filesystem = VirtualFilesystem(
            hostname=config.filesystem.hostname,
            os_version=config.filesystem.operating_system,
        )

        self.shell = FakeShell(
            filesystem=self.filesystem,
            hostname=config.filesystem.hostname,
            username=username,
        )

        self.parser = CommandParser()
        self._chan: asyncssh.SSHServerChannel | None = None
        self._input_buffer = ""

    def connection_made(self, chan: asyncssh.SSHServerChannel) -> None:
        """Handle channel open."""
        self._chan = chan

    def shell_requested(self) -> bool:
        """Handle shell request."""
        return True

    def exec_requested(self, command: str) -> bool:
        """Handle exec request."""
        return False

    def session_started(self) -> None:
        """Handle session start."""
        if self._chan:
            # Send welcome message
            welcome = (
                f"Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-76-generic x86_64)\n"
                f"\n"
                f" * Documentation:  https://help.ubuntu.com\n"
                f" * Management:     https://landscape.canonical.com\n"
                f" * Support:        https://ubuntu.com/advantage\n"
                f"\n"
                f"Last login: Sat Sep 15 10:23:45 2024 from 192.168.1.100\n"
            )
            self._chan.write(welcome)
            self._chan.write(self.shell.get_prompt())

    def data_received(self, data: str, datatype: asyncssh.DataType) -> None:
        """
        Handle received data (user input).

        SECURITY: All input is parsed and simulated.
        Nothing is executed on the host system.
        """
        if not self._chan:
            return

        self._input_buffer += data

        # Process complete lines
        while "\n" in self._input_buffer:
            line, self._input_buffer = self._input_buffer.split("\n", 1)
            line = line.rstrip("\r")

            if line:
                self._process_command(line)

        # Send prompt for next command
        if self._input_buffer:
            self._chan.write(self.shell.get_prompt())

    def _process_command(self, line: str) -> None:
        """
        Process a command line.

        SECURITY: Commands are parsed and simulated only.
        """
        if not self._chan:
            return

        # Parse the command
        parsed = self.parser.parse(line)

        if not parsed.is_valid:
            self._chan.write(f"bash: {parsed.error}\n")
            self._chan.write(self.shell.get_prompt())
            return

        # Execute in fake shell
        output, exit_code = self.shell.execute(parsed)

        # Record the command
        async def record_command() -> None:
            command_record = CommandRecord(
                timestamp=asyncio.get_event_loop().time(),
                raw_command=line,
                parsed_command=parsed.command,
                arguments=parsed.arguments,
                response=output,
                exit_code=exit_code,
                session_id=self.session_id,
            )
            await self.database.save_command(command_record)

            # Update session
            from honeypot.session import SessionManager
            # Note: In production, we'd inject session_manager

        asyncio.create_task(record_command())

        # Send output
        if output:
            self._chan.write(output + "\n")

        # Send prompt for next command
        self._chan.write(self.shell.get_prompt())

    def eof_received(self) -> bool:
        """Handle EOF."""
        return False

    def close_requested(self) -> None:
        """Handle close request."""
        if self._chan:
            self._chan.close()

    def exit_status_requested(self, status: int) -> None:
        """Handle exit status request."""
        pass


class SSHHoneypot:
    """Main SSH honeypot service."""

    def __init__(
        self,
        config: Config,
        session_manager: SessionManager,
        database: Database,
    ) -> None:
        """Initialize the SSH honeypot."""
        self.config = config
        self.session_manager = session_manager
        self.database = database
        self.logger = get_logger()
        self._server: asyncssh.SSHServer | None = None

    async def start(self) -> None:
        """Start the SSH honeypot server."""
        if not self.config.ssh.enabled:
            self.logger.info("SSH honeypot is disabled")
            return

        # Generate a temporary host key for the honeypot
        # SECURITY: This key is for the honeypot only, not a real server
        with tempfile.TemporaryDirectory() as tmpdir:
            key_path = os.path.join(tmpdir, "ssh_host_key")

            # Generate RSA key for honeypot
            key = asyncssh.generate_private_key("ssh-rsa")
            key.write_private_key(key_path)

            try:
                self._server = await asyncssh.create_server(
                    lambda: HoneypotSSHServer(
                        self.config,
                        self.session_manager,
                        self.database,
                    ),
                    host=self.config.ssh.host,
                    port=self.config.ssh.port,
                    server_host_keys=[key_path],
                    server_version=self.config.ssh.server_version,
                    # Security settings
                    encryption_algs=[
                        "aes256-ctr",
                        "aes192-ctr",
                        "aes128-ctr",
                    ],
                    kex_algs=[
                        "ecdh-sha2-nistp384",
                        "ecdh-sha2-nistp256",
                        "diffie-hellman-group14-sha256",
                    ],
                    # Allow longer sessions
                    keepalive_interval=30,
                    keepalive_count_max=3,
                )

                self.logger.info(
                    f"SSH honeypot listening on {self.config.ssh.host}:{self.config.ssh.port}"
                )

            except Exception as e:
                self.logger.error(f"Failed to start SSH honeypot: {e}", exc_info=True)
                raise

    async def stop(self) -> None:
        """Stop the SSH honeypot server."""
        if self._server:
            self._server.close()
            await self._server.wait_closed()
            self.logger.info("SSH honeypot stopped")
