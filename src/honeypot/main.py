"""Main entry point for the honeypot."""

import asyncio
import signal
import sys
from pathlib import Path
from typing import Any

from honeypot.alerts import AlertManager
from honeypot.config import Config, load_config, validate_config
from honeypot.database import Database
from honeypot.detection import DetectionEngine
from honeypot.logging import get_logger, setup_logging
from honeypot.metrics import MetricsManager
from honeypot.session import SessionManager
from honeypot.services.http import HTTPHoneypot
from honeypot.services.ssh import SSHHoneypot


class HoneypotServer:
    """Main honeypot server orchestrator."""

    def __init__(self, config: Config) -> None:
        """Initialize the honeypot server."""
        self.config = config
        self.logger: Any = None
        self.database: Database | None = None
        self.session_manager: SessionManager | None = None
        self.metrics_manager: MetricsManager | None = None
        self.alert_manager: AlertManager | None = None
        self.detection_engine: DetectionEngine | None = None
        self.ssh_honeypot: SSHHoneypot | None = None
        self.http_honeypot: HTTPHoneypot | None = None
        self._running = False

    async def start(self) -> None:
        """Start all honeypot services."""
        # Setup logging
        self.logger = setup_logging(
            log_dir=self.config.logging.directory,
            level=self.config.logging.level,
            max_file_size=self.config.logging.max_file_size,
            retention_days=self.config.logging.retention_days,
        )

        self.logger.info("Starting honeypot server...")

        # Validate configuration
        errors = validate_config(self.config, Path.cwd())
        if errors:
            for error in errors:
                self.logger.error(f"Configuration error: {error}")
            raise ValueError(f"Invalid configuration: {', '.join(errors)}")

        # Initialize database
        self.logger.info("Initializing database...")
        self.database = Database(self.config.database.path)
        await self.database.connect()

        # Initialize session manager
        self.logger.info("Initializing session manager...")
        self.session_manager = SessionManager(self.config)

        # Initialize metrics
        self.logger.info("Initializing metrics...")
        self.metrics_manager = MetricsManager(self.config)
        await self.metrics_manager.start()

        # Initialize alert manager
        self.logger.info("Initializing alert manager...")
        self.alert_manager = AlertManager(self.config)
        await self.alert_manager.start()

        # Initialize detection engine
        self.logger.info("Initializing detection engine...")
        self.detection_engine = DetectionEngine(
            self.config,
            self.session_manager,
            self.database,
        )

        # Start SSH honeypot
        if self.config.ssh.enabled:
            self.logger.info("Starting SSH honeypot...")
            self.ssh_honeypot = SSHHoneypot(
                self.config,
                self.session_manager,
                self.database,
            )
            # Start in background task
            asyncio.create_task(self.ssh_honeypot.start())

        # Start HTTP honeypot
        if self.config.http.enabled:
            self.logger.info("Starting HTTP honeypot...")
            self.http_honeypot = HTTPHoneypot(
                self.config,
                self.session_manager,
                self.database,
            )
            # Start in background task
            asyncio.create_task(self.http_honeypot.start())

        self._running = True

        self.logger.info(
            f"Honeypot server started - "
            f"SSH: {'enabled' if self.config.ssh.enabled else 'disabled'} "
            f"HTTP: {'enabled' if self.config.http.enabled else 'disabled'}"
        )

    async def stop(self) -> None:
        """Stop all honeypot services."""
        if not self._running:
            return

        self.logger.info("Stopping honeypot server...")

        self._running = False

        # Stop honeypot services
        if self.ssh_honeypot:
            await self.ssh_honeypot.stop()

        if self.http_honeypot:
            await self.http_honeypot.stop()

        # Stop alert manager
        if self.alert_manager:
            await self.alert_manager.stop()

        # Close database
        if self.database:
            await self.database.disconnect()

        self.logger.info("Honeypot server stopped")

    async def run_forever(self) -> None:
        """Run the server until interrupted."""
        await self.start()

        # Setup signal handlers
        loop = asyncio.get_event_loop()

        def signal_handler() -> None:
            self.logger.info("Shutdown signal received")
            asyncio.create_task(self.stop())

        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, signal_handler)

        # Wait until stopped
        while self._running:
            await asyncio.sleep(1)

            # Periodic cleanup
            if self.database and self.session_manager:
                # Clean up old sessions every hour
                await self.session_manager.cleanup_old_sessions(max_age_hours=24)


async def main(config_path: str | None = None) -> None:
    """Main entry point."""
    try:
        # Load configuration
        config = load_config(config_path)

        # Create and run server
        server = HoneypotServer(config)
        await server.run_forever()

    except KeyboardInterrupt:
        pass
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())
