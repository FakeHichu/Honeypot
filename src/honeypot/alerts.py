"""
Alerting system for the honeypot.

Sends webhook notifications for high-severity security events.
"""

import asyncio
from collections import deque
from typing import Any

import aiohttp

from honeypot.config import Config
from honeypot.logging import get_logger
from honeypot.models import SecurityEvent


class AlertManager:
    """
    Manages alert notifications.

    SECURITY: Webhook URLs come exclusively from configuration.
    Attacker input can never determine alert destinations.
    """

    def __init__(self, config: Config) -> None:
        """Initialize the alert manager."""
        self.config = config
        self.logger = get_logger()
        self._queue: deque[SecurityEvent] = deque(maxlen=100)
        self._running = False

    async def start(self) -> None:
        """Start the alert processor."""
        if not self.config.alerts.enabled:
            self.logger.info("Alerting is disabled")
            return

        self._running = True
        asyncio.create_task(self._process_queue())
        self.logger.info("Alert manager started")

    async def stop(self) -> None:
        """Stop the alert processor."""
        self._running = False
        self.logger.info("Alert manager stopped")

    async def send_alert(self, event: SecurityEvent) -> None:
        """Queue an alert for sending."""
        if not self.config.alerts.enabled:
            return

        # Only alert on high/critical severity
        if event.severity not in [Severity.HIGH, Severity.CRITICAL]:
            return

        self._queue.append(event)

        self.logger.info(
            f"Alert queued: {event.event_type.value} - {event.description[:50]}",
            session_id=event.session_id,
            source_ip=event.source_ip,
            metadata={"event_id": event.event_id, "severity": event.severity.value},
        )

    async def _process_queue(self) -> None:
        """Process queued alerts."""
        while self._running:
            try:
                if self._queue:
                    event = self._queue.popleft()
                    await self._send_webhook(event)
                else:
                    await asyncio.sleep(1)
            except Exception as e:
                self.logger.error(f"Error processing alert queue: {e}", exc_info=True)
                await asyncio.sleep(5)

    async def _send_webhook(self, event: SecurityEvent) -> None:
        """Send webhook notification."""
        webhook_url = self.config.alerts.webhook_url

        if not webhook_url:
            return

        # Build payload with only necessary telemetry
        payload = {
            "event_id": event.event_id,
            "timestamp": event.timestamp.isoformat(),
            "severity": event.severity.value,
            "event_type": event.event_type.value,
            "description": event.description,
            "source_ip": event.source_ip,
            "session_id": event.session_id,
            "metadata": event.metadata,
        }

        # Attempt to send with retries
        max_retries = self.config.alerts.max_retries
        timeout = self.config.alerts.timeout

        for attempt in range(max_retries + 1):
            try:
                async with aiohttp.ClientSession() as session:
                    async with session.post(
                        webhook_url,
                        json=payload,
                        timeout=aiohttp.ClientTimeout(total=timeout),
                    ) as response:
                        if response.status < 400:
                            self.logger.debug(
                                f"Alert sent successfully: {event.event_id}"
                            )
                            return
                        else:
                            self.logger.warning(
                                f"Alert webhook returned status {response.status}"
                            )
            except asyncio.TimeoutError:
                self.logger.warning(
                    f"Alert webhook timeout (attempt {attempt + 1}/{max_retries})"
                )
            except aiohttp.ClientError as e:
                self.logger.warning(
                    f"Alert webhook error: {e} (attempt {attempt + 1}/{max_retries})"
                )
            except Exception as e:
                self.logger.error(
                    f"Unexpected error sending alert: {e}", exc_info=True
                )

            if attempt < max_retries:
                await asyncio.sleep(2 ** attempt)  # Exponential backoff

        self.logger.error(
            f"Failed to send alert after {max_retries} retries: {event.event_id}"
        )

    async def send_test_alert(self) -> bool:
        """Send a test alert to verify webhook configuration."""
        if not self.config.alerts.enabled or not self.config.alerts.webhook_url:
            return False

        test_event = SecurityEvent.create(
            session_id="test-session",
            source_ip="127.0.0.1",
            severity=Severity.INFO,
            event_type=EventType.CONNECTION_NEW,
            description="Test alert from honeypot",
        )

        await self._send_webhook(test_event)
        return True

    def get_queue_size(self) -> int:
        """Get current queue size."""
        return len(self._queue)


# Import Severity and EventType at module level
from honeypot.models import EventType, Severity
