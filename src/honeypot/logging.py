"""Structured JSON logging for the honeypot."""

import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class JSONFormatter(logging.Formatter):
    """Custom JSON formatter for structured logging."""

    def format(self, record: logging.LogRecord) -> str:
        """Format log record as JSON."""
        log_data: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno,
        }

        # Add extra fields if present
        if hasattr(record, "session_id"):
            log_data["session_id"] = record.session_id
        if hasattr(record, "source_ip"):
            log_data["source_ip"] = record.source_ip
        if hasattr(record, "event_type"):
            log_data["event_type"] = record.event_type
        if hasattr(record, "metadata"):
            log_data["metadata"] = record.metadata

        # Add exception info if present
        if record.exc_info:
            log_data["exception"] = {
                "type": record.exc_info[0].__name__ if record.exc_info[0] else None,
                "message": str(record.exc_info[1]) if record.exc_info[1] else None,
                "traceback": self.formatException(record.exc_info),
            }

        return json.dumps(log_data)


class HoneypotLogger:
    """Centralized logging for the honeypot."""

    def __init__(
        self,
        name: str = "honeypot",
        log_dir: str = "logs",
        level: str = "INFO",
        max_file_size: int = 104857600,  # 100MB
        retention_days: int = 30,
    ) -> None:
        """Initialize the logger."""
        self.name = name
        self.log_dir = Path(log_dir)
        self.level = self._parse_level(level)
        self.max_file_size = max_file_size
        self.retention_days = retention_days

        # Create log directory
        self.log_dir.mkdir(parents=True, exist_ok=True)

        # Setup logger
        self.logger = logging.getLogger(name)
        self.logger.setLevel(self.level)

        # Clear existing handlers
        self.logger.handlers.clear()

        # Add console handler
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(self.level)
        console_handler.setFormatter(JSONFormatter())
        self.logger.addHandler(console_handler)

        # Add file handler
        log_file = self.log_dir / "honeypot.json"
        file_handler = logging.FileHandler(log_file)
        file_handler.setLevel(self.level)
        file_handler.setFormatter(JSONFormatter())
        self.logger.addHandler(file_handler)

        # Prevent propagation to root logger
        self.logger.propagate = False

    def _parse_level(self, level: str) -> int:
        """Parse log level string to logging constant."""
        levels = {
            "DEBUG": logging.DEBUG,
            "INFO": logging.INFO,
            "WARNING": logging.WARNING,
            "ERROR": logging.ERROR,
            "CRITICAL": logging.CRITICAL,
        }
        return levels.get(level.upper(), logging.INFO)

    def debug(
        self,
        message: str,
        session_id: str | None = None,
        source_ip: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Log debug message."""
        self._log(logging.DEBUG, message, session_id, source_ip, metadata)

    def info(
        self,
        message: str,
        session_id: str | None = None,
        source_ip: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Log info message."""
        self._log(logging.INFO, message, session_id, source_ip, metadata)

    def warning(
        self,
        message: str,
        session_id: str | None = None,
        source_ip: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Log warning message."""
        self._log(logging.WARNING, message, session_id, source_ip, metadata)

    def error(
        self,
        message: str,
        session_id: str | None = None,
        source_ip: str | None = None,
        metadata: dict[str, Any] | None = None,
        exc_info: bool = False,
    ) -> None:
        """Log error message."""
        self._log(logging.ERROR, message, session_id, source_ip, metadata, exc_info)

    def critical(
        self,
        message: str,
        session_id: str | None = None,
        source_ip: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Log critical message."""
        self._log(logging.CRITICAL, message, session_id, source_ip, metadata)

    def _log(
        self,
        level: int,
        message: str,
        session_id: str | None = None,
        source_ip: str | None = None,
        metadata: dict[str, Any] | None = None,
        exc_info: bool = False,
    ) -> None:
        """Internal logging method."""
        extra: dict[str, Any] = {}
        if session_id:
            extra["session_id"] = session_id
        if source_ip:
            extra["source_ip"] = source_ip
        if metadata:
            extra["metadata"] = metadata

        self.logger.log(level, message, extra=extra, exc_info=exc_info)

    def rotate_logs(self) -> None:
        """Rotate log files if they exceed max size."""
        log_file = self.log_dir / "honeypot.json"

        if not log_file.exists():
            return

        try:
            size = log_file.stat().st_size
            if size >= self.max_file_size:
                # Create timestamped backup
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                backup = self.log_dir / f"honeypot_{timestamp}.json"
                log_file.rename(backup)

                # Create new log file
                log_file.touch()

                # Clean up old logs
                self._cleanup_old_logs()
        except OSError:
            pass  # Ignore rotation errors

    def _cleanup_old_logs(self) -> None:
        """Remove logs older than retention period."""
        cutoff = datetime.now().timestamp() - (self.retention_days * 86400)

        for log_file in self.log_dir.glob("honeypot_*.json"):
            try:
                stat = log_file.stat()
                if stat.st_mtime < cutoff:
                    log_file.unlink()
            except OSError:
                pass  # Ignore cleanup errors

    def get_log_stats(self) -> dict[str, Any]:
        """Get statistics about log files."""
        stats = {
            "log_directory": str(self.log_dir),
            "total_size": 0,
            "file_count": 0,
            "files": [],
        }

        for log_file in self.log_dir.glob("*.json"):
            try:
                size = log_file.stat().st_size
                stats["total_size"] += size
                stats["file_count"] += 1
                stats["files"].append(
                    {
                        "name": log_file.name,
                        "size": size,
                        "modified": datetime.fromtimestamp(
                            log_file.stat().st_mtime
                        ).isoformat(),
                    }
                )
            except OSError:
                pass

        return stats


# Global logger instance
_logger: HoneypotLogger | None = None


def setup_logging(
    log_dir: str = "logs",
    level: str = "INFO",
    max_file_size: int = 104857600,
    retention_days: int = 30,
) -> HoneypotLogger:
    """Setup global logger."""
    global _logger
    _logger = HoneypotLogger(
        log_dir=log_dir,
        level=level,
        max_file_size=max_file_size,
        retention_days=retention_days,
    )
    return _logger


def get_logger() -> HoneypotLogger:
    """Get global logger instance."""
    global _logger
    if _logger is None:
        # Fallback to default configuration
        _logger = HoneypotLogger()
    return _logger
