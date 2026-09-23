"""
Defensive Network Honeypot
==========================

A secure honeypot implementation for authorized security research,
intrusion detection, and monitoring.

SECURITY NOTICE:
This honeypot is designed to safely observe attacker behavior without
exposing the host system to compromise. All commands are simulated,
all filesystem access is virtual, and no attacker input is ever
executed on the underlying operating system.
"""

__version__ = "1.0.0"
__author__ = "Security Research Team"

# Expose main components for convenience
from honeypot.config import Config, load_config, validate_config
from honeypot.models import Session, SecurityEvent
from honeypot.database import Database

__all__ = [
    "__version__",
    "Config",
    "load_config",
    "validate_config",
    "Session",
    "SecurityEvent",
    "Database",
]
