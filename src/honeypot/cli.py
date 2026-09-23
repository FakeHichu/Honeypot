"""Command-line interface for the honeypot."""

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from honeypot.config import load_config, validate_config
from honeypot.database import Database
from honeypot.logging import get_logger, setup_logging


def main() -> None:
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(
        description="Defensive Network Honeypot",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    subparsers = parser.add_subparsers(dest="command", help="Commands")

    # Start command
    start_parser = subparsers.add_parser(
        "start", help="Start the honeypot server"
    )
    start_parser.add_argument(
        "-c", "--config",
        default="config/honeypot.yaml",
        help="Path to configuration file",
    )

    # Validate-config command
    validate_parser = subparsers.add_parser(
        "validate-config", help="Validate configuration file"
    )
    validate_parser.add_argument(
        "-c", "--config",
        default="config/honeypot.yaml",
        help="Path to configuration file",
    )

    # Status command
    subparsers.add_parser("status", help="Show honeypot status")

    # Sessions command
    sessions_parser = subparsers.add_parser(
        "sessions", help="List recent sessions"
    )
    sessions_parser.add_argument(
        "--limit", type=int, default=20, help="Number of sessions to show"
    )
    sessions_parser.add_argument(
        "--ip", help="Filter by source IP"
    )

    # Export command
    export_parser = subparsers.add_parser(
        "export", help="Export session data"
    )
    export_parser.add_argument(
        "-o", "--output",
        default="honeypot_export.json",
        help="Output file path",
    )
    export_parser.add_argument(
        "--format",
        choices=["json", "csv"],
        default="json",
        help="Export format",
    )

    # Version command
    subparsers.add_parser("version", help="Show version information")

    args = parser.parse_args()

    if args.command is None:
        parser.print_help()
        sys.exit(1)

    # Handle commands
    if args.command == "start":
        asyncio.run(_cmd_start(args.config))
    elif args.command == "validate-config":
        _cmd_validate_config(args.config)
    elif args.command == "status":
        asyncio.run(_cmd_status())
    elif args.command == "sessions":
        asyncio.run(_cmd_sessions(args.limit, args.ip))
    elif args.command == "export":
        asyncio.run(_cmd_export(args.output, args.format))
    elif args.command == "version":
        _cmd_version()


async def _cmd_start(config_path: str) -> None:
    """Start the honeypot server."""
    from honeypot.main import main

    await main(config_path)


def _cmd_validate_config(config_path: str) -> None:
    """Validate configuration file."""
    print(f"Validating configuration: {config_path}")

    try:
        config = load_config(config_path)
        errors = validate_config(config, Path.cwd())

        if errors:
            print("\nConfiguration errors:")
            for error in errors:
                print(f"  ✗ {error}")
            sys.exit(1)

        print("\n✓ Configuration is valid")
        print("\nConfiguration summary:")
        print(f"  Server hostname: {config.server.hostname}")
        print(f"  SSH: {'enabled' if config.ssh.enabled else 'disabled'} on port {config.ssh.port}")
        print(f"  HTTP: {'enabled' if config.http.enabled else 'disabled'} on port {config.http.port}")
        print(f"  Metrics: {'enabled' if config.metrics.enabled else 'disabled'} on port {config.metrics.port}")
        print(f"  Detection: {'enabled' if config.detection.enabled else 'disabled'}")
        print(f"  Alerting: {'enabled' if config.alerts.enabled else 'disabled'}")

    except FileNotFoundError:
        print(f"Error: Configuration file not found: {config_path}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


async def _cmd_status() -> None:
    """Show honeypot status."""
    setup_logging()

    try:
        config = load_config()
        db = Database(config.database.path)
        await db.connect()

        stats = await db.get_stats()
        log_stats = get_logger().get_log_stats()

        print("Honeypot Status")
        print("=" * 60)
        print("\nDatabase Statistics:")
        print(f"  Total sessions:          {stats['total_sessions']}")
        print(f"  Total auth attempts:     {stats['total_auth_attempts']}")
        print(f"  Total commands:          {stats['total_commands']}")
        print(f"  Total HTTP requests:     {stats['total_http_requests']}")
        print(f"  Total security events:   {stats['total_security_events']}")
        print(f"  Unique source IPs:       {stats['unique_ips']}")

        print("\nLogging:")
        print(f"  Log directory:           {log_stats['log_directory']}")
        print(f"  Total files:             {log_stats['file_count']}")
        print(f"  Total size:              {log_stats['total_size'] / 1024 / 1024:.2f} MB")

        await db.disconnect()

    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


async def _cmd_sessions(limit: int, ip: str | None) -> None:
    """List recent sessions."""
    setup_logging()

    try:
        config = load_config()
        db = Database(config.database.path)
        await db.connect()

        sessions = await db.get_sessions(source_ip=ip, limit=limit)

        if not sessions:
            print("No sessions found")
            return

        print(f"Recent Sessions (limit: {limit})")
        print("=" * 100)
        print(
            f"{'Session ID':<36} {'Source IP':<15} "
            f"{'Protocol':<8} {'Start Time':<20} {'Auth':<6}"
        )
        print("-" * 100)

        for session in sessions:
            session_id = session['session_id'][:36]
            source_ip = session['source_ip']
            protocol = session['protocol']
            start_time = session['start_time'][:19]
            auth = "Yes" if session['authenticated'] else "No"

            print(f"{session_id:<36} {source_ip:<15} {protocol:<8} {start_time:<20} {auth:<6}")

        await db.disconnect()

    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


async def _cmd_export(output: str, format: str) -> None:
    """Export session data."""
    setup_logging()

    try:
        config = load_config()
        db = Database(config.database.path)
        await db.connect()

        # Get all data
        sessions = await db.get_sessions(limit=10000)
        events = await db.get_security_events(limit=10000)

        export_data = {
            "sessions": sessions,
            "security_events": events,
            "export_timestamp": str(asyncio.get_event_loop().time()),
        }

        if format == "json":
            with open(output, "w") as f:
                json.dump(export_data, f, indent=2, default=str)

        print(f"Exported {len(sessions)} sessions and {len(events)} events to {output}")

        await db.disconnect()

    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


def _cmd_version() -> None:
    """Show version information."""
    from honeypot import __version__

    print(f"Honeypot v{__version__}")
    print("Defensive Network Honeypot for Security Research")
    print("\nPython version:", sys.version)


if __name__ == "__main__":
    main()
