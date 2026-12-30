"""
Dashboard services for querying honeypot data.

Provides aggregated data for the dashboard UI.
"""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from honeypot.database import Database
from honeypot.models import EventType, Protocol, Severity
from honeypot.session import SessionManager


class DashboardService:
    """Service for dashboard data queries."""

    def __init__(self, database: Database, session_manager: SessionManager) -> None:
        """Initialize the dashboard service."""
        self.database = database
        self.session_manager = session_manager

    async def get_summary_stats(self) -> dict[str, Any]:
        """Get summary statistics for dashboard overview."""
        db_stats = await self.database.get_stats()
        session_stats = await self.session_manager.get_stats()

        # Get failed/successful auth counts
        failed_auth = await self._count_auth_attempts("failed")
        successful_auth = await self._count_auth_attempts("success")

        # Get high/critical severity events (detected attacks)
        detected_attacks = await self._count_events_by_severity(["high", "critical"])

        return {
            "total_sessions": db_stats.get("total_sessions", 0),
            "active_sessions": session_stats.get("active_sessions", 0),
            "ssh_sessions": session_stats.get("ssh_sessions", 0),
            "http_sessions": session_stats.get("http_sessions", 0),
            "unique_source_ips": db_stats.get("unique_ips", 0),
            "total_events": db_stats.get("total_security_events", 0),
            "detected_attacks": detected_attacks,
            "alerts_generated": 0,  # Alerts are not persisted yet
            "failed_auth_attempts": failed_auth,
            "successful_auth_attempts": successful_auth,
        }

    async def _count_auth_attempts(self, result: str) -> int:
        """Count authentication attempts by result."""
        if not self.database._db:
            return 0
        cursor = await self.database._db.execute(
            "SELECT COUNT(*) FROM authentication_attempts WHERE result = ?",
            (result,),
        )
        row = await cursor.fetchone()
        return row[0] if row else 0

    async def _count_events_by_severity(self, severities: list[str]) -> int:
        """Count security events by severity."""
        if not self.database._db:
            return 0
        placeholders = ",".join("?" * len(severities))
        cursor = await self.database._db.execute(
            f"SELECT COUNT(*) FROM security_events WHERE severity IN ({placeholders})",
            severities,
        )
        row = await cursor.fetchone()
        return row[0] if row else 0

    async def get_recent_activity(
        self, limit: int = 50, time_range: timedelta | None = None
    ) -> list[dict[str, Any]]:
        """Get recent security events with session context."""
        if not self.database._db:
            return []

        query = """
            SELECT se.*, s.protocol, s.username, s.authenticated, s.source_port, s.destination_port
            FROM security_events se
            JOIN sessions s ON se.session_id = s.session_id
            WHERE 1=1
        """
        params: list[Any] = []

        if time_range:
            cutoff = datetime.now(timezone.utc) - time_range
            query += " AND se.timestamp >= ?"
            params.append(cutoff.isoformat())

        query += " ORDER BY se.timestamp DESC LIMIT ?"
        params.append(limit)

        cursor = await self.database._db.execute(query, params)
        rows = await cursor.fetchall()

        events = []
        for row in rows:
            event = dict(row)
            # Add derived fields for UI
            event["command"] = None
            event["path"] = None
            event["detection_result"] = event.get("event_type", "")
            events.append(event)

        return events

    async def get_sessions(
        self,
        source_ip: str | None = None,
        protocol: str | None = None,
        active_only: bool = False,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        detection_status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        """Get paginated sessions with filtering."""
        if not self.database._db:
            return [], 0

        # Build WHERE clause
        where_conditions = ["1=1"]
        params: list[Any] = []

        if source_ip:
            where_conditions.append("s.source_ip = ?")
            params.append(source_ip)

        if protocol:
            where_conditions.append("s.protocol = ?")
            params.append(protocol)

        if active_only:
            where_conditions.append("s.end_time IS NULL")
        else:
            if start_time:
                where_conditions.append("s.start_time >= ?")
                params.append(start_time.isoformat())
            if end_time:
                where_conditions.append("s.start_time <= ?")
                params.append(end_time.isoformat())

        where_clause = " AND ".join(where_conditions)

        # Count total
        count_query = f"""
            SELECT COUNT(*) FROM sessions s
            WHERE {where_clause}
        """
        cursor = await self.database._db.execute(count_query, params)
        total_row = await cursor.fetchone()
        total = total_row[0] if total_row else 0

        # Get sessions with event counts
        query = f"""
            SELECT 
                s.*,
                (SELECT COUNT(*) FROM security_events WHERE session_id = s.session_id) as event_count,
                (SELECT COUNT(*) FROM commands WHERE session_id = s.session_id) as command_count,
                (SELECT COUNT(*) FROM http_requests WHERE session_id = s.session_id) as http_count,
                (SELECT MAX(severity) FROM security_events WHERE session_id = s.session_id) as max_severity
            FROM sessions s
            WHERE {where_clause}
            ORDER BY s.start_time DESC
            LIMIT ? OFFSET ?
        """
        params.extend([limit, offset])

        cursor = await self.database._db.execute(query, params)
        rows = await cursor.fetchall()

        sessions = []
        for row in rows:
            session = dict(row)
            # Determine detection status
            max_sev = session.get("max_severity")
            if max_sev in ("high", "critical"):
                session["detection_status"] = "malicious"
            elif max_sev in ("medium", "low"):
                session["detection_status"] = "suspicious"
            else:
                session["detection_status"] = "clean"

            # Filter by detection status if specified
            if detection_status and session["detection_status"] != detection_status:
                continue

            # Calculate duration
            if session["end_time"]:
                start = datetime.fromisoformat(session["start_time"].replace("Z", "+00:00"))
                end = datetime.fromisoformat(session["end_time"].replace("Z", "+00:00"))
                session["duration_seconds"] = (end - start).total_seconds()
            else:
                session["duration_seconds"] = None

            sessions.append(session)

        return sessions, total

    async def get_session_detail(self, session_id: str) -> dict[str, Any] | None:
        """Get full session detail with all events."""
        if not self.database._db:
            return None

        # Get session
        session = await self.database.get_session(session_id)
        if not session:
            return None

        # Get auth attempts
        cursor = await self.database._db.execute(
            "SELECT * FROM authentication_attempts WHERE session_id = ? ORDER BY timestamp",
            (session_id,),
        )
        auth_rows = await cursor.fetchall()
        auth_attempts = [dict(r) for r in auth_rows]

        # Get commands
        cursor = await self.database._db.execute(
            "SELECT * FROM commands WHERE session_id = ? ORDER BY timestamp",
            (session_id,),
        )
        cmd_rows = await cursor.fetchall()
        commands = [dict(r) for r in cmd_rows]

        # Get HTTP requests
        cursor = await self.database._db.execute(
            "SELECT * FROM http_requests WHERE session_id = ? ORDER BY timestamp",
            (session_id,),
        )
        http_rows = await cursor.fetchall()
        http_requests = [dict(r) for r in http_rows]

        # Get security events
        cursor = await self.database._db.execute(
            "SELECT * FROM security_events WHERE session_id = ? ORDER BY timestamp",
            (session_id,),
        )
        event_rows = await cursor.fetchall()
        security_events = [dict(r) for r in event_rows]

        return {
            "session": session,
            "authentication_attempts": auth_attempts,
            "commands": commands,
            "http_requests": http_requests,
            "security_events": security_events,
        }

    async def get_attackers(
        self,
        limit: int = 50,
        offset: int = 0,
        time_range: timedelta | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        """Get attacker/source IP analysis."""
        if not self.database._db:
            return [], 0

        time_condition = ""
        params: list[Any] = []

        if time_range:
            cutoff = datetime.now(timezone.utc) - time_range
            time_condition = "AND s.start_time >= ?"
            params.append(cutoff.isoformat())

        query = f"""
            SELECT 
                s.source_ip,
                MIN(s.start_time) as first_seen,
                MAX(s.start_time) as last_seen,
                COUNT(DISTINCT s.session_id) as session_count,
                COUNT(DISTINCT se.event_id) as event_count,
                COUNT(DISTINCT CASE WHEN s.protocol = 'ssh' THEN s.session_id END) as ssh_sessions,
                COUNT(DISTINCT CASE WHEN s.protocol = 'http' THEN s.session_id END) as http_sessions,
                COUNT(aa.id) as auth_attempts,
                MAX(se.severity) as max_severity
            FROM sessions s
            LEFT JOIN security_events se ON s.session_id = se.session_id
            LEFT JOIN authentication_attempts aa ON s.session_id = aa.session_id
            WHERE 1=1 {time_condition}
            GROUP BY s.source_ip
            ORDER BY last_seen DESC
            LIMIT ? OFFSET ?
        """
        params.extend([limit, offset])

        cursor = await self.database._db.execute(query, params)
        rows = await cursor.fetchall()

        attackers = []
        for row in rows:
            attacker = dict(row)
            # Convert max_severity to readable format
            sev = attacker.get("max_severity")
            attacker["max_severity"] = sev if sev else "none"
            attacker["most_recent_activity"] = attacker["last_seen"]
            attackers.append(attacker)

        # Get total count
        count_query = f"""
            SELECT COUNT(DISTINCT s.source_ip) 
            FROM sessions s 
            WHERE 1=1 {time_condition}
        """
        cursor = await self.database._db.execute(count_query, params[:-2])
        total_row = await cursor.fetchone()
        total = total_row[0] if total_row else 0

        return attackers, total

    async def get_detection_analytics(
        self, time_range: timedelta | None = None
    ) -> dict[str, Any]:
        """Get detection analytics for charts."""
        if not self.database._db:
            return {}

        time_condition = ""
        params: list[Any] = []

        if time_range:
            cutoff = datetime.now(timezone.utc) - time_range
            time_condition = "WHERE timestamp >= ?"
            params.append(cutoff.isoformat())

        analytics = {}

        # Events by type
        cursor = await self.database._db.execute(
            f"SELECT event_type, COUNT(*) as count FROM security_events {time_condition} GROUP BY event_type",
            params,
        )
        analytics["by_event_type"] = {row[0]: row[1] for row in await cursor.fetchall()}

        # Events by severity
        cursor = await self.database._db.execute(
            f"SELECT severity, COUNT(*) as count FROM security_events {time_condition} GROUP BY severity",
            params,
        )
        analytics["by_severity"] = {row[0]: row[1] for row in await cursor.fetchall()}

        # Events by protocol (join with sessions)
        cursor = await self.database._db.execute(
            f"""
            SELECT s.protocol, COUNT(*) as count
            FROM security_events se
            JOIN sessions s ON se.session_id = s.session_id
            {time_condition.replace("timestamp", "se.timestamp") if time_condition else ""}
            GROUP BY s.protocol
            """,
            params,
        )
        analytics["by_protocol"] = {row[0]: row[1] for row in await cursor.fetchall()}

        # Top source IPs
        cursor = await self.database._db.execute(
            f"""
            SELECT source_ip, COUNT(*) as count
            FROM security_events
            {time_condition}
            GROUP BY source_ip
            ORDER BY count DESC
            LIMIT 10
            """,
            params,
        )
        analytics["top_source_ips"] = {row[0]: row[1] for row in await cursor.fetchall()}

        # Time series - events over time (hourly buckets)
        hours = 24 if not time_range else max(1, int(time_range.total_seconds() / 3600))
        cursor = await self.database._db.execute(
            f"""
            SELECT 
                strftime('%Y-%m-%d %H:00:00', timestamp) as hour,
                COUNT(*) as count
            FROM security_events
            {time_condition}
            GROUP BY hour
            ORDER BY hour
            """,
            params,
        )
        analytics["timeseries_events"] = [
            {"hour": row[0], "count": row[1]} for row in await cursor.fetchall()
        ]

        # Time series - sessions over time
        cursor = await self.database._db.execute(
            f"""
            SELECT 
                strftime('%Y-%m-%d %H:00:00', start_time) as hour,
                COUNT(*) as count
            FROM sessions
            {time_condition.replace("timestamp", "start_time") if time_condition else ""}
            GROUP BY hour
            ORDER BY hour
            """,
            params,
        )
        analytics["timeseries_sessions"] = [
            {"hour": row[0], "count": row[1]} for row in await cursor.fetchall()
        ]

        # Time series - detections over time (high/critical only)
        cursor = await self.database._db.execute(
            f"""
            SELECT 
                strftime('%Y-%m-%d %H:00:00', timestamp) as hour,
                COUNT(*) as count
            FROM security_events
            WHERE severity IN ('high', 'critical')
            {time_condition and time_condition.replace("WHERE", "AND") or ""}
            GROUP BY hour
            ORDER BY hour
            """,
            params,
        )
        analytics["timeseries_detections"] = [
            {"hour": row[0], "count": row[1]} for row in await cursor.fetchall()
        ]

        # Top commands
        cursor = await self.database._db.execute(
            f"""
            SELECT parsed_command, COUNT(*) as count
            FROM commands c
            JOIN sessions s ON c.session_id = s.session_id
            {time_condition.replace("timestamp", "c.timestamp") if time_condition else ""}
            GROUP BY parsed_command
            ORDER BY count DESC
            LIMIT 10
            """,
            params,
        )
        analytics["top_commands"] = [
            {"command": row[0], "count": row[1]} for row in await cursor.fetchall()
        ]

        # Top HTTP paths
        cursor = await self.database._db.execute(
            f"""
            SELECT path, COUNT(*) as count
            FROM http_requests h
            JOIN sessions s ON h.session_id = s.session_id
            {time_condition.replace("timestamp", "h.timestamp") if time_condition else ""}
            GROUP BY path
            ORDER BY count DESC
            LIMIT 10
            """,
            params,
        )
        analytics["top_http_paths"] = [
            {"path": row[0], "count": row[1]} for row in await cursor.fetchall()
        ]

        # Auth attempts by result
        cursor = await self.database._db.execute(
            f"""
            SELECT result, COUNT(*) as count
            FROM authentication_attempts a
            JOIN sessions s ON a.session_id = s.session_id
            {time_condition.replace("timestamp", "a.timestamp") if time_condition else ""}
            GROUP BY result
            """,
            params,
        )
        analytics["auth_attempts"] = {row[0]: row[1] for row in await cursor.fetchall()}

        return analytics

    async def get_alerts(
        self, limit: int = 50, offset: int = 0
    ) -> tuple[list[dict[str, Any]], int]:
        """Get alerts from the alert manager queue/history.
        
        Note: Alerts are not currently persisted to database.
        This returns alerts from the in-memory queue.
        """
        # For now, return empty - alerts would need a persistence layer
        # This could be extended to store alerts in the database
        return [], 0

    async def search(
        self,
        query: str,
        limit: int = 50,
        offset: int = 0,
        time_range: timedelta | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        """Global search across sessions, events, commands, HTTP requests."""
        if not self.database._db:
            return [], 0

        time_condition = ""
        params: list[Any] = []

        if time_range:
            cutoff = datetime.now(timezone.utc) - time_range
            time_condition = "AND timestamp >= ?"
            params.append(cutoff.isoformat())

        results = []

        # Search sessions by session_id or source_ip
        session_query = f"""
            SELECT session_id, source_ip, start_time, protocol
            FROM sessions
            WHERE (session_id LIKE ? OR source_ip LIKE ?) {time_condition}
            LIMIT ?
        """
        search_term = f"%{query}%"
        params_extended = [search_term, search_term] + params + [limit]
        cursor = await self.database._db.execute(session_query, params_extended)
        for row in await cursor.fetchall():
            results.append({
                "type": "session",
                "id": row[0],
                "title": f"Session {row[0][:8]}...",
                "description": f"{row[3].upper()} session from {row[1]}",
                "timestamp": row[2],
                "source_ip": row[1],
                "session_id": row[0],
            })

        # Search commands
        cmd_query = f"""
            SELECT c.raw_command, c.session_id, c.timestamp, s.source_ip
            FROM commands c
            JOIN sessions s ON c.session_id = s.session_id
            WHERE c.raw_command LIKE ? {time_condition}
            LIMIT ?
        """
        params_extended = [search_term] + params + [limit]
        cursor = await self.database._db.execute(cmd_query, params_extended)
        for row in await cursor.fetchall():
            results.append({
                "type": "command",
                "id": row[1],
                "title": f"Command: {row[0][:50]}",
                "description": row[0],
                "timestamp": row[2],
                "source_ip": row[3],
                "session_id": row[1],
            })

        # Search HTTP requests
        http_query = f"""
            SELECT h.path, h.session_id, h.timestamp, s.source_ip
            FROM http_requests h
            JOIN sessions s ON h.session_id = s.session_id
            WHERE h.path LIKE ? {time_condition}
            LIMIT ?
        """
        params_extended = [search_term] + params + [limit]
        cursor = await self.database._db.execute(http_query, params_extended)
        for row in await cursor.fetchall():
            results.append({
                "type": "http_request",
                "id": row[1],
                "title": f"HTTP {row[0][:50]}",
                "description": row[0],
                "timestamp": row[2],
                "source_ip": row[3],
                "session_id": row[1],
            })

        # Search security events
        event_query = f"""
            SELECT se.description, se.session_id, se.timestamp, se.source_ip, se.event_type
            FROM security_events se
            WHERE (se.description LIKE ? OR se.event_type LIKE ?) {time_condition}
            LIMIT ?
        """
        params_extended = [search_term, search_term] + params + [limit]
        cursor = await self.database._db.execute(event_query, params_extended)
        for row in await cursor.fetchall():
            results.append({
                "type": "event",
                "id": row[1],
                "title": f"{row[4]}: {row[0][:50]}",
                "description": row[0],
                "timestamp": row[2],
                "source_ip": row[3],
                "session_id": row[1],
            })

        # Sort by timestamp descending
        results.sort(key=lambda x: x["timestamp"], reverse=True)

        total = len(results)
        return results[offset : offset + limit], total