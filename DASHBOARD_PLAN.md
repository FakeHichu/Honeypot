# Dashboard Implementation Plan

## Current Architecture Analysis

### Entry Points
- `src/honeypot/__main__.py` → `src/honeypot/cli.py:main()`
- `src/honeypot/main.py` - `HoneypotServer` orchestrates all services

### Core Components
1. **Config** (`config.py`) - Pydantic models, YAML loading
2. **Models** (`models.py`) - Session, SecurityEvent, AuthenticationAttempt, etc.
3. **Database** (`database.py`) - Async SQLite with tables: sessions, authentication_attempts, commands, http_requests, security_events
4. **Session Manager** (`session.py`) - In-memory session tracking
5. **Detection Engine** (`detection.py`) - Brute force, suspicious commands, HTTP enumeration
6. **Alert Manager** (`alerts.py`) - Webhook alerts for HIGH/CRITICAL events
7. **Metrics** (`metrics.py`) - Prometheus on localhost:9090
8. **SSH Service** (`services/ssh.py`) - asyncssh honeypot
9. **HTTP Service** (`services/http.py`) - FastAPI honeypot (already has FastAPI app!)

### Existing HTTP Service
The HTTP honeypot ALREADY uses FastAPI (`self.app = FastAPI(...)`). This is perfect - we can add dashboard routes to the same app.

## Implementation Steps

### Phase 1: Configuration & Dependencies
1. Add dashboard config to `config/honeypot.yaml` and `config.py`
2. Add `jinja2` to `pyproject.toml` dependencies
3. Add Chart.js (via CDN) for charts - no build step needed

### Phase 2: Dashboard Module Structure
Create `src/honeypot/dashboard/`:
```
dashboard/
├── __init__.py
├── config.py          # Dashboard config model
├── models.py          # Pydantic API response models
├── services.py        # Query services for dashboard data
├── routes.py          # FastAPI routes (pages + API)
├── templates/
│   ├── base.html
│   ├── overview.html
│   ├── sessions.html
│   ├── session_detail.html
│   ├── attackers.html
│   ├── detections.html
│   ├── alerts.html
│   └── search.html
└── static/
    ├── css/dashboard.css
    └── js/dashboard.js
```

### Phase 3: Integration
1. Add dashboard routes to HTTP honeypot's FastAPI app
2. Ensure dashboard at `/dashboard` and `/api/dashboard/*`
3. Keep honeypot routes separate (`/`, `/login`, etc.)

### Phase 4: Dashboard Pages & APIs
1. **Overview** (`/dashboard`) - Summary cards, live activity feed
2. **Sessions** (`/dashboard/sessions`) - Filterable list
3. **Session Detail** (`/dashboard/sessions/{id}`) - Timeline
4. **Attackers** (`/dashboard/attackers`) - Source IP analysis
5. **Detections** (`/dashboard/detections`) - Analytics with charts
6. **Alerts** (`/dashboard/alerts`) - Alert history
7. **Search** (`/dashboard/search`) - Global search

### Phase 5: API Endpoints
- `GET /api/dashboard/summary` - Summary statistics
- `GET /api/dashboard/activity` - Recent events (polling)
- `GET /api/dashboard/sessions` - Paginated sessions with filters
- `GET /api/dashboard/sessions/{id}` - Session detail
- `GET /api/dashboard/attackers` - Attacker IPs with stats
- `GET /api/dashboard/detections` - Detection analytics
- `GET /api/dashboard/alerts` - Alert history
- `GET /api/dashboard/timeseries` - Time series for charts
- `GET /api/dashboard/search` - Global search

### Phase 6: Security
- Dashboard config: bind host (default 127.0.0.1), port
- Basic auth support (optional, via config)
- No secrets exposure
- Parameterized queries only

### Phase 7: CLI Integration
- Add `dashboard` command to show dashboard config/status

### Phase 8: Docker Updates
- Expose dashboard port in Dockerfile
- Update docker-compose.yml

### Phase 9: Tests
- Test dashboard routes
- Test API endpoints
- Test filtering, pagination

### Phase 10: Documentation
- Update README.md with dashboard section
- Create PROCESS.md

---

## Database Queries Needed

### Summary Stats
```sql
-- Total sessions
SELECT COUNT(*) FROM sessions;

-- Active sessions (in-memory only, not in DB)
-- Use SessionManager.get_stats()

-- SSH/HTTP sessions
SELECT protocol, COUNT(*) FROM sessions GROUP BY protocol;

-- Unique source IPs
SELECT COUNT(DISTINCT source_ip) FROM sessions;

-- Total events
SELECT COUNT(*) FROM security_events;

-- Detected attacks (high/critical)
SELECT COUNT(*) FROM security_events WHERE severity IN ('high', 'critical');

-- Alerts generated (if we add alerts table)
```

### Live Activity
```sql
-- Recent security events with session info
SELECT se.*, s.protocol, s.username, s.authenticated
FROM security_events se
JOIN sessions s ON se.session_id = s.session_id
ORDER BY se.timestamp DESC LIMIT 50;
```

### Sessions List
```sql
SELECT s.*, 
       (SELECT COUNT(*) FROM security_events WHERE session_id = s.session_id) as event_count,
       (SELECT COUNT(*) FROM commands WHERE session_id = s.session_id) as command_count,
       (SELECT COUNT(*) FROM http_requests WHERE session_id = s.session_id) as http_count
FROM sessions s
WHERE 1=1
  AND (? IS NULL OR s.source_ip = ?)
  AND (? IS NULL OR s.protocol = ?)
  AND (? IS NULL OR s.start_time >= ?)
  AND (? IS NULL OR s.end_time IS NOT NULL)
ORDER BY s.start_time DESC LIMIT ? OFFSET ?;
```

### Attackers View
```sql
SELECT 
  s.source_ip,
  MIN(s.start_time) as first_seen,
  MAX(s.start_time) as last_seen,
  COUNT(DISTINCT s.session_id) as session_count,
  COUNT(DISTINCT CASE WHEN s.protocol = 'ssh' THEN s.session_id END) as ssh_sessions,
  COUNT(DISTINCT CASE WHEN s.protocol = 'http' THEN s.session_id END) as http_sessions,
  COUNT(DISTINCT aa.id) as auth_attempts,
  COUNT(DISTINCT se.event_id) as detection_count,
  MAX(se.severity) as max_severity
FROM sessions s
LEFT JOIN authentication_attempts aa ON s.session_id = aa.session_id
LEFT JOIN security_events se ON s.session_id = se.session_id
GROUP BY s.source_ip
ORDER BY last_seen DESC;
```

### Detections Analytics
```sql
-- By event type
SELECT event_type, COUNT(*), severity
FROM security_events
GROUP BY event_type, severity;

-- Time series (hourly buckets)
SELECT 
  strftime('%Y-%m-%d %H:00:00', timestamp) as hour,
  COUNT(*) as event_count
FROM security_events
WHERE timestamp >= datetime('now', '-24 hours')
GROUP BY hour
ORDER BY hour;
```

---

## Dashboard Config (to add to honeypot.yaml)

```yaml
dashboard:
  enabled: true
  host: "127.0.0.1"  # Default to localhost for security
  port: 8081         # Separate from honeypot HTTP port
  # Or: path: "/dashboard"  # Serve on same HTTP port under /dashboard
  auth:
    enabled: false
    username: "admin"
    # password_hash: "bcrypt_hash"  # Store hash, not plaintext
  session_timeout: 3600
  auto_refresh_interval: 5  # seconds
```

Actually, since the HTTP honeypot already runs on port 8080 with FastAPI, it's cleaner to serve the dashboard on the SAME port under `/dashboard` path. This avoids port conflicts and simplifies deployment. But we need to keep honeypot routes separate.

Let me check the HTTP honeypot routes:
- `/` - root
- `/login` - login page
- `/admin` - admin page
- `/admin/login`
- `/robots.txt`
- `/.env`
- `/server-status`
- `/phpmyadmin/`
- `/wp-login.php`
- `/config/{path}`
- `/backup/{path}`
- `/.git/{path}`

So we can add:
- `/dashboard` - dashboard overview
- `/dashboard/sessions` - sessions list
- `/dashboard/sessions/{id}` - session detail
- `/dashboard/attackers` - attackers view
- `/dashboard/detections` - detections analytics
- `/dashboard/alerts` - alerts
- `/dashboard/search` - search
- `/api/dashboard/*` - API endpoints

This is the cleanest approach - single port, single FastAPI app.

---

## File Changes Summary

### New Files
1. `src/honeypot/dashboard/__init__.py`
2. `src/honeypot/dashboard/config.py`
3. `src/honeypot/dashboard/models.py`
4. `src/honeypot/dashboard/services.py`
5. `src/honeypot/dashboard/routes.py`
6. `src/honeypot/dashboard/templates/base.html`
7. `src/honeypot/dashboard/templates/overview.html`
8. `src/honeypot/dashboard/templates/sessions.html`
9. `src/honeypot/dashboard/templates/session_detail.html`
10. `src/honeypot/dashboard/templates/attackers.html`
11. `src/honeypot/dashboard/templates/detections.html`
12. `src/honeypot/dashboard/templates/alerts.html`
13. `src/honeypot/dashboard/templates/search.html`
14. `src/honeypot/dashboard/static/css/dashboard.css`
15. `src/honeypot/dashboard/static/js/dashboard.js`

### Modified Files
1. `config/honeypot.yaml` - Add dashboard config
2. `src/honeypot/config.py` - Add DashboardConfig model
3. `src/honeypot/services/http.py` - Integrate dashboard routes
4. `src/honeypot/cli.py` - Add dashboard command
5. `pyproject.toml` - Add jinja2 dependency
6. `Dockerfile` - Copy dashboard templates/static
7. `docker-compose.yml` - Document dashboard access
8. `README.md` - Add dashboard documentation
9. `PROCESS.md` - Create process documentation

### Test Files
1. `tests/test_dashboard.py` - Dashboard tests

Let me start implementing!