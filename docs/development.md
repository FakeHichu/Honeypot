# Setup and reference

For a short introduction, see the [README](../README.md). Read the [security notes](../SECURITY.md) before you deploy anything.

## Installation

### Using pip

```bash
# Clone repository
git clone https://github.com/FakeHichu/Honeypot.git
cd Honeypot

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install
pip install -e .

# Install dev dependencies (optional)
pip install -e ".[dev]"
```

### Using Docker

```bash
# Build image
docker build -t honeypot:latest .

# Run container
docker run -d \
  --name honeypot \
  -p 2222:2222 \
  -p 8080:8080 \
  -p 127.0.0.1:9090:9090 \
  honeypot:latest
```

### Using Docker Compose

```bash
docker-compose up -d
```

## Configuration

Edit `config/honeypot.yaml`:

```yaml
server:
  hostname: "webserver-prod-01"
  timezone: "UTC"

ssh:
  enabled: true
  port: 2222
  max_connections: 100

http:
  enabled: true
  port: 8080
  max_connections: 200

database:
  path: "data/honeypot.db"

logging:
  level: "INFO"
  retention_days: 30

detection:
  enabled: true
  brute_force_threshold: 5

filesystem:
  hostname: "webserver-prod-01"
  fake_credentials:
    - username: "admin"
      password: "admin123"
      allowed: true
```

### Validate Configuration

```bash
python -m honeypot validate-config
```

## Usage

### Start Honeypot

```bash
python -m honeypot start
```

### CLI Commands

```bash
# Show status
python -m honeypot status

# List recent sessions
python -m honeypot sessions

# Export session data
python -m honeypot export -o data.json

# Show version
python -m honeypot version
```

### Connect to SSH Honeypot

```bash
# Using SSH client
ssh -p 2222 admin@localhost
# Password: admin123 (from fake_credentials in config)
```

### Access HTTP Honeypot

```bash
# Using curl
curl http://localhost:8080/

# View fake .env file
curl http://localhost:8080/.env

# Test fake login
curl -X POST http://localhost:8080/login \
  -d "username=test&password=test"
```

## Project Structure

```
honeypot/
├── pyproject.toml
├── README.md
├── Dockerfile
├── docker-compose.yml
├── config/
│   └── honeypot.yaml
├── src/
│   └── honeypot/
│       ├── __init__.py
│       ├── main.py
│       ├── config.py
│       ├── models.py
│       ├── session.py
│       ├── database.py
│       ├── logging.py
│       ├── detection.py
│       ├── alerts.py
│       ├── metrics.py
│       ├── cli.py
│       ├── filesystem/
│       │   └── virtual_fs.py
│       ├── shell/
│       │   ├── parser.py
│       │   └── commands.py
│       └── services/
│           ├── ssh.py
│           └── http.py
└── tests/
    ├── test_config.py
    ├── test_session.py
    ├── test_virtual_fs.py
    ├── test_shell.py
    ├── test_detection.py
    ├── test_database.py
    ├── test_ssh.py
    └── test_http.py
```

## Running Tests

```bash
# Install dev dependencies
pip install -e ".[dev]"

# Run all tests
pytest

# Run with coverage
pytest --cov=honeypot

# Run specific test file
pytest tests/test_shell.py -v

# Run tests matching pattern
pytest -k "test_path_traversal"
```

## Security Architecture

### Layer 1: No Command Execution
The honeypot **never** uses:
- `subprocess`
- `os.system`
- `os.popen`
- `eval()`
- `exec()`
- `shell=True`

All commands are parsed and handled by safe Python functions.

### Layer 2: Virtual Filesystem
- Completely in-memory
- No access to host filesystem
- Path traversal prevention
- Symlink escape prevention

### Layer 3: Session Isolation
- Each session has isolated state
- Sessions cannot access each other
- Virtual filesystem is per-session

### Layer 4: Resource Limits
- Configurable connection limits
- Request size limits
- Session duration limits
- Log rotation and retention

## Deployment Recommendations

### Option 1: Dedicated VM
```bash
# On a dedicated VM
git clone https://github.com/FakeHichu/Honeypot.git
cd Honeypot
pip install -e .
python -m honeypot start
```

### Option 2: Docker (Recommended)
```bash
# Use Docker with security options
docker run -d \
  --name honeypot \
  --read-only \
  --cap-drop=ALL \
  --cap-add=NET_BIND_SERVICE \
  --security-opt=no-new-privileges \
  -p 2222:2222 \
  -p 8080:8080 \
  honeypot:latest
```

### Option 3: Systemd Service
```ini
# /etc/systemd/system/honeypot.service
[Unit]
Description=Network Honeypot
After=network.target

[Service]
Type=simple
User=honeypot
Group=honeypot
WorkingDirectory=/opt/honeypot
ExecStart=/opt/honeypot/venv/bin/python -m honeypot start
Restart=on-failure
RestartSec=5s

# Security hardening
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/opt/honeypot/data /opt/honeypot/logs
CapabilityBoundingSet=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
```

### Firewall Recommendations
```bash
# Allow incoming connections to honeypot ports
sudo ufw allow 2222/tcp  # SSH honeypot
sudo ufw allow 8080/tcp  # HTTP honeypot

# Block outbound connections from honeypot
# (Implement at network/firewall level)

# Deny access to metrics endpoint from external IPs
sudo ufw deny 9090/tcp
```

## Important Limitations

1. **Not a WAF**: This is a honeypot, not a web application firewall
2. **Not Production Hardened**: While secure, this hasn't undergone formal security audit
3. **No Real Authentication**: All authentication is fake for research purposes
4. **Limited Protocol Support**: Only SSH and HTTP are implemented
5. **Single Instance**: No distributed deployment support

## Monitoring

### Metrics Endpoint
```bash
# Access Prometheus metrics (localhost only)
curl http://localhost:9090/metrics
```

### Log Analysis
```bash
# View JSON logs
tail -f logs/honeypot.json | jq .

# Search for specific events
cat logs/honeypot.json | jq 'select(.event_type == "brute_force_detected")'
```

### Database Queries
```bash
# Connect to database
sqlite3 data/honeypot.db

# Query sessions
SELECT * FROM sessions ORDER BY start_time DESC LIMIT 10;

# Query security events
SELECT * FROM security_events WHERE severity = 'high';
```

## Security Verification

Run the security verification script to check for dangerous patterns:

```bash
# Search for dangerous operations
grep -r "subprocess" src/
grep -r "os.system" src/
grep -r "shell=True" src/
grep -r "eval(" src/
grep -r "exec(" src/
```

All results should be comments or documentation only.

## Known Limitations

1. Docker alone does **not** make the honeypot completely safe. Defense in depth is required.
2. The honeypot should be deployed on isolated infrastructure
3. No outbound network filtering is implemented at the application level
4. No protection against DoS attacks beyond resource limits
5. The process should run without root privileges

## Contributing

Contributions must follow the same security principles:
- No subprocess, os.system, eval, or exec
- All filesystem access through VirtualFilesystem
- All commands through FakeShell
- Tests for all security features
