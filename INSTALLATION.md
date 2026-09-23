# Installation & Setup Guide

## Prerequisites

- Python 3.12 or higher
- pip or pip3
- (Optional) Docker and Docker Compose

## Quick Start

### 1. Install from Source

```bash
# Navigate to honeypot directory
cd honeypot

# Create virtual environment
python3 -m venv venv

# Activate virtual environment
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install honeypot
pip install -e .

# Install dev dependencies (for testing)
pip install -e ".[dev]"
```

### 2. Validate Configuration

```bash
python -m honeypot validate-config
```

Output should show:
```
Validating configuration: config/honeypot.yaml
✓ Configuration is valid

Configuration summary:
  Server hostname: webserver-prod-01
  SSH: enabled on port 2222
  HTTP: enabled on port 8080
  Metrics: enabled on port 9090
  Detection: enabled
  Alerting: disabled
```

### 3. Run Tests

```bash
pytest tests/ -v
```

Tests verify:
- Configuration validation
- Session isolation
- Virtual filesystem security
- Shell command parsing
- SSH service
- HTTP service
- Detection engine
- Database operations

### 4. Start Honeypot

```bash
python -m honeypot start
```

The honeypot will start listening on:
- SSH: 0.0.0.0:2222
- HTTP: 0.0.0.0:8080
- Metrics: 127.0.0.1:9090

## Docker Installation

### Using Docker

```bash
# Build image
docker build -t honeypot:latest .

# Run container
docker run -d \
  --name honeypot \
  --cap-drop=ALL \
  --cap-add=NET_BIND_SERVICE \
  --security-opt=no-new-privileges \
  -p 2222:2222 \
  -p 8080:8080 \
  -p 127.0.0.1:9090:9090 \
  honeypot:latest

# View logs
docker logs -f honeypot

# Stop container
docker stop honeypot
```

### Using Docker Compose

```bash
# Start services
docker-compose up -d

# View logs
docker-compose logs -f

# Stop services
docker-compose down
```

## Verify Installation

### SSH Honeypot

```bash
# Connect to SSH honeypot
ssh -p 2222 admin@localhost

# Enter fake password (from config)
# Password: admin123

# Try a command
admin@testhost:~$ whoami
admin

admin@testhost:~$ ls /
bin  etc  home  tmp  var

admin@testhost:~$ exit
```

### HTTP Honeypot

```bash
# Access root page
curl http://localhost:8080/

# View fake .env file
curl http://localhost:8080/.env

# Test login form
curl -X POST http://localhost:8080/login \
  -d "username=test&password=test"

# View metrics (localhost only)
curl http://localhost:9090/metrics
```

## CLI Commands

```bash
# Show status
python -m honeypot status

# List recent sessions
python -m honeypot sessions --limit 20

# Filter by IP
python -m honeypot sessions --ip 192.168.1.100

# Export session data
python -m honeypot export -o data.json

# Show version
python -m honeypot version
```

## Configuration Customization

Edit `config/honeypot.yaml`:

```yaml
server:
  hostname: "your-server-name"
  timezone: "UTC"

ssh:
  enabled: true
  port: 2222
  max_connections: 100

http:
  enabled: true
  port: 8080
  max_connections: 200

filesystem:
  fake_credentials:
    - username: "admin"
      password: "your_password"
      allowed: true
```

Then restart the honeypot for changes to take effect.

## Deployment

### Standalone VM

```bash
# On a dedicated VM with Ubuntu
git clone https://github.com/yourorg/honeypot.git
cd honeypot
python3 -m venv venv
source venv/bin/activate
pip install -e .
python -m honeypot start
```

### Systemd Service

Create `/etc/systemd/system/honeypot.service`:

```ini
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

[Install]
WantedBy=multi-user.target
```

Then:

```bash
sudo systemctl daemon-reload
sudo systemctl enable honeypot
sudo systemctl start honeypot
sudo systemctl status honeypot
```

### Firewall Configuration

```bash
# Allow SSH honeypot
sudo ufw allow 2222/tcp

# Allow HTTP honeypot
sudo ufw allow 8080/tcp

# Block metrics endpoint from external access
sudo ufw deny 9090/tcp

# Or restrict to localhost
sudo ufw allow from 127.0.0.1 to 127.0.0.1 port 9090
```

## Monitoring & Logs

### View Logs

```bash
# View JSON logs
tail -f logs/honeypot.json

# Parse with jq
cat logs/honeypot.json | jq '.message'

# Filter by session
cat logs/honeypot.json | jq 'select(.session_id == "xyz")'

# Filter by event type
cat logs/honeypot.json | jq 'select(.event_type == "brute_force_detected")'
```

### Database Queries

```bash
# Connect to database
sqlite3 data/honeypot.db

# View sessions
SELECT session_id, source_ip, protocol, start_time FROM sessions LIMIT 10;

# View authentication attempts
SELECT username, method, result, timestamp FROM authentication_attempts;

# View security events
SELECT * FROM security_events WHERE severity = 'high';

# View statistics
SELECT COUNT(*) as total_sessions FROM sessions;
SELECT COUNT(DISTINCT source_ip) as unique_ips FROM sessions;
```

### Prometheus Metrics

```bash
# Fetch metrics (from localhost only)
curl http://localhost:9090/metrics

# Common metrics
honeypot_sessions_total
honeypot_sessions_active
honeypot_auth_attempts_total
honeypot_security_events_total
```

## Troubleshooting

### Port Already in Use

```bash
# Check what's using port 2222
sudo lsof -i :2222

# Change port in config/honeypot.yaml
ssh:
  port: 2223  # Use different port
```

### Database Lock

```bash
# If database is locked, the honeypot handles it gracefully
# Check logs for errors
tail logs/honeypot.json | jq '.error'

# Ensure proper permissions
chmod 755 data/
chmod 644 data/honeypot.db
```

### Container Won't Start

```bash
# Check logs
docker logs honeypot

# Verify configuration
docker run -it honeypot:latest python -m honeypot validate-config

# Debug mode
docker run -it honeypot:latest bash
```

## Next Steps

1. **Customize Configuration**: Edit `config/honeypot.yaml` for your environment
2. **Deploy on Isolated Network**: Never expose to production networks
3. **Monitor & Collect Data**: Use logs and database for analysis
4. **Analyze Attacks**: Study captured attack data for research
5. **Improve Detection**: Add custom detection rules based on observations

## Support

For issues or questions:
1. Check SECURITY.md for security information
2. Review README.md for detailed documentation
3. Run tests to verify installation
4. Check logs for error messages

## Important Notes

⚠️ **SECURITY WARNING**:
- Deploy on isolated infrastructure only
- Never expose to production networks
- Use proper network segmentation
- Monitor all connections
- Keep logs for incident response
