#!/bin/bash
# Quick interaction guide for the running honeypot

echo "=========================================="
echo "Honeypot Running - Quick Test Guide"
echo "=========================================="
echo ""

echo "1️⃣  TEST SSH HONEYPOT"
echo "   Command: ssh -p 2222 admin@localhost"
echo "   Password: admin123"
echo "   Try: whoami, ls, pwd, uname -a"
echo ""

echo "2️⃣  TEST HTTP HONEYPOT"
echo "   Root page:    curl http://localhost:8080/"
echo "   Fake .env:    curl http://localhost:8080/.env"
echo "   Login page:   curl http://localhost:8080/login"
echo "   Test login:   curl -X POST http://localhost:8080/login -d 'username=test&password=test'"
echo ""

echo "3️⃣  VIEW HONEYPOT LOGS"
echo "   Real-time:    tail -f logs/honeypot.json | jq ."
echo "   By session:   cat logs/honeypot.json | jq 'select(.session_id == \"xyz\")''"
echo "   Events only:  cat logs/honeypot.json | jq 'select(.event_type)'"
echo ""

echo "4️⃣  CHECK DATABASE"
echo "   Connect:      sqlite3 data/honeypot.db"
echo "   Sessions:     SELECT * FROM sessions;"
echo "   Events:       SELECT * FROM security_events;"
echo "   Auth attempts: SELECT * FROM authentication_attempts;"
echo ""

echo "5️⃣  MONITOR METRICS"
echo "   Prometheus:   curl http://localhost:9090/metrics"
echo "   Active metrics:"
echo "     - honeypot_sessions_total"
echo "     - honeypot_sessions_active"
echo "     - honeypot_auth_attempts_total"
echo "     - honeypot_security_events_total"
echo ""

echo "6️⃣  CLI COMMANDS"
echo "   Status:       python -m honeypot status"
echo "   Sessions:     python -m honeypot sessions"
echo "   Export data:  python -m honeypot export -o data.json"
echo "   Version:      python -m honeypot version"
echo ""

echo "=========================================="
