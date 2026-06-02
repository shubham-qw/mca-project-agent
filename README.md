# 🔐 Security Agent CLI

A cross-platform (Windows + Linux + macOS) CLI tool that collects important security-related logs, system warnings, firewall events, and open ports — then exposes them via a REST API on **port 4900**.

---

## Requirements

- Node.js 16+
- **Linux/macOS**: Run as `root` or `sudo` for full log access
- **Windows**: Run as Administrator for Event Log access

---

## Install

```bash
npm install
```

---

## Usage

```bash
# Normal run (scan + start API server)
node src/index.js

# More log entries (50 instead of 15)
node src/index.js --verbose

# Scan only, no API server
node src/index.js --no-api

# Help
node src/index.js --help
```

Or install globally:

```bash
npm install -g .
security-agent
security-agent --verbose
```

---

## REST API Endpoints

Base URL: `http://localhost:4900`

| Method | Endpoint               | Description                              |
|--------|------------------------|------------------------------------------|
| GET    | `/api/health`          | Agent health & uptime                    |
| GET    | `/api/logs/security`   | Auth, login failures, sudo, SSH events   |
| GET    | `/api/logs/system`     | System errors & kernel warnings          |
| GET    | `/api/logs/firewall`   | Firewall drops, blocks, rejects          |
| GET    | `/api/ports`           | Open / listening ports with process info |
| GET    | `/api/logs/all`        | Everything combined + summary            |

### Example

```bash
# Get all logs as JSON
curl http://localhost:4900/api/logs/all

# Just open ports
curl http://localhost:4900/api/ports

# Health check
curl http://localhost:4900/api/health
```

---

## What Gets Collected

### Security Logs
- **Linux**: `/var/log/auth.log`, `/var/log/secure`, `journalctl` — failed logins, SSH attempts, sudo usage, PAM events
- **Windows**: Event IDs 4625 (failed login), 4624 (login), 4648, 4672 (privilege use), 4720/4726 (user add/delete), 4740 (account lockout), Windows Defender alerts

### System Logs
- **Linux**: `/var/log/syslog`, `/var/log/messages`, `/var/log/kern.log`, `journalctl -p err`
- **Windows**: Windows Event Log (System) — errors and warnings only

### Firewall Logs
- **Linux**: `/var/log/ufw.log`, `/var/log/iptables.log`, kernel firewall drops
- **Windows**: Windows Firewall with Advanced Security event log

### Open Ports
- **Linux**: `ss -tlnup` — port, state, process name
- **Windows**: `netstat -ano` + PowerShell for process name resolution

---

## Log Entry Format

```json
{
  "timestamp": "2025-04-01T12:34:56.000Z",
  "source": "auth.log",
  "level": "ERROR",
  "message": "Failed password for root from 192.168.1.55 port 54321 ssh2",
  "category": "security"
}
```

Levels: `ERROR` (failures, attacks, denials) · `WARN` (suspicious activity) · `INFO`

---

## Notes

- Only **important** log lines are extracted (errors, failures, suspicious patterns) — not raw full logs
- Logs are filtered in real-time on each API call — always fresh
- The agent needs elevated privileges to read system logs on most OS configurations
