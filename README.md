# scanX

Authorized attack-surface reconnaissance with AI analysis.

A Django-based web application that runs a Bash reconnaissance pipeline (subfinder, assetfinder, chaos, crt, dnsx, httpx) through a background worker and presents results via a web interface.

## Features

- Domain scanning with live log streaming
- Background scan execution (separate worker process)
- Scan status tracking (pending, running, completed, failed)
- Download results (subdomains, live hosts, httpx JSON, logs)
- AI-powered attack-vector reports
- Organizations and scope rules
- Security findings triage (CVE, TLS, email, takeover, ports, JS secrets)
- Scheduled monitoring with webhook alerts
- MCP and REST API for AI agents

## Quick Start

```bash
git clone <repo-url> scanX && cd scanX
./scripts/install.sh
cp .env.example .env
# Edit .env with your settings
./scripts/start.sh
# Open http://localhost:8000
```

## Requirements

- Python 3.10+
- Django 5.x
- Go tools: subfinder, assetfinder, chaos, crt, dnsx, httpx, figlet

## Configuration

Configure via `.env` (copy from `.env.example`):
- `CHAOS_API_KEY` — Chaos dataset API key
- `AI_PROVIDER` — anthropic | openai | nvidia
- `SCANX_DATA_DIR` — scan output directory
- `SCAN_TIMEOUT` — max scan time in seconds

## Security

Only scan domains you own or have written permission to test.

---

