# scanX

![scanX Logo](static/images/scanx-logo.png)

**Authorized attack-surface reconnaissance with AI analysis.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white)](https://python.org)
[![Django](https://img.shields.io/badge/Django-5.x-092E20?logo=django&logoColor=white)](https://djangoproject.com)
[![Tests](https://img.shields.io/badge/Tests-139%20passing-brightgreen)](scanner/tests/)
[![MCP](https://img.shields.io/badge/MCP-Compatible-purple)](https://modelcontextprotocol.io)

scanX runs a proven Bash recon pipeline (`scanner/scanx.sh`: subfinder, assetfinder, chaos, crt, dnsx, httpx) from a web app, then lets an AI turn the results into an **attack-vector report** — using scanX's built-in AI, or your own AI agent over **MCP** or a **REST API**.

> ⚠️ **Only scan domains you own or have written permission to test.**

---

## ✨ What you can do

| Feature | Description |
|---------|-------------|
| **Scan a domain** | Paste a domain or URL; follow live scanner output; get subdomains, live hosts, HTTP status, titles, technologies, IPs and CNAMEs. |
| **Download results** | `subdomains.txt`, `live.txt`, `httpx.json`, the scanner log — or everything as one `.zip`. |
| **AI attack-vector report** | One click. The AI reads the scan with scanX's tools, maps attack vectors to MITRE ATT&CK, rates them, and saves a report with a **risk level** (Critical / High / Medium / Low). |
| **AI "what changed?"** | Compares a scan with the previous scan of the same domain and explains new exposures and what was fixed. |
| **Ask the report** | Follow-up questions on any report ("Which host do we fix first?"); the AI checks the scan data before answering. |
| **Live AI progress** | See each step the AI takes ("Reading live hosts…", "Comparing with the previous scan…") and a live timer. |
| **Bring your own agent** | Connect **OpenCode**, Claude, Cursor, VS Code Copilot or any MCP client — or call the REST API from any agent or script. Reports they save appear in **Reports**. |
| **History, organizations, assets** | Every scan grouped by organization, with technology and asset overviews. |

---

## 🤖 Three ways to use AI

| Way | Whose AI | Setup |
|-----|----------|-------|
| **scanX AI** | The server's (Claude, OpenAI or NVIDIA Nemotron — whichever key is configured) | None: **Generate AI report** on a scan, **New AI report** on Reports, or the box on **AI Analysis** |
| **MCP** | The user's own (Claude Desktop/Code, Cursor, VS Code Copilot, **OpenCode**…) | **AI Analysis → Connect** gives a token and ready-to-paste config for `https://<host>/api/mcp` |
| **REST API** | The user's own agent, framework or script | Same token; `GET /api/v1/tools`, `POST /api/v1/tools/<name>`, OpenAPI at `/api/v1/openapi.json` |

All three use the same tools: `get_organization`, `list_scans`, `get_scan`, `list_hosts`, `search_hosts`, `list_technologies`, `diff_scans`, `list_reports`, `save_report`. A token only sees **one organization's** scans. Full user guide: the **AI Analysis** page (`/mcp/`) in the app.

---

## 🏗 Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              scanX Architecture                              │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  ┌─────────────┐    ┌──────────────────────────────────────────────────┐   │
│  │   Browser   │    │              Django Web Application               │   │
│  │             │───►│  ┌──────────┐  ┌──────────┐  ┌────────────────┐  │   │
│  └─────────────┘    │  │  Views   │  │  /api/v1 │  │   /api/mcp     │  │   │
│                     │  │ (HTMX)   │  │  (REST)  │  │  (MCP JSON-RPC)│  │   │
│                     │  └────┬─────┘  └────┬─────┘  └───────┬────────┘  │   │
│                     │       │            │            │           │       │
│                     │  ┌───▼────────────▼────────────▼────────┐     │   │
│                     │  │        SQLite / PostgreSQL            │     │   │
│                     │  │  (Scans, Orgs, Findings, Reports)     │     │   │
│                     │  └──────────────────────────────────────┘     │   │
│                     └──────────────────────────────────────────────┘   │
│                                    │                                    │
│                    ┌───────────────┼───────────────┐                   │
│                    ▼               ▼               ▼                   │
│           ┌───────────────┐ ┌───────────────┐ ┌───────────────┐        │
│           │  Scan Worker  │ │  AI Worker    │ │  MCP/REST     │        │
│           │  (manage.py   │ │  (Thread)     │ │  Clients      │        │
│           │   worker)     │ │               │ │               │        │
│           └───────┬───────┘ └───────┬───────┘ └───────┬───────┘        │
│                   │                 │                 │                  │
│           ┌───────▼─────────────────▼─────────────────▼───────┐         │
│           │              External Recon Tools                  │         │
│           │  subfinder  assetfinder  chaos  crt  dnsx  httpx  │         │
│           └────────────────────────────────────────────────────┘         │
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
```

### Key Design Principles

- **Scans run only in the worker** — one at a time; a second worker refuses to start (file lock)
- **Cancel & timeouts stop the scanner AND every tool it started** (process group kill)
- **Scan output isolated**: `SCANX_DATA_DIR/<scan_id>/<domain>/` plus `live.log`
- **AI report text rendered from Markdown and sanitized** — agent output can't inject scripts
- **MCP/REST tokens stored hashed**, scoped to one organization, revocable any time
- **Secrets only in `.env`** — AI key never sent to browser

---

## 🚀 Quick Start (Linux / WSL)

```bash
git clone <repo-url> scanX && cd scanX
./scripts/install.sh        # venv, Python deps, Go recon tools, database
cp .env.example .env        # if install.sh didn't, then edit it (see below)
./scripts/start.sh          # web server + background worker
# open http://localhost:8000
```

### Recon Tools (installed by `install.sh` when Go is present)

| Tool | Install |
|------|---------|
| subfinder | `go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| assetfinder | `go install github.com/tomnomnom/assetfinder@latest` |
| chaos | `go install github.com/projectdiscovery/chaos-client/cmd/chaos@latest` (needs `CHAOS_API_KEY`) |
| crt | `go install github.com/cemulus/crt@latest` |
| dnsx | `go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest` |
| httpx | `go install github.com/projectdiscovery/httpx/cmd/httpx@latest` |
| figlet | `sudo apt install figlet` |

Check them with `python manage.py check_tools --install-hints`.

---

## ⚙️ Configuration (`.env`)

`.env.example` lists every setting. The important ones:

```bash
# Django
DEBUG=False                      # keep False on a public server
SECRET_KEY=                      # empty = generated once into .secret_key
ALLOWED_HOSTS=scanx.example.com,203.0.113.7
CSRF_TRUSTED_ORIGINS=https://scanx.example.com

# Scanner
CHAOS_API_KEY=                   # from https://chaos.projectdiscovery.io/

# Built-in AI — set ONE key. A generic api_key also works; 
# its prefix picks the provider (nvapi- = NVIDIA, sk-ant- = Anthropic, sk- = OpenAI).
AI_PROVIDER=nvidia               # anthropic | openai | nvidia (empty = first key found)
NVIDIA_API_KEY=nvapi-...
AI_MODEL_NVIDIA=nvidia/nemotron-3-ultra-550b-a55b
# ANTHROPIC_API_KEY= / AI_MODEL_ANTHROPIC=claude-opus-5-5
# OPENAI_API_KEY=    / AI_MODEL_OPENAI=gpt-5

# Limits (the app is public; these protect your AI bill and the scan queue)
AI_DAILY_LIMIT=30                # built-in reports per day
AI_SCAN_COOLDOWN_MINUTES=10      # per scan and report type
AI_QUESTION_DAILY_LIMIT=100
SCAN_QUEUE_LIMIT=5
```

`.env` is read at startup — restart (`./scripts/start.sh`) after changing it.

---

## 🌐 Production (VPS)

1. `DEBUG=False`, set `ALLOWED_HOSTS` and `CSRF_TRUSTED_ORIGINS` to your domain
2. Web: `gunicorn scanx.wsgi:application --bind 127.0.0.1:8000 --workers 3` behind nginx with HTTPS. Static files served by WhiteNoise
3. Worker: run `python manage.py worker` as a systemd service (`Restart=always`). **Exactly one worker**
4. Optional: PostgreSQL via `DATABASE_URL`, and a persistent `SCANX_DATA_DIR`

### Systemd Service Files

```ini
# /etc/systemd/system/scanx-web.service
[Unit]
Description=scanX Gunicorn Web Server
After=network.target

[Service]
Type=notify
User=www-data
Group=www-data
WorkingDirectory=/opt/scanX
Environment=PATH=/opt/scanX/venv/bin:/usr/local/go/bin:/home/www-data/go/bin
EnvironmentFile=/opt/scanX/.env
ExecStart=/opt/scanX/venv/bin/gunicorn --bind 127.0.0.1:8000 --workers 3 --timeout 120 scanx.wsgi:application
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target

# /etc/systemd/system/scanx-worker.service
[Unit]
Description=scanX Background Worker
After=network.target

[Service]
Type=simple
User=www-data
Group=www-data
WorkingDirectory=/opt/scanX
Environment=PATH=/opt/scanX/venv/bin:/usr/local/go/bin:/home/www-data/go/bin
EnvironmentFile=/opt/scanX/.env
ExecStart=/opt/scanX/venv/bin/python manage.py worker --interval 2
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

---

## 🔒 Security Notes

- Domain input validated (RFC 1035) and shell metacharacters rejected; scanner called with argument list, **never `shell=True`**
- Each scan runs in its own directory; downloads limited to a fixed allow-list of files
- MCP/API tokens stored **hashed** (SHA-256), scoped to one organization, revocable any time
- Secrets live only in `.env`; the AI key is **never sent to the browser**
- The web UI has no login (public competition demo) — put behind auth for private data
- CSP headers, CSRF protection, secure cookies in production

---

## 🧪 Development

```bash
python manage.py test scanner      # 139 tests
python manage.py check_tools --install-hints
python manage.py worker --interval 2
```

### Project Layout

```
scanX/
├── scanner/                 # Main app
│   ├── models.py           # Scan, Program, Finding, Report, TeamMember, DiscoveredSubdomain
│   ├── views.py            # Dashboard, scan detail, assets, docs, MCP, REST API
│   ├── services.py         # ScanExecutor, stats aggregation, deduplication
│   ├── mcp_http.py         # MCP endpoint + tool definitions
│   ├── ai_agent.py         # Built-in AI (Claude/OpenAI/NVIDIA) with tool use
│   ├── risk.py             # Risk level calculation (CVSS, KEV, EPSS)
│   ├── checks/             # Security checks (CVE, email, TLS, takeover, etc.)
│   ├── management/commands/worker.py  # Background worker
│   └── migrations/
├── docs/                    # /docs documentation portal
├── core/validators.py       # Domain validation (RFC 1035 + shell safety)
├── templates/               # Django templates
├── static/                  # CSS, JS, images
├── scripts/                 # install.sh, start.sh
├── scanx/                   # Django project settings
├── .env.example
├── requirements.txt
└── manage.py
```

---

## 📊 Key Features in Detail

### Per-Scan Deduplication
- `DiscoveredSubdomain` model tracks every unique `domain + subdomain` pair globally
- First scan: all subdomains are "new"
- Subsequent scans: only previously unseen subdomains increment `Scan.new_subdomains`
- Global stats from `DiscoveredSubdomain.get_unique_stats()` — accurate unique counts

### Live Documentation Portal (`/docs/`)
- Pitch deck + technical docs with live data blocks (KPIs, tables, team grid)
- Draft/publish workflow with full version history (30 versions/section)
- Admin panel: drag-to-reorder, live data blocks, team photos, visibility scheduling
- Exports: Markdown (`.md`) and PDF (via Playwright/Chromium)

### MCP Integration
- **OpenCode** (highlighted first), Cursor, VS Code, Claude Desktop/Code
- Token created via `/mcp/` Connect button — shown once, stored hashed
- Streamable HTTP transport at `/api/mcp`
- 11 tools exposed: `list_scans`, `get_scan`, `list_hosts`, `search_hosts`, `list_technologies`, `diff_scans`, `list_findings`, `list_reports`, `get_report`, `list_programs`, `get_program`, `list_monitors`, `run_scan`, `save_report`

### REST API
- Same tools, plain HTTPS + JSON
- OpenAPI 3.1 spec at `/api/v1/openapi.json`
- Bearer token auth (same token as MCP)

### Built-in AI Reports
- Grounded tool-use: model calls same MCP tools an external agent would
- Attack-vector report with MITRE ATT&CK mapping, risk level, attack graph
- "Ask the report" follow-up questions
- Change analysis: compares current scan with previous scan of same domain
- AI chat across all scan data

---


MIT License — see [LICENSE](LICENSE) for details.

---

## 🤝 Contributing

1. Fork the repo
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Run tests (`python manage.py test scanner`)
4. Commit changes (`git commit -m 'Add amazing feature'`)
5. Push to branch (`git push origin feature/amazing-feature`)
6. Open a Pull Request

---

## 📞 Support

- **Issues**: [GitHub Issues](https://github.com/your-org/scanX/issues)
- **Discussions**: [GitHub Discussions](https://github.com/your-org/scanX/discussions)
- **MCP Guide**: Visit `/mcp/` in your running instance

---

**scanX** — Know your attack surface the way attackers do: scanned, ranked, and explained by AI.