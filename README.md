# scanX

**Authorized attack-surface reconnaissance with AI analysis.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white)](https://python.org)
[![Django](https://img.shields.io/badge/Django-5.x-092E20?logo=django&logoColor=white)](https://djangoproject.com)
[![MCP](https://img.shields.io/badge/MCP-Compatible-purple)](https://modelcontextprotocol.io)

---

## 📖 Introduction

An advanced reconnaissance tool designed to help security researchers and bug bounty hunters to automate repetitive tasks and reduce the manual workload involved in black-box penetration testing and web application security testing. The tool can also integrate with an AI-based model to generate hypotheses about potential attack vectors.

## 🎯 Problem Statement

Security researchers and bug bounty hunters often spend significant time performing repetitive and time-consuming tasks during black-box penetration testing. These tasks include subdomain enumeration, JavaScript file analysis, and the identification of hidden paths, endpoints, and parameters. Researchers often need to use multiple tools to perform these activities, resulting in increased manual effort and reduced efficiency. Therefore, there is a need for an integrated reconnaissance tool that automates repetitive processes and helps researchers conduct security assessments more efficiently.

## 🔬 Proposed Methodology

To achieve our objectives, the proposed tool will take the target's root domain as input from the researcher. It will then use OSINT (Open-Source Intelligence) techniques to discover subdomains by querying multiple search engines and public information sources, such as Certificate Transparency (CT) logs, search engines, and passive DNS datasets. This approach allows the tool to discover hostnames without directly querying the target's DNS infrastructure.

After gathering the subdomains, the tool will send ping requests to each domain to identify which domains are live. It will also determine the HTTP status codes returned by each domain and capture screenshots of their homepages, allowing researchers to gain an overview of the applications without manually visiting each one. Next, the tool will crawl JavaScript files and analyze them to identify web technologies, potential hidden parameters and paths. Finally, it will use an AI model to analyze the collected results and generate hypotheses about potential attack vectors. This will also help researchers reduce the time and effort required for attack vector mapping.

## 🏗 System Architecture / Flowchart

```mermaid
flowchart TD
    %% User Layer
    U["User / Researcher"]:::user

    %% Input
    U -->|Root domain| INPUT[Domain Input]:::input

    %% OSINT / Subdomain Discovery
    INPUT --> OSINT[OSINT Subdomain Discovery]:::osint
    OSINT -->|CT logs, search engines, passive DNS| SUB[Subdomains]:::data

    %% Live Host Detection
    SUB --> PING[Ping / HTTP Status Check]:::check
    PING --> LIVE[Live Hosts]:::data
    PING --> SCREEN[Homepage Screenshots]:::screenshot

    %% JS Analysis
    LIVE --> CRAWL[JavaScript Crawl & Analysis]:::js
    CRAWL --> TECH[Web Technologies / Hidden Paths / Parameters]:::data

    %% AI Attack-Vector Hypothesis
    TECH --> AI[AI Model Analysis]:::ai
    AI --> HYP[Attack-Vector Hypotheses]:::output

    %% Styling
    classDef user fill:#101113,stroke:#76b900,stroke-width:2px,color:#fff;
    classDef input fill:#181a1d,stroke:#35b779,stroke-width:2px,color:#fff;
    classDef osint fill:#181a1d,stroke:#e6a23c,stroke-width:2px,color:#fff;
    classDef data fill:#181a1d,stroke:#9ba1a9,stroke-width:2px,color:#fff;
    classDef check fill:#181a1d,stroke:#35b779,stroke-width:2px,color:#fff;
    classDef screenshot fill:#181a1d,stroke:#e6a23c,stroke-width:2px,color:#fff;
    classDef js fill:#181a1d,stroke:#9ba1a9,stroke-width:2px,color:#fff;
    classDef ai fill:#181a1d,stroke:#76b900,stroke-width:2px,color:#fff;
    classDef output fill:#181a1d,stroke:#e35d6a,stroke-width:2px,color:#fff;

    linkStyle default stroke:#2b2e33,stroke-width:1px;
```

## ✅ Conclusion

The proposed Advanced Reconnaissance Tool for Black-Box Penetration Testing aims to simplify and streamline the reconnaissance process for security researchers and bug bounty hunters. By integrating subdomain enumeration to AI-based attack-vector hypothesis generation into a single workflow, the tool will help reduce repetitive manual tasks and improve reconnaissance efficiency. The AI-generated hypothesis will serve as suggestions for further investigation, with researchers responsible for validating the findings.

---

## 🎯 Project Overview

**scanX** is a Django-based web application for authorized security reconnaissance. It runs a proven Bash recon pipeline (`scanner/scanx.sh`: subfinder, assetfinder, chaos, crt, dnsx, httpx) through a background worker process, then lets an AI turn the results into an attack-vector report — using scanX's built-in AI (NVIDIA Nemotron, Anthropic Claude, or OpenAI) or your own AI agent over **MCP** (Model Context Protocol) or a **REST API**.

The application is designed for portability, security, and incremental development, with scan data kept separate from source code and all secrets managed through environment variables.

---

## ✨ Features

| Feature | Description |
|---------|-------------|
| **Domain scanning** | Paste a domain or URL; follow live scanner output; get subdomains, live hosts, HTTP status, titles, technologies, IPs, and CNAMEs. |
| **Background execution** | Scans run in a separate worker process (`python manage.py worker`), never inside a Django HTTP request. |
| **Live log streaming** | Poll-based live output streaming so users can watch scans progress in real time. |
| **Scan status tracking** | Pending → Running → Completed / Failed / Cancelled, with duration and error messages. |
| **Download results** | `subdomains.txt`, `live.txt`, `httpx.json`, scanner log — or everything as one `.zip`. |
| **AI attack-vector report** | One-click AI analysis mapping attack vectors to MITRE ATT&CK, with risk level (Critical/High/Medium/Low). |
| **AI "what changed?"** | Compares a scan with the previous scan of the same domain and explains new exposures and fixes. |
| **Ask the report** | Follow-up questions on any report; the AI checks scan data before answering. |
| **Live AI progress** | See each step the AI takes and a live timer while reports generate. |
| **Bring your own agent** | Connect OpenCode, Claude Desktop, Cursor, VS Code Copilot, or any MCP client via `/api/mcp`. |
| **REST API** | Same tools available over plain HTTPS + JSON with OpenAPI 3.1 spec at `/api/v1/openapi.json`. |
| **Organizations & scope** | Group scans by authorized organization with include/exclude scope rules. |
| **Findings triage** | CVE/KEV/EPSS, SPF/DMARC, TLS, subdomain takeover, Wayback URLs, open ports, JS secrets — triageable with status and notes. |
| **Vulnerability scanning** | Optional nuclei checks (active testing, requires explicit authorization). |
| **Screenshots & PDF** | Headless Chromium screenshots of live hosts and PDF export of reports. |
| **Scheduled monitoring** | Daily/weekly re-scans with webhook alerts (Slack/Discord/generic). |
| **Live docs portal** | `/docs` documentation portal with live KPIs, feature matrix, and admin editor. |

---

## 🛠 Technologies

| Layer | Technology |
|-------|------------|
| **Backend** | Python 3.10+, Django 5.x |
| **Database** | SQLite (default), PostgreSQL via `DATABASE_URL` |
| **Recon tools (Bash)** | subfinder, assetfinder, chaos, crt, dnsx, httpx, figlet |
| **Security checks** | nuclei, naabu, katana, dnspython, Playwright (Chromium) |
| **AI providers** | NVIDIA NIM (Nemotron), Anthropic Claude, OpenAI |
| **Agent protocol** | Model Context Protocol (Streamable HTTP, JSON-RPC 2.0) |
| **REST API** | OpenAPI 3.1, Bearer token auth |
| **Frontend** | Server-rendered Django templates, vanilla JavaScript, custom CSS |
| **Styling** | Dark-first design, lime-green accent, Inter + JetBrains Mono fonts |
| **Task queue** | Custom background worker with file-lock single-instance guarantee |
| **Deployment** | gunicorn, nginx, WhiteNoise, systemd |

---

## 🏗 System Architecture / Flowchart

```mermaid
flowchart TD
    %% User Layer
    U["User / Browser"]:::user
    A["AI Agent / MCP Client"]:::agent
    
    %% Web Layer
    U -->|HTTP| W["Django Web App"]:::web
    A -->|Bearer Token| M["/api/mcp MCP Endpoint"]:::api
    A -->|REST| R["/api/v1 REST API"]:::api
    
    %% Django internals
    W --> V["Views & Templates"]:::django
    V --> S[("SQLite / PostgreSQL")]:::db
    W --> C["Scan Claim Queue"]:::queue
    
    %% MCP / REST
    M --> T["MCP Tool Registry"]:::mcp
    R --> T
    T --> S
    
    %% Worker
    C -->|polls every 2s| WK["Background Worker"]:::worker
    WK -->|claims PENDING scan| EX["ScanExecutor"]:::exec
    
    %% Scanner
    EX -->|subprocess, no shell=True| SH["scanx.sh Bash Scanner"]:::scanner
    SH -->|subfinder, assetfinder, chaos, crt,| TOOLS1[(External Recon Tools)]:::tools
    SH -->|dnsx, httpx| TOOLS1
    
    %% Results flow
    SH -->|alldomains.txt, live.txt, httpx.json| S
    EX -->|parse stats + httpx results| S
    
    %% Post-scan
    S -->|completed| PC["Passive Security Checks"]:::check
    S -->|completed| AI["AI Report Thread"]:::ai
    PC --> F[("Findings Table")]:::db
    AI --> Rep[("Reports Table")]:::db
    
    %% Monitoring
    MON["Scheduled Monitors"]:::mon -->|due| C
    MON -->|webhook alert| WH["Slack / Discord / HTTPS"]:::webhook
    
    %% Styling
    classDef user fill:#101113,stroke:#76b900,stroke-width:2px,color:#fff;
    classDef agent fill:#181a1d,stroke:#76b900,stroke-width:2px,color:#fff;
    classDef web fill:#181a1d,stroke:#35b779,stroke-width:2px,color:#fff;
    classDef api fill:#202327,stroke:#e6a23c,stroke-width:2px,color:#fff;
    classDef django fill:#092E20,stroke:#fff,stroke-width:2px,color:#fff;
    classDef db fill:#181a1d,stroke:#fff,stroke-width:2px,color:#fff;
    classDef queue fill:#181a1d,stroke:#e35d6a,stroke-width:2px,color:#fff;
    classDef worker fill:#181a1d,stroke:#76b900,stroke-width:2px,color:#fff;
    classDef exec fill:#202327,stroke:#76b900,stroke-width:2px,color:#fff;
    classDef scanner fill:#181a1d,stroke:#35b779,stroke-width:2px,color:#fff;
    classDef tools fill:#181a1d,stroke:#9ba1a9,stroke-width:2px,color:#fff;
    classDef check fill:#202327,stroke:#35b779,stroke-width:2px,color:#fff;
    classDef ai fill:#181a1d,stroke:#76b900,stroke-width:2px,color:#fff;
    classDef mon fill:#202327,stroke:#e6a23c,stroke-width:2px,color:#fff;
    classDef webhook fill:#202327,stroke:#e35d6a,stroke-width:2px,color:#fff;
    classDef mcp fill:#202327,stroke:#8fcc00,stroke-width:2px,color:#fff;

    linkStyle default stroke:#2b2e33,stroke-width:1px;
```

### Architecture Summary

1. **User / AI Agent** interacts with the Django web app via HTTP, or connects directly to the MCP/REST API with a bearer token.
2. **Django Views** handle scan initiation, validation, history, results display, downloads, and AI report generation.
3. **Background Worker** polls for pending scans (one at a time, enforced by file lock) and executes `scanx.sh` as a subprocess with no `shell=True`.
4. **External Recon Tools** (subfinder, assetfinder, chaos, crt, dnsx, httpx) produce subdomain and HTTP probe results stored under `SCANX_DATA_DIR/<scan_id>/`.
5. **Post-scan pipeline** runs passive security checks (CVE, email, TLS, takeover, Wayback) and optionally active checks (ports, JS secrets, nuclei) — all requiring explicit authorization for active testing.
6. **AI Report Thread** generates attack-vector reports using the same MCP tools available to external agents.
7. **Scheduled Monitors** re-scan domains daily/weekly and send webhook alerts when risk thresholds are met.

---

## 🚀 Quick Start (Linux / WSL)

```bash
# 1. Clone the repository
git clone <repo-url> scanX && cd scanX

# 2. Run the installer (creates venv, installs deps, installs Go tools, migrates DB)
./scripts/install.sh

# 3. Configure environment
cp .env.example .env
# Edit .env: set CHAOS_API_KEY, AI provider key, ALLOWED_HOSTS, etc.

# 4. Start the web server + background worker
./scripts/start.sh

# 5. Open the UI
# http://localhost:8000
```

### Recon Tools (installed by `install.sh` when Go is present)

| Tool | Purpose | Install |
|------|---------|---------|
| subfinder | Subdomain enumeration | `go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| assetfinder | Subdomain enumeration | `go install github.com/tomnomnom/assetfinder@latest` |
| chaos | Chaos dataset client | `go install github.com/projectdiscovery/chaos-client/cmd/chaos@latest` |
| crt | Certificate transparency logs | `go install github.com/cemulus/crt@latest` |
| dnsx | DNS resolution | `go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest` |
| httpx | HTTP probing | `go install github.com/projectdiscovery/httpx/cmd/httpx@latest` |
| figlet | ASCII banner (optional) | `sudo apt install figlet` |

Verify with: `python manage.py check_tools --install-hints`

---

## ⚙️ Configuration (`.env`)

Create `.env` from `.env.example`. Never commit `.env`.

```bash
# Django
DEBUG=False
SECRET_KEY=                          # empty = auto-generated into .secret_key
ALLOWED_HOSTS=localhost,127.0.0.1
CSRF_TRUSTED_ORIGINS=

# Scanner
SCANX_DATA_DIR=./scan_data
CHAOS_API_KEY=                       # from https://chaos.projectdiscovery.io/
TOOLS_PATH=/usr/local/go/bin:$HOME/go/bin
SCAN_TIMEOUT=3600
SCAN_QUEUE_LIMIT=5

# Database
DATABASE_URL=sqlite:///db.sqlite3

# Built-in AI (set ONE provider key)
AI_PROVIDER=nvidia                   # anthropic | openai | nvidia
NVIDIA_API_KEY=nvapi-...
AI_MODEL_NVIDIA=nvidia/nemotron-3-ultra-550b-a55b
# ANTHROPIC_API_KEY= / AI_MODEL_ANTHROPIC=claude-opus-5-5
# OPENAI_API_KEY= / AI_MODEL_OPENAI=gpt-5

# AI limits
AI_DAILY_LIMIT=30
AI_SCAN_COOLDOWN_MINUTES=10
AI_MAX_TURNS=25
AI_JOB_TIMEOUT=600
```

`.env` is read at startup — restart after changing it.

---

## 🔒 Security Notes

- Domain input validated per RFC 1035; shell metacharacters and path traversal rejected.
- Scanner invoked with argument list — **never `shell=True`**.
- Each scan isolated in its own directory; downloads limited to a fixed allow-list.
- MCP/REST tokens stored **hashed (SHA-256)**, scoped to one organization, revocable.
- Secrets live only in `.env`; AI key is **never sent to the browser**.
- AI report Markdown sanitized via nh3 allow-list (no scripts, inline styles, or event handlers).
- Webhooks validated: HTTPS only, public hosts (SSRF protection).
- Nuclei excludes intrusive/dos/fuzz/brute-force tags; interactsh disabled; rate-limited.
- The web UI has no login (public demo) — put behind authentication for private data.

---

## 🧪 Development

```bash
# Run tests
python manage.py test scanner

# Check external tools
python manage.py check_tools --install-hints

# Run worker once
python manage.py worker --once

# Prune old scans
python manage.py prune_scans --keep-last=5 --older-than=30d --force
```

### Project Layout

```
scanX/
├── scanner/                 # Main Django app
│   ├── scanx.sh            # Original Bash recon scanner (source of truth)
│   ├── models.py           # Scan, Program, Monitor, Finding, Report, etc.
│   ├── views.py            # HTTP views, REST API, MCP endpoint
│   ├── services.py         # ScanExecutor, log streaming, stats aggregation
│   ├── mcp_http.py         # MCP Streamable HTTP endpoint + tool registry
│   ├── ai_agent.py         # Built-in AI analyst (tool-use loop)
│   ├── risk.py             # Risk level calculation from findings
│   ├── scope.py            # Per-organization include/exclude scope rules
│   ├── monitoring.py       # Scheduled re-scans + webhook alerts
│   ├── screenshots.py      # Playwright headless Chromium screenshots
│   ├── vulns.py            # nuclei vulnerability checks
│   ├── pdf.py              # PDF export via Playwright
│   ├── attack_graph.py     # MITRE ATT&CK graph from report findings
│   ├── checks/             # Security checks: passive, active, cve, retest
│   ├── management/         # worker, check_tools, prune_scans commands
│   ├── templatetags/       # Sanitized Markdown filter
│   └── tests/              # 13 test modules
├── docs/                    # /docs documentation portal + proposal
├── core/                    # Shared utilities (validators, middleware)
├── scanx/                   # Django project settings
├── templates/               # Django HTML templates
├── static/                  # CSS, JS, images
├── scripts/                 # install.sh, start.sh
├── scan_data/               # Scan outputs (gitignored)
├── .env                     # Runtime secrets (gitignored)
├── .env.example             # Environment template
├── manage.py, requirements.txt, README.md
```

---

## 🚀 Production (VPS)

1. Set `DEBUG=False`, configure `ALLOWED_HOSTS` and `CSRF_TRUSTED_ORIGINS`.
2. Web: `gunicorn scanx.wsgi:application --bind 127.0.0.1:8000 --workers 3` behind nginx with HTTPS.
3. Worker: run `python manage.py worker` as a systemd service (`Restart=always`). **Exactly one worker.**
4. Optional: PostgreSQL via `DATABASE_URL`, persistent `SCANX_DATA_DIR`.

See the README for full systemd service examples.

---


MIT License — see [LICENSE](LICENSE) for details.

---

## 🤝 Contributing

1. Fork the repo.
2. Create a feature branch (`git checkout -b feature/amazing-feature`).
3. Run tests (`python manage.py test scanner`).
4. Commit changes (`git commit -m 'Add amazing feature'`).
5. Push to branch (`git push origin feature/amazing-feature`).
6. Open a Pull Request.

---

## 📞 Support

- **Issues**: [GitHub Issues](https://github.com/your-org/scanX/issues)
- **Discussions**: [GitHub Discussions](https://github.com/your-org/scanX/discussions)
- **MCP Guide**: Visit `/mcp/` in your running instance

---

**scanX** — Know your attack surface the way attackers do: scanned, ranked, and explained by AI.