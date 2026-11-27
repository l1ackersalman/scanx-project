# scanX

**Authorized attack-surface reconnaissance with AI analysis.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white)](https://python.org)
[![Django](https://img.shields.io/badge/Django-5.x-092E20?logo=django&logoColor=white)](https://djangoproject.com)
[![MCP](https://img.shields.io/badge/MCP-Compatible-purple)](https://modelcontextprotocol.io)

---

## 🎯 Project Overview

**scanX** is an advanced reconnaissance tool designed to help security researchers and bug bounty hunters to automate repetitive tasks and reduce the manual workload involved in black-box penetration testing and web application security testing. It runs a proven Bash recon pipeline (`scanner/scanx.sh`: subfinder, assetfinder, chaos, crt, dnsx, httpx) through a background worker process, then lets an AI turn the results into an attack-vector report — using scanX's built-in AI (NVIDIA Nemotron, Anthropic Claude, or OpenAI) or your own AI agent over **MCP** (Model Context Protocol) or a **REST API**.

The tool can also integrate with an AI-based model to generate hypotheses about potential attack vectors, helping researchers reduce the time and effort required for attack vector mapping.

The application is designed for portability, security, and incremental development, with scan data kept separate from source code and all secrets managed through environment variables.

> ⚠️ **Only scan domains you own or have written permission to test.**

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
| **Bring your own agent** | Connect OpenCode, Claude Desktop, Cursor, VS Code Copilot, or any MCP client via `/api/mcp`. |
| **REST API** | Same tools available over plain HTTPS + JSON with OpenAPI 3.1 spec at `/api/v1/openapi.json`. |
| **Organizations & scope** | Group scans by authorized organization with include/exclude scope rules. |
| **Findings triage** | CVE/KEV/EPSS, SPF/DMARC, TLS, subdomain takeover, Wayback URLs, open ports, JS secrets — triageable with status and notes. |
| **Vulnerability scanning** | Optional nuclei checks (active testing, requires explicit authorization). |
| **Screenshots & PDF** | Headless Chromium screenshots of live hosts and PDF export of reports. |
| **Scheduled monitoring** | Daily/weekly re-scans with webhook alerts (Slack/Discord/generic). |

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

    %% MCP Integration
    MCP["MCP Server (/api/mcp)"]:::mcp
    AGENT["External AI Agent"]:::agent
    AGENT -->|Bearer Token| MCP
    MCP --> AI
    MCP --> HYP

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
    classDef mcp fill:#181a1d,stroke:#8fcc00,stroke-width:2px,color:#fff;
    classDef agent fill:#181a1d,stroke:#e6a23c,stroke-width:2px,color:#fff;

    linkStyle default stroke:#2b2e33,stroke-width:1px;
```

---

## 🚀 Quick Start

```bash
git clone <repo-url> scanX && cd scanX
./scripts/install.sh
cp .env.example .env
# Edit .env with your settings
./scripts/start.sh
# Open http://localhost:8000
```

---

## 🔒 Security

Only scan domains you own or have written permission to test. Scanner is invoked with argument lists — never `shell=True`. Secrets live only in `.env`.

---

