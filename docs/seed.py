"""
Starting content for /docs. Admins edit all of it in /docs/admin/; this only
fills an empty database. Numbers are never written here — they come from the
live blocks (docs/live.py), so the page can't drift from reality.
"""
from __future__ import annotations

from datetime import datetime, time
from zoneinfo import ZoneInfo

ARCH = """```mermaid
flowchart LR
  U[Browser] -->|HTTPS| N[nginx]
  A[AI agent: Claude, Cursor, any MCP client] -->|MCP or REST + token| N
  N --> G[Django app on gunicorn]
  G --> DB[(SQLite or PostgreSQL)]
  G -. job queue .-> W[Worker process]
  W --> S[Recon script: subfinder, assetfinder, chaos, crt, dnsx, httpx]
  W --> C[Checks: nuclei, naabu, katana, Chromium]
  W --> P[Public data: NVD, CISA KEV, EPSS, Wayback]
  W --> L[LLM: Anthropic, OpenAI or NVIDIA NIM]
  W --> DB
  W --> FS[(Scan output files)]
```"""

FLOW = """```mermaid
flowchart LR
  I[Input: domain, authorization, scope] --> R[Recon: subdomains, DNS, HTTP probe]
  R --> X[Processing: technologies, passive checks, CVE KEV EPSS, nuclei]
  X --> AI[AI: built-in model or your own agent over MCP]
  AI --> O[Output: findings, risk score, report, attack graph, PDF and SARIF]
  O --> F[Feedback: triage, retest, monitoring diff, alerts]
  F -->|re-check| X
```"""

SECTIONS = [
    # slug, title, group, live block, body
    ("problem", "Problem", "pitch", "", """
Security teams, bug-bounty hunters and small companies don't know **what they actually expose to the internet**.
Subdomains appear and disappear, old servers keep running, certificates expire, a forgotten staging host runs a
version with a public exploit.

Finding this today means chaining a dozen command-line tools by hand, reading thousands of lines of raw output,
and then deciding — without context — which of 2,000 hosts matter. Most teams either don't do it, or do it once and
never again. Attackers do it continuously.
"""),
    ("solution", "Solution", "pitch", "", """
**scanX turns a domain name into a prioritized, explained attack-surface report.**

1. Enter a domain you're authorized to test → scanX runs proven recon tools (subfinder, assetfinder, chaos, crt,
   dnsx, httpx) in the background.
2. Every scan is checked automatically: known CVEs with **CISA KEV** and **EPSS** exploit likelihood, email spoofing
   (SPF/DMARC), TLS problems, subdomain takeover, sensitive archived URLs.
3. AI explains the result: a risk score, the most likely attack paths and what to fix first — with our built-in
   model **or your own AI agent through MCP**.
4. Findings are triaged, retested with one click, monitored on a schedule and exported to SARIF/CSV/JSON/PDF.
"""),
    ("why-now", "Why now", "pitch", "", """
- **AI agents need tools.** The Model Context Protocol (MCP) became the standard way to give agents like Claude
  access to real systems. scanX is an MCP server out of the box — any agent can query real scan data instead of
  hallucinating.
- **Exploit data is public and free.** CISA's Known Exploited Vulnerabilities list and FIRST's EPSS scores make it
  possible to rank issues by real-world risk, not just CVSS.
- **Attack surfaces keep growing**: cloud services, SaaS subdomains and CI previews create hosts nobody tracks.
"""),
    ("demo", "Product demo", "pitch", "", """
Try it live on this server — no sign-up:

1. **[Overview](/overview/)** → enter a domain you own, tick *I'm authorized*, start the scan.
2. Open the scan → watch live logs, then **Findings**, **Vulnerability scan**, **Screenshots**.
3. **[Reports](/reports/)** → *Generate AI report* → risk score, attack paths, *Ask the report*.
4. **[MCP](/mcp/)** → *Connect* → paste the URL + token into Claude Desktop / Cursor / Claude Code and ask
   "what is my riskiest host?".
"""),
    ("market", "Market opportunity", "pitch", "", """
scanX sits in **External Attack Surface Management (EASM)** and **vulnerability management** — categories that
enterprise vendors sell as expensive annual contracts.

Who needs it but is under-served today:

- **Small and mid-sized companies** without a security team.
- **Bug-bounty hunters and pentesters**, who run the same recon tools by hand for every engagement.
- **MSSPs and agencies** that watch many client domains.
- **Teams adopting AI agents**, who need trustworthy security data their agents can call.
"""),
    ("business-model", "Business model", "pitch", "", """
Planned model (open-core):

| Tier | For | What's included |
|---|---|---|
| **Free / self-hosted** | individuals, students | everything on this page, your own AI key |
| **Pro (hosted)** | freelancers, small teams | hosted scans, built-in AI quota, monitoring + alerts |
| **Team / MSSP** | agencies, companies | many organizations, scheduled monitoring at scale, SSO, priority support |
"""),
    ("traction", "Traction", "pitch", "traction", """
Every number below is counted live from this server's database.
"""),
    ("competition", "Competition", "pitch", "", """
| | Raw CLI tools | Enterprise EASM suites | **scanX** |
|---|---|---|---|
| Setup | many tools, manual glue | sales call, contract | one install script, web UI |
| Prioritization | none | yes | CVSS + **CISA KEV + EPSS** + AI risk score |
| AI agent access (MCP) | no | rarely | **built in** (see API documentation) |
| Explains findings | no | partly | AI report, attack graph, *ask the report* |
| Price | free | expensive | free self-hosted |
"""),
    ("advantage", "Unique advantage", "pitch", "", """
- **Agent-native.** scanX is both a web app and an MCP server: the same data works for a human in the browser and
  for an AI agent in Claude, Cursor or any MCP client.
- **Real-world risk ranking.** Findings combine CVSS, CISA KEV and EPSS, mapped to OWASP Top 10 — so the first item
  on the list is the one attackers actually use.
- **Trustworthy by design.** Every AI answer is grounded in tool output; every number on this page is live.
- **Safe by default.** Active testing needs an explicit authorization tick and respects per-organization scope rules.
"""),
    ("go-to-market", "Go-to-market", "pitch", "", """
1. **Open source + community**: bug-bounty and security communities (GitHub, Discord, X, YouTube walkthroughs).
2. **MCP directories**: listed where agent users discover tools.
3. **Hosted Pro** for people who don't want to run servers.
4. **Agencies / MSSPs** through partnerships once multi-client monitoring is proven.
"""),
    ("team", "Team", "pitch", "team", ""),
    ("vision", "Vision", "pitch", "", """
**Every organization should know its attack surface as well as attackers do — continuously, and in plain language.**

scanX becomes the security data layer that both people and AI agents rely on: discover, prioritize, explain, fix,
verify — in a loop that runs by itself.
"""),
    ("overview", "Product overview", "product", "", """
**What it does:** discovers a domain's subdomains and live web services, finds security problems on them, ranks
them by real-world risk and explains them with AI.

**Target users:** security engineers, pentesters and bug-bounty hunters, small companies without a security team,
agencies watching client domains, and developers building AI security agents.

**Core use cases**

- Map an organization's external attack surface in minutes.
- Find what's exploitable first (KEV/EPSS ranked findings, nuclei checks).
- Watch domains on a schedule and get alerted when something new and risky appears.
- Give an AI agent real security data through MCP.
"""),
    ("features", "Feature matrix", "product", "features", """
Every row below is checked against this server when the page loads. Upcoming and planned work is in the
[Product roadmap](#roadmap).
"""),
    ("activity", "Live system activity", "product", "activity", ""),
    ("architecture", "Architecture", "tech", "", ARCH + """

The web app never runs a scan inside an HTTP request: it queues a job and the **worker process** runs the tools with
timeouts, process-group kills and one working directory per scan. AI jobs run on their own worker thread.
"""),
    ("data-flow", "Data flow", "tech", "", FLOW),
    ("stack", "Technology stack", "tech", "stack", ""),
    ("api", "API documentation", "tech", "api", """
**Auth model:** the web app is public (no login). Programmatic access (MCP and REST) uses a bearer token created on
the [MCP page](/mcp/) — shown once, stored as a SHA-256 hash, scoped to one organization, revocable any time.
"""),
    ("data-layer", "Data layer", "tech", "data", """
- **Sources:** output of the recon tools, HTTP probe results, public vulnerability data (NVD, CISA KEV, EPSS),
  archived URLs (Wayback), and AI reports.
- **Parsing:** every tool's output is parsed into structured rows; findings get a stable fingerprint, so re-running
  a check updates the same finding (and keeps its triage) instead of creating duplicates.
- **Storage:** relational database for structured data, files on disk for raw tool output and screenshots.
- **Privacy:** secrets found in JavaScript are stored **masked**; API keys live in environment variables, never in
  the database or logs; this page hides target names in the activity feed.
"""),
    ("ai-layer", "AI layer", "tech", "ai", """
- **Models:** Anthropic Claude, OpenAI or NVIDIA Nemotron (NIM) — the server uses whichever key is configured.
- **Grounding (tool-use / agentic RAG):** the model doesn't get a pasted blob; it calls the same MCP tools an
  external agent would (list hosts, technologies, findings, diff scans…) and cites what it found.
- **Personalization:** reports are per organization and scan; *Ask the report* answers follow-up questions about
  that specific report; change analysis compares a scan with the previous one.
- **Explainability:** every report shows its tool calls as live progress, a risk level with reasons, and an attack
  graph linking hosts → technologies → findings.
"""),
    ("roadmap", "Product roadmap", "tech", "", """
| Horizon | Goals |
|---|---|
| **Short term** | alert integrations, more passive checks, faster scans for very large domains |
| **Mid term** | authenticated web checks, team workspaces, scheduled AI summaries |
| **Long term** | hosted multi-tenant service, autonomous fix verification loop with AI agents |

| Feature | Status |
|---|---|
| Slack / Discord / Teams alert formats | Upcoming |
| Authenticated (logged-in) web checks | Planned |
| Team workspaces with SSO | Planned |
"""),
    ("performance", "Performance & scalability", "tech", "performance", """
- **Load model:** the web tier only reads the database; all heavy work runs in the worker, so pages stay fast
  during scans. A queue limit stops one visitor from blocking others.
- **Optimizations:** nuclei runs only HTTP templates with host-spray ordering (≈2× faster than defaults), CVE and
  KEV lookups are cached, screenshots and PDFs render in a bounded pool, and this page caches its live data for 60s.
- **Scaling path:** PostgreSQL via `DATABASE_URL`, more worker processes, object storage for scan output.
"""),
    ("security", "Security", "tech", "security", """
- **Authorization & scope:** every scan needs an explicit "I'm authorized" confirmation; active checks (ports,
  JavaScript crawl, nuclei) need it again and respect per-organization include/exclude scope rules.
- **Access:** the app is public by design (competition); agent access uses hashed, org-scoped, revocable tokens.
  The /docs admin panel uses Django accounts with roles: **Admin** (staff) and **Super Admin** (superuser).
- **Data protection:** no shell execution of user input (argument lists only), sanitized Markdown, masked secrets,
  CSRF protection, secrets only in environment variables.
"""),
    ("analytics", "Analytics", "tech", "analytics", ""),
    ("contributors", "Team & contributors", "company", "", """
The people behind scanX are listed in the **[Team](#team)** section. Every change ships through git — see the
changelog below.
"""),
    ("changelog", "Changelog", "company", "changelog", ""),
]


def default_window(now=None):
    """Spec default: June 10 00:00 → June 14 23:59 (next upcoming June, server time zone)."""
    from django.conf import settings
    from django.utils import timezone
    tz = ZoneInfo(settings.TIME_ZONE)
    now = now or timezone.now()
    year = now.astimezone(tz).year
    end = datetime(year, 6, 14, 23, 59, 59, tzinfo=tz)
    if now > end:
        year += 1
        end = datetime(year, 6, 14, 23, 59, 59, tzinfo=tz)
    return datetime.combine(datetime(year, 6, 10).date(), time(0, 0), tzinfo=tz), end


def apply(DocSection, DocsSettings):
    if not DocsSettings.objects.exists():
        start, end = default_window()
        DocsSettings.objects.create(
            enabled=True, start_at=start, end_at=end, product_name="scanX",
            tagline="Know your attack surface the way attackers do — scanned, ranked and explained by AI.")
    if DocSection.objects.exists():
        return
    for i, (slug, title, group, live, body) in enumerate(SECTIONS):
        body = body.strip()
        DocSection.objects.create(slug=slug, title=title, group=group, order=(i + 1) * 10, live_block=live,
                                  draft_body=body, published_body=body)
