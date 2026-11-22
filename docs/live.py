"""
Live data blocks for /docs. Every number here is read from the running app
(database, installed tools, configuration, git history) — nothing is typed in.

A block is a function returning
    {"kpis": [(label, value, hint)], "tables": [{"caption", "headers", "rows"}], "note": str}
registered with @block("name"). A section shows a block by its name (DocSection.live_block),
so adding a block here makes it selectable in the admin editor — no other change needed.
Results are cached briefly so the page stays fast under load.
"""
from __future__ import annotations

import importlib.util
import os
import platform
import shutil
import subprocess
from datetime import timedelta
from pathlib import Path

import django
from django.conf import settings
from django.core.cache import cache
from django.db import connection
from django.db.models import Avg, Count, F, Sum
from django.urls import reverse
from django.utils import timezone

BLOCKS: dict[str, dict] = {}
CACHE_SECONDS = 60


def block(name: str, label: str, ttl: int = CACHE_SECONDS):
    def register(fn):
        BLOCKS[name] = {"fn": fn, "label": label, "ttl": ttl}
        return fn
    return register


def get(name: str) -> dict | None:
    spec = BLOCKS.get(name)
    if not spec:
        return None
    key = f"docs:live:{name}"
    data = cache.get(key)
    if data is None:
        try:
            data = spec["fn"]()
        except Exception as e:  # a broken block must never take /docs down
            data = {"kpis": [], "tables": [], "note": f"Live data unavailable ({type(e).__name__})."}
        _chips(data)
        cache.set(key, data, spec["ttl"])
    return data


CHIP_CLASSES = {"Live": "live", "Needs": "setup", "Upcoming": "upcoming", "Planned": "planned"}


def _chips(data: dict):
    """Cells in a 'Status' column become {'text', 'chip'} so the page can colour them."""
    for t in data.get("tables", []):
        if "Status" not in t["headers"]:
            continue
        col = t["headers"].index("Status")
        for row in t["rows"]:
            text = str(row[col])
            row[col] = {"text": text, "chip": CHIP_CLASSES.get(text.split(" ")[0], "planned")}


def _cell(c) -> str:
    return str(c["text"] if isinstance(c, dict) else c).replace("|", "\\|")


def choices() -> list[tuple[str, str]]:
    return [("", "— none —")] + [(k, v["label"]) for k, v in BLOCKS.items()]


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _which(name: str) -> str | None:
    extra = [p for p in (settings.TOOLS_PATH or "").split(":") if p] + [str(Path.home() / "go" / "bin")]
    return shutil.which(name, path=os.pathsep.join([os.environ.get("PATH", "")] + extra))


def _fmt_duration(td) -> str:
    if not td:
        return "—"
    secs = int(td.total_seconds())
    if secs < 90:
        return f"{secs}s"
    if secs < 5400:
        return f"{secs // 60}m {secs % 60:02d}s"
    return f"{secs // 3600}h {secs % 3600 // 60:02d}m"


def _n(value) -> str:
    return f"{value or 0:,}"


def _runs(n) -> str:
    return f"{_n(n)} run{'' if n == 1 else 's'}"


def _avg_duration(qs):
    return qs.filter(started_at__isnull=False, completed_at__isnull=False).aggregate(
        d=Avg(F("completed_at") - F("started_at")))["d"]


def _ai():
    from scanner import ai_agent
    provider = ai_agent.active_provider()
    model = {"anthropic": settings.AI_MODEL_ANTHROPIC, "openai": settings.AI_MODEL_OPENAI,
             "nvidia": settings.AI_MODEL_NVIDIA}.get(provider or "", "")
    return provider, model


def _status(ok: bool, missing: str = "") -> str:
    return "Live" if ok else ("Needs setup" + (f" ({missing})" if missing else ""))


# ---------------------------------------------------------------------------
# blocks
# ---------------------------------------------------------------------------

@block("kpis", "Headline numbers")
def kpis():
    from scanner.models import DiscoveredSubdomain, Finding, McpToken, Program, Report, Scan
    from scanner.mcp_http import TOOLS
    # Use deduplicated global counts
    unique = DiscoveredSubdomain.get_unique_stats()
    sums = Scan.objects.filter(status=Scan.Status.COMPLETED).aggregate(n=Count("id"))
    return {"kpis": [
        ("Scans completed", _n(sums["n"]), "real reconnaissance runs"),
        ("Subdomains discovered", _n(unique["total_unique_subdomains"]), f"{_n(unique['unique_live_subdomains'])} live"),
        ("HTTPS Success", _n(unique["unique_http_success"]), "unique 2xx/3xx responses"),
        ("HTTP Failed", _n(unique["unique_http_failed"]), "unique non-2xx responses"),
        ("Security findings", _n(Finding.objects.count()),
         f"{_n(Finding.objects.filter(kev=True).count())} on CISA's exploited list"),
        ("AI reports", _n(Report.objects.filter(status="completed").count()), "built-in AI + MCP/REST agents"),
        ("MCP tools", _n(len(TOOLS)), f"{_n(McpToken.objects.filter(revoked_at__isnull=True).count())} active connections"),
        ("Organizations", _n(Program.objects.count()), "with their own scope rules"),
    ], "tables": [], "note": ""}


@block("traction", "Traction (usage)")
def traction():
    from scanner.models import Finding, Monitor, Report, Scan, VulnScan
    now = timezone.now()
    rows = []
    for label, days in (("Last 7 days", 7), ("Last 30 days", 30), ("All time", None)):
        since = now - timedelta(days=days) if days else None
        f = (lambda qs, field="created_at": qs.filter(**{f"{field}__gte": since}) if since else qs)
        rows.append([label,
                     _n(f(Scan.objects.all()).count()),
                     _n(f(Scan.objects.filter(status="completed")).count()),
                     _n(f(Finding.objects.all()).count()),
                     _n(f(Report.objects.filter(status="completed")).count()),
                     _n(f(VulnScan.objects.filter(status="completed")).count())])
    data = kpis()
    data["tables"] = [{"caption": "Usage over time (counted live from the database)",
                       "headers": ["Period", "Scans started", "Scans completed", "Findings", "AI reports", "Vuln scans"],
                       "rows": rows}]
    data["note"] = f"{_n(Monitor.objects.filter(enabled=True).count())} domains are under scheduled monitoring."
    return data


@block("features", "Feature matrix (live status)")
def features():
    from scanner.models import CheckRun, Finding, McpToken, Monitor, Program, Report, ReportQuestion, Scan, VulnScan
    from scanner.mcp_http import TOOLS
    recon = ["subfinder", "assetfinder", "chaos", "crt", "dnsx", "httpx"]
    missing = [t for t in recon if not _which(t)]
    has_pw = importlib.util.find_spec("playwright") is not None
    provider, model = _ai()
    findings = Finding.objects.count()
    triaged = Finding.objects.exclude(status="open").count()
    done = lambda kind: CheckRun.objects.filter(kind=kind, status="completed").count()  # noqa: E731
    rows = [
        ["Subdomain discovery + HTTP probing", _status(not missing, ", ".join(missing)),
         f"{_n(Scan.objects.filter(status='completed').count())} scans completed"],
        ["Organizations + scope rules", "Live",
         f"{_n(Program.objects.count())} organizations, "
         f"{_n(Program.objects.exclude(scope_include='', scope_exclude='').count())} with scope rules"],
        ["Passive checks: CVE/KEV/EPSS, SPF/DMARC, TLS, takeover, Wayback", "Live", _runs(done("passive"))],
        ["Open-port check (naabu)", _status(bool(_which("naabu")), "naabu"), _runs(done("ports"))],
        ["JavaScript secrets + endpoints (katana)", _status(bool(_which("katana")), "katana"), _runs(done("js"))],
        ["Vulnerability scanning (nuclei)", _status(bool(_which("nuclei")), "nuclei"),
         _runs(VulnScan.objects.filter(status="completed").count())],
        ["Screenshots + PDF export (Chromium)", _status(has_pw, "playwright"),
         f"{_n(Scan.objects.filter(screenshot_status='completed').count())} scans with screenshots"],
        ["Findings triage, one-click retest, CSV/JSON/SARIF export", "Live",
         f"{_n(findings)} findings, {round(100 * triaged / findings) if findings else 0}% triaged"],
        ["Scheduled monitoring + webhook alerts", "Live", f"{_n(Monitor.objects.filter(enabled=True).count())} active monitors"],
        ["MCP server (Streamable HTTP) for any AI agent", "Live",
         f"{len(TOOLS)} tools, {_n(McpToken.objects.filter(revoked_at__isnull=True).count())} active connections"],
        ["REST API + OpenAPI 3.1", "Live", "same tools and token as MCP"],
        ["Built-in AI reports + attack graph", _status(bool(provider), "no AI key"),
         f"{model or '—'} · {_n(Report.objects.filter(source='builtin_ai', status='completed').count())} reports"],
        ["Ask-the-report + AI chat", _status(bool(provider), "no AI key"),
         f"{_n(ReportQuestion.objects.filter(status='answered').count())} questions answered"],
        ["Live docs (this page)", "Live", "content, schedule and team editable by admins"],
    ]
    return {"kpis": [], "tables": [{"caption": "Current features — status checked against this server right now",
                                    "headers": ["Feature", "Status", "Evidence"], "rows": rows}], "note": ""}


@block("stack", "Technology stack (live versions)", ttl=600)
def stack():
    provider, model = _ai()
    tools = ["subfinder", "assetfinder", "chaos", "crt", "dnsx", "httpx", "naabu", "katana", "nuclei"]
    rows = [
        ["Backend", f"Python {platform.python_version()}, Django {django.get_version()}"],
        ["Database", f"{connection.vendor} (Django ORM; PostgreSQL via DATABASE_URL)"],
        ["Frontend", "Server-rendered Django templates, vanilla JS, custom CSS (dark/light), Mermaid diagrams"],
        ["Workers", "Separate worker process: scans, checks, vuln scans, screenshots, monitoring; AI jobs on their own thread"],
        ["AI", f"{provider or 'not configured'}{' · ' + model if model else ''} (Anthropic, OpenAI or NVIDIA NIM)"],
        ["Agent protocol", "Model Context Protocol (Streamable HTTP, JSON-RPC 2.0) + REST/OpenAPI"],
        ["Recon tools", ", ".join(f"{t} {'✓' if _which(t) else '✗'}" for t in tools)],
        ["Serving", "gunicorn + nginx (reverse proxy), WhiteNoise for static files"],
    ]
    return {"kpis": [], "tables": [{"caption": "Detected on this server", "headers": ["Layer", "Technology"],
                                    "rows": rows}], "note": ""}


@block("api", "API reference (exposed + used)", ttl=600)
def api():
    from scanner.mcp_http import SUPPORTED_PROTOCOL_VERSIONS, TOOLS
    exposed = [
        ["POST", reverse("scanner:mcp_endpoint"), "Bearer token", "MCP JSON-RPC: initialize, tools/list, tools/call, prompts"],
        ["GET", reverse("scanner:api_tools"), "Bearer token", "List REST tools"],
        ["POST", reverse("scanner:api_tool_call", args=["<tool>"]), "Bearer token", "Call a tool with JSON arguments"],
        ["GET", reverse("scanner:api_openapi"), "none", "OpenAPI 3.1 description of the REST API"],
        ["GET", "/scan/<id>/findings.{csv,json,sarif}", "none (public app)", "Findings export (SARIF 2.1.0 for code-scanning tools)"],
        ["GET", "/docs/export.md", "follows /docs visibility", "This document as Markdown"],
    ]
    tools = [[name, t.get("title", ""), "read-only" if t.get("annotations", {}).get("readOnlyHint") else "writes"]
             for name, t in TOOLS.items()]
    used = [
        ["NVD CVE API 2.0", "CVE lookup by product version (CPE)"],
        ["CISA KEV catalog", "Known exploited vulnerabilities"],
        ["FIRST EPSS API", "Probability of exploitation in 30 days"],
        ["Wayback Machine CDX", "Archived sensitive URLs"],
        ["Certificate transparency, Chaos, passive DNS sources", "Subdomain discovery (via subfinder/crt/chaos)"],
        ["Anthropic / OpenAI / NVIDIA NIM", "Built-in AI reports and chat (whichever key is configured)"],
    ]
    return {"kpis": [], "note": f"MCP protocol versions supported: {', '.join(SUPPORTED_PROTOCOL_VERSIONS)}. "
                                "Tokens are created on the MCP page, stored hashed, scoped to one organization and revocable.",
            "tables": [
                {"caption": "Endpoints exposed", "headers": ["Method", "Path", "Auth", "Purpose"], "rows": exposed},
                {"caption": f"MCP / REST tools ({len(tools)})", "headers": ["Tool", "What it does", "Access"], "rows": tools},
                {"caption": "External APIs used", "headers": ["API", "Used for"], "rows": used},
            ]}


@block("data", "Data layer (live record counts)")
def data():
    from scanner.models import CheckRun, Finding, Monitor, Program, Report, Scan, VulnScan
    rows = [
        ["Scans", _n(Scan.objects.count()), "status, counts, HTTP probe results (JSON); raw tool output on disk"],
        ["Findings", _n(Finding.objects.count()), "stable fingerprint per issue → re-checks update, never duplicate"],
        ["Check runs", _n(CheckRun.objects.count()), "audit trail: who requested active checks (IP) and when"],
        ["Vulnerability scans", _n(VulnScan.objects.count()), "nuclei results"],
        ["AI reports", _n(Report.objects.count()), "Markdown + structured findings + risk level"],
        ["Organizations", _n(Program.objects.count()), "scope include/exclude rules"],
        ["Monitors", _n(Monitor.objects.count()), "schedule + webhook"],
    ]
    return {"kpis": [], "tables": [{"caption": "Stored records", "headers": ["Entity", "Records", "Notes"],
                                    "rows": rows}], "note": ""}


@block("ai", "AI layer (live)")
def ai():
    from scanner.models import ChatMessage, Report, ReportQuestion
    provider, model = _ai()
    by_source = dict(Report.objects.filter(status="completed").values_list("source").annotate(c=Count("id")))
    risk = dict(Report.objects.exclude(risk_level="").values_list("risk_level").annotate(c=Count("id")))
    return {"kpis": [
        ("Model in use", model or "not configured", provider or "set an API key to enable"),
        ("Built-in AI reports", _n(by_source.get("builtin_ai")), f"limit {settings.AI_DAILY_LIMIT}/day"),
        ("Agent reports (MCP/REST)", _n((by_source.get("mcp") or 0) + (by_source.get("api") or 0)), "user's own AI"),
        ("Questions answered", _n(ReportQuestion.objects.filter(status="answered").count()), "grounded in scan data"),
        ("Chat replies", _n(ChatMessage.objects.filter(role="assistant", status="done").count()), ""),
    ], "tables": [{"caption": "Report risk levels", "headers": ["Risk", "Reports"],
                   "rows": [[k.title(), _n(v)] for k, v in sorted(risk.items())]}] if risk else [], "note": ""}


@block("performance", "Performance (measured)")
def performance():
    from scanner.models import CheckRun, Scan, VulnScan
    rows = [
        ["Recon scan (end to end)", _fmt_duration(_avg_duration(Scan.objects.filter(status="completed"))),
         _n(Scan.objects.filter(status="completed").count())],
        ["Vulnerability scan (nuclei)", _fmt_duration(_avg_duration(VulnScan.objects.filter(status="completed"))),
         _n(VulnScan.objects.filter(status="completed").count())],
    ]
    for kind, label in (("passive", "Passive security checks"), ("ports", "Port check"), ("js", "JavaScript check")):
        qs = CheckRun.objects.filter(kind=kind, status="completed")
        rows.append([label, _fmt_duration(_avg_duration(qs)), _n(qs.count())])
    queued = Scan.objects.filter(status__in=["pending", "running"]).count()
    return {"kpis": [], "note": f"Right now: {queued} scan(s) queued or running "
                                f"(queue limit {settings.SCAN_QUEUE_LIMIT}).",
            "tables": [{"caption": "Average duration on this server", "headers": ["Job", "Average", "Runs"],
                        "rows": rows}]}


@block("security", "Security posture (live)")
def security():
    from scanner.models import Finding, McpToken
    by_owasp = (Finding.objects.exclude(owasp="").values_list("owasp").annotate(c=Count("id")).order_by("-c")[:10])
    sev = dict(Finding.objects.filter(status="open").values_list("severity").annotate(c=Count("id")))
    return {"kpis": [
        ("Active MCP tokens", _n(McpToken.objects.filter(revoked_at__isnull=True).count()), "hashed, revocable"),
        ("Open critical/high", _n((sev.get("critical") or 0) + (sev.get("high") or 0)), "across all scanned assets"),
    ], "tables": [{"caption": "Findings by OWASP Top 10 (2021) category", "headers": ["Category", "Findings"],
                   "rows": [[o, _n(c)] for o, c in by_owasp]}] if by_owasp else [], "note": ""}


@block("analytics", "Analytics / KPIs")
def analytics():
    from scanner.models import Finding, Scan
    total = Scan.objects.exclude(status__in=["pending", "running"]).count()
    ok = Scan.objects.filter(status="completed").count()
    f_total = Finding.objects.count()
    fixed = Finding.objects.filter(status="fixed").count()
    triaged = Finding.objects.exclude(status="open").count()
    return {"kpis": [
        ("Scan success rate", f"{round(100 * ok / total) if total else 0}%", f"{_n(ok)} of {_n(total)} finished scans"),
        ("Findings triaged", f"{round(100 * triaged / f_total) if f_total else 0}%", f"{_n(triaged)} of {_n(f_total)}"),
        ("Verified fixed", _n(fixed), "closed by a re-check or retest"),
        ("KEV findings", _n(Finding.objects.filter(kev=True).count()), "actively exploited CVEs"),
    ], "tables": [], "note": ""}


@block("activity", "Recent activity (events)")
def activity():
    from scanner.models import CheckRun, Report, Scan, VulnScan
    events = []
    for s in Scan.objects.filter(completed_at__isnull=False).order_by("-completed_at")[:8]:
        text = (f"Scan completed — {_n(s.total_subdomains)} subdomains, {_n(s.live_subdomains)} live"
                if s.status == "completed" else f"Scan {s.get_status_display().lower()}")
        events.append((s.completed_at, text))
    for r in Report.objects.filter(status="completed", completed_at__isnull=False).order_by("-completed_at")[:6]:
        events.append((r.completed_at, f"AI report generated ({r.get_source_display()}"
                                       + (f", risk {r.risk_level}" if r.risk_level else "") + ")"))
    for c in CheckRun.objects.filter(status="completed").order_by("-completed_at")[:6]:
        events.append((c.completed_at, f"{c.get_kind_display()} security check finished"))
    for v in VulnScan.objects.filter(status="completed").order_by("-completed_at")[:4]:
        events.append((v.completed_at, f"Vulnerability scan finished — {len(v.findings or [])} results"))
    events.sort(key=lambda e: e[0], reverse=True)
    now = timezone.now()
    rows = [[_ago(now - at), text] for at, text in events[:12]]
    return {"kpis": [], "tables": [{"caption": "Latest events (target names hidden on purpose)",
                                    "headers": ["When", "Event"], "rows": rows}],
            "note": "" if rows else "No activity yet."}


def _ago(td) -> str:
    s = int(td.total_seconds())
    if s < 60:
        return "just now"
    if s < 3600:
        return f"{s // 60} min ago"
    if s < 86400:
        return f"{s // 3600} h ago"
    return f"{s // 86400} days ago"


@block("changelog", "Changelog (git history)", ttl=600)
def changelog():
    try:
        out = subprocess.run(["git", "log", "-n", "20", "--date=short", "--format=%h\x1f%ad\x1f%s"],
                             cwd=settings.BASE_DIR, capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        out = ""
    rows = [line.split("\x1f") for line in out.splitlines() if line.count("\x1f") == 2]
    return {"kpis": [], "tables": [{"caption": "Latest commits on the deployed version",
                                    "headers": ["Commit", "Date", "Change"], "rows": rows}] if rows else [],
            "note": "" if rows else "Git history isn't available on this server."}


@block("team", "Team members grid")
def team():
    return {"kpis": [], "tables": [], "note": "", "team": True}


def as_markdown(data: dict) -> str:
    """A block as Markdown (for the Markdown export)."""
    out = []
    for label, value, hint in data.get("kpis", []):
        out.append(f"- **{label}:** {value}" + (f" — {hint}" if hint else ""))
    for t in data.get("tables", []):
        out.append(f"\n*{t['caption']}*\n")
        out.append("| " + " | ".join(t["headers"]) + " |")
        out.append("|" + "---|" * len(t["headers"]))
        for row in t["rows"]:
            out.append("| " + " | ".join(_cell(c) for c in row) + " |")
    if data.get("note"):
        out.append(f"\n_{data['note']}_")
    return "\n".join(out)
