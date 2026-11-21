"""
scanX Scanner Views

Dashboard, scan initiation, live logs, and scan history.
"""
import io
import json
import logging
import zipfile
from pathlib import Path
from urllib.parse import urlencode

from django.conf import settings
from django.contrib import messages
from django.core.exceptions import ValidationError
from django.core.paginator import Paginator
from django.http import (
    FileResponse,
    Http404,
    HttpResponse,
    HttpResponseBadRequest,
    JsonResponse,
)
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_http_methods
from django.views.decorators.csrf import csrf_exempt

from django.urls import reverse
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme

import uuid

from . import ai_agent, mcp_http, scope
from .attack_graph import build_graph
from .models import ChatThread, McpToken, Monitor, Program, Report, Scan, VulnScan
from .services import (
    _extract_tech_from_entry,
    get_log_lines,
    get_scan_files,
    get_assets_overview,
    get_technology_breakdown,
    get_technology_subdomains,
    get_program_statistics,
    get_programs_with_stats,
    mark_new_subdomains,
)
from core.validators import normalize_domain, validate_domain

logger = logging.getLogger(__name__)


def get_status_class(status):
    """Return CSS class for HTTP status code badge."""
    if not status or str(status).strip() == "" or str(status).strip().upper() in ("N/A", "NONE", "NULL"):
        return "http-status-unreachable"  # white
    s = str(status)
    if s.startswith("2"):
        return "http-status-success"   # green
    elif s.startswith("3"):
        return "http-status-redirect"  # yellow/amber
    elif s == "403":
        return "http-status-forbidden" # orange
    elif s == "404":
        return "http-status-not-found" # red
    elif s.startswith("5"):
        return "http-status-server-error"  # purple
    elif s.startswith("4"):
        return "http-status-client-error"  # red for other 4xx
    return "http-status-unknown"


def dashboard(request):
    """
    Main dashboard: scan form + recent scans.
    """
    if request.method == "POST":
        return start_scan(request)

    context = {
        "page_title": "Dashboard",
        **_dashboard_form_context(),
    }
    return render(request, "dashboard.html", context)


def _dashboard_form_context() -> dict:
    """Shared context for the overview page (initial load and form errors)."""
    programs = list(Program.objects.all().order_by("-created_at"))
    recent = list(Scan.objects.select_related("program").defer("httpx_results")[:6])
    # Latest AI risk per scan, one query
    risk = {}
    for scan_id, level, rid in (Report.objects.filter(scan__in=recent, status=Report.Status.COMPLETED)
                                .exclude(risk_level="").exclude(report_type=Report.ReportType.CHANGE_ANALYSIS)
                                .order_by("created_at")
                                .values_list("scan_id", "risk_level", "id")):
        risk[scan_id] = (level, rid)  # later reports overwrite earlier ones
    for s in recent:
        s.risk_level, s.risk_report_id = risk.get(s.id, ("", None))
    return {
        "programs": programs,
        "recent_scans": recent,
        # Pre-select the only organization so the user doesn't have to
        "program_id": str(programs[0].id) if len(programs) == 1 else "",
    }


@require_http_methods(["POST"])
def start_scan(request):
    """
    Handle scan initiation from dashboard form.
    Validates input, creates Scan record, launches background worker.
    """
    domain = normalize_domain(request.POST.get("domain", ""))
    program_id = request.POST.get("program", "").strip()

    # Validation
    domain_error = ""
    program_error = ""
    
    if not domain:
        domain_error = "Domain is required."
    else:
        try:
            validate_domain(domain)
        except ValidationError as e:
            domain_error = " ".join(e.messages)

    if not program_id:
        program_error = "Please add organization before scan."
    elif not program_id.isdigit() or not Program.objects.filter(id=int(program_id)).exists():
        # Non-numeric ids used to crash with a 500
        program_error = "Selected organization does not exist."
    elif domain and not domain_error:
        allowed, reason = scope.check(Program.objects.get(id=int(program_id)), domain)
        if not allowed:
            domain_error = reason + " Edit the organization's scope to allow it."

    # The app is public: cap the queue so one visitor can't block everyone
    queue_error = ""
    if not (domain_error or program_error):
        waiting = Scan.objects.filter(status=Scan.Status.PENDING).count()
        if waiting >= settings.SCAN_QUEUE_LIMIT:
            queue_error = (
                f"The scan queue is full ({waiting} scans waiting). "
                "Try again in a few minutes, when the current scans finish."
            )
            messages.error(request, queue_error)

    if domain_error or program_error or queue_error:
        context = {
            **_dashboard_form_context(),
            "domain": domain or request.POST.get("domain", "").strip(),
            "program_id": program_id,  # keep the user's selection
            "program_error": program_error,
            "domain_error": domain_error,
            "page_title": "Dashboard",
        }
        return render(request, "dashboard.html", context, status=429 if queue_error else 400)

    # Create scan record (authorization fields removed from UI)
    scan = Scan.objects.create(
        domain=domain.lower(),
        authorized=False,
        authorized_by="",
    )

    # Link scan to the selected program (now required)
    scan.program = Program.objects.get(id=program_id)
    scan.save(update_fields=["program"])

    # Leave it PENDING: the separate worker process (manage.py worker) claims
    # and runs it. Running it here too made both execute the same scan.
    messages.success(request, f"Scan queued for {domain} (ID: {scan.id})")

    return redirect("scanner:scan_detail", scan_id=scan.id)


def scan_detail(request, scan_id):
    """
    Scan detail page: live logs, status, download links.
    """
    scan = get_object_or_404(Scan, id=scan_id)

    # Prepare raw HTTP results
    httpx_results_raw = scan.httpx_results or []
    httpx_results_all = [
        {**r,
         "status_class": get_status_class(r.get("status", "")),
         "tech": _extract_tech_from_entry(r)
        }
        for r in httpx_results_raw
    ]

    # Mark which subdomains are new compared to previous scans
    httpx_results_all = mark_new_subdomains(scan, httpx_results_all)

    # --- Filtering ---
    status_filter = request.GET.get("status", "").strip()
    tech_filter = request.GET.get("tech", "").strip()
    ip_filter = request.GET.get("ip", "").strip()
    cname_filter = request.GET.get("cname", "").strip()

    # Collect unique filter options from ALL results (unfiltered)
    all_statuses = sorted({str(r.get("status", "")) for r in httpx_results_all if str(r.get("status", ""))})
    all_technologies = sorted({t for r in httpx_results_all for t in r.get("tech", [])})
    all_ips = sorted({str(r.get("ip", "")) for r in httpx_results_all if str(r.get("ip", ""))})
    all_cnames = sorted({str(c) for r in httpx_results_all for c in (r.get("cname") or []) if str(c)})

    # Apply filters
    filtered_results = httpx_results_all

    if status_filter:
        filtered_results = [
            r for r in filtered_results
            if str(r.get("status", "")).startswith(status_filter)
        ]

    if tech_filter:
        filtered_results = [
            r for r in filtered_results
            if any(tech_filter.lower() in t.lower() for t in r.get("tech", []))
        ]

    if ip_filter:
        filtered_results = [
            r for r in filtered_results
            if ip_filter.lower() in str(r.get("ip", "")).lower()
        ]

    if cname_filter:
        filtered_results = [
            r for r in filtered_results
            if any(cname_filter.lower() in str(c).lower() for c in (r.get("cname") or []))
        ]

    # Pagination on filtered results
    paginator = Paginator(filtered_results, 50)
    page_number = request.GET.get("page")
    httpx_page = paginator.get_page(page_number)

    active_filters = {
        k: v for k, v in (
            ("status", status_filter), ("tech", tech_filter),
            ("ip", ip_filter), ("cname", cname_filter),
        ) if v
    }

    # Show what the scanner printed when a scan did not succeed
    final_log = ""
    if scan.status in (Scan.Status.FAILED, Scan.Status.CANCELLED):
        lines, _, _ = get_log_lines(str(scan.id), 0)
        final_log = "\n".join(lines[-200:])

    context = {
        "scan": scan,
        "httpx_page": httpx_page,
        "httpx_results": httpx_page,
        "total_results": len(httpx_results_all),
        "new_count": sum(1 for r in httpx_results_all if r.get("is_new")),
        "is_filtered": bool(active_filters),
        "filter_query": urlencode(active_filters),
        "final_log": final_log,
        "downloads": get_scan_files(scan) if scan.is_terminal else [],
        **_scan_extras(scan),
        "ai": ai_agent.availability(scan) if scan.status == Scan.Status.COMPLETED else None,
        "ai_change": (ai_agent.availability(scan, Report.ReportType.CHANGE_ANALYSIS)
                      if scan.status == Scan.Status.COMPLETED and ai_agent.previous_scan(scan) else None),
        # Overall risk comes from attack-vector reports; change analyses only rate what changed
        "latest_ai_report": scan.reports.filter(status=Report.Status.COMPLETED)
        .exclude(report_type=Report.ReportType.CHANGE_ANALYSIS).order_by("-created_at").first(),
        "all_statuses": all_statuses,
        "all_technologies": all_technologies,
        "all_ips": all_ips,
        "all_cnames": all_cnames,
        "total_technologies": len(all_technologies),
        "current_status": status_filter,
        "current_tech": tech_filter,
        "current_ip": ip_filter,
        "current_cname": cname_filter,
        "page_title": f"Scan: {scan.domain}",
    }
    return render(request, "scan_detail.html", context)


def _scan_extras(scan) -> dict:
    """Context for the vulnerability-check and screenshot sections of a completed scan."""
    if scan.status != Scan.Status.COMPLETED:
        return {}
    from . import screenshots, vulns
    from .checks.active import tool
    latest = scan.vulnscans.order_by("-created_at").first()
    runs = {}
    for run in scan.checkruns.order_by("created_at"):
        runs[run.kind] = run  # latest per kind
    findings = _sorted_findings(scan.findings.all())
    return {
        "findings": findings,
        "findings_open": sum(1 for f in findings if f.status == "open"),
        "checkruns": runs,
        "active_tools": {"ports": bool(tool("naabu")), "js": bool(tool("katana"))},
        "scope_rules": scope.has_rules(scan.program),
        "vulnscan": latest,
        "vuln_ok": vulns.availability(scan),
        "shots": [s for s in scan.screenshots or [] if s.get("file")],
        "shots_failed": sum(1 for s in scan.screenshots or [] if not s.get("file")),
        "shot_ok": screenshots.availability(scan),
    }


@require_http_methods(["POST"])
def stop_scan(request, scan_id):
    """
    Stop a running scan.
    """
    scan = get_object_or_404(Scan, id=scan_id)
    if scan.status in (Scan.Status.RUNNING, Scan.Status.PENDING):
        scan.mark_cancelled()
        messages.success(request, f"Scan for {scan.domain} has been cancelled.")
    else:
        messages.error(request, f"Cannot cancel scan with status: {scan.get_status_display()}")
    return redirect("scanner:history")


@require_http_methods(["GET"])
def scan_download(request, scan_id, name):
    """Download one of a scan's result files (fixed list, see SCAN_DOWNLOADS)."""
    scan = get_object_or_404(Scan, id=scan_id)
    file = next((f for f in get_scan_files(scan) if f["name"] == name), None)
    if not file:
        raise Http404("No such file for this scan.")
    return FileResponse(open(file["path"], "rb"), as_attachment=True,
                        filename=f"{scan.domain}-{name}", content_type="text/plain; charset=utf-8")


@require_http_methods(["GET"])
def scan_download_all(request, scan_id):
    """All of a scan's result files in one zip."""
    scan = get_object_or_404(Scan, id=scan_id)
    files = get_scan_files(scan)
    if not files:
        raise Http404("This scan has no result files.")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in files:
            zf.write(f["path"], arcname=f"{scan.domain}/{f['name']}")
    buffer.seek(0)
    return FileResponse(buffer, as_attachment=True, filename=f"scanx-{scan.domain}-{str(scan.id)[:8]}.zip",
                        content_type="application/zip")


def _client_ip(request) -> str | None:
    # Behind a reverse proxy (TRUST_PROXY=True) nginx passes the visitor's address in X-Real-IP.
    if settings.TRUST_PROXY and request.META.get("HTTP_X_REAL_IP"):
        return request.META["HTTP_X_REAL_IP"][:45]
    return request.META.get("REMOTE_ADDR")


@require_http_methods(["POST"])
def vulnscan_start(request, scan_id):
    """Queue a nuclei vulnerability check (active testing: needs explicit confirmation)."""
    from . import vulns

    scan = get_object_or_404(Scan, id=scan_id)
    back = reverse("scanner:scan_detail", args=[scan.id]) + "#vulns"
    if request.POST.get("authorized") != "yes":
        messages.error(request, "Tick the box to confirm you're authorized to test these hosts.")
        return redirect(back)
    info = vulns.availability(scan)
    if not info["ok"]:
        messages.error(request, info["reason"])
        return redirect(back)
    vulns.queue(scan, _client_ip(request))
    messages.success(request, "Vulnerability check queued. It runs after any scans ahead of it.")
    return redirect(back)


@require_http_methods(["POST"])
def screenshots_start(request, scan_id):
    from . import screenshots

    scan = get_object_or_404(Scan, id=scan_id)
    info = screenshots.availability(scan)
    if info["ok"]:
        screenshots.queue(scan)
    else:
        messages.error(request, info["reason"])
    return redirect(reverse("scanner:scan_detail", args=[scan.id]) + "#screenshots")


@require_http_methods(["GET"])
def screenshot_file(request, scan_id, name):
    """Serve one screenshot; only file names recorded for this scan are allowed."""
    from . import screenshots

    scan = get_object_or_404(Scan, id=scan_id)
    if not any(s.get("file") == name for s in scan.screenshots or []):
        raise Http404("No such screenshot.")
    path = screenshots.directory(scan) / name
    if not path.is_file():
        raise Http404("Screenshot file missing.")
    response = FileResponse(open(path, "rb"), content_type="image/jpeg")
    response["Cache-Control"] = "public, max-age=86400"
    return response


@require_http_methods(["GET"])
def scan_status_json(request, scan_id):
    """Background job states for a scan page (vuln check, screenshots)."""
    scan = get_object_or_404(Scan, id=scan_id)
    latest = scan.vulnscans.order_by("-created_at").values_list("status", flat=True).first()
    checks_busy = scan.checkruns.filter(status__in=["queued", "running"]).exists()
    return JsonResponse({"vulnscan": latest or "", "screenshots": scan.screenshot_status,
                         "checks": "running" if checks_busy else ""})


# =====================================================================
# Security checks + findings (triage, retest, exports)
# =====================================================================

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _sorted_findings(qs):
    return sorted(qs, key=lambda f: (SEV_ORDER.get(f.severity, 5), not f.kev, -(f.epss or 0), f.title))


@require_http_methods(["POST"])
def checks_start(request, scan_id, kind):
    """Run passive checks again, or an active check (ports / JavaScript) after authorization."""
    from . import checks
    from .checks.active import tool
    from .models import CheckRun

    scan = get_object_or_404(Scan, id=scan_id)
    back = reverse("scanner:scan_detail", args=[scan.id]) + "#findings"
    if kind not in CheckRun.Kind.values:
        raise Http404()
    if scan.status != Scan.Status.COMPLETED:
        messages.error(request, "Checks run on completed scans only.")
    elif checks.busy(scan, kind):
        messages.info(request, "That check is already queued or running.")
    elif kind != CheckRun.Kind.PASSIVE and request.POST.get("authorized") != "yes":
        messages.error(request, "Tick the box to confirm you're authorized to actively test these hosts.")
    elif kind == CheckRun.Kind.PORTS and not tool("naabu"):
        messages.error(request, "naabu isn't installed on this server.")
    elif kind == CheckRun.Kind.JS and not tool("katana"):
        messages.error(request, "katana isn't installed on this server.")
    else:
        checks.queue(scan, kind, _client_ip(request), authorized=kind != CheckRun.Kind.PASSIVE)
        messages.success(request, f"{CheckRun.Kind(kind).label} queued.")
    return redirect(back)


@require_http_methods(["POST"])
def finding_update(request, finding_id):
    from .models import Finding

    finding = get_object_or_404(Finding, id=finding_id)
    status = request.POST.get("status")
    if status in Finding.Status.values:
        finding.status = status
    if "notes" in request.POST:
        finding.notes = request.POST["notes"].strip()[:5000]
    finding.save(update_fields=["status", "notes", "updated_at"])
    messages.success(request, f"Saved: {finding.title[:80]} — {finding.get_status_display()}.")
    return redirect(request.POST.get("next") if url_has_allowed_host_and_scheme(
        request.POST.get("next", ""), {request.get_host()}) else
        reverse("scanner:scan_detail", args=[finding.scan_id]) + "#findings")


@require_http_methods(["POST"])
def finding_retest(request, finding_id):
    from .checks.retest import CannotRetest, retest
    from .models import Finding

    finding = get_object_or_404(Finding.objects.select_related("scan__program"), id=finding_id)
    try:
        present, message = retest(finding)
        (messages.warning if present else messages.success)(request, f"{finding.title[:80]}: {message}")
    except CannotRetest as e:
        messages.info(request, str(e))
    except Exception:
        logger.exception("Retest failed for finding %s", finding.id)
        messages.error(request, "The retest couldn't run. Try again in a moment.")
    nxt = request.POST.get("next", "")
    return redirect(nxt if url_has_allowed_host_and_scheme(nxt, {request.get_host()}) else
                    reverse("scanner:scan_detail", args=[finding.scan_id]) + "#findings")


def findings_page(request):
    """All findings across scans, filterable, for triage."""
    from .models import Finding

    qs = Finding.objects.select_related("scan__program")
    f_sev = request.GET.get("severity", "")
    f_status = request.GET.get("status", "open")
    f_source = request.GET.get("source", "")
    f_org = request.GET.get("org", "")
    f_kev = request.GET.get("kev") == "1"
    if f_sev in Finding.Severity.values:
        qs = qs.filter(severity=f_sev)
    if f_status in Finding.Status.values:
        qs = qs.filter(status=f_status)
    if f_source in Finding.Source.values:
        qs = qs.filter(source=f_source)
    if f_org.isdigit():
        qs = qs.filter(scan__program_id=int(f_org))
    if f_kev:
        qs = qs.filter(kev=True)
    if request.GET.get("format") == "csv":
        return _findings_csv(_sorted_findings(qs), "scanx-findings.csv")
    rows = _sorted_findings(qs)
    paginator = Paginator(rows, 50)
    page = paginator.get_page(request.GET.get("page"))
    counts = {s: 0 for s in Finding.Severity.values}
    for sev in Finding.objects.filter(status="open").values_list("severity", flat=True):
        counts[sev] += 1
    query = request.GET.copy()
    query.pop("page", None)
    return render(request, "findings.html", {
        "page_title": "Findings", "page": page, "total": len(rows), "open_counts": counts,
        "kev_open": Finding.objects.filter(status="open", kev=True).count(),
        "f": {"severity": f_sev, "status": f_status, "source": f_source, "org": f_org, "kev": f_kev},
        "sources": Finding.Source.choices, "statuses": Finding.Status.choices, "severities": Finding.Severity.choices,
        "programs": Program.objects.order_by("name"), "query": query.urlencode(),
    })


def _finding_dict(f) -> dict:
    return {
        "id": str(f.id), "scan_id": str(f.scan_id), "domain": f.scan.domain,
        "organization": f.scan.program.name if f.scan.program_id else None,
        "source": f.source, "severity": f.severity, "title": f.title, "host": f.host,
        "detail": f.detail, "owasp": f.owasp, "cvss": f.cvss, "epss": f.epss, "kev": f.kev,
        "status": f.status, "notes": f.notes, "reference": f.reference, "evidence": f.evidence,
        "first_seen": f.created_at.isoformat(), "last_checked": f.last_checked_at.isoformat() if f.last_checked_at else None,
    }


def _findings_csv(findings, filename):
    import csv
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["severity", "title", "host", "domain", "organization", "source", "status", "kev", "epss",
                     "cvss", "owasp", "reference", "notes", "first_seen"])
    for f in findings:
        writer.writerow([f.severity, f.title, f.host, f.scan.domain, f.scan.program.name if f.scan.program_id else "",
                         f.get_source_display(), f.get_status_display(), "yes" if f.kev else "",
                         f"{f.epss:.4f}" if f.epss is not None else "", f.cvss or "", f.owasp, f.reference,
                         f.notes.replace("\n", " | "), f.created_at.strftime("%Y-%m-%d %H:%M")])
    response = HttpResponse(buffer.getvalue(), content_type="text/csv; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response


@require_http_methods(["GET"])
def scan_findings_export(request, scan_id, fmt):
    """Findings of one scan as CSV, JSON or SARIF 2.1.0 (for code-scanning / DefectDojo imports)."""
    scan = get_object_or_404(Scan.objects.select_related("program"), id=scan_id)
    findings = _sorted_findings(scan.findings.select_related("scan__program"))
    name = f"scanx-{scan.domain}-{str(scan.id)[:8]}-findings"
    if fmt == "csv":
        return _findings_csv(findings, f"{name}.csv")
    if fmt == "json":
        response = JsonResponse({"scan_id": str(scan.id), "domain": scan.domain,
                                 "findings": [_finding_dict(f) for f in findings]}, json_dumps_params={"indent": 2})
        response["Content-Disposition"] = f'attachment; filename="{name}.json"'
        return response
    if fmt == "sarif":
        level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
        rules, results = {}, []
        for f in findings:
            rule_id = f"scanx/{f.source}/{f.fingerprint.split(':')[1] if ':' in f.fingerprint else f.source}"[:120]
            rules.setdefault(rule_id, {"id": rule_id, "name": f.get_source_display(),
                                       "shortDescription": {"text": f.title[:200]},
                                       "helpUri": f.reference or "https://owasp.org/Top10/",
                                       "properties": {"tags": [t for t in [f.owasp, f.source] if t]}})
            results.append({
                "ruleId": rule_id, "level": level.get(f.severity, "note"),
                "message": {"text": f"{f.title}. {f.detail}".strip()[:2000]},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.host or scan.domain}}}],
                "partialFingerprints": {"scanxFingerprint": f.fingerprint},
                "properties": {"severity": f.severity, "status": f.status, "kev": f.kev, "epss": f.epss,
                               "cvss": f.cvss, "owasp": f.owasp},
            })
        sarif = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
                 "runs": [{"tool": {"driver": {"name": "scanX", "informationUri": "https://github.com/",
                                               "rules": list(rules.values())}},
                           "results": results}]}
        response = JsonResponse(sarif, json_dumps_params={"indent": 2})
        response["Content-Disposition"] = f'attachment; filename="{name}.sarif"'
        return response
    raise Http404()


# =====================================================================
# Monitoring
# =====================================================================

def monitoring_page(request):
    monitors = list(Monitor.objects.select_related("program").order_by("domain"))
    last_scans = {}
    for s in (Scan.objects.filter(monitor__in=monitors).defer("httpx_results").order_by("created_at")):
        last_scans[s.monitor_id] = s
    for m in monitors:
        m.last_scan = last_scans.get(m.id)
    return render(request, "monitoring.html", {
        "page_title": "Monitoring",
        "monitors": monitors,
        "programs": Program.objects.order_by("name"),
        "limit": settings.MONITOR_LIMIT,
        "ai": ai_agent.availability(),
    })


@require_http_methods(["POST"])
def monitor_create(request):
    from .monitoring import WebhookError, check_webhook_url

    back = reverse("scanner:monitoring")
    raw_id = (request.POST.get("program") or "").strip()
    program = Program.objects.filter(id=int(raw_id)).first() if raw_id.isdigit() else None
    domain = normalize_domain(request.POST.get("domain", ""))
    frequency = request.POST.get("frequency") or Monitor.Frequency.WEEKLY
    min_risk = request.POST.get("alert_min_risk") or "high"
    errors = []
    if not program:
        errors.append("Choose an organization.")
    try:
        validate_domain(domain)
    except ValidationError as e:
        errors.append(" ".join(e.messages))
    if frequency not in Monitor.Frequency.values:
        errors.append("Choose daily or weekly.")
    if min_risk not in ("critical", "high", "medium"):
        errors.append("Choose an alert level.")
    try:
        webhook = check_webhook_url(request.POST.get("webhook_url", ""))
    except WebhookError as e:
        errors.append(str(e))
        webhook = ""
    if Monitor.objects.count() >= settings.MONITOR_LIMIT:
        errors.append(f"This server allows at most {settings.MONITOR_LIMIT} monitors.")
    if program and Monitor.objects.filter(program=program, domain=domain).exists():
        errors.append(f"{domain} is already monitored for {program.name}.")
    if program and domain:
        allowed, reason = scope.check(program, domain)
        if not allowed:
            errors.append(reason)
    if errors:
        for e in errors:
            messages.error(request, e)
        return redirect(back)
    monitor = Monitor.objects.create(
        program=program, domain=domain, frequency=frequency, webhook_url=webhook,
        alert_min_risk=min_risk, next_run_at=timezone.now(),  # first scan on the next worker poll
    )
    messages.success(request, f"Monitoring {monitor.domain} {monitor.get_frequency_display().lower()}. "
                               "The first scan starts within a minute.")
    return redirect(back)


@require_http_methods(["POST"])
def monitor_action(request, monitor_id, action):
    from . import monitoring

    monitor = get_object_or_404(Monitor, id=monitor_id)
    if action == "toggle":
        monitor.enabled = not monitor.enabled
        if monitor.enabled and monitor.next_run_at < timezone.now():
            monitor.next_run_at = timezone.now()
        monitor.save(update_fields=["enabled", "next_run_at"])
        messages.success(request, f"{monitor.domain}: monitoring {'resumed' if monitor.enabled else 'paused'}.")
    elif action == "run":
        if Scan.objects.filter(monitor=monitor, status__in=[Scan.Status.PENDING, Scan.Status.RUNNING]).exists():
            messages.info(request, f"A scan of {monitor.domain} is already queued or running.")
        elif Scan.objects.filter(status=Scan.Status.PENDING).count() >= settings.SCAN_QUEUE_LIMIT:
            messages.error(request, "The scan queue is full. Try again in a few minutes.")
        else:
            monitoring.run_now(monitor)
            messages.success(request, f"Scan of {monitor.domain} queued.")
    elif action == "test":
        if not monitor.webhook_url:
            messages.error(request, "This monitor has no webhook to test.")
        else:
            status = monitoring.send_webhook(monitor.webhook_url,
                                             f"scanX test alert for {monitor.domain} — alerts are working.")
            Monitor.objects.filter(pk=monitor.pk).update(last_alert_at=timezone.now(), last_alert_status=status[:200])
            (messages.success if status.startswith("sent") else messages.error)(request, f"Test alert: {status}")
    elif action == "delete":
        domain = monitor.domain
        monitor.delete()
        messages.success(request, f"Stopped monitoring {domain}. Its past scans are kept.")
    else:
        raise Http404()
    return redirect("scanner:monitoring")


def scan_logs(request, scan_id):
    """
    API endpoint for live log streaming.
    Returns JSON: {lines: [...], offset: int, status: str}
    Poll this endpoint every 1-2 seconds from frontend.
    """
    scan = get_object_or_404(Scan, id=scan_id)

    try:
        since = int(request.GET.get("since", "0"))
    except ValueError:
        since = 0

    lines, offset, status = get_log_lines(str(scan_id), since)

    return JsonResponse(
        {
            "lines": lines,
            "offset": offset,
            "status": status,
            "is_terminal": status in ("completed", "failed", "cancelled", "not_found"),
        }
    )


def scan_history(request):
    """
    Scan history page (can be same as dashboard or separate).
    """
    scans_list = Scan.objects.select_related("program")
    paginator = Paginator(scans_list, 10)
    page_number = request.GET.get("page")
    scans = paginator.get_page(page_number)

    context = {
        "scans": scans,
        "page_title": "Scan History",
    }
    return render(request, "history.html", context)

def programs(request):
    """
    Organizations page - shows all Organizations with statistics.
    """
    context = {
        "organizations": get_programs_with_stats(),
        "page_title": "Organizations",
    }
    return render(request, "programs.html", context)


@require_http_methods(["GET", "POST"])
def create_program(request):
    """
    Create a new organization from the Add Organization page.
    """
    if request.method == "POST":
        name = request.POST.get("program_name", "").strip()
        description = request.POST.get("description", "").strip()
        organization_type = request.POST.get("program_type", "").strip()

        errors = []
        if not name:
            errors.append("Organization name is required.")
        elif len(name) > Program._meta.get_field("name").max_length:
            errors.append("Organization name is too long (max 255 characters).")
        if not organization_type:
            errors.append("Organization type is required.")

        # Validate organization type against model choices
        valid_types = [c[0] for c in Program.OrganizationType.choices]
        if organization_type and organization_type not in valid_types:
            errors.append("Invalid organization type selected.")

        if errors:
            for error in errors:
                messages.error(request, error)
            return redirect("scanner:organizations_add")

        try:
            program, created = Program.objects.get_or_create(
                name=name,
                defaults={
                    "description": description,
                    "organization_type": organization_type,
                },
            )
            if created:
                messages.success(request, f"Organization '{name}' created successfully.")
            else:
                messages.info(request, f"Organization '{name}' already exists.")
        except Exception as e:
            messages.error(request, f"Failed to create organization: {e}")

        return redirect("scanner:organizations")

    # GET request - show the create organization form
    return render(request, "programs_add.html")


@require_http_methods(["GET", "POST"])
def edit_program(request, organization_id):
    """
    Edit an existing organization.
    """
    program = get_object_or_404(Program, id=organization_id)

    if request.method == "POST":
        name = request.POST.get("program_name", "").strip()
        description = request.POST.get("description", "").strip()
        organization_type = request.POST.get("program_type", "").strip()

        errors = []
        if not name:
            errors.append("Organization name is required.")
        elif len(name) > Program._meta.get_field("name").max_length:
            errors.append("Organization name is too long (max 255 characters).")
        if not organization_type:
            errors.append("Organization type is required.")

        # Validate organization type against model choices
        valid_types = [c[0] for c in Program.OrganizationType.choices]
        if organization_type and organization_type not in valid_types:
            errors.append("Invalid organization type selected.")

        scope_include = request.POST.get("scope_include", "").strip()
        scope_exclude = request.POST.get("scope_exclude", "").strip()
        bad = scope.parse(scope_include)[1] + scope.parse(scope_exclude)[1]
        if bad:
            errors.append("Not a valid scope pattern: " + ", ".join(bad[:5])
                          + ". Use domains like example.com or *.example.com.")

        if errors:
            for error in errors:
                messages.error(request, error)
            return redirect("scanner:organizations_edit", organization_id=program.id)

        try:
            program.name = name
            program.description = description
            program.organization_type = organization_type
            program.scope_include = scope_include
            program.scope_exclude = scope_exclude
            program.save()
            messages.success(request, f"Organization '{name}' updated successfully.")
        except Exception as e:
            messages.error(request, f"Failed to update organization: {e}")

        return redirect("scanner:organizations")

    context = {
        "program": program,
        "page_title": f"Edit Organization — {program.name}",
    }
    return render(request, "programs_edit.html", context)


@require_http_methods(["POST"])
def delete_program(request, organization_id):
    """
    Delete an organization.
    """
    program = get_object_or_404(Program, id=organization_id)
    program_name = program.name

    try:
        program.delete()
        messages.success(request, f"Organization '{program_name}' deleted successfully.")
    except Exception as e:
        messages.error(request, f"Failed to delete organization: {e}")

    return redirect("scanner:organizations")


@require_http_methods(["GET"])
def program_detail(request, organization_id):
    """
    Organization detail page: shows all scans for an organization with aggregate statistics.
    """
    program = get_object_or_404(Program, id=organization_id)

    # Aggregate stats from service layer
    stats = get_program_statistics(program)

    # Pagination on unique domains (not individual scans)
    paginator = Paginator(stats["domain_stats"], 10)
    page_number = request.GET.get("page")
    domain_page = paginator.get_page(page_number)

    context = {
        "program": program,
        "domain_stats": domain_page,
        "total_scans": stats["total_scans"],
        "total_targets": stats["total_targets"],
        "total_technologies": stats["total_technologies"],
        "completed_scans": stats["completed_scans"],
        "running_scans": stats["running_scans"],
        "failed_scans": stats["failed_scans"],
        "pending_scans": stats["pending_scans"],
        "cancelled_scans": stats["cancelled_scans"],
        "total_subdomains": stats["total_subdomains"],
        "live_subdomains": stats["live_subdomains"],
        "http_success": stats["http_success"],
        "http_failed": stats["http_failed"],
        "last_scanned": stats["last_scanned"],
        "page_title": f"Program: {program.name}",
    }
    return render(request, "programs_detail.html", context)


def assets(request):
    """
    Assets page — aggregate statistics across all programs and scans.
    """
    overview = get_assets_overview()

    tech_data = get_technology_breakdown(
        sort_by=request.GET.get("sort_by", "alpha"),
        search=request.GET.get("tech_search", "").strip(),
        page_number=request.GET.get("page"),
        per_page=50,
    )

    context = {
        **overview,
        "tech_page": tech_data["tech_page"],
        "tech_search": tech_data["search"],
        "sort_by": tech_data["sort_by"],
        "total_technologies": tech_data["total_technologies"],
        "page_title": "Assets",
    }
    return render(request, "assets.html", context)


def technology_detail(request):
    """
    Technology detail page — shows all subdomains using a specific technology,
    along with the program each subdomain belongs to.
    """
    technology = request.GET.get("tech", "").strip()

    if not technology:
        messages.warning(request, "No technology specified.")
        return redirect("scanner:assets")

    tech_data = get_technology_subdomains(
        technology=technology,
        page_number=request.GET.get("page"),
        per_page=50,
    )

    context = {
        "technology": technology,
        "subdomain_page": tech_data["subdomain_page"],
        "total_subdomains": tech_data["total_subdomains"],
        "distinct_programs": tech_data["distinct_programs"],
        "page_title": f"Technology: {technology}",
    }
    return render(request, "technology_detail.html", context)


# =====================================================================
# Reports (MCP Analysis Reports)
# =====================================================================

def reports_list(request):
    """
    Reports listing page — shows all AI-generated analysis reports.
    """
    reports_list = Report.objects.select_related("scan", "scan__program").order_by("-created_at")
    paginator = Paginator(reports_list, 15)
    page_number = request.GET.get("page")
    reports = paginator.get_page(page_number)
    
    context = {
        "reports": reports,
        "page_title": "Reports",
        **_ai_picker_context(),
    }
    return render(request, "reports.html", context)


def _ai_picker_context() -> dict:
    """Context for the 'Generate AI report' scan picker (Reports and /mcp pages)."""
    return {
        "ai": ai_agent.availability(),
        "ai_scans": Scan.objects.filter(status=Scan.Status.COMPLETED, program__isnull=False)
        .select_related("program").defer("httpx_results").order_by("-completed_at")[:50],
    }


MCP_SESSION_TOKENS = "mcp_token_ids"   # tokens created in this browser
MCP_SESSION_NEW = "mcp_new_token"      # plaintext shown once after Connect


def mcp_guide(request):
    """
    /mcp — Connect an AI agent (PlayCanvas-style Connect panel) + user documentation.
    """
    my_ids = request.session.get(MCP_SESSION_TOKENS, [])
    new_token = request.session.pop(MCP_SESSION_NEW, None)  # shown once
    endpoint_url = request.build_absolute_uri(reverse("scanner:mcp_endpoint"))
    context = {
        "page_title": "MCP",
        "programs": Program.objects.order_by("name"),
        "endpoint_url": endpoint_url,
        "new_token": new_token,
        "my_connections": McpToken.objects.filter(id__in=my_ids).select_related("program"),
        "tools": mcp_http.TOOLS,
        "prompts": mcp_http.PROMPTS,
        "server_name": mcp_http.SERVER_NAME,
        "api_base": request.build_absolute_uri("/api/v1/"),
        **_ai_picker_context(),
    }
    return render(request, "mcp_guide.html", context)


@require_http_methods(["POST"])
def mcp_connect(request):
    """Create an organization-scoped MCP token (the Connect button)."""
    raw_id = (request.POST.get("program") or "").strip()
    program = Program.objects.filter(id=int(raw_id)).first() if raw_id.isdigit() else None
    if not program:
        messages.error(request, "Choose the organization your AI agent should analyse.")
        return redirect(reverse("scanner:mcp_guide") + "#connect")

    token, plaintext = mcp_http.create_token(program, request.POST.get("label", ""))
    ids = request.session.get(MCP_SESSION_TOKENS, [])
    request.session[MCP_SESSION_TOKENS] = (ids + [token.id])[-50:]
    request.session[MCP_SESSION_NEW] = {
        "id": token.id,
        "token": plaintext,
        "program": program.name,
        "label": token.label,
    }
    return redirect(reverse("scanner:mcp_guide") + "#connect")


@require_http_methods(["POST"])
def mcp_revoke(request, token_id):
    """Disconnect: revoke a token created from this browser."""
    if token_id not in request.session.get(MCP_SESSION_TOKENS, []):
        messages.error(request, "You can only disconnect agents you connected from this browser.")
        return redirect(reverse("scanner:mcp_guide") + "#connections")
    McpToken.objects.filter(id=token_id, revoked_at__isnull=True).update(revoked_at=timezone.now())
    messages.success(request, "Agent disconnected. Its token no longer works.")
    return redirect(reverse("scanner:mcp_guide") + "#connections")


# =====================================================================
# REST API — the same tools for agents and scripts that don't speak MCP
# =====================================================================

def _api_error(status, message):
    response = JsonResponse({"data": None, "meta": {"status": "error", "message": message}}, status=status)
    if status == 401:
        response["WWW-Authenticate"] = 'Bearer realm="scanx-api"'
    return response


def _api_token(request):
    token = mcp_http.authenticate(request.headers.get("Authorization", ""))
    if token:
        token.channel = Report.Source.API  # reports saved through the API are labelled as such
    return token


@require_http_methods(["GET"])
def api_tools(request):
    """GET /api/v1/tools — tool list with JSON Schemas (drop-in for function calling)."""
    if not _api_token(request):
        return _api_error(401, "Missing or invalid token. Create one with the Connect button on /mcp.")
    tools = [
        {
            "name": name,
            "description": spec["description"],
            "read_only": bool(spec["annotations"].get("readOnlyHint")),
            "input_schema": spec["inputSchema"],
            "url": request.build_absolute_uri(reverse("scanner:api_tool_call", args=[name])),
        }
        for name, spec in mcp_http.TOOLS.items()
    ]
    return JsonResponse({"data": tools, "meta": {"status": "ok", "count": len(tools)}})


@csrf_exempt  # bearer-token auth, not cookies
@require_http_methods(["POST"])
def api_tool_call(request, name):
    """POST /api/v1/tools/<name> — run one tool; JSON body = the tool's arguments."""
    token = _api_token(request)
    if not token:
        return _api_error(401, "Missing or invalid token. Create one with the Connect button on /mcp.")
    if name not in mcp_http.TOOLS:
        return _api_error(404, f"Unknown tool {name!r}. GET /api/v1/tools lists them.")
    try:
        args = json.loads(request.body or b"{}")
    except (ValueError, UnicodeDecodeError):
        return _api_error(400, "Body must be a JSON object with the tool's arguments.")
    envelope, is_error = mcp_http.run_tool(name, args, token, request)
    return JsonResponse(envelope, status=422 if is_error else 200)


@require_http_methods(["GET"])
def api_openapi(request):
    """GET /api/v1/openapi.json — OpenAPI 3.1 spec of the tools (public, no data)."""
    base = request.build_absolute_uri("/").rstrip("/")
    paths = {}
    for name, spec in mcp_http.TOOLS.items():
        paths[f"/api/v1/tools/{name}"] = {
            "post": {
                "operationId": name,
                "summary": spec["title"],
                "description": spec["description"],
                "requestBody": {"required": True, "content": {"application/json": {"schema": spec["inputSchema"]}}},
                "responses": {
                    "200": {"description": "Envelope {data, meta}"},
                    "401": {"description": "Missing or invalid token"},
                    "422": {"description": "Tool error; see meta.message"},
                },
            }
        }
    return JsonResponse({
        "openapi": "3.1.0",
        "info": {"title": "scanX analysis API", "version": mcp_http.SERVER_VERSION,
                 "description": mcp_http.INSTRUCTIONS},
        "servers": [{"url": base}],
        "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
        "security": [{"bearer": []}],
        "paths": paths,
    })


# =====================================================================
# Built-in AI ("Generate AI report") — runs on this server
# =====================================================================

@require_http_methods(["POST"])
def ai_report_create(request):
    scan_id = request.POST.get("scan")
    scan = Scan.objects.select_related("program").filter(id=scan_id).first() if _is_uuid(scan_id) else None
    back = request.POST.get("next") or ""
    # "//evil.com" starts with "/" but is another site: use Django's check
    if not url_has_allowed_host_and_scheme(back, allowed_hosts={request.get_host()}, require_https=request.is_secure()):
        back = reverse("scanner:reports")
    if not scan:
        messages.error(request, "Choose a completed scan to analyse.")
        return redirect(back)

    report_type = request.POST.get("type") or Report.ReportType.ATTACK_VECTOR
    if report_type not in (Report.ReportType.ATTACK_VECTOR, Report.ReportType.CHANGE_ANALYSIS):
        report_type = Report.ReportType.ATTACK_VECTOR

    info = ai_agent.availability(scan, report_type)
    if not info["ok"]:
        recent = info.get("recent_report")
        if recent:
            messages.info(request, "An AI report for this scan was just requested — showing it.")
            return redirect("scanner:report_detail", report_id=recent.id)
        messages.error(request, info["reason"])
        return redirect(back)

    report = ai_agent.queue_report(scan, report_type)
    return redirect("scanner:report_detail", report_id=report.id)


@require_http_methods(["POST"])
def report_ask(request, report_id):
    """Ask the built-in AI a follow-up question about a completed report."""
    report = get_object_or_404(Report, id=report_id)
    text = (request.POST.get("question") or "").strip()
    target = reverse("scanner:report_detail", args=[report.id]) + "#ask"
    if not text:
        messages.error(request, "Type a question first.")
        return redirect(target)
    if len(text) > ai_agent.MAX_QUESTION_CHARS:
        messages.error(request, f"Keep the question under {ai_agent.MAX_QUESTION_CHARS} characters.")
        return redirect(target)
    info = ai_agent.question_availability(report)
    if not info["ok"]:
        messages.error(request, info["reason"])
        return redirect(target)
    ai_agent.queue_question(report, text)
    return redirect(target)


def _is_uuid(value) -> bool:
    try:
        uuid.UUID(str(value))
        return True
    except (ValueError, TypeError):
        return False


def _duration_text(delta) -> str:
    """timedelta → '45s' / '2m 30s'."""
    s = max(int(delta.total_seconds()), 0)
    return f"{s}s" if s < 60 else f"{s // 60}m {s % 60:02d}s"


# =====================================================================
# AI chat across all scan data
# =====================================================================

CHAT_SESSION_KEY = "chat_thread_id"


def _chat_thread(request, create=True):
    thread_id = request.session.get(CHAT_SESSION_KEY)
    thread = ChatThread.objects.filter(id=thread_id).first() if thread_id and _is_uuid(thread_id) else None
    if thread is None and create:
        thread = ChatThread.objects.create()
        request.session[CHAT_SESSION_KEY] = str(thread.id)
    return thread


@require_http_methods(["GET"])
def chat_page(request):
    thread = _chat_thread(request)
    messages_ = list(thread.messages.all())
    return render(request, "chat.html", {
        "page_title": "AI Chat",
        "chat_messages": messages_,
        "chat": ai_agent.chat_availability(thread),
        "max_chars": ai_agent.MAX_QUESTION_CHARS,
        "pending": any(m.status in ("queued", "answering") for m in messages_),
    })


@require_http_methods(["POST"])
def chat_send(request):
    thread = _chat_thread(request)
    text = (request.POST.get("message") or "").strip()
    if not text:
        messages.error(request, "Type a message first.")
    elif len(text) > ai_agent.MAX_QUESTION_CHARS:
        messages.error(request, f"Keep messages under {ai_agent.MAX_QUESTION_CHARS} characters.")
    else:
        info = ai_agent.chat_availability(thread)
        if info["ok"]:
            ai_agent.queue_chat(thread, text)
        else:
            messages.error(request, info["reason"])
    return redirect(reverse("scanner:chat") + "#composer")


@require_http_methods(["POST"])
def chat_new(request):
    request.session.pop(CHAT_SESSION_KEY, None)
    return redirect("scanner:chat")


@require_http_methods(["GET"])
def chat_status(request):
    thread = _chat_thread(request, create=False)
    pending = thread.messages.filter(status__in=["queued", "answering"]).count() if thread else 0
    return JsonResponse({"pending": pending})


@require_http_methods(["GET"])
def report_status(request, report_id):
    """Small JSON poll endpoint used by the report page while the AI writes."""
    report = get_object_or_404(Report, id=report_id)
    return JsonResponse({
        "status": report.status,
        "progress": report.progress or [],
        "pending_questions": report.questions.filter(status__in=["queued", "answering"]).count(),
    })


@csrf_exempt  # authenticated by bearer token, not cookies
def mcp_endpoint(request):
    """
    MCP Streamable HTTP endpoint. JSON-RPC 2.0 over POST, JSON responses.
    GET is not offered (no server-initiated stream), per the MCP spec.
    """
    if request.method != "POST":
        response = JsonResponse(
            {"error": "This is an MCP endpoint. Connect an MCP client to it; see /mcp."}, status=405
        )
        response["Allow"] = "POST"
        return response

    token = mcp_http.authenticate(request.headers.get("Authorization", ""))
    if not token:
        response = JsonResponse(
            {"jsonrpc": "2.0", "id": None, "error": {
                "code": -32001,
                "message": "Missing or invalid token. Create one with the Connect button on /mcp.",
            }},
            status=401,
        )
        response["WWW-Authenticate"] = 'Bearer realm="scanx-mcp"'
        return response

    try:
        payload = json.loads(request.body or b"null")
    except (ValueError, UnicodeDecodeError):
        return JsonResponse(
            {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}, status=400
        )

    if isinstance(payload, list):  # JSON-RPC batch (older protocol versions)
        replies = [r for r in (mcp_http.handle_message(m, token, request) for m in payload) if r]
        return JsonResponse(replies, safe=False) if replies else HttpResponse(status=202)

    reply = mcp_http.handle_message(payload, token, request)
    if reply is None:  # notification or client response
        return HttpResponse(status=202)
    return JsonResponse(reply)


def report_detail(request, report_id):
    """
    Report detail page — view a single AI-generated report.
    """
    report = get_object_or_404(Report, id=report_id)
    
    context = {
        "report": report,
        "page_title": f"Report: {report.title}",
        # Pretty JSON, auto-escaped by the template (json_script rendered nothing visible)
        "findings_json": json.dumps(report.findings, indent=2, ensure_ascii=False) if report.findings else "",
        "attack_graph": build_graph(report) if report.status == Report.Status.COMPLETED else None,
        "questions": list(report.questions.all()),
        "ask": ai_agent.question_availability(report),
        "max_question_chars": ai_agent.MAX_QUESTION_CHARS,
        # Server-side elapsed time, so the live timer doesn't depend on the visitor's clock
        "elapsed_seconds": max(int((timezone.now() - report.created_at).total_seconds()), 0),
        "generation_time": _duration_text(report.completed_at - report.created_at)
        if report.completed_at and report.source == Report.Source.BUILTIN_AI else "",
    }
    return render(request, "report_detail.html", context)


@require_http_methods(["GET"])
def report_pdf(request, report_id):
    """Download the report as a PDF (rendered by headless Chromium)."""
    from . import pdf

    report = get_object_or_404(Report.objects.select_related("scan__program"), id=report_id)
    if report.status != Report.Status.COMPLETED:
        raise Http404("The report isn't finished yet.")
    try:
        data = pdf.render_report_pdf(report, request)
    except pdf.PdfUnavailable as e:
        messages.error(request, str(e))
        return redirect("scanner:report_detail", report_id=report.id)
    except Exception:
        logger.exception("PDF export failed for report %s", report.id)
        messages.error(request, "The PDF couldn't be created. Try again, or download the Markdown version.")
        return redirect("scanner:report_detail", report_id=report.id)
    response = HttpResponse(data, content_type="application/pdf")
    response["Content-Disposition"] = f'attachment; filename="scanx-{report.scan.domain}-{str(report.id)[:8]}.pdf"'
    return response


@require_http_methods(["GET"])
def report_download(request, report_id):
    """
    Download a report as Markdown file.
    """
    report = get_object_or_404(Report, id=report_id)
    
    # Create markdown content
    md_content = f"""# {report.title}

**Report Type:** {report.get_report_type_display()}
**Scan:** {report.scan.domain}
**Organization:** {report.scan.program.name if report.scan.program else 'N/A'}
**Scan Date:** {report.scan.completed_at.strftime('%Y-%m-%d %H:%M') if report.scan.completed_at else 'N/A'}
**Generated By:** {report.generated_by}
**Generated At:** {report.created_at.strftime('%Y-%m-%d %H:%M:%S')}

---

## Summary

{report.summary}

---

## Findings

{report.content}

---

## Structured Findings

```json
{json.dumps(report.findings, indent=2) if report.findings else '{}'}
```
"""
    
    response = HttpResponse(md_content, content_type="text/markdown")
    filename = f"scanx-report-{report.id}.md"
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response
