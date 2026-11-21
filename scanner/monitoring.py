"""
Scheduled monitoring: re-scan a domain daily/weekly, let the AI explain what
changed, and send a webhook alert when the risk reaches the chosen level.

The worker calls:
  enqueue_due()            — each idle poll: start scans for monitors that are due
  on_scan_finished(scan)   — after a scan: queue the AI analysis for monitored scans
  ai_agent calls maybe_alert(report) after a monitored scan's AI report completes.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import socket
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from django.conf import settings
from django.urls import reverse
from django.utils import timezone

from .models import Monitor, Report, Scan

logger = logging.getLogger(__name__)

RISK_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0, "": -1}
ALERT_LEVELS = ("critical", "high", "medium")


# ---------------------------------------------------------------------------
# Webhooks (public site: block requests to internal addresses = SSRF)
# ---------------------------------------------------------------------------

class WebhookError(ValueError):
    pass


def check_webhook_url(url: str) -> str:
    """Return the cleaned URL or raise WebhookError. https only, public hosts only."""
    url = (url or "").strip()
    if not url:
        return ""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise WebhookError("The webhook must be an https:// URL.")
    if parts.username or parts.password:
        raise WebhookError("The webhook URL must not contain a username or password.")
    try:
        infos = socket.getaddrinfo(parts.hostname, parts.port or 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise WebhookError("The webhook host can't be found.")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            raise WebhookError("The webhook must point to a public internet address.")
    return url


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # a redirect could lead to an internal address


def _payload(url: str, text: str, extra: dict) -> dict:
    host = urlsplit(url).hostname or ""
    if host.endswith("discord.com") or host.endswith("discordapp.com"):
        return {"content": text[:1900]}
    if host.endswith("slack.com"):
        return {"text": text}
    return {"text": text, "content": text, **extra}


def send_webhook(url: str, text: str, extra: dict | None = None) -> str:
    """POST the alert; returns a short status string (never raises)."""
    try:
        url = check_webhook_url(url)  # re-checked at send time (DNS may have changed)
        body = json.dumps(_payload(url, text, extra or {})).encode()
        req = urllib.request.Request(url, data=body, method="POST",
                                     headers={"Content-Type": "application/json", "User-Agent": "scanX-alerts"})
        opener = urllib.request.build_opener(_NoRedirect)
        with opener.open(req, timeout=10) as resp:
            return f"sent (HTTP {resp.status})"
    except WebhookError as e:
        return f"blocked: {e}"
    except urllib.error.HTTPError as e:
        return f"failed: HTTP {e.code}"
    except Exception as e:  # network errors etc.
        return f"failed: {type(e).__name__}"


# ---------------------------------------------------------------------------
# Scheduling
# ---------------------------------------------------------------------------

def enqueue_due(now=None) -> int:
    """Start scans for enabled monitors whose time has come. Returns how many were queued."""
    now = now or timezone.now()
    queued = 0
    for monitor in Monitor.objects.filter(enabled=True, next_run_at__lte=now).select_related("program"):
        busy = Scan.objects.filter(monitor=monitor, status__in=[Scan.Status.PENDING, Scan.Status.RUNNING]).exists()
        waiting = Scan.objects.filter(status=Scan.Status.PENDING).count()
        if busy or waiting >= settings.SCAN_QUEUE_LIMIT:
            continue  # try again on a later poll
        run_now(monitor, now=now)
        queued += 1
    return queued


def run_now(monitor: Monitor, now=None) -> Scan:
    now = now or timezone.now()
    scan = Scan.objects.create(domain=monitor.domain, program=monitor.program, monitor=monitor)
    monitor.last_run_at = now
    monitor.next_run_at = now + monitor.interval
    monitor.save(update_fields=["last_run_at", "next_run_at"])
    logger.info("Monitor %s queued scan %s", monitor.pk, scan.id)
    return scan


def on_scan_finished(scan: Scan):
    """After a monitored scan completes, queue the AI analysis (change analysis when possible)."""
    from . import ai_agent

    scan.refresh_from_db()
    if not scan.monitor_id or scan.status != Scan.Status.COMPLETED:
        return None
    kind = (Report.ReportType.CHANGE_ANALYSIS if ai_agent.previous_scan(scan)
            else Report.ReportType.ATTACK_VECTOR)
    if not ai_agent.availability(scan, kind)["ok"]:
        return None
    return ai_agent.queue_report(scan, kind)


def maybe_alert(report: Report) -> str | None:
    """Send the monitor's webhook if this AI report meets its risk threshold."""
    monitor = report.scan.monitor if report.scan.monitor_id else None
    if not monitor or not monitor.webhook_url or report.status != Report.Status.COMPLETED:
        return None
    if RISK_RANK.get(report.risk_level, -1) < RISK_RANK.get(monitor.alert_min_risk, 3):
        return None
    path = reverse("scanner:report_detail", args=[report.id])
    link = settings.SITE_URL.rstrip("/") + path if settings.SITE_URL else path
    kind = "What changed" if report.report_type == Report.ReportType.CHANGE_ANALYSIS else "Attack vectors"
    text = (f"scanX alert — {report.scan.domain}: risk {report.risk_level.upper()} ({kind})\n"
            f"{report.summary or report.title}\n{link}")
    status = send_webhook(monitor.webhook_url, text,
                          {"domain": report.scan.domain, "risk": report.risk_level, "report_url": link})
    Monitor.objects.filter(pk=monitor.pk).update(last_alert_at=timezone.now(), last_alert_status=status[:200])
    logger.info("Monitor %s alert for report %s: %s", monitor.pk, report.id, status)
    return status
