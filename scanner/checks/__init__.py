"""
Security checks that turn a completed scan into triaged findings.

Passive (run automatically after every scan; no extra traffic to the target
beyond normal DNS/TLS/HTTP that the scan already does):
  cve       — product versions seen by httpx → NVD CVEs, CISA KEV, FIRST EPSS
  email     — SPF / DMARC of the domain
  tls       — certificate validity and expiry of HTTPS hosts
  takeover  — dangling CNAMEs to services that allow subdomain takeover
  history   — sensitive-looking URLs archived by the Wayback Machine

Active (need an explicit "I'm authorized" confirmation, respect scope rules):
  ports     — open TCP ports (naabu, top 100, CDN hosts excluded)
  js        — crawl (katana): API endpoints + leaked secrets in JavaScript

Every finding is a Finding row with a stable fingerprint, so re-running a check
updates the same row and keeps the user's triage status and notes.
"""
from __future__ import annotations

import json
import logging
import urllib.request

from django.db import transaction
from django.utils import timezone

from ..models import CheckRun, Finding, Scan

logger = logging.getLogger(__name__)

USER_AGENT = "scanX-security-checks (+authorized testing)"

OWASP = {
    "cve": "A06:2021 Vulnerable and Outdated Components",
    "email": "A05:2021 Security Misconfiguration",
    "tls": "A02:2021 Cryptographic Failures",
    "takeover": "A05:2021 Security Misconfiguration",
    "history": "A01:2021 Broken Access Control",
    "ports": "A05:2021 Security Misconfiguration",
    "js_secret": "A02:2021 Cryptographic Failures",
    "js": "A05:2021 Security Misconfiguration",
}
NUCLEI_TAG_OWASP = [
    ("cve", "A06:2021 Vulnerable and Outdated Components"),
    ("default-login", "A07:2021 Identification and Authentication Failures"),
    ("exposure", "A01:2021 Broken Access Control"),
    ("disclosure", "A01:2021 Broken Access Control"),
    ("xss", "A03:2021 Injection"),
    ("sqli", "A03:2021 Injection"),
    ("ssrf", "A10:2021 Server-Side Request Forgery"),
    ("misconfig", "A05:2021 Security Misconfiguration"),
]


def fetch_json(url: str, timeout: int = 25, headers: dict | None = None):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json", **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def save_finding(scan: Scan, source: str, severity: str, title: str, fingerprint: str, **fields) -> Finding:
    """Create or refresh a finding. A re-found 'fixed' finding is reopened; triage notes are kept."""
    now = timezone.now()
    owasp = fields.pop("owasp", None) or OWASP.get(source, "")
    finding, created = Finding.objects.get_or_create(
        scan=scan, fingerprint=fingerprint[:200],
        defaults={"source": source, "severity": severity, "title": title[:300], "owasp": owasp,
                  "last_checked_at": now, **fields},
    )
    if not created:
        finding.severity, finding.title, finding.owasp, finding.last_checked_at = severity, title[:300], owasp, now
        for key, value in fields.items():
            setattr(finding, key, value)
        if finding.status == Finding.Status.FIXED:
            finding.status = Finding.Status.OPEN
            finding.notes = (finding.notes + f"\n[{now:%Y-%m-%d %H:%M}] Detected again by a re-check; reopened.").strip()
        finding.save()
    return finding


def close_unseen(scan: Scan, source: str, since) -> int:
    """
    After a full re-run of a check: open findings of that source it didn't see
    again are gone — mark them Fixed with a dated note.
    """
    now = timezone.now()
    stale = Finding.objects.filter(scan=scan, source=source, status=Finding.Status.OPEN, last_checked_at__lt=since)
    count = 0
    for f in stale:
        f.status = Finding.Status.FIXED
        f.notes = (f.notes + f"\n[{now:%Y-%m-%d %H:%M}] Not found when the check ran again; marked Fixed.").strip()
        f.save(update_fields=["status", "notes", "updated_at"])
        count += 1
    return count


def severity_from_cvss(score) -> str:
    if score is None:
        return "medium"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


# ---------------------------------------------------------------------------
# Jobs (run by the worker)
# ---------------------------------------------------------------------------

def queue(scan: Scan, kind: str, requested_from: str | None = None, authorized: bool = False) -> CheckRun:
    return CheckRun.objects.create(scan=scan, kind=kind, requested_from=requested_from,
                                   authorized_confirmed=authorized)


def busy(scan: Scan, kind: str) -> bool:
    return scan.checkruns.filter(kind=kind, status__in=[CheckRun.Status.QUEUED, CheckRun.Status.RUNNING]).exists()


def recover_interrupted():
    CheckRun.objects.filter(status=CheckRun.Status.RUNNING).update(
        status=CheckRun.Status.FAILED, error_message="Interrupted: the worker restarted. Run it again.",
        completed_at=timezone.now(),
    )


def process_next() -> bool:
    with transaction.atomic():
        run = (CheckRun.objects.select_for_update(skip_locked=True).select_related("scan__program")
               .filter(status=CheckRun.Status.QUEUED).order_by("created_at").first())
        if not run:
            return False
        run.status = CheckRun.Status.RUNNING
        run.started_at = timezone.now()
        run.save(update_fields=["status", "started_at"])
    try:
        if run.kind == CheckRun.Kind.PASSIVE:
            from . import passive
            run.detail = passive.run_all(run.scan)
        elif run.kind in (CheckRun.Kind.PORTS, CheckRun.Kind.JS):
            from . import active
            started = timezone.now()
            run.detail = (active.run_ports if run.kind == CheckRun.Kind.PORTS else active.run_js)(run.scan)
            note = next(iter(run.detail.values()), "")
            if "time limit" not in note and "No in-scope" not in note:  # only a complete run can close findings
                closed = close_unseen(run.scan, run.kind, started)
                if closed:
                    key = next(iter(run.detail))
                    run.detail[key] += f" {closed} earlier finding{'s' if closed != 1 else ''} no longer present (marked Fixed)."
        run.status = CheckRun.Status.COMPLETED
    except Exception as e:
        logger.exception("Check run %s (%s) failed", run.id, run.kind)
        run.status = CheckRun.Status.FAILED
        run.error_message = f"Stopped unexpectedly ({type(e).__name__}: {str(e)[:200]})."
    run.completed_at = timezone.now()
    run.save(update_fields=["detail", "status", "error_message", "completed_at"])
    return True


def import_nuclei(vulnscan) -> int:
    """Turn a completed nuclei run's results into findings (so they can be triaged)."""
    count = 0
    for f in vulnscan.findings or []:
        tags = [t.lower() for t in f.get("tags", [])]
        owasp = next((o for tag, o in NUCLEI_TAG_OWASP if tag in tags), OWASP["ports"])
        where = f.get("matched_at") or f.get("host") or ""
        sev = f.get("severity", "info")
        save_finding(
            vulnscan.scan, Finding.Source.NUCLEI, sev if sev in Finding.Severity.values else "info",
            f.get("name") or f.get("template") or "Finding", f"nuclei:{f.get('template')}:{where}",
            host=where[:500], detail=f.get("description", ""), owasp=owasp,
            evidence={"template": f.get("template"), "matched_at": where, "tags": tags},
            reference=(f.get("reference") or [""])[0][:500] if f.get("reference") else "",
        )
        count += 1
    return count
