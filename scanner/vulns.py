"""
Vulnerability checks with nuclei (ProjectDiscovery) against a completed scan's
live web hosts. This is ACTIVE testing, so:

  * a run needs an explicit "I'm authorized to test these hosts" confirmation;
  * only safe templates: dos / intrusive / fuzz / brute-force are excluded;
  * interactsh (out-of-band callbacks to a third-party server) is disabled;
  * requests are rate-limited and the run is time-limited (whole process group killed).

The worker calls process_next_vulnscan(); results land in VulnScan.findings.
"""
from __future__ import annotations

import json
import logging
import os
import shutil
import signal
import subprocess
from pathlib import Path

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from .models import Scan, VulnScan

logger = logging.getLogger(__name__)

SEVERITIES = "low,medium,high,critical"
EXCLUDED_TAGS = "dos,intrusive,fuzz,fuzzing,bruteforce,brute-force"
MAX_FINDINGS = 500


def nuclei_path() -> str | None:
    """Find nuclei in PATH, TOOLS_PATH or ~/go/bin."""
    extra = [p for p in (settings.TOOLS_PATH or "").split(":") if p] + [str(Path.home() / "go" / "bin")]
    return shutil.which("nuclei", path=os.pathsep.join([os.environ.get("PATH", "")] + extra))


def availability(scan: Scan) -> dict:
    info = {"ok": False, "reason": ""}
    if scan.status != Scan.Status.COMPLETED:
        info["reason"] = "Only completed scans can be checked."
    elif not scan.httpx_results:
        info["reason"] = "This scan has no live web hosts to check."
    elif not nuclei_path():
        info["reason"] = "nuclei isn't installed on this server."
    elif scan.vulnscans.filter(status__in=[VulnScan.Status.QUEUED, VulnScan.Status.RUNNING]).exists():
        info["reason"] = "A vulnerability check for this scan is already running."
    else:
        info["ok"] = True
    return info


def queue(scan: Scan, requested_from: str | None) -> VulnScan:
    return VulnScan.objects.create(scan=scan, authorized_confirmed=True, requested_from=requested_from)


def recover_interrupted():
    VulnScan.objects.filter(status=VulnScan.Status.RUNNING).update(
        status=VulnScan.Status.FAILED, error_message="Interrupted: the worker restarted. Run the check again.",
        completed_at=timezone.now(),
    )


def process_next_vulnscan() -> bool:
    with transaction.atomic():
        job = (VulnScan.objects.select_for_update(skip_locked=True).select_related("scan")
               .filter(status=VulnScan.Status.QUEUED).order_by("created_at").first())
        if not job:
            return False
        job.status = VulnScan.Status.RUNNING
        job.started_at = timezone.now()
        job.save(update_fields=["status", "started_at"])
    try:
        run(job)
    except Exception as e:
        logger.exception("Vulnerability check %s failed", job.id)
        job.status = VulnScan.Status.FAILED
        job.error_message = f"The check stopped unexpectedly ({type(e).__name__})."
        job.completed_at = timezone.now()
        job.save(update_fields=["status", "error_message", "completed_at"])
    return True


def _targets(scan: Scan) -> list[str]:
    from . import scope
    urls = []
    for entry in scan.httpx_results or []:
        url = (entry.get("url") or "").strip()
        if url.startswith(("http://", "https://")) and url not in urls:
            urls.append(url)
    urls, _ = scope.filter_urls(scan.program, urls)  # never test out-of-scope hosts
    return urls[: settings.NUCLEI_MAX_TARGETS]


def parse_jsonl(text: str) -> list[dict]:
    findings = []
    for line in text.splitlines():
        try:
            item = json.loads(line)
        except ValueError:
            continue
        info = item.get("info") or {}
        ref = info.get("reference") or []
        findings.append({
            "template": item.get("template-id") or item.get("templateID") or "",
            "name": info.get("name") or item.get("template-id") or "Finding",
            "severity": str(info.get("severity") or "info").lower(),
            "host": item.get("host") or "",
            "matched_at": item.get("matched-at") or item.get("matched") or "",
            "description": (info.get("description") or "").strip()[:600],
            "reference": (ref if isinstance(ref, list) else [ref])[:3],
            "tags": info.get("tags") if isinstance(info.get("tags"), list) else
                    [t.strip() for t in str(info.get("tags") or "").split(",") if t.strip()],
        })
        if len(findings) >= MAX_FINDINGS:
            break
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: order.get(f["severity"], 5))
    return findings


def run(job: VulnScan):
    scan = job.scan
    binary = nuclei_path()
    if not binary:
        raise RuntimeError("nuclei not installed")
    targets = _targets(scan)
    workdir = settings.SCANX_DATA_DIR / str(scan.id) / "nuclei"
    workdir.mkdir(parents=True, exist_ok=True)
    targets_file = workdir / f"{job.id}-targets.txt"
    out_file = workdir / f"{job.id}.jsonl"
    targets_file.write_text("\n".join(targets) + "\n")
    job.targets = len(targets)
    job.save(update_fields=["targets"])

    cmd = [
        binary, "-l", str(targets_file), "-jsonl", "-o", str(out_file),
        "-severity", SEVERITIES, "-exclude-tags", EXCLUDED_TAGS,
        "-pt", "http",          # targets are web hosts: skip dns/network/ssl/file templates
        "-ss", "host-spray",    # spread requests across hosts instead of hammering one
        "-rate-limit", str(settings.NUCLEI_RATE_LIMIT), "-timeout", "10", "-retries", "1",
        "-ni",        # no interactsh: no callbacks to a third-party server
        "-duc",       # no update check at runtime
        "-silent", "-nc",
    ]
    logger.info("Running nuclei on %d targets for scan %s", len(targets), scan.id)
    proc = subprocess.Popen(cmd, cwd=str(workdir), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                            start_new_session=True, text=True, errors="replace")
    timed_out = False
    try:
        _, stderr = proc.communicate(timeout=settings.NUCLEI_TIMEOUT)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        _, stderr = proc.communicate()

    job.findings = parse_jsonl(out_file.read_text(errors="replace")) if out_file.exists() else []
    job.completed_at = timezone.now()
    if timed_out:
        job.status = VulnScan.Status.COMPLETED if job.findings else VulnScan.Status.FAILED
        job.error_message = f"Stopped after {settings.NUCLEI_TIMEOUT} s; results may be partial."
    elif proc.returncode not in (0, None) and not job.findings:
        job.status = VulnScan.Status.FAILED
        job.error_message = (stderr or "").strip().splitlines()[-1][:300] if (stderr or "").strip() else \
            f"nuclei exited with code {proc.returncode}."
    else:
        job.status = VulnScan.Status.COMPLETED
    job.save(update_fields=["findings", "completed_at", "status", "error_message"])
    if job.findings:
        from .checks import import_nuclei
        import_nuclei(job)  # make them triageable alongside the other findings
