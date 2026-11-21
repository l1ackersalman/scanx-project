"""
Retest one finding: re-run just the check that produced it, for that host only.
If the issue is gone the finding becomes Fixed; if it is still there it stays
(or goes back to) Open. A note with the date is added either way.
"""
from __future__ import annotations

import socket
import urllib.request

from django.utils import timezone

from .. import scope
from ..models import Finding
from . import USER_AGENT
from .active import _fetch_text, mask, secrets_in, tool
from .passive import email_findings, takeover_finding, tls_finding


class CannotRetest(Exception):
    pass


def _reachable(url: str) -> bool:
    try:
        req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=8) as resp:
            return resp.status < 400
    except Exception:
        return False


def _still_present(f: Finding) -> tuple[bool, str]:
    ev = f.evidence or {}
    if f.source == Finding.Source.EMAIL:
        present = any(item["fingerprint"] == f.fingerprint for item in email_findings(f.scan.domain))
        return present, "DNS records re-checked."
    if f.source == Finding.Source.TLS:
        host = f.host
        got = tls_finding(host)
        return bool(got and f"tls:{got['kind']}:{host}" == f.fingerprint), "Certificate re-checked."
    if f.source == Finding.Source.TAKEOVER:
        return takeover_finding(f.host) is not None, "CNAME re-checked."
    if f.source == Finding.Source.HISTORY:
        live = [u["url"] for u in ev.get("urls", [])[:20] if _reachable(u["url"])]
        if live:
            f.evidence = {**ev, "still_reachable": live}
            if f.severity in ("low", "info"):
                f.severity = "medium"  # confirmed reachable: more serious than just archived
        return bool(live), f"{len(live)} archived URL{'s' if len(live) != 1 else ''} still reachable."
    if f.source == Finding.Source.PORTS:
        host, port = ev.get("host"), ev.get("port")
        if not host or not port:
            raise CannotRetest("This finding has no host/port to check.")
        try:
            with socket.create_connection((host, int(port)), timeout=5):
                return True, f"Port {port} still accepts connections."
        except OSError:
            return False, f"Port {port} no longer accepts connections."
    if f.source == Finding.Source.JS:
        if f.fingerprint == "js:endpoints":
            raise CannotRetest("Endpoint lists are informational; run the JavaScript analysis again instead.")
        try:
            text = _fetch_text(ev.get("file", ""))
        except Exception:
            return False, "The JavaScript file is no longer reachable."
        present = any(mask(value) == ev.get("masked") for _, value, _ in secrets_in(text))
        return present, "JavaScript file re-downloaded and checked."
    if f.source == Finding.Source.NUCLEI:
        binary = tool("nuclei")
        target = ev.get("matched_at") or f.host
        if not binary or not ev.get("template") or not target:
            raise CannotRetest("nuclei or the template id is missing.")
        import subprocess
        out = subprocess.run([binary, "-id", ev["template"], "-u", target, "-jsonl", "-silent", "-nc", "-ni", "-duc",
                              "-timeout", "10"], capture_output=True, text=True, timeout=180).stdout
        return bool(out.strip()), f"nuclei template {ev['template']} re-run."
    if f.source == Finding.Source.CVE:
        raise CannotRetest("CVE findings come from the detected version. Scan the domain again to see if it was upgraded.")
    raise CannotRetest("This kind of finding can't be retested.")


def retest(finding: Finding) -> tuple[bool, str]:
    """Returns (still_present, message) and updates the finding."""
    if finding.source in (Finding.Source.PORTS, Finding.Source.JS, Finding.Source.NUCLEI):
        allowed, reason = scope.check(finding.scan.program, finding.host)
        if not allowed:
            raise CannotRetest(reason)
    present, how = _still_present(finding)
    stamp = timezone.now()
    if present:
        message = f"Still present. {how}"
        if finding.status == Finding.Status.FIXED:
            finding.status = Finding.Status.OPEN
    else:
        message = f"No longer detected — marked Fixed. {how}"
        finding.status = Finding.Status.FIXED
    finding.notes = (finding.notes + f"\n[{stamp:%Y-%m-%d %H:%M}] Retest: {message}").strip()
    finding.last_checked_at = stamp
    finding.save()
    return present, message
