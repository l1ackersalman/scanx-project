"""
Passive checks: email security (SPF/DMARC), TLS certificates, subdomain
takeover (dangling CNAMEs) and archived sensitive URLs (Wayback Machine).
They only use DNS, a normal TLS handshake and a public archive.
"""
from __future__ import annotations

import logging
import re
import socket
import ssl
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone as dt_tz

from django.conf import settings

from .. import scope
from ..models import Finding, Scan
from . import cve, fetch_json, save_finding

logger = logging.getLogger(__name__)

MAX_TLS_HOSTS = 60
MAX_TAKEOVER_HOSTS = 1500
DNS_TIMEOUT = 3.0

# Services where a CNAME pointing at an unclaimed name can be taken over
# (subset of the community "can-i-take-over-xyz" list).
TAKEOVER_SERVICES = {
    "s3.amazonaws.com": "AWS S3", "s3-website": "AWS S3 website", "cloudfront.net": "AWS CloudFront",
    "elasticbeanstalk.com": "AWS Elastic Beanstalk", "azurewebsites.net": "Azure App Service",
    "cloudapp.net": "Azure Cloud Services", "cloudapp.azure.com": "Azure VM",
    "trafficmanager.net": "Azure Traffic Manager", "blob.core.windows.net": "Azure Blob Storage",
    "azureedge.net": "Azure CDN", "herokuapp.com": "Heroku", "herokudns.com": "Heroku",
    "github.io": "GitHub Pages", "gitlab.io": "GitLab Pages", "bitbucket.io": "Bitbucket",
    "netlify.app": "Netlify", "netlify.com": "Netlify", "vercel.app": "Vercel", "surge.sh": "Surge",
    "ghost.io": "Ghost", "myshopify.com": "Shopify", "readme.io": "ReadMe", "pantheonsite.io": "Pantheon",
    "wpengine.com": "WP Engine", "zendesk.com": "Zendesk", "helpscoutdocs.com": "Help Scout",
    "unbouncepages.com": "Unbounce", "cargocollective.com": "Cargo", "fly.dev": "Fly.io",
    "webflow.io": "Webflow", "strikingly.com": "Strikingly", "smartling.com": "Smartling",
}

HISTORY_PATTERN = (
    r".*\.(sql|bak|backup|old|orig|zip|tar|tgz|gz|rar|7z|env|log|conf|config|ini|ya?ml|pem|key|"
    r"swp|db|sqlite3?|mdb|csv|xlsx?|dump)$|.*(/\.git/|/\.svn/|wp-config|phpinfo|/backup/|/\.env).*"
)


def _resolver():
    import dns.resolver
    r = dns.resolver.Resolver()
    r.timeout = r.lifetime = DNS_TIMEOUT
    return r


def _txt(name: str) -> list[str]:
    import dns.exception
    import dns.resolver
    try:
        answers = _resolver().resolve(name, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
        return []
    return ["".join(part.decode(errors="replace") for part in r.strings) for r in answers]


# ---------------------------------------------------------------------------
# Email (SPF / DMARC)
# ---------------------------------------------------------------------------

def email_findings(domain: str) -> list[dict]:
    """Pure analysis, returns [{severity, title, fingerprint, detail, evidence}] (used by retest too)."""
    out = []
    spf = [t for t in _txt(domain) if t.lower().startswith("v=spf1")]
    if not spf:
        out.append({"severity": "medium", "title": "No SPF record", "fingerprint": "email:spf:missing",
                    "detail": "Without SPF, anyone can send mail that claims to come from this domain. "
                              "Add a TXT record, e.g. “v=spf1 -all” for a domain that sends no mail."})
    elif len(spf) > 1:
        out.append({"severity": "medium", "title": "Multiple SPF records", "fingerprint": "email:spf:multiple",
                    "detail": "More than one SPF record makes SPF invalid (PermError). Merge them into one.",
                    "evidence": {"records": spf}})
    else:
        record = spf[0].lower()
        if "+all" in record.split():
            out.append({"severity": "high", "title": "SPF allows every sender (+all)", "fingerprint": "email:spf:plusall",
                        "detail": "“+all” authorises the whole internet to send as this domain.", "evidence": {"record": spf[0]}})
        elif "?all" in record.split() or not re.search(r"[-~?+]all\b", record):
            out.append({"severity": "low", "title": "SPF does not reject unknown senders", "fingerprint": "email:spf:weak",
                        "detail": "The SPF record ends without “-all” or “~all”, so spoofed mail is not flagged.",
                        "evidence": {"record": spf[0]}})
    dmarc = [t for t in _txt(f"_dmarc.{domain}") if t.lower().startswith("v=dmarc1")]
    if not dmarc:
        out.append({"severity": "medium", "title": "No DMARC record", "fingerprint": "email:dmarc:missing",
                    "detail": "Without DMARC, receiving mail servers have no policy for spoofed mail from this "
                              "domain, which makes phishing easier. Start with “v=DMARC1; p=none; rua=mailto:…” "
                              "and move to p=quarantine or p=reject."})
    else:
        policy = re.search(r"\bp=(\w+)", dmarc[0].lower())
        if policy and policy.group(1) == "none":
            out.append({"severity": "low", "title": "DMARC policy is “none” (monitor only)",
                        "fingerprint": "email:dmarc:none",
                        "detail": "Spoofed mail is reported but still delivered. Move to p=quarantine or p=reject.",
                        "evidence": {"record": dmarc[0]}})
    return out


def run_email(scan: Scan) -> str:
    items = email_findings(scan.domain)
    for f in items:
        save_finding(scan, Finding.Source.EMAIL, f["severity"], f["title"], f["fingerprint"], host=scan.domain,
                     detail=f["detail"], evidence=f.get("evidence", {}))
    return f"{len(items)} email issue{'s' if len(items) != 1 else ''}."


# ---------------------------------------------------------------------------
# TLS certificates
# ---------------------------------------------------------------------------

def tls_finding(host: str) -> dict | None:
    """Problem with the host's certificate, or None if it is fine (used by retest too)."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
    except ssl.SSLCertVerificationError as e:
        msg = (e.verify_message or str(e)).lower()
        if "expired" in msg:
            return {"severity": "high", "title": "TLS certificate has expired", "kind": "expired", "detail": e.verify_message}
        if "self-signed" in msg or "self signed" in msg:
            return {"severity": "medium", "title": "Self-signed TLS certificate", "kind": "selfsigned", "detail": e.verify_message}
        if "hostname" in msg or "mismatch" in msg:
            return {"severity": "medium", "title": "TLS certificate does not match the host name", "kind": "mismatch", "detail": e.verify_message}
        return {"severity": "medium", "title": "Untrusted TLS certificate", "kind": "untrusted", "detail": e.verify_message}
    except (OSError, ssl.SSLError):
        return None  # not reachable over TLS right now: nothing to judge
    expires = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt_tz.utc)
    days = (expires - datetime.now(dt_tz.utc)).days
    if days < 7:
        return {"severity": "high", "title": f"TLS certificate expires in {max(days, 0)} days", "kind": "expiring",
                "detail": f"Expires {expires:%Y-%m-%d}. Renew it now.", "expires": expires.isoformat()}
    if days < 21:
        return {"severity": "medium", "title": f"TLS certificate expires in {days} days", "kind": "expiring",
                "detail": f"Expires {expires:%Y-%m-%d}. Check that automatic renewal works.", "expires": expires.isoformat()}
    return None


def run_tls(scan: Scan) -> str:
    hosts = sorted({scope.host_of(e.get("url", "")) for e in scan.httpx_results or []
                    if (e.get("url") or "").startswith("https://")})[:MAX_TLS_HOSTS]
    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(lambda h: (h, tls_finding(h)), hosts))
    issues = 0
    for host, f in results:
        if f:
            save_finding(scan, Finding.Source.TLS, f["severity"], f["title"], f"tls:{f['kind']}:{host}", host=host,
                         detail=f["detail"] or "", evidence={k: v for k, v in f.items() if k in ("expires", "kind")})
            issues += 1
    return f"{len(hosts)} HTTPS host{'s' if len(hosts) != 1 else ''} checked, {issues} certificate issue{'s' if issues != 1 else ''}."


# ---------------------------------------------------------------------------
# Subdomain takeover (dangling CNAMEs)
# ---------------------------------------------------------------------------

def takeover_finding(host: str) -> dict | None:
    """A dangling CNAME on this host, or None (used by retest too)."""
    import dns.exception
    import dns.resolver
    resolver = _resolver()
    try:
        answer = resolver.resolve(host, "CNAME")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
        return None
    target = str(answer[0].target).rstrip(".").lower()
    service = next((name for suffix, name in TAKEOVER_SERVICES.items() if suffix in target), None)
    try:
        resolver.resolve(target, "A")
        return None  # target exists: not dangling
    except dns.resolver.NXDOMAIN:
        pass
    except (dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
        return None  # can't tell; don't guess
    if service:
        return {"severity": "high", "title": f"Possible subdomain takeover ({service})", "target": target,
                "detail": f"{host} points (CNAME) to {target}, which does not exist. Anyone who registers that name "
                          f"on {service} can serve content on {host}. Remove the CNAME or reclaim the resource."}
    return {"severity": "medium", "title": "Dangling CNAME", "target": target,
            "detail": f"{host} points (CNAME) to {target}, which does not exist. If that name can be registered by "
                      "someone else, they control content on this subdomain. Remove the stale record."}


def _subdomains(scan: Scan) -> list[str]:
    names = set()
    path = settings.SCANX_DATA_DIR / str(scan.id) / scan.domain / "alldomains.txt"
    if path.is_file():
        names.update(line.strip().lower() for line in path.read_text(errors="replace").splitlines() if line.strip())
    names.update(scope.host_of(e.get("url", "")) for e in scan.httpx_results or [])
    return sorted(n for n in names if n and (n == scan.domain or n.endswith("." + scan.domain)))[:MAX_TAKEOVER_HOSTS]


def run_takeover(scan: Scan) -> str:
    names = _subdomains(scan)
    with ThreadPoolExecutor(max_workers=30) as pool:
        results = list(pool.map(lambda h: (h, takeover_finding(h)), names))
    hits = 0
    for host, f in results:
        if f:
            save_finding(scan, Finding.Source.TAKEOVER, f["severity"], f["title"], f"takeover:{host}", host=host,
                         detail=f["detail"], evidence={"cname": f["target"]},
                         reference="https://github.com/EdOverflow/can-i-take-over-xyz")
            hits += 1
    return f"{len(names)} subdomain{'s' if len(names) != 1 else ''} checked, {hits} dangling CNAME{'s' if hits != 1 else ''}."


# ---------------------------------------------------------------------------
# Archived sensitive URLs (Wayback Machine)
# ---------------------------------------------------------------------------

def run_history(scan: Scan) -> str:
    params = urllib.parse.urlencode({
        "url": f"*.{scan.domain}/*", "output": "json", "fl": "original,timestamp", "collapse": "urlkey",
        "limit": "300", "filter": f"original:{HISTORY_PATTERN}",
    })
    try:
        rows = fetch_json(f"https://web.archive.org/cdx/search/cdx?{params}", timeout=60)
    except Exception as e:
        return f"Wayback Machine unavailable ({type(e).__name__})."
    by_host: dict[str, list] = {}
    for original, timestamp in (rows[1:] if rows else []):
        host = scope.host_of(original)
        if host == scan.domain or host.endswith("." + scan.domain):
            by_host.setdefault(host, []).append({"url": original, "archived": timestamp[:8]})
    for host, urls in by_host.items():
        save_finding(
            scan, Finding.Source.HISTORY, "low", f"Archived sensitive-looking URLs on {host} ({len(urls)})",
            f"history:{host}", host=host, evidence={"urls": urls[:50]},
            reference=f"https://web.archive.org/web/*/{host}/*",
            detail="The Wayback Machine has archived URLs that look like backups, configs, logs or dumps. They "
                   "may no longer exist — use Retest to see if any are still reachable, and remove them if so.",
        )
    total = sum(len(v) for v in by_host.values())
    return f"{total} archived sensitive-looking URL{'s' if total != 1 else ''} on {len(by_host)} host{'s' if len(by_host) != 1 else ''}."


def run_all(scan: Scan) -> dict:
    """Run every passive check; one failing check doesn't stop the others."""
    from django.utils import timezone
    from . import close_unseen

    detail = {}
    for name, fn in (("cve", cve.run), ("email", run_email), ("tls", run_tls),
                     ("takeover", run_takeover), ("history", run_history)):
        started = timezone.now()
        try:
            detail[name] = fn(scan)
        except Exception as e:
            logger.exception("Passive check %s failed for scan %s", name, scan.id)
            detail[name] = f"Failed ({type(e).__name__})."
            continue  # a failed check proves nothing: don't close its findings
        if name == "history" and detail[name].startswith("Wayback Machine unavailable"):
            continue
        closed = close_unseen(scan, name, started)
        if closed:
            detail[name] += f" {closed} earlier finding{'s' if closed != 1 else ''} no longer present (marked Fixed)."
    return detail
