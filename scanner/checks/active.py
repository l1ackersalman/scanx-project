"""
Active checks (explicit authorization required, scope rules enforced):
  ports — naabu: ~70 common + risky TCP ports, connect scan, CDN hosts excluded
  js    — katana crawl → API endpoints + leaked secrets in JavaScript files
"""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import signal
import subprocess
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from django.conf import settings

from .. import scope
from ..models import Finding, Scan
from . import USER_AGENT, save_finding

logger = logging.getLogger(__name__)

PORTS_TIMEOUT = 900
JS_TIMEOUT = 600
MAX_JS_FILES = 80
MAX_JS_BYTES = 2_000_000

# Port → (severity, service, why it matters)
RISKY_PORTS = {
    21: ("medium", "FTP", "Often allows clear-text logins or anonymous access."),
    22: ("low", "SSH", "Remote shell; make sure passwords are disabled and access is restricted."),
    23: ("high", "Telnet", "Clear-text remote login; should never be internet-facing."),
    25: ("low", "SMTP", "Mail server; check it is not an open relay."),
    445: ("high", "SMB", "Windows file sharing; frequent target of worms and ransomware."),
    139: ("high", "NetBIOS", "Windows file sharing; should not be internet-facing."),
    1433: ("high", "MS SQL Server", "Database directly reachable from the internet."),
    1521: ("high", "Oracle DB", "Database directly reachable from the internet."),
    2375: ("critical", "Docker API (no TLS)", "Unauthenticated Docker API gives full control of the host."),
    3306: ("high", "MySQL", "Database directly reachable from the internet."),
    3389: ("high", "RDP", "Remote desktop; a top target for brute-force and exploits."),
    5432: ("high", "PostgreSQL", "Database directly reachable from the internet."),
    5900: ("high", "VNC", "Remote desktop, often weakly protected."),
    5984: ("high", "CouchDB", "Database API reachable from the internet."),
    6379: ("high", "Redis", "Often runs without authentication."),
    6443: ("medium", "Kubernetes API", "Cluster control plane exposed."),
    9200: ("high", "Elasticsearch", "Often exposes all indexed data without authentication."),
    10250: ("high", "Kubelet", "Kubernetes node API; can allow command execution."),
    11211: ("high", "Memcached", "No authentication; abused for DDoS amplification."),
    27017: ("high", "MongoDB", "Database directly reachable from the internet."),
}
WEB_PORTS = {80, 443}
# Common services + every risky port above (a generic "top 100" misses Redis, Docker, Kubelet…)
PORT_LIST = ",".join(str(p) for p in sorted(set(RISKY_PORTS) | {
    80, 443, 53, 110, 111, 135, 143, 389, 465, 587, 636, 873, 993, 995, 1080, 1883, 2049, 2181, 2379,
    3000, 4443, 5000, 5601, 5672, 5985, 5986, 6000, 7001, 8000, 8008, 8080, 8081, 8088, 8443, 8888,
    9000, 9090, 9092, 9100, 9300, 15672, 50000}))

SECRET_PATTERNS = [
    ("AWS access key ID", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "high"),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "medium"),
    ("Stripe live secret key", re.compile(r"\b(sk|rk)_live_[0-9a-zA-Z]{24,}\b"), "critical"),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"), "high"),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "critical"),
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), "critical"),
    ("SendGrid API key", re.compile(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"), "high"),
]
ENDPOINT_HINT = re.compile(r"/(api|v[0-9]+|graphql|rest|admin|internal|auth|oauth|token|upload)(/|\?|$)", re.I)


def tool(name: str) -> str | None:
    extra = [p for p in (settings.TOOLS_PATH or "").split(":") if p] + [str(Path.home() / "go" / "bin")]
    return shutil.which(name, path=os.pathsep.join([os.environ.get("PATH", "")] + extra))


def _run(cmd: list[str], timeout: int, cwd: Path) -> tuple[str, bool]:
    """Run a tool in its own process group; returns (stdout, timed_out)."""
    proc = subprocess.Popen(cmd, cwd=str(cwd), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            text=True, errors="replace", start_new_session=True)
    try:
        out, _ = proc.communicate(timeout=timeout)
        return out, False
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        out, _ = proc.communicate()
        return out, True


def _workdir(scan: Scan, name: str) -> Path:
    d = settings.SCANX_DATA_DIR / str(scan.id) / name
    d.mkdir(parents=True, exist_ok=True)
    return d


def in_scope_hosts(scan: Scan) -> tuple[list[str], int]:
    hosts = sorted({scope.host_of(e.get("url", "")) for e in scan.httpx_results or [] if e.get("url")})
    return scope.filter_urls(scan.program, hosts)


def mask(secret: str) -> str:
    return secret if len(secret) <= 10 else f"{secret[:6]}…{secret[-4:]}"


# ---------------------------------------------------------------------------
# Ports
# ---------------------------------------------------------------------------

def port_finding(host: str, port: int) -> tuple[str, str, str]:
    sev, service, why = RISKY_PORTS.get(port, ("info", f"port {port}", "Unexpected open port; confirm it is meant to be public."))
    return sev, f"Open port {port} ({service}) on {host}", why


def run_ports(scan: Scan) -> dict:
    binary = tool("naabu")
    if not binary:
        raise RuntimeError("naabu is not installed")
    hosts, skipped = in_scope_hosts(scan)
    if not hosts:
        return {"ports": "No in-scope hosts to scan."}
    work = _workdir(scan, "ports")
    (work / "hosts.txt").write_text("\n".join(hosts) + "\n")
    out, timed_out = _run([binary, "-list", "hosts.txt", "-p", PORT_LIST, "-scan-type", "c", "-ec",
                           "-rate", "300", "-timeout", "2000", "-retries", "1", "-json", "-silent", "-duc"],
                          PORTS_TIMEOUT, work)
    opened = 0
    for line in out.splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        host = (row.get("host") or row.get("ip") or "").lower()
        port = int(row.get("port") or 0)
        if not host or not port or port in WEB_PORTS:
            continue
        sev, title, why = port_finding(host, port)
        save_finding(scan, Finding.Source.PORTS, sev, title, f"ports:{host}:{port}", host=f"{host}:{port}",
                     detail=why, evidence={"host": host, "ip": row.get("ip"), "port": port})
        opened += 1
    note = f"{len(hosts)} host{'s' if len(hosts) != 1 else ''} scanned, {opened} non-web open port{'s' if opened != 1 else ''}."
    if skipped:
        note += f" {skipped} out-of-scope host{'s' if skipped != 1 else ''} skipped."
    if timed_out:
        note += " Stopped at the time limit; results may be partial."
    return {"ports": note}


# ---------------------------------------------------------------------------
# JavaScript: endpoints + secrets
# ---------------------------------------------------------------------------

def _fetch_text(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=12) as resp:
        return resp.read(MAX_JS_BYTES).decode("utf-8", errors="replace")


def secrets_in(text: str) -> list[tuple[str, str, str]]:
    found = []
    for name, pattern, severity in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            found.append((name, match.group(0), severity))
    return found


def run_js(scan: Scan) -> dict:
    binary = tool("katana")
    if not binary:
        raise RuntimeError("katana is not installed")
    urls = [e.get("url") for e in scan.httpx_results or [] if (e.get("url") or "").startswith("http")]
    urls, skipped = scope.filter_urls(scan.program, urls)
    if not urls:
        return {"js": "No in-scope web hosts to crawl."}
    work = _workdir(scan, "js")
    (work / "urls.txt").write_text("\n".join(urls[:100]) + "\n")
    out, timed_out = _run([binary, "-list", "urls.txt", "-d", "2", "-jc", "-jsonl", "-silent", "-nc",
                           "-rl", "20", "-c", "5", "-timeout", "10", "-ct", "300", "-fs", "rdn"], JS_TIMEOUT, work)
    endpoints, js_files = set(), set()
    for line in out.splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        endpoint = ((row.get("request") or {}).get("endpoint") or "").strip()
        host = scope.host_of(endpoint)
        # Only the scanned domain (third-party CDNs/sites are never fetched) and only in scope
        if not endpoint or not (host == scan.domain or host.endswith("." + scan.domain)) \
                or not scope.check(scan.program, endpoint)[0]:
            continue
        path = endpoint.split("?", 1)[0].lower()
        if path.endswith(".js"):
            js_files.add(endpoint)
        elif ENDPOINT_HINT.search(endpoint) or "?" in endpoint:
            endpoints.add(endpoint)
    js_list = sorted(js_files)[:MAX_JS_FILES]

    def scan_file(url):
        try:
            return url, secrets_in(_fetch_text(url))
        except Exception:
            return url, []

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(scan_file, js_list))
    leaks = 0
    for url, found in results:
        for name, value, severity in found:
            save_finding(
                scan, Finding.Source.JS, severity, f"{name} exposed in JavaScript", f"js:secret:{name}:{url}:{mask(value)}",
                host=url[:500], owasp="A02:2021 Cryptographic Failures",
                detail=f"A value that looks like a {name} ({mask(value)}) is in a public JavaScript file. "
                       "If it is real and not meant to be public, revoke it now and move it server-side."
                       + (" Google API keys are often public by design — check that it is restricted." if name == "Google API key" else ""),
                evidence={"file": url, "pattern": name, "masked": mask(value)},
            )
            leaks += 1
    if endpoints:
        sample = sorted(endpoints)[:100]
        save_finding(
            scan, Finding.Source.JS, "info", f"{len(endpoints)} API endpoint{'s' if len(endpoints) != 1 else ''} discovered",
            "js:endpoints", host=scan.domain, evidence={"endpoints": sample},
            detail="Endpoints found by crawling the sites and their JavaScript. Review them for missing "
                   "authentication, IDOR and excessive data exposure.",
        )
    note = (f"Crawled {len(urls[:100])} site{'s' if len(urls[:100]) != 1 else ''}: {len(endpoints)} endpoint"
            f"{'s' if len(endpoints) != 1 else ''}, {len(js_list)} JavaScript file{'s' if len(js_list) != 1 else ''} checked, "
            f"{leaks} possible secret{'s' if leaks != 1 else ''}.")
    if skipped:
        note += f" {skipped} out-of-scope host{'s' if skipped != 1 else ''} skipped."
    if timed_out:
        note += " Stopped at the time limit; results may be partial."
    return {"js": note}
