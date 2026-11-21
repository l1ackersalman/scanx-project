"""
Attack-path graph for an AI report: domain → host → finding → MITRE technique.

Built from the report's structured findings (attack_vectors) and the scan's
real hosts. Host names are only taken when they belong to the scanned domain,
so AI text can't add arbitrary nodes.
"""
import re
from urllib.parse import urlsplit

from .risk import _normalise

HOST_RE = re.compile(r"(?:https?://)?((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,})", re.I)
MITRE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
MAX_VECTORS = 40
MAX_HOSTS_PER_VECTOR = 12


def _host_of(text: str) -> str:
    text = str(text).strip()
    if "://" in text:
        return (urlsplit(text).hostname or "").lower()
    return text.lower().split("/")[0].split(":")[0]


def _hosts_in(vector: dict, domain: str) -> list[str]:
    """Hostnames a finding refers to, limited to the scanned domain."""
    found = []
    candidates = []
    for key in ("hosts", "host", "targets", "affected_hosts", "evidence"):
        value = vector.get(key)
        if isinstance(value, list):
            candidates += [str(v) for v in value]
        elif value:
            candidates.append(str(value))
    for text in candidates:
        for match in HOST_RE.findall(text):
            host = _host_of(match)
            if host == domain or host.endswith("." + domain):
                if host not in found:
                    found.append(host)
    return found[:MAX_HOSTS_PER_VECTOR]


def _techniques(vector: dict) -> list[str]:
    raw = vector.get("mitre") or vector.get("mitre_attack") or vector.get("techniques") or []
    text = " ".join(map(str, raw)) if isinstance(raw, list) else str(raw)
    seen = []
    for t in MITRE_RE.findall(text):
        if t not in seen:
            seen.append(t)
    return seen[:4]


def build_graph(report) -> dict | None:
    """{"nodes": [...], "edges": [...], "paths": [...]} or None when there is nothing to draw."""
    findings = report.findings if isinstance(report.findings, dict) else {}
    vectors = [v for v in (findings.get("attack_vectors") or []) if isinstance(v, dict)][:MAX_VECTORS]
    if not vectors:
        return None
    domain = report.scan.domain.lower()
    nodes, edges, paths = {}, [], []

    def node(node_id, label, kind, severity=""):
        if node_id not in nodes:
            nodes[node_id] = {"id": node_id, "label": label[:60], "kind": kind, "severity": severity}

    node("d", domain, "domain")
    for i, vector in enumerate(vectors):
        severity = _normalise(next((vector.get(k) for k in ("severity", "rating", "risk", "level") if vector.get(k)), None)) or "low"
        name = str(vector.get("name") or vector.get("title") or f"Finding {i + 1}")
        fid = f"f{i}"
        node(fid, name, "finding", severity)
        hosts = _hosts_in(vector, domain)
        techniques = _techniques(vector)
        if hosts:
            for host in hosts:
                hid = f"h:{host}"
                node(hid, host, "host")
                edges.append({"source": "d", "target": hid})
                edges.append({"source": hid, "target": fid})
        else:
            edges.append({"source": "d", "target": fid})
        for t in techniques:
            tid = f"t:{t}"
            node(tid, t, "technique")
            edges.append({"source": fid, "target": tid})
        paths.append({"name": name, "severity": severity, "hosts": hosts, "techniques": techniques})

    # De-duplicate edges (domain→host appears once per finding otherwise)
    unique = list({(e["source"], e["target"]): e for e in edges}.values())
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    paths.sort(key=lambda p: order.get(p["severity"], 4))
    return {"nodes": list(nodes.values()), "edges": unique, "paths": paths}
