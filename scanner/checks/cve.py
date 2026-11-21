"""
CVE enrichment: product versions seen by httpx → known CVEs (NVD), whether they
are actively exploited (CISA KEV) and how likely exploitation is (FIRST EPSS).

All three are free public sources and need no API key. NVD allows ~5 requests
per 30 s without a key, so results are cached and requests are spaced out.
"""
from __future__ import annotations

import logging
import re
import time
import urllib.parse
from datetime import timedelta

from django.utils import timezone

from ..models import CveCache, Finding, Scan
from . import fetch_json, save_finding, severity_from_cvss

logger = logging.getLogger(__name__)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_DELAY = 6.5          # seconds between NVD calls (public rate limit)
CACHE_TTL = timedelta(days=1)
MAX_CVES_PER_PRODUCT = 25

# Technology names as httpx/wappalyzer reports them → (CPE vendor, CPE product)
TECH_CPE = {
    "php": ("php", "php"),
    "nginx": ("f5", "nginx"),
    "apache http server": ("apache", "http_server"),
    "apache": ("apache", "http_server"),
    "apache tomcat": ("apache", "tomcat"),
    "microsoft iis": ("microsoft", "internet_information_services"),
    "iis": ("microsoft", "internet_information_services"),
    "openssl": ("openssl", "openssl"),
    "openssh": ("openbsd", "openssh"),
    "wordpress": ("wordpress", "wordpress"),
    "drupal": ("drupal", "drupal"),
    "jquery": ("jquery", "jquery"),
    "jquery ui": ("jqueryui", "jquery_ui"),
    "bootstrap": ("getbootstrap", "bootstrap"),
    "lodash": ("lodash", "lodash"),
    "moment.js": ("momentjs", "moment"),
    "express": ("expressjs", "express"),
    "node.js": ("nodejs", "node.js"),
    "django": ("djangoproject", "django"),
    "laravel": ("laravel", "framework"),
    "ruby on rails": ("rubyonrails", "rails"),
    "grafana": ("grafana", "grafana"),
    "jenkins": ("jenkins", "jenkins"),
    "gitlab": ("gitlab", "gitlab"),
    "phpmyadmin": ("phpmyadmin", "phpmyadmin"),
    "litespeed": ("litespeedtech", "litespeed_web_server"),
    "openresty": ("openresty", "openresty"),
    "exim": ("exim", "exim"),
    "vue.js": ("vuejs", "vue.js"),
    "angularjs": ("angularjs", "angular.js"),
}
VERSION_RE = re.compile(r"^\d+(?:\.\d+){0,3}[a-z0-9.\-]*$", re.I)


def products_in(scan: Scan) -> dict[tuple, set]:
    """{(name, version, vendor, product): {hosts}} for versioned technologies we can map."""
    found: dict[tuple, set] = {}
    for entry in scan.httpx_results or []:
        url = entry.get("url") or ""
        for tech in entry.get("tech") or []:
            name, _, version = str(tech).partition(":")
            key = name.strip().lower()
            version = version.strip()
            if key in TECH_CPE and version and VERSION_RE.match(version):
                vendor, product = TECH_CPE[key]
                found.setdefault((name.strip(), version, vendor, product), set()).add(url)
    return found


def _cached(key: str):
    row = CveCache.objects.filter(key=key, fetched_at__gte=timezone.now() - CACHE_TTL).first()
    return row.data if row else None


def _store(key: str, data):
    CveCache.objects.update_or_create(key=key, defaults={"data": data})


def kev_ids() -> set[str]:
    data = _cached("kev")
    if data is None:
        try:
            feed = fetch_json(KEV_URL, timeout=40)
            data = {"ids": [v["cveID"] for v in feed.get("vulnerabilities", [])]}
            _store("kev", data)
        except Exception as e:
            logger.warning("KEV feed unavailable: %s", e)
            return set()
    return set(data.get("ids", []))


def epss_scores(cve_ids: list[str]) -> dict[str, float]:
    scores, missing = {}, []
    for cve in cve_ids:
        hit = _cached(f"epss:{cve}")
        if hit is not None:
            scores[cve] = hit.get("epss")
        else:
            missing.append(cve)
    for i in range(0, len(missing), 80):
        batch = missing[i:i + 80]
        try:
            data = fetch_json(f"{EPSS_URL}?cve={','.join(batch)}")
            got = {row["cve"]: float(row["epss"]) for row in data.get("data", [])}
        except Exception as e:
            logger.warning("EPSS unavailable: %s", e)
            got = {}
        for cve in batch:
            scores[cve] = got.get(cve)
            _store(f"epss:{cve}", {"epss": got.get(cve)})
    return scores


def _ver(text: str) -> tuple:
    return tuple(int(p) for p in re.findall(r"\d+", text)[:4])


def _cmp(a: tuple, b: tuple) -> int:
    n = max(len(a), len(b))
    a, b = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def affects(cve: dict, vendor: str, product: str, version: str) -> bool:
    """
    True only if one of the CVE's vulnerable CPE matches really covers this version:
    an exact version, or a version range that contains it. Matches with no version
    information at all ("every version") are ignored — they caused false positives
    like a 2007 PHP CVE for PHP 8.2.
    """
    want = _ver(version)
    prefix = f"cpe:2.3:a:{vendor}:{product}:"
    for config in cve.get("configurations") or []:
        for node in config.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                criteria = m.get("criteria") or ""
                if not m.get("vulnerable") or not criteria.startswith(prefix):
                    continue
                exact = criteria.split(":")[5]
                if exact not in ("*", "-", ""):
                    if _cmp(_ver(exact), want) == 0:
                        return True
                    continue
                bounds = {k: m.get(k) for k in ("versionStartIncluding", "versionStartExcluding",
                                                 "versionEndIncluding", "versionEndExcluding") if m.get(k)}
                if not bounds:
                    continue  # "all versions": too vague to trust
                ok = True
                if "versionStartIncluding" in bounds and _cmp(want, _ver(bounds["versionStartIncluding"])) < 0:
                    ok = False
                if "versionStartExcluding" in bounds and _cmp(want, _ver(bounds["versionStartExcluding"])) <= 0:
                    ok = False
                if "versionEndIncluding" in bounds and _cmp(want, _ver(bounds["versionEndIncluding"])) > 0:
                    ok = False
                if "versionEndExcluding" in bounds and _cmp(want, _ver(bounds["versionEndExcluding"])) >= 0:
                    ok = False
                if ok:
                    return True
    return False


def _cvss(cve: dict) -> float | None:
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in metrics.get(key) or []:
            score = (m.get("cvssData") or {}).get("baseScore")
            if score is not None:
                return float(score)
    return None


def nvd_cves(vendor: str, product: str, version: str, _last=[0.0]) -> list[dict]:
    """CVEs affecting vendor:product:version, from cache or NVD."""
    key = f"nvd2:{vendor}:{product}:{version}"  # v2: only version-verified CVEs are cached
    cached = _cached(key)
    if cached is not None:
        return cached.get("cves", [])
    cpe = f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
    queries = [
        {"cpeName": cpe, "isVulnerable": ""},          # exact CPE: honours version ranges
        {"virtualMatchString": f"cpe:2.3:a:{vendor}:{product}:{version}"},
    ]
    cves = []
    for params in queries:
        wait = NVD_DELAY - (time.monotonic() - _last[0])
        if wait > 0:
            time.sleep(wait)
        _last[0] = time.monotonic()
        query = "&".join(f"{k}={urllib.parse.quote(v, safe=':*')}" if v else k for k, v in params.items())
        try:
            data = fetch_json(f"{NVD_URL}?{query}&resultsPerPage=200", timeout=40)
        except Exception as e:
            logger.info("NVD query %s failed: %s", params, e)
            continue
        for item in data.get("vulnerabilities", []):
            c = item.get("cve") or {}
            if not affects(c, vendor, product, version):
                continue  # NVD matched loosely; this version isn't actually in an affected range
            desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
            cves.append({"id": c.get("id"), "cvss": _cvss(c), "description": desc[:500],
                         "published": (c.get("published") or "")[:10]})
        if cves:
            break
    cves.sort(key=lambda c: c["cvss"] or 0, reverse=True)
    _store(key, {"cves": cves})
    return cves


def run(scan: Scan) -> str:
    products = products_in(scan)
    if not products:
        return "No versioned products to look up."
    kev = kev_ids()
    total = 0
    for (name, version, vendor, product), hosts in products.items():
        cves = nvd_cves(vendor, product, version)
        keep = [c for c in cves if c["id"] in kev or (c["cvss"] or 0) >= 4.0][:MAX_CVES_PER_PRODUCT]
        scores = epss_scores([c["id"] for c in keep])
        for c in keep:
            in_kev = c["id"] in kev
            severity = "critical" if in_kev else severity_from_cvss(c["cvss"])
            host_list = sorted(hosts)
            save_finding(
                scan, Finding.Source.CVE, severity, f"{c['id']} in {name} {version}",
                f"cve:{c['id']}:{product}:{version}",
                host=host_list[0], cvss=c["cvss"], epss=scores.get(c["id"]), kev=in_kev,
                detail=c["description"], reference=f"https://nvd.nist.gov/vuln/detail/{c['id']}",
                evidence={"product": name, "version": version, "hosts": host_list, "published": c["published"],
                          "cpe": f"cpe:2.3:a:{vendor}:{product}:{version}"},
            )
            total += 1
    return f"{total} CVE finding{'s' if total != 1 else ''} across {len(products)} product version{'s' if len(products) != 1 else ''}."
