"""Tests for security checks, findings triage/retest/exports, scope rules and list_findings."""
import json
import shutil
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from django.test import TestCase, override_settings
from django.urls import reverse

from scanner import checks, mcp_http, scope
from scanner.checks import active, cve, passive
from scanner.checks.retest import CannotRetest, retest
from scanner.models import CheckRun, Finding, Program, Scan, VulnScan


def _scan(program, hosts=None, domain="acme.test"):
    hosts = hosts if hosts is not None else [
        {"url": f"https://www.{domain}", "status": 200, "tech": ["PHP:8.1.0", "Nginx"]},
        {"url": f"https://api.{domain}", "status": 200, "tech": ["PHP:8.1.0"]},
    ]
    return Scan.objects.create(domain=domain, program=program, status=Scan.Status.COMPLETED,
                               httpx_results=hosts, live_subdomains=len(hosts), total_subdomains=len(hosts))


class ScopeTests(TestCase):
    def test_rules(self):
        p = Program(name="Acme", scope_include="acme.test\n*.acme.net  # subs only", scope_exclude="legacy.acme.test")
        self.assertTrue(scope.check(p, "acme.test")[0])
        self.assertTrue(scope.check(p, "https://api.acme.test/x")[0])
        self.assertFalse(scope.check(p, "legacy.acme.test")[0])
        self.assertFalse(scope.check(p, "old.legacy.acme.test")[0])
        self.assertFalse(scope.check(p, "acme.net")[0])           # *. means subdomains only
        self.assertTrue(scope.check(p, "www.acme.net")[0])
        self.assertFalse(scope.check(p, "evil.test")[0])
        self.assertEqual(scope.parse("ok.test\nnot a domain!\n")[1], ["not a domain!"])
        self.assertTrue(scope.check(Program(name="x"), "anything.test")[0])  # no rules = allowed

    def test_scan_form_refuses_out_of_scope(self):
        p = Program.objects.create(name="Acme", scope_include="acme.test")
        res = self.client.post(reverse("scanner:start_scan"), {"domain": "other.test", "program": p.id})
        self.assertEqual(res.status_code, 400)
        self.assertContains(res, "not in Acme", status_code=400)
        self.assertFalse(Scan.objects.exists())
        self.client.post(reverse("scanner:start_scan"), {"domain": "acme.test", "program": p.id})
        self.assertTrue(Scan.objects.exists())

    def test_org_edit_validates_patterns(self):
        p = Program.objects.create(name="Acme", organization_type="other")
        self.client.post(reverse("scanner:organizations_edit", args=[p.id]),
                         {"program_name": "Acme", "program_type": "other", "scope_include": "bad pattern!"})
        p.refresh_from_db()
        self.assertEqual(p.scope_include, "")
        self.client.post(reverse("scanner:organizations_edit", args=[p.id]),
                         {"program_name": "Acme", "program_type": "other", "scope_include": "acme.test",
                          "scope_exclude": "x.acme.test"})
        p.refresh_from_db()
        self.assertEqual((p.scope_include, p.scope_exclude), ("acme.test", "x.acme.test"))


class SaveFindingTests(TestCase):
    def test_refresh_keeps_triage_and_reopens_fixed(self):
        s = _scan(Program.objects.create(name="A"))
        f = checks.save_finding(s, "email", "medium", "No DMARC record", "email:dmarc:missing", host=s.domain)
        f.notes, f.status = "ticket SEC-1", Finding.Status.ACCEPTED
        f.save()
        checks.save_finding(s, "email", "medium", "No DMARC record", "email:dmarc:missing", host=s.domain)
        f.refresh_from_db()
        self.assertEqual((Finding.objects.count(), f.status, f.notes), (1, "accepted", "ticket SEC-1"))
        f.status = Finding.Status.FIXED
        f.save()
        checks.save_finding(s, "email", "medium", "No DMARC record", "email:dmarc:missing", host=s.domain)
        f.refresh_from_db()
        self.assertEqual(f.status, "open")
        self.assertIn("reopened", f.notes)


class PassiveCheckTests(TestCase):
    def setUp(self):
        self.s = _scan(Program.objects.create(name="A"))

    def test_email(self):
        records = {"acme.test": ["v=spf1 include:mail.test +all"], "_dmarc.acme.test": ["v=DMARC1; p=none"]}
        with patch.object(passive, "_txt", side_effect=lambda n: records.get(n, [])):
            passive.run_email(self.s)
        titles = set(Finding.objects.values_list("title", flat=True))
        self.assertEqual(titles, {"SPF allows every sender (+all)", "DMARC policy is “none” (monitor only)"})
        with patch.object(passive, "_txt", return_value=[]):
            items = passive.email_findings("x.test")
        self.assertEqual({i["fingerprint"] for i in items}, {"email:spf:missing", "email:dmarc:missing"})

    def test_tls_findings_saved(self):
        with patch.object(passive, "tls_finding", side_effect=lambda h: {
                "severity": "high", "title": "TLS certificate has expired", "kind": "expired", "detail": "expired"}
                if h.startswith("www") else None):
            note = passive.run_tls(self.s)
        self.assertIn("2 HTTPS hosts checked, 1 certificate issue", note)
        self.assertEqual(Finding.objects.get().fingerprint, "tls:expired:www.acme.test")

    def test_takeover(self):
        import dns.resolver

        class FakeResolver:
            timeout = lifetime = 3

            def resolve(self, name, rtype):
                if rtype == "CNAME" and name == "old.acme.test":
                    return [SimpleNamespace(target="acme-old.herokuapp.com.")]
                if rtype == "CNAME":
                    raise dns.resolver.NoAnswer()
                raise dns.resolver.NXDOMAIN()

        with patch.object(passive, "_resolver", return_value=FakeResolver()):
            f = passive.takeover_finding("old.acme.test")
            self.assertEqual(f["severity"], "high")
            self.assertIn("Heroku", f["title"])
            self.assertIsNone(passive.takeover_finding("www.acme.test"))

    def test_history(self):
        rows = [["original", "timestamp"], ["https://www.acme.test/backup.sql", "20200101000000"],
                ["https://evil.test/x.sql", "20200101000000"]]
        with patch.object(passive, "fetch_json", return_value=rows):
            note = passive.run_history(self.s)
        f = Finding.objects.get()
        self.assertEqual(f.host, "www.acme.test")
        self.assertEqual(len(f.evidence["urls"]), 1)  # other domains ignored
        self.assertIn("1 archived", note)


class CveTests(TestCase):
    def test_enrichment_with_kev_and_epss(self):
        s = _scan(Program.objects.create(name="A"))
        def cfg(**rng):
            return [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", **rng}]}]}]

        nvd = {"vulnerabilities": [
            {"cve": {"id": "CVE-2024-4577", "descriptions": [{"lang": "en", "value": "PHP-CGI argument injection"}],
                     "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]}, "published": "2024-06-09",
                     "configurations": cfg(versionStartIncluding="8.1.0", versionEndExcluding="8.1.29")}},
            {"cve": {"id": "CVE-2023-0001", "descriptions": [{"lang": "en", "value": "low one"}],
                     "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 3.1}}]},
                     "configurations": cfg(versionEndExcluding="9.0")}},
            # "all versions" (no range) — the kind of match that produced a 2007 CVE for PHP 8.2
            {"cve": {"id": "CVE-2007-3205", "descriptions": [{"lang": "en", "value": "old"}],
                     "metrics": {"cvssMetricV2": [{"cvssData": {"baseScore": 7.5}}]}, "configurations": cfg()}},
            # Range that does NOT include 8.1.0
            {"cve": {"id": "CVE-2022-9999", "descriptions": [{"lang": "en", "value": "newer only"}],
                     "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 8.0}}]},
                     "configurations": cfg(versionStartIncluding="8.2.0", versionEndExcluding="8.2.5")}},
        ]}

        def fake_fetch(url, timeout=25, headers=None):
            if "nvd.nist.gov" in url:
                return nvd
            if "known_exploited" in url:
                return {"vulnerabilities": [{"cveID": "CVE-2024-4577"}]}
            if "epss" in url:
                return {"data": [{"cve": "CVE-2024-4577", "epss": "0.94"}]}
            raise AssertionError(url)

        with patch.object(cve, "fetch_json", side_effect=fake_fetch), patch.object(cve, "NVD_DELAY", 0):
            note = cve.run(s)
        f = Finding.objects.get()
        self.assertEqual((f.severity, f.kev, f.epss, f.cvss), ("critical", True, 0.94, 9.8))  # CVSS<4 one dropped
        self.assertEqual(f.evidence["hosts"], ["https://api.acme.test", "https://www.acme.test"])
        self.assertIn("PHP 8.1.0", f.title)
        self.assertIn("1 CVE finding", note)
        # Second run uses the cache: no network
        with patch.object(cve, "fetch_json", side_effect=AssertionError("network")):
            cve.run(s)

    def test_affects_version_logic(self):
        def c(**m):
            return {"configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, **m}]}]}]}
        base = "cpe:2.3:a:php:php:"
        self.assertTrue(cve.affects(c(criteria=base + "8.2.36:*:*:*:*:*:*:*"), "php", "php", "8.2.36"))
        self.assertFalse(cve.affects(c(criteria=base + "8.2.35:*:*:*:*:*:*:*"), "php", "php", "8.2.36"))
        self.assertFalse(cve.affects(c(criteria=base + "*:*:*:*:*:*:*:*"), "php", "php", "8.2.36"))
        self.assertTrue(cve.affects(c(criteria=base + "*:*:*:*:*:*:*:*", versionEndIncluding="8.2.36"), "php", "php", "8.2.36"))
        self.assertFalse(cve.affects(c(criteria=base + "*:*:*:*:*:*:*:*", versionEndExcluding="8.2.36"), "php", "php", "8.2.36"))
        self.assertTrue(cve.affects(c(criteria=base + "*:*:*:*:*:*:*:*", versionStartIncluding="8.2.0",
                                      versionEndExcluding="8.2.40"), "php", "php", "8.2.36"))
        self.assertFalse(cve.affects(c(criteria="cpe:2.3:a:other:php:8.2.36:*:*:*:*:*:*:*"), "php", "php", "8.2.36"))

    def test_rerun_closes_findings_no_longer_seen(self):
        s = _scan(Program.objects.create(name="B"))
        old = checks.save_finding(s, "email", "medium", "No DMARC record", "email:dmarc:missing", host=s.domain)
        with patch.object(passive, "_txt", side_effect=lambda n: ["v=spf1 -all"] if n == s.domain else ["v=DMARC1; p=reject"]), \
             patch.object(passive.cve, "run", return_value="x"), patch.object(passive, "run_tls", return_value="x"), \
             patch.object(passive, "run_takeover", return_value="x"), patch.object(passive, "run_history", return_value="x"):
            detail = passive.run_all(s)
        old.refresh_from_db()
        self.assertEqual(old.status, "fixed")
        self.assertIn("marked Fixed", detail["email"])

    def test_unversioned_tech_ignored(self):
        s = _scan(Program.objects.create(name="A"), hosts=[{"url": "https://a.acme.test", "tech": ["Nginx", "Unknown:1.0"]}])
        self.assertEqual(cve.run(s), "No versioned products to look up.")


class ActiveCheckTests(TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.ctx = override_settings(SCANX_DATA_DIR=self.tmp)
        self.ctx.enable()
        self.p = Program.objects.create(name="A", scope_exclude="api.acme.test")
        self.s = _scan(self.p)

    def tearDown(self):
        self.ctx.disable()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_ports_respect_scope_and_rate(self):
        captured = {}

        def fake_run(cmd, timeout, cwd):
            captured["hosts"] = (Path(cwd) / "hosts.txt").read_text().split()
            captured["cmd"] = cmd
            return "\n".join(json.dumps(r) for r in [
                {"host": "www.acme.test", "ip": "1.2.3.4", "port": 443},
                {"host": "www.acme.test", "ip": "1.2.3.4", "port": 6379},
                {"host": "www.acme.test", "ip": "1.2.3.4", "port": 8081}]), False

        with patch.object(active, "tool", return_value="/bin/naabu"), patch.object(active, "_run", side_effect=fake_run):
            detail = active.run_ports(self.s)
        self.assertEqual(captured["hosts"], ["www.acme.test"])  # api.acme.test excluded by scope
        self.assertIn("-ec", captured["cmd"])
        sev = dict(Finding.objects.values_list("title", "severity"))
        self.assertEqual(sev["Open port 6379 (Redis) on www.acme.test"], "high")
        self.assertEqual(sev["Open port 8081 (port 8081) on www.acme.test"], "info")
        self.assertEqual(len(sev), 2)  # 443 is a normal web port
        self.assertIn("1 out-of-scope host skipped", detail["ports"])

    def test_js_secrets_masked(self):
        crawl = "\n".join(json.dumps({"request": {"endpoint": e}}) for e in [
            "https://www.acme.test/static/app.js", "https://www.acme.test/api/v1/users?id=1",
            "https://evil.test/x.js"])
        js = "const k = 'AKIAABCDEFGHIJKLMNOP'; fetch('/api/v2/me')"
        with patch.object(active, "tool", return_value="/bin/katana"), \
             patch.object(active, "_run", return_value=(crawl, False)), \
             patch.object(active, "_fetch_text", return_value=js) as fetch:
            detail = active.run_js(self.s)
        fetch.assert_called_once_with("https://www.acme.test/static/app.js")
        secret = Finding.objects.get(title="AWS access key ID exposed in JavaScript")
        self.assertEqual(secret.severity, "high")
        self.assertNotIn("AKIAABCDEFGHIJKLMNOP", secret.detail + json.dumps(secret.evidence))  # masked
        self.assertIn("AKIAAB…MNOP", secret.detail)
        self.assertTrue(Finding.objects.filter(fingerprint="js:endpoints").exists())
        self.assertIn("1 possible secret", detail["js"])


class RetestAndViewsTests(TestCase):
    def setUp(self):
        self.p = Program.objects.create(name="A")
        self.s = _scan(self.p)

    def test_retest_email_fixed_and_still_present(self):
        f = checks.save_finding(self.s, "email", "medium", "No DMARC record", "email:dmarc:missing", host=self.s.domain)
        with patch("scanner.checks.retest.email_findings", return_value=[]):
            present, msg = retest(f)
        f.refresh_from_db()
        self.assertEqual((present, f.status), (False, "fixed"))
        with patch("scanner.checks.retest.email_findings", return_value=[{"fingerprint": "email:dmarc:missing"}]):
            present, _ = retest(f)
        f.refresh_from_db()
        self.assertEqual((present, f.status), (True, "open"))
        self.assertEqual(f.notes.count("Retest:"), 2)

    def test_retest_port_and_cve(self):
        f = checks.save_finding(self.s, "ports", "high", "Open port 6379", "ports:www.acme.test:6379",
                                host="www.acme.test:6379", evidence={"host": "www.acme.test", "port": 6379})
        with patch("socket.create_connection", side_effect=OSError("refused")):
            self.assertEqual(retest(f)[0], False)
        c = checks.save_finding(self.s, "cve", "high", "CVE-1", "cve:CVE-1:php:8")
        with self.assertRaises(CannotRetest):
            retest(c)

    def test_retest_blocked_out_of_scope(self):
        self.p.scope_exclude = "www.acme.test"
        self.p.save()
        f = checks.save_finding(self.s, "ports", "high", "Open port", "ports:www.acme.test:22",
                                host="www.acme.test:22", evidence={"host": "www.acme.test", "port": 22})
        with self.assertRaises(CannotRetest):
            retest(f)

    def test_triage_views_and_exports(self):
        f = checks.save_finding(self.s, "cve", "critical", "CVE-2024-4577 in PHP 8.1.0", "cve:CVE-2024-4577:php:8.1.0",
                                host="https://www.acme.test", kev=True, epss=0.9, cvss=9.8)
        checks.save_finding(self.s, "email", "low", "DMARC none", "email:dmarc:none", host=self.s.domain)
        page = self.client.get(reverse("scanner:scan_detail", args=[self.s.id]))
        self.assertContains(page, "Exploited in the wild (KEV)")
        self.assertContains(page, "EPSS 90%")
        self.client.post(reverse("scanner:finding_update", args=[f.id]), {"status": "accepted", "notes": "WAF rule"})
        f.refresh_from_db()
        self.assertEqual((f.status, f.notes), ("accepted", "WAF rule"))
        # Global findings page: default filter = open
        res = self.client.get(reverse("scanner:findings"))
        self.assertContains(res, "DMARC none")
        self.assertNotContains(res, f'id="finding-{f.id}"')  # accepted → not in the default "open" view
        self.assertContains(self.client.get(reverse("scanner:findings") + "?status=all&kev=1"), f'id="finding-{f.id}"')
        # Exports
        csv_res = self.client.get(reverse("scanner:scan_findings_export", args=[self.s.id, "csv"]))
        self.assertIn("CVE-2024-4577", csv_res.content.decode())
        js = json.loads(self.client.get(reverse("scanner:scan_findings_export", args=[self.s.id, "json"])).content)
        self.assertEqual(js["findings"][0]["severity"], "critical")
        sarif = json.loads(self.client.get(reverse("scanner:scan_findings_export", args=[self.s.id, "sarif"])).content)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"][0]["level"], "error")
        self.assertEqual(self.client.get(f"/scan/{self.s.id}/findings.exe").status_code, 404)

    def test_active_checks_need_authorization(self):
        with patch("scanner.checks.active.tool", return_value="/bin/x"):
            self.client.post(reverse("scanner:checks_start", args=[self.s.id, "ports"]))
            self.assertFalse(CheckRun.objects.exists())
            self.client.post(reverse("scanner:checks_start", args=[self.s.id, "ports"]), {"authorized": "yes"})
        run = CheckRun.objects.get()
        self.assertTrue(run.authorized_confirmed)
        self.client.post(reverse("scanner:checks_start", args=[self.s.id, "passive"]))
        self.assertEqual(CheckRun.objects.filter(kind="passive").count(), 1)  # passive needs no tick

    def test_worker_runs_check_job(self):
        run = checks.queue(self.s, CheckRun.Kind.PASSIVE)
        with patch("scanner.checks.passive.run_all", return_value={"email": "0 email issues."}):
            self.assertTrue(checks.process_next())
        run.refresh_from_db()
        self.assertEqual((run.status, run.detail), ("completed", {"email": "0 email issues."}))

    def test_nuclei_results_become_findings(self):
        v = VulnScan.objects.create(scan=self.s, status="completed", findings=[
            {"template": "git-config", "name": "Git Config", "severity": "medium",
             "matched_at": "https://www.acme.test/.git/config", "tags": ["exposure", "git"]}])
        self.assertEqual(checks.import_nuclei(v), 1)
        f = Finding.objects.get(source="nuclei")
        self.assertEqual(f.owasp, "A01:2021 Broken Access Control")

    def test_list_findings_tool(self):
        checks.save_finding(self.s, "cve", "high", "CVE-A", "cve:a", kev=False, epss=0.1)
        checks.save_finding(self.s, "cve", "high", "CVE-B", "cve:b", kev=True, epss=0.05)
        env, err = mcp_http.run_tool("list_findings", {"scan_id": str(self.s.id)}, SimpleNamespace(program=self.p), None)
        self.assertFalse(err)
        self.assertEqual([i["title"] for i in env["data"]], ["CVE-B", "CVE-A"])  # KEV first
        env, _ = mcp_http.run_tool("list_findings", {"scan_id": str(self.s.id), "kev_only": True},
                                   SimpleNamespace(program=self.p), None)
        self.assertEqual(len(env["data"]), 1)
