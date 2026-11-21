"""Tests for: attack-path graph, AI chat, monitoring + alerts, nuclei checks, screenshots, PDF."""
import json
import os
import shutil
import tempfile
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from scanner import ai_agent, monitoring, vulns
from scanner.attack_graph import build_graph
from scanner.models import ChatMessage, Monitor, Program, Report, Scan, VulnScan

KEYS = {"ANTHROPIC_API_KEY": "test", "ANTHROPIC_AUTH_TOKEN": "", "OPENAI_API_KEY": "", "NVIDIA_API_KEY": "",
        "API_KEY": "", "api_key": "", "AI_API_KEY": "", "ai_api_key": ""}


def _b(**kw):
    return SimpleNamespace(**kw)


def _scan(program, domain="acme.test", hosts=None, **kw):
    hosts = hosts if hosts is not None else [{"url": f"https://admin.{domain}", "status": 200, "title": "Admin"}]
    return Scan.objects.create(domain=domain, program=program, status=Scan.Status.COMPLETED,
                               httpx_results=hosts, live_subdomains=len(hosts), total_subdomains=len(hosts), **kw)


class AttackGraphTests(TestCase):
    def test_graph_from_findings(self):
        p = Program.objects.create(name="Acme")
        scan = _scan(p)
        report = Report.objects.create(scan=scan, title="R", status=Report.Status.COMPLETED, findings={"attack_vectors": [
            {"name": "Exposed admin", "rating": "High", "evidence": ["https://admin.acme.test (200)"], "mitre": ["T1190"]},
            {"name": "Spoofed host", "severity": "Low", "hosts": ["evil.example.org", "www.acme.test"]},
            {"name": "No host info", "severity": "Medium"},
        ]})
        g = build_graph(report)
        ids = {n["id"] for n in g["nodes"]}
        self.assertIn("h:admin.acme.test", ids)
        self.assertIn("t:T1190", ids)
        self.assertNotIn("h:evil.example.org", ids)  # hosts outside the scanned domain are ignored
        self.assertIn("h:www.acme.test", ids)
        self.assertIn({"source": "d", "target": "f2"}, g["edges"])  # finding without hosts hangs off the domain
        self.assertEqual(g["paths"][0]["severity"], "high")  # most severe first
        page = self.client.get(reverse("scanner:report_detail", args=[report.id]))
        self.assertContains(page, 'id="attack-graph-data"')
        self.assertContains(page, "Attack paths")

    def test_no_graph_without_vectors(self):
        p = Program.objects.create(name="Acme")
        report = Report.objects.create(scan=_scan(p), title="R", status=Report.Status.COMPLETED, findings={})
        self.assertIsNone(build_graph(report))


@patch.dict(os.environ, KEYS)
@override_settings(AI_PROVIDER="anthropic")
class ChatTests(TestCase):
    def setUp(self):
        self.a = Program.objects.create(name="Acme")
        self.b = Program.objects.create(name="Beta")
        _scan(self.a, "acme.test")
        _scan(self.b, "beta.test")

    @patch("anthropic.Anthropic")
    def test_chat_round_trip_across_all_orgs(self, Anthropic):
        Anthropic.return_value.beta.messages.create.side_effect = [
            _b(stop_reason="tool_use", content=[_b(type="tool_use", id="1", name="search_hosts", input={"query": "admin"})]),
            _b(stop_reason="end_turn", content=[_b(type="text", text="Two admin pages: **acme.test** and beta.test.")]),
        ]
        self.client.get(reverse("scanner:chat"))
        self.client.post(reverse("scanner:chat_send"), {"message": "Which admin pages exist?"})
        self.assertEqual(self.client.get(reverse("scanner:chat_status")).json()["pending"], 1)
        self.assertTrue(ai_agent.process_next_job())
        reply = ChatMessage.objects.get(role="assistant")
        self.assertEqual(reply.status, "done")
        # The search covered BOTH organizations
        calls = Anthropic.return_value.beta.messages.create.call_args_list
        result = json.loads(calls[1].kwargs["messages"][2]["content"][0]["content"])
        self.assertEqual({h["domain"] for h in result["data"]}, {"acme.test", "beta.test"})
        page = self.client.get(reverse("scanner:chat"))
        self.assertContains(page, "<strong>acme.test</strong>")
        self.assertEqual(self.client.get(reverse("scanner:chat_status")).json()["pending"], 0)

    def test_one_message_at_a_time_and_new_conversation(self):
        self.client.post(reverse("scanner:chat_send"), {"message": "first"})
        self.client.post(reverse("scanner:chat_send"), {"message": "second"})
        self.assertEqual(ChatMessage.objects.filter(role="user").count(), 1)
        self.client.post(reverse("scanner:chat_new"))
        self.assertContains(self.client.get(reverse("scanner:chat")), "Start with a question")

    def test_mcp_tokens_still_scoped(self):
        from scanner import mcp_http
        _, token = mcp_http.create_token(self.a, "t")
        res = self.client.post("/api/v1/tools/search_hosts", data=json.dumps({"query": "admin"}),
                               content_type="application/json", HTTP_AUTHORIZATION=f"Bearer {token}")
        self.assertEqual({h["domain"] for h in res.json()["data"]}, {"acme.test"})


@patch.dict(os.environ, KEYS)
@override_settings(AI_PROVIDER="anthropic")
class MonitoringTests(TestCase):
    def setUp(self):
        self.p = Program.objects.create(name="Acme")

    def _monitor(self, **kw):
        defaults = dict(program=self.p, domain="acme.test", next_run_at=timezone.now() - timedelta(minutes=1))
        defaults.update(kw)
        return Monitor.objects.create(**defaults)

    def test_webhook_url_checks(self):
        for bad in ("http://hooks.slack.com/x", "https://127.0.0.1/x", "https://localhost/x",
                    "https://user:pw@example.com/x", "ftp://example.com"):
            with self.assertRaises(monitoring.WebhookError, msg=bad):
                monitoring.check_webhook_url(bad)
        with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("10.0.0.5", 443))]):
            with self.assertRaises(monitoring.WebhookError):
                monitoring.check_webhook_url("https://internal.example.com/hook")
        with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]):
            self.assertEqual(monitoring.check_webhook_url("https://hooks.example.com/x"), "https://hooks.example.com/x")

    def test_due_monitor_queues_scan_and_reschedules(self):
        m = self._monitor()
        self.assertEqual(monitoring.enqueue_due(), 1)
        m.refresh_from_db()
        self.assertTrue(Scan.objects.filter(monitor=m, status="pending").exists())
        self.assertGreater(m.next_run_at, timezone.now() + timedelta(days=6))
        self.assertEqual(monitoring.enqueue_due(), 0)  # not due again; one scan in flight

    @override_settings(SCAN_QUEUE_LIMIT=0)
    def test_full_queue_defers_monitor(self):
        self._monitor()
        self.assertEqual(monitoring.enqueue_due(), 0)

    def test_after_scan_queues_change_analysis_then_alerts(self):
        m = self._monitor(webhook_url="https://hooks.slack.com/services/x", alert_min_risk="high")
        _scan(self.p, monitor=m)
        new = _scan(self.p, monitor=m)
        report = monitoring.on_scan_finished(new)
        self.assertEqual(report.report_type, Report.ReportType.CHANGE_ANALYSIS)
        report.status = Report.Status.COMPLETED
        report.findings = {"attack_vectors": [{"name": "New admin", "severity": "Critical"}]}
        report.save()
        with patch.object(monitoring, "send_webhook", return_value="sent (HTTP 200)") as send:
            self.assertEqual(monitoring.maybe_alert(report), "sent (HTTP 200)")
        self.assertIn("CRITICAL", send.call_args.args[1])
        m.refresh_from_db()
        self.assertEqual(m.last_alert_status, "sent (HTTP 200)")
        # Below the threshold: no alert
        report.findings = {"attack_vectors": [{"name": "x", "severity": "Low"}]}
        report.save()
        with patch.object(monitoring, "send_webhook") as send:
            self.assertIsNone(monitoring.maybe_alert(report))
            send.assert_not_called()

    def test_slack_and_discord_payloads(self):
        self.assertEqual(monitoring._payload("https://hooks.slack.com/x", "hi", {}), {"text": "hi"})
        self.assertEqual(monitoring._payload("https://discord.com/api/webhooks/x", "hi", {}), {"content": "hi"})

    def test_monitoring_page_create_and_actions(self):
        res = self.client.post(reverse("scanner:monitor_create"), {
            "program": self.p.id, "domain": "https://acme.test/", "frequency": "daily", "alert_min_risk": "high"})
        self.assertEqual(res.status_code, 302)
        m = Monitor.objects.get()
        self.assertEqual(m.domain, "acme.test")
        self.client.post(reverse("scanner:monitor_create"), {"program": self.p.id, "domain": "acme.test"})
        self.assertEqual(Monitor.objects.count(), 1)  # duplicate rejected
        self.client.post(reverse("scanner:monitor_create"), {"program": self.p.id, "domain": "b.test",
                                                              "webhook_url": "https://127.0.0.1/x"})
        self.assertEqual(Monitor.objects.count(), 1)  # internal webhook rejected
        self.client.post(reverse("scanner:monitor_action", args=[m.id, "run"]))
        self.assertTrue(Scan.objects.filter(monitor=m).exists())
        self.client.post(reverse("scanner:monitor_action", args=[m.id, "toggle"]))
        m.refresh_from_db()
        self.assertFalse(m.enabled)
        self.assertContains(self.client.get(reverse("scanner:monitoring")), "acme.test")
        self.client.post(reverse("scanner:monitor_action", args=[m.id, "delete"]))
        self.assertFalse(Monitor.objects.exists())
        self.assertTrue(Scan.objects.exists())  # past scans kept


class VulnTests(TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.ctx = override_settings(SCANX_DATA_DIR=self.tmp)
        self.ctx.enable()
        self.p = Program.objects.create(name="Acme")
        self.scan = _scan(self.p)

    def tearDown(self):
        self.ctx.disable()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_requires_confirmation(self):
        with patch.object(vulns, "nuclei_path", return_value="/usr/bin/nuclei"):
            self.client.post(reverse("scanner:vulnscan_start", args=[self.scan.id]))
            self.assertFalse(VulnScan.objects.exists())
            self.client.post(reverse("scanner:vulnscan_start", args=[self.scan.id]), {"authorized": "yes"})
            v = VulnScan.objects.get()
            self.assertTrue(v.authorized_confirmed)
            self.assertEqual(v.requested_from, "127.0.0.1")
            self.assertIn("already running", vulns.availability(self.scan)["reason"])

    def test_parse_jsonl(self):
        line = json.dumps({"template-id": "exposed-git", "host": "https://admin.acme.test",
                           "matched-at": "https://admin.acme.test/.git/config",
                           "info": {"name": "Git Config Exposure", "severity": "medium", "reference": "https://x"}})
        out = vulns.parse_jsonl("garbage\n" + line + "\n" + json.dumps({"info": {"severity": "critical", "name": "C"}}))
        self.assertEqual([f["severity"] for f in out], ["critical", "medium"])
        self.assertEqual(out[1]["template"], "exposed-git")

    def test_run_uses_safe_flags_and_saves_findings(self):
        v = VulnScan.objects.create(scan=self.scan, authorized_confirmed=True)

        def fake_popen(cmd, **kw):
            out = Path(cmd[cmd.index("-o") + 1])
            out.write_text(json.dumps({"template-id": "t", "host": "h",
                                       "info": {"name": "Admin panel", "severity": "high"}}) + "\n")
            proc = MagicMock(returncode=0, pid=1)
            proc.communicate.return_value = ("", "")
            fake_popen.cmd = cmd
            return proc

        with patch.object(vulns, "nuclei_path", return_value="/usr/bin/nuclei"), \
             patch("subprocess.Popen", side_effect=fake_popen):
            self.assertTrue(vulns.process_next_vulnscan())
        v.refresh_from_db()
        self.assertEqual(v.status, "completed")
        self.assertEqual(v.findings[0]["name"], "Admin panel")
        cmd = fake_popen.cmd
        self.assertIn("-ni", cmd)
        self.assertIn("dos", cmd[cmd.index("-exclude-tags") + 1])
        self.assertIn("-rate-limit", cmd)
        # The AI tool sees the confirmed finding
        from scanner import mcp_http
        token = SimpleNamespace(program=self.p)
        env, err = mcp_http.run_tool("list_vulnerabilities", {"scan_id": str(self.scan.id)}, token, None)
        self.assertFalse(err)
        self.assertEqual(env["data"][0]["severity"], "high")
        self.assertContains(self.client.get(reverse("scanner:scan_detail", args=[self.scan.id])), "Admin panel")


class ScreenshotAndPdfTests(TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.ctx = override_settings(SCANX_DATA_DIR=self.tmp)
        self.ctx.enable()
        self.p = Program.objects.create(name="Acme")
        self.scan = _scan(self.p)

    def tearDown(self):
        self.ctx.disable()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_screenshot_files_are_whitelisted(self):
        d = self.tmp / str(self.scan.id) / "screenshots"
        d.mkdir(parents=True)
        (d / "0.jpg").write_bytes(b"\xff\xd8jpeg")
        (d / "secret.jpg").write_bytes(b"x")
        Scan.objects.filter(pk=self.scan.pk).update(screenshots=[{"url": "https://admin.acme.test", "file": "0.jpg"}],
                                                    screenshot_status="done")
        self.assertEqual(self.client.get(reverse("scanner:screenshot_file", args=[self.scan.id, "0.jpg"])).status_code, 200)
        self.assertEqual(self.client.get(reverse("scanner:screenshot_file", args=[self.scan.id, "secret.jpg"])).status_code, 404)
        page = self.client.get(reverse("scanner:scan_detail", args=[self.scan.id]))
        self.assertContains(page, 'alt="Screenshot of https://admin.acme.test"')

    def test_queue_screenshots(self):
        with patch("scanner.screenshots.playwright_available", return_value=True):
            self.client.post(reverse("scanner:screenshots_start", args=[self.scan.id]))
        self.scan.refresh_from_db()
        self.assertEqual(self.scan.screenshot_status, "queued")
        self.assertEqual(self.client.get(reverse("scanner:scan_jobs", args=[self.scan.id])).json()["screenshots"], "queued")

    def test_pdf_print_template_and_view(self):
        report = Report.objects.create(scan=self.scan, title="Acme report", status=Report.Status.COMPLETED,
                                       summary="One exposed admin.", content="## Findings\n- admin",
                                       findings={"attack_vectors": [{"name": "Exposed admin", "severity": "High",
                                                                     "hosts": ["admin.acme.test"]}]})
        from django.template.loader import render_to_string
        html = render_to_string("report_print.html", {"report": report, "graph": build_graph(report),
                                                      "questions": [], "vulns": None})
        self.assertIn("Exposed admin", html)
        self.assertIn("<h2>Findings</h2>", html)
        with patch("scanner.pdf.render_report_pdf", return_value=b"%PDF-1.7 fake"):
            res = self.client.get(reverse("scanner:report_pdf", args=[report.id]))
        self.assertEqual(res["Content-Type"], "application/pdf")
        self.assertTrue(res.content.startswith(b"%PDF"))
