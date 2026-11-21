import base64
import json
from datetime import datetime, timedelta
from unittest import mock

from django.contrib.auth.models import User
from django.core.cache import cache
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from docs import live, seed
from docs.models import DocSection, DocsSettings, DocVersion, TeamMember
from docs.render import to_html

JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 64
PHOTO = "data:image/jpeg;base64," + base64.b64encode(JPEG).decode()


def make_public():
    conf = DocsSettings.load()
    conf.enabled, conf.start_at, conf.end_at = True, None, None
    conf.save()
    return conf


class AccessTests(TestCase):
    def setUp(self):
        cache.clear()

    def test_default_window_is_june_10_to_14(self):
        start, end = seed.default_window(timezone.make_aware(datetime(2026, 11, 22)))
        local = timezone.localtime
        self.assertEqual((local(start).month, local(start).day, local(start).hour, local(start).minute), (6, 10, 0, 0))
        self.assertEqual((local(end).month, local(end).day, local(end).hour, local(end).minute), (6, 14, 23, 59))
        self.assertEqual(local(start).year, 2027)  # next upcoming June

    def test_seeded_with_default_schedule_and_sections(self):
        conf = DocsSettings.load()
        self.assertTrue(conf.enabled)
        self.assertEqual(timezone.localtime(conf.start_at).day, 10)
        self.assertTrue(DocSection.objects.filter(slug="team", live_block="team").exists())
        for slug in ("problem", "solution", "why-now", "demo", "market", "business-model", "traction", "competition",
                     "advantage", "go-to-market", "vision", "architecture", "data-flow", "api", "changelog"):
            self.assertTrue(DocSection.objects.filter(slug=slug).exists(), slug)

    def test_off_returns_403_not_available(self):
        conf = make_public()
        conf.enabled = False
        conf.save()
        r = self.client.get("/docs/")
        self.assertEqual(r.status_code, 403)
        self.assertContains(r, "Not available", status_code=403)
        self.assertEqual(self.client.get("/docs/export.md").status_code, 403)

    def test_on_is_public(self):
        make_public()
        r = self.client.get("/docs/")
        self.assertEqual(r.status_code, 200)
        self.assertContains(r, 'id="problem"')
        self.assertContains(r, "Live from this server")

    def test_window_only_visible_inside(self):
        conf = make_public()
        now = timezone.now()
        conf.start_at, conf.end_at = now + timedelta(hours=1), now + timedelta(hours=5)
        conf.save()
        r = self.client.get("/docs/")
        self.assertEqual(r.status_code, 403)
        self.assertContains(r, "opens on", status_code=403)
        conf.start_at, conf.end_at = now - timedelta(hours=5), now - timedelta(hours=1)
        conf.save()
        self.assertContains(self.client.get("/docs/"), "window ended", status_code=403)
        conf.start_at, conf.end_at = now - timedelta(hours=1), now + timedelta(hours=1)
        conf.save()
        self.assertEqual(self.client.get("/docs/").status_code, 200)

    def test_admin_sees_closed_page_with_banner(self):
        conf = make_public()
        conf.enabled = False
        conf.save()
        User.objects.create_user("boss", password="pw-12345678", is_staff=True)
        self.client.login(username="boss", password="pw-12345678")
        r = self.client.get("/docs/")
        self.assertEqual(r.status_code, 200)
        self.assertContains(r, "Admin preview")


class AdminTests(TestCase):
    def setUp(self):
        cache.clear()
        make_public()
        self.admin = User.objects.create_user("admin", password="pw-12345678", is_staff=True)
        self.client.login(username="admin", password="pw-12345678")

    def test_admin_requires_staff(self):
        self.client.logout()
        r = self.client.get("/docs/admin/")
        self.assertRedirects(r, "/docs/admin/login/?next=/docs/admin/", fetch_redirect_response=False)
        self.assertEqual(self.client.post("/docs/admin/visibility/", {"action": "off_now"}).status_code, 403)
        User.objects.create_user("visitor", password="pw-12345678")  # not staff
        r = self.client.post("/docs/admin/login/", {"username": "visitor", "password": "pw-12345678"})
        self.assertEqual(r.status_code, 401)

    def test_login_is_throttled(self):
        self.client.logout()
        for _ in range(8):
            self.client.post("/docs/admin/login/", {"username": "admin", "password": "wrong"})
        r = self.client.post("/docs/admin/login/", {"username": "admin", "password": "pw-12345678"})
        self.assertContains(r, "Too many failed attempts", status_code=401)

    def test_login_ignores_external_next(self):
        self.client.logout()
        r = self.client.post("/docs/admin/login/?next=https://evil.example/", {"username": "admin", "password": "pw-12345678"})
        self.assertRedirects(r, "/docs/admin/", fetch_redirect_response=False)

    def test_visibility_actions(self):
        self.client.post("/docs/admin/visibility/", {"action": "off_now"})
        self.assertEqual(DocsSettings.load().state(), "off")
        self.client.post("/docs/admin/visibility/", {"action": "duration", "hours": "2"})
        conf = DocsSettings.load()
        self.assertEqual(conf.state(), "live")
        self.assertAlmostEqual((conf.end_at - conf.start_at).total_seconds(), 7200, delta=2)
        self.client.post("/docs/admin/visibility/", {"action": "save", "enabled": "on", "product_name": "scanX",
                                                     "start_at": "2030-01-01T10:00", "end_at": "2030-01-02T10:00"})
        self.assertEqual(DocsSettings.load().state(), "scheduled")
        r = self.client.post("/docs/admin/visibility/", {"action": "save", "enabled": "on", "product_name": "scanX",
                                                         "start_at": "2030-01-02T10:00", "end_at": "2030-01-01T10:00"},
                             follow=True)
        self.assertContains(r, "end must be after the start")
        self.client.post("/docs/admin/visibility/", {"action": "on_now"})
        self.assertEqual(DocsSettings.load().state(), "live")

    def test_draft_publish_and_restore(self):
        s = DocSection.objects.get(slug="vision")
        url = reverse("docs:section_edit", args=[s.id])
        self.client.post(url, {"action": "draft", "title": "Vision", "group": "pitch", "visible": "on", "body": "NEW DRAFT TEXT"})
        self.assertNotContains(self.client.get("/docs/"), "NEW DRAFT TEXT")       # visitors: published copy
        self.assertContains(self.client.get("/docs/?draft=1"), "NEW DRAFT TEXT")  # admin preview
        self.client.post(url, {"action": "publish", "title": "Our vision", "group": "pitch", "visible": "on", "body": "PUBLISHED TEXT"})
        self.client.logout()
        r = self.client.get("/docs/")
        self.assertContains(r, "PUBLISHED TEXT")
        self.assertContains(r, "Our vision")
        self.client.login(username="admin", password="pw-12345678")
        first = DocVersion.objects.filter(section=s, body="NEW DRAFT TEXT").first()
        self.client.post(reverse("docs:section_restore", args=[s.id, first.id]))
        s.refresh_from_db()
        self.assertEqual(s.draft_body, "NEW DRAFT TEXT")
        self.assertEqual(s.published_body, "PUBLISHED TEXT")

    def test_hidden_section_not_shown(self):
        s = DocSection.objects.get(slug="market")
        self.client.post(reverse("docs:section_edit", args=[s.id]),
                         {"action": "publish", "title": s.title, "group": s.group, "body": s.draft_body})  # visible unticked
        self.assertNotContains(self.client.get("/docs/"), 'id="market"')

    def test_reorder(self):
        ids = list(DocSection.objects.values_list("id", flat=True))
        ids.reverse()
        r = self.client.post("/docs/admin/reorder/sections/", json.dumps({"ids": ids}), content_type="application/json")
        self.assertEqual(r.json(), {"ok": True})
        self.assertEqual(DocSection.objects.first().id, ids[0])

    def test_only_super_admin_deletes(self):
        s = DocSection.objects.get(slug="market")
        self.client.post(reverse("docs:section_delete", args=[s.id]))
        self.assertTrue(DocSection.objects.filter(pk=s.pk).exists())
        User.objects.create_superuser("root", password="pw-12345678")
        self.client.login(username="root", password="pw-12345678")
        self.client.post(reverse("docs:section_delete", args=[s.id]))
        self.assertFalse(DocSection.objects.filter(pk=s.pk).exists())

    def test_team_member_with_photo_and_fallback(self):
        self.client.post("/docs/admin/team/add/", {"name": "Arnob Example", "role": "Security engineer",
                                                    "email": "arnob@example.com", "photo_data": PHOTO})
        self.client.post("/docs/admin/team/add/", {"name": "No Photo", "role": "Designer"})
        with_photo = TeamMember.objects.get(name="Arnob Example")
        self.assertEqual(bytes(with_photo.photo), JPEG)
        r = self.client.get("/docs/")
        self.assertContains(r, "Security engineer")
        self.assertContains(r, "mailto:arnob@example.com")
        self.assertContains(r, reverse("docs:team_photo", args=[with_photo.id]))
        self.assertContains(r, ">NP<")  # initials fallback avatar
        photo = self.client.get(reverse("docs:team_photo", args=[with_photo.id]))
        self.assertEqual(photo["Content-Type"], "image/jpeg")

    def test_team_rejects_bad_photo_and_email(self):
        self.client.post("/docs/admin/team/add/", {"name": "X", "role": "Y",
                                                    "photo_data": "data:image/jpeg;base64," + base64.b64encode(b"<svg>").decode()})
        self.client.post("/docs/admin/team/add/", {"name": "Z", "role": "Y", "email": "not-an-email"})
        self.assertFalse(TeamMember.objects.exists())

    def test_preview_is_sanitized(self):
        r = self.client.post("/docs/admin/preview/", {"body": "**hi** <script>alert(1)</script> [x](javascript:alert(1))"})
        html = r.json()["html"]
        self.assertIn("<strong>hi</strong>", html)
        self.assertNotIn("<script", html)
        self.assertNotIn("javascript:", html)


class LiveAndExportTests(TestCase):
    def setUp(self):
        cache.clear()
        make_public()

    def test_every_block_renders(self):
        for name in live.BLOCKS:
            data = live.get(name)
            self.assertNotIn("unavailable", data.get("note", ""), name)

    def test_live_numbers_follow_database(self):
        from scanner.models import Program, Scan
        p = Program.objects.create(name="Example")
        Scan.objects.create(domain="example.com", program=p, status="completed", total_subdomains=42, live_subdomains=7)
        cache.clear()
        kpis = dict((label, value) for label, value, _ in live.get("kpis")["kpis"])
        self.assertEqual(kpis["Scans completed"], "1")
        self.assertEqual(kpis["Subdomains discovered"], "42")

    def test_feature_status_chips(self):
        table = live.get("features")["tables"][0]
        chips = {row[1]["chip"] for row in table["rows"]}
        self.assertIn("live", chips)

    def test_broken_block_does_not_break_page(self):
        with mock.patch.dict(live.BLOCKS, {"stack": {"fn": lambda: 1 / 0, "label": "x", "ttl": 1}}):
            cache.clear()
            self.assertEqual(self.client.get("/docs/").status_code, 200)

    def test_markdown_export(self):
        TeamMember.objects.create(name="Arnob Example", role="Lead", email="a@example.com")
        r = self.client.get("/docs/export.md")
        self.assertEqual(r.status_code, 200)
        body = r.content.decode()
        self.assertIn("## Problem", body)
        self.assertIn("| Arnob Example | Lead | a@example.com |", body)
        self.assertIn("| Feature | Status | Evidence |", body)

    def test_mermaid_kept_for_diagrams(self):
        html = to_html("```mermaid\nflowchart LR\n A-->B\n```")
        self.assertIn('class="language-mermaid"', html)
        self.assertContains(self.client.get("/docs/"), "language-mermaid")

    def test_nav_link_and_mcp_kept(self):
        r = self.client.get("/overview/")
        self.assertContains(r, 'href="/docs/"')
        self.assertContains(r, '<span class="nav-label">MCP</span>')
