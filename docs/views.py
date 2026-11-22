"""
/docs — public page (shown only when the admin's visibility rules allow it),
exports, and the admin panel (Django staff = Admin, superuser = Super Admin).
"""
from __future__ import annotations

import base64
import binascii
import json
from datetime import datetime, timedelta

from django.contrib import messages
from django.contrib.auth import authenticate, login, logout
from django.contrib.staticfiles import finders
from django.core.cache import cache
from django.db import transaction
from django.http import Http404, HttpResponse, HttpResponseForbidden, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.text import slugify
from django.views.decorators.http import require_http_methods, require_POST

from . import live, seed
from .models import DocSection, DocsSettings, DocVersion, TeamMember
from .render import to_html

MAX_PHOTO_BYTES = 300 * 1024
LOGIN_MAX_FAILURES = 8
LOGIN_LOCK_SECONDS = 15 * 60


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _is_admin(user) -> bool:
    return bool(user.is_authenticated and user.is_active and (user.is_staff or user.is_superuser))


def _role(user) -> str:
    return "Super Admin" if user.is_superuser else "Admin"


def admin_required(view):
    def wrapped(request, *args, **kwargs):
        if not _is_admin(request.user):
            if request.method == "GET":
                return redirect(f"{reverse('docs:login')}?next={request.get_full_path()}")
            return HttpResponseForbidden("Admins only.")
        return view(request, *args, **kwargs)
    wrapped.__name__ = view.__name__
    return wrapped


def _client_ip(request) -> str:
    from scanner.views import _client_ip as scanner_ip
    return scanner_ip(request) or "unknown"


def _static_text(path: str) -> str:
    found = finders.find(path)
    if not found:
        return ""
    with open(found, encoding="utf-8") as fh:
        return fh.read()


def _photo_data_uri(member) -> str:
    return "data:image/jpeg;base64," + base64.b64encode(bytes(member.photo)).decode() if member.photo else ""


def _build(request, draft: bool = False, inline_photos: bool = False) -> dict:
    """Everything the public page, the print/PDF view and the Markdown export need."""
    conf = DocsSettings.load()
    sections = []
    for s in DocSection.objects.filter(visible=True):
        body = s.draft_body if draft else s.published_body
        data = live.get(s.live_block) if s.live_block else None
        if not body.strip() and not data:
            continue
        sections.append({"obj": s, "html": to_html(body), "body": body, "live": data})
    team = list(TeamMember.objects.all())
    for m in team:
        m.photo_src = (_photo_data_uri(m) if inline_photos
                       else reverse("docs:team_photo", args=[m.id]) + f"?v={int(m.photo_updated_at.timestamp())}"
                       ) if m.photo and m.photo_updated_at else ""
    groups = []
    for key, label in DocSection.Group.choices:
        items = [s for s in sections if s["obj"].group == key]
        if items:
            groups.append({"key": key, "label": label, "sections": items})
    return {"conf": conf, "sections": sections, "groups": groups, "team": team,
            "kpis": live.get("kpis"), "generated_at": timezone.now(), "draft": draft,
            "has_diagrams": any("language-mermaid" in s["html"] for s in sections)}


def _gate(request):
    """None when /docs may be shown; otherwise the 'Not available' response. Admins always see it."""
    conf = DocsSettings.load()
    if conf.is_public() or _is_admin(request.user):
        return None
    resp = render(request, "docs/closed.html", {"conf": conf, "state": conf.state()}, status=403)
    resp["X-Robots-Tag"] = "noindex"
    return resp


# ---------------------------------------------------------------------------
# public
# ---------------------------------------------------------------------------

def docs_page(request):
    closed = _gate(request)
    if closed:
        return closed
    draft = request.GET.get("draft") == "1" and _is_admin(request.user)
    ctx = _build(request, draft=draft)
    ctx.update({"is_admin": _is_admin(request.user), "state": ctx["conf"].state(),
                "share_url": request.build_absolute_uri(reverse("docs:page"))})
    return render(request, "docs/page.html", ctx)


def docs_markdown(request):
    closed = _gate(request)
    if closed:
        return closed
    ctx = _build(request)
    conf = ctx["conf"]
    out = [f"# {conf.product_name}", "", conf.tagline, "",
           f"_Live documentation generated {timezone.localtime(ctx['generated_at']):%Y-%m-%d %H:%M %Z} from "
           f"{request.build_absolute_uri(reverse('docs:page'))}_", ""]
    if ctx["kpis"]:
        out += [live.as_markdown(ctx["kpis"]), ""]
    for s in ctx["sections"]:
        out += [f"## {s['obj'].title}", "", s["body"].strip(), ""]
        if s["live"] and s["live"].get("team"):
            if conf.team_name:
                out.append(f"**{conf.team_name}**\n")
            out += ["| Name | Role | Email |", "|---|---|---|"]
            out += [f"| {m.name} | {m.role} | {m.email} |" for m in ctx["team"]]
            out.append("")
        elif s["live"]:
            out += [live.as_markdown(s["live"]), ""]
    resp = HttpResponse("\n".join(out), content_type="text/markdown; charset=utf-8")
    resp["Content-Disposition"] = f'attachment; filename="{slugify(conf.product_name) or "docs"}-docs.md"'
    return resp


def docs_pdf(request):
    closed = _gate(request)
    if closed:
        return closed
    from scanner.pdf import _SLOTS
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return HttpResponse("PDF export isn't set up on this server (Playwright is missing). "
                            "Use your browser's Print → Save as PDF instead.", status=503, content_type="text/plain")
    ctx = _build(request, inline_photos=True)
    ctx.update({"print_mode": True, "inline_css": _static_text("docs/docs.css"),
                "inline_js": _static_text("docs/docs.js")})
    html = render_to_string("docs/page.html", ctx, request=request)
    if not _SLOTS.acquire(timeout=60):
        return HttpResponse("The server is busy making other PDFs. Try again in a minute.", status=503,
                            content_type="text/plain")
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(args=["--no-sandbox", "--disable-dev-shm-usage"])
            try:
                page = browser.new_page()
                page.set_content(html, wait_until="load", timeout=30_000)
                try:  # diagrams render in the page; give them a moment (they fall back to code if offline)
                    page.wait_for_function("window.__docsReady === true", timeout=15_000)
                except Exception:
                    pass
                pdf = page.pdf(format="A4", print_background=True,
                               margin={"top": "14mm", "bottom": "14mm", "left": "12mm", "right": "12mm"})
            finally:
                browser.close()
    except Exception as e:
        return HttpResponse(f"PDF export failed ({type(e).__name__}). Use Print → Save as PDF instead.",
                            status=503, content_type="text/plain")
    finally:
        _SLOTS.release()
    resp = HttpResponse(pdf, content_type="application/pdf")
    resp["Content-Disposition"] = f'attachment; filename="{slugify(ctx["conf"].product_name) or "docs"}-docs.pdf"'
    return resp


def team_photo(request, member_id):
    member = get_object_or_404(TeamMember, pk=member_id)
    if not member.photo:
        raise Http404
    resp = HttpResponse(bytes(member.photo), content_type="image/jpeg")
    resp["Cache-Control"] = "public, max-age=86400"
    return resp


# ---------------------------------------------------------------------------
# auth
# ---------------------------------------------------------------------------

@require_http_methods(["GET", "POST"])
def admin_login(request):
    nxt = request.GET.get("next") or request.POST.get("next") or reverse("docs:admin")
    if not url_has_allowed_host_and_scheme(nxt, {request.get_host()}, require_https=request.is_secure()):
        nxt = reverse("docs:admin")
    if _is_admin(request.user):
        return redirect(nxt)
    key = f"docs:login-fail:{_client_ip(request)}"
    error = ""
    if request.method == "POST":
        if (cache.get(key) or 0) >= LOGIN_MAX_FAILURES:
            error = "Too many failed attempts. Try again in 15 minutes."
        else:
            user = authenticate(request, username=request.POST.get("username", ""),
                                password=request.POST.get("password", ""))
            if user and _is_admin(user):
                cache.delete(key)
                login(request, user)
                return redirect(nxt)
            cache.set(key, (cache.get(key) or 0) + 1, LOGIN_LOCK_SECONDS)
            error = "Wrong username or password, or this account isn't an admin."
    return render(request, "docs/login.html", {"error": error, "next": nxt}, status=401 if error else 200)


@require_POST
def admin_logout(request):
    logout(request)
    return redirect("docs:page")


# ---------------------------------------------------------------------------
# admin panel
# ---------------------------------------------------------------------------

def _parse_local(value: str):
    """<input type=datetime-local> value in the server's time zone → aware datetime (or None)."""
    value = (value or "").strip()
    if not value:
        return None
    try:
        return timezone.make_aware(datetime.fromisoformat(value))
    except ValueError:
        raise ValueError(f"'{value}' isn't a valid date and time.")


def _local_input(dt) -> str:
    return timezone.localtime(dt).strftime("%Y-%m-%dT%H:%M") if dt else ""


@admin_required
def admin_home(request):
    conf = DocsSettings.load()
    return render(request, "docs/admin.html", {
        "conf": conf, "state": conf.state(), "now": timezone.now(),
        "start_input": _local_input(conf.start_at), "end_input": _local_input(conf.end_at),
        "sections": DocSection.objects.all(), "team": TeamMember.objects.all(),
        "groups": DocSection.Group.choices, "role": _role(request.user),
        "tz": timezone.get_current_timezone_name(),
    })


@admin_required
@require_POST
def admin_visibility(request):
    conf = DocsSettings.load()
    action = request.POST.get("action", "save")
    now = timezone.now()
    try:
        if action == "on_now":
            conf.enabled, conf.start_at, conf.end_at = True, None, None
            msg = "/docs is public now, with no end date."
        elif action == "off_now":
            conf.enabled = False
            msg = "/docs is turned off. Visitors see 'Not available'."
        elif action == "duration":
            hours = float(request.POST.get("hours") or 0)
            if not 0 < hours <= 24 * 90:
                raise ValueError("Duration must be between a few minutes and 90 days.")
            conf.enabled, conf.start_at, conf.end_at = True, now, now + timedelta(hours=hours)
            msg = f"/docs is public for the next {hours:g} hours."
        elif action == "default":
            conf.enabled = True
            conf.start_at, conf.end_at = seed.default_window(now)
            msg = "Schedule reset to the default window (June 10 00:00 → June 14 23:59)."
        else:
            start, end = _parse_local(request.POST.get("start_at")), _parse_local(request.POST.get("end_at"))
            if start and end and end <= start:
                raise ValueError("The end must be after the start.")
            conf.enabled = request.POST.get("enabled") == "on"
            conf.start_at, conf.end_at = start, end
            conf.product_name = (request.POST.get("product_name") or conf.product_name).strip()[:80]
            conf.tagline = (request.POST.get("tagline") or "").strip()[:200]
            conf.team_name = (request.POST.get("team_name") or "").strip()[:120]
            msg = "Settings saved."
    except ValueError as e:
        messages.error(request, str(e))
        return redirect("docs:admin")
    conf.updated_by = request.user.get_username()
    conf.save()
    messages.success(request, f"{msg} Current state: {conf.state().upper()}.")
    return redirect("docs:admin")


def _reorder(model, ids):
    with transaction.atomic():
        for i, pk in enumerate(ids):
            model.objects.filter(pk=int(pk)).update(order=(i + 1) * 10)


@admin_required
@require_POST
def admin_reorder(request, what):
    model = {"sections": DocSection, "team": TeamMember}.get(what)
    if not model:
        raise Http404
    try:
        ids = json.loads(request.body or b"{}").get("ids", [])
        _reorder(model, [int(i) for i in ids])
    except (ValueError, TypeError, AttributeError):
        return JsonResponse({"ok": False, "error": "Bad order list."}, status=400)
    return JsonResponse({"ok": True})


@admin_required
@require_POST
def admin_preview(request):
    return JsonResponse({"html": to_html(request.POST.get("body", "")[:200_000])})


def _save_version(section, action, user):
    DocVersion.objects.create(section=section, title=section.title, body=section.draft_body,
                              action=action, created_by=user.get_username())
    old = section.versions.all()[DocVersion.KEEP:]
    DocVersion.objects.filter(pk__in=[v.pk for v in old]).delete()


@admin_required
@require_POST
def admin_section_new(request):
    title = (request.POST.get("title") or "").strip()[:120]
    if not title:
        messages.error(request, "Give the new section a title.")
        return redirect("docs:admin")
    base = slugify(title)[:50] or "section"
    slug, n = base, 2
    while DocSection.objects.filter(slug=slug).exists():
        slug, n = f"{base}-{n}", n + 1
    group = request.POST.get("group") if request.POST.get("group") in DocSection.Group.values else "tech"
    last = DocSection.objects.order_by("-order").first()
    section = DocSection.objects.create(slug=slug, title=title, group=group, order=(last.order + 10) if last else 10,
                                        updated_by=request.user.get_username())
    return redirect("docs:section_edit", section_id=section.id)


@admin_required
@require_http_methods(["GET", "POST"])
def admin_section_edit(request, section_id):
    section = get_object_or_404(DocSection, pk=section_id)
    if request.method == "POST":
        action = request.POST.get("action", "draft")
        if action == "discard":
            section.draft_body = section.published_body
            section.save()
            messages.success(request, "Draft discarded — back to the published text.")
            return redirect("docs:section_edit", section_id=section.id)
        section.title = (request.POST.get("title") or section.title).strip()[:120]
        if request.POST.get("group") in DocSection.Group.values:
            section.group = request.POST["group"]
        block = request.POST.get("live_block", "")
        section.live_block = block if block in live.BLOCKS else ""
        section.visible = request.POST.get("visible") == "on"
        section.draft_body = request.POST.get("body", "")[:200_000]
        section.updated_by = request.user.get_username()
        if action == "publish":
            section.published_body = section.draft_body
            section.published_at = timezone.now()
        section.save()
        _save_version(section, "publish" if action == "publish" else "draft", request.user)
        messages.success(request, "Published — live on /docs now." if action == "publish"
                         else "Draft saved. Visitors still see the published text.")
        return redirect("docs:section_edit", section_id=section.id)
    return render(request, "docs/section_edit.html", {
        "section": section, "versions": section.versions.all()[:DocVersion.KEEP], "groups": DocSection.Group.choices,
        "blocks": live.choices(), "role": _role(request.user), "preview_html": to_html(section.draft_body),
    })


@admin_required
@require_POST
def admin_section_restore(request, section_id, version_id):
    section = get_object_or_404(DocSection, pk=section_id)
    version = get_object_or_404(DocVersion, pk=version_id, section=section)
    section.draft_body, section.title = version.body, version.title
    section.save()
    _save_version(section, "restore", request.user)
    messages.success(request, f"Restored the version from {timezone.localtime(version.created_at):%Y-%m-%d %H:%M} "
                              "as a draft. Publish it to make it live.")
    return redirect("docs:section_edit", section_id=section.id)


@admin_required
@require_POST
def admin_section_delete(request, section_id):
    if not request.user.is_superuser:
        messages.error(request, "Only a Super Admin can delete sections. Hide it instead (untick 'Visible').")
        return redirect("docs:section_edit", section_id=section_id)
    section = get_object_or_404(DocSection, pk=section_id)
    section.delete()
    messages.success(request, f"Section '{section.title}' deleted.")
    return redirect("docs:admin")


def _decode_photo(data_url: str) -> bytes:
    prefix = "data:image/jpeg;base64,"
    if not data_url.startswith(prefix):
        raise ValueError("The photo must be processed by the page (JPEG).")
    try:
        raw = base64.b64decode(data_url[len(prefix):], validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("The photo data is damaged. Choose the file again.")
    if not raw.startswith(b"\xff\xd8\xff"):
        raise ValueError("That isn't a JPEG image.")
    if len(raw) > MAX_PHOTO_BYTES:
        raise ValueError("The photo is too large after resizing. Try another picture.")
    return raw


@admin_required
@require_POST
def admin_team_save(request, member_id=None):
    member = get_object_or_404(TeamMember, pk=member_id) if member_id else TeamMember()
    name = (request.POST.get("name") or "").strip()[:120]
    role = (request.POST.get("role") or "").strip()[:120]
    email = (request.POST.get("email") or "").strip()[:254]
    linkedin = (request.POST.get("linkedin") or "").strip()[:500]
    github = (request.POST.get("github") or "").strip()[:500]
    if not name or not role:
        messages.error(request, "Name and role are required.")
        return redirect(f"{reverse('docs:admin')}#team")
    if email:
        from django.core.validators import validate_email
        from django.core.exceptions import ValidationError
        try:
            validate_email(email)
        except ValidationError:
            messages.error(request, f"'{email}' isn't a valid email address.")
            return redirect(f"{reverse('docs:admin')}#team")
    # Validate URLs
    for field_name, url in (("LinkedIn", linkedin), ("GitHub", github)):
        if url:
            from django.core.validators import URLValidator
            from django.core.exceptions import ValidationError
            try:
                URLValidator()(url)
            except ValidationError:
                messages.error(request, f"'{url}' isn't a valid URL for {field_name}.")
                return redirect(f"{reverse('docs:admin')}#team")
    try:
        if request.POST.get("photo_data"):
            member.photo = _decode_photo(request.POST["photo_data"])
            member.photo_updated_at = timezone.now()
        elif request.POST.get("remove_photo") == "on":
            member.photo, member.photo_updated_at = None, None
    except ValueError as e:
        messages.error(request, str(e))
        return redirect(f"{reverse('docs:admin')}#team")
    member.name, member.role, member.email = name, role, email
    member.linkedin, member.github = linkedin, github
    if not member.pk:
        last = TeamMember.objects.order_by("-order").first()
        member.order = (last.order + 10) if last else 10
    member.save()
    messages.success(request, f"{'Saved' if member_id else 'Added'} {member.name}.")
    return redirect(f"{reverse('docs:admin')}#team")


@admin_required
@require_POST
def admin_team_delete(request, member_id):
    member = get_object_or_404(TeamMember, pk=member_id)
    member.delete()
    messages.success(request, f"Removed {member.name} from the team.")
    return redirect(f"{reverse('docs:admin')}#team")
