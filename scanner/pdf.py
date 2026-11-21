"""
PDF export of a report: the print template rendered by headless Chromium.
At most two PDFs render at once so a burst of clicks can't exhaust memory.
"""
from __future__ import annotations

import threading

from django.template.loader import render_to_string

from .attack_graph import build_graph

_SLOTS = threading.BoundedSemaphore(2)


class PdfUnavailable(RuntimeError):
    pass


def render_report_pdf(report, request=None) -> bytes:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as e:
        raise PdfUnavailable("PDF export isn't set up on this server (Playwright is missing).") from e

    html = render_to_string("report_print.html", {
        "report": report,
        "graph": build_graph(report),
        "questions": [q for q in report.questions.all() if q.status == "answered"],
        "vulns": report.scan.vulnscans.filter(status="completed").order_by("-completed_at").first(),
    }, request=request)

    if not _SLOTS.acquire(timeout=60):
        raise PdfUnavailable("The server is busy making other PDFs. Try again in a minute.")
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(args=["--no-sandbox", "--disable-dev-shm-usage"])
            try:
                page = browser.new_page()
                # Self-contained HTML: no network needed (no external fonts/scripts)
                page.set_content(html, wait_until="load", timeout=30_000)
                return page.pdf(format="A4", print_background=True,
                                margin={"top": "16mm", "bottom": "16mm", "left": "14mm", "right": "14mm"},
                                display_header_footer=True,
                                header_template="<span></span>",
                                footer_template='<div style="font-size:8px;width:100%;text-align:center;color:#666">'
                                                'scanX · <span class="pageNumber"></span>/<span class="totalPages"></span></div>')
            finally:
                browser.close()
    finally:
        _SLOTS.release()
