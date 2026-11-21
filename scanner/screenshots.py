"""
Screenshots of a scan's live web hosts with headless Chromium (Playwright).

Files: <SCANX_DATA_DIR>/<scan_id>/screenshots/<n>.jpg; the list is kept in
Scan.screenshots. Visits are the same kind of plain page loads httpx already
made; nothing is clicked or submitted.
"""
from __future__ import annotations

import asyncio
import logging

from django.conf import settings
from django.db import transaction

from .models import Scan

logger = logging.getLogger(__name__)

CONCURRENCY = 5
PAGE_TIMEOUT_MS = 15_000


def playwright_available() -> bool:
    try:
        import playwright  # noqa: F401
        return True
    except ImportError:
        return False


def availability(scan: Scan) -> dict:
    info = {"ok": False, "reason": ""}
    if scan.status != Scan.Status.COMPLETED:
        info["reason"] = "Only completed scans can be screenshotted."
    elif not scan.httpx_results:
        info["reason"] = "This scan has no live web hosts."
    elif scan.screenshot_status in ("queued", "running"):
        info["reason"] = "Screenshots are already being taken."
    elif not playwright_available():
        info["reason"] = "Screenshots aren't set up on this server (Playwright is missing)."
    else:
        info["ok"] = True
    return info


def queue(scan: Scan):
    Scan.objects.filter(pk=scan.pk).update(screenshot_status="queued")


def recover_interrupted():
    Scan.objects.filter(screenshot_status="running").update(screenshot_status="failed")


def directory(scan: Scan):
    return settings.SCANX_DATA_DIR / str(scan.id) / "screenshots"


def process_next() -> bool:
    with transaction.atomic():
        scan = (Scan.objects.select_for_update(skip_locked=True)
                .filter(screenshot_status="queued").order_by("created_at").first())
        if not scan:
            return False
        scan.screenshot_status = "running"
        scan.save(update_fields=["screenshot_status"])
    try:
        shots = asyncio.run(_capture_all(scan))
        Scan.objects.filter(pk=scan.pk).update(screenshots=shots, screenshot_status="done")
        logger.info("Screenshots for scan %s: %d", scan.id, sum(1 for s in shots if s.get("file")))
    except Exception:
        logger.exception("Screenshots for scan %s failed", scan.id)
        Scan.objects.filter(pk=scan.pk).update(screenshot_status="failed")
    return True


def _urls(scan: Scan) -> list[str]:
    urls = []
    for entry in scan.httpx_results or []:
        url = (entry.get("url") or "").strip()
        if url.startswith(("http://", "https://")) and url not in urls:
            urls.append(url)
    return urls[: settings.SCREENSHOT_MAX_HOSTS]


async def _capture_all(scan: Scan) -> list[dict]:
    from playwright.async_api import async_playwright

    out_dir = directory(scan)
    out_dir.mkdir(parents=True, exist_ok=True)
    urls = _urls(scan)
    sem = asyncio.Semaphore(CONCURRENCY)
    async with async_playwright() as p:
        browser = await p.chromium.launch(args=["--no-sandbox", "--disable-dev-shm-usage"])
        context = await browser.new_context(
            viewport={"width": 1280, "height": 800}, ignore_https_errors=True,
            java_script_enabled=True, accept_downloads=False,
            user_agent="Mozilla/5.0 (X11; Linux x86_64) scanX-screenshot",
        )

        async def capture(i: int, url: str) -> dict:
            async with sem:
                page = await context.new_page()
                try:
                    await page.goto(url, timeout=PAGE_TIMEOUT_MS, wait_until="domcontentloaded")
                    await page.wait_for_timeout(1200)  # let the page paint
                    name = f"{i}.jpg"
                    await page.screenshot(path=str(out_dir / name), type="jpeg", quality=60)
                    title = (await page.title())[:120]
                    return {"url": url, "file": name, "title": title}
                except Exception as e:
                    return {"url": url, "file": "", "title": "", "error": type(e).__name__}
                finally:
                    await page.close()

        results = await asyncio.gather(*(capture(i, u) for i, u in enumerate(urls)))
        await context.close()
        await browser.close()
    return list(results)
