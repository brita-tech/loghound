"""Capture README screenshots of the running app with a headless browser.

Runs in Microsoft's Playwright image on the compose network:

    docker run --rm --network loghound_default --env-file .env \
      -v "$PWD:/work" -w /work mcr.microsoft.com/playwright/python:v1.49.1-noble \
      sh -c "pip install -q playwright==1.49.1 && python tools/screenshots.py"
"""
import os
from pathlib import Path

from playwright.sync_api import sync_playwright

BASE = os.environ.get("BASE_URL", "http://web")
OUT = Path("docs/screenshots")
OUT.mkdir(parents=True, exist_ok=True)


def main() -> None:
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1440, "height": 900}, device_scale_factor=1,
                                color_scheme="dark")

        # log in through the real login form
        page.goto(f"{BASE}/login")
        page.get_by_label("Username").fill("admin")
        page.get_by_label("Password").fill(os.environ["ADMIN_PASSWORD"])
        page.get_by_role("button", name="Sign in").click()
        page.wait_for_url(f"{BASE}/")

        def shot(path: str, name: str, *, full_page: bool = False, wait_for: str | None = None) -> None:
            page.goto(f"{BASE}{path}")
            page.wait_for_load_state("networkidle")
            if wait_for:
                page.wait_for_selector(wait_for)
            page.wait_for_timeout(1500)   # let chart animations finish
            page.screenshot(path=str(OUT / f"{name}.png"), full_page=full_page)
            print("saved", name)

        # full_page=True resizes the viewport mid-capture, which makes the
        # responsive charts re-render; use a tall viewport for this one instead
        page.set_viewport_size({"width": 1440, "height": 1380})
        shot("/", "dashboard", wait_for=".recharts-surface")
        page.set_viewport_size({"width": 1440, "height": 900})
        shot("/alerts", "alerts", wait_for="tbody tr")

        # open the most severe alert (sorted by severity, so the first row)
        alert_href = page.locator("tbody tr a.link").first.get_attribute("href")
        shot(alert_href, "alert-detail", wait_for=".evidence")

        top_ip = page.request.get(f"{BASE}/api/ips?limit=1").json()[0]["ip"]
        shot(f"/ips/{top_ip}", "ip-profile", wait_for=".heatmap")

        # honeypot sessions: the list, then one attack replayed step by step
        # (TIMELINE_SESSION picks a specific session; default = newest malware session)
        shot("/sessions?activity=malware", "sessions", wait_for="tbody tr")
        session = os.environ.get("TIMELINE_SESSION") or page.request.get(
            f"{BASE}/api/sessions?activity=malware&limit=1").json()["items"][0]["session_id"]
        # no charts on this page, so a full-page capture is safe (sessions vary in length)
        shot(f"/sessions/{session}", "session-timeline", full_page=True, wait_for=".timeline li")

        page.goto(f"{BASE}/rules")
        page.wait_for_load_state("networkidle")
        page.get_by_role("button", name="View SQL").first.click()
        page.wait_for_selector("pre.code")
        page.wait_for_timeout(500)
        page.screenshot(path=str(OUT / "rules.png"))
        print("saved rules")

        browser.close()


if __name__ == "__main__":
    main()
