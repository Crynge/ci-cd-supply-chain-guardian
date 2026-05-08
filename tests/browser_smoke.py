from pathlib import Path
import os

from playwright.sync_api import sync_playwright


def main() -> None:
    base_url = os.environ.get("APP_BASE_URL", "http://127.0.0.1:5173")
    artifact_dir = Path("docs/screenshots")
    artifact_dir.mkdir(parents=True, exist_ok=True)

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1600, "height": 2200}, device_scale_factor=1.2)
        page.goto(base_url, wait_until="domcontentloaded")
        page.wait_for_timeout(3500)
        page.screenshot(path=str(artifact_dir / "dashboard.png"))
        page.screenshot(path=str(artifact_dir / "full-report.png"), full_page=True)
        page.evaluate("window.scrollTo(0, 1320)")
        page.wait_for_timeout(400)
        page.screenshot(path=str(artifact_dir / "attack-paths.png"))
        browser.close()


if __name__ == "__main__":
    main()

