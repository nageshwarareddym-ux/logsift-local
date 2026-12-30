"""Optional real-browser integration test: install Playwright + Chromium and run as a module."""
from http.server import ThreadingHTTPServer
from threading import Thread

from playwright.sync_api import sync_playwright
from logsift.cli import DashboardHandler


def main():
    with ThreadingHTTPServer(("127.0.0.1", 0), DashboardHandler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch()
                page = browser.new_page(viewport={"width": 1440, "height": 1080}, accept_downloads=True)
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
                page.goto(f"http://127.0.0.1:{server.server_address[1]}/")
                page.wait_for_function("document.getElementById('metric-total').textContent === '30'")
                assert page.locator("#metric-errors").inner_text() == "7"
                assert page.locator("#metric-groups").inner_text() == "4"

                page.locator(".issue-row").first.click()
                assert page.locator("#entry-count").inner_text() == "5 of 30 entries"
                page.locator(".entry-link").first.click()
                assert page.locator("#detail").is_visible()
                assert "timed out" in page.locator("#detail-message").inner_text()
                page.locator("#detail-close").click()
                page.locator("#remove-group").click()

                page.locator("#search").fill("recovered")
                assert page.locator("#entry-count").inner_text() == "1 of 30 entries"
                page.locator("#search").fill("")
                page.locator("#next").click()
                assert page.locator("#page-summary").inner_text() == "Showing 26–30 of 30"
                page.locator("#prev").click()
                with page.expect_download() as json_dl:
                    page.locator("#export-json").click()
                assert json_dl.value.suggested_filename == "logsift-report.json"
                with page.expect_download() as csv_dl:
                    page.locator("#export-csv").click()
                assert csv_dl.value.suggested_filename == "logsift-report.csv"

                page.locator("#file-input").set_input_files({
                    "name": "test.log", "mimeType": "text/plain",
                    "buffer": b"ERROR [service] token=demo-secret <img src=x onerror=alert(1)>\nWARN [server] slow",
                })
                page.wait_for_function("document.getElementById('metric-total').textContent === '2'")
                assert "demo-secret" not in page.locator("#entries").inner_text()
                assert page.locator("#entries img").count() == 0

                page.locator("#clear").click()
                assert page.locator("#metric-total").inner_text() == "—"
                page.locator("#log-input").fill("INFO [test] pasted log")
                page.locator("#analyze").click()
                page.wait_for_function("document.getElementById('metric-total').textContent === '1'")
                page.locator("#demo").click()
                page.wait_for_function("document.getElementById('metric-total').textContent === '30'")

                page.locator("#middleware-demo").click()
                page.wait_for_function("document.getElementById('metric-total').textContent === '15'")
                assert "WildFly / JBoss" in page.locator("#detected-formats").inner_text()
                page.locator(".code-row").filter(has_text="IJ000453").click()
                assert page.locator("#entry-count").inner_text() == "3 of 15 entries"
                page.locator(".entry-link").first.click()
                assert "default task-3" in page.locator("#detail-meta").inner_text()
                assert "IJ000453" in page.locator("#detail-meta").inner_text()
                page.locator("#detail-close").click()
                page.locator("#remove-group").click()
                page.locator("#format-filter").select_option("spring-boot")
                assert page.locator("#entry-count").inner_text() == "6 of 15 entries"
                page.locator("#format-filter").select_option("")
                page.locator("#search").fill("default task-5")
                assert page.locator("#entry-count").inner_text() == "1 of 15 entries"
                assert "date unknown" in page.locator("#entries").inner_text()
                page.locator("#search").fill("")
                page.locator("#naive-offset").fill("+05:30")
                page.locator("#log-input").fill("2026-12-30 11:00:00,123 INFO [org.jboss.as.server] (main) demo")
                page.locator("#analyze").click()
                page.wait_for_function("document.getElementById('metric-total').textContent === '1'")
                assert "2026-12-30 05:30:00.123" in page.locator("#entries").inner_text()
                page.locator("#naive-offset").fill("UTC")
                page.locator("#middleware-demo").click()
                page.wait_for_function("document.getElementById('metric-total').textContent === '15'")

                page.locator("#deployment-demo").click()
                page.wait_for_function("document.getElementById('metric-total').textContent === '16'")
                assert page.locator(".artifact-row").count() == 4
                assert page.locator("#artifact-name").inner_text() == "billing-v2.war"
                assert "Class or module loading" in page.locator("#attempt-signals").inner_text()
                assert "POST_MODULE" in page.locator("#attempt-facts").inner_text()
                assert "Rolled back" in page.locator("#attempt-facts").inner_text()
                page.locator("#attempt-events").click()
                assert page.locator("#entry-count").inner_text() == "4 of 16 entries"
                page.locator("#remove-group").click()
                page.locator("#artifact-events").click()
                assert page.locator("#entry-count").inner_text() == "7 of 16 entries"
                page.locator("#remove-group").click()
                page.locator("#unassigned-filter").click()
                assert page.locator("#entry-count").inner_text() == "1 of 16 entries"
                page.locator(".entry-link").first.click()
                assert "no explicit deployment name" in page.locator("#detail-meta").inner_text()
                page.locator("#detail-close").click()
                page.locator("#remove-group").click()
                page.locator(".artifact-row").filter(has_text="portal.ear").click()
                assert page.locator("#artifact-name").inner_text() == "portal.ear"
                assert "INSTALL" in page.locator("#attempt-facts").inner_text()
                assert "Datasource / naming evidence" in page.locator("#attempt-signals").inner_text()
                page.locator("#attempt-events").click()
                assert page.locator("#entry-count").inner_text() == "3 of 16 entries"
                page.locator("#remove-group").click()

                page.set_viewport_size({"width": 390, "height": 844})
                page.wait_for_timeout(300)
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                assert not errors, errors
                browser.close()
                print("Desktop & mobile browser checks passed.")
        finally:
            server.shutdown()
            thread.join(timeout=2)


if __name__ == "__main__":
    main()
