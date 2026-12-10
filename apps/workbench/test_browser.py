"""Exercise the installed workbench with actual Chromium form navigation."""

import os
import unittest
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

import test_approval
import test_governance


class BrowserWorkbench(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from playwright.sync_api import sync_playwright

        driver = sync_playwright().start()
        cls.addClassCleanup(driver.stop)
        cls.browser = driver.chromium.launch(executable_path=Path(os.environ["SYNEQIS_CHROMIUM_BINARY"]),
                                             args=["--disable-background-networking"])
        cls.addClassCleanup(cls.browser.close)

    @contextmanager
    def fixture(self, suite, address_name, setup=None):
        self.addCleanup(suite.doClassCleanups)
        suite.setUpClass()
        data = suite()
        self.addCleanup(data.doCleanups)
        data.setUp()
        if setup:
            getattr(data, setup)()
        with data.server(getattr(data, address_name)) as address:
            browser = self.browser.new_context()
            try:
                origin = (address.scheme, address.netloc)

                def isolate(route):
                    candidate = urlsplit(route.request.url)
                    if (candidate.scheme, candidate.netloc) == origin:
                        route.continue_()
                    else:
                        route.abort()

                browser.route("**/*", isolate)
                yield data, browser.new_page(), address.geturl(), f"{address.scheme}://{address.netloc}"
            finally:
                browser.close()

    def submit(self, page, button, origin, parent=None):
        form = parent if parent is not None else page
        with page.expect_response(lambda response: response.request.method == "POST") as made:
            form.get_by_role("button", name=button, exact=True).click()
        response = made.value
        self.assertEqual(response.status, 200)
        self.assertEqual(response.request.header_value("origin"), origin)

    def test_native_approvals_and_denials_from_real_forms(self):
        with self.fixture(test_approval.ApprovalWorkbench, "approver") as (fixture, page, url, origin):
            for case, action in [("pending-a", "approve"), ("pending-b", "deny")]:
                self.assertEqual(page.goto(url + f"case/{case}").status, 200)
                self.submit(page, f"Preview {action}", origin)
                self.assertIn(fixture.cases[case]["action_sha256"], page.content())
                self.submit(page, "Confirm and record decision", origin)
                page.get_by_text("Verified ledger SHA-256", exact=False).wait_for()
                self.assertNotIn(fixture.approver, page.content())
            self.assertEqual(fixture.decisions(), ["APPROVED", "DENIED"])

    def test_native_evidence_review_from_real_forms(self):
        with self.fixture(test_governance.GovernedWorkbench, "reviewer") as (fixture, page, url, origin):
            self.assertEqual(page.goto(url + "case/case-a").status, 200)
            form = page.locator("form").filter(has=page.get_by_role("button", name="Preview review"))
            form.locator("[name=reason]").fill("Review through the installed Chromium workbench.")
            form.locator("[name=disposition]").select_option("SUPPORTED_SCOPED")
            self.submit(page, "Preview review", origin, form)
            self.assertIn(fixture.receipt_pin, page.content())
            self.submit(page, "Confirm and record", origin)
            page.get_by_text("Evidence action recorded", exact=False).first.wait_for()
            self.assertNotIn(fixture.reviewer, page.content())
            events = fixture.events()
            self.assertEqual(len(events), 2)
            self.assertEqual(events[1]["disposition"], "SUPPORTED_SCOPED")

    def test_approval_discovery_in_chromium(self):
        with self.fixture(test_approval.ApprovalWorkbench, "approver", "configure_queue") as (fixture, page, url, origin):
            self.assertEqual(page.goto(url + "find/queue").status, 200)
            case = fixture.cases["pending-a"]
            page.get_by_role("link", name=case["proposal_id"], exact=True).click()
            page.get_by_role("heading", name="Exact proposal citations").wait_for()
            self.submit(page, "Preview approve", origin)
            self.assertIn(case["action_sha256"], page.content())
            self.submit(page, "Confirm and record decision", origin)
            page.get_by_text("Verified ledger SHA-256", exact=False).wait_for()
            self.assertEqual(fixture.decisions(), ["APPROVED"])


if __name__ == "__main__":
    unittest.main()
