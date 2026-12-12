"""Check the first sign-in on a running local Docker Compose demo.

From the project root, use a host Python environment with requirements-dev.lock
and the same port variables as Compose. Install the browser once, then run:

    python -m playwright install chromium --only-shell
    python -B quickstart/check_login.py

Each run creates a disposable example.org user and reads its email in Mailpit.
"""

from email import policy
from email.parser import BytesParser
import json
import os
import re
import secrets
import time
from urllib.request import ProxyHandler, build_opener

from playwright.sync_api import Page, expect, sync_playwright


def demo_origin() -> str:
    return "http://127.0.0.1:" + str(int(os.getenv("RP_PORT", "8081")))


def message_ids_for(mail_port: int, recipient: str) -> list[str]:
    opener = build_opener(ProxyHandler({}))
    with opener.open(f"http://127.0.0.1:{mail_port}/api/v1/messages", timeout=3) as response:
        messages = json.load(response)["messages"] or []
    return [item["ID"] for item in messages
            if [address["Address"] for address in item["To"] or []] == [recipient]]


def code_for(mail_port: int, recipient: str, *, previous=()) -> str:
    opener = build_opener(ProxyHandler({}))
    api = f"http://127.0.0.1:{mail_port}/api/v1/"
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        for message_id in message_ids_for(mail_port, recipient):
            if message_id in previous:
                continue
            with opener.open(api + "message/" + message_id + "/raw", timeout=3) as response:
                body = BytesParser(policy=policy.default).parsebytes(response.read()).get_body(("plain",))
            if body and (code := re.search(r"\b[0-9]{6}\b", body.get_content())):
                return code[0]
        time.sleep(0.25)
    raise TimeoutError("Local code did not reach the disposable inbox")


def sign_in(page: Page) -> str:
    rp = demo_origin()
    mail_port = int(os.getenv("MAILPIT_PORT", "8025"))
    recipient = "local-" + secrets.token_hex(8) + "@example.org"
    page.goto(rp)
    page.get_by_role("button", name="Sign in with Istrust").click()
    email = page.locator('[name="email"]')
    email.fill(recipient)
    email.press("Enter")
    field = page.locator('[name="code"]')
    expect(field).to_be_visible()
    inbox = page.context.new_page()
    inbox.goto(f"http://mailpit.localhost:{mail_port}")
    expect(inbox).to_have_title(re.compile("Mailpit", re.I))
    inbox.close()
    field.fill(code_for(mail_port, recipient))
    field.press("Enter")
    page.locator('[name="consent_personal_data"]').check()
    page.locator('button[value="consent"]').click()
    with page.expect_response(lambda response: response.url.startswith(rp + "/callback?")) as returned:
        page.locator('button[value="approve"]').click()
    if returned.value.status != 303:
        raise AssertionError("The demo callback did not redirect to the signed-in page")
    expect(page).to_have_url(rp + "/")
    expect(page.get_by_role("heading", name="Signed in", exact=True)).to_be_visible()
    expect(page.locator("main")).to_contain_text("Verified email: " + recipient)
    return page.get_by_text(re.compile(r"^Subject: \S+")).inner_text()


if __name__ == "__main__":
    with sync_playwright() as driver:
        browser = driver.chromium.launch(executable_path=os.getenv("PLAYWRIGHT_CHROMIUM_EXECUTABLE"))
        try:
            sign_in(browser.new_context().new_page())
            print("Signed in through the local demo callback and confirmed the email and subject.")
        finally:
            browser.close()
