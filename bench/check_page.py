"""Uses the page in Chromium, on a desk and on a phone, and asks axe-core about it.

python bench/check_page.py [axe.min.js] [--pictures]
"""

from __future__ import annotations

import functools
import pathlib
import sys
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

from playwright.sync_api import Page, expect, sync_playwright

ROOT = pathlib.Path(__file__).resolve().parent.parent
CARD = """
  .lead, .ask, #ask, #answer, .why, section:not([aria-labelledby=answer]), footer { display: none !important }
  main { max-width: none; padding: 0 64px } h1 { font-size: 100px; max-width: none; margin: 52px 0 0; text-wrap: wrap } section { margin: 0 }
  #signs { grid-template-columns: 1fr 1fr; gap: 0 48px } .board { margin-top: 5.2rem } .board .word { font-size: 96px }
  .board h3, .board p { font-size: 28px }
"""


WIDE = """w => [...document.querySelectorAll("body *")].filter(e => e.getBoundingClientRect().right > w)
  .map(e => e.outerHTML.slice(0, 120)).slice(-3)"""


class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *_: object) -> None:
        pass


def use(page: Page, address: str) -> None:
    answer, files = page.locator("#answer"), page.locator("#files")
    page.goto(address)
    expect(answer).to_have_text("Still open. Passwords work.")
    expect(page.locator("#signs > .open")).to_have_count(1)
    expect(page.locator("#steps pre").first).to_have_text("PasswordAuthentication no\nKbdInteractiveAuthentication no")
    expect(page.locator(".file .late")).to_contain_text("50-cloud-init.conf, line 1 came first")
    page.get_by_role("button", name="Only one of the two").click()
    expect(page.locator("#signs > .open")).to_contain_text("KbdInteractiveAuthentication yes")
    page.get_by_role("button", name="A line at the bottom").click()
    expect(page.locator(".file .some").last).to_contain_text("only for “Match User backup”")
    page.fill("#user", "backup")
    expect(page.locator("#them")).to_contain_text("CLOSED")
    page.get_by_role("button", name="Done right").click()
    expect(answer).to_have_text("Closed. Nobody gets in with just a password.")
    expect(page.locator("#closing")).to_be_hidden()
    files.fill("Match User <img src=x>\nPasswordAuthentication yes")
    expect(answer).to_have_text("sshd would not start with this.")
    files.fill("")
    expect(answer).to_have_text("Paste your settings.")


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(ROOT / "site")))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    address = f"http://127.0.0.1:{server.server_port}/"
    axe = [a for a in sys.argv[1:] if a.endswith(".js")]
    with sync_playwright() as play:
        browser = play.chromium.launch()
        for width, height in ((1280, 900), (390, 844), (320, 640)):
            page = browser.new_context(viewport={"width": width, "height": height}, bypass_csp=bool(axe)).new_page()
            said: list[str] = []
            page.on("console", lambda m, said=said: said.append(m.text))
            page.on("pageerror", lambda e, said=said: said.append(str(e)))
            outside: list[str] = []
            page.on("request", lambda r, o=outside: None if r.url.startswith((address, "data:")) else o.append(r.url))
            use(page, address)
            page.goto("about:blank")
            page.goto(address)
            for text in (None, "Match User " + "W" * 90 + "\nPasswordAuthentication yes", "UsePAM maybe"):
                if text:
                    page.fill("#files", text)
                wide = page.evaluate(WIDE, width)
                assert page.evaluate("document.documentElement.scrollWidth") <= width, f"wider than {width}: {wide}"
                if axe:
                    page.evaluate(pathlib.Path(axe[0]).read_text("utf-8"))
                    found = page.evaluate("axe.run().then(r => r.violations.map(v => [v.id, v.nodes[0].html]))")
                    assert not found, found
            assert not said, said
            assert not outside, outside
            print(f"{width} x {height}: fine")
        if "--pictures" in sys.argv:
            card = browser.new_context(viewport={"width": 1200, "height": 630}, bypass_csp=True).new_page()
            card.goto(address)
            card.add_style_tag(content=CARD)
            card.evaluate("document.fonts.ready")
            card.screenshot(path=str(ROOT / "site" / "card.png"))
            demo = browser.new_page(viewport={"width": 1280, "height": 1580})
            demo.goto(address)
            demo.evaluate("document.fonts.ready")
            demo.screenshot(path=str(ROOT / "docs" / "demo.png"))
        browser.close()


if __name__ == "__main__":
    main()
