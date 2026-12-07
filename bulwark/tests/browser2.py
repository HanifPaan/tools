#!/usr/bin/env python3
"""Unlock expiry (UNLOCK=3 s in the lab) + unlicensed server view."""
import os, sys, time
from playwright.sync_api import sync_playwright
root, shots = sys.argv[1], sys.argv[2]
URL = "https://127.0.0.1:%s/" % os.environ.get("PORT", "6199")
res = []
with sync_playwright() as pw:
    b = pw.chromium.launch(executable_path="/usr/bin/google-chrome")
    pg = b.new_context(viewport={"width": 1440, "height": 900}, ignore_https_errors=True).new_page()
    pg.goto(URL); pg.wait_for_selector("#loginview", state="visible")
    pg.fill("#lp", "labpassword123"); pg.click("#lf button"); pg.wait_for_selector("#app", state="visible")
    time.sleep(5)                                          # unlock (3 s in this test) has run out
    pg.click(".ni[data-k=vigil]"); pg.wait_for_selector("#qlist .item")
    n = pg.locator("#qlist .item").count()
    pg.click(".o[data-v=bad]"); pg.click("#sv"); pg.wait_for_timeout(800)
    res.append(("password box shown after unlock ran out", pg.locator("#pwm.on").count() == 1))
    pg.screenshot(path=shots + "/14_password_again.png")
    pg.fill("#pwi", "nope"); pg.click("#pwf button"); pg.wait_for_timeout(1500)
    res.append(("wrong password in the box refused", "Wrong" in pg.inner_text("#pwe")))
    pg.fill("#pwi", "labpassword123"); pg.click("#pwf button"); pg.wait_for_timeout(1200)
    res.append(("right password: the training goes through", pg.locator("#qlist .item").count() == n - 1))
    pg.goto(URL + "#seal"); pg.wait_for_timeout(1000)
    res.append(("unlicensed: Seal shows only the licence message", "This server is not licensed. Contact your administrator." in pg.inner_text("#p-seal")))
    pg.screenshot(path=shots + "/15_seal_unlicensed.png")
    pg.goto(URL + "#dashboard"); pg.wait_for_timeout(800)
    res.append(("unlicensed: free note + Free badge", pg.is_visible("#freenote") and pg.is_visible("#licpill")))
    pg.screenshot(path=shots + "/16_dashboard_free.png")
    b.close()
for name, good in res:
    print("%s  %s" % ("PASS" if good else "FAIL", name))
print("%d passed, %d failed" % (sum(r[1] for r in res), sum(not r[1] for r in res)))
