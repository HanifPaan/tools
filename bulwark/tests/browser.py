#!/usr/bin/env python3
"""Drives the real web page started by tests/gui.py: login, train, whitelist, Seal mode. Saves screenshots."""
import os, sys, time, json
from playwright.sync_api import sync_playwright

root = sys.argv[1]
shots = sys.argv[2] if len(sys.argv) > 2 else "/tmp/bwshots"
port = os.environ.get("PORT", "6199")
os.makedirs(shots, exist_ok=True)
URL = "https://127.0.0.1:%s/" % port
res = []


def ok(name, cond, got=""):
    res.append((bool(cond), name, got))


def log_line(site_file, ip, m, p, st=200):
    with open(os.path.join(root, "domlogs", site_file), "a") as f:
        f.write('%s - - [%s] "%s %s HTTP/1.1" %d 512 "-" "Mozilla/5.0 Chrome/135"\n' % (ip, time.strftime("%d/%b/%Y:%H:%M:%S +0800"), m, p, st))


with sync_playwright() as pw:
    b = pw.chromium.launch(executable_path="/usr/bin/google-chrome")
    ctx = b.new_context(viewport={"width": 1440, "height": 900}, ignore_https_errors=True)
    pg = ctx.new_page()
    errs = []
    pg.on("pageerror", lambda e: errs.append(str(e)))
    pg.goto(URL)
    pg.wait_for_selector("#loginview", state="visible")
    pg.screenshot(path=shots + "/01_login.png")
    pg.fill("#lp", "wrongpassword")
    pg.click("#lf button")
    pg.wait_for_timeout(1500)
    ok("wrong password refused", "Wrong" in pg.inner_text("#le"), pg.inner_text("#le"))
    pg.fill("#lp", "labpassword123")
    pg.click("#lf button")
    pg.wait_for_selector("#app", state="visible")
    pg.wait_for_timeout(800)
    pg.screenshot(path=shots + "/02_dashboard.png")
    ok("dashboard: bad count > 0", int(pg.inner_text("#k-bad").replace(",", "")) > 0, pg.inner_text("#k-bad"))
    ok("dashboard: to check list filled", pg.locator("#queue .q").count() > 0)
    ok("dashboard: latest bad rows", pg.locator("#latest tr").count() > 1)
    # vigil / to check
    pg.click(".ni[data-k=vigil]")
    pg.wait_for_selector("#qlist .item")
    n_before = pg.locator("#qlist .item").count()
    pg.screenshot(path=shots + "/03_tocheck.png")
    ok("to check: items shown", n_before >= 3, n_before)
    ok("to check: grep shown", "grep " in pg.inner_text("#qdet"))
    # train the first item Good, this site, this behaviour (login unlocked it for 15 min: no password box)
    pg.click(".o[data-v=good]")
    pg.click("#sv")
    pg.wait_for_timeout(1200)
    ok("train: no password asked right after login", not pg.locator("#pwm.on").count())
    n_after = pg.locator("#qlist .item").count()
    ok("train: item left the list", n_after == n_before - 1, (n_before, n_after))
    # history
    pg.click(".ni[data-k=history]")
    pg.wait_for_timeout(800)
    pg.screenshot(path=shots + "/04_history.png")
    pg.click(".f[data-f=you]")
    pg.wait_for_timeout(600)
    ok("history: 'By you' shows the training", "You" in pg.inner_text("#htab"), pg.inner_text("#htab")[:200])
    # whitelist
    pg.click(".ni[data-k=whitelist]")
    pg.fill("#wli", "203.0.113.50")
    pg.fill("#wln", "test")
    pg.click("#wlf button")
    pg.wait_for_timeout(800)
    ok("whitelist: added", "203.0.113.50" in pg.inner_text("#wlt"))
    pg.screenshot(path=shots + "/05_whitelist.png")
    # plugins + guard
    pg.click(".ni[data-k=plugins]")
    pg.wait_for_timeout(500)
    pg.screenshot(path=shots + "/06_plugins.png")
    pg.click(".ni[data-k=guard]")
    pg.wait_for_timeout(500)
    ok("guard page shown", "Guard" in pg.inner_text("#p-guard"), pg.inner_text("#p-guard"))
    pg.screenshot(path=shots + "/07_guard.png")
    # seal mode
    pg.goto(URL + "#seal")
    pg.wait_for_timeout(1200)
    licensed = "needs a licence" not in pg.inner_text("#p-seal")
    if licensed:
        pg.click("[data-w=site]")
        pg.wait_for_timeout(300)
        pg.select_option("#ssite", "shop.example.com") if pg.locator("#ssite option", has_text="shop.example.com").count() else None
        site = pg.eval_on_selector("#ssite", "e=>e.value")
        pg.screenshot(path=shots + "/08_seal_setup.png")
        pg.click("#sstart")
        pg.wait_for_timeout(1500)
        f = "user1/shop.example.com-ssl_log" if site == "shop.example.com" else None
        if f:
            for p in ["/", "/cart/", "/product/red-shoe-12/", "/product/blue-bag-55/", "/assets/a.css", "/assets/b.js", "/checkout/"]:
                log_line(f, "198.51.100.20", "GET", p)
            log_line(f, "198.51.100.20", "POST", "/checkout/")
        pg.wait_for_timeout(8000)
        pg.screenshot(path=shots + "/09_seal_learning.png")
        ok("seal: learning shows learned requests", pg.locator("#p-seal .pl li").count() >= 5, pg.locator("#p-seal .pl li").count())
        pg.click("#sstop")
        pg.wait_for_timeout(1200)
        pg.screenshot(path=shots + "/10_seal_review.png")
        pg.click("#sseal")
        pg.wait_for_timeout(1200)
        pg.screenshot(path=shots + "/11_sealed.png")
        ok("seal: sealed", "Sealed" in pg.inner_text("#p-seal"))
        time.sleep(4)                                      # next read picks up the sealed state
        if f:
            log_line(f, "198.51.100.21", "GET", "/product/green-hat-99/")   # learned shape -> allowed
            log_line(f, "198.51.100.21", "GET", "/wp-admin/new-thing.php")    # not learned -> would block
        time.sleep(6)
        pg.goto(URL + "#history")
        pg.wait_for_timeout(800)
        pg.click(".f[data-f=wb]")
        pg.wait_for_timeout(800)
        t = pg.inner_text("#htab")
        ok("seal: not-learned request shows as Would block", "new-thing.php" in t, t[:300])
        ok("seal: learned shape not flagged", "green-hat" not in t)
        pg.screenshot(path=shots + "/12_would_block.png")
    else:
        pg.screenshot(path=shots + "/08_seal_unlicensed.png")
        ok("seal unlicensed: message only", "This server is not licensed. Contact your administrator." in pg.inner_text("#p-seal"))
    pg.goto(URL + "#logs")
    pg.wait_for_timeout(800)
    pg.screenshot(path=shots + "/13_logs.png")
    ok("no page errors", not errs, errs)
    b.close()

for good, name, got in res:
    print("%s  %s%s" % ("PASS" if good else "FAIL", name, "" if good else "   got: %r" % (got,)))
print("%d passed, %d failed" % (sum(r[0] for r in res), sum(not r[0] for r in res)))
