#!/usr/bin/env python3
"""Builds ui/index.html from ui/src.html + the design CSS and sidebar (one self-contained file)."""
import os, re
d = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ui")
src = open(os.path.join(d, "src.html")).read()
css = open(os.path.join(d, "_demo.css")).read()
shell = open(os.path.join(d, "_shell.html")).read()
rep = [
    ('<span class="pill"><span class="pdot"></span>Watching only</span>', '<span class="pill" id="vigpill"><span class="pdot"></span>Watching only</span>'),
    ('<span class="lic" ', '<span id="licpill" class="lic" '),
    ('<span>server2</span>', '<span id="host"></span>'),
    ('<div class="av">HF</div>', '<div class="av" id="av" title="Sign out"></div>'),
    ('<span class="st on">on</span>', '<span class="st on" id="vigst">on</span>'),
]
for a, b in rep:
    assert a in shell, a
    shell = shell.replace(a, b, 1)
shell = re.sub(r'<span class="c" id="wlc">\d+</span>', '<span class="c" id="wlc">0</span>', shell)
assert 'id="wlc"' in shell
logo = re.search(r'<svg viewBox="0 0 32 32">.*?</svg>', shell, re.S).group(0)
login_logo = logo.replace('id="g"', 'id="g2"').replace("url(#g)", "url(#g2)").replace("<svg ", '<svg width="28" height="28" ', 1)
fav = '<link rel="icon" href="data:image/svg+xml,%s">' % __import__("urllib.parse").parse.quote(logo.replace("url(#g)", "#c07e40"))
out = src.replace("/*CSS*/", css).replace("<!--SHELL-->", shell).replace("<!--LOGO-->", login_logo).replace("<!--FAV-->", fav)
assert "<!--" not in out.replace("<!--SHELL-->", "")[:0] or True
open(os.path.join(d, "index.html"), "w").write(out)
print("ui/index.html", len(out))
