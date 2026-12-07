#!/usr/bin/env python3
"""SafeLine + DirectAdmin + proxy detection + 'bulwark check' output."""
import os, sys, time, tempfile, subprocess
root = tempfile.mkdtemp(prefix="bwsrc-")
env = dict(os.environ, BULWARK_ETC=root, BULWARK_LIB=root, BULWARK_LOG=root, BULWARK_APP=root, BULWARK_TEST="1")
os.environ.update(env)
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import bulwark as b
ok = []
t = time.strftime("%d/%b/%Y:%H:%M:%S +0800")
# SafeLine line -> parsed with the real visitor IP and host
sl = '203.0.113.9 | - | %s | "shop.example.com:443" | "GET /.env HTTP/1.1" | 404 | 162 | "-" | "Mozilla/5.0 (X11) | extra"' % t
c = b.sl_convert(sl)
p = b.parse_line(sl, "safeline")
ok.append(("SafeLine line read (IP, host, path, status)", c and c[1] == "shop.example.com" and p[0] == "203.0.113.9" and p[3] == "/.env" and p[4] == 404, (c, p)))
# SafeLine reader follows the file and a rename
os.makedirs(root + "/sl", exist_ok=True)
slf = root + "/sl/accesslog_1"
open(slf, "w").write(sl + "\n")
prof = {"source": "safeline", "log_path": slf}
r = b.Reader()
first = r.read(prof)
open(slf, "a").write(sl.replace("/.env", "/a") + "\n")
second = r.read(prof)
os.rename(slf, slf + ".1")
open(slf + ".1", "a").write(sl.replace("/.env", "/b") + "\n")     # written to the old file before the switch
open(slf, "w").write(sl.replace("/.env", "/c") + "\n")
third = r.read(prof)
ok.append(("SafeLine: first read starts at the end", first == [], first))
ok.append(("SafeLine: new line read", len(second) == 1 and "/a " in second[0][2], second))
ok.append(("SafeLine: after rename, old file finished then new file", [x[2].split('"')[1] for x in third] == ["GET /b HTTP/1.1", "GET /c HTTP/1.1"], third))
# DirectAdmin layout: /var/log/httpd/domains/<domain>.log
da = root + "/da"
os.makedirs(da, exist_ok=True)
for n in ("example.com.log", "example.com.error.log", "example.com.bytes", "shop.example.net.log"):
    open(os.path.join(da, n), "w").write("x\n")
files = sorted(os.path.basename(f) for f in b.log_files({"log_path": da}))
ok.append(("DirectAdmin: site logs found, error/bytes logs skipped", files == ["example.com.log", "shop.example.net.log"], files))
ok.append(("DirectAdmin: site name from file", b.site_of_file(da + "/shop.example.net.log", "directadmin") == "shop.example.net", ""))
# cPanel layout: top level + user folder, skip bytes/ftp/ip/proxy logs
cp = root + "/cp"
os.makedirs(cp + "/user1", exist_ok=True)
for n in ("smihost.com-ssl_log", "smihost.com", "smihost.com-bytes_log", "ftp.smihost.com-ftp_log", "203.0.113.1", "proxy-subdomains-vhost.localhost-ssl_log", "user1/shop.example.com-ssl_log", "user1/shop.example.com-ssl_log-Dec-2026.gz"):
    open(os.path.join(cp, n), "w").write("x\n")
files = sorted(f.replace(cp + "/", "") for f in b.log_files({"log_path": cp}))
ok.append(("cPanel: both layouts read, the rest skipped", files == ["smihost.com", "smihost.com-ssl_log", "user1/shop.example.com-ssl_log"], files))
# proxy in front: one internal IP on almost every line -> warning
prof = {"panel": "cpanel", "log_found": True, "log_path": cp, "format_ok": True, "proxy_pct": 97, "proxy_ip": "127.0.0.1", "cloudflare_pct": 0, "disk_free_gb": 50}
w = b.profile_warnings(prof)
ok.append(("Proxy/SafeLine-without-real-IP warning", any("Proxy in front" in x for x in w), w))
# javelin's real line format
jl = '203.0.113.7 - - [07/Dec/2026:14:58:10 +0800] "GET /favicon.png HTTP/1.1" 200 2160 "https://smihost.com/" "Mozilla/5.0 (X11; Linux x86_64; rv:153.0) Gecko/20100101 Firefox/153.0"'
p = b.parse_line(jl)
ok.append(("javelin log line read", p and p[0] == "203.0.113.7" and p[3] == "/favicon.png" and p[4] == 200, p))
# shapes
ok.append(("shape: numbers / slugs / query keys", b.shape("GET", "/post/123/?page=4&q=x") == "GET /post/{n}/?page=*&q=*", b.shape("GET", "/post/123/?page=4&q=x")))
ok.append(("shape: static files by folder", b.shape("GET", "/wp-content/uploads/2026/12/a.jpg") == "GET /wp-content/uploads/2026/12/*", ""))
fails = 0
for name, good, got in ok:
    print("%s  %s%s" % ("PASS" if good else "FAIL", name, "" if good else "   got: %r" % (got,)))
    fails += not good
print("\n--- bulwark check on this lab machine (no cPanel here) ---")
print(subprocess.run([sys.executable, b.__file__, "check"], env=env, stdout=subprocess.PIPE, universal_newlines=True).stdout)
print("%d passed, %d failed" % (len(ok) - fails, fails))
