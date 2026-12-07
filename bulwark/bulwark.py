#!/usr/bin/env python3
# Bulwark - watch and learn web traffic on cPanel / DirectAdmin servers.
# Core + Vigil (watch only). This version never blocks, never bans and never touches a firewall.
# Works on Python 3.6 and newer, standard library only.
import os, sys, re, json, time, socket, sqlite3, hashlib, hmac, secrets, subprocess, shutil, signal
import ipaddress, threading, base64, tempfile
from urllib.parse import unquote, urlsplit, parse_qsl

VERSION = "0.1.0"

ETC = os.environ.get("BULWARK_ETC", "/etc/bulwark")
LIB = os.environ.get("BULWARK_LIB", "/var/lib/bulwark")
LOGD = os.environ.get("BULWARK_LOG", "/var/log/bulwark")
APP = os.environ.get("BULWARK_APP", "/usr/local/bulwark")
CONF = ETC + "/bulwark.conf"
DB = LIB + "/bulwark.db"
PROFILE = LIB + "/profile.json"
OFFSETS = LIB + "/offsets.json"
HEART = LIB + "/vigil.heartbeat"
ALOG = LOGD + "/vigil.log"
LIC_JSON, LIC_SIG = ETC + "/licence.json", ETC + "/licence.sig"
LIC_PUB = APP + "/licence_pub.pem"
PASSF, ALLOWF = ETC + "/gui.pass", ETC + "/gui.allow"
NOT_LICENSED = "This server is not licensed. Contact your administrator."

OFFICE_IPS = "103.2.80.196 128.199.90.208 104.131.135.243 20.158.201.146 203.223.152.154 13.56.87.214 69.12.78.213"

DEFAULTS = {
    "VIGIL": "on",                 # on | off (turned off from the Plugins page)
    "LOG_SOURCE": "auto",          # auto | apache | nginx | directadmin | safeline
    "DOMLOG_DIR": "/usr/local/apache/domlogs",
    "NGINX_LOG_DIR": "/var/log/nginx/domains",
    "DA_LOG_DIR": "/var/log/httpd/domains",
    "SAFELINE_LOG": "/data/safeline/logs/nginx/safeline/accesslog_1",
    "READ_EVERY": "30",            # seconds between reads of the new log lines
    "RECHECK_MIN": "60",           # minutes between re-learning the server structure
    "KEEP_DAYS": "45",             # history and activity log
    "MAX_IPS": "100000",           # visitors kept in memory (oldest forgotten first)
    "OFFICE_IPS": OFFICE_IPS,      # never labelled, never logged
    "GUI_PORT": "6190",
    "UPDATE_URL": "https://github.com/HanifPaan/tools/archive/refs/heads/main.tar.gz",   # Bulwark lives in tools/bulwark/
}


# ------------------------------------------------------------------ small helpers
def sh(cmd, inp=None, timeout=60):
    """Run a command; never raises. Returns an object with .returncode and .stdout."""
    class R(object):
        pass
    r = R()
    try:
        p = subprocess.run(cmd, shell=isinstance(cmd, str), input=inp, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, universal_newlines=True, timeout=timeout)
        r.returncode, r.stdout = p.returncode, p.stdout
    except Exception as e:
        r.returncode, r.stdout = 127, str(e)
    return r


def jload(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return default


def jsave(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f)
    os.replace(tmp, path)


def alog(msg):
    """Bulwark's own activity log (the Logs page). Never the visitors' requests."""
    try:
        os.makedirs(LOGD, exist_ok=True)
        with open(ALOG, "a") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + msg + "\n")
    except Exception:
        pass


def load_conf():
    c = dict(DEFAULTS)
    try:
        for line in open(CONF):
            line = line.split("#", 1)[0].strip()
            if "=" in line:
                k, v = line.split("=", 1)
                c[k.strip()] = v.strip().strip('"')
    except Exception:
        pass
    return c


def set_conf(key, value):
    lines, done = [], False
    try:
        lines = open(CONF).read().splitlines()
    except Exception:
        pass
    for i, l in enumerate(lines):
        if re.match(r"^\s*%s\s*=" % re.escape(key), l):
            lines[i] = '%s="%s"' % (key, value)
            done = True
    if not done:
        lines.append('%s="%s"' % (key, value))
    with open(CONF + ".tmp", "w") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(CONF + ".tmp", CONF)


def nets_of(text):
    out = []
    for w in re.split(r"[\s,]+", text or ""):
        try:
            if w:
                out.append(ipaddress.ip_network(w, strict=False))
        except ValueError:
            pass
    return out


def in_nets(ip, nets):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for n in nets:
        if a.version == n.version and a in n:
            return True
    return False


def server_ips():
    ips = set()
    try:
        ips.add(open("/var/cpanel/mainip").read().strip())
    except Exception:
        pass
    out = sh("hostname -I 2>/dev/null").stdout.split()
    ips.update(out)
    return sorted(i for i in ips if i)


def main_ip():
    try:
        ip = open("/var/cpanel/mainip").read().strip()
        if ip:
            return ip
    except Exception:
        pass
    ips = server_ips()
    return ips[0] if ips else ""


def human_n(n):
    return "{:,}".format(int(n))


# ------------------------------------------------------------------ licence (basic, signed with openssl)
def licence():
    """-> dict(ok, msg, plugins, expires). Only "This server is not licensed..." is ever shown when it fails."""
    res = {"ok": False, "msg": NOT_LICENSED, "plugins": [], "expires": 0}
    if not (os.path.isfile(LIC_JSON) and os.path.isfile(LIC_SIG) and os.path.isfile(LIC_PUB)):
        return res
    try:
        sig = base64.b64decode(open(LIC_SIG).read().strip())
        with tempfile.NamedTemporaryFile(delete=False) as t:
            t.write(sig)
        r = sh(["openssl", "dgst", "-sha256", "-verify", LIC_PUB, "-signature", t.name, LIC_JSON])
        os.unlink(t.name)
        if r.returncode != 0 or "Verified OK" not in r.stdout:
            return res
        d = json.load(open(LIC_JSON))
        if d.get("ip") not in server_ips():
            return res
        if int(d.get("expires", 0)) < time.time():
            return res
        res.update(ok=True, msg="", plugins=d.get("plugins", []), expires=int(d.get("expires", 0)))
    except Exception:
        pass
    return res


# ------------------------------------------------------------------ learning the server (no hardcoded layout)
CF_NETS = nets_of("173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 "
                  "190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 "
                  "104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 2400:cb00::/32 2606:4700::/32 2803:f800::/32 "
                  "2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32")

LOG_RE = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "([^"]*)" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?')


def listening_443():
    out = sh("ss -ltnp 2>/dev/null").stdout
    names = set()
    for l in out.splitlines():
        if re.search(r":443\s", l):
            names.update(re.findall(r'\(\("([^"]+)"', l))
    return names


def running(name_re):
    return sh(["pgrep", "-f", name_re]).returncode == 0


def safeline_present(c):
    if os.path.isdir("/data/safeline"):
        return True
    if shutil.which("docker"):
        return "safeline" in sh("docker ps --format '{{.Names}}' 2>/dev/null", timeout=10).stdout.lower()
    return False


def fresh(path, minutes=60):
    try:
        return time.time() - os.path.getmtime(path) < minutes * 60
    except OSError:
        return False


def recent_file_in(d, minutes=60):
    for root, dirs, files in os.walk(d):
        for f in files:
            if fresh(os.path.join(root, f), minutes):
                return True
        if root.count(os.sep) - d.count(os.sep) >= 1:
            dirs[:] = []
    return False


def detect(c):
    """Look at the server as it is now and return its profile. Read-only."""
    p = {"t": int(time.time()), "hostname": socket.gethostname(), "python": sys.version.split()[0]}
    if os.path.isdir("/usr/local/cpanel"):
        p["panel"] = "cpanel"
        p["panel_version"] = sh("/usr/local/cpanel/cpanel -V 2>/dev/null").stdout.strip()
    elif os.path.isdir("/usr/local/directadmin"):
        p["panel"] = "directadmin"
    else:
        p["panel"] = "none"
    try:
        p["os"] = open("/etc/redhat-release").read().strip()
    except Exception:
        m = re.search(r'PRETTY_NAME="([^"]+)"', open("/etc/os-release").read()) if os.path.isfile("/etc/os-release") else None
        p["os"] = m.group(1) if m else "unknown"
    web = []
    if running("lshttpd|litespeed"):
        web.append("litespeed")
    if running("/usr/sbin/httpd|apache2"):
        web.append("apache")
    if running("nginx: master"):
        web.append("nginx")
    p["webservers"] = web
    p["front_443"] = sorted(listening_443())
    p["safeline"] = safeline_present(c)

    want = c["LOG_SOURCE"]
    if want in ("apache", "nginx", "directadmin", "safeline"):
        src = want
    elif (os.path.isfile(c["SAFELINE_LOG"]) and fresh(c["SAFELINE_LOG"])) or p["safeline"]:
        src = "safeline"
    elif p["panel"] == "directadmin" and os.path.isdir(c["DA_LOG_DIR"]):
        src = "directadmin"
    elif os.path.isdir(c["NGINX_LOG_DIR"]) and "nginx" in p["front_443"] and recent_file_in(c["NGINX_LOG_DIR"]):
        src = "nginx"
    else:
        src = "apache"
    p["source"] = src
    p["log_path"] = os.path.realpath({"apache": c["DOMLOG_DIR"], "nginx": c["NGINX_LOG_DIR"],
                                      "directadmin": c["DA_LOG_DIR"], "safeline": c["SAFELINE_LOG"]}[src])
    files = log_files(p) if src != "safeline" else ([p["log_path"]] if os.path.isfile(p["log_path"]) else [])
    p["log_files"] = len(files)
    p["log_found"] = bool(files)

    # sample the newest lines: format + do they show real visitor IPs?
    sample = sample_lines(p, files)
    parsed = [parse_line(l, src) for l in sample]
    good = [x for x in parsed if x]
    p["sample_lines"] = len(sample)
    p["format_ok"] = (len(good) >= 0.8 * len(sample)) if sample else None
    mine = set(server_ips())
    ips = [x[0] for x in good]
    internal = [i for i in ips if i in mine or _private(i)]
    cf = [i for i in ips if in_nets(i, CF_NETS)]
    p["proxy_pct"] = int(100 * len(internal) / len(ips)) if ips else 0
    p["proxy_ip"] = max(set(internal), key=internal.count) if internal else ""
    p["cloudflare_pct"] = int(100 * len(cf) / len(ips)) if ips else 0
    st = os.statvfs(LIB if os.path.isdir(LIB) else "/")
    p["disk_free_gb"] = round(st.f_bavail * st.f_frsize / 1e9, 1)
    p["cpus"] = os.cpu_count() or 1
    try:
        p["load"] = os.getloadavg()[0]
    except OSError:
        p["load"] = 0
    return p


def _private(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback
    except ValueError:
        return False


def profile_warnings(p):
    """Plain-language problems with what was learned. Empty list = fine."""
    w = []
    if p["panel"] == "none":
        w.append("No cPanel or DirectAdmin found: site names and folders cannot be matched.")
    if not p["log_found"]:
        w.append("No web logs found at %s." % p["log_path"])
    if p.get("format_ok") is False:
        w.append("The web log format is not the usual one: some lines cannot be read.")
    if p.get("proxy_pct", 0) > 60:
        w.append("Proxy in front: %d%% of recent lines come from %s, not from visitors. Real visitor IPs are hidden."
                 % (p["proxy_pct"], p["proxy_ip"]))
    if p.get("cloudflare_pct", 0) > 30:
        w.append("Cloudflare in front: %d%% of recent lines show Cloudflare IPs, not the real visitor IP." % p["cloudflare_pct"])
    if p["disk_free_gb"] < 2:
        w.append("Less than 2 GB free disk: history will not be written.")
    return w


def python_ok():
    return sys.version_info >= (3, 6)


# ------------------------------------------------------------------ which files are site logs
SKIP_NAME = re.compile(r"(\.gz|\.bytes|\.bz2|\.zip|\.bkup|\.offset|\.tmp|-bytes_log|-ftp_log|\.error\.log|_log\.\d+|\.\d+)$|^ftp\.|^ftpxferlog"
                       r"|^proxy-subdomains-vhost|^127\.0\.0\.1|^[0-9.]+(-ssl_log)?$|^error_log|^access_log$|^ssl_log$|^suphp_log")


def site_of_file(path, src):
    n = os.path.basename(path)
    if src == "directadmin":
        n = re.sub(r"\.log$", "", n)
    n = re.sub(r"-ssl_log$", "", n)
    return n.lower()


def log_files(p):
    """Every per-site access log under the learned folder: top level and one folder down (cPanel keeps both)."""
    d, out = p["log_path"], []
    if not os.path.isdir(d):
        return out
    try:
        top = os.scandir(d)
    except OSError:
        return out
    for e in top:
        try:
            if e.is_file(follow_symlinks=False):
                if not SKIP_NAME.search(e.name):
                    out.append(e.path)
            elif e.is_dir(follow_symlinks=False):
                for e2 in os.scandir(e.path):
                    if e2.is_file(follow_symlinks=False) and not SKIP_NAME.search(e2.name):
                        out.append(e2.path)
        except OSError:
            continue
    return out


def sample_lines(p, files, n=3000):
    newest = []
    for f in files:
        try:
            newest.append((os.path.getmtime(f), f))
        except OSError:
            pass
    lines = []
    for _, f in sorted(newest, reverse=True)[:30]:
        try:
            with open(f, "rb") as fh:
                fh.seek(max(0, os.path.getsize(f) - 128 * 1024))
                lines += fh.read().decode("utf-8", "replace").splitlines()[1:][-300:]
        except OSError:
            continue
        if len(lines) >= n:
            break
    return lines[-n:]


def sites_map():
    """domain -> (user, docroot), from the panel's own files."""
    m = {}
    try:
        for l in open("/etc/userdatadomains"):
            dom, _, rest = l.partition(": ")
            parts = rest.strip().split("==")
            if len(parts) >= 5:
                m[dom.strip().lower()] = (parts[0], parts[4])
    except Exception:
        pass
    da = "/usr/local/directadmin/data/users"
    if not m and os.path.isdir(da):
        for u in os.listdir(da):
            try:
                for d in open(os.path.join(da, u, "domains.list")).read().split():
                    m[d.lower()] = (u, "/home/%s/domains/%s/public_html" % (u, d))
            except Exception:
                continue
    return m


# ------------------------------------------------------------------ parsing one log line
MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
_TS_CACHE = {}


def log_time(s):
    """'07/Dec/2026:14:58:10 +0800' -> epoch seconds (the line carries its own time zone)."""
    key = s[:17]
    base = _TS_CACHE.get(key)
    if base is None:
        try:
            import calendar
            d, mon, rest = s[:2], s[3:6], s[7:]
            y, hh, mm = int(rest[0:4]), int(rest[5:7]), int(rest[8:10])
            tz = s[21:26] if len(s) >= 26 else "+0000"
            off = (int(tz[1:3]) * 3600 + int(tz[3:5]) * 60) * (1 if tz[0] == "+" else -1)
            base = calendar.timegm((y, MONTHS[mon], int(d), hh, mm, 0)) - off
        except Exception:
            base = int(time.time()) - int(time.time()) % 60
        if len(_TS_CACHE) > 5000:
            _TS_CACHE.clear()
        _TS_CACHE[key] = base
    try:
        return base + int(s[18:20])
    except ValueError:
        return base


def sl_convert(line):
    """SafeLine access log line -> combined log line + host (same reading as threat_watch and kicks)."""
    f = line.rstrip("\n").split(" | ")
    if len(f) < 9:
        return None
    ip = f[0].strip()
    if not re.match(r"^[0-9a-fA-F.:]+$", ip):
        return None
    host = re.sub(r":[0-9]+$", "", f[3].replace('"', "").strip().lower())
    ua = " | ".join(f[8:])
    return "%s - - [%s] %s %s %s %s %s" % (ip, f[2], f[4], f[5], f[6], f[7], ua), host


def parse_line(line, src="apache"):
    """-> (ip, ts, method, target, status, ua, referer) or None."""
    if src == "safeline":
        c = sl_convert(line)
        if not c:
            return None
        line = c[0]
    m = LOG_RE.match(line)
    if not m:
        return None
    ip, ts, req, status, _size, ref, ua = m.groups()
    parts = req.split(" ")
    if len(parts) < 2:
        return None
    return ip, log_time(ts), parts[0][:10], parts[1][:2048], int(status), ua or "", ref or ""


# ------------------------------------------------------------------ following the logs (only new lines)
class Reader(object):
    """Reads only what was added since the last read. A log seen for the first time starts at its end,
    so Bulwark never re-reads old traffic. Handles cPanel rotation (file emptied or replaced)."""
    MAX_PER_FILE = 16 * 1024 * 1024
    MAX_PER_CYCLE = 256 * 1024 * 1024

    def __init__(self):
        self.off = jload(OFFSETS, {})

    def save(self):
        jsave(OFFSETS, self.off)

    def _read(self, path, budget):
        try:
            st = os.stat(path)
        except OSError:
            return b""
        ino, off = self.off.get(path, [st.st_ino, None])
        if off is None:                       # never seen: start at the end
            self.off[path] = [st.st_ino, st.st_size]
            return b""
        chunk = b""
        if ino != st.st_ino:                  # file replaced (rotation / SafeLine rename): finish the old one if still there
            if path.endswith("accesslog_1"):
                d = os.path.dirname(path)
                for n in os.listdir(d):
                    q = os.path.join(d, n)
                    try:
                        if q != path and os.stat(q).st_ino == ino:
                            with open(q, "rb") as f:
                                f.seek(off)
                                chunk = f.read(min(budget, self.MAX_PER_FILE))
                            chunk = chunk[:chunk.rfind(b"\n") + 1]
                            break
                    except OSError:
                        continue
            off = 0
        if st.st_size < off:                  # emptied by rotation: start again from the top
            off = 0
        if st.st_size > off:
            try:
                with open(path, "rb") as f:
                    f.seek(off)
                    new = f.read(min(budget, self.MAX_PER_FILE))
            except OSError:
                new = b""
            cut = new.rfind(b"\n") + 1
            off += cut
            chunk += new[:cut]
        self.off[path] = [st.st_ino, off]
        return chunk

    def read(self, prof):
        """-> list of (site, logfile, raw line)."""
        src, out, budget = prof["source"], [], self.MAX_PER_CYCLE
        if src == "safeline":
            p = prof["log_path"]
            data = self._read(p, budget)
            for raw in data.splitlines():
                c = sl_convert(raw.decode("utf-8", "replace"))
                if c:
                    out.append((c[1], p, c[0]))
            return out
        files = log_files(prof)
        alive = set(files)
        for p in list(self.off):
            if p not in alive:
                del self.off[p]
        for p in files:
            if budget <= 0:
                break
            data = self._read(p, budget)
            if not data:
                continue
            budget -= len(data)
            site = site_of_file(p, src)
            for raw in data.splitlines():
                out.append((site, p, raw.decode("utf-8", "replace")))
        return out


# ------------------------------------------------------------------ request shapes (patterns)
STATIC_RE = re.compile(r"\.(css|js|mjs|png|jpe?g|gif|svg|webp|avif|ico|bmp|woff2?|ttf|eot|otf|map|mp4|webm|mp3|wav|pdf)$", re.I)
NUM_RE = re.compile(r"^\d+$")
HEX_RE = re.compile(r"^[0-9a-fA-F]{8,}$|^[0-9a-fA-F-]{32,36}$")


def _seg(s):
    if NUM_RE.match(s):
        return "{n}"
    if HEX_RE.match(s):
        return "{id}"
    if len(s) > 40 or (re.search(r"\d", s) and "-" in s):
        return "{slug}"
    return s


def shape(method, target):
    """GET /post/123/?page=4 -> 'GET /post/{n}/?page=*'.  Static files -> 'GET /folder/*'."""
    u = urlsplit(target)
    path = u.path or "/"
    if STATIC_RE.search(path):
        return "%s %s/*" % (method, path.rsplit("/", 1)[0] or "")
    p = "/".join(_seg(x) for x in path.split("/"))
    if u.query:
        keys = sorted(set(k for k, _ in parse_qsl(u.query, keep_blank_values=True)))[:8]
        if keys:
            p += "?" + "&".join(k + "=*" for k in keys)
    return "%s %s" % (method, p[:300])


# ------------------------------------------------------------------ Vigil: what each request looks like
SCANNER_UA = re.compile(r"sqlmap|nikto|nuclei|wpscan|masscan|zgrab|nmap|acunetix|netsparker|dirbuster|gobuster|ffuf|wfuzz"
                        r"|jorgee|zmeu|morfeus|fimap|havij|commix|xsser|openvas|nessus|whatweb|joomscan|droopescan", re.I)
BOT_UA = re.compile(r"^-?$|python-requests|python-urllib|aiohttp|go-http-client|curl/|wget/|libwww|java/|okhttp|httpclient"
                    r"|scrapy|headless|phantomjs|node-fetch|axios/", re.I)
CMD_RE = re.compile(r"(;|\||`|\$\(|&&)\s*(wget|curl|bash|sh|nc|ncat|python\d?|perl|php|chmod|rm\s)\b|\b(wget|curl)\s+-?\S*\s*https?://"
                    r"|/bin/(ba)?sh\b|\$\{jndi:|base64_decode\s*\(|\beval\s*\(|\bsystem\s*\(|shell_exec|passthru\s*\(|allow_url_include"
                    r"|php://input|auto_prepend_file|\bcmd=(id|whoami|uname|ls|cat)\b", re.I)
TRAV_RE = re.compile(r"\.\./\.\./|\.\.\\\.\.\\|/etc/passwd|/etc/shadow|win\.ini|proc/self/environ|boot\.ini", re.I)
SQLI_RE = re.compile(r"union(\s|\+|/\*\*/)+(all(\s|\+)+)?select|information_schema|\bsleep\s*\(\s*\d|benchmark\s*\(|waitfor\s+delay"
                     r"|extractvalue\s*\(|updatexml\s*\(|'\s*or\s*'?1'?\s*=\s*'?1|\bor\s+1\s*=\s*1\b|load_file\s*\(|into\s+outfile", re.I)
XSS_RE = re.compile(r"<script|javascript:|onerror\s*=|onload\s*=|<svg[^>]*on\w+=|alert\s*\(|document\.cookie", re.I)
SHELL_NAME = re.compile(r"/(wso|c99|r57|alfa\w*|shell\d*|cmd|b374k|xleet\w*|marijuana|priv8|indoxploit|mini|leaf\w*mailer"
                        r"|up\d*|uploader|bypass|haxor|webshell|0x\w+)\.ph(p\d?|tml|ar)$", re.I)
UPLOAD_PHP = re.compile(r"/(wp-content/uploads|images|uploads|upload|files|tmp|cache|media)/.*\.ph(p\d?|tml|ar)$", re.I)
SECRETS = re.compile(r"(^|/)(\.env(\.\w+)?|\.git/(config|HEAD|index)|\.svn/entries|\.hg/|\.aws/credentials|\.ssh/id_\w+|id_rsa"
                     r"|\.htpasswd|\.DS_Store|wp-config\.php(\.|~|\.bak|\.old|\.save|\.swp|\.txt|\.orig)\w*|config\.php\.(bak|old|save)"
                     r"|configuration\.php\.(bak|old|save)|phpinfo\.php|info\.php|(backup|dump|database|db|site|www)\.(sql|tar|tar\.gz|zip)"
                     r"|\.npmrc|\.pypirc|docker-compose\.ya?ml|\.bash_history|server-status|\.vscode/sftp\.json|sftp-config\.json)$", re.I)
LOGIN_POST = re.compile(r"(/wp-login\.php|/xmlrpc\.php|/administrator/index\.php|/user/login|/login|/signin|/auth/login"
                        r"|/admin/login|/wp-admin/admin-ajax\.php\?action=login)$", re.I)
UPLOAD_ADMIN = re.compile(r"option=com_installer|/wp-admin/update\.php\?action=upload-|/wp-admin/(plugin|theme)-install\.php"
                          r"|/wp-admin/async-upload\.php|/wp-admin/plugin-editor\.php|/wp-admin/theme-editor\.php", re.I)
SUSPECT = re.compile(r"[;|`$<>'\"\\(]|\.\.|%|wget|curl|/etc/|jndi|base64|eval|system|exec|passthru|union|select|sleep|script"
                     r"|onerror|onload|alert|cmd=|php:|allow_url|auto_prepend|win\.ini|/proc/|benchmark|waitfor|outfile|load_file"
                     r"|information_schema|/bin/", re.I)
LOGGED_PREFIX = ("/wp-admin/", "/administrator/", "/rest/", "/admin", "/dashboard", "/panel", "/backend")
# logged-in signs that can be read from a log line (no cookies in web logs)
LOGGED_IN = [
    (re.compile(r"^/wp-admin/(?!admin-ajax|install|setup-config|load-|css/|js/|images/)"), (200,), "WordPress admin"),
    (re.compile(r"^/administrator/index\.php\?option=com_(?!login)"), (200,), "Joomla admin"),
    (re.compile(r"^/rest/(?!login|settings)"), (200,), "n8n"),
    (re.compile(r"^/(admin|dashboard|panel|backend)(/|$)"), (200,), "the admin area"),
]

CATEGORY = {
    "tool": "Hacker tool", "cmd": "Command in link", "trav": "Path tricks", "sqli": "Database attack",
    "xss": "Script in link", "shell": "Shell file", "secret": "Secret files", "guess": "Password guessing",
    "grab": "Page grabbing", "upload": "File upload", "seal": "Not learned",
}
OBVIOUS = {"tool": 97, "cmd": 95, "trav": 92, "sqli": 93, "xss": 88, "shell": 94}
WHY = {
    "secret": "Looking for secret files (passwords, keys, backups).",
    "guess": "Many login attempts in a short time.",
    "grab": "Reads many pages fast without loading images or CSS.",
    "upload": "Upload or install from an admin area.",
    "seal": "Not learned while Seal mode was learning.",
}


class Visitor(object):
    __slots__ = ("last", "sites", "secrets", "bot")

    def __init__(self):
        self.last, self.sites, self.secrets, self.bot = 0, {}, set(), False


class SiteState(object):
    __slots__ = ("minute", "html", "static", "pages", "grab_done", "win10", "logins", "guess_done",
                 "logged", "logged_as", "browser")

    def __init__(self):
        self.minute, self.html, self.static, self.pages, self.grab_done = 0, 0, 0, None, False
        self.win10, self.logins, self.guess_done = 0, 0, False
        self.logged, self.logged_as, self.browser = False, "", False


class Vigil(object):
    """Labels each request: Normal (counted only), To check (50/50), Bad (obvious attack), Would block (Seal).
    Watch only: nothing here blocks anything."""

    def __init__(self, store, conf):
        self.store, self.conf = store, conf
        self.v = {}
        office = nets_of(conf["OFFICE_IPS"])
        self.office_ips = set(str(n.network_address) for n in office if n.num_addresses == 1)
        self.office_nets = [n for n in office if n.num_addresses > 1]
        self.ua_cache = {}
        self.max_ips = int(conf["MAX_IPS"])
        self.reload()

    def reload(self):
        self.white = nets_of(" ".join(r[0] for r in self.store.q("SELECT ip FROM whitelist")))
        self.rules = self.store.rules()
        self.lic = licence()["ok"]
        self.seal = {}
        self.reload_seal()

    def reload_seal(self):
        """Seal state is checked on every read, so learning starts with the very next log lines."""
        s = self.store.seal_get()
        if s != self.seal:
            self.seal = s
            self.seal_set = self.store.seal_patterns_set() if s.get("state") == "sealed" else {}

    def forget_idle(self, now):
        if len(self.v) <= self.max_ips:
            cut = now - 600
        else:
            cut = sorted(x.last for x in self.v.values())[len(self.v) - self.max_ips]
        for ip in [ip for ip, x in self.v.items() if x.last < cut]:
            del self.v[ip]

    # ---- training: does a saved rule decide this?
    def trained(self, ip, site, cat, pattern):
        for r in self.rules:
            if r["scope"] == "site" and r["site"] != site:
                continue
            if r["target"] == "ip":
                if r["ip"] == ip:
                    return r["mark"]
            elif r["category"] == cat and r["pattern"] == pattern:
                return r["mark"]
        return None

    def handle(self, site, logfile, line, src, now_out):
        x = parse_line(line, src)
        if not x:
            return
        ip, ts, method, target, status, ua, ref = x
        self.store.count_total(ts)
        if ip in self.office_ips or (self.office_nets and in_nets(ip, self.office_nets)):
            return                                            # office: never labelled, never logged
        u = self.ua_cache.get(ua)
        if u is None:
            if len(self.ua_cache) > 20000:
                self.ua_cache.clear()
            u = self.ua_cache[ua] = (bool(SCANNER_UA.search(ua)), bool(BOT_UA.search(ua)))
        path_only = target.split("?", 1)[0] or "/"
        vis = self.v.get(ip)
        if vis is None:
            vis = self.v[ip] = Visitor()
        vis.last, vis.bot = ts, u[1]
        ss = vis.sites.get(site)
        if ss is None:
            ss = vis.sites[site] = SiteState()
            if len(vis.sites) > 50:
                vis.sites.pop(next(iter(vis.sites)))
        is_static = bool(STATIC_RE.search(path_only))
        if is_static:
            ss.browser = True
        elif status == 200 and path_only.startswith(LOGGED_PREFIX):
            for rx, codes, name in LOGGED_IN:
                if rx.search(target):
                    ss.logged, ss.logged_as = True, name
                    break
        login_post = method == "POST" and is_login_post(path_only, target)
        if login_post and status in (302, 303):
            ss.logged, ss.logged_as = True, ss.logged_as or "a login"
        pattern = None

        # ---- Seal mode (licence only): learn, or flag what was not learned
        seal = self.seal
        if self.lic and seal.get("state") in ("learning", "sealed"):
            if seal.get("where") == "server" or seal.get("site") == site:
                pattern = shape(method, target)
                if seal["state"] == "learning":
                    self.store.seal_learn(site, pattern)
                elif not seal_allows(self.seal_set, site, pattern, seal.get("where")):
                    self.emit(ip, site, logfile, "seal", pattern, target, status, 50, "Would block", ss, vis, ts)

        findings = []
        if u[0]:
            findings.append(("tool", None))
        if SUSPECT.search(target):                             # only links with odd characters get the full checks
            try:
                path_dec = unquote(unquote(target))
            except Exception:
                path_dec = target
            if CMD_RE.search(path_dec):
                findings.append(("cmd", None))
            if TRAV_RE.search(path_dec):
                findings.append(("trav", None))
            if "?" in target or "%" in target:
                low = path_dec.lower()
                if SQLI_RE.search(low):
                    findings.append(("sqli", None))
                if XSS_RE.search(low):
                    findings.append(("xss", None))
        if ".ph" in path_only.lower() and (SHELL_NAME.search(path_only) or
                                           (UPLOAD_PHP.search(path_only) and (method == "POST" or status == 200))):
            findings.append(("shell", None))
        if not is_static and SECRETS.search(path_only):
            vis.secrets.add(path_only.rsplit("/", 1)[-1].lower())
            if len(vis.secrets) > 20:
                vis.secrets.pop()
            # one IP trying many different secret names = obvious; one or two = 50/50
            findings.append(("secret", 90 if len(vis.secrets) >= 3 else (70 if status == 200 else 45)))
        if login_post and not ss.logged:
            w = ts // 600
            if w != ss.win10:
                ss.win10, ss.logins, ss.guess_done = w, 0, False
            ss.logins += 1
            if ss.logins >= 10 and not ss.guess_done:
                ss.guess_done = True
                findings.append(("guess", min(90, 40 + ss.logins)))
        if method == "POST" and UPLOAD_ADMIN.search(target):
            findings.append(("upload", 55))
        if not is_static:
            mnt = ts // 60
            if mnt != ss.minute:
                ss.minute, ss.html, ss.pages, ss.grab_done = mnt, 0, None, False
            ss.html += 1
            if ss.html >= 60:                                  # only fast visitors are tracked page by page
                if ss.pages is None:
                    ss.pages = set()
                if len(ss.pages) < 40:
                    ss.pages.add(path_only)
            # fast + many DIFFERENT pages + no images/CSS. Polling the same few endpoints (dashboards) is not grabbing.
            if ss.html >= 120 and ss.pages and len(ss.pages) >= 30 and not ss.browser and not ss.grab_done:
                ss.grab_done = True
                findings.append(("grab", 60))
        if not findings:
            return
        if pattern is None:
            pattern = shape(method, target)
        for cat, base in findings:
            danger = OBVIOUS.get(cat, base or 50)
            label = "Bad" if cat in OBVIOUS or (cat == "secret" and danger >= 90) else "To check"
            if label == "To check":
                if ss.logged:
                    danger -= 30
                if ss.browser:
                    danger -= 15
                if vis.bot:
                    danger += 15
                danger = max(1, min(99, danger))
            mark = self.trained(ip, site, CATEGORY[cat], pattern)
            if mark == "good":
                continue
            if mark == "bad":
                label = "Bad"
            if label != "Bad" and self.white and in_nets(ip, self.white):
                continue
            self.emit(ip, site, logfile, cat, pattern, target, status, danger, label, ss, vis, ts)

    def emit(self, ip, site, logfile, cat, pattern, target, status, danger, label, ss, vis, ts):
        self.store.event(ts, ip, site, CATEGORY[cat], pattern, target, status, label, danger)
        if label == "To check":
            self.store.check(ts, ip, site, logfile, CATEGORY[cat], pattern, danger, ss.logged, ss.logged_as,
                             ss.browser, vis.bot)


def is_login_post(path_only, target):
    """A real login form post. Joomla admin saves also POST to /administrator/index.php: only the login task counts."""
    if not LOGIN_POST.search(path_only):
        return False
    q = urlsplit(target).query.lower()
    if path_only.lower().endswith("/administrator/index.php") and q and "login" not in q:
        return False
    return True


def seal_allows(sset, site, pattern, where):
    pats = sset.get(site, ())
    if pattern in pats:
        return True
    m, _, p = pattern.partition(" ")
    p = p.split("?", 1)[0]
    while "/" in p:
        p = p.rsplit("/", 1)[0]
        if "%s %s/*" % (m, p) in pats:
            return True
    return False


# ------------------------------------------------------------------ storage (SQLite, works with old SQLite on CentOS 7)
SCHEMA = """
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, hour INTEGER, first INTEGER, last INTEGER, ip TEXT, site TEXT,
  category TEXT, pattern TEXT, sample TEXT, status INTEGER, label TEXT, danger INTEGER, count INTEGER, by TEXT,
  UNIQUE(hour, ip, site, category, pattern, label));
CREATE INDEX IF NOT EXISTS ev_last ON events(last);
CREATE INDEX IF NOT EXISTS ev_ip ON events(ip);
CREATE TABLE IF NOT EXISTS checks(id INTEGER PRIMARY KEY, site TEXT, category TEXT, pattern TEXT, first INTEGER, last INTEGER,
  hits INTEGER, visitors INTEGER, ips TEXT, n_logged INTEGER, n_browser INTEGER, n_bot INTEGER, danger INTEGER,
  logged_as TEXT, logfile TEXT, status TEXT DEFAULT 'open', UNIQUE(site, category, pattern));
CREATE TABLE IF NOT EXISTS training(id INTEGER PRIMARY KEY, t INTEGER, mark TEXT, scope TEXT, site TEXT, target TEXT,
  category TEXT, pattern TEXT, ip TEXT, by TEXT);
CREATE TABLE IF NOT EXISTS counters(hour INTEGER PRIMARY KEY, total INTEGER, bad INTEGER, chk INTEGER, wb INTEGER);
CREATE TABLE IF NOT EXISTS whitelist(ip TEXT PRIMARY KEY, note TEXT, t INTEGER);
CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS seal_patterns(site TEXT, pattern TEXT, hits INTEGER, PRIMARY KEY(site, pattern));
"""


class Store(object):
    def __init__(self, path=DB):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.db = sqlite3.connect(path, timeout=30, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
        except sqlite3.Error:
            pass
        self.db.executescript(SCHEMA)
        self.db.commit()
        self._ev, self._ck, self._cnt, self._seal = {}, {}, {}, {}

    def q(self, sql, args=()):
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def x(self, sql, args=()):
        with self.lock:
            cur = self.db.execute(sql, args)
            self.db.commit()
            return cur

    # ---- key/value (seal state, flags)
    def kv_get(self, k, default=None):
        r = self.q("SELECT v FROM kv WHERE k=?", (k,))
        return json.loads(r[0][0]) if r else default

    def kv_set(self, k, v):
        self.x("INSERT OR REPLACE INTO kv(k, v) VALUES(?, ?)", (k, json.dumps(v)))

    # ---- buffered writes from the reader
    def count_total(self, ts):
        h = ts // 3600
        c = self._cnt.get(h)
        if c is None:
            c = self._cnt[h] = [0, 0, 0, 0]
        c[0] += 1

    def event(self, ts, ip, site, cat, pattern, sample, status, label, danger, by="System"):
        h = ts // 3600
        k = (h, ip, site, cat, pattern, label)
        e = self._ev.get(k)
        if e is None:
            self._ev[k] = [ts, ts, sample[:500], status, danger, 1, by]
            c = self._cnt.setdefault(h, [0, 0, 0, 0])
            c[{"Bad": 1, "To check": 2, "Would block": 3}.get(label, 1)] += 1
        else:
            e[1], e[5] = max(e[1], ts), e[5] + 1

    def check(self, ts, ip, site, logfile, cat, pattern, danger, logged, logged_as, browser, bot):
        k = (site, cat, pattern)
        c = self._ck.get(k)
        if c is None:
            c = self._ck[k] = {"first": ts, "last": ts, "hits": 0, "ips": [], "logged": set(), "browser": set(),
                               "bot": set(), "dsum": 0, "logged_as": "", "logfile": logfile}
        c["last"] = max(c["last"], ts)
        c["hits"] += 1
        c["dsum"] += danger
        if ip not in c["ips"] and len(c["ips"]) < 50:
            c["ips"].append(ip)
        if logged:
            c["logged"].add(ip)
            c["logged_as"] = logged_as
        if browser:
            c["browser"].add(ip)
        if bot:
            c["bot"].add(ip)

    def seal_learn(self, site, pattern):
        s = self._seal.setdefault(site, {})
        s[pattern] = s.get(pattern, 0) + 1

    def flush(self):
        with self.lock:
            cur = self.db.cursor()
            for h, c in self._cnt.items():
                cur.execute("INSERT OR IGNORE INTO counters(hour, total, bad, chk, wb) VALUES(?,0,0,0,0)", (h,))
                cur.execute("UPDATE counters SET total=total+?, bad=bad+?, chk=chk+?, wb=wb+? WHERE hour=?",
                            (c[0], c[1], c[2], c[3], h))
            for (h, ip, site, cat, pat, label), e in self._ev.items():
                cur.execute("INSERT OR IGNORE INTO events(hour, first, last, ip, site, category, pattern, sample, status, label,"
                            " danger, count, by) VALUES(?,?,?,?,?,?,?,?,?,?,?,0,?)",
                            (h, e[0], e[1], ip, site, cat, pat, e[2], e[3], label, e[4], e[6]))
                cur.execute("UPDATE events SET count=count+?, last=MAX(last, ?), danger=? WHERE hour=? AND ip=? AND site=?"
                            " AND category=? AND pattern=? AND label=?", (e[5], e[1], e[4], h, ip, site, cat, pat, label))
            for (site, cat, pat), c in self._ck.items():
                r = cur.execute("SELECT * FROM checks WHERE site=? AND category=? AND pattern=?", (site, cat, pat)).fetchone()
                if r and r["status"] != "open":
                    if cur.execute("SELECT 1 FROM training WHERE target='behaviour' AND category=? AND pattern=? AND "
                                   "(scope='server' OR site=?) LIMIT 1", (cat, pat, site)).fetchone():
                        continue                              # behaviour trained: training decides from now on
                    # only one IP was trained: other visitors doing the same thing come back as a fresh item
                    cur.execute("DELETE FROM checks WHERE id=?", (r["id"],))
                    r = None
                if r:
                    ips = json.loads(r["ips"] or "[]")
                    new = [i for i in c["ips"] if i not in ips]
                    vis = r["visitors"] + len(new)
                    ips = (ips + new)[:50]
                    hits = r["hits"] + c["hits"]
                    danger = int(round((r["danger"] * r["hits"] + c["dsum"]) / float(hits)))
                    cur.execute("UPDATE checks SET last=?, hits=?, visitors=?, ips=?, n_logged=n_logged+?, n_browser=n_browser+?,"
                                " n_bot=n_bot+?, danger=?, logged_as=CASE WHEN ?<>'' THEN ? ELSE logged_as END WHERE id=?",
                                (max(r["last"], c["last"]), hits, vis, json.dumps(ips), len(c["logged"]), len(c["browser"]),
                                 len(c["bot"]), danger, c["logged_as"], c["logged_as"], r["id"]))
                else:
                    cur.execute("INSERT INTO checks(site, category, pattern, first, last, hits, visitors, ips, n_logged, n_browser,"
                                " n_bot, danger, logged_as, logfile) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                (site, cat, pat, c["first"], c["last"], c["hits"], len(c["ips"]), json.dumps(c["ips"]),
                                 len(c["logged"]), len(c["browser"]), len(c["bot"]), int(round(c["dsum"] / float(c["hits"]))),
                                 c["logged_as"], c["logfile"]))
            for site, pats in self._seal.items():
                for pat, n in pats.items():
                    cur.execute("INSERT OR IGNORE INTO seal_patterns(site, pattern, hits) VALUES(?,?,0)", (site, pat))
                    cur.execute("UPDATE seal_patterns SET hits=hits+? WHERE site=? AND pattern=?", (n, site, pat))
            self.db.commit()
            self._ev, self._ck, self._cnt, self._seal = {}, {}, {}, {}

    # ---- training
    def rules(self):
        return [dict(r) for r in self.q("SELECT * FROM training ORDER BY id DESC")]

    def train(self, check_id, mark, where, target, by="You"):
        r = self.q("SELECT * FROM checks WHERE id=?", (check_id,))
        if not r:
            return "That item is gone."
        r = r[0]
        ip = json.loads(r["ips"] or "[]")[:1]
        ip = ip[0] if ip else ""
        scope = "server" if where == "server" else "site"
        self.x("INSERT INTO training(t, mark, scope, site, target, category, pattern, ip, by) VALUES(?,?,?,?,?,?,?,?,?)",
               (int(time.time()), mark, scope, r["site"], target, r["category"], r["pattern"], ip if target == "ip" else "", by))
        if target == "ip":
            self.x("UPDATE checks SET status='trained' WHERE id=?", (check_id,))
        elif scope == "server":
            self.x("UPDATE checks SET status='trained' WHERE category=? AND pattern=? AND status='open'", (r["category"], r["pattern"]))
        else:
            self.x("UPDATE checks SET status='trained' WHERE id=?", (check_id,))
        now = int(time.time())
        self.x("INSERT OR IGNORE INTO events(hour, first, last, ip, site, category, pattern, sample, status, label, danger, count, by)"
               " VALUES(?,?,?,?,?,?,?,?,?,?,?,1,?)",
               (now // 3600, now, now, ip if target == "ip" else "", r["site"], r["category"], r["pattern"], r["pattern"], 0,
                "Good" if mark == "good" else "Bad", r["danger"], by))
        alog("TRAINED %s: %s, %s, %s on %s (%s) by %s" % (mark, "this server" if scope == "server" else "this site",
                                                       "this IP " + ip if target == "ip" else "this behaviour",
                                                       r["category"], r["site"], r["pattern"], by))
        return ""

    # ---- seal
    def seal_get(self):
        return self.kv_get("seal", {"state": "off"})

    def seal_set_state(self, d):
        self.kv_set("seal", d)

    def seal_patterns_set(self):
        out = {}
        for r in self.q("SELECT site, pattern FROM seal_patterns"):
            out.setdefault(r[0], set()).add(r[1])
        return out

    # ---- keep 45 days
    def prune(self, days):
        cut = int(time.time()) - days * 86400
        self.x("DELETE FROM events WHERE last < ?", (cut,))
        self.x("DELETE FROM checks WHERE last < ?", (cut,))
        self.x("DELETE FROM counters WHERE hour < ?", (cut // 3600,))


def seal_review(store):
    """Learned patterns grouped for Review: a folder with many similar links becomes 'folder/*'."""
    rows = store.q("SELECT site, pattern, hits FROM seal_patterns")
    by_site = {}
    for site, pat, hits in rows:
        by_site.setdefault(site, {})[pat] = hits
    out = []
    for site, pats in by_site.items():
        folders = {}
        for pat in pats:
            m, _, p = pat.partition(" ")
            p0 = p.split("?", 1)[0]
            if p0.endswith("/*"):
                continue
            parent = p0.rsplit("/", 1)[0]
            folders.setdefault((m, parent), []).append(pat)
        for (m, parent), kids in folders.items():
            if len(kids) > 20:
                n = 0
                for k in kids:
                    n += pats.pop(k, 0)
                pats["%s %s/*" % (m, parent)] = pats.get("%s %s/*" % (m, parent), 0) + n
        for pat, hits in pats.items():
            out.append({"site": site, "pattern": pat, "hits": hits})
    out.sort(key=lambda r: (-r["hits"]))
    return out


# ------------------------------------------------------------------ the background service (bulwark-vigil)
def low_priority():
    """Websites always come first: lowest CPU and disk priority."""
    try:
        os.nice(19)
    except OSError:
        pass
    try:
        import ctypes, platform
        if platform.machine() == "x86_64":
            ctypes.CDLL(None, use_errno=True).syscall(251, 1, 0, 3 << 13)    # ioprio_set(PROCESS, self, IDLE)
    except Exception:
        pass


def rotate_activity_log(days):
    """vigil.log -> vigil.log.YYYYMMDD once a day; older than KEEP_DAYS removed."""
    try:
        if os.path.isfile(ALOG):
            day = time.strftime("%Y%m%d", time.localtime(os.path.getmtime(ALOG)))
            if day != time.strftime("%Y%m%d"):
                os.replace(ALOG, "%s.%s" % (ALOG, day))
        cut = time.time() - days * 86400
        for n in os.listdir(LOGD):
            p = os.path.join(LOGD, n)
            if n.startswith("vigil.log.") and os.path.getmtime(p) < cut:
                os.unlink(p)
    except OSError:
        pass


def run_vigil():
    low_priority()
    stop = {"now": False}
    signal.signal(signal.SIGTERM, lambda *a: stop.update(now=True))
    c = load_conf()
    store = Store()
    prof = detect(c)
    jsave(PROFILE, prof)
    alog("Vigil started (v%s). Reading %s: %s" % (VERSION, prof["source"], prof["log_path"]))
    for w in profile_warnings(prof):
        alog("WARNING " + w)
    reader, vigil = Reader(), Vigil(store, c)
    last_check, last_prune, last_reload = time.time(), 0, 0
    while not stop["now"]:
        t0 = time.time()
        c = load_conf()
        if c["VIGIL"] == "on":
            if t0 - last_reload > 20:
                vigil.reload()
                last_reload = t0
            else:
                vigil.reload_seal()
            n = 0
            for site, logfile, line in reader.read(prof):
                vigil.handle(site, logfile, line, prof["source"], t0)
                n += 1
            store.flush()
            reader.save()
            vigil.forget_idle(t0)
            jsave(HEART, {"t": int(t0), "lines": n, "secs": round(time.time() - t0, 2), "ips": len(vigil.v),
                          "rss_mb": rss_mb()})
        if t0 - last_check > int(c["RECHECK_MIN"]) * 60:          # re-learn the server structure
            last_check = t0
            new = detect(c)
            changed = [k for k in ("panel", "source", "log_path", "webservers", "front_443", "safeline") if new.get(k) != prof.get(k)]
            if changed:
                alog("Server changed (%s): was %s %s, now %s %s. Now reading %s" % (
                    ", ".join(changed), prof["source"], "+".join(prof.get("webservers", [])), new["source"],
                    "+".join(new.get("webservers", [])), new["log_path"]))
            old_w, new_w = set(profile_warnings(prof)), profile_warnings(new)
            for w in new_w:
                if w not in old_w:
                    alog("WARNING " + w)
            prof = new
            jsave(PROFILE, prof)
        if t0 - last_prune > 3600:
            last_prune = t0
            store.prune(int(c["KEEP_DAYS"]))
            rotate_activity_log(int(c["KEEP_DAYS"]))
        sleep = max(1, int(c["READ_EVERY"]) - (time.time() - t0))
        while sleep > 0 and not stop["now"]:
            time.sleep(min(1, sleep))
            sleep -= 1
    store.flush()
    reader.save()
    alog("Vigil stopped")


def rss_mb():
    try:
        for l in open("/proc/self/status"):
            if l.startswith("VmRSS:"):
                return int(l.split()[1]) // 1024
    except Exception:
        pass
    return 0


# ------------------------------------------------------------------ commands
def svc_active(name):
    return sh(["systemctl", "is-active", name]).stdout.strip() == "active"


def cmd_check(args):
    """Read-only: what this server runs and whether Bulwark can be installed. Changes nothing."""
    c = load_conf()
    p = detect(c)
    ok = True
    print("Bulwark check (read-only, nothing is changed)\n")
    rows = [
        ("OS", p["os"]),
        ("Panel", "%s %s" % (p["panel"], p.get("panel_version", ""))),
        ("Web servers running", ", ".join(p["webservers"]) or "none found"),
        ("Answers on port 443", ", ".join(p["front_443"]) or "unknown"),
        ("SafeLine", "yes" if p["safeline"] else "no"),
        ("Log source", p["source"]),
        ("Log folder / file", p["log_path"]),
        ("Site logs found", human_n(p["log_files"])),
        ("Log format", {True: "OK", False: "NOT the usual format", None: "no recent lines to test"}[p["format_ok"]]),
        ("Real visitor IPs", "hidden by a proxy (%s)" % p["proxy_ip"] if p["proxy_pct"] > 60 else
         ("hidden by Cloudflare" if p["cloudflare_pct"] > 30 else "OK")),
        ("Python", "%s %s" % (p["python"], "OK" if python_ok() else "too old (needs 3.6+)")),
        ("CPU / load", "%d cores, load %.1f" % (p["cpus"], p["load"])),
        ("Free disk for Bulwark", "%.1f GB" % p["disk_free_gb"]),
    ]
    w = max(len(r[0]) for r in rows)
    for k, v in rows:
        print("  %-*s  %s" % (w, k, v))
    problems = profile_warnings(p)
    if not python_ok():
        problems.append("Python 3.6 or newer is needed.")
    if not p["log_found"]:
        ok = False
    if p["disk_free_gb"] < 2 or not python_ok():
        ok = False
    print()
    for x in problems:
        print("  ! " + x)
    print("\n%s" % ("OK to install." if ok else "NOT ready to install: fix the items marked ! above."))
    return 0 if ok else 1


def cmd_status(args):
    c, store = load_conf(), Store()
    prof, hb, lic = jload(PROFILE, {}), jload(HEART, {}), licence()
    now = int(time.time())
    tot = store.q("SELECT COALESCE(SUM(total),0), COALESCE(SUM(bad),0), COALESCE(SUM(chk),0) FROM counters WHERE hour>=?",
                  (now // 3600 - 23,))[0]
    print("Bulwark %s" % VERSION)
    print("  Licence:        %s" % ("licensed" if lic["ok"] else NOT_LICENSED))
    print("  Vigil:          %s (%s)" % ("running" if svc_active("bulwark-vigil") else "NOT running", c["VIGIL"]))
    print("  Web page:       %s on port %s" % ("running" if svc_active("bulwark-gui") else "NOT running", c["GUI_PORT"]))
    print("  Reading:        %s %s" % (prof.get("source", "?"), prof.get("log_path", "")))
    if hb:
        print("  Last read:      %ds ago, %s lines in %.1fs, %s visitors in memory, %s MB RAM" % (
            now - hb["t"], human_n(hb["lines"]), hb["secs"], human_n(hb["ips"]), hb["rss_mb"]))
    print("  Last 24 hours:  %s requests, %s bad, %s to check" % (human_n(tot[0]), human_n(tot[1]), human_n(tot[2])))
    print("  Open to check:  %s" % store.q("SELECT COUNT(*) FROM checks WHERE status='open'")[0][0])
    print("  Trained:        %s" % store.q("SELECT COUNT(*) FROM training")[0][0])
    s = store.seal_get()
    if s.get("state", "off") != "off":
        print("  Seal mode:      %s (%s)" % (s["state"], "this server" if s.get("where") == "server" else s.get("site")))
    for w in profile_warnings(prof) if prof else []:
        print("  ! " + w)
    return 0


def cmd_why(args):
    if not args:
        print("usage: bulwark why IP")
        return 2
    ip, store = args[0], Store()
    rows = store.q("SELECT * FROM events WHERE ip=? ORDER BY last DESC LIMIT 50", (ip,))
    if in_nets(ip, nets_of(load_conf()["OFFICE_IPS"])):
        print("%s is an office IP: never labelled, never logged." % ip)
        return 0
    if not rows:
        print("Nothing labelled for %s in the last %s days (Normal traffic is counted only)." % (ip, load_conf()["KEEP_DAYS"]))
        return 0
    print("Why %s was labelled (newest first):\n" % ip)
    for r in rows:
        print("  %s  %-11s %-17s %3d%%  %s  %s  (x%d, by %s)" % (
            time.strftime("%m-%d %H:%M", time.localtime(r["last"])), r["label"], r["category"], r["danger"],
            r["site"], r["sample"][:80], r["count"], r["by"]))
    tr = [t for t in store.rules() if t["ip"] == ip]
    for t in tr:
        print("\n  Trained: %s for this IP on %s" % (t["mark"], "this server" if t["scope"] == "server" else t["site"]))
    return 0


def cmd_profile(args):
    """Everything one IP did today, straight from the web logs (low priority)."""
    if not args:
        print("usage: bulwark profile IP")
        return 2
    ip = args[0]
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        print("Not an IP address: %s" % ip)
        return 2
    prof = jload(PROFILE, None) or detect(load_conf())
    low_priority()
    pat = "^" + re.escape(ip) + (" \\|" if prof["source"] == "safeline" else " ")
    if prof["source"] == "safeline":
        files = [prof["log_path"]]
    else:
        files = [f for f in log_files(prof) if fresh(f, 1440)]
    sites, pages, codes, agents, n = {}, {}, {}, {}, 0
    for i in range(0, len(files), 200):
        r = subprocess.run(["grep", "-HE", pat] + files[i:i + 200], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           env=dict(os.environ, LC_ALL="C"))
        for raw in r.stdout.decode("utf-8", "replace").splitlines():
            f, _, line = raw.partition(":")
            x = parse_line(line, prof["source"])
            if not x:
                continue
            n += 1
            site = sl_convert(line)[1] if prof["source"] == "safeline" else site_of_file(f, prof["source"])
            sites[site] = sites.get(site, 0) + 1
            pg = shape(x[2], x[3])
            pages[pg] = pages.get(pg, 0) + 1
            codes[x[4]] = codes.get(x[4], 0) + 1
            agents[x[5][:90]] = agents.get(x[5][:90], 0) + 1
    print("Profile of %s (today's logs): %s requests\n" % (ip, human_n(n)))
    for title, d in (("Websites", sites), ("Requests", pages), ("Status codes", codes), ("Browser", agents)):
        if d:
            print("  " + title)
            for k, v in sorted(d.items(), key=lambda kv: -kv[1])[:10]:
                print("    %7s  %s" % (human_n(v), k))
    cmd_why([ip])
    return 0


def cmd_top(args):
    store, now = Store(), int(time.time())
    print("Last 24 hours\n\n  Most labelled visitors")
    for r in store.q("SELECT ip, SUM(count) n, GROUP_CONCAT(DISTINCT category) c FROM events WHERE last>=? AND ip<>''"
                     " GROUP BY ip ORDER BY n DESC LIMIT 15", (now - 86400,)):
        print("    %7s  %-40s %s" % (human_n(r["n"]), r["ip"], r["c"]))
    print("\n  To check (open)")
    for r in store.q("SELECT * FROM checks WHERE status='open' ORDER BY last DESC LIMIT 15"):
        print("    %3d%%  %-17s %-30s %s  (%s visitors)" % (r["danger"], r["category"], r["site"], r["pattern"], r["visitors"]))
    return 0


def cmd_whitelist(args):
    store = Store()
    if not args or args[0] == "list":
        rows = store.q("SELECT * FROM whitelist ORDER BY t DESC")
        print("Whitelist (%d)" % len(rows))
        for r in rows:
            print("  %-40s %s" % (r["ip"], r["note"] or ""))
        print("\nOffice IPs (always, never labelled or logged): %s" % load_conf()["OFFICE_IPS"])
        return 0
    if args[0] in ("add", "del") and len(args) >= 2:
        try:
            ipaddress.ip_network(args[1], strict=False)
        except ValueError:
            print("Not an IP or range: %s" % args[1])
            return 2
        if args[0] == "add":
            store.x("INSERT OR REPLACE INTO whitelist(ip, note, t) VALUES(?,?,?)", (args[1], " ".join(args[2:]), int(time.time())))
            alog("WHITELIST added %s (command line)" % args[1])
            print("added %s" % args[1])
        else:
            store.x("DELETE FROM whitelist WHERE ip=?", (args[1],))
            alog("WHITELIST removed %s (command line)" % args[1])
            print("removed %s" % args[1])
        return 0
    print("usage: bulwark whitelist [list | add IP [note] | del IP]")
    return 2


def hash_pw(pw, salt=None, it=200000):
    salt = salt or secrets.token_hex(16)
    return "pbkdf2_sha256$%d$%s$%s" % (it, salt, hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), it).hex())


def check_pw(user, pw):
    try:
        u, stored = open(PASSF).read().strip().split(":", 1)
        _, it, salt, _ = stored.split("$")
        return hmac.compare_digest(u.encode(), user.encode()) and hmac.compare_digest(hash_pw(pw, salt, int(it)), stored)
    except Exception:
        return False


def cmd_passwd(args):
    import getpass
    user = args[0] if args else "admin"
    if not re.match(r"^[a-zA-Z0-9_.-]{1,32}$", user):
        print("Username: letters, numbers, . _ - only")
        return 2
    if sys.stdin.isatty():
        pw = getpass.getpass("New password for %s (empty = make one): " % user)
    else:
        pw = sys.stdin.readline().strip()
    made = not pw
    if made:
        pw = secrets.token_urlsafe(14)
    if len(pw) < 10:
        print("Use at least 10 characters.")
        return 2
    with open(PASSF + ".tmp", "w") as f:
        f.write("%s:%s\n" % (user, hash_pw(pw)))
    os.chmod(PASSF + ".tmp", 0o600)
    os.replace(PASSF + ".tmp", PASSF)
    alog("PASSWORD changed for %s (command line)" % user)
    print("Web page login: %s / %s" % (user, pw) if made else "Password saved for %s." % user)
    if svc_active("bulwark-gui"):
        sh(["systemctl", "restart", "bulwark-gui"])
    return 0


def gui_allowed():
    try:
        return [l.split("#")[0].strip() for l in open(ALLOWF) if l.split("#")[0].strip()]
    except Exception:
        return []


def cmd_gui_allow(args, add=True):
    if not args or args[0] == "list":
        cur = gui_allowed()
        office = set(load_conf()["OFFICE_IPS"].split())
        print("IPs that can open the web page (port %s): %d" % (load_conf()["GUI_PORT"], len(cur)))
        for x in cur:
            print("  %-40s %s" % (x, "office" if x in office else ""))
        if not cur:
            print("  none: nobody can open the web page")
        return 0
    ip = args[0]
    try:
        ipaddress.ip_network(ip, strict=False)
    except ValueError:
        print("Not an IP or range: %s" % ip)
        return 2
    cur = gui_allowed()
    cur = (cur + [ip]) if add and ip not in cur else [x for x in cur if x != ip or add]
    with open(ALLOWF, "w") as f:
        f.write("\n".join(cur) + "\n")
    alog("WEB PAGE %s %s" % ("allowed" if add else "removed", ip))
    print(("allowed %s" if add else "removed %s") % ip)
    return 0


def cmd_licence(args):
    if args and args[0] == "install" and len(args) == 3:
        try:
            d = json.load(open(args[1]))
            base64.b64decode(open(args[2]).read().strip())
        except Exception:
            print("Not a licence file pair (licence.json + licence.sig).")
            return 2
        shutil.copy(args[1], LIC_JSON)
        shutil.copy(args[2], LIC_SIG)
        os.chmod(LIC_JSON, 0o644)
        r = licence()
        print("Licensed until %s." % time.strftime("%Y-%m-%d", time.localtime(r["expires"])) if r["ok"] else NOT_LICENSED)
        alog("LICENCE installed: %s" % ("ok" if r["ok"] else "not valid"))
        return 0 if r["ok"] else 1
    r = licence()
    print("Licensed until %s." % time.strftime("%Y-%m-%d", time.localtime(r["expires"])) if r["ok"] else NOT_LICENSED)
    return 0 if r["ok"] else 1


def cmd_update(args):
    url = load_conf()["UPDATE_URL"]
    tmp = tempfile.mkdtemp(prefix="bulwark-up-")
    tgz = os.path.join(tmp, "b.tar.gz")
    r = sh(["curl", "-fsSL", "--max-time", "120", "-o", tgz, url], timeout=150)
    if r.returncode != 0:
        print("Update failed: could not download %s\n  %s" % (url, r.stdout.strip().splitlines()[-1] if r.stdout.strip() else
                                                              "curl exit %d" % r.returncode))
        shutil.rmtree(tmp, ignore_errors=True)
        return 1
    r = sh(["tar", "-xzf", tgz, "-C", tmp])
    inst = []
    for d in os.listdir(tmp):                     # the repo's bulwark/ folder (or a package that is Bulwark only)
        for cand in (os.path.join(tmp, d, "bulwark", "install.sh"), os.path.join(tmp, d, "install.sh")):
            if os.path.isfile(cand) and os.path.isfile(os.path.join(os.path.dirname(cand), "bulwark.py")):
                inst.append(cand)
    if r.returncode != 0 or not inst:
        print("Update failed: the download is not a Bulwark package.")
        shutil.rmtree(tmp, ignore_errors=True)
        return 1
    rc = subprocess.call(["bash", inst[0], "--update"])
    shutil.rmtree(tmp, ignore_errors=True)
    return rc


def cmd_uninstall(args):
    if "--yes" not in args:
        if not sys.stdin.isatty():
            print("Run: bulwark uninstall --yes")
            return 2
        a = input("Remove Bulwark and all its data (training, history)? Type yes: ").strip()
        if a != "yes":
            print("Nothing removed.")
            return 1
    for s in ("bulwark-gui", "bulwark-vigil"):
        sh(["systemctl", "disable", "--now", s])
        try:
            os.unlink("/etc/systemd/system/%s.service" % s)
        except OSError:
            pass
    sh(["systemctl", "daemon-reload"])
    for d in (APP, ETC, LIB, LOGD):
        shutil.rmtree(d, ignore_errors=True)
    for f in ("/usr/local/bin/bulwark",):
        try:
            os.unlink(f)
        except OSError:
            pass
    print("Bulwark removed. No firewall or web server setting was ever changed, so nothing else to undo.")
    return 0


USAGE = """Bulwark %s - watch and learn web traffic (this version never blocks)

  bulwark check                 read-only: what this server runs, OK to install?
  bulwark status                is it running, what it reads, last 24 hours
  bulwark why IP                why an IP was labelled
  bulwark profile IP            everything an IP did today (reads the web logs)
  bulwark top                   most labelled visitors, open "to check" items
  bulwark whitelist [list | add IP [note] | del IP]
  bulwark passwd [user]         set the web page login
  bulwark gui-allow list        IPs that can open the web page
  bulwark gui-allow IP          let an IP open the web page
  bulwark gui-deny IP           remove it
  bulwark licence [install licence.json licence.sig]
  bulwark update                get the newest version
  bulwark uninstall             remove Bulwark and its data
  bulwark version
"""


def main(argv):
    cmd, args = (argv[0] if argv else "help"), argv[1:]
    if cmd in ("vigil-run", "gui-run") or cmd not in ("check", "help", "-h", "--help", "version"):
        if os.geteuid() != 0 and not os.environ.get("BULWARK_TEST"):
            print("Run as root.")
            return 1
    if cmd == "check":
        return cmd_check(args)
    if cmd == "vigil-run":
        return run_vigil()
    if cmd == "gui-run":
        return run_gui()
    table = {"status": cmd_status, "why": cmd_why, "profile": cmd_profile, "top": cmd_top, "whitelist": cmd_whitelist,
             "passwd": cmd_passwd, "licence": cmd_licence, "license": cmd_licence, "update": cmd_update,
             "uninstall": cmd_uninstall, "gui-allow": cmd_gui_allow, "gui-deny": lambda a: cmd_gui_allow(a, add=False)}
    if cmd in table:
        return table[cmd](args) or 0
    if cmd == "version":
        print(VERSION)
        return 0
    print(USAGE % VERSION)
    return 0 if cmd in ("help", "-h", "--help") else 2


# ------------------------------------------------------------------ web page (bulwark-gui)
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

SESSION_SECS, UNLOCK_SECS, MAX_FAIL, LOCK_SECS = 8 * 3600, int(os.environ.get("BULWARK_UNLOCK_SECS", "900")), 5, 900
NEED_PW = {"ok": False, "need": "password", "msg": "Enter your password to make changes."}
CAT_KEY = {v: k for k, v in CATEGORY.items()}


def client_ip(addr):
    ip = addr[0]
    return ip[7:] if ip.startswith("::ffff:") else ip


def check_view(r, smap):
    """One 'to check' item as the page shows it."""
    ips = json.loads(r["ips"] or "[]")
    vis = max(1, r["visitors"])
    ev = ["%s visitor%s" % (human_n(vis), "" if vis == 1 else "s") +
          (", all logged in to %s" % r["logged_as"] if r["n_logged"] >= vis and r["logged_as"] else
           (", %d logged in to %s" % (r["n_logged"], r["logged_as"]) if r["n_logged"] else ""))]
    if r["n_browser"] >= vis:
        ev.append("Normal browser (loads images and CSS)")
    elif r["n_browser"] == 0:
        ev.append("No images or CSS")
    else:
        ev.append("%d of them load images and CSS" % r["n_browser"])
    if r["n_bot"]:
        ev.append("%d use%s a script or bot, not a browser" % (r["n_bot"], "s" if r["n_bot"] == 1 else ""))
    ev.append("Seen %s time%s" % (human_n(r["hits"]), "" if r["hits"] == 1 else "s"))
    why = WHY.get(CAT_KEY.get(r["category"], ""), "")
    if r["n_logged"] >= vis and r["logged_as"]:
        why = why.rstrip(".") + ", but everyone doing it is logged in to %s." % r["logged_as"]
    d = r["danger"]
    site = r["site"]
    folder = (smap.get(site) or smap.get(re.sub(r"^www\.", "", site)) or ("", ""))[1]
    method, _, page = r["pattern"].partition(" ")
    lf = r["logfile"] or ""
    return {"id": r["id"], "danger": d, "level": "low" if d < 34 else ("medium" if d < 67 else "high"),
            "category": r["category"], "site": site, "pattern": r["pattern"], "hits": r["hits"], "visitors": vis,
            "why": why, "evidence": ev, "where": {"website": site, "folder": folder, "page": page.split("?", 1)[0]},
            "grep": "grep %s %s" % (ips[0] if ips else "IP", lf) if lf else "", "ip": ips[0] if ips else "",
            "last": r["last"]}


class GuiServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def verify_request(self, request, client_address):
        return in_nets(client_ip(client_address), nets_of(" ".join(gui_allowed())))   # others: closed, nothing served

    def handle_error(self, request, client_address):
        pass


class Gui(BaseHTTPRequestHandler):
    timeout = 30
    server_version = "Bulwark"
    sys_version = ""
    SESS, FAILS, LOCK = {}, {}, threading.Lock()
    store = None

    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="text/html; charset=utf-8", headers=None):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline' "
                         "https://fonts.googleapis.com; font-src https://fonts.gstatic.com; connect-src 'self'; img-src 'self' data:;"
                         " form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def js(self, d, code=200, headers=None):
        return self.send(code, json.dumps(d), "application/json", headers)

    def ip(self):
        return client_ip(self.client_address)

    def session(self):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "bw" and v:
                key = hashlib.sha256(v.encode()).hexdigest()
                s = self.SESS.get(key)
                if s and s["exp"] > time.time() and s["ip"] == self.ip():
                    return key
        return None

    def body(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        if n > 65536:
            return {}
        try:
            d = json.loads(self.rfile.read(n).decode("utf-8", "replace") or "{}")
            return d if isinstance(d, dict) else {}
        except Exception:
            return {}

    def locked_out(self):
        n, t = self.FAILS.get(self.ip(), (0, 0))
        return n >= MAX_FAIL and t > time.time() - LOCK_SECS

    def bad_pw(self):
        n, t = self.FAILS.get(self.ip(), (0, 0))
        n = n + 1 if t > time.time() - LOCK_SECS else 1
        self.FAILS[self.ip()] = (n, time.time())
        alog("WEB PAGE wrong password from %s (%d/%d)" % (self.ip(), n, MAX_FAIL))
        time.sleep(1)

    def unlocked(self, s):
        return self.SESS[s]["unlock"] > time.time()

    # -------------------------------------------------------------- GET
    def do_GET(self):
        path, _, qs = self.path.partition("?")
        if path == "/":
            try:
                return self.send(200, open(os.path.join(APP, "ui", "index.html"), "rb").read())
            except OSError:
                return self.send(500, "Bulwark web page files are missing. Run: bulwark update", "text/plain")
        if not path.startswith("/api/"):
            return self.send(404, "Not found", "text/plain")
        s = self.session()
        if not s:
            return self.js({"ok": False, "login": True}, 401)
        q = dict(parse_qsl(qs))
        st = self.store
        if path == "/api/state":
            return self.js(self.state(s))
        if path == "/api/checks":
            smap = sites_map()
            rows = st.q("SELECT * FROM checks WHERE status='open' ORDER BY danger DESC, last DESC LIMIT 200")
            return self.js({"ok": True, "items": [check_view(r, smap) for r in rows]})
        if path == "/api/history":
            f = q.get("f", "all")
            where = {"bad": "label='Bad'", "check": "label='To check'", "good": "label='Good'", "you": "by LIKE 'You%'",
                     "wb": "label='Would block'"}.get(f, "1=1")
            rows = st.q("SELECT * FROM events WHERE %s ORDER BY last DESC LIMIT 300" % where)
            return self.js({"ok": True, "items": [{"t": r["last"], "ip": r["ip"], "site": r["site"], "page": r["sample"],
                                                    "status": r["status"], "label": r["label"], "category": r["category"],
                                                    "by": r["by"], "count": r["count"]} for r in rows]})
        if path == "/api/whitelist":
            return self.js({"ok": True, "items": [dict(r) for r in st.q("SELECT * FROM whitelist ORDER BY t DESC")],
                            "office": load_conf()["OFFICE_IPS"].split()})
        if path == "/api/logs":
            try:
                with open(ALOG, "rb") as f:
                    f.seek(max(0, os.path.getsize(ALOG) - 200000))
                    lines = f.read().decode("utf-8", "replace").splitlines()[-400:]
            except OSError:
                lines = []
            return self.js({"ok": True, "path": ALOG, "lines": lines})
        if path == "/api/seal":
            return self.js(self.seal_state())
        return self.js({"ok": False}, 404)

    def state(self, s):
        st, now = self.store, int(time.time())
        c, prof, lic = load_conf(), jload(PROFILE, {}), licence()
        tot = st.q("SELECT COALESCE(SUM(total),0), COALESCE(SUM(bad),0), COALESCE(SUM(chk),0) FROM counters WHERE hour>=?",
                   (now // 3600 - 23,))[0]
        smap = sites_map()
        top = [check_view(r, smap) for r in st.q("SELECT * FROM checks WHERE status='open' ORDER BY danger DESC, last DESC LIMIT 4")]
        bad = st.q("SELECT * FROM events WHERE label='Bad' ORDER BY last DESC LIMIT 6")
        srv = " · ".join(x for x in [{"cpanel": "cPanel", "directadmin": "DirectAdmin"}.get(prof.get("panel"), ""),
                                     " + ".join(w.capitalize() if w != "litespeed" else "LiteSpeed" for w in prof.get("webservers", [])),
                                     "SafeLine" if prof.get("safeline") else ""] if x)
        hb = jload(HEART, {})
        return {"ok": True, "version": VERSION, "host": socket.gethostname(), "user": self.SESS[s]["user"],
                "licensed": lic["ok"], "unlock_left": max(0, int(self.SESS[s]["unlock"] - time.time())),
                "server": srv, "kpi": {"requests": tot[0], "bad": tot[1], "check": tot[2]},
                "open_checks": st.q("SELECT COUNT(*) FROM checks WHERE status='open'")[0][0],
                "top": top, "latest_bad": [{"t": r["last"], "ip": r["ip"], "site": r["site"], "page": r["sample"],
                                            "category": r["category"]} for r in bad],
                "whitelist_n": st.q("SELECT COUNT(*) FROM whitelist")[0][0], "vigil": c["VIGIL"],
                "vigil_running": bool(hb) and now - hb.get("t", 0) < 3 * int(c["READ_EVERY"]) + 30,
                "warnings": profile_warnings(prof) if prof else [], "seal": st.seal_get().get("state", "off"),
                "sites": sorted(smap.keys())[:5000] or sorted({r[0] for r in st.q("SELECT DISTINCT site FROM events LIMIT 2000")})}

    def seal_state(self):
        st = self.store
        d = dict(st.seal_get())
        d["ok"] = True
        d["licensed"] = licence()["ok"]
        if d.get("state") == "learning":
            d["learned"] = [{"site": r[0], "pattern": r[1], "hits": r[2]} for r in
                            st.q("SELECT site, pattern, hits FROM seal_patterns ORDER BY rowid DESC LIMIT 200")]
            d["count"] = st.q("SELECT COUNT(*) FROM seal_patterns")[0][0]
        elif d.get("state") in ("review", "sealed"):
            d["learned"] = [{"site": r[0], "pattern": r[1], "hits": r[2]} for r in
                            st.q("SELECT site, pattern, hits FROM seal_patterns ORDER BY hits DESC LIMIT 5000")]
            d["count"] = st.q("SELECT COUNT(*) FROM seal_patterns")[0][0]
            if d["state"] == "sealed":
                d["would_block"] = st.q("SELECT COALESCE(SUM(count),0) FROM events WHERE label='Would block' AND last>=?",
                                        (d.get("since", 0),))[0][0]
        return d

    # -------------------------------------------------------------- POST
    def do_POST(self):
        path = self.path.partition("?")[0]
        if self.headers.get("X-Bulwark") != "1":
            return self.js({"ok": False}, 403)
        d = self.body()
        if path == "/api/login":
            if self.locked_out():
                return self.js({"ok": False, "msg": "Too many wrong passwords. Try again in 15 minutes."}, 429)
            user, pw = str(d.get("user", ""))[:64], str(d.get("pw", ""))[:200]
            if not check_pw(user, pw):
                self.bad_pw()
                return self.js({"ok": False, "msg": "Wrong username or password."}, 401)
            self.FAILS.pop(self.ip(), None)
            tok = secrets.token_urlsafe(32)
            with self.LOCK:
                for k in [k for k, v in self.SESS.items() if v["exp"] < time.time()]:
                    del self.SESS[k]
                self.SESS[hashlib.sha256(tok.encode()).hexdigest()] = {
                    "ip": self.ip(), "user": user, "exp": time.time() + SESSION_SECS, "unlock": time.time() + UNLOCK_SECS}
            alog("WEB PAGE login %s from %s" % (user, self.ip()))
            return self.js({"ok": True}, headers={"Set-Cookie": "bw=%s; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=%d"
                                                  % (tok, SESSION_SECS)})
        s = self.session()
        if not s:
            return self.js({"ok": False, "login": True}, 401)
        sess = self.SESS[s]
        who = "%s from %s" % (sess["user"], self.ip())
        if path == "/api/logout":
            self.SESS.pop(s, None)
            return self.js({"ok": True}, headers={"Set-Cookie": "bw=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict"})
        if path == "/api/unlock":
            if self.locked_out():
                self.SESS.pop(s, None)
                return self.js({"ok": False, "msg": "Too many wrong passwords. Try again in 15 minutes."}, 429)
            if not check_pw(sess["user"], str(d.get("pw", ""))[:200]):
                self.bad_pw()
                return self.js({"ok": False, "msg": "Wrong password."})
            self.FAILS.pop(self.ip(), None)
            sess["unlock"] = time.time() + UNLOCK_SECS
            return self.js({"ok": True})
        if not self.unlocked(s):
            return self.js(NEED_PW)
        st = self.store
        if path == "/api/train":
            mark, where, target = d.get("mark"), d.get("where"), d.get("for")
            if mark not in ("bad", "good") or where not in ("server", "site") or target not in ("behaviour", "ip"):
                return self.js({"ok": False, "msg": "Pick Bad or Good, where, and for what."})
            err = st.train(int(d.get("id", 0)), mark, where, target, by="You (%s)" % sess["user"])
            return self.js({"ok": not err, "msg": err or "Trained"})
        if path == "/api/whitelist":
            ip = str(d.get("ip", "")).strip()
            try:
                ipaddress.ip_network(ip, strict=False)
            except ValueError:
                return self.js({"ok": False, "msg": "Enter an IP or range."})
            if d.get("action") == "add":
                st.x("INSERT OR REPLACE INTO whitelist(ip, note, t) VALUES(?,?,?)", (ip, str(d.get("note", ""))[:200], int(time.time())))
                alog("WHITELIST added %s by %s" % (ip, who))
                return self.js({"ok": True, "msg": "Added to whitelist"})
            st.x("DELETE FROM whitelist WHERE ip=?", (ip,))
            alog("WHITELIST removed %s by %s" % (ip, who))
            return self.js({"ok": True, "msg": "Removed"})
        if path == "/api/plugin":
            name, action = d.get("name"), d.get("action")
            if name == "vigil" and action in ("on", "off"):
                set_conf("VIGIL", action)
                alog("VIGIL turned %s by %s" % (action, who))
                return self.js({"ok": True, "msg": "Vigil turned %s" % action})
            if name in ("guard", "kicks"):
                if not licence()["ok"]:
                    return self.js({"ok": False, "msg": NOT_LICENSED})
                return self.js({"ok": False, "msg": "%s is not available in this version yet." % name.capitalize()})
            return self.js({"ok": False, "msg": "Unknown plugin."})
        if path == "/api/seal":
            return self.js(self.seal_action(d, who))
        return self.js({"ok": False}, 404)

    def seal_action(self, d, who):
        if not licence()["ok"]:
            return {"ok": False, "msg": NOT_LICENSED}
        st, a, cur = self.store, d.get("action"), self.store.seal_get()
        if a == "start":
            where = d.get("where")
            site = str(d.get("site", "")).lower().strip()
            if where not in ("server", "site") or (where == "site" and not re.match(r"^[a-z0-9.-]{1,253}$", site)):
                return {"ok": False, "msg": "Pick where."}
            st.x("DELETE FROM seal_patterns")
            st.seal_set_state({"state": "learning", "where": where, "site": site if where == "site" else "", "started": int(time.time())})
            alog("SEAL learning started on %s by %s" % ("this server" if where == "server" else site, who))
            return {"ok": True}
        if a == "stop" and cur.get("state") == "learning":
            rows = seal_review(st)
            with st.lock:
                st.db.execute("DELETE FROM seal_patterns")
                st.db.executemany("INSERT INTO seal_patterns(site, pattern, hits) VALUES(?,?,?)",
                                  [(r["site"], r["pattern"], r["hits"]) for r in rows])
                st.db.commit()
            cur["state"] = "review"
            st.seal_set_state(cur)
            alog("SEAL learning stopped: %d requests learned (by %s)" % (len(rows), who))
            return {"ok": True}
        if a == "remove" and cur.get("state") == "review":
            st.x("DELETE FROM seal_patterns WHERE site=? AND pattern=?", (str(d.get("site", "")), str(d.get("pattern", ""))))
            return {"ok": True}
        if a == "seal" and cur.get("state") == "review":
            cur.update(state="sealed", since=int(time.time()))
            st.seal_set_state(cur)
            alog("SEALED %s: %d requests allowed, the rest flagged as 'would block' (by %s)" % (
                "this server" if cur.get("where") == "server" else cur.get("site"),
                st.q("SELECT COUNT(*) FROM seal_patterns")[0][0], who))
            return {"ok": True}
        if a in ("relearn", "off"):
            st.x("DELETE FROM seal_patterns")
            st.seal_set_state({"state": "off"})
            alog("SEAL %s by %s" % ("cleared to learn again" if a == "relearn" else "turned off", who))
            return {"ok": True}
        return {"ok": False, "msg": "Not possible right now."}


def run_gui():
    c = load_conf()
    Gui.store = Store()
    tls = {}
    try:
        for l in open(ETC + "/gui.tls"):
            k, _, v = l.strip().partition("=")
            tls[k] = v
    except OSError:
        pass
    port, srv = int(c["GUI_PORT"]), None
    if socket.has_ipv6:
        try:
            GuiServer.address_family = socket.AF_INET6          # :: also takes IPv4 visitors (shown as ::ffff:x.x.x.x)
            srv = GuiServer(("::", port), Gui)
        except OSError:
            srv = None
    if srv is None:
        GuiServer.address_family = socket.AF_INET
        srv = GuiServer(("0.0.0.0", port), Gui)
    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER) if hasattr(ssl, "PROTOCOL_TLS_SERVER") else ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)
    ctx.load_cert_chain(tls.get("CERT", ETC + "/gui.crt"), tls.get("KEY") or None)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    alog("Web page started on port %s" % c["GUI_PORT"])
    srv.serve_forever()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]) or 0)
