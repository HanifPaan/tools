#!/bin/bash
# Bulwark installer. Usage:  bash install.sh            (new install)
#                            bash install.sh --update   (keeps config, training, history)
# This version only watches: it never blocks, never bans and never changes a firewall or web server setting.
set -u
APP=/usr/local/bulwark ETC=/etc/bulwark LIB=/var/lib/bulwark LOGD=/var/log/bulwark
SRC="$(cd "$(dirname "$0")" && pwd)"
UPDATE=0; FORCE=0
for a in "$@"; do case "$a" in --update) UPDATE=1 ;; --force) FORCE=1 ;; esac; done
OFFICE="103.2.80.196 128.199.90.208 104.131.135.243 20.158.201.146 203.223.152.154 13.56.87.214 69.12.78.213"

die() { echo "Bulwark install stopped: $*" >&2; echo "Nothing was changed." >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "run as root"
[[ -f "$SRC/bulwark.py" && -f "$SRC/ui/index.html" ]] || die "files missing next to install.sh"
command -v systemctl >/dev/null 2>&1 || die "systemd is needed"

# ---- pick a Python 3.6+ that is already on the server (nothing is installed)
PY=""
for p in /usr/bin/python3 /usr/libexec/platform-python /opt/alt/python311/bin/python3 /opt/alt/python38/bin/python3 \
         /opt/alt/python37/bin/python3 /usr/local/bin/python3; do
    [[ -x "$p" ]] || continue
    if "$p" -c 'import sys, sqlite3, ssl; sys.exit(0 if sys.version_info >= (3, 6) else 1)' 2>/dev/null; then PY="$p"; break; fi
done
[[ -n "$PY" ]] || die "no Python 3.6 or newer with sqlite3 + ssl found"

# ---- read-only check first (new installs)
if [[ $UPDATE -eq 0 ]]; then
    "$PY" "$SRC/bulwark.py" check || { [[ $FORCE -eq 1 ]] || die "the check above is not OK (use --force to install anyway)"; }
    echo
fi

# ---- files
mkdir -p "$APP/ui" "$ETC" "$LIB" "$LOGD" || die "cannot create folders"
chmod 700 "$ETC" "$LIB"
install -m 700 "$SRC/bulwark.py" "$APP/bulwark.py"
install -m 644 "$SRC/ui/index.html" "$APP/ui/index.html"
[[ -f "$SRC/keys/licence_pub.pem" ]] && install -m 644 "$SRC/keys/licence_pub.pem" "$APP/licence_pub.pem"
printf '#!/bin/sh\nexec %s %s/bulwark.py "$@"\n' "$PY" "$APP" > /usr/local/bin/bulwark
chmod 755 /usr/local/bin/bulwark

# ---- config (kept on update)
if [[ ! -f "$ETC/bulwark.conf" ]]; then
cat > "$ETC/bulwark.conf" <<EOF
# Bulwark settings. After a change: systemctl restart bulwark-vigil bulwark-gui
VIGIL="on"                 # on | off
LOG_SOURCE="auto"          # auto (learned from the server) | apache | nginx | directadmin | safeline
READ_EVERY="30"            # seconds between reads of new log lines
RECHECK_MIN="60"           # minutes between re-learning the server structure
KEEP_DAYS="45"             # history and activity log
GUI_PORT="6190"
OFFICE_IPS="$OFFICE"
EOF
fi
[[ -f "$ETC/gui.allow" ]] || { for ip in $OFFICE; do echo "$ip"; done > "$ETC/gui.allow"; }

# ---- HTTPS for the web page: the server's own certificate if it works, else a self-signed one
if [[ ! -f "$ETC/gui.tls" ]]; then
    picked=""
    for pair in "/var/cpanel/ssl/cpanel/mycpanel.pem -" "/var/cpanel/ssl/cpanel/cpanel.pem -" \
                "/usr/local/directadmin/conf/cacert.pem /usr/local/directadmin/conf/cakey.pem"; do
        c="${pair% *}"; k="${pair#* }"; [[ "$k" == "-" ]] && k=""
        [[ -s "$c" ]] || continue
        if "$PY" -c "import ssl,sys; ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(sys.argv[1], sys.argv[2] or None)" "$c" "$k" 2>/dev/null; then
            printf 'CERT=%s\nKEY=%s\n' "$c" "$k" > "$ETC/gui.tls"; picked="$c"; break
        fi
    done
    if [[ -z "$picked" ]]; then
        openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=$(hostname)" \
            -keyout "$ETC/gui.key" -out "$ETC/gui.crt" >/dev/null 2>&1 || die "could not make an HTTPS certificate (openssl failed)"
        chmod 600 "$ETC/gui.key"
        printf 'CERT=%s\nKEY=%s\n' "$ETC/gui.crt" "$ETC/gui.key" > "$ETC/gui.tls"
    fi
fi

# ---- web page login (made once, shown once)
NEWPW=""
if [[ ! -f "$ETC/gui.pass" ]]; then
    NEWPW="$(echo | /usr/local/bin/bulwark passwd admin | sed -n 's#^Web page login: admin / ##p')"
fi

# ---- services: lowest priority, memory limited
cat > /etc/systemd/system/bulwark-vigil.service <<EOF
[Unit]
Description=Bulwark Vigil (watch and learn, never blocks)
After=network.target

[Service]
ExecStart=/usr/local/bin/bulwark vigil-run
Nice=19
IOSchedulingClass=idle
CPUSchedulingPolicy=batch
MemoryLimit=400M
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/bulwark-gui.service <<EOF
[Unit]
Description=Bulwark web page
After=network.target

[Service]
ExecStart=/usr/local/bin/bulwark gui-run
Nice=10
MemoryLimit=200M
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable bulwark-vigil bulwark-gui >/dev/null 2>&1
systemctl restart bulwark-vigil bulwark-gui
sleep 2

VER="$(/usr/local/bin/bulwark version)"
PORT="$(sed -n 's/^GUI_PORT="\{0,1\}\([0-9]*\).*/\1/p' "$ETC/bulwark.conf" | tail -1)"; PORT="${PORT:-6190}"
IP="$(cat /var/cpanel/mainip 2>/dev/null || hostname -I | awk '{print $1}')"
echo
if [[ $UPDATE -eq 1 ]]; then echo "Bulwark updated to $VER."; else echo "Bulwark $VER installed (watch only: nothing is blocked)."; fi
for s in bulwark-vigil bulwark-gui; do printf '  %-14s %s\n' "$s" "$(systemctl is-active $s)"; done
echo
echo "  Web page:  https://$IP:$PORT  (only from the IPs in $ETC/gui.allow)"
[[ -n "$NEWPW" ]] && echo "  Login:     admin / $NEWPW   (shown once; change with: bulwark passwd)"
if [[ $UPDATE -eq 0 ]]; then
    echo
    echo "  The firewall was NOT changed. If the page does not open, port $PORT is closed in your firewall."
    echo "  Commands:  bulwark status | bulwark check | bulwark top | bulwark why IP | bulwark help"
fi
