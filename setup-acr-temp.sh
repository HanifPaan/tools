#!/bin/bash
# setup-acr-temp.sh - temporarily give /tmp and /var/tmp more space + exec
# so the Acronis agent installer can run on cPanel servers (securetmp).
# Undo with: remove-acr-temp  (installed to /usr/local/bin by this script)
#
# Override folder:  ACR_TMP_DIR=/backup/acronis_tmp bash setup-acr-temp.sh

set -u

ACR_TMP_DIR="${ACR_TMP_DIR:-/home/acronis_tmp}"
STATE=/root/.acr-temp-state
MIN_FREE_KB=$((3 * 1024 * 1024))   # 3 GB

red()   { printf '\033[31m%s\033[0m\n' "$*"; }
green() { printf '\033[32m%s\033[0m\n' "$*"; }
info()  { printf '>> %s\n' "$*"; }

[ "$(id -u)" -eq 0 ] || { red "Run as root."; exit 1; }

if [ -f "$STATE" ]; then
    red "Temp setup already active (found $STATE)."
    red "Run remove-acr-temp first if you want to redo it."
    exit 1
fi

same_dir() { [ "$(stat -L -c %d:%i "$1" 2>/dev/null)" = "$(stat -L -c %d:%i "$2" 2>/dev/null)" ]; }

can_exec() {
    local t
    t=$(mktemp "$1/.acrx.XXXXXX" 2>/dev/null) || return 1
    printf '#!/bin/sh\nexit 0\n' > "$t"
    chmod +x "$t"
    "$t" >/dev/null 2>&1
    local rc=$?
    rm -f "$t"
    return $rc
}

# 1. check space
mkdir -p "$ACR_TMP_DIR" || { red "Cannot create $ACR_TMP_DIR"; exit 1; }
chmod 1777 "$ACR_TMP_DIR"
free_kb=$(df -Pk "$ACR_TMP_DIR" | awk 'NR==2 {print $4}')
if [ "$free_kb" -lt "$MIN_FREE_KB" ]; then
    red "Only $((free_kb / 1024)) MB free for $ACR_TMP_DIR (need 3 GB)."
    red "Use another partition: ACR_TMP_DIR=/backup/acronis_tmp bash setup-acr-temp.sh"
    rmdir "$ACR_TMP_DIR" 2>/dev/null
    exit 1
fi

# 2. save original mount options so remove can restore them
tmp_opts=$(findmnt -n -o OPTIONS /tmp 2>/dev/null | tail -n1)
vartmp_opts=$(findmnt -n -o OPTIONS /var/tmp 2>/dev/null | tail -n1)
cat > "$STATE" <<EOF
ACR_TMP_DIR='$ACR_TMP_DIR'
TMP_OPTS='${tmp_opts:-none}'
VARTMP_OPTS='${vartmp_opts:-none}'
EOF
chmod 600 "$STATE"
info "Saved original options -> $STATE"
info "  /tmp     : ${tmp_opts:-not a separate mount}"
info "  /var/tmp : ${vartmp_opts:-not a separate mount}"

# 3. bind big folder over /tmp and /var/tmp
for d in /tmp /var/tmp; do
    if same_dir "$d" "$ACR_TMP_DIR"; then
        info "$d already points to $ACR_TMP_DIR (linked mount), skipping"
        continue
    fi
    mount --bind "$ACR_TMP_DIR" "$d" || { red "Failed to bind $d"; exit 1; }
    info "Bound $ACR_TMP_DIR -> $d"
done

# 4. make sure exec works
for d in /tmp /var/tmp; do
    if ! can_exec "$d"; then
        mount -o remount,bind,exec "$d" 2>/dev/null
        can_exec "$d" || { red "$d still noexec - check manually"; exit 1; }
    fi
done

# 5. install the remove command
cat > /usr/local/bin/remove-acr-temp <<'REMOVE_EOF'
#!/bin/bash
# remove-acr-temp - undo setup-acr-temp (installed by setup-acr-temp.sh)
# Unmounts the temp bind mounts, restores original /tmp and /var/tmp
# options (noexec,nosuid), restarts services that had files open, deletes the folder.

set -u

STATE=/root/.acr-temp-state
ACR_TMP_DIR=/home/acronis_tmp
TMP_OPTS=none
VARTMP_OPTS=none

red()   { printf '\033[31m%s\033[0m\n' "$*"; }
green() { printf '\033[32m%s\033[0m\n' "$*"; }
info()  { printf '>> %s\n' "$*"; }

[ "$(id -u)" -eq 0 ] || { red "Run as root."; exit 1; }

if [ -f "$STATE" ]; then
    # shellcheck disable=SC1090
    . "$STATE"
else
    red "No $STATE found - using defaults (folder $ACR_TMP_DIR, cPanel noexec,nosuid)."
    TMP_OPTS=default
    VARTMP_OPTS=default
fi

same_dir() { [ "$(stat -L -c %d:%i "$1" 2>/dev/null)" = "$(stat -L -c %d:%i "$2" 2>/dev/null)" ]; }

# 1. note which processes use files in /tmp or /var/tmp (to restart later)
procs=$(lsof -n 2>/dev/null | awk '$NF ~ /^\/(var\/)?tmp\// {print $1}' | sort -u)

# 2. unmount the bind mounts (loop: linked mounts can stack twice)
for d in /tmp /var/tmp; do
    n=0
    while [ -d "$ACR_TMP_DIR" ] && same_dir "$d" "$ACR_TMP_DIR" && [ $n -lt 6 ]; do
        umount -l "$d" 2>/dev/null || break
        n=$((n + 1))
    done
    if [ -d "$ACR_TMP_DIR" ] && same_dir "$d" "$ACR_TMP_DIR"; then
        red "$d is still on $ACR_TMP_DIR - unmount it manually"
        exit 1
    fi
    info "$d unmounted ($n layer(s))"
done

# 3. restore original mount options
restore() {
    local d=$1 opts=$2
    findmnt -n "$d" >/dev/null 2>&1 || return 0   # not a separate mount
    case "$opts" in
        none) return 0 ;;
        default) mount -o remount,noexec,nosuid "$d" ;;
        *) mount -o "remount,$opts" "$d" ;;
    esac
}
restore /tmp "$TMP_OPTS"
restore /var/tmp "$VARTMP_OPTS"

# 4. restart services that had files open in tmp
for p in $procs; do
    case "$p" in
        dovecot|log|anvil|auth|config) svc=dovecot ;;
        mysqld|mariadbd)                svc=mysql ;;
        httpd|lshttpd|litespeed)        svc=httpd ;;
        exim)                           svc=exim ;;
        php-fpm)                        svc=apache_php_fpm ;;
        *) info "Process '$p' had files in tmp - restart it manually if needed"; continue ;;
    esac
    case " ${restarted:-} " in *" $svc "*) continue ;; esac
    info "Restarting $svc"
    /scripts/restartsrv_"$svc" >/dev/null 2>&1 || red "Restart $svc failed - check it"
    restarted="${restarted:-} $svc"
done

# 5. delete the temp folder if nothing still uses it
if [ -d "$ACR_TMP_DIR" ]; then
    if lsof +D "$ACR_TMP_DIR" >/dev/null 2>&1; then
        red "Something still has files open in $ACR_TMP_DIR - not deleting:"
        lsof +D "$ACR_TMP_DIR" 2>/dev/null | awk 'NR>1 {print "   ", $1, $2}' | sort -u
        red "Restart those, then: rm -rf $ACR_TMP_DIR"
    else
        rm -rf "$ACR_TMP_DIR"
        info "Deleted $ACR_TMP_DIR"
    fi
fi

rm -f "$STATE"

echo
mount | grep -E " /(var/)?tmp "
df -h /tmp /var/tmp
echo
rm -f /usr/local/bin/remove-acr-temp /usr/local/bin/setup-acr-temp
green "Done. /tmp and /var/tmp restored."
REMOVE_EOF
chmod 755 /usr/local/bin/remove-acr-temp
info "Installed revert command: remove-acr-temp"

echo
df -h /tmp /var/tmp
echo
green "Ready. /tmp and /var/tmp now have space and exec."
green "Install the Acronis agent now (GUI or .bin)."
green "When done, run:  remove-acr-temp"
