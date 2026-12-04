#!/bin/bash
# Acronis Backup plugin for cPanel - update to 1.9.3-1031
#  - already 1.9.3-1031  -> nothing to do
#  - on 1.9.3-1021       -> updates automatically
#  - any other version   -> asks before updating
# Run as root.

set -u
# Wrapped in main() so a half-downloaded script (curl | bash) never runs partially
main() {
PKG="acronis-backup-cpanel"
TARGET="1.9.3-1031"
AUTO_FROM="1.9.3-1021"
URL="https://dl.acronis.com/u/ci/cpanel/stable/rpm/acronis-backup-cpanel-1.9.3-1031.el7.x86_64.rpm"
LOG="/root/acronis-precheck-$(date +%Y%m%d-%H%M%S).txt"

[ "$(id -u)" -eq 0 ] || { echo "Run as root."; exit 1; }

if ! rpm -q "$PKG" >/dev/null 2>&1; then
    echo "$PKG is not installed. Nothing to do."
    exit 0
fi

CUR_FULL=$(rpm -q --qf '%{VERSION}-%{RELEASE}' "$PKG")
CUR="${CUR_FULL%%.el*}"          # 1.9.3-1031.el7 -> 1.9.3-1031
echo "Installed: $PKG $CUR_FULL"

if [ "$CUR" = "$TARGET" ]; then
    echo "Already on $TARGET. No update needed."
    exit 0
fi

ask() {
    # Read the answer from the terminal, so this also works with: curl ... | bash
    if ! { : < /dev/tty; } 2>/dev/null; then
        echo "No terminal available - skipping update (needs confirmation)."
        exit 2
    fi
    read -r -p "$1 [y/N] " ans < /dev/tty
    [[ "$ans" =~ ^[Yy]$ ]] || { echo "Skipped."; exit 0; }
}

if [ "$CUR" = "$AUTO_FROM" ]; then
    echo "Version $CUR -> updating automatically to $TARGET."
else
    ask "Version $CUR is not $AUTO_FROM. Update to $TARGET anyway?"
fi

# Package is built for EL7; ask if the OS is different
OSVER=$(rpm -E '%{rhel}' 2>/dev/null)
if [ "$OSVER" != "7" ]; then
    ask "This server is EL${OSVER}, but the package is el7. Continue?"
fi

# Save evidence before files get replaced
{
    echo "== $(date) | $PKG $CUR_FULL =="
    echo "-- rpm -V (changed files) --"
    rpm -V "$PKG"
    echo "-- world-writable package files --"
    rpm -ql "$PKG" | xargs -r ls -ld 2>/dev/null | grep -E '^.{8}w'
} > "$LOG" 2>&1
echo "Pre-update check saved to $LOG"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
RPMFILE="$TMP/$(basename "$URL")"

echo "Downloading package..."
curl -fsSL -o "$RPMFILE" "$URL" || { echo "Download failed."; exit 1; }

echo "Checking package signature..."
SIG=$(rpm -K "$RPMFILE" 2>&1); RC=$?
echo "$SIG"
if [ $RC -ne 0 ] || echo "$SIG" | grep -qi "NOT OK" || ! echo "$SIG" | grep -Eqi 'pgp|signatures'; then
    echo "Signature check failed or package unsigned. Not installing."
    exit 1
fi

echo "Installing..."
rpm -Uvh --oldpackage "$RPMFILE" || { echo "Install failed."; exit 1; }

NEW=$(rpm -q --qf '%{VERSION}-%{RELEASE}' "$PKG")
if [ "${NEW%%.el*}" = "$TARGET" ]; then
    echo "Done. Now on $PKG $NEW"
else
    echo "WARNING: version after install is $NEW, expected $TARGET"
    exit 1
fi
}
main "$@"
