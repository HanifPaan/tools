#!/bin/bash
# mysql-rescue installer. Puts the tool in /usr/local/bin/mysql-rescue.
#   bash <(curl -fsSL https://raw.githubusercontent.com/HanifPaan/tools/refs/heads/main/mysql-rescue/install.sh)
# Run it again to update. Remove with: mysql-rescue uninstall
set -u
URL="${MYSQL_RESCUE_URL:-https://raw.githubusercontent.com/HanifPaan/tools/refs/heads/main/mysql-rescue/mysql-rescue.sh}"
DEST=/usr/local/bin/mysql-rescue
[ "$(id -u)" = 0 ] || { echo "Run as root."; exit 1; }
tmp=$(mktemp) || exit 1
curl -fsSL "$URL" -o "$tmp" || { echo "Download failed: $URL"; rm -f "$tmp"; exit 1; }
# Make sure we got the script, not an error page.
if ! grep -q '^SCRIPT_VERSION=' "$tmp" || ! bash -n "$tmp" 2>/dev/null; then
  echo "The downloaded file is not mysql-rescue. Nothing was installed."; rm -f "$tmp"; exit 1
fi
install -m 755 "$tmp" "$DEST" && rm -f "$tmp"
echo "installed: $DEST (version $(grep -m1 '^SCRIPT_VERSION=' "$DEST" | cut -d'"' -f2))"
echo "run:       mysql-rescue <backup mount path>"
echo "remove:    mysql-rescue uninstall"
