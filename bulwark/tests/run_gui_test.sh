#!/bin/bash
# Starts the lab (Vigil + web page on 127.0.0.1), runs the browser test, stops the lab.
cd "$(dirname "$0")/.."
SHOTS="${1:-/tmp/bwshots}"
python3 tests/gui.py > /tmp/bwgui.out 2>&1 &
LAB=$!
for i in $(seq 1 40); do grep -q '^ready' /tmp/bwgui.out && break; sleep 1; done
ROOT="$(sed -n 's/^ready //p' /tmp/bwgui.out)"
head -3 /tmp/bwgui.out
python3 tests/browser.py "$ROOT" "$SHOTS"
kill $LAB 2>/dev/null; pkill -f "bulwark.py vigil-run" ; pkill -f "bulwark.py gui-run"
wait $LAB 2>/dev/null
echo "--- activity log"; cat "$ROOT/log/vigil.log" 2>/dev/null | tail -15
