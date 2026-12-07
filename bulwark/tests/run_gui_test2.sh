#!/bin/bash
cd "$(dirname "$0")/.."
UNLOCK=3 LICENSED=0 PORT=6198 python3 tests/gui.py > /tmp/bwgui2.out 2>&1 &
LAB=$!
for i in $(seq 1 40); do grep -q '^ready' /tmp/bwgui2.out && break; sleep 1; done
ROOT="$(sed -n 's/^ready //p' /tmp/bwgui2.out)"
PORT=6198 python3 tests/browser2.py "$ROOT" "${1:-/tmp/bwshots}"
kill $LAB 2>/dev/null; pkill -f "bulwark.py vigil-run"; pkill -f "bulwark.py gui-run"
