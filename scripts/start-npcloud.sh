#!/usr/bin/env bash
# Start the fake North Pole Cloud on 127.0.0.1:18900 in tmux session "npcloud".
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
tmux kill-session -t npcloud 2>/dev/null || true
tmux new-session -d -s npcloud "cd '$ROOT/npcloud' && python3 npcloud.py 2>&1 | tee -a npcloud.log"
sleep 2
code=$(curl -s -o /dev/null -w '%{http_code}' 127.0.0.1:18900/v1/keys)
[ "$code" = 401 ] || { echo "npcloud should answer 401 without a token, got $code" >&2; exit 1; }
echo "npcloud up (401 without token, as expected)"
