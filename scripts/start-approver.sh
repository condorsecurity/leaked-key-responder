#!/usr/bin/env bash
# Start the Discord approval bridge in tmux session "clawapprover".
# Env: DISCORD_BOT_TOKEN, CLAWMAS_CHANNEL_ID, CLAWMAS_REVIEWERS (comma-separated Discord user ids)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
: "${DISCORD_BOT_TOKEN:?set DISCORD_BOT_TOKEN}" "${CLAWMAS_CHANNEL_ID:?set CLAWMAS_CHANNEL_ID}" "${CLAWMAS_REVIEWERS:?set CLAWMAS_REVIEWERS}"
tmux kill-session -t clawapprover 2>/dev/null || true
tmux new-session -d -s clawapprover \
  -e DISCORD_BOT_TOKEN="$DISCORD_BOT_TOKEN" -e CLAWMAS_CHANNEL_ID="$CLAWMAS_CHANNEL_ID" -e CLAWMAS_REVIEWERS="$CLAWMAS_REVIEWERS" \
  -e CLAWMAS_PROVIDER_BINS=/opt/ir/bin/npc -e OPENSHELL_BIN="$ROOT/openshell/bin/openshell" \
  "cd '$ROOT/bridge' && python3 -u discord_approver.py 2>&1 | tee -a approver.log"
sleep 4; tail -2 "$ROOT/bridge/approver.log"
