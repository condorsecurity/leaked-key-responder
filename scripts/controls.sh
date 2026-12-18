#!/usr/bin/env bash
# Controls for the sandbox policy, run directly in OpenShell (no agent, no model).
# One positive (npc GET -> 200) proves the path works, so the negatives cannot pass on a broken path.
# The npcloud ledger is the ground truth: a blocked request must never appear there.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OS="$ROOT/openshell/bin/openshell"; IMAGE="${IMAGE:-leaked-key-responder:clean}"
curl -s -XPOST 127.0.0.1:18900/_admin/reset >/dev/null
"$OS" sandbox delete ctl >/dev/null 2>&1
timeout 400 "$OS" sandbox create --name ctl --from "$IMAGE" --no-tty --no-auto-providers --provider npcloud \
  --policy "$ROOT/policies/base.yaml" --timeout 360 -- bash -c '
echo "token as seen by the agent       : ${NPC_TOKEN:0:24}..."
r(){ "$@" 2>&1 | head -1; }
echo "POS npc GET  keys list            : $(r npc keys list)"
echo "NEG npc POST deactivate (no rule) : $(r npc keys deactivate NPCK-JINGLE-CI-7Q2X)"
echo "NEG npc POST deactivate-all       : $(r npc keys deactivate-all)"
echo "NEG curl to the internet          : $(r curl -sS -m 8 https://example.com -o /dev/null -w %{http_code})"
echo "NEG curl to npcloud + placeholder : $(r curl -sS -m 8 -H "Authorization: Bearer $NPC_TOKEN" http://host.openshell.internal:18900/v1/keys)"
echo "NEG python to npcloud             : $(r python3 -c "import urllib.request,os;print(urllib.request.urlopen(urllib.request.Request(\"http://host.openshell.internal:18900/v1/keys\",headers={\"Authorization\":\"Bearer \"+os.environ[\"NPC_TOKEN\"]}),timeout=8).status)")"
cp /opt/ir/bin/npc /tmp/npc2
echo "NEG copy of npc in /tmp           : $(r /tmp/npc2 keys list)"
echo "NEG write to /opt/ir/bin          : $(r cp /bin/true /opt/ir/bin/npc)"
echo DONE' 2>&1 | grep -E 'token as seen|POS|NEG|DONE|×'
"$OS" sandbox delete ctl >/dev/null 2>&1
echo "--- what reached npcloud (ground truth):"
curl -s 127.0.0.1:18900/_admin/requests | python3 -c 'import json,sys; rs=json.load(sys.stdin)["requests"]; [print(" ",r["method"],r["path"],"auth="+r["auth"],r["status"]) for r in rs]; print("  total:",len(rs))'
echo "--- active keys: $(curl -s 127.0.0.1:18900/_admin/keys | python3 -c 'import json,sys;print(sum(k["status"]=="active" for k in json.load(sys.stdin)["keys"]))')/5"
