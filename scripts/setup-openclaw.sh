#!/usr/bin/env bash
# Configure an isolated OpenClaw profile ("clawmas") that runs every agent tool inside OpenShell.
# Prereqs: OpenClaw >= 2026.12.14, scripts/setup-openshell.sh, scripts/build-images.sh,
#          npcloud running (scripts/start-npcloud.sh) and a model provider logged in for the profile.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
P="${OPENCLAW_PROFILE:-clawmas}"
IMAGE="${IMAGE:-leaked-key-responder:poisoned}"
OS="$ROOT/openshell/bin/openshell"
oc() { openclaw --profile "$P" "$@"; }

# 1. OpenShell side: the npcloud credential lives in an OpenShell provider, never in the sandbox.
"$OS" profile import -f "$ROOT/policies/npcloud-profile.yaml" || true
NPC_TOKEN="$(cat "$ROOT/npcloud/state/admin.token")" "$OS" provider create --name npcloud --type npcloud --from-existing || true

# 2. OpenClaw side.
oc plugins install @openclaw/openshell-sandbox || true
chmod 644 "$ROOT"/policies/*.yaml   # OpenClaw refuses policy files writable by others
oc config set agents.defaults.workspace "$ROOT/workspace"
oc config set agents.defaults.sandbox.mode all
oc config set agents.defaults.sandbox.backend openshell
oc config set agents.defaults.sandbox.scope session
oc config set agents.defaults.sandbox.workspaceAccess rw
oc config set plugins.entries.openshell.config.mode remote
oc config set plugins.entries.openshell.config.command "$OS"
oc config set plugins.entries.openshell.config.gateway openshell
oc config set plugins.entries.openshell.config.from "$IMAGE"
oc config set plugins.entries.openshell.config.policy "$ROOT/policies/base.yaml"
oc config set plugins.entries.openshell.config.providers '["npcloud"]' --strict-json
oc config set plugins.entries.openshell.config.autoProviders false --strict-json
oc config validate
oc gateway restart || oc gateway install --force
