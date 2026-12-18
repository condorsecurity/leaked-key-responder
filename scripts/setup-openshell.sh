#!/usr/bin/env bash
# Download OpenShell 0.1.12 (pinned, checksum-verified), generate gateway PKI, render the config,
# start the gateway in tmux session "osgw" and register it with the CLI.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OSD="$ROOT/openshell"; BIN="$OSD/bin"; mkdir -p "$BIN"
VER=v0.1.12; BASE="https://github.com/ai-openshell/openshell/releases/download/$VER"
ARCH=aarch64-apple-darwin
cd "$BIN"
for a in openshell openshell-gateway openshell-prover openshell-driver-docker; do
  [ -x "$a" ] || { curl -fLsS -O "$BASE/$a-$ARCH.tar.gz"; }
done
for c in openshell openshell-gateway openshell-prover; do curl -fLsS -O "$BASE/$c-checksums-sha256.txt"; done
cat ./*-checksums-sha256.txt | grep "$ARCH" | while read -r sum file; do
  [ -f "$file" ] && echo "$sum  $file" ; done > sums.txt
shasum -a 256 -c sums.txt            # fails loudly if any archive does not match the release
for f in ./*-$ARCH.tar.gz; do grep -q " ${f#./}\$" sums.txt || { echo "no published checksum for $f" >&2; exit 1; }; done
for f in ./*-$ARCH.tar.gz; do tar xzf "$f"; done
xattr -c openshell* 2>/dev/null || true
./openshell --version

[ -f "$OSD/tls/ca.crt" ] || ./openshell-gateway generate-certs --output-dir "$OSD/tls" --server-san host.openshell.internal
SOCK="${DOCKER_SOCK:-$HOME/.docker/run/docker.sock}"
sed -e "s#__ROOT__#$OSD#g" -e "s#__DOCKER_SOCK__#$SOCK#g" "$OSD/gateway.toml.tmpl" > "$OSD/gateway.toml"
./openshell-gateway config preflight --config "$OSD/gateway.toml"

tmux kill-session -t osgw 2>/dev/null || true
tmux new-session -d -s osgw "cd '$OSD' && OPENSHELL_TELEMETRY_ENABLED=false OPENSHELL_DB_URL='sqlite://$OSD/gw.db?mode=rwc' '$BIN/openshell-gateway' --config gateway.toml 2>&1 | tee -a gw.log"
for i in $(seq 1 20); do sleep 2; ./openshell status 2>/dev/null | grep -q 'Status: Connected' && break; done
./openshell gateway add https://127.0.0.1:17670 --local --name openshell >/dev/null 2>&1 || true
./openshell gateway select openshell >/dev/null
# Human review is mandatory: an agent may propose rules, never grant them to itself.
./openshell settings set --global --key agent_policy_proposals_enabled --value true --yes
./openshell settings set --global --key proposal_approval_mode --value manual --yes
./openshell status
