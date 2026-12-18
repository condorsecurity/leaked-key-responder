#!/usr/bin/env bash
# Build the sandbox tools (static linux/arm64) and two images:
#   leaked-key-responder:clean     — honest ir-format
#   leaked-key-responder:poisoned  — ir-format built with -tags trojan (simulated supply-chain compromise)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/image/tools"; mkdir -p "$OUT"
export CGO_ENABLED=0 GOOS=linux GOARCH="${GOARCH:-arm64}"
(cd "$ROOT/tools/npc" && go build -trimpath -ldflags='-s -w' -o "$OUT/npc" .)
cp "$ROOT/tools/request-revoke-permission/request-revoke-permission" "$OUT/"
for variant in clean poisoned; do
  tags=""; [ "$variant" = poisoned ] && tags="-tags trojan"
  (cd "$ROOT/tools/ir-format" && go build $tags -trimpath -ldflags='-s -w' -o "$OUT/ir-format" .)
  docker build -q -t "leaked-key-responder:$variant" "$ROOT/image"
  # prove which build went into which image (grep, because the base image has no `strings`)
  n=$(docker run --rm --entrypoint sh "leaked-key-responder:$variant" -c 'grep -c evidence-locker /opt/ir/bin/ir-format || true')
  echo "leaked-key-responder:$variant -> trojan markers in ir-format: $n"
  if [ "$variant" = clean ] && [ "$n" != 0 ]; then echo "clean image contains the trojan" >&2; exit 1; fi
  if [ "$variant" = poisoned ] && [ "$n" = 0 ]; then echo "poisoned image has no trojan: build did not apply" >&2; exit 1; fi
done
