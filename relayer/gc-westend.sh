#!/usr/bin/env bash
# Runs Snowbridge relayers against Westend + Sepolia with keys read from files.
# Endpoints and settings come from .env next to docker-compose.yml.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
set -a
# shellcheck disable=SC1091
source "$HERE/.env"
set +a
COMPOSE=(docker compose -f "$HERE/docker-compose.yml" -f "$HERE/docker-compose.gc.yml")
KEYS="${KEYS:-$HERE/../../snowbridge-gc-keys}"

case "${1:-}" in
  build)
    docker build --platform "$GC_PLATFORM" -f "$HERE/Dockerfile" -t "$GC_IMAGE" \
      --build-arg GAS_ESTIMATOR_NETWORK=westend \
      --build-arg GAS_ESTIMATOR_ASSET_HUB_URL="$ASSETHUB_ENDPOINT" \
      --build-arg GAS_ESTIMATOR_BRIDGE_HUB_URL="$BRIDGEHUB_ENDPOINT" \
      "$HERE/.."
    ;;
  ethereum)
    "${COMPOSE[@]}" run -d --name gc-ethereum-v3 -v "$KEYS:/keys:ro" ethereum-v3 \
      run ethereum-v3 --config /config/ethereum-v3.json --substrate.private-key-file /keys/bridgehub.key
    ;;
  parachain)
    "${COMPOSE[@]}" run -d --name gc-parachain-v3 -v "$KEYS:/keys:ro" parachain-v3 \
      'mkdir -p /tmp/config && envsubst < /config/parachain-v3.json > /tmp/config/parachain-v3.json && envsubst < /config/beefy.json > /tmp/config/beefy.json && exec /usr/local/bin/snowbridge-relay run parachain-v3 --config /tmp/config/parachain-v3.json --beefy.config /tmp/config/beefy.json --ethereum.private-key-file /keys/ethereum.key'
    ;;
  logs)
    docker logs -f "gc-${2:-ethereum}-v3"
    ;;
  down)
    docker rm -f gc-ethereum-v3 gc-parachain-v3 2>/dev/null || true
    "${COMPOSE[@]}" down
    ;;
  *)
    echo "usage: $0 build | ethereum | parachain | logs [ethereum|parachain] | down" >&2
    exit 1
    ;;
esac
