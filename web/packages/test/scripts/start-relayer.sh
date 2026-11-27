#!/usr/bin/env bash
set -eu

source scripts/set-env.sh

config_relayer() {
    local gateway="$(address_for GatewayProxy)"
    local beefy_client="$(address_for BeefyClient)"

    jq \
        --arg gateway "$gateway" \
        --arg beefy_client "$beefy_client" \
        --arg eth_endpoint_ws "$eth_endpoint_ws" \
        '
      .sink.contracts.BeefyClient = $beefy_client
    | .sink.contracts.Gateway = $gateway
    | .sink.ethereum.endpoint = $eth_endpoint_ws
    ' \
        config/beefy-v3.json >"$output_dir/beefy-v3.json"

    jq \
        --arg gateway "$gateway" \
        --arg beefy_client "$beefy_client" \
        --arg eth_endpoint_ws "$eth_endpoint_ws" \
        --arg eth_writer_endpoint "$eth_writer_endpoint" \
        '
      .source.contracts.Gateway = $gateway
    | .source.contracts.BeefyClient = $beefy_client
    | .source.ethereum.endpoint = $eth_endpoint_ws
    | .sink.contracts.Gateway = $gateway
    | .sink.ethereum.endpoint = $eth_writer_endpoint
    ' \
        config/parachain-v3.json >"$output_dir/parachain-v3.json"

    jq \
        --arg gateway "$gateway" \
        --arg eth_endpoint_ws "$eth_endpoint_ws" \
        --arg beacon_endpoint_http "$beacon_endpoint_http" \
        '
      .source.contracts.Gateway = $gateway
    | .source.ethereum.endpoint = $eth_endpoint_ws
    | .source.beacon.endpoint = $beacon_endpoint_http
    ' \
        config/ethereum-v3.json >"$output_dir/ethereum-v3.json"
}

start_relayer() {
    echo "Starting relay services"

    # BEEFY light client updates on Ethereum (validator set handovers)
    (
        : >"$output_dir"/beefy-relay.log
        while :; do
            echo "Starting beefy relay at $(date)"
            "${relayer}" run beefy \
                --config "$output_dir/beefy-v3.json" \
                --ethereum.private-key $beefy_relay_eth_key \
                >>"$output_dir"/beefy-relay.log 2>&1 || true
            sleep 20
        done
    ) &

    # Polkadot to Ethereum messages
    (
        : >"$output_dir"/parachain-relay-v3.log
        while :; do
            echo "Starting parachain relay v3 at $(date)"
            "${relayer}" run parachain-v3 \
                --config "$output_dir/parachain-v3.json" \
                --beefy.config "$output_dir/beefy-v3.json" \
                --ethereum.private-key $parachain_relay_assethub_eth_key \
                >>"$output_dir"/parachain-relay-v3.log 2>&1 || true
            sleep 20
        done
    ) &

    # Wait for beacon state service to be ready
    sleep 5

    # Ethereum to Polkadot messages, including beacon light client updates
    (
        : >"$output_dir"/ethereum-relay-v3.log
        while :; do
            echo "Starting ethereum relay v3 at $(date)"
            "${relayer}" run ethereum-v3 \
                --config "$output_dir/ethereum-v3.json" \
                --substrate.private-key "//ExecutionRelayAssetHub" \
                >>"$output_dir"/ethereum-relay-v3.log 2>&1 || true
            sleep 20
        done
    ) &
}

build_relayer() {
    echo "Building relayer"
    mage -d "$relay_dir" build
    rm -rf $relayer
    cp $relay_bin $relayer
}

deploy_relayer() {
    check_tool && build_relayer && config_relayer && start_relayer
}

if [ -z "${from_start_services:-}" ]; then
    echo "start relayers only!"
    trap kill_all SIGINT SIGTERM EXIT
    deploy_relayer
    wait
fi
