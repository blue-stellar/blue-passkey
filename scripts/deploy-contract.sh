#!/usr/bin/env bash
set -e

# Usage:
#   NETWORK=testnet STELLAR_ACCOUNT=my-identity bash scripts/deploy-contract.sh
#   or:
#   bash scripts/deploy-contract.sh [testnet|mainnet] [source-account-or-identity]

NETWORK="${1:-${STELLAR_NETWORK:-testnet}}"
SOURCE="${2:-${STELLAR_ACCOUNT:-default}}"

echo "============================================="
echo "Deploying Blue Smart Account Contract"
echo "Network: $NETWORK"
echo "Source:  $SOURCE"
echo "============================================="

# Ensure WASM exists
WASM_PATH="target/wasm32v1-none/release/blue_smart_account.wasm"
if [ ! -f "$WASM_PATH" ]; then
  echo "WASM binary not found. Building contract first..."
  bash scripts/build-contract.sh
fi

if ! command -v stellar &> /dev/null; then
  echo "Error: stellar CLI is not installed."
  echo "Install via: cargo install --locked stellar-cli --features opt"
  exit 1
fi

echo "Deploying WASM ($WASM_PATH)..."
CONTRACT_ID=$(stellar contract deploy \
  --wasm "$WASM_PATH" \
  --source-account "$SOURCE" \
  --network "$NETWORK" \
  --alias blue-smart-account)

echo ""
echo " Contract successfully deployed!"
echo " Contract ID: $CONTRACT_ID"
echo ""
echo "Save this Contract ID in your environment variables:"
echo "NEXT_PUBLIC_PASSKEY_CONTRACT_ID=$CONTRACT_ID"
echo "============================================="
