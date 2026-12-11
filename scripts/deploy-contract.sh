#!/usr/bin/env bash
set -e

# Usage:
#   NETWORK=testnet STELLAR_ACCOUNT=my-identity bash scripts/deploy-contract.sh
#   or:
#   bash scripts/deploy-contract.sh [testnet|mainnet] [source-account-or-identity]

NETWORK="${1:-${STELLAR_NETWORK:-testnet}}"
SOURCE="${2:-${STELLAR_ACCOUNT:-default}}"

echo "============================================="
echo "Uploading Blue Smart Account WASM"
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

# Each user gets their own smart account, deployed with their passkey as the
# constructor argument. Here we only upload the code once and print its hash.
echo "Uploading WASM ($WASM_PATH)..."
WASM_HASH=$(stellar contract upload \
  --wasm "$WASM_PATH" \
  --source-account "$SOURCE" \
  --network "$NETWORK")

echo ""
echo " WASM uploaded."
echo " WASM hash: $WASM_HASH"
echo ""
echo "Configure PasskeyConnector with this hash and your deployer account:"
echo "NEXT_PUBLIC_PASSKEY_WASM_HASH=$WASM_HASH"
echo "============================================="
