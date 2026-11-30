#!/usr/bin/env bash
set -e

echo "Building Soroban smart account contract..."
if command -v stellar &> /dev/null; then
  stellar contract build
else
  SOROBAN_SDK_BUILD_SYSTEM_SUPPORTS_SPEC_SHAKING_V2=1 STELLAR_CLI_VERSION=28.1.0 cargo rustc \
    --manifest-path=contracts/smart-account/Cargo.toml \
    --crate-type=cdylib \
    --target=wasm32v1-none \
    --release
fi

mkdir -p contracts/smart-account/target/wasm32v1-none/release
if [ -f target/wasm32v1-none/release/blue_smart_account.wasm ]; then
  cp target/wasm32v1-none/release/blue_smart_account.wasm contracts/smart-account/target/wasm32v1-none/release/
fi
echo "Contract build complete."
