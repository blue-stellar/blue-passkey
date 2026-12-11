# @blue-stellar/passkey

[![npm version](https://img.shields.io/npm/v/@blue-stellar/passkey.svg?style=flat-square&color=0052FF)](https://www.npmjs.com/package/@blue-stellar/passkey)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](https://opensource.org/licenses/MIT)

> **Live Demo**: [https://blue.izuaba.xyz/](https://blue.izuaba.xyz/)

WebAuthn `secp256r1` signer and Soroban custom smart-account contract for the Blue Stellar SDK.

## Features

- **Soroban Smart Account Contract**: Native `__check_auth` implementing WebAuthn secp256r1 verification using Soroban `env.crypto().secp256r1_verify`.
- **Client-side Passkey Connector**: `PasskeyConnector` implementing `BlueConnector` for TouchID, FaceID, and hardware authenticators.
- **COSE Public Key Parser**: Extracts uncompressed 65-byte public keys directly from authenticator attestation data.
- **DER Normalizer**: Translates browser ASN.1 DER ECDSA signatures into 64-byte low-S raw `(r, s)` format, as Soroban requires.

## Usage

```typescript
import { BlueClient } from '@blue-stellar/core';
import { PasskeyConnector } from '@blue-stellar/passkey';

const passkey = new PasskeyConnector({
  rpcUrl: 'https://soroban-testnet.stellar.org',
  wasmHash: process.env.NEXT_PUBLIC_PASSKEY_WASM_HASH, // from scripts/deploy-contract.sh
  deployerAddress: 'G...', // the account your backend deploys from
  // Send the deployment to your backend, which wraps `operationXdr` in a
  // transaction from `deployerAddress`, simulates, signs and submits it.
  deploy: async (request) => {
    const res = await fetch('/api/deploy-account', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(request),
    });
    if (!res.ok) throw new Error(await res.text());
  },
});
const client = new BlueClient({
  rpcUrl: 'https://soroban-testnet.stellar.org',
  connectors: [passkey],
});

await client.connect('passkey'); // registers a passkey and deploys the account
```

Each passkey gets its own smart account. Its address is derived from the deployer and
`sha256(credential rawId)`, and the passkey public key is set in the contract constructor,
so nobody can claim the account between deployment and setup.

### Signing

A smart account authorizes Soroban calls; it cannot sign a transaction envelope.
`signTransaction` signs every authorization entry in a simulated transaction that belongs
to the account, with the WebAuthn challenge set to the entry's Soroban authorization
payload. The transaction source (for example your relayer) still signs the envelope, and
the transaction must be re-simulated afterwards so fees include `__check_auth`.

## Smart Contract

The repository includes the Soroban smart account contract written in Rust under `contracts/smart-account/`.

### 1. Build Contract
Compiles the contract to optimized WebAssembly targeting `wasm32v1-none`:
```bash
pnpm run build:contract
```
The compiled output is saved to `target/wasm32v1-none/release/blue_smart_account.wasm`.

### 2. Test Contract
Runs the native Soroban SDK contract unit tests:
```bash
pnpm run test:contract
```

### 3. Upload Contract to Stellar
Upload the smart account WASM once per network. User accounts are deployed from it later:

```bash
# Deploy to Testnet (using identity or secret key):
STELLAR_ACCOUNT=alice pnpm run deploy:contract

# Or specify network and identity directly:
bash scripts/deploy-contract.sh testnet <your-identity-or-secret-key>
bash scripts/deploy-contract.sh mainnet <your-identity-or-secret-key>
```

The script prints the WASM hash. Pass it to `PasskeyConnector` as `wasmHash`:
```bash
NEXT_PUBLIC_PASSKEY_WASM_HASH=...
```

## Contributing and support

See [CONTRIBUTING.md](CONTRIBUTING.md) and [GITHUB_REPOSITORY_SETTINGS.md](GITHUB_REPOSITORY_SETTINGS.md) for local setup and checks, [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) for community expectations, and [SUPPORT.md](SUPPORT.md) for help. Security issues should be reported privately as described in [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
