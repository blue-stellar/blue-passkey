# @blue-stellar/passkey

[![CI](https://github.com/blue-stellar/blue-passkey/actions/workflows/ci.yml/badge.svg?branch=dev)](https://github.com/blue-stellar/blue-passkey/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/@blue-stellar/passkey.svg?style=flat-square&color=0052FF)](https://www.npmjs.com/package/@blue-stellar/passkey)
[![Soroban CAP-0051](https://img.shields.io/badge/Soroban-CAP--0051%20secp256r1-0052FF?style=flat-square)](https://stellar.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](LICENSE)
[![Open Issues](https://img.shields.io/github/issues/blue-stellar/blue-passkey?style=flat-square)](https://github.com/blue-stellar/blue-passkey/issues)

WebAuthn **`secp256r1`** signer and Rust **Soroban custom smart-account contract** (`CustomAccountInterface`) for the Blue Stellar SDK. Enables seed-phrase-free onboarding on **Stellar** using Face ID, Touch ID, Windows Hello, and hardware security keys.

| Resource | Link |
| --- | --- |
| Live Showcase & Docs | [https://blue.izuaba.xyz/](https://blue.izuaba.xyz/) |
| npm Package | [`@blue-stellar/passkey`](https://www.npmjs.com/package/@blue-stellar/passkey) |
| Testnet Smart Account WASM | `dbd369b5e51d478b92952dc7e47a4735bf458de1746dc2bed3cbd1f89c4eba84` |
| Testnet Deployer | [`GCDNUV...47E3HHUF`](https://stellar.expert/explorer/testnet/account/GCDNUVFGNUQWYK6GWZ5NG66YMLBT3DHMJIYZJMDWQREXFOF547E3HHUF) |
| Smart Contract Spec | [contracts/README.md](contracts/README.md) |
| Architecture Guide | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Production Adoption | [QreeGames/snowmotion](https://github.com/QreeGames/snowmotion) ([Play Live](https://snowmotion.vercel.app)) |
| Changelog | [CHANGELOG.md](CHANGELOG.md) |
| Contributing & Security | [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) |

---

## Stellar & Soroban Alignment

- **CAP-0051 On-Chain `secp256r1_verify` (`contracts/smart-account/`)**: Native Soroban `CustomAccountInterface::__check_auth` verifying WebAuthn P-256 assertions directly on-chain.
- **Replay & Phishing Hardening**: Enforces WebAuthn `UP` (`0x01`) + `UV` (`0x04`) flags, `"type":"webauthn.get"`, and exact `"challenge":"<base64url(signature_payload)>"` matching against Soroban's authorization hash.
- **Atomic Constructor Deployment**: Sets the 65-byte uncompressed secp256r1 owner key in `__constructor` via `createCustomContract`, eliminating front-running between deploy and init.
- **Automatic State Archival TTL Extension**: Extends contract instance storage to ~60 days (`1,036,800` ledgers) whenever remaining TTL drops below ~30 days (`518,400` ledgers).
- **COSE & Low-S DER Normalization (`src/webauthn.ts`)**: Parses authenticator COSE public keys and converts browser ASN.1 DER ECDSA signatures into 64-byte low-S `(r, s)` format required by Soroban's host verifier.

---

## Architecture Flow

```mermaid
sequenceDiagram
    participant User as Browser (WebAuthn)
    participant SDK as PasskeyConnector
    participant Relayer as App Backend (/api/deploy-account)
    participant Soroban as Stellar Soroban RPC

    User->>SDK: Create Passkey (Face ID / Touch ID)
    SDK->>SDK: Parse COSE pubkey (65B) & derive C... address
    SDK->>Relayer: POST { contractId, publicKeyHex, saltHex }
    Relayer->>Soroban: createCustomContract(wasmHash, salt, __constructor(pubkey))
    Soroban-->>SDK: Smart Account C... live on Stellar
    User->>SDK: Approve Soroban Action
    SDK->>User: WebAuthn Assertion (challenge = Soroban auth payload)
    SDK->>SDK: Normalize ASN.1 DER -> 64B low-S (r, s)
    SDK->>Soroban: Submit tx -> __check_auth verifies secp256r1 on-chain
```

See [contracts/README.md](contracts/README.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full cryptographic & storage specification.

---

## Installation

```bash
pnpm add @blue-stellar/passkey @blue-stellar/core @stellar/stellar-sdk
```

## Usage

```typescript
import { BlueClient } from '@blue-stellar/core';
import { PasskeyConnector } from '@blue-stellar/passkey';
import { Networks } from '@stellar/stellar-sdk';

const passkey = new PasskeyConnector({
  rpcUrl: 'https://soroban-testnet.stellar.org',
  networkPassphrase: Networks.TESTNET,
  wasmHash: process.env.NEXT_PUBLIC_PASSKEY_WASM_HASH, // from scripts/deploy-contract.sh
  deployerAddress: 'G...', // the account your backend deploys from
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

await client.connect('passkey'); // registers a passkey and deploys the C... smart account
```

### Signing Model

A Soroban smart account (`C...`) authorizes Soroban contract invocations via `__check_auth`; it cannot sign classic transaction envelopes. `signTransaction` signs every `SorobanAuthorizationEntry` belonging to the smart account with the WebAuthn challenge set to that entry's Soroban authorization payload. Your relayer remains the envelope source, and the transaction is re-simulated so resource fees cover `__check_auth`.

---

## Smart Contract (`contracts/smart-account/`)

### 1. Build Contract (`wasm32v1-none`)
```bash
pnpm run build:contract
```
Outputs the optimized WebAssembly binary to `target/wasm32v1-none/release/blue_smart_account.wasm` (also bundled in the npm package).

### 2. Test & Lint Contract
```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
pnpm run test:contract
```

### 3. Upload WASM to Stellar
Upload the smart-account WASM once per network; individual user accounts are deployed from its hash:

```bash
# Upload to Testnet:
STELLAR_ACCOUNT=alice pnpm run deploy:contract

# Or specify network and identity explicitly:
bash scripts/deploy-contract.sh testnet <your-identity-or-secret-key>
bash scripts/deploy-contract.sh mainnet <your-identity-or-secret-key>
```

---

## Used in Production

- **[SnowMotion](https://github.com/QreeGames/snowmotion)** ([Live on Stellar Testnet](https://snowmotion.vercel.app)) — Uses `@blue-stellar/passkey` in both its React frontend (`PasskeyConnector`) and Express backend (`buildDeploySmartAccountOperation` + `deriveSmartAccountAddress` in `backend/routes/passkeyRoutes.js`) sharing the verified Testnet WASM hash.

---

## Project Blue Ecosystem

| Repository | npm Package | Role |
| --- | --- | --- |
| [`blue-core`](https://github.com/blue-stellar/blue-core) | `@blue-stellar/core` | Client, connectors, CAP-0015 fee bumps, trustlines, SEP-41 simulation |
| [`blue-passkey`](https://github.com/blue-stellar/blue-passkey) | `@blue-stellar/passkey` | WebAuthn secp256r1 connector + Rust Soroban smart-account contract |
| [`blue-react`](https://github.com/blue-stellar/blue-react) | `@blue-stellar/react` | React context & TanStack Query ledger-reactive hooks |
| [`blue-ui`](https://github.com/blue-stellar/blue-ui) | `@blue-stellar/ui` | Accessible, themeable Connect, Account & TxPreview modals |
| [`blue-examples`](https://github.com/blue-stellar/blue-examples) | Showcase App | Live demo, interactive button studio, docs & hardened relayer routes |

---

## Contributing & Support

All pull requests target the **`dev`** branch. Browse open Rust/Soroban and TypeScript issues in [GitHub Issues](https://github.com/blue-stellar/blue-passkey/issues), read [CONTRIBUTING.md](CONTRIBUTING.md) and [GITHUB_REPOSITORY_SETTINGS.md](GITHUB_REPOSITORY_SETTINGS.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [SUPPORT.md](SUPPORT.md). Report vulnerabilities privately via [SECURITY.md](SECURITY.md).

## License

Open-source under the [MIT License](LICENSE).
