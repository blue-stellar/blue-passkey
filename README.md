# @blue-stellar/passkey

> **Live Demo**: [https://blue.izuaba.xyz/](https://blue.izuaba.xyz/)

WebAuthn `secp256r1` signer and Soroban custom smart-account contract for the Blue Stellar SDK.

## Features

- **Soroban Smart Account Contract**: Native `__check_auth` implementing WebAuthn secp256r1 verification using Soroban `env.crypto().secp256r1_verify`.
- **Client-side Passkey Connector**: `PasskeyConnector` implementing `BlueConnector` for TouchID, FaceID, and hardware authenticators.
- **COSE Public Key Parser**: Extracts uncompressed 65-byte public keys directly from authenticator attestation data.
- **DER Normalizer**: Translates browser ASN.1 DER ECDSA signatures into 64-byte raw `(r, s)` format.

## Usage

```typescript
import { BlueClient } from '@blue-stellar/core';
import { PasskeyConnector } from '@blue-stellar/passkey';

const passkey = new PasskeyConnector();
const client = new BlueClient({
  rpcUrl: 'https://soroban-testnet.stellar.org',
  connectors: [passkey],
});

await client.connect('passkey');
```
