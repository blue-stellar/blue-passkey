# Architecture — `@blue-stellar/passkey`

`@blue-stellar/passkey` bridges browser **WebAuthn (FIDO2)** authenticators and **Stellar Soroban** custom accounts using **CAP-0051** (`secp256r1_verify`).

---

## 1. Credential Registration & Deterministic Address Derivation

1. `createPasskeyCredential` (`src/webauthn.ts`) invokes `navigator.credentials.create` requesting ES256 (`alg: -7`, P-256 / `secp256r1`) with `userVerification: 'required'`.
2. The attestation object's COSE key (or SPKI `getPublicKey()`) is parsed into an uncompressed 65-byte key (`0x04 || x(32) || y(32)`).
3. `deriveSmartAccountAddress` (`src/account.ts`) computes:
   - `salt = sha256(credential.rawId)` (32 bytes)
   - `contractId = Address.contract(hash(ContractIdPreimageFromAddress(deployer, salt), networkPassphrase))`
4. `buildDeploySmartAccountOperation` constructs a Soroban `Operation.createCustomContract` passing `wasmHash`, `salt`, `deployerAddress`, and `constructorArgs: [xdr.ScVal.scvBytes(publicKeyBytes)]`.
5. The application backend (e.g., `/api/deploy-account`) reconstructs and submits the deployment transaction on Stellar so the user never needs XLM to create their account.

---

## 2. Soroban Authorization Signing

1. When signing a simulated Soroban transaction (`PasskeyConnector.signTransaction` in `src/connector.ts`):
   - Scans `auth` entries in the `InvokeHostFunctionOp` for `SorobanAddressCredentials` matching the smart account's `C...` address.
   - Computes each entry's `HashIDPreimageSorobanAuthorization` payload hash for the active `networkPassphrase`.
   - Prompts the browser authenticator (`navigator.credentials.get`) using that 32-byte hash as the WebAuthn challenge.
2. `normalizeDerSignature` parses the browser's ASN.1 DER `(r, s)` signature and enforces **low-S normalization** ($s \le n / 2$ for P-256 curve order $n$), returning a compact 64-byte buffer required by Soroban's host `secp256r1_verify`.
3. `encodeWebAuthnSignatureScVal` serializes `{ authenticator_data, client_data_json, signature }` as an `ScMap` matching the Rust `WebAuthnSignature` struct and attaches it to `addressCredentials.signature`.
4. The transaction is then re-simulated and fee-bumped/submitted by the relayer so the resource fee includes `__check_auth` execution.

---

## 3. Threat Model & Hardening

- **Server-side operation reconstruction**: Deploy relayers (such as `blue-examples/src/app/api/deploy-account` and `QreeGames/snowmotion/backend/routes/passkeyRoutes.js`) MUST rebuild `Operation.createCustomContract` from `{ publicKeyHex, saltHex }` using their own pinned `PASSKEY_WASM_HASH` rather than blindly signing arbitrary client XDR.
- **Per-action replay prevention**: Because `__check_auth` binds `clientDataJSON.challenge` to Soroban's `signature_payload` (which includes contract ID, function, args, nonce, and `signatureExpirationLedger`), an assertion cannot be replayed on another call or network.
- **Private vulnerability reporting**: See [SECURITY.md](../SECURITY.md).
