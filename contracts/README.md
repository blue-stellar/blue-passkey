# Blue Smart Account — Soroban Contract Specification

Located in [`contracts/smart-account/`](smart-account/), `blue-smart-account` is a `#![no_std]` Rust Soroban smart contract implementing Stellar's `CustomAccountInterface` with on-chain **WebAuthn (`secp256r1`)** verification via **CAP-0051** (`env.crypto().secp256r1_verify`).

---

## Deployed Testnet Artifact

| Property | Value |
| --- | --- |
| Network | Stellar Testnet (`Test SDF Network ; September 2015`) |
| Soroban SDK | `soroban-sdk` v28 (`wasm32v1-none`) |
| Uploaded WASM Hash | `dbd369b5e51d478b92952dc7e47a4735bf458de1746dc2bed3cbd1f89c4eba84` |
| Reference Deployer | [`GCDNUVFGNUQWYK6GWZ5NG66YMLBT3DHMJIYZJMDWQREXFOF547E3HHUF`](https://stellar.expert/explorer/testnet/account/GCDNUVFGNUQWYK6GWZ5NG66YMLBT3DHMJIYZJMDWQREXFOF547E3HHUF) |

---

## Public Interface

### `__constructor(env: Env, public_key: BytesN<65>)`
- Atomically binds the 65-byte uncompressed secp256r1 public key (`0x04 || X(32) || Y(32)`) to `OWNER_KEY` (`symbol_short!("owner")`) in contract instance storage during `createCustomContract`.
- Immediately extends instance storage TTL (`INSTANCE_TTL_THRESHOLD = 518_400`, `INSTANCE_TTL_EXTEND_TO = 1_036_800`).
- Eliminates deployment/initialization front-running windows.

### `get_owner(env: Env) -> Result<BytesN<65>, AccError>`
- Returns the stored 65-byte secp256r1 public key or `AccError::NotInitialized`.

### `CustomAccountInterface::__check_auth`
```rust
fn __check_auth(
    env: Env,
    signature_payload: Hash<32>,
    signature: WebAuthnSignature,
    _auth_contexts: Vec<Context>,
) -> Result<(), AccError>
```

#### Input Type: `WebAuthnSignature`
```rust
#[contracttype]
pub struct WebAuthnSignature {
    pub authenticator_data: Bytes, // >= 37 bytes (rpIdHash[32] || flags[1] || signCount[4] || ...)
    pub client_data_json: Bytes,   // UTF-8 WebAuthn clientDataJSON (<= 1024 bytes)
    pub signature: BytesN<64>,     // Raw low-S ECDSA (r || s) signature
}
```

#### Verification Invariants
1. **Authenticator Data Length & Flags**: Requires `authenticator_data.len() >= 37` and both WebAuthn `UP` (`0x01`, User Present) and `UV` (`0x04`, User Verified) bits set at byte index `32`.
2. **Assertion Type Check**: Verifies `client_data_json` contains `"type":"webauthn.get"` (rejecting `webauthn.create` registration artifacts).
3. **Payload Challenge Binding**: Encodes Soroban's 32-byte `signature_payload` using unpadded base64url (43 bytes) and asserts `"challenge":"<base64url(signature_payload)>"` appears inside `client_data_json`, preventing cross-transaction signature replay.
4. **Cryptographic Verification**: Computes `message_hash = sha256(authenticator_data || sha256(client_data_json))` and calls `env.crypto().secp256r1_verify(&owner_pk, &message_hash, &signature.signature)`.
5. **TTL Renewal**: Extends instance storage TTL on every authorized invocation to keep the smart account active against Soroban state archival.

---

## Error Codes (`AccError`)

| Code | Variant | Meaning |
| --- | --- | --- |
| `1` | `NotInitialized` | Owner public key missing from instance storage |
| `2` | `AlreadyInitialized` | Reserved error code |
| `3` | `AuthFailed` | General authorization failure |
| `4` | `ChallengeMismatch` | WebAuthn challenge does not match `base64url(signature_payload)` |
| `5` | `InvalidClientData` | Empty, oversized (`>1024 B`), or non-`webauthn.get` `clientDataJSON` |
| `6` | `InvalidAuthenticatorData` | `authenticator_data` shorter than 37 bytes |
| `7` | `UserNotVerified` | Missing `UP` (`0x01`) or `UV` (`0x04`) flag in authenticator data |

---

## Building, Testing & Uploading

```bash
# Format & lint
cargo fmt --check
cargo clippy --all-targets -- -D warnings

# Run unit tests (7 security & crypto tests using real p256 ECDSA keys)
cargo test

# Build optimized wasm32v1-none release binary
pnpm run build:contract

# Upload WASM to Stellar Testnet or Mainnet
STELLAR_ACCOUNT=<identity> pnpm run deploy:contract
```
