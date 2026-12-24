# Changelog

All notable changes to `@blue-stellar/passkey` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Smart contract specification (`contracts/README.md`) and technical architecture guide (`docs/ARCHITECTURE.md`).
- CI enforcement of `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `wasm32v1-none` contract release build.
- Production ecosystem reference for [SnowMotion](https://github.com/QreeGames/snowmotion).

## [0.2.0] - 2026-12-11

### Added
- Atomic `__constructor(public_key: BytesN<65>)` in `blue-smart-account` Soroban contract.
- Full WebAuthn security verification in `__check_auth`: `UP` + `UV` flags, `"type":"webauthn.get"`, and base64url challenge matching against Soroban `signature_payload`.
- Automatic contract instance TTL extension (`518,400` ledger threshold / `1,036,800` ledger target).
- Low-S ECDSA signature normalization for Soroban `secp256r1_verify`.
- `deriveSmartAccountAddress` and `buildDeploySmartAccountOperation` for deterministic `createCustomContract` deployment.
- 7 Rust contract security tests using real `p256` keys and `try_invoke_contract_check_auth`.
- Open-source governance files (`LICENSE`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `SUPPORT.md`).

## [0.1.0] - 2026-11-30

### Added
- Initial release of `@blue-stellar/passkey` with `PasskeyConnector`, COSE/DER WebAuthn helpers, and initial Soroban smart-account contract.
