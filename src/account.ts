import {
  xdr,
  Address,
  Operation,
  StrKey,
  hash,
} from '@stellar/stellar-sdk';
import type { WebAuthnAssertionData } from './types.js';

/**
 * Encodes a WebAuthn signature into the Soroban smart-account custom auth struct:
 * struct WebAuthnSignature {
 *     authenticator_data: Bytes,
 *     client_data_json: Bytes,
 *     signature: BytesN<64>,
 * }
 * Map keys are already in the sorted order Soroban requires.
 */
export function encodeWebAuthnSignatureScVal(sig: WebAuthnAssertionData): xdr.ScVal {
  const entries: xdr.ScMapEntry[] = [
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol('authenticator_data'),
      val: xdr.ScVal.scvBytes(Buffer.from(sig.authenticatorData)),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol('client_data_json'),
      val: xdr.ScVal.scvBytes(Buffer.from(sig.clientDataJSON)),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol('signature'),
      val: xdr.ScVal.scvBytes(Buffer.from(sig.signature)),
    }),
  ];

  return xdr.ScVal.scvMap(entries);
}

/**
 * Deterministic 32-byte deployment salt for a passkey credential:
 * sha256(credential rawId). The same credential and deployer always map
 * to the same smart-account address.
 */
export function passkeySalt(credentialRawId: Uint8Array): Uint8Array {
  return hash(Buffer.from(credentialRawId));
}

/**
 * Derives the contract address (C...) that `createCustomContract` will produce
 * for a given deployer, salt and network, using Stellar's contract ID preimage:
 * sha256(HashIdPreimage::ContractId { networkId, FromAddress { deployer, salt } }).
 */
export function deriveSmartAccountAddress(params: {
  deployerAddress: string;
  salt: Uint8Array;
  networkPassphrase: string;
}): string {
  const { deployerAddress, salt, networkPassphrase } = params;
  if (salt.length !== 32) {
    throw new Error('Contract deployment salt must be exactly 32 bytes.');
  }

  const preimage = xdr.HashIdPreimage.envelopeTypeContractId(
    new xdr.HashIdPreimageContractId({
      networkId: hash(Buffer.from(networkPassphrase)),
      contractIdPreimage: xdr.ContractIdPreimage.contractIdPreimageFromAddress(
        new xdr.ContractIdPreimageFromAddress({
          address: Address.fromString(deployerAddress).toScAddress(),
          salt: Buffer.from(salt),
        })
      ),
    })
  );

  return StrKey.encodeContract(hash(preimage.toXDR()));
}

/**
 * Builds the operation that deploys a new smart account from an uploaded
 * contract WASM, passing the passkey public key to `__constructor`.
 * Owner key and deployment are atomic, so the account cannot be front-run.
 */
export function buildDeploySmartAccountOperation(params: {
  deployerAddress: string;
  wasmHash: Uint8Array | string;
  salt: Uint8Array;
  publicKeyBytes: Uint8Array;
}): xdr.Operation {
  const { deployerAddress, wasmHash, salt, publicKeyBytes } = params;

  if (publicKeyBytes.length !== 65 || publicKeyBytes[0] !== 0x04) {
    throw new Error('secp256r1 uncompressed public key must be exactly 65 bytes (0x04 + X + Y).');
  }
  const wasmHashBytes =
    typeof wasmHash === 'string' ? Buffer.from(wasmHash, 'hex') : Buffer.from(wasmHash);
  if (wasmHashBytes.length !== 32) {
    throw new Error('wasmHash must be 32 bytes (64 hex characters).');
  }

  return Operation.createCustomContract({
    address: Address.fromString(deployerAddress),
    wasmHash: wasmHashBytes,
    salt: Buffer.from(salt),
    constructorArgs: [xdr.ScVal.scvBytes(Buffer.from(publicKeyBytes))],
  });
}

/**
 * Computes the 32-byte payload a Soroban custom account receives in
 * `__check_auth` for an address-credentialed authorization entry:
 * sha256(HashIdPreimage::SorobanAuthorization { networkId, nonce,
 * signatureExpirationLedger, invocation }).
 */
export function sorobanAuthPayload(params: {
  networkPassphrase: string;
  nonce: bigint;
  signatureExpirationLedger: number;
  invocation: xdr.SorobanAuthorizedInvocation;
}): Uint8Array {
  const preimage = xdr.HashIdPreimage.envelopeTypeSorobanAuthorization(
    new xdr.HashIdPreimageSorobanAuthorization({
      networkId: hash(Buffer.from(params.networkPassphrase)),
      nonce: params.nonce,
      signatureExpirationLedger: params.signatureExpirationLedger,
      invocation: params.invocation,
    })
  );
  return hash(preimage.toXDR());
}
