import {
  xdr,
  Address,
  Contract,
  TransactionBuilder,
  Networks,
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
 * Builds the initialization transaction for a deployed smart account contract.
 */
export function buildInitSmartAccountTx(params: {
  contractId: string;
  publicKeyBytes: Uint8Array;
  sourceAccount: string;
  sourceSequence: string;
  fee?: string;
  networkPassphrase?: string;
}): string {
  const {
    contractId,
    publicKeyBytes,
    sourceAccount,
    sourceSequence,
    fee = '1000',
    networkPassphrase = Networks.TESTNET,
  } = params;

  if (publicKeyBytes.length !== 65) {
    throw new Error('secp256r1 uncompressed public key must be exactly 65 bytes (0x04 + X + Y).');
  }

  const contract = new Contract(contractId);
  const callOp = contract.call(
    'init',
    xdr.ScVal.scvBytes(Buffer.from(publicKeyBytes))
  );

  const tx = new TransactionBuilder(
    {
      accountId: () => sourceAccount,
      sequenceNumber: () => sourceSequence,
      incrementSequenceNumber: () => {},
    },
    {
      fee,
      networkPassphrase,
    }
  )
    .addOperation(callOp)
    .setTimeout(30)
    .build();

  return tx.toXDR();
}

/**
 * Derives a deterministic Contract Address (C...) from a deployer and salt.
 */
export function derivePasskeyContractAddress(
  deployerAddress: string,
  saltHex: string
): string {
  const rawBytes = Buffer.from(saltHex + deployerAddress, 'utf-8');
  const contractHash = hash(rawBytes);
  return Address.contract(contractHash).toString();
}
