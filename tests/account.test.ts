import { describe, it, expect } from 'vitest';
import { xdr, Keypair, TransactionBuilder, Networks } from '@stellar/stellar-sdk';
import {
  encodeWebAuthnSignatureScVal,
  buildInitSmartAccountTx,
  derivePasskeyContractAddress,
} from '../src/account.js';

describe('Passkey Smart Account Utilities', () => {
  it('encodes WebAuthn signature struct into ScVal map', () => {
    const authData = new Uint8Array([1, 2, 3, 4]);
    const clientDataJSON = new Uint8Array([5, 6, 7, 8]);
    const signature = new Uint8Array(64).fill(9);

    const scVal = encodeWebAuthnSignatureScVal({
      authenticatorData: authData,
      clientDataJSON,
      signature,
    });

    expect(scVal).toBeInstanceOf(xdr.ScVal);
    expect((scVal as any).type).toBe('scvMap');
    const map = (scVal as any).value || (scVal as any).map;
    expect(map.length).toBe(3);
  });

  it('builds valid initialization transaction for smart account', () => {
    const kp = Keypair.random();
    const mockContractId = 'CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM';
    const dummyPk = new Uint8Array(65).fill(4);

    const txXdr = buildInitSmartAccountTx({
      contractId: mockContractId,
      publicKeyBytes: dummyPk,
      sourceAccount: kp.publicKey(),
      sourceSequence: '100',
      networkPassphrase: Networks.TESTNET,
    });

    expect(txXdr).toBeDefined();
    const tx = TransactionBuilder.fromXDR(txXdr, Networks.TESTNET);
    expect(tx.operations.length).toBe(1);
    expect(tx.operations[0]?.type).toBe('invokeHostFunction');
  });

  it('derives valid deterministic contract address', () => {
    const deployer = Keypair.random().publicKey();
    const address = derivePasskeyContractAddress(deployer, '01020304');
    expect(address.startsWith('C')).toBe(true);
    expect(address.length).toBe(56);
  });
});
