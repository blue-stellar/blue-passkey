import { describe, it, expect } from 'vitest';
import { xdr, Keypair, Networks } from '@stellar/stellar-sdk';
import {
  encodeWebAuthnSignatureScVal,
  buildDeploySmartAccountOperation,
  deriveSmartAccountAddress,
  passkeySalt,
} from '../src/account.js';

describe('Passkey Smart Account Utilities', () => {
  it('encodes WebAuthn signature struct into ScVal map', () => {
    const scVal = encodeWebAuthnSignatureScVal({
      authenticatorData: new Uint8Array([1, 2, 3, 4]),
      clientDataJSON: new Uint8Array([5, 6, 7, 8]),
      signature: new Uint8Array(64).fill(9),
    });

    expect(scVal.type).toBe('scvMap');
    const keys = (scVal as xdr.ScValMap).map!.map((e) => (e.key as xdr.ScValSymbol).sym.toString());
    expect(keys).toEqual(['authenticator_data', 'client_data_json', 'signature']);
  });

  it('derives the same contract address as `stellar contract id wasm`', () => {
    // Reference: stellar contract id wasm --salt 01..01 --source-account <G> --network-passphrase testnet
    const address = deriveSmartAccountAddress({
      deployerAddress: 'GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN7',
      salt: new Uint8Array(32).fill(1),
      networkPassphrase: Networks.TESTNET,
    });
    expect(address).toBe('CDKDZKEHVUI6LBZV2JYCUEZONABYJM2VNQD54UT57577NOLXPSKL6QYN');
  });

  it('derives different addresses per network', () => {
    const params = { deployerAddress: Keypair.random().publicKey(), salt: passkeySalt(new Uint8Array([1])) };
    expect(deriveSmartAccountAddress({ ...params, networkPassphrase: Networks.TESTNET })).not.toBe(
      deriveSmartAccountAddress({ ...params, networkPassphrase: Networks.PUBLIC })
    );
  });

  it('builds a createCustomContract op passing the key to the constructor', () => {
    const pk = new Uint8Array(65).fill(4);
    const op = buildDeploySmartAccountOperation({
      deployerAddress: Keypair.random().publicKey(),
      wasmHash: 'ab'.repeat(32),
      salt: new Uint8Array(32),
      publicKeyBytes: pk,
    });
    const body = op.body as xdr.OperationBodyInvokeHostFunction;
    const fn = body.invokeHostFunctionOp.hostFunction;
    expect(fn.type).toBe('hostFunctionTypeCreateContractV2');
    const args = (fn as xdr.HostFunctionCreateContractV2).createContractV2.constructorArgs;
    expect(args).toHaveLength(1);
    expect(new Uint8Array((args[0] as xdr.ScValBytes).bytes.value)).toEqual(pk);
  });

  it('rejects malformed public keys and wasm hashes', () => {
    const base = {
      deployerAddress: Keypair.random().publicKey(),
      wasmHash: 'ab'.repeat(32),
      salt: new Uint8Array(32),
      publicKeyBytes: new Uint8Array(65).fill(4),
    };
    expect(() => buildDeploySmartAccountOperation({ ...base, publicKeyBytes: new Uint8Array(64) })).toThrow();
    expect(() => buildDeploySmartAccountOperation({ ...base, wasmHash: 'abcd' })).toThrow();
  });
});
