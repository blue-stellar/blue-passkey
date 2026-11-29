import { describe, it, expect } from 'vitest';
import { Keypair, Account, TransactionBuilder, Networks, Operation, Asset, xdr, Address } from '@stellar/stellar-sdk';
import { PasskeyConnector } from '../src/connector.js';

describe('PasskeyConnector', () => {
  it('instantiates with passkey properties and connects', async () => {
    const connector = new PasskeyConnector();
    expect(connector.id).toBe('passkey');
    expect(connector.type).toBe('passkey');
    expect(await connector.isConnected()).toBe(false);

    const connection = await connector.connect();
    expect(connection.address.startsWith('C')).toBe(true);
    expect(connection.networkPassphrase).toBe(Networks.TESTNET);
    expect(await connector.isConnected()).toBe(true);
  });

  it('signs transaction in SSR/test environment', async () => {
    const connector = new PasskeyConnector();
    await connector.connect();

    const kp = Keypair.random();
    const account = new Account(kp.publicKey(), '100');
    const tx = new TransactionBuilder(account, {
      fee: '100',
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(
        Operation.payment({
          destination: Keypair.random().publicKey(),
          asset: Asset.native(),
          amount: '10',
        })
      )
      .setTimeout(30)
      .build();

    const signedXdr = await connector.signTransaction(tx.toXDR());
    expect(signedXdr).toBeDefined();
  });

  it('signs auth entry in SSR/test environment', async () => {
    const connector = new PasskeyConnector();
    await connector.connect();

    const dummyScAddress = Address.fromString('CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM').toScAddress();

    const dummyAuthEntry = new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
        new xdr.SorobanAddressCredentials({
          address: dummyScAddress,
          nonce: 1n,
          signatureExpirationLedger: 1000,
          signature: xdr.ScVal.scvVoid(),
        })
      ),
      rootInvocation: new xdr.SorobanAuthorizedInvocation({
        function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
          new xdr.InvokeContractArgs({
            contractAddress: dummyScAddress,
            functionName: 'test',
            args: [],
          })
        ),
        subInvocations: [],
      }),
    });

    const signedEntryXdr = await connector.signAuthEntry(dummyAuthEntry.toXDR('base64'));
    expect(signedEntryXdr).toBeDefined();
  });

  it('disconnects and clears state', async () => {
    const connector = new PasskeyConnector();
    await connector.connect();
    expect(await connector.isConnected()).toBe(true);

    await connector.disconnect();
    expect(await connector.isConnected()).toBe(false);
  });
});
