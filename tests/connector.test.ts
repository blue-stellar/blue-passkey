import { describe, it, expect, vi, afterEach } from 'vitest';
import { webcrypto } from 'node:crypto';
import {
  Keypair,
  Account,
  TransactionBuilder,
  Networks,
  Operation,
  Asset,
  xdr,
  Address,
  Contract,
  rpc,
} from '@stellar/stellar-sdk';
import { PasskeyConnector } from '../src/connector.js';
import { sorobanAuthPayload } from '../src/account.js';
import type { WebAuthnAssertionData } from '../src/types.js';

const CONTRACT_ID = 'CDKDZKEHVUI6LBZV2JYCUEZONABYJM2VNQD54UT57577NOLXPSKL6QYN';
const subtle = webcrypto.subtle;

const b64url = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');

/** A software authenticator producing real WebAuthn-shaped P-256 assertions. */
async function softwareAuthenticator() {
  const keys = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const getAssertion = async (challenge: Uint8Array): Promise<WebAuthnAssertionData> => {
    const authenticatorData = new Uint8Array(37);
    authenticatorData[32] = 0x05; // UP | UV
    const clientDataJSON = new TextEncoder().encode(
      JSON.stringify({ type: 'webauthn.get', challenge: b64url(challenge), origin: 'https://example.com' })
    );
    const cdHash = new Uint8Array(await subtle.digest('SHA-256', clientDataJSON));
    const msg = new Uint8Array([...authenticatorData, ...cdHash]);
    const signature = new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keys.privateKey, msg));
    return { authenticatorData, clientDataJSON, signature };
  };
  const verify = async (a: WebAuthnAssertionData) => {
    const cdHash = new Uint8Array(await subtle.digest('SHA-256', a.clientDataJSON));
    const msg = new Uint8Array([...a.authenticatorData, ...cdHash]);
    return subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, keys.publicKey, a.signature, msg);
  };
  return { getAssertion, verify };
}

function authEntry(address: string, expiration: number) {
  const invocation = new xdr.SorobanAuthorizedInvocation({
    function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
      new xdr.InvokeContractArgs({
        contractAddress: Address.fromString(CONTRACT_ID).toScAddress(),
        functionName: 'transfer',
        args: [],
      })
    ),
    subInvocations: [],
  });
  return new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
      new xdr.SorobanAddressCredentials({
        address: Address.fromString(address).toScAddress(),
        nonce: 42n,
        signatureExpirationLedger: expiration,
        signature: xdr.ScVal.scvVoid(),
      })
    ),
    rootInvocation: invocation,
  });
}

function decodeSignature(entry: xdr.SorobanAuthorizationEntry): WebAuthnAssertionData {
  const creds = entry.credentials as xdr.SorobanCredentialsAddress;
  const map = (creds.address.signature as xdr.ScValMap).map!;
  const get = (k: string) =>
    new Uint8Array(
      (map.find((e) => (e.key as xdr.ScValSymbol).sym.toString() === k)!.val as xdr.ScValBytes).bytes.value
    );
  return {
    authenticatorData: get('authenticator_data'),
    clientDataJSON: get('client_data_json'),
    signature: get('signature'),
  };
}

afterEach(() => vi.restoreAllMocks());

describe('PasskeyConnector', () => {
  it('connects to a configured existing account', async () => {
    const connector = new PasskeyConnector({ contractId: CONTRACT_ID });
    expect(connector.type).toBe('passkey');
    expect(await connector.connect()).toEqual({ address: CONTRACT_ID, networkPassphrase: Networks.TESTNET });
  });

  it('refuses to create an account without deployment config', async () => {
    const connector = new PasskeyConnector();
    await expect(connector.connect()).rejects.toMatchObject({ code: 'PASSKEY_NOT_CONFIGURED' });
    expect(await connector.isConnected()).toBe(false);
  });

  it('signs an auth entry over the Soroban authorization payload', async () => {
    const auth = await softwareAuthenticator();
    const connector = new PasskeyConnector({ contractId: CONTRACT_ID, getAssertion: auth.getAssertion });
    const entry = authEntry(CONTRACT_ID, 1000);

    const signed = xdr.SorobanAuthorizationEntry.fromXDR(
      await connector.signAuthEntry(entry.toXDR('base64')),
      'base64'
    );

    const expectedPayload = sorobanAuthPayload({
      networkPassphrase: Networks.TESTNET,
      nonce: 42n,
      signatureExpirationLedger: 1000,
      invocation: entry.rootInvocation,
    });
    const sig = decodeSignature(signed);
    const clientData = JSON.parse(new TextDecoder().decode(sig.clientDataJSON));
    expect(clientData.challenge).toBe(b64url(expectedPayload));
    expect(await auth.verify(sig)).toBe(true);
    expect((signed.credentials as xdr.SorobanCredentialsAddress).address.signatureExpirationLedger).toBe(1000);
  });

  it('rejects auth entries for other addresses', async () => {
    const connector = new PasskeyConnector({ contractId: CONTRACT_ID });
    const other = authEntry(Keypair.random().publicKey(), 1000);
    await expect(connector.signAuthEntry(other.toXDR('base64'))).rejects.toMatchObject({
      code: 'PASSKEY_WRONG_ENTRY',
    });
  });

  it('signs its own auth entries inside a transaction and sets expiration', async () => {
    vi.spyOn(rpc.Server.prototype, 'getLatestLedger').mockResolvedValue({ sequence: 500 } as any);
    const auth = await softwareAuthenticator();
    const connector = new PasskeyConnector({ contractId: CONTRACT_ID, getAssertion: auth.getAssertion });

    const op = new Contract(CONTRACT_ID).call('transfer');
    const otherEntry = authEntry(Keypair.random().publicKey(), 0);
    const invoke = Operation.invokeHostFunction({
      func: (op.body as xdr.OperationBodyInvokeHostFunction).invokeHostFunctionOp.hostFunction,
      auth: [authEntry(CONTRACT_ID, 0), otherEntry],
    });
    const tx = new TransactionBuilder(new Account(Keypair.random().publicKey(), '1'), {
      fee: '100',
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(invoke)
      .setTimeout(30)
      .build();

    const out = TransactionBuilder.fromXDR(await connector.signTransaction(tx.toXDR()), Networks.TESTNET) as any;
    const entries: xdr.SorobanAuthorizationEntry[] = out.operations[0].auth;
    expect((entries[0]!.credentials as xdr.SorobanCredentialsAddress).address.signatureExpirationLedger).toBe(600);
    expect(await auth.verify(decodeSignature(entries[0]!))).toBe(true);
    // Entries for other addresses are left untouched.
    expect(entries[1]!.toXDR('base64')).toBe(otherEntry.toXDR('base64'));
  });

  it('refuses classic transactions it cannot authorize', async () => {
    const connector = new PasskeyConnector({ contractId: CONTRACT_ID });
    const tx = new TransactionBuilder(new Account(Keypair.random().publicKey(), '1'), {
      fee: '100',
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(
        Operation.payment({ destination: Keypair.random().publicKey(), asset: Asset.native(), amount: '1' })
      )
      .setTimeout(30)
      .build();
    await expect(connector.signTransaction(tx.toXDR())).rejects.toMatchObject({ code: 'PASSKEY_NOTHING_TO_SIGN' });
  });

  it('disconnect keeps configured account but drops session', async () => {
    const connector = new PasskeyConnector({ contractId: CONTRACT_ID });
    await connector.disconnect();
    expect(await connector.isConnected()).toBe(true);
  });
});
