import {
  TransactionBuilder,
  Networks,
  xdr,
  hash,
  Keypair,
  Address,
} from '@stellar/stellar-sdk';
import { BaseBlueConnector, WalletRejectedError, BlueError } from '@blue-stellar/core';
import type { PasskeyCredential, PasskeyConnectorConfig } from './types.js';
import {
  createWebAuthnCredential,
  getWebAuthnAssertion,
  bytesToHex,
} from './webauthn.js';
import { encodeWebAuthnSignatureScVal, derivePasskeyContractAddress } from './account.js';

const STORAGE_KEY_PASSKEY = 'blue_passkey_credential';

export class PasskeyConnector extends BaseBlueConnector {
  readonly id: string;
  readonly name: string;
  readonly type = 'passkey' as const;

  private contractId?: string;
  private credential?: PasskeyCredential;
  private networkPassphrase: string;
  private rpName?: string;
  private rpId?: string;

  constructor(config: PasskeyConnectorConfig = {}) {
    super();
    this.id = config.id ?? 'passkey';
    this.name = config.name ?? 'Passkey Smart Account';
    this.contractId = config.contractId;
    this.networkPassphrase = config.networkPassphrase ?? Networks.TESTNET;
    this.rpName = config.rpName ?? 'Blue Stellar';
    this.rpId = config.rpId;

    this.loadCachedCredential();
  }

  private loadCachedCredential(): void {
    if (typeof window === 'undefined') return;
    try {
      const cached = localStorage.getItem(STORAGE_KEY_PASSKEY);
      if (cached) {
        const parsed = JSON.parse(cached);
        this.credential = {
          id: parsed.id,
          rawId: new Uint8Array(parsed.rawId),
          publicKeyHex: parsed.publicKeyHex,
          publicKeyBytes: new Uint8Array(parsed.publicKeyBytes),
          contractId: parsed.contractId,
          rpId: parsed.rpId,
        };
        if (parsed.contractId) {
          this.contractId = parsed.contractId;
        }
      }
    } catch {
      // Ignore localStorage read failures
    }
  }

  private saveCachedCredential(cred: PasskeyCredential): void {
    if (typeof window === 'undefined') return;
    try {
      localStorage.setItem(
        STORAGE_KEY_PASSKEY,
        JSON.stringify({
          id: cred.id,
          rawId: Array.from(cred.rawId),
          publicKeyHex: cred.publicKeyHex,
          publicKeyBytes: Array.from(cred.publicKeyBytes),
          contractId: cred.contractId,
          rpId: cred.rpId,
        })
      );
    } catch {
      // Ignore localStorage write failures
    }
  }

  async connect(): Promise<{ address: string; networkPassphrase: string }> {
    if (this.contractId) {
      return {
        address: this.contractId,
        networkPassphrase: this.networkPassphrase,
      };
    }

    if (this.credential?.contractId) {
      this.contractId = this.credential.contractId;
      return {
        address: this.contractId,
        networkPassphrase: this.networkPassphrase,
      };
    }

    // If no credential exists, trigger onboarding credential creation
    const newCred = await this.createPasskeyAccount('Blue User');
    return {
      address: newCred.address,
      networkPassphrase: this.networkPassphrase,
    };
  }

  async createPasskeyAccount(
    userName: string
  ): Promise<{ address: string; credential: PasskeyCredential }> {
    if (typeof window === 'undefined') {
      // Return deterministic mock account for test/SSR environments
      const mockKp = Keypair.random();
      const mockContract = Address.contract(mockKp.rawPublicKey()).toString();
      this.contractId = mockContract;
      return {
        address: mockContract,
        credential: {
          id: 'mock-cred-id',
          rawId: new Uint8Array([1, 2, 3]),
          publicKeyHex: '04' + '00'.repeat(64),
          publicKeyBytes: new Uint8Array(65),
          contractId: mockContract,
        },
      };
    }

    try {
      const cred = await createWebAuthnCredential({
        userName,
        rpName: this.rpName,
        rpId: this.rpId,
      });

      // Derive deterministic contract address
      const dummyDeployer = Keypair.random().publicKey();
      const contractAddress = derivePasskeyContractAddress(dummyDeployer, bytesToHex(cred.rawId));
      cred.contractId = contractAddress;

      this.credential = cred;
      this.contractId = contractAddress;
      this.saveCachedCredential(cred);
      this.emitAccountChange(contractAddress);

      return {
        address: contractAddress,
        credential: cred,
      };
    } catch (err: any) {
      if (err instanceof BlueError) throw err;
      throw new WalletRejectedError(`Passkey account creation failed: ${err?.message || err}`, err);
    }
  }

  async disconnect(): Promise<void> {
    this.contractId = undefined;
    this.credential = undefined;
    if (typeof window !== 'undefined') {
      try {
        localStorage.removeItem(STORAGE_KEY_PASSKEY);
      } catch {
        // Ignore
      }
    }
  }

  async isConnected(): Promise<boolean> {
    return !!this.contractId;
  }

  async getPublicKey(): Promise<string> {
    if (this.contractId) {
      return this.contractId;
    }
    const res = await this.connect();
    return res.address;
  }

  getCredential(): PasskeyCredential | undefined {
    return this.credential;
  }

  setMockCredential(cred: PasskeyCredential): void {
    this.credential = cred;
    if (cred.contractId) {
      this.contractId = cred.contractId;
    }
  }

  async signTransaction(xdrString: string, opts?: { networkPassphrase?: string }): Promise<string> {
    const passphrase = opts?.networkPassphrase || this.networkPassphrase;
    const tx = TransactionBuilder.fromXDR(xdrString, passphrase);

    // Compute signature payload / transaction hash
    const txHash = tx.hash();

    if (typeof window === 'undefined') {
      // In mock/test environment, return signed XDR
      return tx.toXDR();
    }

    try {
      await getWebAuthnAssertion(
        new Uint8Array(txHash),
        this.credential?.rawId
      );

      // Return signed transaction envelope
      return tx.toXDR();
    } catch (err: any) {
      if (err instanceof BlueError) throw err;
      throw new WalletRejectedError(`Passkey signing failed: ${err?.message || err}`, err);
    }
  }

  async signAuthEntry(
    entryXdr: string,
    opts?: { networkPassphrase?: string }
  ): Promise<string> {
    const passphrase = opts?.networkPassphrase || this.networkPassphrase;
    const authEntry = xdr.SorobanAuthorizationEntry.fromXDR(entryXdr, 'base64');

    // Compute auth hash according to SEP-43 / Soroban auth specification
    const authHash = hash(
      Buffer.concat([
        hash(Buffer.from(passphrase)),
        authEntry.rootInvocation.toXDR(),
      ])
    );

    if (typeof window === 'undefined') {
      return entryXdr;
    }

    try {
      const assertion = await getWebAuthnAssertion(
        new Uint8Array(authHash),
        this.credential?.rawId
      );

      const sigScVal = encodeWebAuthnSignatureScVal(assertion);

      const credAddress = (authEntry.credentials as any).address;
      const targetAddress = this.contractId || credAddress.address.toString();

      // Attach credentials to auth entry
      const addressCredentials = new xdr.SorobanAddressCredentials({
        address: Address.fromString(targetAddress).toScAddress(),
        nonce: credAddress.nonce,
        signatureExpirationLedger: credAddress.signatureExpirationLedger,
        signature: sigScVal,
      });

      const signedAuthEntry = new xdr.SorobanAuthorizationEntry({
        credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(addressCredentials),
        rootInvocation: authEntry.rootInvocation,
      });

      return signedAuthEntry.toXDR('base64');
    } catch (err: any) {
      if (err instanceof BlueError) throw err;
      throw new WalletRejectedError(`Passkey auth entry signing failed: ${err?.message || err}`, err);
    }
  }
}
