import {
  TransactionBuilder,
  Transaction,
  Operation,
  Networks,
  xdr,
  Address,
  rpc,
  encodeMuxedAccountToAddress,
} from '@stellar/stellar-sdk';
import { BaseBlueConnector, WalletRejectedError, BlueError } from '@blue-stellar/core';
import type {
  AssertionProvider,
  PasskeyCredential,
  PasskeyConnectorConfig,
  SmartAccountDeployRequest,
} from './types.js';
import { createWebAuthnCredential, getWebAuthnAssertion, bytesToHex } from './webauthn.js';
import {
  encodeWebAuthnSignatureScVal,
  deriveSmartAccountAddress,
  buildDeploySmartAccountOperation,
  passkeySalt,
  sorobanAuthPayload,
} from './account.js';

const STORAGE_KEY_PASSKEY = 'blue_passkey_credential';
const TESTNET_RPC_URL = 'https://soroban-testnet.stellar.org';
const DEFAULT_AUTH_VALIDITY_LEDGERS = 100;

export class PasskeyConnector extends BaseBlueConnector {
  readonly id: string;
  readonly name: string;
  readonly type = 'passkey' as const;

  private contractId?: string;
  private credential?: PasskeyCredential;
  private readonly config: PasskeyConnectorConfig;
  private readonly networkPassphrase: string;
  private readonly getAssertion: AssertionProvider;

  constructor(config: PasskeyConnectorConfig = {}) {
    super();
    this.config = config;
    this.id = config.id ?? 'passkey';
    this.name = config.name ?? 'Passkey Smart Account';
    this.contractId = config.contractId;
    this.networkPassphrase = config.networkPassphrase ?? Networks.TESTNET;
    this.getAssertion = config.getAssertion ?? getWebAuthnAssertion;

    this.loadCachedCredential();
  }

  private loadCachedCredential(): void {
    if (typeof window === 'undefined') return;
    try {
      const cached = localStorage.getItem(STORAGE_KEY_PASSKEY);
      if (!cached) return;
      const parsed = JSON.parse(cached);
      this.credential = {
        id: parsed.id,
        rawId: new Uint8Array(parsed.rawId),
        publicKeyHex: parsed.publicKeyHex,
        publicKeyBytes: new Uint8Array(parsed.publicKeyBytes),
        contractId: parsed.contractId,
        rpId: parsed.rpId,
      };
      if (parsed.contractId && !this.contractId) {
        this.contractId = parsed.contractId;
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
    if (!this.contractId) {
      await this.createPasskeyAccount('Blue User');
    }
    return { address: this.contractId!, networkPassphrase: this.networkPassphrase };
  }

  /**
   * Registers a new passkey and deploys a smart account owned by it.
   * Requires `wasmHash`, `deployerAddress` and `deploy` in the connector config.
   */
  async createPasskeyAccount(
    userName: string
  ): Promise<{ address: string; credential: PasskeyCredential }> {
    const { wasmHash, deployerAddress, deploy } = this.config;
    if (!wasmHash || !deployerAddress || !deploy) {
      throw new BlueError(
        'PasskeyConnector needs `wasmHash`, `deployerAddress` and `deploy` to create a smart account. ' +
          'Pass `contractId` to use an existing account instead.',
        'PASSKEY_NOT_CONFIGURED'
      );
    }
    if (typeof window === 'undefined') {
      throw new BlueError('Passkeys can only be created in a browser.', 'PASSKEY_UNSUPPORTED');
    }

    let cred: PasskeyCredential;
    try {
      cred = await createWebAuthnCredential({
        userName,
        rpName: this.config.rpName ?? 'Blue Stellar',
        rpId: this.config.rpId,
      });
    } catch (err: any) {
      throw new WalletRejectedError(`Passkey registration failed: ${err?.message || err}`, err);
    }

    const salt = passkeySalt(cred.rawId);
    const contractId = deriveSmartAccountAddress({
      deployerAddress,
      salt,
      networkPassphrase: this.networkPassphrase,
    });
    const operation = buildDeploySmartAccountOperation({
      deployerAddress,
      wasmHash,
      salt,
      publicKeyBytes: cred.publicKeyBytes,
    });

    const request: SmartAccountDeployRequest = {
      contractId,
      operationXdr: operation.toXDR('base64'),
      deployerAddress,
      publicKeyHex: cred.publicKeyHex,
      saltHex: bytesToHex(salt),
      networkPassphrase: this.networkPassphrase,
    };

    try {
      await deploy(request);
    } catch (err: any) {
      throw new BlueError(`Smart account deployment failed: ${err?.message || err}`, 'PASSKEY_DEPLOY_FAILED', err);
    }

    cred.contractId = contractId;
    this.credential = cred;
    this.contractId = contractId;
    this.saveCachedCredential(cred);
    this.emitAccountChange(contractId);

    return { address: contractId, credential: cred };
  }

  async disconnect(): Promise<void> {
    // Forget the session but keep the stored credential: deleting it would
    // orphan the user's smart account on this device.
    this.contractId = this.config.contractId;
  }

  /** Removes the stored passkey credential from this device. */
  forgetCredential(): void {
    this.credential = undefined;
    this.contractId = this.config.contractId;
    if (typeof window === 'undefined') return;
    try {
      localStorage.removeItem(STORAGE_KEY_PASSKEY);
    } catch {
      // Ignore
    }
  }

  async isConnected(): Promise<boolean> {
    return !!this.contractId;
  }

  async getPublicKey(): Promise<string> {
    if (this.contractId) return this.contractId;
    return (await this.connect()).address;
  }

  getCredential(): PasskeyCredential | undefined {
    return this.credential;
  }

  /** Sets the credential directly (tests, or restoring from your own storage). */
  setCredential(cred: PasskeyCredential): void {
    this.credential = cred;
    if (cred.contractId) this.contractId = cred.contractId;
  }

  /** @deprecated Use setCredential. */
  setMockCredential(cred: PasskeyCredential): void {
    this.setCredential(cred);
  }

  /**
   * Signs every Soroban authorization entry in the transaction that belongs to
   * this smart account, and returns the transaction with those entries filled in.
   *
   * A contract account cannot sign the transaction envelope itself: the
   * transaction source (a G... account, usually your relayer) must still sign
   * it. The transaction must already be simulated so its auth entries exist.
   */
  async signTransaction(xdrString: string, opts?: { networkPassphrase?: string }): Promise<string> {
    const passphrase = opts?.networkPassphrase || this.networkPassphrase;
    const contractId = this.requireContractId();
    const parsed = TransactionBuilder.fromXDR(xdrString, passphrase);
    if (!(parsed instanceof Transaction)) {
      throw new BlueError('Passkey accounts cannot sign fee-bump envelopes.', 'PASSKEY_UNSUPPORTED');
    }

    let expiration: number | undefined;
    let signedCount = 0;
    const rawOps = (parsed.toEnvelope() as xdr.TransactionEnvelopeTx).v1.tx.operations;
    const newOps: xdr.Operation[] = [];

    for (const op of rawOps) {
      if (op.body.type !== 'invokeHostFunction') {
        newOps.push(op);
        continue;
      }
      const { hostFunction, auth } = op.body.invokeHostFunctionOp;
      const newAuth: xdr.SorobanAuthorizationEntry[] = [];
      for (const entry of auth) {
        if (this.isOwnAddressEntry(entry, contractId)) {
          expiration ??= await this.authExpirationLedger();
          newAuth.push(await this.signEntry(entry, passphrase, expiration));
          signedCount++;
        } else {
          newAuth.push(entry);
        }
      }
      newOps.push(
        Operation.invokeHostFunction({
          func: hostFunction,
          auth: newAuth,
          source: op.sourceAccount ? encodeMuxedAccountToAddress(op.sourceAccount) : undefined,
        })
      );
    }

    if (signedCount === 0) {
      throw new BlueError(
        `Transaction has no authorization entries for ${contractId}. Simulate it first; ` +
          'a smart account authorizes Soroban calls and cannot sign the envelope itself.',
        'PASSKEY_NOTHING_TO_SIGN'
      );
    }

    const builder = TransactionBuilder.cloneFrom(parsed, {
      fee: (BigInt(parsed.fee) / BigInt(Math.max(parsed.operations.length, 1))).toString(),
    });
    builder.clearOperations();
    for (const op of newOps) builder.addOperation(op);
    return builder.build().toXDR();
  }

  /**
   * Signs one Soroban authorization entry for this smart account.
   * If the entry has no expiration ledger yet, one is set from the latest ledger.
   */
  async signAuthEntry(entryXdr: string, opts?: { networkPassphrase?: string }): Promise<string> {
    const passphrase = opts?.networkPassphrase || this.networkPassphrase;
    const contractId = this.requireContractId();
    const entry = xdr.SorobanAuthorizationEntry.fromXDR(entryXdr, 'base64');
    if (!this.isOwnAddressEntry(entry, contractId)) {
      throw new BlueError(`Authorization entry is not for ${contractId}.`, 'PASSKEY_WRONG_ENTRY');
    }
    const existing = entry.credentials.address.signatureExpirationLedger;
    const expiration = existing > 0 ? existing : await this.authExpirationLedger();
    return (await this.signEntry(entry, passphrase, expiration)).toXDR('base64');
  }

  private requireContractId(): string {
    if (!this.contractId) {
      throw new BlueError('Passkey account is not connected.', 'PASSKEY_NOT_CONNECTED');
    }
    return this.contractId;
  }

  private isOwnAddressEntry(
    entry: xdr.SorobanAuthorizationEntry,
    contractId: string
  ): entry is xdr.SorobanAuthorizationEntry & { credentials: xdr.SorobanCredentialsAddress } {
    const creds = entry.credentials;
    if (creds.type !== 'sorobanCredentialsAddress') return false;
    return Address.fromScAddress(creds.address.address).toString() === contractId;
  }

  private async signEntry(
    entry: xdr.SorobanAuthorizationEntry,
    networkPassphrase: string,
    signatureExpirationLedger: number
  ): Promise<xdr.SorobanAuthorizationEntry> {
    const addrCreds = (entry.credentials as xdr.SorobanCredentialsAddress).address;
    const payload = sorobanAuthPayload({
      networkPassphrase,
      nonce: addrCreds.nonce,
      signatureExpirationLedger,
      invocation: entry.rootInvocation,
    });

    let assertion;
    try {
      assertion = await this.getAssertion(new Uint8Array(payload), this.credential?.rawId);
    } catch (err: any) {
      if (err instanceof BlueError) throw err;
      throw new WalletRejectedError(`Passkey signing failed: ${err?.message || err}`, err);
    }

    return new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
        new xdr.SorobanAddressCredentials({
          address: addrCreds.address,
          nonce: addrCreds.nonce,
          signatureExpirationLedger,
          signature: encodeWebAuthnSignatureScVal(assertion),
        })
      ),
      rootInvocation: entry.rootInvocation,
    });
  }

  private async authExpirationLedger(): Promise<number> {
    const rpcUrl =
      this.config.rpcUrl ?? (this.networkPassphrase === Networks.TESTNET ? TESTNET_RPC_URL : undefined);
    if (!rpcUrl) {
      throw new BlueError('PasskeyConnector needs `rpcUrl` to sign on this network.', 'PASSKEY_NOT_CONFIGURED');
    }
    const latest = await new rpc.Server(rpcUrl).getLatestLedger();
    return latest.sequence + (this.config.authValidityLedgers ?? DEFAULT_AUTH_VALIDITY_LEDGERS);
  }
}
