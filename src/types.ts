export interface PasskeyCredential {
  id: string;
  rawId: Uint8Array;
  publicKeyHex: string;
  publicKeyBytes: Uint8Array;
  contractId?: string;
  rpId?: string;
}

export interface WebAuthnAssertionData {
  authenticatorData: Uint8Array;
  clientDataJSON: Uint8Array;
  signature: Uint8Array; // 64-byte raw (r, s), low-S
}

/**
 * Everything needed to deploy a passkey smart account. Hand `operationXdr`
 * to a backend that owns `deployerAddress`; it builds, simulates, signs and
 * submits a transaction containing that operation.
 */
export interface SmartAccountDeployRequest {
  /** The address the account will have once deployed (C...). */
  contractId: string;
  /** Base64 XDR of the createCustomContract operation. */
  operationXdr: string;
  deployerAddress: string;
  publicKeyHex: string;
  saltHex: string;
  networkPassphrase: string;
}

export type AssertionProvider = (
  challenge: Uint8Array,
  credentialId?: Uint8Array
) => Promise<WebAuthnAssertionData>;

export interface PasskeyConnectorConfig {
  id?: string;
  name?: string;
  /** Use an already-deployed smart account instead of creating one. */
  contractId?: string;
  /** Soroban RPC URL, used to read the latest ledger when signing. Defaults to the public testnet RPC on testnet. */
  rpcUrl?: string;
  networkPassphrase?: string;
  rpName?: string;
  rpId?: string;
  /** Hex hash of the uploaded smart-account WASM (see scripts/deploy-contract.sh). */
  wasmHash?: string;
  /** G... account that submits the deployment. Part of the contract address derivation. */
  deployerAddress?: string;
  /** Submits the deployment, normally by calling your backend. Required to create accounts. */
  deploy?: (request: SmartAccountDeployRequest) => Promise<void>;
  /** How many ledgers a passkey authorization stays valid. Default 100 (~8 minutes). */
  authValidityLedgers?: number;
  /** Override how assertions are produced (tests, custom WebAuthn flows). */
  getAssertion?: AssertionProvider;
}
