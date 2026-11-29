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
  signature: Uint8Array; // 64-byte raw (r, s)
}

export interface PasskeyConnectorConfig {
  id?: string;
  name?: string;
  contractId?: string;
  rpcUrl?: string;
  networkPassphrase?: string;
  rpName?: string;
  rpId?: string;
}
