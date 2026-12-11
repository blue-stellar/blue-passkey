import type { PasskeyCredential, WebAuthnAssertionData } from './types.js';

/** Order of the secp256r1 (P-256) group. */
const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const P256_HALF_N = P256_N >> 1n;

function bytesToBigInt(bytes: Uint8Array): bigint {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  return n;
}

function bigIntTo32Bytes(n: bigint): Uint8Array {
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

/**
 * Returns the low-S form of a 64-byte raw (r, s) signature.
 * Soroban's secp256r1_verify rejects high-S signatures, and authenticators
 * produce either form, so roughly half of unnormalized signatures would fail.
 */
export function normalizeLowS(raw: Uint8Array): Uint8Array {
  if (raw.length !== 64) {
    throw new Error('Expected a 64-byte raw (r, s) signature.');
  }
  const s = bytesToBigInt(raw.slice(32));
  if (s <= P256_HALF_N) return raw;
  const out = new Uint8Array(64);
  out.set(raw.slice(0, 32), 0);
  out.set(bigIntTo32Bytes(P256_N - s), 32);
  return out;
}

/**
 * Converts an ASN.1 DER-encoded ECDSA secp256r1 signature to a 64-byte raw (r, s) array.
 */
export function derToRawSignature(der: Uint8Array): Uint8Array {
  // If already 64 bytes, return as-is (P1363 IEEE format)
  if (der.length === 64) {
    return der;
  }

  // ASN.1 DER sequence starts with 0x30
  if (der[0] !== 0x30) {
    throw new Error('Invalid DER signature: missing sequence tag 0x30');
  }

  let offset = 2;
  if (der[1]! & 0x80) {
    offset = 2 + (der[1]! & 0x7f);
  }

  // Parse r
  if (der[offset] !== 0x02) {
    throw new Error('Invalid DER signature: missing integer tag 0x02 for r');
  }
  const rLen = der[offset + 1]!;
  let rBytes = der.slice(offset + 2, offset + 2 + rLen);
  offset += 2 + rLen;

  // Parse s
  if (der[offset] !== 0x02) {
    throw new Error('Invalid DER signature: missing integer tag 0x02 for s');
  }
  const sLen = der[offset + 1]!;
  let sBytes = der.slice(offset + 2, offset + 2 + sLen);

  // Strip leading 0x00 padding if present (due to signed representation)
  if (rBytes.length === 33 && rBytes[0] === 0x00) {
    rBytes = rBytes.slice(1);
  }
  if (sBytes.length === 33 && sBytes[0] === 0x00) {
    sBytes = sBytes.slice(1);
  }

  const raw = new Uint8Array(64);
  // Pad r to 32 bytes
  raw.set(rBytes, 32 - rBytes.length);
  // Pad s to 32 bytes
  raw.set(sBytes, 64 - sBytes.length);

  return raw;
}

/**
 * Lightweight parser extracting the 65-byte uncompressed secp256r1 public key (0x04 + X + Y)
 * from a WebAuthn authenticatorData payload.
 */
export function extractPublicKeyFromAuthData(authData: Uint8Array): Uint8Array {
  const flags = authData[32]!;
  const hasAttestedCredential = (flags & 0x40) !== 0;

  if (!hasAttestedCredential) {
    throw new Error('AuthData does not contain attested credential data.');
  }

  const credIdLen = (authData[53]! << 8) | authData[54]!;
  const coseKeyStart = 55 + credIdLen;
  const coseBytes = authData.slice(coseKeyStart);

  return parseCosePublicKey(coseBytes);
}

/**
 * Extracts 65-byte uncompressed public key (0x04 || X || Y) from COSE CBOR bytes.
 */
export function parseCosePublicKey(coseBytes: Uint8Array): Uint8Array {
  let x: Uint8Array | undefined;
  let y: Uint8Array | undefined;

  for (let i = 0; i < coseBytes.length - 33; i++) {
    // Search for 0x21, 0x58, 0x20 (-2: 32 bytes)
    if (coseBytes[i] === 0x21 && coseBytes[i + 1] === 0x58 && coseBytes[i + 2] === 0x20) {
      x = coseBytes.slice(i + 3, i + 35);
    }
    // Search for 0x22, 0x58, 0x20 (-3: 32 bytes)
    if (coseBytes[i] === 0x22 && coseBytes[i + 1] === 0x58 && coseBytes[i + 2] === 0x20) {
      y = coseBytes.slice(i + 3, i + 35);
    }
  }

  if (!x || !y || x.length !== 32 || y.length !== 32) {
    throw new Error('Failed to parse secp256r1 public key coordinates from COSE structure.');
  }

  const uncompressed = new Uint8Array(65);
  uncompressed[0] = 0x04;
  uncompressed.set(x, 1);
  uncompressed.set(y, 33);
  return uncompressed;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < clean.length; i += 2) {
    bytes[i / 2] = parseInt(clean.substring(i, i + 2), 16);
  }
  return bytes;
}

/**
 * Invokes browser WebAuthn registration (navigator.credentials.create).
 */
export async function createWebAuthnCredential(options: {
  userName: string;
  userDisplayName?: string;
  rpName?: string;
  rpId?: string;
  challenge?: Uint8Array;
}): Promise<PasskeyCredential> {
  if (typeof window === 'undefined' || !navigator.credentials) {
    throw new Error('WebAuthn is not supported in a non-browser environment.');
  }

  const challenge = options.challenge || crypto.getRandomValues(new Uint8Array(32));
  const userId = crypto.getRandomValues(new Uint8Array(16));

  const credential = (await navigator.credentials.create({
    publicKey: {
      challenge: challenge as unknown as BufferSource,
      rp: {
        name: options.rpName || 'Blue Stellar dApp',
        id: options.rpId || window.location.hostname,
      },
      user: {
        id: userId as unknown as BufferSource,
        name: options.userName,
        displayName: options.userDisplayName || options.userName,
      },
      pubKeyCredParams: [
        { alg: -7, type: 'public-key' }, // ES256 (secp256r1)
      ],
      authenticatorSelection: {
        authenticatorAttachment: 'platform',
        userVerification: 'required',
        residentKey: 'preferred',
      },
      timeout: 60000,
    },
  })) as PublicKeyCredential;

  if (!credential) {
    throw new Error('Failed to create WebAuthn credential: user canceled or rejected.');
  }

  const response = credential.response as AuthenticatorAttestationResponse;
  const authData = new Uint8Array(response.getAuthenticatorData());
  const publicKeyBytes = extractPublicKeyFromAuthData(authData);
  const rawId = new Uint8Array(credential.rawId);

  return {
    id: credential.id,
    rawId,
    publicKeyBytes,
    publicKeyHex: bytesToHex(publicKeyBytes),
    rpId: options.rpId || window.location.hostname,
  };
}

/**
 * Invokes browser WebAuthn assertion (navigator.credentials.get).
 */
export async function getWebAuthnAssertion(
  challenge: Uint8Array,
  credentialId?: Uint8Array
): Promise<WebAuthnAssertionData> {
  if (typeof window === 'undefined' || !navigator.credentials) {
    throw new Error('WebAuthn is not supported in a non-browser environment.');
  }

  const getOptions: CredentialRequestOptions = {
    publicKey: {
      challenge: challenge as unknown as BufferSource,
      userVerification: 'required',
      allowCredentials: credentialId
        ? [{ type: 'public-key', id: credentialId as unknown as BufferSource }]
        : undefined,
      timeout: 60000,
    },
  };

  const assertion = (await navigator.credentials.get(getOptions)) as PublicKeyCredential;

  if (!assertion) {
    throw new Error('WebAuthn assertion failed or canceled.');
  }

  const response = assertion.response as AuthenticatorAssertionResponse;
  const authenticatorData = new Uint8Array(response.authenticatorData);
  const clientDataJSON = new Uint8Array(response.clientDataJSON);
  const rawSig = new Uint8Array(response.signature);
  const normalizedSig = normalizeLowS(derToRawSignature(rawSig));

  return {
    authenticatorData,
    clientDataJSON,
    signature: normalizedSig,
  };
}
