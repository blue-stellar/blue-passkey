import { describe, it, expect } from 'vitest';
import {
  derToRawSignature,
  parseCosePublicKey,
  bytesToHex,
  hexToBytes,
  normalizeLowS,
} from '../src/webauthn.js';

describe('WebAuthn Normalizers & Parsers', () => {
  it('converts DER signature with padding to 64-byte raw format', () => {
    // Construct synthetic ASN.1 DER signature:
    // 0x30, len, 0x02, rLen (33 with 0x00), 0x00, r..., 0x02, sLen (32), s...
    const r = new Uint8Array(32).fill(0x11);
    const s = new Uint8Array(32).fill(0x22);

    const der = new Uint8Array([
      0x30,
      71, // total length
      0x02,
      33,
      0x00,
      ...r,
      0x02,
      32,
      ...s,
    ]);

    const raw = derToRawSignature(der);
    expect(raw.length).toBe(64);
    expect(raw.slice(0, 32)).toEqual(r);
    expect(raw.slice(32, 64)).toEqual(s);
  });

  it('passes through already normalized 64-byte signature', () => {
    const raw64 = new Uint8Array(64).fill(0xaa);
    const result = derToRawSignature(raw64);
    expect(result).toBe(raw64);
    expect(result.length).toBe(64);
  });

  it('throws error for invalid DER signature structure', () => {
    const invalid = new Uint8Array([0x00, 0x01, 0x02]);
    expect(() => derToRawSignature(invalid)).toThrow(/missing sequence tag/i);
  });

  it('parses COSE ES256 key coordinates into uncompressed 65-byte public key', () => {
    const x = new Uint8Array(32).fill(0xaa);
    const y = new Uint8Array(32).fill(0xbb);

    // COSE header with -2 (0x21, 0x58, 0x20) and -3 (0x22, 0x58, 0x20)
    const cose = new Uint8Array([
      0xa5, // map of 5
      0x01, 0x02, // 1: 2 (EC2)
      0x03, 0x26, // 3: -7 (ES256)
      0x20, 0x01, // -1: 1 (P-256)
      0x21, 0x58, 0x20, ...x, // -2: x
      0x22, 0x58, 0x20, ...y, // -3: y
    ]);

    const uncompressed = parseCosePublicKey(cose);
    expect(uncompressed.length).toBe(65);
    expect(uncompressed[0]).toBe(0x04);
    expect(uncompressed.slice(1, 33)).toEqual(x);
    expect(uncompressed.slice(33, 65)).toEqual(y);
  });

  it('converts bytes to hex and back accurately', () => {
    const bytes = new Uint8Array([0x04, 0xde, 0xad, 0xbe, 0xef]);
    const hex = bytesToHex(bytes);
    expect(hex).toBe('04deadbeef');
    expect(hexToBytes(hex)).toEqual(bytes);
  });
});

describe('normalizeLowS', () => {
  const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
  const toBytes = (n: bigint) => hexToBytes(n.toString(16).padStart(64, '0'));

  it('leaves low-S signatures unchanged', () => {
    const raw = new Uint8Array(64);
    raw.set(new Uint8Array(32).fill(0x11), 0);
    raw.set(toBytes(5n), 32);
    expect(normalizeLowS(raw)).toEqual(raw);
  });

  it('converts high-S signatures to N - s', () => {
    const r = new Uint8Array(32).fill(0x11);
    const raw = new Uint8Array(64);
    raw.set(r, 0);
    raw.set(toBytes(N - 5n), 32);
    const out = normalizeLowS(raw);
    expect(out.slice(0, 32)).toEqual(r);
    expect(out.slice(32)).toEqual(toBytes(5n));
  });
});
