/**
 * Pure-TypeScript Bitcoin Cash secp256k1 signing & verification:
 *   - BCH Schnorr (2019-05-15 specification, 64-byte signature)
 *   - Strict low-S DER ECDSA (70–72-byte signature)
 *
 * Built on audited `@noble/curves/secp256k1.js` and `@noble/hashes`.
 */

import { secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { hmac } from "@noble/hashes/hmac.js";
import { concatBytes, utf8ToBytes } from "./bytes";

const CURVE_N = secp256k1.Point.Fn.ORDER;
const FIELD_P = secp256k1.Point.Fp.ORDER;
const SCHNORR_ALGO16 = utf8ToBytes("Schnorr+SHA256  "); // 16 bytes

function bytesToBigIntBE(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = 0; i < bytes.length; i++) {
    n = (n << 8n) | BigInt(bytes[i]);
  }
  return n;
}

function bigIntToBytes32BE(n: bigint): Uint8Array {
  const out = new Uint8Array(32);
  let v = n;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function mod(a: bigint, m: bigint): bigint {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

/**
 * Jacobi symbol (a / n) for odd n >= 3 (Handbook of Applied Cryptography, Alg 2.149).
 * For prime n = FIELD_P, jacobi(y, p) === 1 iff y is a non-zero quadratic residue mod p.
 */
function jacobi(aIn: bigint, nIn: bigint): number {
  let a = mod(aIn, nIn);
  let n = nIn;
  let s = 1;
  while (a > 1n) {
    let e = 0n;
    while ((a & 1n) === 0n) {
      a >>= 1n;
      e += 1n;
    }
    const nMod8 = n & 7n;
    if ((e & 1n) === 1n && nMod8 !== 1n && nMod8 !== 7n) {
      s = -s;
    }
    if (a === 1n) return s;
    if ((n & 3n) === 3n && (a & 3n) === 3n) {
      s = -s;
    }
    const nextA = n % a;
    n = a;
    a = nextA;
  }
  if (a === 0n) return 0;
  return s;
}

/**
 * RFC 6979 deterministic nonce generation matching libsecp256k1's BCH Schnorr
 * (`algo16 = "Schnorr+SHA256  "`, optional 32-byte `ndata`).
 */
function rfc6979Nonce(
  privkey: Uint8Array,
  msg32: Uint8Array,
  algo16: Uint8Array,
  ndata?: Uint8Array
): bigint {
  if (privkey.length !== 32) throw new Error("privkey must be 32 bytes");
  if (msg32.length !== 32) throw new Error("msg32 must be 32 bytes");
  if (ndata && ndata.length !== 32) throw new Error("ndata must be 32 bytes");

  let V: Uint8Array = new Uint8Array(32).fill(0x01);
  let K: Uint8Array = new Uint8Array(32).fill(0x00);
  const blob = ndata
    ? concatBytes(privkey, msg32, ndata, algo16)
    : concatBytes(privkey, msg32, algo16);

  K = hmac(sha256, K, concatBytes(V, Uint8Array.of(0x00), blob));
  V = hmac(sha256, K, V);
  K = hmac(sha256, K, concatBytes(V, Uint8Array.of(0x01), blob));
  V = hmac(sha256, K, V);

  while (true) {
    V = hmac(sha256, K, V);
    const k = bytesToBigIntBE(V);
    if (k > 0n && k < CURVE_N) {
      return k;
    }
    K = hmac(sha256, K, concatBytes(V, Uint8Array.of(0x00)));
    V = hmac(sha256, K, V);
  }
}

export function secp256k1GetPublicKey(privkey: Uint8Array, compressed = true): Uint8Array {
  return secp256k1.getPublicKey(privkey, compressed);
}

export function secp256k1IsValidPubkey(pubkey: Uint8Array): boolean {
  if (pubkey.length !== 33 && pubkey.length !== 65) return false;
  const first = pubkey[0];
  if (pubkey.length === 33 && first !== 0x02 && first !== 0x03) return false;
  if (pubkey.length === 65 && first !== 0x04) return false;
  try {
    secp256k1.Point.fromBytes(pubkey);
    return true;
  } catch {
    return false;
  }
}

/**
 * Bitcoin Cash 2019-05-15 Schnorr signature (64 bytes: R.x || s).
 * Note: BCH Schnorr differs from BIP-340 (uses compressed 33B pubkey in challenge hash
 * and quadratic-residue R.y via Jacobi symbol rather than even-Y).
 */
export function signBchSchnorr(
  privkey: Uint8Array,
  msg32: Uint8Array,
  ndata?: Uint8Array
): Uint8Array {
  if (privkey.length !== 32) throw new Error("privkey must be 32 bytes");
  if (msg32.length !== 32) throw new Error("msg32 must be 32 bytes");

  const d = bytesToBigIntBE(privkey);
  if (d <= 0n || d >= CURVE_N) {
    throw new Error("Invalid secp256k1 private key scalar");
  }

  const pubCompressed = secp256k1.getPublicKey(privkey, true);
  let k = rfc6979Nonce(privkey, msg32, SCHNORR_ALGO16, ndata);
  const R = secp256k1.Point.BASE.multiply(k);
  if (jacobi(R.y, FIELD_P) !== 1) {
    k = CURVE_N - k;
  }

  const rBytes = bigIntToBytes32BE(R.x);
  const eHash = sha256(concatBytes(rBytes, pubCompressed, msg32));
  const e = bytesToBigIntBE(eHash) % CURVE_N;
  const s = mod(k + e * d, CURVE_N);

  return concatBytes(rBytes, bigIntToBytes32BE(s));
}

/**
 * Verify a Bitcoin Cash 2019-05-15 64-byte Schnorr signature against a 33- or 65-byte pubkey.
 */
export function verifyBchSchnorr(
  pubkey: Uint8Array,
  sig64: Uint8Array,
  msg32: Uint8Array
): boolean {
  if (sig64.length !== 64 || msg32.length !== 32) return false;
  if (pubkey.length !== 33 && pubkey.length !== 65) return false;

  let P: ReturnType<typeof secp256k1.Point.fromBytes>;
  try {
    P = secp256k1.Point.fromBytes(pubkey);
  } catch {
    return false;
  }
  if (P.equals(secp256k1.Point.ZERO)) return false;

  const rBytes = sig64.subarray(0, 32);
  const sBytes = sig64.subarray(32, 64);
  const r = bytesToBigIntBE(rBytes);
  const s = bytesToBigIntBE(sBytes);
  if (r >= FIELD_P || s >= CURVE_N) return false;

  const pubCompressed = P.toBytes(true);
  const eHash = sha256(concatBytes(rBytes, pubCompressed, msg32));
  const e = bytesToBigIntBE(eHash) % CURVE_N;

  // R = s*G - e*P
  const sG = s === 0n ? secp256k1.Point.ZERO : secp256k1.Point.BASE.multiply(s);
  const eP = e === 0n ? secp256k1.Point.ZERO : P.multiply(e);
  const R = sG.add(eP.negate());

  if (R.equals(secp256k1.Point.ZERO)) return false;
  if (R.x !== r) return false;
  return jacobi(R.y, FIELD_P) === 1;
}

/**
 * Strict low-S DER ECDSA signature over raw 32-byte digest (no sighash byte).
 */
export function signBchEcdsaDer(privkey: Uint8Array, msg32: Uint8Array): Uint8Array {
  if (privkey.length !== 32) throw new Error("privkey must be 32 bytes");
  if (msg32.length !== 32) throw new Error("msg32 must be 32 bytes");
  return secp256k1.sign(msg32, privkey, {
    prehash: false,
    lowS: true,
    format: "der",
  });
}

/**
 * Verify a strict low-S DER ECDSA signature over raw 32-byte digest (no sighash byte).
 */
export function verifyBchEcdsaDer(
  pubkey: Uint8Array,
  derSig: Uint8Array,
  msg32: Uint8Array
): boolean {
  if (msg32.length !== 32 || derSig.length < 8 || derSig.length > 72) return false;
  try {
    return secp256k1.verify(derSig, msg32, pubkey, {
      prehash: false,
      lowS: true,
      format: "der",
    });
  } catch {
    return false;
  }
}

/**
 * Verify a secp256k1 signature body (64 B -> BCH Schnorr, otherwise strict low-S DER ECDSA).
 */
export function verifySecp256k1Body(
  pubkey: Uint8Array,
  sigBody: Uint8Array,
  msg32: Uint8Array
): { valid: boolean; algorithm: "schnorr" | "ecdsa" } {
  if (sigBody.length === 64) {
    return { valid: verifyBchSchnorr(pubkey, sigBody, msg32), algorithm: "schnorr" };
  }
  return { valid: verifyBchEcdsaDer(pubkey, sigBody, msg32), algorithm: "ecdsa" };
}
