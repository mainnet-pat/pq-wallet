/**
 * CHIP-2026-06: Generic Signature Scheme Registry & Hybrid Compound Key/Signature Codec.
 *
 * Initial Upgrade 13 consensus policy:
 *   - Compound public key: `secp256k1 (33B or 65B, bare) || 0x08 || SLH-DSA-SHA2-128s (32B, bare)`
 *     (66 bytes with compressed secp256k1 pubkey).
 *   - Compound transaction signature:
 *     `frame(secpSig) || slhdsaSig (7,856B, bare) || sighashByte`
 *     - With 64B BCH Schnorr: 1 + 64 + 7856 + 1 = 7,922 bytes.
 *     - With 71B DER ECDSA:   1 + 71 + 7856 + 1 = 7,929 bytes.
 *   - Weighted sigcheck cost: `1 (secp256k1) + 32 (SLH-DSA-SHA2-128s) = 33`.
 *   - AND-composition semantics: both legs MUST verify against the exact same
 *     raw 32-byte digest in internal byte order.
 */

import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";
import {
  concatBytes,
  frameComponent,
  framedSize,
  readFramedComponent,
  varIntLength,
} from "./bytes";
import {
  secp256k1IsValidPubkey,
  signBchEcdsaDer,
  signBchSchnorr,
  verifySecp256k1Body,
} from "./secp256k1-bch";
import {
  SLHDSA_PREFIXED_PUBKEY_SIZE,
  SLHDSA_PUBKEY_SIZE,
  SLHDSA_SIG_SIZE,
  SLHDSA_SIGCHECK_COST,
  SLHDSA_TYPE_BYTE,
  type SlhDsaProgressCallback,
  deriveSeed48,
  slhdsaKeygenSeeded,
  slhdsaSign,
  slhdsaVerify,
} from "./slhdsa128s";

export const MAX_SCRIPT_ELEMENT_SIZE = 10000;
export const SECP256K1_COMPRESSED_PUBKEY_SIZE = 33;
export const SECP256K1_SIGCHECK_COST = 1;
export const HYBRID_PUBKEY_COMPRESSED_SIZE =
  SECP256K1_COMPRESSED_PUBKEY_SIZE + SLHDSA_PREFIXED_PUBKEY_SIZE; // 66 B
export const HYBRID_SIGCHECK_COST = SECP256K1_SIGCHECK_COST + SLHDSA_SIGCHECK_COST; // 33

export const SIGHASH_ALL = 0x01;
export const SIGHASH_FORKID = 0x40;
export const SIGHASH_ALL_FORKID = SIGHASH_ALL | SIGHASH_FORKID; // 0x41

export type Secp256k1SigMode = "schnorr" | "ecdsa";
export type SlhDsaBackend = "fast" | "noble";

export interface ParsedCompoundPubKey {
  secpPubKey: Uint8Array; // 33 or 65 bytes
  slhdsaPrefixedPubKey: Uint8Array; // 33 bytes (0x08 || native)
  slhdsaNativePubKey: Uint8Array; // 32 bytes
  raw: Uint8Array; // 66 or 98 bytes
}

export interface ParsedCompoundSig {
  secpSig: Uint8Array; // 64B Schnorr or strict DER ECDSA
  slhdsaSig: Uint8Array; // 7856B
  hashType?: number;
}

export interface HybridVerifyResult {
  valid: boolean;
  secpValid: boolean;
  slhdsaValid: boolean;
  nobleCrossVerified?: boolean;
  secpAlgorithm: "schnorr" | "ecdsa";
  error?: string;
}

/**
 * Prepend the CHIP-2026-06 `0x08` registry type byte to a 32-byte native SLH-DSA pubkey.
 */
export function prefixSlhDsaPubKey(nativePubKey32: Uint8Array): Uint8Array {
  if (nativePubKey32.length !== SLHDSA_PUBKEY_SIZE) {
    throw new Error(`Expected ${SLHDSA_PUBKEY_SIZE}-byte native SLH-DSA pubkey, got ${nativePubKey32.length}`);
  }
  const out = new Uint8Array(SLHDSA_PREFIXED_PUBKEY_SIZE);
  out[0] = SLHDSA_TYPE_BYTE;
  out.set(nativePubKey32, 1);
  return out;
}

/**
 * Construct a canonical 66-byte CHIP-2026-06 compound public-key element:
 * `secp256k1 (33B compressed) || 0x08 || SLH-DSA-SHA2-128s (32B native)`.
 */
export function makeCompoundPubKey(
  secpPubKey: Uint8Array,
  slhdsaNativeOrPrefixed: Uint8Array
): Uint8Array {
  if (!secp256k1IsValidPubkey(secpPubKey)) {
    throw new Error("Invalid secp256k1 public key");
  }
  let slhdsaPrefixed: Uint8Array;
  if (slhdsaNativeOrPrefixed.length === SLHDSA_PUBKEY_SIZE) {
    slhdsaPrefixed = prefixSlhDsaPubKey(slhdsaNativeOrPrefixed);
  } else if (
    slhdsaNativeOrPrefixed.length === SLHDSA_PREFIXED_PUBKEY_SIZE &&
    slhdsaNativeOrPrefixed[0] === SLHDSA_TYPE_BYTE
  ) {
    slhdsaPrefixed = slhdsaNativeOrPrefixed;
  } else {
    throw new Error("Invalid SLH-DSA-SHA2-128s public key");
  }
  return concatBytes(secpPubKey, slhdsaPrefixed);
}

/**
 * Parse a CHIP-2026-06 canonical `secp256k1 + SLH-DSA-SHA2-128s` compound public key.
 * Returns null if the element is atomic or malformed.
 */
export function parseCompoundPubKey(element: Uint8Array): ParsedCompoundPubKey | null {
  if (element.length === 0) return null;
  const first = element[0];
  let secpLen: number;
  if (first === 0x02 || first === 0x03) {
    secpLen = 33;
  } else if (first === 0x04) {
    secpLen = 65;
  } else {
    return null;
  }
  if (element.length !== secpLen + SLHDSA_PREFIXED_PUBKEY_SIZE) {
    return null;
  }
  const secpPubKey = element.slice(0, secpLen);
  if (!secp256k1IsValidPubkey(secpPubKey)) return null;

  const slhdsaPrefixedPubKey = element.slice(secpLen);
  if (slhdsaPrefixedPubKey[0] !== SLHDSA_TYPE_BYTE) return null;
  const slhdsaNativePubKey = slhdsaPrefixedPubKey.slice(1);

  return {
    secpPubKey,
    slhdsaPrefixedPubKey,
    slhdsaNativePubKey,
    raw: element.slice(),
  };
}

/**
 * Build a compound signature body: `frame(secpSig) || slhdsaSig` (no trailing sighash byte).
 */
export function makeCompoundSigBody(secpSig: Uint8Array, slhdsaSig: Uint8Array): Uint8Array {
  if (secpSig.length === 0) throw new Error("Empty secp256k1 signature leg is forbidden");
  if (slhdsaSig.length !== SLHDSA_SIG_SIZE) {
    throw new Error(`Expected ${SLHDSA_SIG_SIZE}-byte SLH-DSA signature, got ${slhdsaSig.length}`);
  }
  return concatBytes(frameComponent(secpSig), slhdsaSig);
}

/**
 * Build a full compound transaction signature element:
 * `frame(secpSig) || slhdsaSig || hashType`.
 */
export function makeCompoundTxSig(
  secpSig: Uint8Array,
  slhdsaSig: Uint8Array,
  hashType: number = SIGHASH_ALL_FORKID
): Uint8Array {
  return concatBytes(makeCompoundSigBody(secpSig, slhdsaSig), Uint8Array.of(hashType & 0xff));
}

/**
 * Split a compound signature body (outer sighash byte already stripped) into `(secpSig, slhdsaSig)`.
 */
export function splitCompoundSigBody(sigBody: Uint8Array): ParsedCompoundSig {
  if (sigBody.length === 0) {
    throw new Error("SIG_COMPOUND: empty compound signature body");
  }
  const { data: secpSig, nextOffset } = readFramedComponent(sigBody, 0);
  if (secpSig.length === 0) {
    throw new Error("SIG_COMPOUND: empty secp256k1 leg");
  }
  if (sigBody.length - nextOffset !== SLHDSA_SIG_SIZE) {
    throw new Error(
      `SIG_COMPOUND: expected ${SLHDSA_SIG_SIZE} bytes for SLH-DSA leg, got ${sigBody.length - nextOffset}`
    );
  }
  const slhdsaSig = sigBody.slice(nextOffset);
  return { secpSig, slhdsaSig };
}

/**
 * Generate an SLH-DSA-SHA2-128s keypair using either our optimized pure-TS engine
 * or audited `@noble/post-quantum/slh-dsa.js` (identical FIPS 205 output).
 */
export function keygenSlhDsa(
  seed: Uint8Array,
  backend: SlhDsaBackend = "fast"
): { secretKey: Uint8Array; publicKey: Uint8Array } {
  const seed48 = deriveSeed48(seed);
  if (backend === "noble") {
    return slh_dsa_sha2_128s.keygen(seed48);
  }
  return slhdsaKeygenSeeded(seed48);
}

/**
 * Sign a raw 32-byte BCH sighash digest with BOTH hybrid legs (`secp256k1` + `SLH-DSA-SHA2-128s`).
 */
export function signHybridDigest(params: {
  secpPrivKey: Uint8Array;
  slhdsaSecKey: Uint8Array;
  digest32: Uint8Array;
  secpMode?: Secp256k1SigMode;
  slhdsaBackend?: SlhDsaBackend;
  deterministicSlhDsa?: boolean;
  onProgress?: SlhDsaProgressCallback;
}): {
  secpSig: Uint8Array;
  slhdsaSig: Uint8Array;
  compoundSigBody: Uint8Array;
  secpMs: number;
  slhdsaMs: number;
} {
  const {
    secpPrivKey,
    slhdsaSecKey,
    digest32,
    secpMode = "schnorr",
    slhdsaBackend = "fast",
    deterministicSlhDsa = false,
    onProgress,
  } = params;

  const t0 = performance.now();
  const secpSig =
    secpMode === "schnorr"
      ? signBchSchnorr(secpPrivKey, digest32)
      : signBchEcdsaDer(secpPrivKey, digest32);
  const t1 = performance.now();

  let slhdsaSig: Uint8Array;
  if (slhdsaBackend === "noble") {
    onProgress?.("Signing via @noble/post-quantum SLH-DSA-SHA2-128s...", 0.1);
    const opts = deterministicSlhDsa ? { extraEntropy: false as const } : {};
    slhdsaSig = slh_dsa_sha2_128s.sign(digest32, slhdsaSecKey, opts);
    onProgress?.("SLH-DSA signature complete (@noble)", 1.0);
  } else {
    slhdsaSig = slhdsaSign(slhdsaSecKey, digest32, {
      deterministic: deterministicSlhDsa,
      onProgress,
    });
  }
  const t2 = performance.now();

  return {
    secpSig,
    slhdsaSig,
    compoundSigBody: makeCompoundSigBody(secpSig, slhdsaSig),
    secpMs: t1 - t0,
    slhdsaMs: t2 - t1,
  };
}

/**
 * Verify a CHIP-2026-06 compound signature body (without trailing sighash byte)
 * against a compound public key and 32-byte digest with AND semantics.
 * Optionally cross-verifies the SLH-DSA leg using audited `@noble/post-quantum`.
 */
export function verifyHybridSignature(
  compoundPubKey: Uint8Array,
  sigBody: Uint8Array,
  digest32: Uint8Array,
  opts: { crossVerifyWithNoble?: boolean } = {}
): HybridVerifyResult {
  const parsedKey = parseCompoundPubKey(compoundPubKey);
  if (!parsedKey) {
    return {
      valid: false,
      secpValid: false,
      slhdsaValid: false,
      secpAlgorithm: "schnorr",
      error: "PUBKEYTYPE: invalid compound public key",
    };
  }

  let split: ParsedCompoundSig;
  try {
    split = splitCompoundSigBody(sigBody);
  } catch (e) {
    return {
      valid: false,
      secpValid: false,
      slhdsaValid: false,
      secpAlgorithm: "schnorr",
      error: e instanceof Error ? e.message : String(e),
    };
  }

  const secpRes = verifySecp256k1Body(parsedKey.secpPubKey, split.secpSig, digest32);
  const slhdsaValid = slhdsaVerify(parsedKey.slhdsaNativePubKey, split.slhdsaSig, digest32);

  let nobleCrossVerified: boolean | undefined;
  if (opts.crossVerifyWithNoble) {
    nobleCrossVerified = slh_dsa_sha2_128s.verify(
      split.slhdsaSig,
      digest32,
      parsedKey.slhdsaNativePubKey
    );
  }

  const valid =
    secpRes.valid &&
    slhdsaValid &&
    (nobleCrossVerified === undefined || nobleCrossVerified);

  return {
    valid,
    secpValid: secpRes.valid,
    slhdsaValid,
    nobleCrossVerified,
    secpAlgorithm: secpRes.algorithm,
    error: valid
      ? undefined
      : !secpRes.valid
        ? "secp256k1 signature verification failed"
        : !slhdsaValid
          ? "SLH-DSA-SHA2-128s signature verification failed"
          : "@noble/post-quantum cross-verification failed",
  };
}

/**
 * Exact serialized P2PKH input size for a CHIP-2026-06 hybrid spend.
 * - Schnorr (64B): sigElem = 7922 B, scriptSig = 3 + 7922 + 1 + 66 = 7992 B -> input = 8035 B
 * - ECDSA (72B max): sigElem = 7930 B, scriptSig = 3 + 7930 + 1 + 66 = 8000 B -> input = 8043 B
 */
export function estimateHybridInputSize(secpMode: Secp256k1SigMode = "schnorr"): number {
  const secpBodyLen = secpMode === "schnorr" ? 64 : 72; // worst-case DER ECDSA is 72 B
  const sigElementLen = framedSize(secpBodyLen) + SLHDSA_SIG_SIZE + 1;
  const scriptSigLen = framedSize(sigElementLen) + framedSize(HYBRID_PUBKEY_COMPRESSED_SIZE);
  return 36 + varIntLength(scriptSigLen) + scriptSigLen + 4;
}

/**
 * Exact estimated serialized transaction size for N hybrid inputs and output script lengths.
 */
export function estimateHybridTxSize(
  inputCount: number,
  outputScriptLengths: number[],
  secpMode: Secp256k1SigMode = "schnorr"
): number {
  const perInput = estimateHybridInputSize(secpMode);
  let outputsBytes = 0;
  for (const scriptLen of outputScriptLengths) {
    outputsBytes += 8 + varIntLength(scriptLen) + scriptLen;
  }
  return (
    4 + // version
    varIntLength(inputCount) +
    inputCount * perInput +
    varIntLength(outputScriptLengths.length) +
    outputsBytes +
    4 // locktime
  );
}
