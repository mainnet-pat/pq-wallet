/**
 * Hybrid Post-Quantum Wallet Seed & Key Derivation.
 *
 * Supports two modes:
 *   1. `unified` (default, Electron Cash `hybrid-wallets` compatible!):
 *      - Single BIP-39 mnemonic (+ optional passphrase) -> 64-byte root seed.
 *      - `secp256k1` leg: BIP-32 `m/44'/145'/0'/<change>/<index>`.
 *      - `SLH-DSA-SHA2-128s` leg:
 *          master = HMAC-SHA512("BCH-HYBRID-SEED:slhdsa128s:m/44'/145'/0'", rootSeed)
 *          child  = HMAC-SHA512(master, "BCH-SCHEME-DERIVE:slhdsa128s" || uint32LE(change) || uint32LE(index))
 *          keypair = SLH-DSA-SHA2-128s.keygen(deriveSeed48(child))
 *
 *   2. `separate` (independent seeds for secp256k1 and SLH-DSA-SHA2-128s):
 *      - Independent `secp256k1` BIP-39 mnemonic OR 32-byte hex private seed.
 *      - Independent `SLH-DSA-SHA2-128s` BIP-39 mnemonic OR 48-byte (96 hex char) FIPS 205 hex seed.
 */

import { HDKey } from "@scure/bip32";
import {
  generateMnemonic,
  mnemonicToSeedSync,
  validateMnemonic,
} from "@scure/bip39";
import { wordlist as englishWordlist } from "@scure/bip39/wordlists/english.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import {
  bytesToHex,
  concatBytes,
  hexToBytes,
  randomBytes,
  utf8ToBytes,
  writeUint32LE,
} from "../crypto/bytes";
import { secp256k1GetPublicKey } from "../crypto/secp256k1-bch";
import {
  type SlhDsaBackend,
  keygenSlhDsa,
  makeCompoundPubKey,
} from "../crypto/sigschemes";
import { SLHDSA_SEED_SIZE } from "../crypto/slhdsa128s";
import { pubkeyToP2pkhAddress } from "../bch/cashaddr";

export const DEFAULT_DERIVATION_PATH = "m/44'/145'/0'";
const SECP_ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

export type SeedMode = "unified" | "separate";

export interface UnifiedWalletSeed {
  mode: "unified";
  mnemonic: string;
  passphrase?: string;
  derivationPath?: string;
}

export interface SeparateWalletSeeds {
  mode: "separate";
  /** BIP-39 mnemonic OR 32-byte hex seed/private key */
  secpSeed: string;
  /** BIP-39 mnemonic OR 48-byte (96 hex chars) FIPS 205 hex seed */
  slhdsaSeed: string;
  passphrase?: string;
  derivationPath?: string;
}

export type HybridWalletConfig = UnifiedWalletSeed | SeparateWalletSeeds;

export interface DerivedHybridAccount {
  change: 0 | 1;
  index: number;
  derivationPath: string;
  cashAddr: string;
  legacyAddr: string;
  hash160Hex: string;
  electrumScripthash: string;
  lockingScriptHex: string;
  secpPrivKeyHex: string;
  secpPubKeyHex: string;
  slhdsaSecKeyHex: string;
  slhdsaPubKeyHex: string; // 32-byte native
  slhdsaPrefixedPubKeyHex: string; // 33-byte (0x08 || native)
  compoundPubKeyHex: string; // 66-byte (secp33 || 0x08 || slhdsa32)
  keygenMs: number;
}

export function generateBip39Mnemonic(words: 12 | 24 = 12): string {
  return generateMnemonic(englishWordlist, words === 24 ? 256 : 128);
}

export function isValidBip39Mnemonic(text: string): boolean {
  const normalized = text.trim().toLowerCase().replace(/\s+/g, " ");
  return validateMnemonic(normalized, englishWordlist);
}

export function generateRandomHexSeed(bytes: 32 | 48): string {
  return bytesToHex(randomBytes(bytes));
}

function isHexString(s: string, minBytes: number): boolean {
  const clean = s.trim().replace(/^0x/i, "");
  return (
    clean.length >= minBytes * 2 &&
    clean.length % 2 === 0 &&
    /^[0-9a-fA-F]+$/.test(clean)
  );
}

export function validateWalletConfig(config: HybridWalletConfig): {
  valid: boolean;
  error?: string;
} {
  if (config.mode === "unified") {
    if (!isValidBip39Mnemonic(config.mnemonic)) {
      return { valid: false, error: "Unified seed must be a valid 12- or 24-word BIP-39 mnemonic" };
    }
    return { valid: true };
  }

  const secpValid =
    isValidBip39Mnemonic(config.secpSeed) || isHexString(config.secpSeed, 32);
  if (!secpValid) {
    return {
      valid: false,
      error: "secp256k1 seed must be a valid BIP-39 mnemonic or >= 32-byte hex seed",
    };
  }
  const slhValid =
    isValidBip39Mnemonic(config.slhdsaSeed) || isHexString(config.slhdsaSeed, 16);
  if (!slhValid) {
    return {
      valid: false,
      error: "SLH-DSA seed must be a valid BIP-39 mnemonic or >= 16-byte hex seed (48 bytes = 96 hex chars recommended)",
    };
  }
  return { valid: true };
}

/**
 * Derive a deterministic secp256k1 private key from raw seed bytes when importing raw hex
 * (matches Electron Cash Secp256k1Scheme.keygen_from_seed for index >= 1, or direct scalar for 32B index 0).
 */
function deriveSecpFromRawHex(rawBytes: Uint8Array, change: number, index: number): Uint8Array {
  if (rawBytes.length === 32 && change === 0 && index === 0) {
    let scalar = 0n;
    for (const b of rawBytes) scalar = (scalar << 8n) | BigInt(b);
    if (scalar > 0n && scalar < SECP_ORDER) {
      return rawBytes.slice();
    }
  }
  const info = concatBytes(
    utf8ToBytes("BCH-SCHEME-DERIVE:secp256k1"),
    writeUint32LE(change),
    writeUint32LE(index)
  );
  const childSeed = hmac(sha512, rawBytes, info);
  for (let ctr = 0; ctr < 1000; ctr++) {
    const candidate = sha256(
      concatBytes(utf8ToBytes("BCH-SECP256K1-KEYGEN"), writeUint32LE(ctr), childSeed)
    );
    let scalar = 0n;
    for (const b of candidate) scalar = (scalar << 8n) | BigInt(b);
    if (scalar > 0n && scalar < SECP_ORDER) {
      return candidate;
    }
  }
  throw new Error("Failed to derive valid secp256k1 private key");
}

/**
 * Electron Cash `hybrid-wallets` compatible SLH-DSA master & child seed derivation:
 *   master = HMAC-SHA512("BCH-HYBRID-SEED:slhdsa128s:<derivation>", rootSeed)
 *   child  = HMAC-SHA512(master, "BCH-SCHEME-DERIVE:slhdsa128s" || uint32LE(change) || uint32LE(index))
 */
export function deriveSlhDsaChildSeedFromRoot(
  rootSeed: Uint8Array,
  derivationPath: string,
  change: number,
  index: number
): Uint8Array {
  const masterKey = utf8ToBytes(`BCH-HYBRID-SEED:slhdsa128s:${derivationPath}`);
  const masterSeed = hmac(sha512, masterKey, rootSeed);
  const info = concatBytes(
    utf8ToBytes("BCH-SCHEME-DERIVE:slhdsa128s"),
    writeUint32LE(change),
    writeUint32LE(index)
  );
  return hmac(sha512, masterSeed, info);
}

/**
 * Derive a single CHIP-2026-06 hybrid P2PKH account at `(change, index)`.
 */
export function deriveHybridAccount(
  config: HybridWalletConfig,
  change: 0 | 1,
  index: number,
  slhdsaBackend: SlhDsaBackend = "fast"
): DerivedHybridAccount {
  const basePath = config.derivationPath || DEFAULT_DERIVATION_PATH;
  const fullPath = `${basePath}/${change}/${index}`;
  const passphrase = config.passphrase || "";

  let secpPrivKey: Uint8Array;
  let slhdsaSeedInput: Uint8Array;

  if (config.mode === "unified") {
    const mnemonic = config.mnemonic.trim().toLowerCase().replace(/\s+/g, " ");
    const rootSeed = mnemonicToSeedSync(mnemonic, passphrase);
    const hd = HDKey.fromMasterSeed(rootSeed).derive(fullPath);
    if (!hd.privateKey) throw new Error(`Failed to derive BIP-32 key at ${fullPath}`);
    secpPrivKey = hd.privateKey;
    slhdsaSeedInput = deriveSlhDsaChildSeedFromRoot(rootSeed, basePath, change, index);
  } else {
    // secp256k1 leg
    const secpStr = config.secpSeed.trim();
    if (isValidBip39Mnemonic(secpStr)) {
      const secpRoot = mnemonicToSeedSync(secpStr.toLowerCase().replace(/\s+/g, " "), passphrase);
      const hd = HDKey.fromMasterSeed(secpRoot).derive(fullPath);
      if (!hd.privateKey) throw new Error(`Failed to derive BIP-32 key at ${fullPath}`);
      secpPrivKey = hd.privateKey;
    } else {
      secpPrivKey = deriveSecpFromRawHex(hexToBytes(secpStr), change, index);
    }

    // SLH-DSA-SHA2-128s leg
    const slhStr = config.slhdsaSeed.trim();
    if (isValidBip39Mnemonic(slhStr)) {
      const slhRoot = mnemonicToSeedSync(slhStr.toLowerCase().replace(/\s+/g, " "), passphrase);
      slhdsaSeedInput = deriveSlhDsaChildSeedFromRoot(slhRoot, basePath, change, index);
    } else {
      const rawSlh = hexToBytes(slhStr);
      if (change === 0 && index === 0 && rawSlh.length === SLHDSA_SEED_SIZE) {
        // Exact 48-byte FIPS 205 seed at receive index 0 (direct NIST Alg 18 match)
        slhdsaSeedInput = rawSlh;
      } else {
        const info = concatBytes(
          utf8ToBytes("BCH-SCHEME-DERIVE:slhdsa128s"),
          writeUint32LE(change),
          writeUint32LE(index)
        );
        slhdsaSeedInput = hmac(sha512, rawSlh, info);
      }
    }
  }

  const t0 = performance.now();
  const secpPubKey = secp256k1GetPublicKey(secpPrivKey, true);
  const { secretKey: slhdsaSecKey, publicKey: slhdsaPubKey } = keygenSlhDsa(
    slhdsaSeedInput,
    slhdsaBackend
  );
  const compoundPubKey = makeCompoundPubKey(secpPubKey, slhdsaPubKey);
  const addr = pubkeyToP2pkhAddress(compoundPubKey, "bchtest");
  const t1 = performance.now();

  return {
    change,
    index,
    derivationPath: fullPath,
    cashAddr: addr.cashAddr,
    legacyAddr: addr.legacyAddr,
    hash160Hex: addr.hash160Hex,
    electrumScripthash: addr.electrumScripthash,
    lockingScriptHex: bytesToHex(addr.lockingScript),
    secpPrivKeyHex: bytesToHex(secpPrivKey),
    secpPubKeyHex: bytesToHex(secpPubKey),
    slhdsaSecKeyHex: bytesToHex(slhdsaSecKey),
    slhdsaPubKeyHex: bytesToHex(slhdsaPubKey),
    slhdsaPrefixedPubKeyHex: bytesToHex(compoundPubKey.subarray(33)),
    compoundPubKeyHex: bytesToHex(compoundPubKey),
    keygenMs: t1 - t0,
  };
}
