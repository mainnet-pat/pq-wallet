/**
 * Pure-TypeScript Bitcoin Cash CashAddr (P2PKH, P2SH20, P2SH32, token-aware)
 * and Legacy Base58Check address codec, locking script builder, and Electrum scripthash helper.
 */

import { sha256 } from "@noble/hashes/sha2.js";
import { ripemd160 } from "@noble/hashes/legacy.js";
import { bytesToHex, concatBytes, equalBytes, reverseBytes } from "../crypto/bytes";

const CASHADDR_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const CASHADDR_CHAR_MAP: Record<string, number> = {};
for (let i = 0; i < CASHADDR_CHARSET.length; i++) {
  CASHADDR_CHAR_MAP[CASHADDR_CHARSET[i]] = i;
}

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_MAP: Record<string, number> = {};
for (let i = 0; i < BASE58_ALPHABET.length; i++) {
  BASE58_MAP[BASE58_ALPHABET[i]] = i;
}

export type CashAddrPrefix = "bchtest" | "bitcoincash" | "bchreg";
export type AddressScriptType = "p2pkh" | "p2sh20" | "p2sh32";

export interface DecodedAddress {
  prefix: CashAddrPrefix;
  type: AddressScriptType;
  tokenAware: boolean;
  hash: Uint8Array; // 20 or 32 bytes
  lockingScript: Uint8Array;
  cashAddr: string;
  isTestnet: boolean;
}

export function hash160(data: Uint8Array): Uint8Array {
  return ripemd160(sha256(data));
}

export function hash256(data: Uint8Array): Uint8Array {
  return sha256(sha256(data));
}

function polymod(values: number[]): bigint {
  const GENERATORS = [
    0x98f2bc8e61n,
    0x79b76d99e2n,
    0xf33e5fb3c4n,
    0xae2eabe2a8n,
    0x1e4f43e470n,
  ];
  let c = 1n;
  for (const d of values) {
    const c0 = c >> 35n;
    c = ((c & 0x07ffffffffn) << 5n) ^ BigInt(d);
    if (c0 & 0x01n) c ^= GENERATORS[0];
    if (c0 & 0x02n) c ^= GENERATORS[1];
    if (c0 & 0x04n) c ^= GENERATORS[2];
    if (c0 & 0x08n) c ^= GENERATORS[3];
    if (c0 & 0x10n) c ^= GENERATORS[4];
  }
  return c ^ 1n;
}

function prefixExpand(prefix: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < prefix.length; i++) {
    out.push(prefix.charCodeAt(i) & 0x1f);
  }
  out.push(0);
  return out;
}

function convertBits(data: Uint8Array | number[], fromBits: number, toBits: number, pad: boolean): number[] {
  let acc = 0;
  let bits = 0;
  const maxv = (1 << toBits) - 1;
  const out: number[] = [];
  for (let i = 0; i < data.length; i++) {
    const value = data[i];
    if (value < 0 || value >> fromBits !== 0) {
      throw new Error("Invalid CashAddr bit conversion value");
    }
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      out.push((acc >> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) {
      out.push((acc << (toBits - bits)) & maxv);
    }
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) {
    throw new Error("Invalid CashAddr padding");
  }
  return out;
}

const SIZE_BITS_TO_BYTES: Record<number, number> = {
  0: 20,
  1: 24,
  2: 28,
  3: 32,
  4: 40,
  5: 48,
  6: 56,
  7: 64,
};

const BYTES_TO_SIZE_BITS: Record<number, number> = {
  20: 0,
  24: 1,
  28: 2,
  32: 3,
  40: 4,
  48: 5,
  56: 6,
  64: 7,
};

export function encodeCashAddr(
  prefix: CashAddrPrefix,
  type: "p2pkh" | "p2sh",
  hash: Uint8Array,
  tokenAware = false
): string {
  const sizeBits = BYTES_TO_SIZE_BITS[hash.length];
  if (sizeBits === undefined) {
    throw new Error(`Unsupported CashAddr hash length: ${hash.length}`);
  }
  const typeBits = (type === "p2pkh" ? 0 : 1) + (tokenAware ? 2 : 0);
  const versionByte = (typeBits << 3) | sizeBits;
  const payloadBytes = new Uint8Array(1 + hash.length);
  payloadBytes[0] = versionByte;
  payloadBytes.set(hash, 1);

  const payload5 = convertBits(payloadBytes, 8, 5, true);
  const checksumInput = [...prefixExpand(prefix), ...payload5, 0, 0, 0, 0, 0, 0, 0, 0];
  const modVal = polymod(checksumInput);
  const checksum5: number[] = [];
  for (let i = 0; i < 8; i++) {
    checksum5.push(Number((modVal >> BigInt(5 * (7 - i))) & 0x1fn));
  }

  let encoded = `${prefix}:`;
  for (const v of [...payload5, ...checksum5]) {
    encoded += CASHADDR_CHARSET[v];
  }
  return encoded;
}

export function buildP2pkhLockingScript(hash20: Uint8Array): Uint8Array {
  if (hash20.length !== 20) throw new Error("P2PKH hash must be 20 bytes");
  return concatBytes(Uint8Array.of(0x76, 0xa9, 0x14), hash20, Uint8Array.of(0x88, 0xac));
}

export function buildP2sh20LockingScript(hash20: Uint8Array): Uint8Array {
  if (hash20.length !== 20) throw new Error("P2SH20 hash must be 20 bytes");
  return concatBytes(Uint8Array.of(0xa9, 0x14), hash20, Uint8Array.of(0x87));
}

export function buildP2sh32LockingScript(hash32: Uint8Array): Uint8Array {
  if (hash32.length !== 32) throw new Error("P2SH32 hash must be 32 bytes");
  return concatBytes(Uint8Array.of(0xaa, 0x20), hash32, Uint8Array.of(0x87));
}

function decodeBase58Check(address: string): { version: number; payload: Uint8Array } | null {
  if (!/^[1-9A-HJ-NP-Za-km-z]+$/.test(address)) return null;
  let num = 0n;
  for (let i = 0; i < address.length; i++) {
    const digit = BASE58_MAP[address[i]];
    if (digit === undefined) return null;
    num = num * 58n + BigInt(digit);
  }
  const bytes: number[] = [];
  while (num > 0n) {
    bytes.push(Number(num & 0xffn));
    num >>= 8n;
  }
  bytes.reverse();
  let leadingZeros = 0;
  for (let i = 0; i < address.length && address[i] === "1"; i++) {
    leadingZeros++;
  }
  const full = new Uint8Array(leadingZeros + bytes.length);
  full.set(bytes, leadingZeros);
  if (full.length < 5) return null;
  const data = full.subarray(0, full.length - 4);
  const checksum = full.subarray(full.length - 4);
  const expected = hash256(data).subarray(0, 4);
  if (!equalBytes(checksum, expected)) return null;
  return { version: data[0], payload: data.slice(1) };
}

export function encodeBase58Check(version: number, payload: Uint8Array): string {
  const data = new Uint8Array(1 + payload.length);
  data[0] = version;
  data.set(payload, 1);
  const checksum = hash256(data).subarray(0, 4);
  const full = concatBytes(data, checksum);

  let num = 0n;
  for (const b of full) {
    num = (num << 8n) | BigInt(b);
  }
  let out = "";
  while (num > 0n) {
    const rem = Number(num % 58n);
    out = BASE58_ALPHABET[rem] + out;
    num /= 58n;
  }
  for (let i = 0; i < full.length && full[i] === 0; i++) {
    out = "1" + out;
  }
  return out;
}

/**
 * Decode any CashAddr (with or without prefix, defaulting to `bchtest`) or Legacy Base58Check address
 * into its locking script and metadata.
 */
export function decodeAddress(
  input: string,
  defaultPrefix: CashAddrPrefix = "bchtest"
): DecodedAddress {
  const trimmed = input.trim();
  if (!trimmed) throw new Error("Address is empty");

  // Check if mixed case (invalid for CashAddr; valid for Base58)
  const hasColon = trimmed.includes(":");
  const isAllLower = trimmed === trimmed.toLowerCase();
  const isAllUpper = trimmed === trimmed.toUpperCase();

  if (hasColon || isAllLower || isAllUpper) {
    let prefix: string;
    let payloadStr: string;
    if (hasColon) {
      const parts = trimmed.toLowerCase().split(":");
      if (parts.length !== 2) throw new Error("Invalid CashAddr format");
      [prefix, payloadStr] = parts;
    } else {
      prefix = defaultPrefix;
      payloadStr = trimmed.toLowerCase();
    }

    if (prefix === "bchtest" || prefix === "bitcoincash" || prefix === "bchreg") {
      let allCashChars = payloadStr.length >= 8;
      const values: number[] = [];
      for (let i = 0; i < payloadStr.length; i++) {
        const v = CASHADDR_CHAR_MAP[payloadStr[i]];
        if (v === undefined) {
          allCashChars = false;
          break;
        }
        values.push(v);
      }
      if (allCashChars) {
        if (polymod([...prefixExpand(prefix), ...values]) !== 0n) {
          throw new Error("Invalid CashAddr checksum");
        }
        const payload5 = values.slice(0, values.length - 8);
        const bytes = Uint8Array.from(convertBits(payload5, 5, 8, false));
        if (bytes.length < 1) throw new Error("Empty CashAddr payload");

        const version = bytes[0];
        if ((version & 0x80) !== 0) throw new Error("Invalid CashAddr version bit");
        const typeBits = (version >> 3) & 0x0f;
        const sizeBits = version & 0x07;
        const expectedLen = SIZE_BITS_TO_BYTES[sizeBits];
        const hash = bytes.slice(1);
        if (hash.length !== expectedLen) {
          throw new Error(`CashAddr hash length mismatch: expected ${expectedLen}, got ${hash.length}`);
        }

        let type: AddressScriptType;
        let lockingScript: Uint8Array;
        let tokenAware = false;
        if ((typeBits === 0 || typeBits === 2) && hash.length === 20) {
          type = "p2pkh";
          tokenAware = typeBits === 2;
          lockingScript = buildP2pkhLockingScript(hash);
        } else if ((typeBits === 1 || typeBits === 3) && hash.length === 20) {
          type = "p2sh20";
          tokenAware = typeBits === 3;
          lockingScript = buildP2sh20LockingScript(hash);
        } else if ((typeBits === 1 || typeBits === 3) && hash.length === 32) {
          type = "p2sh32";
          tokenAware = typeBits === 3;
          lockingScript = buildP2sh32LockingScript(hash);
        } else {
          throw new Error(`Unsupported CashAddr type=${typeBits} len=${hash.length}`);
        }

        const cashPrefix = prefix as CashAddrPrefix;
        return {
          prefix: cashPrefix,
          type,
          tokenAware,
          hash,
          lockingScript,
          cashAddr: encodeCashAddr(cashPrefix, type === "p2pkh" ? "p2pkh" : "p2sh", hash, tokenAware),
          isTestnet: cashPrefix !== "bitcoincash",
        };
      }
    }
    if (hasColon) {
      throw new Error(`Unsupported or invalid CashAddr: ${trimmed}`);
    }
  }

  // Fallback: Legacy Base58Check
  const b58 = decodeBase58Check(trimmed);
  if (!b58 || b58.payload.length !== 20) {
    throw new Error("Invalid CashAddr or Legacy Base58 address");
  }
  if (b58.version === 0x6f) {
    return {
      prefix: "bchtest",
      type: "p2pkh",
      tokenAware: false,
      hash: b58.payload,
      lockingScript: buildP2pkhLockingScript(b58.payload),
      cashAddr: encodeCashAddr("bchtest", "p2pkh", b58.payload),
      isTestnet: true,
    };
  }
  if (b58.version === 0xc4) {
    return {
      prefix: "bchtest",
      type: "p2sh20",
      tokenAware: false,
      hash: b58.payload,
      lockingScript: buildP2sh20LockingScript(b58.payload),
      cashAddr: encodeCashAddr("bchtest", "p2sh", b58.payload),
      isTestnet: true,
    };
  }
  if (b58.version === 0x00) {
    return {
      prefix: "bitcoincash",
      type: "p2pkh",
      tokenAware: false,
      hash: b58.payload,
      lockingScript: buildP2pkhLockingScript(b58.payload),
      cashAddr: encodeCashAddr("bitcoincash", "p2pkh", b58.payload),
      isTestnet: false,
    };
  }
  if (b58.version === 0x05) {
    return {
      prefix: "bitcoincash",
      type: "p2sh20",
      tokenAware: false,
      hash: b58.payload,
      lockingScript: buildP2sh20LockingScript(b58.payload),
      cashAddr: encodeCashAddr("bitcoincash", "p2sh", b58.payload),
      isTestnet: false,
    };
  }
  throw new Error(`Unsupported legacy address version byte: 0x${b58.version.toString(16)}`);
}

/**
 * Derive P2PKH CashAddr, legacy address, HASH160, locking script, and Electrum scripthash
 * from any atomic or CHIP-2026-06 compound public-key element.
 */
export function pubkeyToP2pkhAddress(
  pubkeyElement: Uint8Array,
  prefix: CashAddrPrefix = "bchtest"
): {
  cashAddr: string;
  legacyAddr: string;
  hash160Hex: string;
  hash160Bytes: Uint8Array;
  lockingScript: Uint8Array;
  electrumScripthash: string;
} {
  const h160 = hash160(pubkeyElement);
  const lockingScript = buildP2pkhLockingScript(h160);
  const cashAddr = encodeCashAddr(prefix, "p2pkh", h160);
  const legacyAddr = encodeBase58Check(prefix === "bitcoincash" ? 0x00 : 0x6f, h160);
  const electrumScripthash = lockingScriptToElectrumScripthash(lockingScript);
  return {
    cashAddr,
    legacyAddr,
    hash160Hex: bytesToHex(h160),
    hash160Bytes: h160,
    lockingScript,
    electrumScripthash,
  };
}

/**
 * Electrum protocol scripthash: reversed byte order hex of SHA-256(lockingScript).
 */
export function lockingScriptToElectrumScripthash(lockingScript: Uint8Array): string {
  return bytesToHex(reverseBytes(sha256(lockingScript)));
}

/**
 * Decode a standard P2PKH / P2SH20 / P2SH32 locking script back into a CashAddr string if recognized.
 */
export function lockingScriptToAddress(
  script: Uint8Array,
  prefix: CashAddrPrefix = "bchtest"
): { type: AddressScriptType; cashAddr: string } | null {
  if (
    script.length === 25 &&
    script[0] === 0x76 &&
    script[1] === 0xa9 &&
    script[2] === 0x14 &&
    script[23] === 0x88 &&
    script[24] === 0xac
  ) {
    return {
      type: "p2pkh",
      cashAddr: encodeCashAddr(prefix, "p2pkh", script.subarray(3, 23)),
    };
  }
  if (script.length === 23 && script[0] === 0xa9 && script[1] === 0x14 && script[22] === 0x87) {
    return {
      type: "p2sh20",
      cashAddr: encodeCashAddr(prefix, "p2sh", script.subarray(2, 22)),
    };
  }
  if (script.length === 35 && script[0] === 0xaa && script[1] === 0x20 && script[34] === 0x87) {
    return {
      type: "p2sh32",
      cashAddr: encodeCashAddr(prefix, "p2sh", script.subarray(2, 34)),
    };
  }
  return null;
}
