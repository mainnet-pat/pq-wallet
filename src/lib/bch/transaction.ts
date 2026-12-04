/**
 * Pure-TypeScript Bitcoin Cash transaction codec, BIP-143/FORKID sighash,
 * CHIP-2026-06 hybrid P2PKH transaction builder/signer, and scriptSig dissector.
 */

import {
  bytesToHex,
  concatBytes,
  decodeVarInt,
  encodeVarInt,
  equalBytes,
  frameComponent,
  hexToBytes,
  readFramedComponent,
  readUint32LE,
  readUint64LE,
  reverseBytes,
  writeUint32LE,
  writeUint64LE,
} from "../crypto/bytes";
import {
  HYBRID_SIGCHECK_COST,
  MAX_SCRIPT_ELEMENT_SIZE,
  SIGHASH_ALL_FORKID,
  type Secp256k1SigMode,
  type SlhDsaBackend,
  estimateHybridTxSize,
  makeCompoundTxSig,
  parseCompoundPubKey,
  signHybridDigest,
  splitCompoundSigBody,
  verifyHybridSignature,
} from "../crypto/sigschemes";
import { SLHDSA_SIG_SIZE, SLHDSA_TYPE_BYTE, type SlhDsaProgressCallback } from "../crypto/slhdsa128s";
import {
  decodeAddress,
  hash160,
  hash256,
  lockingScriptToAddress,
} from "./cashaddr";

export const DUST_LIMIT_SAT = 546n;
export const MAX_STANDARD_TX_SIZE = 100_000;
export const DEFAULT_SEQUENCE = 0xffffffff;

export interface TxInput {
  txid: string; // big-endian display hex (64 chars)
  vout: number;
  scriptSig: Uint8Array;
  sequence: number;
}

export interface TxOutput {
  valueSat: bigint;
  lockingScript: Uint8Array;
}

export interface BchTransaction {
  version: number;
  inputs: TxInput[];
  outputs: TxOutput[];
  locktime: number;
}

export function serializeTransaction(tx: BchTransaction): Uint8Array {
  const parts: Uint8Array[] = [];
  parts.push(writeUint32LE(tx.version));
  parts.push(encodeVarInt(tx.inputs.length));
  for (const inp of tx.inputs) {
    const txidBytes = hexToBytes(inp.txid);
    if (txidBytes.length !== 32) {
      throw new Error(`Invalid input txid length: ${inp.txid}`);
    }
    parts.push(reverseBytes(txidBytes)); // internal little-endian byte order
    parts.push(writeUint32LE(inp.vout));
    parts.push(encodeVarInt(inp.scriptSig.length));
    parts.push(inp.scriptSig);
    parts.push(writeUint32LE(inp.sequence));
  }
  parts.push(encodeVarInt(tx.outputs.length));
  for (const out of tx.outputs) {
    parts.push(writeUint64LE(out.valueSat));
    parts.push(encodeVarInt(out.lockingScript.length));
    parts.push(out.lockingScript);
  }
  parts.push(writeUint32LE(tx.locktime));
  return concatBytes(...parts);
}

export function parseTransaction(rawInput: Uint8Array | string): BchTransaction {
  const bytes = typeof rawInput === "string" ? hexToBytes(rawInput) : rawInput;
  let off = 0;

  if (bytes.length < 10) throw new Error("Transaction too short");
  const version = readUint32LE(bytes, off);
  off += 4;

  const inCount = decodeVarInt(bytes, off);
  off = inCount.nextOffset;
  const inputs: TxInput[] = [];
  for (let i = 0; i < inCount.value; i++) {
    if (off + 36 > bytes.length) throw new Error("Truncated tx input");
    const txid = bytesToHex(reverseBytes(bytes.subarray(off, off + 32)));
    off += 32;
    const vout = readUint32LE(bytes, off);
    off += 4;
    const scriptLen = decodeVarInt(bytes, off);
    off = scriptLen.nextOffset;
    if (off + scriptLen.value + 4 > bytes.length) throw new Error("Truncated input scriptSig");
    const scriptSig = bytes.slice(off, off + scriptLen.value);
    off += scriptLen.value;
    const sequence = readUint32LE(bytes, off);
    off += 4;
    inputs.push({ txid, vout, scriptSig, sequence });
  }

  const outCount = decodeVarInt(bytes, off);
  off = outCount.nextOffset;
  const outputs: TxOutput[] = [];
  for (let i = 0; i < outCount.value; i++) {
    if (off + 8 > bytes.length) throw new Error("Truncated tx output");
    const valueSat = readUint64LE(bytes, off);
    off += 8;
    const scriptLen = decodeVarInt(bytes, off);
    off = scriptLen.nextOffset;
    if (off + scriptLen.value > bytes.length) throw new Error("Truncated output script");
    const lockingScript = bytes.slice(off, off + scriptLen.value);
    off += scriptLen.value;
    outputs.push({ valueSat, lockingScript });
  }

  if (off + 4 !== bytes.length) {
    throw new Error(`Trailing bytes after transaction locktime (${bytes.length - (off + 4)} B)`);
  }
  const locktime = readUint32LE(bytes, off);
  return { version, inputs, outputs, locktime };
}

export function computeTxid(rawTx: Uint8Array): string {
  return bytesToHex(reverseBytes(hash256(rawTx)));
}

/**
 * Bitcoin Cash BIP-143 / UAHF `SIGHASH_FORKID` digest computation.
 * Returns the raw 32-byte double-SHA256 digest in internal memory byte order
 * (the exact 32-byte digest signed by both `secp256k1` and `SLH-DSA-SHA2-128s`).
 */
export function computeForkIdSighash(
  tx: BchTransaction,
  inputIndex: number,
  scriptCode: Uint8Array,
  prevValueSat: bigint,
  hashType: number = SIGHASH_ALL_FORKID
): Uint8Array {
  if (inputIndex < 0 || inputIndex >= tx.inputs.length) {
    throw new Error(`Invalid input index: ${inputIndex}`);
  }
  const baseType = hashType & 0x1f;
  const anyoneCanPay = (hashType & 0x80) !== 0;

  let hashPrevouts: Uint8Array;
  if (!anyoneCanPay) {
    const prevParts: Uint8Array[] = [];
    for (const inp of tx.inputs) {
      prevParts.push(reverseBytes(hexToBytes(inp.txid)));
      prevParts.push(writeUint32LE(inp.vout));
    }
    hashPrevouts = hash256(concatBytes(...prevParts));
  } else {
    hashPrevouts = new Uint8Array(32);
  }

  let hashSequence: Uint8Array;
  if (!anyoneCanPay && baseType !== 0x03 && baseType !== 0x02) {
    const seqParts = tx.inputs.map((inp) => writeUint32LE(inp.sequence));
    hashSequence = hash256(concatBytes(...seqParts));
  } else {
    hashSequence = new Uint8Array(32);
  }

  let hashOutputs: Uint8Array;
  if (baseType !== 0x03 && baseType !== 0x02) {
    const outParts: Uint8Array[] = [];
    for (const out of tx.outputs) {
      outParts.push(writeUint64LE(out.valueSat));
      outParts.push(encodeVarInt(out.lockingScript.length));
      outParts.push(out.lockingScript);
    }
    hashOutputs = hash256(concatBytes(...outParts));
  } else if (baseType === 0x03 && inputIndex < tx.outputs.length) {
    const out = tx.outputs[inputIndex];
    hashOutputs = hash256(
      concatBytes(writeUint64LE(out.valueSat), encodeVarInt(out.lockingScript.length), out.lockingScript)
    );
  } else {
    hashOutputs = new Uint8Array(32);
  }

  const target = tx.inputs[inputIndex];
  const preimage = concatBytes(
    writeUint32LE(tx.version),
    hashPrevouts,
    hashSequence,
    reverseBytes(hexToBytes(target.txid)),
    writeUint32LE(target.vout),
    encodeVarInt(scriptCode.length),
    scriptCode,
    writeUint64LE(prevValueSat),
    writeUint32LE(target.sequence),
    hashOutputs,
    writeUint32LE(tx.locktime),
    writeUint32LE(hashType)
  );

  return hash256(preimage);
}

export interface HybridSpendableUtxo {
  txid: string;
  vout: number;
  valueSat: bigint;
  height: number;
  address: string;
  lockingScript: Uint8Array;
  secpPrivKey: Uint8Array;
  secpPubKey: Uint8Array;
  slhdsaSecKey: Uint8Array;
  slhdsaPubKey: Uint8Array;
  compoundPubKey: Uint8Array;
  derivationPath: string;
}

export interface BuildHybridTxParams {
  utxos: HybridSpendableUtxo[];
  recipientAddress: string;
  amountSat: bigint; // ignored if sendMax = true
  sendMax?: boolean;
  changeAddress?: string;
  feeRateSatPerByte?: number;
  secpMode?: Secp256k1SigMode;
  slhdsaBackend?: SlhDsaBackend;
  deterministicSlhDsa?: boolean;
  crossVerifyWithNoble?: boolean;
  onProgress?: (info: {
    inputIndex: number;
    totalInputs: number;
    stage: string;
    fraction: number;
  }) => void;
}

export interface SignedInputReport {
  index: number;
  txid: string;
  vout: number;
  valueSat: bigint;
  address: string;
  derivationPath: string;
  sighashHex: string;
  secpAlgorithm: Secp256k1SigMode;
  secpSigBytes: number;
  slhdsaSigBytes: number;
  compoundSigElementBytes: number;
  compoundPubKeyBytes: number;
  scriptSigBytes: number;
  sigCheckCost: number;
  secpSignMs: number;
  slhdsaSignMs: number;
  selfVerified: boolean;
  nobleCrossVerified?: boolean;
}

export interface SignedHybridTransaction {
  txid: string;
  rawHex: string;
  rawBytes: Uint8Array;
  sizeBytes: number;
  totalInputSat: bigint;
  recipientAddress: string;
  recipientAmountSat: bigint;
  changeAddress: string | null;
  changeAmountSat: bigint;
  feeSat: bigint;
  effectiveFeeRate: number;
  totalSigCheckCost: number;
  inputs: SignedInputReport[];
  outputs: Array<{
    index: number;
    valueSat: bigint;
    address: string;
    type: string;
    isChange: boolean;
  }>;
}

/**
 * Select UTXOs, calculate exact CHIP-2026-06 hybrid tx size & fees, build outputs,
 * sign every input with BOTH `secp256k1` and `SLH-DSA-SHA2-128s`, and self-verify
 * every signature and P2PKH commitment before returning the serialized transaction.
 */
export function buildAndSignHybridTransaction(
  params: BuildHybridTxParams
): SignedHybridTransaction {
  const {
    utxos,
    recipientAddress,
    sendMax = false,
    changeAddress,
    feeRateSatPerByte = 1.05,
    secpMode = "schnorr",
    slhdsaBackend = "fast",
    deterministicSlhDsa = false,
    crossVerifyWithNoble = true,
    onProgress,
  } = params;

  if (utxos.length === 0) {
    throw new Error("No UTXOs available to spend");
  }
  if (feeRateSatPerByte < 1) {
    throw new Error("Fee rate must be at least 1 sat/byte for standard relay");
  }

  const dest = decodeAddress(recipientAddress, "bchtest");
  if (!dest.isTestnet) {
    throw new Error(
      `Recipient address uses mainnet prefix (${dest.prefix}:). PQ-Tempnet requires bchtest: testnet addresses.`
    );
  }
  const changeDest = changeAddress ? decodeAddress(changeAddress, "bchtest") : null;
  if (changeDest && !changeDest.isTestnet) {
    throw new Error("Change address must be a bchtest: testnet address");
  }

  // Sort UTXOs largest-first for minimal hybrid input count (each hybrid input is ~8 KB!)
  const sorted = [...utxos].sort((a, b) =>
    a.valueSat > b.valueSat ? -1 : a.valueSat < b.valueSat ? 1 : 0
  );

  // Select minimal UTXOs needed
  let selected: HybridSpendableUtxo[] = [];
  let totalIn = 0n;
  let recipientAmountSat = params.amountSat;
  let changeAmountSat = 0n;

  if (sendMax) {
    // Cap at 12 hybrid inputs (BCH 100 KB MAX_STANDARD_TX_SIZE cap!)
    selected = sorted.slice(0, 12);
    totalIn = selected.reduce((sum, u) => sum + u.valueSat, 0n);
    const estSize = estimateHybridTxSize(selected.length, [dest.lockingScript.length], secpMode);
    if (estSize > MAX_STANDARD_TX_SIZE) {
      throw new Error(
        `Transaction size (${estSize} B) exceeds BCH 100,000 B MAX_STANDARD_TX_SIZE limit`
      );
    }
    const feeEst = BigInt(Math.ceil(estSize * feeRateSatPerByte));
    recipientAmountSat = totalIn - feeEst;
    if (recipientAmountSat < DUST_LIMIT_SAT) {
      throw new Error(
        `Insufficient funds to cover ~${feeEst.toLocaleString()} sat hybrid tx fee (available: ${totalIn.toLocaleString()} sat)`
      );
    }
  } else {
    if (recipientAmountSat < DUST_LIMIT_SAT) {
      throw new Error(`Send amount must be at least ${DUST_LIMIT_SAT} satoshis (dust limit)`);
    }
    for (const u of sorted) {
      selected.push(u);
      totalIn += u.valueSat;
      const scriptLens = changeDest
        ? [dest.lockingScript.length, changeDest.lockingScript.length]
        : [dest.lockingScript.length];
      const estSize2Out = estimateHybridTxSize(selected.length, scriptLens, secpMode);
      const fee2Out = BigInt(Math.ceil(estSize2Out * feeRateSatPerByte));
      if (totalIn >= recipientAmountSat + fee2Out) {
        break;
      }
      // Also check if exact 1-output spend (no change) fits
      const estSize1Out = estimateHybridTxSize(selected.length, [dest.lockingScript.length], secpMode);
      const fee1Out = BigInt(Math.ceil(estSize1Out * feeRateSatPerByte));
      if (totalIn >= recipientAmountSat + fee1Out && totalIn - recipientAmountSat - fee1Out < DUST_LIMIT_SAT) {
        break;
      }
      if (selected.length >= 12) break;
    }

    const est1Out = estimateHybridTxSize(selected.length, [dest.lockingScript.length], secpMode);
    const fee1Out = BigInt(Math.ceil(est1Out * feeRateSatPerByte));
    if (totalIn < recipientAmountSat + fee1Out) {
      throw new Error(
        `Insufficient balance: need ${(recipientAmountSat + fee1Out).toLocaleString()} sat ` +
          `(amount ${recipientAmountSat.toLocaleString()} + est. fee ${fee1Out.toLocaleString()} sat for ${selected.length} hybrid input(s)), ` +
          `but have ${totalIn.toLocaleString()} sat`
      );
    }

    if (changeDest) {
      const est2Out = estimateHybridTxSize(
        selected.length,
        [dest.lockingScript.length, changeDest.lockingScript.length],
        secpMode
      );
      const fee2Out = BigInt(Math.ceil(est2Out * feeRateSatPerByte));
      const potentialChange = totalIn - recipientAmountSat - fee2Out;
      if (potentialChange >= DUST_LIMIT_SAT) {
        changeAmountSat = potentialChange;
      } else {
        changeAmountSat = 0n;
      }
    }
  }

  const outputs: TxOutput[] = [
    {
      valueSat: recipientAmountSat,
      lockingScript: dest.lockingScript,
    },
  ];
  const outputSummaries: SignedHybridTransaction["outputs"] = [
    {
      index: 0,
      valueSat: recipientAmountSat,
      address: dest.cashAddr,
      type: dest.type,
      isChange: false,
    },
  ];

  if (changeDest && changeAmountSat >= DUST_LIMIT_SAT) {
    outputs.push({
      valueSat: changeAmountSat,
      lockingScript: changeDest.lockingScript,
    });
    outputSummaries.push({
      index: 1,
      valueSat: changeAmountSat,
      address: changeDest.cashAddr,
      type: changeDest.type,
      isChange: true,
    });
  }

  const tx: BchTransaction = {
    version: 2,
    inputs: selected.map((u) => ({
      txid: u.txid,
      vout: u.vout,
      scriptSig: new Uint8Array(0),
      sequence: DEFAULT_SEQUENCE,
    })),
    outputs,
    locktime: 0,
  };

  const inputReports: SignedInputReport[] = [];

  for (let i = 0; i < selected.length; i++) {
    const u = selected[i];

    // Verify UTXO locking script commits to HASH160(compoundPubKey)
    const expectedH160 = hash160(u.compoundPubKey);
    if (
      u.lockingScript.length !== 25 ||
      !equalBytes(u.lockingScript.subarray(3, 23), expectedH160)
    ) {
      throw new Error(
        `UTXO #${i} locking script does not match HASH160(compoundPubKey) for ${u.address}`
      );
    }

    const digest32 = computeForkIdSighash(
      tx,
      i,
      u.lockingScript,
      u.valueSat,
      SIGHASH_ALL_FORKID
    );

    const signed = signHybridDigest({
      secpPrivKey: u.secpPrivKey,
      slhdsaSecKey: u.slhdsaSecKey,
      digest32,
      secpMode,
      slhdsaBackend,
      deterministicSlhDsa,
      onProgress: (stage, fraction) => {
        onProgress?.({
          inputIndex: i,
          totalInputs: selected.length,
          stage,
          fraction,
        });
      },
    });

    const sigElement = makeCompoundTxSig(signed.secpSig, signed.slhdsaSig, SIGHASH_ALL_FORKID);
    if (sigElement.length > MAX_SCRIPT_ELEMENT_SIZE) {
      throw new Error(
        `Compound signature element (${sigElement.length} B) exceeds MAX_SCRIPT_ELEMENT_SIZE (${MAX_SCRIPT_ELEMENT_SIZE} B)`
      );
    }

    // Standard P2PKH scriptSig: <compoundSigElement> <compoundPubKeyElement>
    const scriptSig = concatBytes(frameComponent(sigElement), frameComponent(u.compoundPubKey));
    if (scriptSig.length > MAX_SCRIPT_ELEMENT_SIZE) {
      throw new Error(
        `scriptSig (${scriptSig.length} B) exceeds 10,000 B standard relay limit`
      );
    }
    tx.inputs[i].scriptSig = scriptSig;

    // Immediate cryptographic self-verification (both fast engine + optional @noble cross-verify)
    const verifyRes = verifyHybridSignature(u.compoundPubKey, signed.compoundSigBody, digest32, {
      crossVerifyWithNoble,
    });
    if (!verifyRes.valid) {
      throw new Error(
        `Input #${i} hybrid self-verification FAILED: ${verifyRes.error ?? "unknown error"}`
      );
    }

    inputReports.push({
      index: i,
      txid: u.txid,
      vout: u.vout,
      valueSat: u.valueSat,
      address: u.address,
      derivationPath: u.derivationPath,
      sighashHex: bytesToHex(digest32),
      secpAlgorithm: secpMode,
      secpSigBytes: signed.secpSig.length,
      slhdsaSigBytes: signed.slhdsaSig.length,
      compoundSigElementBytes: sigElement.length,
      compoundPubKeyBytes: u.compoundPubKey.length,
      scriptSigBytes: scriptSig.length,
      sigCheckCost: HYBRID_SIGCHECK_COST,
      secpSignMs: signed.secpMs,
      slhdsaSignMs: signed.slhdsaMs,
      selfVerified: verifyRes.valid,
      nobleCrossVerified: verifyRes.nobleCrossVerified,
    });
  }

  const rawBytes = serializeTransaction(tx);
  if (rawBytes.length > MAX_STANDARD_TX_SIZE) {
    throw new Error(
      `Serialized transaction (${rawBytes.length} B) exceeds BCH 100,000 B standard limit`
    );
  }
  const totalOut = outputs.reduce((sum, o) => sum + o.valueSat, 0n);
  const feeSat = totalIn - totalOut;
  if (feeSat < BigInt(rawBytes.length)) {
    throw new Error(
      `Actual fee (${feeSat} sat) is below 1 sat/byte for actual tx size (${rawBytes.length} B)`
    );
  }

  return {
    txid: computeTxid(rawBytes),
    rawHex: bytesToHex(rawBytes),
    rawBytes,
    sizeBytes: rawBytes.length,
    totalInputSat: totalIn,
    recipientAddress: dest.cashAddr,
    recipientAmountSat,
    changeAddress: changeDest && changeAmountSat >= DUST_LIMIT_SAT ? changeDest.cashAddr : null,
    changeAmountSat,
    feeSat,
    effectiveFeeRate: Number(feeSat) / rawBytes.length,
    totalSigCheckCost: selected.length * HYBRID_SIGCHECK_COST,
    inputs: inputReports,
    outputs: outputSummaries,
  };
}

export interface InspectedHybridInput {
  index: number;
  prevTxid: string;
  prevVout: number;
  scriptSigBytes: number;
  isHybrid: boolean;
  secpPubKeyHex?: string;
  slhdsaTypeByte?: number;
  slhdsaPubKeyHex?: string;
  secpSigAlgorithm?: "schnorr" | "ecdsa";
  secpSigHex?: string;
  secpSigBytes?: number;
  slhdsaSigBytes?: number;
  hashType?: number;
  sigElementBytes?: number;
  pubKeyElementBytes?: number;
  sigCheckCost: number;
}

export interface InspectedTransaction {
  txid: string;
  version: number;
  locktime: number;
  sizeBytes: number;
  hybridInputCount: number;
  totalSigCheckCost: number;
  inputs: InspectedHybridInput[];
  outputs: Array<{
    index: number;
    valueSat: bigint;
    scriptHex: string;
    address: string | null;
    type: string;
  }>;
}

/**
 * Dissect any raw BCH transaction (including live CHIP-2026-06 hybrid spends)
 * and extract its compound public keys and compound signature legs.
 */
export function inspectTransaction(rawInput: Uint8Array | string): InspectedTransaction {
  const bytes = typeof rawInput === "string" ? hexToBytes(rawInput) : rawInput;
  const tx = parseTransaction(bytes);
  let hybridInputCount = 0;
  let totalSigCheckCost = 0;

  const inputs: InspectedHybridInput[] = tx.inputs.map((inp, index) => {
    try {
      const push1 = readFramedComponent(inp.scriptSig, 0);
      const push2 = readFramedComponent(inp.scriptSig, push1.nextOffset);
      if (push2.nextOffset === inp.scriptSig.length) {
        const cmpKey = parseCompoundPubKey(push2.data);
        if (cmpKey && push1.data.length > SLHDSA_SIG_SIZE + 2) {
          const hashType = push1.data[push1.data.length - 1];
          const sigBody = push1.data.subarray(0, push1.data.length - 1);
          const split = splitCompoundSigBody(sigBody);
          hybridInputCount++;
          totalSigCheckCost += HYBRID_SIGCHECK_COST;
          return {
            index,
            prevTxid: inp.txid,
            prevVout: inp.vout,
            scriptSigBytes: inp.scriptSig.length,
            isHybrid: true,
            secpPubKeyHex: bytesToHex(cmpKey.secpPubKey),
            slhdsaTypeByte: SLHDSA_TYPE_BYTE,
            slhdsaPubKeyHex: bytesToHex(cmpKey.slhdsaNativePubKey),
            secpSigAlgorithm: split.secpSig.length === 64 ? "schnorr" : "ecdsa",
            secpSigHex: bytesToHex(split.secpSig),
            secpSigBytes: split.secpSig.length,
            slhdsaSigBytes: split.slhdsaSig.length,
            hashType,
            sigElementBytes: push1.data.length,
            pubKeyElementBytes: push2.data.length,
            sigCheckCost: HYBRID_SIGCHECK_COST,
          };
        }
      }
    } catch {
      // Non-hybrid or non-P2PKH scriptSig
    }
    totalSigCheckCost += 1;
    return {
      index,
      prevTxid: inp.txid,
      prevVout: inp.vout,
      scriptSigBytes: inp.scriptSig.length,
      isHybrid: false,
      sigCheckCost: 1,
    };
  });

  const outputs = tx.outputs.map((out, index) => {
    const decoded = lockingScriptToAddress(out.lockingScript, "bchtest");
    return {
      index,
      valueSat: out.valueSat,
      scriptHex: bytesToHex(out.lockingScript),
      address: decoded?.cashAddr ?? null,
      type: decoded?.type ?? "nonstandard",
    };
  });

  return {
    txid: computeTxid(bytes),
    version: tx.version,
    locktime: tx.locktime,
    sizeBytes: bytes.length,
    hybridInputCount,
    totalSigCheckCost,
    inputs,
    outputs,
  };
}

/**
 * Verify a specific hybrid P2PKH input of a parsed raw transaction against its parent output
 * locking script & satoshi value.
 */
export function verifyHybridTxInput(
  rawTxInput: Uint8Array | string,
  inputIndex: number,
  prevLockingScript: Uint8Array,
  prevValueSat: bigint,
  opts: { crossVerifyWithNoble?: boolean } = {}
): {
  valid: boolean;
  hash160Matches: boolean;
  sighashHex: string;
  secpValid: boolean;
  slhdsaValid: boolean;
  nobleCrossVerified?: boolean;
  secpAlgorithm: "schnorr" | "ecdsa";
  hashType: number;
  error?: string;
} {
  const bytes = typeof rawTxInput === "string" ? hexToBytes(rawTxInput) : rawTxInput;
  const tx = parseTransaction(bytes);
  const inp = tx.inputs[inputIndex];
  if (!inp) throw new Error(`Input #${inputIndex} out of bounds`);

  const push1 = readFramedComponent(inp.scriptSig, 0);
  const push2 = readFramedComponent(inp.scriptSig, push1.nextOffset);
  if (push2.nextOffset !== inp.scriptSig.length) {
    throw new Error("scriptSig is not a 2-element P2PKH push");
  }

  const sigElement = push1.data;
  const pubKeyElement = push2.data;
  const hashType = sigElement[sigElement.length - 1];
  const sigBody = sigElement.subarray(0, sigElement.length - 1);

  const expectedH160 = hash160(pubKeyElement);
  const hash160Matches =
    prevLockingScript.length === 25 &&
    equalBytes(prevLockingScript.subarray(3, 23), expectedH160);

  const digest32 = computeForkIdSighash(tx, inputIndex, prevLockingScript, prevValueSat, hashType);
  const sigRes = verifyHybridSignature(pubKeyElement, sigBody, digest32, opts);

  return {
    valid: hash160Matches && sigRes.valid,
    hash160Matches,
    sighashHex: bytesToHex(digest32),
    secpValid: sigRes.secpValid,
    slhdsaValid: sigRes.slhdsaValid,
    nobleCrossVerified: sigRes.nobleCrossVerified,
    secpAlgorithm: sigRes.secpAlgorithm,
    hashType,
    error: !hash160Matches ? "HASH160(compoundPubKey) does not match prevout locking script" : sigRes.error,
  };
}
