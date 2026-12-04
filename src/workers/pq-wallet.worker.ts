/**
 * Dedicated Web Worker for pure-TypeScript CHIP-2026-06 hybrid PQ cryptography:
 *   - Deriving hybrid secp256k1 + SLH-DSA-SHA2-128s addresses without blocking the UI
 *   - Building, signing (secp256k1 + FIPS 205 SLH-DSA-SHA2-128s), and cross-verifying
 *     hybrid transactions with real-time progress reporting.
 */

import { hexToBytes } from "../lib/crypto/bytes";
import type { Secp256k1SigMode, SlhDsaBackend } from "../lib/crypto/sigschemes";
import {
  type HybridSpendableUtxo,
  type SignedHybridTransaction,
  buildAndSignHybridTransaction,
} from "../lib/bch/transaction";
import {
  type DerivedHybridAccount,
  type HybridWalletConfig,
  deriveHybridAccount,
} from "../lib/wallet/derivation";

export interface SerializableUtxoInput {
  txid: string;
  vout: number;
  valueSat: string; // bigint as decimal string for structured clone safety
  height: number;
  address: string;
  lockingScriptHex: string;
  secpPrivKeyHex: string;
  secpPubKeyHex: string;
  slhdsaSecKeyHex: string;
  slhdsaPubKeyHex: string;
  compoundPubKeyHex: string;
  derivationPath: string;
}

export interface SerializableSignedTx {
  txid: string;
  rawHex: string;
  sizeBytes: number;
  totalInputSat: string;
  recipientAddress: string;
  recipientAmountSat: string;
  changeAddress: string | null;
  changeAmountSat: string;
  feeSat: string;
  effectiveFeeRate: number;
  totalSigCheckCost: number;
  inputs: Array<{
    index: number;
    txid: string;
    vout: number;
    valueSat: string;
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
  }>;
  outputs: Array<{
    index: number;
    valueSat: string;
    address: string;
    type: string;
    isChange: boolean;
  }>;
}

export type WorkerRequest =
  | {
      id: number;
      type: "derive";
      config: HybridWalletConfig;
      targets: Array<{ change: 0 | 1; index: number }>;
      slhdsaBackend: SlhDsaBackend;
    }
  | {
      id: number;
      type: "sign";
      utxos: SerializableUtxoInput[];
      recipientAddress: string;
      amountSat: string;
      sendMax: boolean;
      changeAddress?: string;
      feeRateSatPerByte: number;
      secpMode: Secp256k1SigMode;
      slhdsaBackend: SlhDsaBackend;
      deterministicSlhDsa: boolean;
      crossVerifyWithNoble: boolean;
    };

export type WorkerResponse =
  | {
      id: number;
      type: "progress";
      stage: string;
      fraction: number;
      detail?: string;
    }
  | {
      id: number;
      type: "derive_result";
      accounts: DerivedHybridAccount[];
    }
  | {
      id: number;
      type: "sign_result";
      tx: SerializableSignedTx;
    }
  | {
      id: number;
      type: "error";
      message: string;
    };

function serializeSignedTx(tx: SignedHybridTransaction): SerializableSignedTx {
  return {
    txid: tx.txid,
    rawHex: tx.rawHex,
    sizeBytes: tx.sizeBytes,
    totalInputSat: tx.totalInputSat.toString(),
    recipientAddress: tx.recipientAddress,
    recipientAmountSat: tx.recipientAmountSat.toString(),
    changeAddress: tx.changeAddress,
    changeAmountSat: tx.changeAmountSat.toString(),
    feeSat: tx.feeSat.toString(),
    effectiveFeeRate: tx.effectiveFeeRate,
    totalSigCheckCost: tx.totalSigCheckCost,
    inputs: tx.inputs.map((inp) => ({
      ...inp,
      valueSat: inp.valueSat.toString(),
    })),
    outputs: tx.outputs.map((out) => ({
      ...out,
      valueSat: out.valueSat.toString(),
    })),
  };
}

self.onmessage = (event: MessageEvent<WorkerRequest>) => {
  const req = event.data;
  try {
    if (req.type === "derive") {
      const accounts: DerivedHybridAccount[] = [];
      const total = req.targets.length;
      for (let i = 0; i < total; i++) {
        const { change, index } = req.targets[i];
        const progress: WorkerResponse = {
          id: req.id,
          type: "progress",
          stage: `Deriving ${change === 0 ? "receive" : "change"} #${index} (${i + 1}/${total})`,
          fraction: i / Math.max(total, 1),
        };
        self.postMessage(progress);
        accounts.push(deriveHybridAccount(req.config, change, index, req.slhdsaBackend));
      }
      const done: WorkerResponse = {
        id: req.id,
        type: "derive_result",
        accounts,
      };
      self.postMessage(done);
      return;
    }

    if (req.type === "sign") {
      const spendable: HybridSpendableUtxo[] = req.utxos.map((u) => ({
        txid: u.txid,
        vout: u.vout,
        valueSat: BigInt(u.valueSat),
        height: u.height,
        address: u.address,
        lockingScript: hexToBytes(u.lockingScriptHex),
        secpPrivKey: hexToBytes(u.secpPrivKeyHex),
        secpPubKey: hexToBytes(u.secpPubKeyHex),
        slhdsaSecKey: hexToBytes(u.slhdsaSecKeyHex),
        slhdsaPubKey: hexToBytes(u.slhdsaPubKeyHex),
        compoundPubKey: hexToBytes(u.compoundPubKeyHex),
        derivationPath: u.derivationPath,
      }));

      const signed = buildAndSignHybridTransaction({
        utxos: spendable,
        recipientAddress: req.recipientAddress,
        amountSat: BigInt(req.amountSat),
        sendMax: req.sendMax,
        changeAddress: req.changeAddress,
        feeRateSatPerByte: req.feeRateSatPerByte,
        secpMode: req.secpMode,
        slhdsaBackend: req.slhdsaBackend,
        deterministicSlhDsa: req.deterministicSlhDsa,
        crossVerifyWithNoble: req.crossVerifyWithNoble,
        onProgress: ({ inputIndex, totalInputs, stage, fraction }) => {
          const overall = (inputIndex + fraction) / Math.max(totalInputs, 1);
          const progress: WorkerResponse = {
            id: req.id,
            type: "progress",
            stage: `Input ${inputIndex + 1}/${totalInputs}: ${stage}`,
            fraction: overall,
          };
          self.postMessage(progress);
        },
      });

      const done: WorkerResponse = {
        id: req.id,
        type: "sign_result",
        tx: serializeSignedTx(signed),
      };
      self.postMessage(done);
    }
  } catch (err) {
    const errMsg: WorkerResponse = {
      id: req.id,
      type: "error",
      message: err instanceof Error ? err.message : String(err),
    };
    self.postMessage(errMsg);
  }
};
