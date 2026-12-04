/**
 * Typed Promise client for the PQ crypto Web Worker.
 * Keeps keygen and SLH-DSA-SHA2-128s signing completely off the UI thread.
 */

import type { Secp256k1SigMode, SlhDsaBackend } from "../crypto/sigschemes";
import type { DerivedHybridAccount, HybridWalletConfig } from "./derivation";
import type {
  SerializableSignedTx,
  SerializableUtxoInput,
  WorkerRequest,
  WorkerResponse,
} from "../../workers/pq-wallet.worker";

export type { SerializableSignedTx, SerializableUtxoInput };

export interface CryptoProgressEvent {
  stage: string;
  fraction: number;
}

class PqCryptoWorkerClient {
  private worker: Worker | null = null;
  private nextId = 1;
  private pending = new Map<
    number,
    {
      resolve: (value: unknown) => void;
      reject: (err: Error) => void;
      onProgress?: (p: CryptoProgressEvent) => void;
    }
  >();

  private ensureWorker(): Worker {
    if (!this.worker) {
      this.worker = new Worker(
        new URL("../../workers/pq-wallet.worker.ts", import.meta.url),
        { type: "module" }
      );
      this.worker.onmessage = (event: MessageEvent<WorkerResponse>) => {
        const msg = event.data;
        const entry = this.pending.get(msg.id);
        if (!entry) return;

        if (msg.type === "progress") {
          entry.onProgress?.({ stage: msg.stage, fraction: msg.fraction });
          return;
        }
        this.pending.delete(msg.id);
        if (msg.type === "error") {
          entry.reject(new Error(msg.message));
        } else if (msg.type === "derive_result") {
          entry.resolve(msg.accounts);
        } else if (msg.type === "sign_result") {
          entry.resolve(msg.tx);
        }
      };
      this.worker.onerror = (err) => {
        const error = new Error(err.message || "PQ crypto worker crashed");
        for (const [, entry] of this.pending) {
          entry.reject(error);
        }
        this.pending.clear();
        this.worker?.terminate();
        this.worker = null;
      };
    }
    return this.worker;
  }

  deriveAccounts(
    config: HybridWalletConfig,
    targets: Array<{ change: 0 | 1; index: number }>,
    slhdsaBackend: SlhDsaBackend = "fast",
    onProgress?: (p: CryptoProgressEvent) => void
  ): Promise<DerivedHybridAccount[]> {
    const id = this.nextId++;
    const worker = this.ensureWorker();
    return new Promise<DerivedHybridAccount[]>((resolve, reject) => {
      this.pending.set(id, {
        resolve: resolve as (v: unknown) => void,
        reject,
        onProgress,
      });
      const req: WorkerRequest = {
        id,
        type: "derive",
        config,
        targets,
        slhdsaBackend,
      };
      worker.postMessage(req);
    });
  }

  signTransaction(
    params: {
      utxos: SerializableUtxoInput[];
      recipientAddress: string;
      amountSat: bigint;
      sendMax: boolean;
      changeAddress?: string;
      feeRateSatPerByte: number;
      secpMode: Secp256k1SigMode;
      slhdsaBackend: SlhDsaBackend;
      deterministicSlhDsa: boolean;
      crossVerifyWithNoble: boolean;
    },
    onProgress?: (p: CryptoProgressEvent) => void
  ): Promise<SerializableSignedTx> {
    const id = this.nextId++;
    const worker = this.ensureWorker();
    return new Promise<SerializableSignedTx>((resolve, reject) => {
      this.pending.set(id, {
        resolve: resolve as (v: unknown) => void,
        reject,
        onProgress,
      });
      const req: WorkerRequest = {
        id,
        type: "sign",
        utxos: params.utxos,
        recipientAddress: params.recipientAddress,
        amountSat: params.amountSat.toString(),
        sendMax: params.sendMax,
        changeAddress: params.changeAddress,
        feeRateSatPerByte: params.feeRateSatPerByte,
        secpMode: params.secpMode,
        slhdsaBackend: params.slhdsaBackend,
        deterministicSlhDsa: params.deterministicSlhDsa,
        crossVerifyWithNoble: params.crossVerifyWithNoble,
      };
      worker.postMessage(req);
    });
  }

  dispose(): void {
    this.worker?.terminate();
    this.worker = null;
    this.pending.clear();
  }
}

let singleton: PqCryptoWorkerClient | null = null;

export function getPqCryptoWorker(): PqCryptoWorkerClient {
  if (!singleton) {
    singleton = new PqCryptoWorkerClient();
  }
  return singleton;
}
