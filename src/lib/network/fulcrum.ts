/**
 * Thin typed Electrum Cash client backed by `@rpckit/websocket/electrum-cash`
 * connecting to `wss://pq-fulcrum.pat.mn/`.
 */

import { webSocket } from "@rpckit/websocket/electrum-cash";
import type { ElectrumCashSchema } from "@rpckit/core/electrum-cash";
import type { Unsubscribe, WebSocketTransport } from "@rpckit/core";
import { PQ_TEMPNET } from "./config";

export interface FulcrumUtxo {
  height: number;
  tx_hash: string;
  tx_pos: number;
  value: number;
  token_data?: {
    amount: string;
    category: string;
    nft?: {
      capability: "none" | "minting" | "mutable";
      commitment: string;
    };
  };
}

export interface FulcrumBalance {
  confirmed: number;
  unconfirmed: number;
}

export interface FulcrumHistoryItem {
  height: number;
  tx_hash: string;
}

export interface FulcrumHeaderTip {
  height: number;
  hex: string;
}

export type FulcrumTransport = WebSocketTransport<ElectrumCashSchema>;

/**
 * Create a new `@rpckit/websocket/electrum-cash` transport for `wss://pq-fulcrum.pat.mn/`.
 * Handshake (`server.version`), `server.ping` keep-alive, reconnect, and subscription
 * restoration are all handled automatically by rpckit.
 */
export function createFulcrumTransport(
  url: string = PQ_TEMPNET.fulcrumWssUrl
): FulcrumTransport {
  return webSocket<ElectrumCashSchema>(url, {
    clientName: "pq-wallet-demo",
    protocolVersion: "1.5",
    keepAlive: 30_000,
    timeout: 20_000,
    connectTimeout: 10_000,
    reconnect: {
      delay: 1500,
      attempts: 10,
    },
  });
}

let sharedTransport: FulcrumTransport | null = null;

export function getSharedFulcrumTransport(): FulcrumTransport {
  if (!sharedTransport) {
    sharedTransport = createFulcrumTransport(PQ_TEMPNET.fulcrumWssUrl);
  }
  return sharedTransport;
}

export async function closeSharedFulcrumTransport(): Promise<void> {
  if (sharedTransport) {
    const t = sharedTransport;
    sharedTransport = null;
    await t.close();
  }
}

export async function fetchBlockTip(
  transport: FulcrumTransport = getSharedFulcrumTransport()
): Promise<FulcrumHeaderTip> {
  return transport.request("blockchain.headers.get_tip", []);
}

export async function fetchAddressBalance(
  address: string,
  transport: FulcrumTransport = getSharedFulcrumTransport()
): Promise<FulcrumBalance> {
  return transport.request("blockchain.address.get_balance", [address]);
}

export async function fetchAddressUtxos(
  address: string,
  transport: FulcrumTransport = getSharedFulcrumTransport()
): Promise<FulcrumUtxo[]> {
  return transport.request("blockchain.address.listunspent", [address]);
}

export async function fetchAddressHistory(
  address: string,
  transport: FulcrumTransport = getSharedFulcrumTransport()
): Promise<FulcrumHistoryItem[]> {
  return transport.request("blockchain.address.get_history", [address]);
}

export async function fetchRawTransaction(
  txid: string,
  transport: FulcrumTransport = getSharedFulcrumTransport()
): Promise<string> {
  const res = await transport.request("blockchain.transaction.get", [txid, false]);
  if (typeof res !== "string") {
    throw new Error("Unexpected non-hex transaction response");
  }
  return res;
}

export async function broadcastRawTransaction(
  rawTxHex: string,
  transport: FulcrumTransport = getSharedFulcrumTransport()
): Promise<string> {
  return transport.request("blockchain.transaction.broadcast", [rawTxHex]);
}

export async function subscribeBlockHeaders(
  onTip: (tip: FulcrumHeaderTip) => void,
  transport: FulcrumTransport = getSharedFulcrumTransport()
): Promise<Unsubscribe> {
  return transport.subscribe("blockchain.headers.subscribe", [], (data) => {
    const first = Array.isArray(data) ? data[0] : data;
    if (first && typeof first === "object" && "height" in first && "hex" in first) {
      onTip(first as FulcrumHeaderTip);
    }
  });
}

export async function subscribeAddress(
  address: string,
  onStatusChange: (status: string | null) => void,
  transport: FulcrumTransport = getSharedFulcrumTransport()
): Promise<Unsubscribe> {
  return transport.subscribe("blockchain.address.subscribe", [address], (data) => {
    const status = Array.isArray(data) ? data[1] ?? data[0] : data;
    onStatusChange(typeof status === "string" ? status : null);
  });
}
