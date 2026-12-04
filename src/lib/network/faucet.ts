/**
 * Typed REST client for the BCH PQ-Tempnet Faucet (`https://pq-faucet.pat.mn`).
 */

import { PQ_TEMPNET, explorerTxUrl } from "./config";

export interface FaucetStatus {
  spendable_tbch?: number;
  immature_tbch?: number;
  balance_tbch?: number;
  balance?: number;
  block_height?: number;
  height?: number;
  return_address?: string;
  upgrade13_active?: boolean;
  payout_default_tbch?: number;
  [key: string]: unknown;
}

export interface FaucetDripResult {
  txid: string;
  amount: number;
  satoshis: number;
  address: string;
  return_address: string;
  explorer_url: string;
}

export async function fetchFaucetStatus(
  baseUrl: string = PQ_TEMPNET.faucetBaseUrl
): Promise<FaucetStatus> {
  const res = await fetch(`${baseUrl}/api/status`, {
    method: "GET",
    headers: { Accept: "application/json" },
    cache: "no-store",
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data?.error || `Faucet status failed (${res.status})`);
  }
  return data as FaucetStatus;
}

export async function requestFaucetDrip(params: {
  address: string;
  amountTbch?: number;
  apiKey?: string;
  baseUrl?: string;
}): Promise<FaucetDripResult> {
  const {
    address,
    amountTbch = 0.1,
    apiKey,
    baseUrl = PQ_TEMPNET.faucetBaseUrl,
  } = params;

  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json",
  };
  if (apiKey && apiKey.trim()) {
    headers["X-API-Key"] = apiKey.trim();
  }

  const res = await fetch(`${baseUrl}/api/drip`, {
    method: "POST",
    headers,
    body: JSON.stringify({ address, amount: amountTbch }),
  });

  let data: Record<string, unknown>;
  try {
    data = (await res.json()) as Record<string, unknown>;
  } catch {
    throw new Error(`Faucet returned HTTP ${res.status}`);
  }

  if (!res.ok) {
    const msg =
      typeof data.error === "string"
        ? data.error
        : typeof data.message === "string"
          ? data.message
          : `Faucet request failed (HTTP ${res.status})`;
    throw new Error(msg);
  }

  const txid = String(data.txid || "");
  return {
    txid,
    amount: Number(data.amount ?? amountTbch),
    satoshis: Number(data.satoshis ?? Math.round(amountTbch * 1e8)),
    address: String(data.address ?? address),
    return_address: String(data.return_address ?? PQ_TEMPNET.faucetReturnAddress),
    explorer_url:
      typeof data.explorer_url === "string" ? data.explorer_url : explorerTxUrl(txid),
  };
}
