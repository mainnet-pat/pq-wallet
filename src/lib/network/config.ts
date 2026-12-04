/**
 * BCH PQ-Tempnet (Upgrade 13 / CHIP-2026-06 + CHIP-2025-03 1-min blocks)
 * network endpoints and explorer URL helpers.
 */

export const PQ_TEMPNET = {
  name: "BCH PQ-Tempnet",
  subtitle: "CHIP-2026-06 Hybrid Signatures · 1-min blocks",
  ticker: "tBCH",
  cashAddrPrefix: "bchtest" as const,
  fulcrumWssUrl: "wss://pq-fulcrum.pat.mn/",
  fulcrumHttpUrl: "https://pq-fulcrum.pat.mn/",
  faucetBaseUrl: "https://pq-faucet.pat.mn",
  faucetReturnAddress: "bchtest:qr2rt0p606kn8zr6esslrhexffgtt4xl6cak8hn3lp",
  explorerBaseUrl: "https://pq-explorer.pat.mn",
} as const;

export function explorerTxUrl(txid: string): string {
  return `${PQ_TEMPNET.explorerBaseUrl}/tx/${txid}`;
}

export function explorerAddressUrl(address: string): string {
  return `${PQ_TEMPNET.explorerBaseUrl}/address/${address}`;
}

export function explorerBlockUrl(heightOrHash: string | number): string {
  return `${PQ_TEMPNET.explorerBaseUrl}/block/${heightOrHash}`;
}
