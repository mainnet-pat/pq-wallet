"use client";

import React, { useState } from "react";
import {
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Droplets,
  ExternalLink,
  Plus,
} from "lucide-react";
import type { DerivedHybridAccount } from "@/lib/wallet/derivation";
import type { FaucetDripResult, FaucetStatus } from "@/lib/network/faucet";
import type { FulcrumBalance, FulcrumHistoryItem, FulcrumUtxo } from "@/lib/network/fulcrum";
import { explorerAddressUrl, explorerTxUrl } from "@/lib/network/config";
import { formatMs, formatSatsToTbch, truncateMiddle } from "@/lib/format";

export interface EnrichedUtxo extends FulcrumUtxo {
  address: string;
  derivationPath: string;
  key: string;
}

interface ReceiveAndFaucetTabProps {
  accounts: DerivedHybridAccount[];
  balancesByAddr: Record<string, FulcrumBalance>;
  isDeriving: boolean;
  onDeriveNextReceive: () => void;
  faucetStatus: FaucetStatus | null;
  onRequestDrip: (params: {
    address: string;
    amountTbch: number;
    apiKey?: string;
  }) => Promise<FaucetDripResult>;
}

const DRIP_AMOUNTS = [0.05, 0.1, 0.5, 1.0];

export function ReceiveAndFaucetTab({
  accounts,
  balancesByAddr,
  isDeriving,
  onDeriveNextReceive,
  faucetStatus,
  onRequestDrip,
}: ReceiveAndFaucetTabProps) {
  const receiveAccounts = accounts.filter((a) => a.change === 0);
  const changeAccounts = accounts.filter((a) => a.change === 1);

  const [selectedAddr, setSelectedAddr] = useState<string>("");
  const [expandedKeyAddr, setExpandedKeyAddr] = useState<string | null>(null);
  const [copiedAddr, setCopiedAddr] = useState<string | null>(null);

  const [faucetAmount, setFaucetAmount] = useState<number>(0.1);
  const [apiKey, setApiKey] = useState<string>("");
  const [showApiKey, setShowApiKey] = useState<boolean>(false);
  const [dripping, setDripping] = useState<boolean>(false);
  const [dripResult, setDripResult] = useState<FaucetDripResult | null>(null);
  const [dripError, setDripError] = useState<string | null>(null);

  const activeAddr =
    selectedAddr && accounts.some((a) => a.cashAddr === selectedAddr)
      ? selectedAddr
      : receiveAccounts[0]?.cashAddr ?? "";

  const copyAddr = async (addr: string) => {
    try {
      await navigator.clipboard.writeText(addr);
      setCopiedAddr(addr);
      setTimeout(() => setCopiedAddr(null), 1500);
    } catch {
      // ignore
    }
  };

  const handleDrip = async () => {
    if (!activeAddr) return;
    setDripping(true);
    setDripError(null);
    setDripResult(null);
    try {
      const res = await onRequestDrip({
        address: activeAddr,
        amountTbch: faucetAmount,
        apiKey: apiKey.trim() || undefined,
      });
      setDripResult(res);
    } catch (err) {
      setDripError(err instanceof Error ? err.message : String(err));
    } finally {
      setDripping(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Faucet Drip Box */}
      <div className="rounded-xl border border-[#233152] bg-[#0e1526] p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Droplets className="h-4 w-4 text-[#00d18c]" />
            <h3 className="text-sm font-bold text-white">PQ-Tempnet Faucet</h3>
          </div>
          {typeof faucetStatus?.spendable_tbch === "number" && (
            <span className="font-mono text-[11px] text-[#8fa3c7]">
              Pool {faucetStatus.spendable_tbch.toFixed(0)} tBCH
            </span>
          )}
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-2">
          <div className="inline-flex rounded-lg border border-[#233152] bg-[#090e1a] p-0.5">
            {DRIP_AMOUNTS.map((amt) => (
              <button
                key={amt}
                type="button"
                onClick={() => setFaucetAmount(amt)}
                className={`rounded-md px-2.5 py-1 font-mono text-xs font-semibold transition ${
                  faucetAmount === amt
                    ? "bg-[#1f2d4d] text-white"
                    : "text-[#8fa3c7] hover:text-white"
                }`}
              >
                {amt} tBCH
              </button>
            ))}
          </div>

          <button
            type="button"
            disabled={dripping || !activeAddr}
            onClick={() => void handleDrip()}
            className="ml-auto inline-flex items-center gap-1.5 rounded-lg bg-[#00d18c] px-4 py-2 text-xs font-bold text-[#041310] hover:bg-[#1de6a3] disabled:opacity-50"
          >
            <Droplets className={`h-3.5 w-3.5 ${dripping ? "animate-bounce" : ""}`} />
            {dripping ? "Sending..." : `Get ${faucetAmount} tBCH`}
          </button>
        </div>

        <div className="mt-2.5 flex items-center justify-between text-[11px] text-[#8fa3c7]">
          <span className="truncate font-mono">To: {truncateMiddle(activeAddr, 20, 10)}</span>
          <button
            type="button"
            onClick={() => setShowApiKey((v) => !v)}
            className="shrink-0 hover:text-white"
          >
            {showApiKey ? "Hide API key" : "API key"}
          </button>
        </div>

        {showApiKey && (
          <input
            type="password"
            value={apiKey}
            onChange={(e) => setApiKey(e.target.value)}
            placeholder="Optional X-API-Key for pq-faucet.pat.mn"
            className="mt-2 w-full rounded-lg border border-[#233152] bg-[#090e1a] px-3 py-1.5 font-mono text-xs text-white placeholder-[#4b5f85]"
          />
        )}

        {dripResult && (
          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#00d18c]/40 bg-[#00d18c]/10 px-3 py-2 text-xs text-[#a7f3d0]">
            <span>Sent {dripResult.amount} tBCH</span>
            <a
              href={dripResult.explorer_url}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 font-semibold text-[#00d18c] underline"
            >
              View on pq-explorer.pat.mn
              <ExternalLink className="h-3 w-3" />
            </a>
          </div>
        )}

        {dripError && (
          <div className="mt-3 rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-200">
            {dripError}
          </div>
        )}
      </div>

      {/* Derived Hybrid Addresses */}
      <div>
        <div className="mb-2.5 flex items-center justify-between">
          <h3 className="text-xs font-bold uppercase tracking-wider text-[#8fa3c7]">
            Derived Hybrid Addresses ({accounts.length})
          </h3>
          <button
            type="button"
            disabled={isDeriving}
            onClick={onDeriveNextReceive}
            className="inline-flex items-center gap-1 text-xs font-semibold text-[#00d18c] hover:underline disabled:opacity-50"
          >
            <Plus className="h-3.5 w-3.5" />
            Derive Next
          </button>
        </div>

        <div className="space-y-2">
          {[...receiveAccounts, ...changeAccounts].map((acct) => {
            const bal = balancesByAddr[acct.cashAddr];
            const totalSat = BigInt((bal?.confirmed ?? 0) + (bal?.unconfirmed ?? 0));
            const isSelected = activeAddr === acct.cashAddr;
            const isExpanded = expandedKeyAddr === acct.cashAddr;

            return (
              <div
                key={acct.cashAddr}
                className={`rounded-xl border transition ${
                  isSelected
                    ? "border-[#00d18c]/45 bg-[#0e1526]"
                    : "border-[#233152] bg-[#0e1526]/60 hover:border-[#344978]"
                }`}
              >
                <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => setSelectedAddr(acct.cashAddr)}
                        className="text-xs font-bold text-white hover:text-[#00d18c]"
                      >
                        {acct.change === 0 ? `Receive #${acct.index}` : `Change #${acct.index}`}
                      </button>
                      <span className="font-mono text-[10px] text-[#64748b]">
                        {acct.derivationPath}
                      </span>
                      <button
                        type="button"
                        onClick={() => setExpandedKeyAddr(isExpanded ? null : acct.cashAddr)}
                        className="inline-flex items-center gap-0.5 text-[11px] text-[#c4b5fd] hover:underline"
                      >
                        {isExpanded ? (
                          <ChevronDown className="h-3 w-3" />
                        ) : (
                          <ChevronRight className="h-3 w-3" />
                        )}
                        66B key
                      </button>
                    </div>
                    <div className="mt-0.5 flex items-center gap-1.5">
                      <span className="truncate font-mono text-xs text-[#cbd5e1]">
                        {acct.cashAddr}
                      </span>
                      <button
                        type="button"
                        onClick={() => copyAddr(acct.cashAddr)}
                        className="shrink-0 text-[#8fa3c7] hover:text-[#00d18c]"
                        title="Copy address"
                      >
                        {copiedAddr === acct.cashAddr ? (
                          <Check className="h-3.5 w-3.5 text-[#00d18c]" />
                        ) : (
                          <Copy className="h-3.5 w-3.5" />
                        )}
                      </button>
                      <a
                        href={explorerAddressUrl(acct.cashAddr)}
                        target="_blank"
                        rel="noreferrer"
                        className="shrink-0 text-[#8fa3c7] hover:text-[#00d18c]"
                        title="View on pq-explorer.pat.mn"
                      >
                        <ExternalLink className="h-3.5 w-3.5" />
                      </a>
                    </div>
                  </div>

                  <div className="shrink-0 text-right font-mono text-xs font-bold text-white">
                    {formatSatsToTbch(totalSat)}
                    <span className="ml-1 text-[10px] font-normal text-[#8fa3c7]">tBCH</span>
                  </div>
                </div>

                {isExpanded && (
                  <div className="space-y-1.5 border-t border-[#233152] bg-[#090e1a] px-3.5 py-2.5 font-mono text-[11px]">
                    <div>
                      <span className="text-[#8fa3c7]">secp256k1 (33B): </span>
                      <span className="break-all text-[#6ee7b7]">{acct.secpPubKeyHex}</span>
                    </div>
                    <div>
                      <span className="text-[#8fa3c7]">SLH-DSA (0x08 + 32B): </span>
                      <span className="font-bold text-amber-300">08</span>
                      <span className="break-all text-[#c4b5fd]">{acct.slhdsaPubKeyHex}</span>
                    </div>
                    <div>
                      <span className="text-[#8fa3c7]">HASH160: </span>
                      <span className="break-all text-[#93c5fd]">{acct.hash160Hex}</span>
                    </div>
                    <div className="text-[10px] text-[#64748b]">
                      Keygen time: {formatMs(acct.keygenMs)}
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}

interface ActivityAndUtxosTabProps {
  utxos: EnrichedUtxo[];
  selectedUtxoKeys: Set<string>;
  onToggleUtxo: (key: string) => void;
  onClearUtxoSelection: () => void;
  history: Array<FulcrumHistoryItem & { address: string }>;
}

export function ActivityAndUtxosTab({
  utxos,
  selectedUtxoKeys,
  onToggleUtxo,
  onClearUtxoSelection,
  history,
}: ActivityAndUtxosTabProps) {
  return (
    <div className="space-y-5">
      {/* UTXOs */}
      <div>
        <div className="mb-2 flex items-center justify-between">
          <h3 className="text-xs font-bold uppercase tracking-wider text-[#8fa3c7]">
            Spendable UTXOs ({utxos.length})
          </h3>
          {selectedUtxoKeys.size > 0 && (
            <button
              type="button"
              onClick={onClearUtxoSelection}
              className="text-xs text-[#c4b5fd] hover:underline"
            >
              Clear {selectedUtxoKeys.size} selected (use auto)
            </button>
          )}
        </div>

        {utxos.length === 0 ? (
          <div className="rounded-xl border border-dashed border-[#233152] bg-[#0e1526] p-6 text-center text-xs text-[#8fa3c7]">
            No UTXOs yet. Use the Faucet tab to get test coins.
          </div>
        ) : (
          <div className="divide-y divide-[#233152]/70 rounded-xl border border-[#233152] bg-[#0e1526]">
            {utxos.map((u) => {
              const checked = selectedUtxoKeys.has(u.key);
              return (
                <label
                  key={u.key}
                  className="flex cursor-pointer items-center justify-between gap-3 px-3.5 py-2.5 text-xs hover:bg-[#131c33]"
                >
                  <div className="flex min-w-0 items-center gap-2.5">
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => onToggleUtxo(u.key)}
                      className="h-3.5 w-3.5 accent-[#00d18c]"
                    />
                    <div className="min-w-0">
                      <a
                        href={explorerTxUrl(u.tx_hash)}
                        target="_blank"
                        rel="noreferrer"
                        onClick={(e) => e.stopPropagation()}
                        className="font-mono text-[#00d18c] hover:underline"
                      >
                        {truncateMiddle(u.tx_hash, 12, 8)}:{u.tx_pos}
                      </a>
                      <div className="text-[11px] text-[#64748b]">
                        {u.derivationPath} · {u.height > 0 ? `Block #${u.height}` : "Mempool"}
                      </div>
                    </div>
                  </div>
                  <div className="shrink-0 text-right font-mono">
                    <div className="font-bold text-white">{formatSatsToTbch(u.value)} tBCH</div>
                    <div className="text-[10px] text-[#8fa3c7]">
                      {u.value.toLocaleString()} sat
                    </div>
                  </div>
                </label>
              );
            })}
          </div>
        )}
      </div>

      {/* History */}
      <div>
        <h3 className="mb-2 text-xs font-bold uppercase tracking-wider text-[#8fa3c7]">
          Transaction History ({history.length})
        </h3>
        {history.length === 0 ? (
          <div className="rounded-xl border border-dashed border-[#233152] bg-[#0e1526] p-5 text-center text-xs text-[#8fa3c7]">
            No transactions yet.
          </div>
        ) : (
          <div className="divide-y divide-[#233152]/70 rounded-xl border border-[#233152] bg-[#0e1526]">
            {history.slice(0, 20).map((h) => (
              <div
                key={`${h.tx_hash}-${h.address}`}
                className="flex items-center justify-between gap-2 px-3.5 py-2.5 font-mono text-xs"
              >
                <a
                  href={explorerTxUrl(h.tx_hash)}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1.5 text-[#00d18c] hover:underline"
                >
                  {truncateMiddle(h.tx_hash, 16, 10)}
                  <ExternalLink className="h-3 w-3" />
                </a>
                <span className="text-[11px] text-[#8fa3c7]">
                  {h.height > 0 ? `#${h.height}` : "Unconfirmed"}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
