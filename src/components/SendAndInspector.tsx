"use client";

import React, { useMemo, useState } from "react";
import {
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  Radio,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import type { DerivedHybridAccount } from "@/lib/wallet/derivation";
import type { Secp256k1SigMode } from "@/lib/crypto/sigschemes";
import {
  HYBRID_SIGCHECK_COST,
  estimateHybridTxSize,
} from "@/lib/crypto/sigschemes";
import { decodeAddress } from "@/lib/bch/cashaddr";
import { PQ_TEMPNET } from "@/lib/network/config";
import type { SerializableSignedTx } from "@/lib/wallet/worker-client";
import type { EnrichedUtxo } from "./AddressesAndFaucet";
import { formatMs, formatSatsToTbch, parseTbchToSats, truncateMiddle } from "@/lib/format";

export interface BroadcastReceipt {
  txid: string;
  explorerUrl: string;
  broadcastAt: number;
  sizeBytes: number;
  feeSat: string;
  recipientAddress: string;
  recipientAmountSat: string;
  confirmedHeight: number | null;
}

interface SendTabProps {
  accounts: DerivedHybridAccount[];
  utxos: EnrichedUtxo[];
  selectedUtxoKeys: Set<string>;
  isSigning: boolean;
  signProgress: { stage: string; fraction: number } | null;
  signedTx: SerializableSignedTx | null;
  onClearSignedTx: () => void;
  onSignTransaction: (params: {
    recipientAddress: string;
    amountSat: bigint;
    sendMax: boolean;
    changeAddress?: string;
    feeRateSatPerByte: number;
    secpMode: Secp256k1SigMode;
    deterministicSlhDsa: boolean;
    crossVerifyWithNoble: boolean;
  }) => Promise<void>;
  isBroadcasting: boolean;
  onBroadcastSignedTx: () => Promise<void>;
  latestReceipt: BroadcastReceipt | null;
  signError: string | null;
  broadcastError: string | null;
}

export function SendTab({
  accounts,
  utxos,
  selectedUtxoKeys,
  isSigning,
  signProgress,
  signedTx,
  onClearSignedTx,
  onSignTransaction,
  isBroadcasting,
  onBroadcastSignedTx,
  latestReceipt,
  signError,
  broadcastError,
}: SendTabProps) {
  const receiveAccounts = accounts.filter((a) => a.change === 0);
  const changeAccounts = accounts.filter((a) => a.change === 1);
  const defaultChange = changeAccounts[0]?.cashAddr ?? receiveAccounts[0]?.cashAddr ?? "";

  const [recipient, setRecipient] = useState<string>(PQ_TEMPNET.faucetReturnAddress);
  const [amountInput, setAmountInput] = useState<string>("0.01");
  const [sendMax, setSendMax] = useState<boolean>(false);
  const [secpMode, setSecpMode] = useState<Secp256k1SigMode>("schnorr");
  const [feeRate, setFeeRate] = useState<string>("1.1");
  const [changeAddr, setChangeAddr] = useState<string>("");
  const [deterministicSlhDsa, setDeterministicSlhDsa] = useState<boolean>(false);
  const [crossVerifyWithNoble, setCrossVerifyWithNoble] = useState<boolean>(true);
  const [showAdvanced, setShowAdvanced] = useState<boolean>(false);
  const [showWireDetails, setShowWireDetails] = useState<boolean>(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const effectiveChangeAddr =
    changeAddr && accounts.some((a) => a.cashAddr === changeAddr)
      ? changeAddr
      : defaultChange;

  const activePool = useMemo(() => {
    if (selectedUtxoKeys.size > 0) {
      return utxos.filter((u) => selectedUtxoKeys.has(u.key));
    }
    return utxos;
  }, [utxos, selectedUtxoKeys]);

  const poolTotalSat = useMemo(
    () => activePool.reduce((acc, u) => acc + BigInt(u.value), 0n),
    [activePool]
  );

  const parsedRecipient = useMemo(() => {
    if (!recipient.trim()) return { ok: false as const, error: "" };
    try {
      const dec = decodeAddress(recipient.trim(), "bchtest");
      if (!dec.isTestnet) {
        return { ok: false as const, error: "PQ-Tempnet requires a bchtest: address" };
      }
      return { ok: true as const, decoded: dec };
    } catch (e) {
      return { ok: false as const, error: e instanceof Error ? e.message : "Invalid address" };
    }
  }, [recipient]);

  const parsedAmountSat = useMemo(
    () => (sendMax ? 0n : parseTbchToSats(amountInput)),
    [amountInput, sendMax]
  );

  const feeRateNum = Math.max(1, Number(feeRate) || 1.1);

  const estimate = useMemo(() => {
    if (activePool.length === 0) return null;
    const estInputs = sendMax ? Math.min(activePool.length, 12) : 1;
    const outLens = sendMax
      ? [parsedRecipient.ok ? parsedRecipient.decoded.lockingScript.length : 25]
      : [parsedRecipient.ok ? parsedRecipient.decoded.lockingScript.length : 25, 25];
    const sizeBytes = estimateHybridTxSize(estInputs, outLens, secpMode);
    const feeSat = BigInt(Math.ceil(sizeBytes * feeRateNum));
    const maxSendableSat = poolTotalSat > feeSat ? poolTotalSat - feeSat : 0n;
    return {
      sizeBytes,
      feeSat,
      sigChecks: estInputs * HYBRID_SIGCHECK_COST,
      maxSendableSat,
    };
  }, [activePool.length, sendMax, parsedRecipient, secpMode, feeRateNum, poolTotalSat]);

  const copyText = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1500);
    } catch {
      // ignore
    }
  };

  const handleSign = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!parsedRecipient.ok) return;
    if (!sendMax && (parsedAmountSat === null || parsedAmountSat < 546n)) return;

    await onSignTransaction({
      recipientAddress: recipient.trim(),
      amountSat: parsedAmountSat ?? 0n,
      sendMax,
      changeAddress: sendMax ? undefined : effectiveChangeAddr || undefined,
      feeRateSatPerByte: feeRateNum,
      secpMode,
      deterministicSlhDsa,
      crossVerifyWithNoble,
    });
  };

  // Review & Broadcast state (clean focused step after signing)
  if (signedTx) {
    const inp0 = signedTx.inputs[0];
    return (
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-[#00d18c]" />
            <h3 className="text-sm font-bold text-white">Signed &amp; Verified — Ready to Broadcast</h3>
          </div>
          <button
            type="button"
            disabled={isBroadcasting}
            onClick={onClearSignedTx}
            className="text-xs text-[#8fa3c7] hover:text-white"
          >
            Edit
          </button>
        </div>

        <div className="space-y-2 rounded-xl border border-[#233152] bg-[#0e1526] p-4 text-xs">
          <div className="flex justify-between gap-4">
            <span className="text-[#8fa3c7]">Sending</span>
            <span className="font-mono font-bold text-white">
              {formatSatsToTbch(BigInt(signedTx.recipientAmountSat))} tBCH
            </span>
          </div>
          <div className="flex justify-between gap-4">
            <span className="text-[#8fa3c7]">To</span>
            <span className="truncate font-mono text-[#cbd5e1]">
              {truncateMiddle(signedTx.recipientAddress, 18, 10)}
            </span>
          </div>
          {signedTx.changeAddress && (
            <div className="flex justify-between gap-4">
              <span className="text-[#8fa3c7]">Hybrid Change</span>
              <span className="font-mono text-[#cbd5e1]">
                {formatSatsToTbch(BigInt(signedTx.changeAmountSat))} tBCH
              </span>
            </div>
          )}
          <div className="flex justify-between gap-4 border-t border-[#233152] pt-2">
            <span className="text-[#8fa3c7]">Wire Size · Fee</span>
            <span className="font-mono text-[#00d18c]">
              {signedTx.sizeBytes.toLocaleString()} B · {Number(signedTx.feeSat).toLocaleString()} sat
            </span>
          </div>
          <div className="flex justify-between gap-4">
            <span className="text-[#8fa3c7]">Hybrid Proof</span>
            <span className="font-mono text-[#ddd6fe]">
              {inp0.secpAlgorithm} ({formatMs(inp0.secpSignMs)}) + SLH-DSA ({formatMs(inp0.slhdsaSignMs)}) ·{" "}
              {signedTx.totalSigCheckCost} sigchecks
              {inp0.nobleCrossVerified ? " · @noble ✓" : ""}
            </span>
          </div>
        </div>

        {/* Collapsible CHIP-2026-06 Wire Anatomy & Raw Hex */}
        <div>
          <button
            type="button"
            onClick={() => setShowWireDetails((v) => !v)}
            className="text-xs text-[#8fa3c7] hover:text-white"
          >
            {showWireDetails
              ? "▾ Hide CHIP-2026-06 scriptSig & raw hex"
              : "▸ Inspect CHIP-2026-06 scriptSig & raw hex"}
          </button>

          {showWireDetails && (
            <div className="mt-2 space-y-2">
              <pre className="overflow-x-auto rounded-lg border border-[#233152] bg-[#090e1a] p-3 text-[11px] leading-relaxed text-[#cbd5e1]">
{`TXID: ${signedTx.txid}
scriptSig (${inp0.scriptSigBytes.toLocaleString()} B <= 10,000 B cap)
├─ compound sig (${inp0.compoundSigElementBytes.toLocaleString()} B) = frame(${inp0.secpAlgorithm} ${inp0.secpSigBytes}B) || SLH-DSA-128s (${inp0.slhdsaSigBytes}B) || 0x41
└─ compound key (${inp0.compoundPubKeyBytes} B)   = secp256k1 (33B) || 0x08 || SLH-DSA (32B)`}
              </pre>
              <div className="flex justify-end">
                <button
                  type="button"
                  onClick={() => copyText("raw-hex", signedTx.rawHex)}
                  className="inline-flex items-center gap-1 text-xs text-[#00d18c] hover:underline"
                >
                  {copiedKey === "raw-hex" ? (
                    <>
                      <Check className="h-3 w-3" /> Copied Raw Hex
                    </>
                  ) : (
                    <>
                      <Copy className="h-3 w-3" /> Copy Raw Hex ({signedTx.sizeBytes.toLocaleString()} B)
                    </>
                  )}
                </button>
              </div>
            </div>
          )}
        </div>

        {broadcastError && (
          <div className="rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-200">
            {broadcastError}
          </div>
        )}

        <button
          type="button"
          disabled={isBroadcasting}
          onClick={() => void onBroadcastSignedTx()}
          className="flex w-full items-center justify-center gap-2 rounded-xl bg-[#00d18c] px-4 py-3 text-sm font-bold text-[#041310] transition hover:bg-[#1ee8a4] disabled:opacity-50"
        >
          <Radio className={`h-4 w-4 ${isBroadcasting ? "animate-ping" : ""}`} />
          {isBroadcasting ? "Submitting to pq-fulcrum.pat.mn..." : "Broadcast to pq-fulcrum.pat.mn"}
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Latest Broadcast Confirmation Card */}
      {latestReceipt && (
        <div className="rounded-xl border border-[#00d18c]/45 bg-[#00d18c]/10 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <CheckCircle2 className="h-4 w-4 shrink-0 text-[#00d18c]" />
              <span className="text-sm font-bold text-white">Transaction Broadcast</span>
              <span className="rounded-full bg-[#090e1a]/70 px-2 py-0.5 font-mono text-[10px] text-[#a7f3d0]">
                {latestReceipt.confirmedHeight
                  ? `Block #${latestReceipt.confirmedHeight}`
                  : "In Mempool"}
              </span>
            </div>
            <a
              href={latestReceipt.explorerUrl}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 rounded-lg bg-[#00d18c] px-3 py-1.5 text-xs font-bold text-[#041310] hover:bg-[#1ee8a4]"
            >
              View on pq-explorer.pat.mn
              <ExternalLink className="h-3.5 w-3.5" />
            </a>
          </div>
          <div className="mt-2 flex items-center justify-between gap-2 font-mono text-[11px] text-[#a7f3d0]">
            <span className="truncate">{latestReceipt.txid}</span>
            <button
              type="button"
              onClick={() => copyText("receipt-txid", latestReceipt.txid)}
              className="shrink-0 hover:text-white"
            >
              {copiedKey === "receipt-txid" ? (
                <Check className="h-3.5 w-3.5" />
              ) : (
                <Copy className="h-3.5 w-3.5" />
              )}
            </button>
          </div>
        </div>
      )}

      <form onSubmit={handleSign} className="space-y-4">
        {/* Recipient */}
        <div>
          <div className="mb-1 flex items-center justify-between text-xs">
            <label className="font-semibold text-[#8fa3c7]">Recipient Address</label>
            <div className="flex items-center gap-2.5 text-[11px]">
              <button
                type="button"
                onClick={() => setRecipient(PQ_TEMPNET.faucetReturnAddress)}
                className="text-[#00d18c] hover:underline"
              >
                Faucet return
              </button>
              {receiveAccounts[1] && (
                <button
                  type="button"
                  onClick={() => setRecipient(receiveAccounts[1].cashAddr)}
                  className="text-[#c4b5fd] hover:underline"
                >
                  Own Receive #1
                </button>
              )}
            </div>
          </div>
          <input
            type="text"
            value={recipient}
            onChange={(e) => setRecipient(e.target.value)}
            placeholder="bchtest:q..."
            className="w-full rounded-xl border border-[#233152] bg-[#090e1a] px-3.5 py-2.5 font-mono text-xs text-white placeholder-[#4b5f85] focus:border-[#00d18c] focus:outline-none"
          />
          {recipient.trim() && !parsedRecipient.ok && parsedRecipient.error && (
            <p className="mt-1 text-[11px] text-red-300">{parsedRecipient.error}</p>
          )}
        </div>

        {/* Amount */}
        <div>
          <div className="mb-1 flex items-center justify-between text-xs">
            <label className="font-semibold text-[#8fa3c7]">Amount (tBCH)</label>
            <button
              type="button"
              onClick={() => setSendMax((v) => !v)}
              className={`rounded-md px-2 py-0.5 text-[11px] font-semibold transition ${
                sendMax
                  ? "bg-[#00d18c]/20 text-[#6ee7b7]"
                  : "bg-[#19233d] text-[#8fa3c7] hover:text-white"
              }`}
            >
              {sendMax ? "Max active" : "Use Max"}
            </button>
          </div>
          <input
            type="text"
            disabled={sendMax}
            value={sendMax && estimate ? formatSatsToTbch(estimate.maxSendableSat) : amountInput}
            onChange={(e) => setAmountInput(e.target.value)}
            placeholder="0.01"
            className="w-full rounded-xl border border-[#233152] bg-[#090e1a] px-3.5 py-2.5 font-mono text-sm text-white disabled:opacity-60 focus:border-[#00d18c] focus:outline-none"
          />
        </div>

        {/* Quiet 1-line fee & sigcheck estimate + Advanced toggle */}
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-[#8fa3c7]">
          {estimate ? (
            <span className="font-mono text-[11px]">
              ~{(estimate.sizeBytes / 1000).toFixed(1)} KB · fee ~{estimate.feeSat.toLocaleString()}{" "}
              sat · {estimate.sigChecks} sigchecks
              {selectedUtxoKeys.size > 0 ? ` · ${selectedUtxoKeys.size} UTXO(s)` : ""}
            </span>
          ) : (
            <span className="text-[11px]">No spendable UTXOs yet — use Receive / Faucet first</span>
          )}
          <button
            type="button"
            onClick={() => setShowAdvanced((v) => !v)}
            className="text-[11px] hover:text-white"
          >
            {showAdvanced ? "▾ Options" : "▸ Options"}
          </button>
        </div>

        {showAdvanced && (
          <div className="space-y-3 rounded-xl border border-[#233152] bg-[#0e1526] p-3.5 text-xs">
            <div className="grid gap-3 sm:grid-cols-3">
              <div>
                <label className="mb-1 block text-[#8fa3c7]">secp256k1 Leg</label>
                <select
                  value={secpMode}
                  onChange={(e) => setSecpMode(e.target.value as Secp256k1SigMode)}
                  className="w-full rounded-lg border border-[#233152] bg-[#090e1a] px-2.5 py-1.5 text-xs text-white"
                >
                  <option value="schnorr">BCH Schnorr (64 B)</option>
                  <option value="ecdsa">DER ECDSA (~71 B)</option>
                </select>
              </div>
              <div>
                <label className="mb-1 block text-[#8fa3c7]">Fee Rate (sat/B)</label>
                <input
                  type="number"
                  step="0.05"
                  min="1"
                  value={feeRate}
                  onChange={(e) => setFeeRate(e.target.value)}
                  className="w-full rounded-lg border border-[#233152] bg-[#090e1a] px-2.5 py-1.5 font-mono text-xs text-white"
                />
              </div>
              <div>
                <label className="mb-1 block text-[#8fa3c7]">Change Address</label>
                <select
                  disabled={sendMax}
                  value={effectiveChangeAddr}
                  onChange={(e) => setChangeAddr(e.target.value)}
                  className="w-full rounded-lg border border-[#233152] bg-[#090e1a] px-2.5 py-1.5 font-mono text-xs text-white disabled:opacity-50"
                >
                  {changeAccounts.map((a) => (
                    <option key={a.cashAddr} value={a.cashAddr}>
                      Change #{a.index}
                    </option>
                  ))}
                  {receiveAccounts.map((a) => (
                    <option key={a.cashAddr} value={a.cashAddr}>
                      Receive #{a.index}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="flex flex-wrap gap-4 pt-1 text-[11px] text-[#cbd5e1]">
              <label className="inline-flex cursor-pointer items-center gap-1.5">
                <input
                  type="checkbox"
                  checked={crossVerifyWithNoble}
                  onChange={(e) => setCrossVerifyWithNoble(e.target.checked)}
                  className="h-3.5 w-3.5 accent-[#a78bfa]"
                />
                Cross-verify with @noble/post-quantum
              </label>
              <label className="inline-flex cursor-pointer items-center gap-1.5">
                <input
                  type="checkbox"
                  checked={deterministicSlhDsa}
                  onChange={(e) => setDeterministicSlhDsa(e.target.checked)}
                  className="h-3.5 w-3.5 accent-[#a78bfa]"
                />
                Deterministic SLH-DSA
              </label>
            </div>
          </div>
        )}

        {isSigning && signProgress && (
          <div className="rounded-xl border border-[#a78bfa]/40 bg-[#a78bfa]/10 p-3">
            <div className="mb-1.5 flex items-center justify-between text-xs text-[#ddd6fe]">
              <span>{signProgress.stage}</span>
              <span className="font-mono">{Math.round(signProgress.fraction * 100)}%</span>
            </div>
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#090e1a]">
              <div
                className="h-full bg-gradient-to-r from-[#00d18c] to-[#a78bfa] transition-all duration-150"
                style={{ width: `${Math.max(8, Math.round(signProgress.fraction * 100))}%` }}
              />
            </div>
          </div>
        )}

        {signError && (
          <div className="rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-200">
            {signError}
          </div>
        )}

        <button
          type="submit"
          disabled={
            isSigning ||
            activePool.length === 0 ||
            !parsedRecipient.ok ||
            (!sendMax && (parsedAmountSat === null || parsedAmountSat < 546n))
          }
          className="flex w-full items-center justify-center gap-2 rounded-xl bg-[#a78bfa] px-4 py-3 text-sm font-bold text-[#0c0618] transition hover:bg-[#b9a0ff] disabled:cursor-not-allowed disabled:opacity-45"
        >
          <Sparkles className={`h-4 w-4 ${isSigning ? "animate-spin" : ""}`} />
          {isSigning ? "Signing (secp256k1 + SLH-DSA-128s)..." : "Sign Hybrid Transaction"}
        </button>
      </form>
    </div>
  );
}
