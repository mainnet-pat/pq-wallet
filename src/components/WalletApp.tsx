"use client";

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Check,
  Copy,
  Droplets,
  ExternalLink,
  RefreshCw,
  Shield,
} from "lucide-react";
import type { Unsubscribe } from "@rpckit/core";
import type { DerivedHybridAccount, HybridWalletConfig } from "@/lib/wallet/derivation";
import type { Secp256k1SigMode, SlhDsaBackend } from "@/lib/crypto/sigschemes";
import {
  type CryptoProgressEvent,
  type SerializableSignedTx,
  type SerializableUtxoInput,
  getPqCryptoWorker,
} from "@/lib/wallet/worker-client";
import {
  type FulcrumBalance,
  type FulcrumHistoryItem,
  broadcastRawTransaction,
  closeSharedFulcrumTransport,
  fetchAddressBalance,
  fetchAddressHistory,
  fetchAddressUtxos,
  fetchBlockTip,
  getSharedFulcrumTransport,
  subscribeAddress,
  subscribeBlockHeaders,
} from "@/lib/network/fulcrum";
import {
  type FaucetDripResult,
  type FaucetStatus,
  fetchFaucetStatus,
  requestFaucetDrip,
} from "@/lib/network/faucet";
import { PQ_TEMPNET, explorerTxUrl } from "@/lib/network/config";
import { formatSatsToTbch, truncateMiddle } from "@/lib/format";
import { SeedManager } from "./SeedManager";
import {
  ActivityAndUtxosTab,
  type EnrichedUtxo,
  ReceiveAndFaucetTab,
} from "./AddressesAndFaucet";
import { type BroadcastReceipt, SendTab } from "./SendAndInspector";

const STORAGE_KEY = "bch_pq_wallet_demo_v1";

type WalletTab = "send" | "receive" | "activity" | "seed";

interface PersistedWalletState {
  config: HybridWalletConfig;
  accounts: DerivedHybridAccount[];
}

export function WalletApp() {
  const [walletConfig, setWalletConfig] = useState<HybridWalletConfig | null>(null);
  const [accounts, setAccounts] = useState<DerivedHybridAccount[]>([]);
  const [slhdsaBackend, setSlhdsaBackend] = useState<SlhDsaBackend>("fast");
  const [activeTab, setActiveTab] = useState<WalletTab>("receive");

  // Worker progress state
  const [isDeriving, setIsDeriving] = useState<boolean>(false);
  const [deriveProgress, setDeriveProgress] = useState<CryptoProgressEvent | null>(null);
  const [isSigning, setIsSigning] = useState<boolean>(false);
  const [signProgress, setSignProgress] = useState<CryptoProgressEvent | null>(null);

  // Fulcrum WebSocket state
  const [wsStatus, setWsStatus] = useState<"connecting" | "connected" | "error">("connecting");
  const [blockHeight, setBlockHeight] = useState<number | null>(null);
  const [isSyncing, setIsSyncing] = useState<boolean>(false);

  // Wallet chain data
  const [balancesByAddr, setBalancesByAddr] = useState<Record<string, FulcrumBalance>>({});
  const [utxos, setUtxos] = useState<EnrichedUtxo[]>([]);
  const [selectedUtxoKeys, setSelectedUtxoKeys] = useState<Set<string>>(new Set());
  const [history, setHistory] = useState<Array<FulcrumHistoryItem & { address: string }>>([]);

  // Faucet & quick drip state
  const [faucetStatus, setFaucetStatus] = useState<FaucetStatus | null>(null);
  const [quickDripping, setQuickDripping] = useState<boolean>(false);
  const [copiedPrimary, setCopiedPrimary] = useState<boolean>(false);

  // Signing & broadcasting state
  const [signedTx, setSignedTx] = useState<SerializableSignedTx | null>(null);
  const [signError, setSignError] = useState<string | null>(null);
  const [isBroadcasting, setIsBroadcasting] = useState<boolean>(false);
  const [broadcastError, setBroadcastError] = useState<string | null>(null);
  const [broadcastReceipts, setBroadcastReceipts] = useState<BroadcastReceipt[]>([]);

  const addressSubsRef = useRef<Map<string, Unsubscribe>>(new Map());
  const accountsRef = useRef<DerivedHybridAccount[]>([]);
  accountsRef.current = accounts;

  useEffect(() => {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as PersistedWalletState;
        if (parsed?.config && Array.isArray(parsed?.accounts) && parsed.accounts.length > 0) {
          setWalletConfig(parsed.config);
          setAccounts(parsed.accounts);
          setActiveTab("send");
        }
      }
    } catch {
      // ignore corrupted storage
    }
  }, []);

  useEffect(() => {
    try {
      if (walletConfig && accounts.length > 0) {
        localStorage.setItem(STORAGE_KEY, JSON.stringify({ config: walletConfig, accounts }));
      } else if (!walletConfig) {
        localStorage.removeItem(STORAGE_KEY);
      }
    } catch {
      // ignore storage quota errors
    }
  }, [walletConfig, accounts]);

  const syncChainData = useCallback(async (targetAccounts?: DerivedHybridAccount[]) => {
    const list = targetAccounts ?? accountsRef.current;
    if (list.length === 0) return;

    setIsSyncing(true);
    try {
      const transport = getSharedFulcrumTransport();
      const [balEntries, utxoEntries, histEntries] = await Promise.all([
        Promise.all(
          list.map(
            async (a) => [a.cashAddr, await fetchAddressBalance(a.cashAddr, transport)] as const
          )
        ),
        Promise.all(
          list.map(async (a) => {
            const items = await fetchAddressUtxos(a.cashAddr, transport);
            return items.map<EnrichedUtxo>((u) => ({
              ...u,
              address: a.cashAddr,
              derivationPath: a.derivationPath,
              key: `${u.tx_hash}:${u.tx_pos}`,
            }));
          })
        ),
        Promise.all(
          list.map(async (a) => {
            const items = await fetchAddressHistory(a.cashAddr, transport);
            return items.map((h) => ({ ...h, address: a.cashAddr }));
          })
        ),
      ]);

      const nextBalances: Record<string, FulcrumBalance> = {};
      for (const [addr, bal] of balEntries) nextBalances[addr] = bal;
      setBalancesByAddr(nextBalances);

      const flatUtxos = utxoEntries.flat().sort((a, b) => b.value - a.value);
      setUtxos(flatUtxos);
      const validKeys = new Set(flatUtxos.map((u) => u.key));
      setSelectedUtxoKeys((prev) => {
        const next = new Set<string>();
        for (const k of prev) if (validKeys.has(k)) next.add(k);
        return next;
      });

      const flatHist = histEntries.flat().sort((a, b) => {
        if (a.height <= 0 && b.height > 0) return -1;
        if (b.height <= 0 && a.height > 0) return 1;
        return b.height - a.height;
      });
      setHistory(flatHist);

      const heightByTxid = new Map<string, number>();
      for (const h of flatHist) if (h.height > 0) heightByTxid.set(h.tx_hash, h.height);
      setBroadcastReceipts((prev) =>
        prev.map((r) => {
          const h = heightByTxid.get(r.txid);
          return h && r.confirmedHeight !== h ? { ...r, confirmedHeight: h } : r;
        })
      );

      setWsStatus("connected");
    } catch {
      setWsStatus("error");
    } finally {
      setIsSyncing(false);
    }
  }, []);

  const connectFulcrum = useCallback(async () => {
    setWsStatus("connecting");
    let headerUnsub: Unsubscribe | null = null;
    try {
      const transport = getSharedFulcrumTransport();
      const tip = await fetchBlockTip(transport);
      setBlockHeight(tip.height);
      setWsStatus("connected");

      headerUnsub = await subscribeBlockHeaders((hdr) => {
        setBlockHeight(hdr.height);
        void syncChainData();
      }, transport);
    } catch {
      setWsStatus("error");
    }
    return headerUnsub;
  }, [syncChainData]);

  useEffect(() => {
    let active = true;
    let unsubHeader: Unsubscribe | null = null;

    void (async () => {
      const unsub = await connectFulcrum();
      if (active) unsubHeader = unsub;
      else if (unsub) await unsub().catch(() => {});
    })();

    void fetchFaucetStatus().then(setFaucetStatus).catch(() => {});

    return () => {
      active = false;
      if (unsubHeader) void unsubHeader().catch(() => {});
      for (const [, unsub] of addressSubsRef.current) void unsub().catch(() => {});
      addressSubsRef.current.clear();
      void closeSharedFulcrumTransport().catch(() => {});
    };
  }, [connectFulcrum]);

  useEffect(() => {
    if (accounts.length === 0) return;

    let cancelled = false;
    void syncChainData(accounts);

    const setupSubs = async () => {
      const transport = getSharedFulcrumTransport();
      const currentAddrs = new Set(accounts.map((a) => a.cashAddr));

      for (const [addr, unsub] of addressSubsRef.current) {
        if (!currentAddrs.has(addr)) {
          addressSubsRef.current.delete(addr);
          void unsub().catch(() => {});
        }
      }

      for (const acct of accounts) {
        if (cancelled) return;
        if (addressSubsRef.current.has(acct.cashAddr)) continue;
        try {
          const unsub = await subscribeAddress(
            acct.cashAddr,
            () => {
              if (!cancelled) void syncChainData();
            },
            transport
          );
          if (cancelled) {
            void unsub().catch(() => {});
            return;
          }
          addressSubsRef.current.set(acct.cashAddr, unsub);
        } catch {
          // retry on next sync
        }
      }
    };

    void setupSubs();
    return () => {
      cancelled = true;
    };
  }, [accounts, syncChainData]);

  const handleActivateWallet = useCallback(
    async (config: HybridWalletConfig) => {
      setIsDeriving(true);
      setDeriveProgress({ stage: "Deriving hybrid keys...", fraction: 0.05 });
      setSignedTx(null);
      setSignError(null);
      setBroadcastError(null);
      try {
        const worker = getPqCryptoWorker();
        const derived = await worker.deriveAccounts(
          config,
          [
            { change: 0, index: 0 },
            { change: 0, index: 1 },
            { change: 0, index: 2 },
            { change: 1, index: 0 },
          ],
          slhdsaBackend,
          (p) => setDeriveProgress(p)
        );
        setWalletConfig(config);
        setAccounts(derived);
        setBalancesByAddr({});
        setUtxos([]);
        setHistory([]);
        setSelectedUtxoKeys(new Set());
        setActiveTab("receive");
      } catch (err) {
        setSignError(err instanceof Error ? err.message : String(err));
      } finally {
        setIsDeriving(false);
        setDeriveProgress(null);
      }
    },
    [slhdsaBackend]
  );

  const handleDeriveNextReceive = useCallback(async () => {
    if (!walletConfig) return;
    const nextIndex = accounts.filter((a) => a.change === 0).length;
    setIsDeriving(true);
    setDeriveProgress({ stage: `Deriving Receive #${nextIndex}...`, fraction: 0.1 });
    try {
      const worker = getPqCryptoWorker();
      const [acct] = await worker.deriveAccounts(
        walletConfig,
        [{ change: 0, index: nextIndex }],
        slhdsaBackend,
        (p) => setDeriveProgress(p)
      );
      if (acct) setAccounts((prev) => [...prev, acct]);
    } finally {
      setIsDeriving(false);
      setDeriveProgress(null);
    }
  }, [walletConfig, accounts, slhdsaBackend]);

  const handleResetWallet = useCallback(() => {
    for (const [, unsub] of addressSubsRef.current) void unsub().catch(() => {});
    addressSubsRef.current.clear();
    setWalletConfig(null);
    setAccounts([]);
    setBalancesByAddr({});
    setUtxos([]);
    setSelectedUtxoKeys(new Set());
    setHistory([]);
    setSignedTx(null);
    setSignError(null);
    setBroadcastError(null);
    setBroadcastReceipts([]);
  }, []);

  const handleRequestDrip = useCallback(
    async (params: {
      address: string;
      amountTbch: number;
      apiKey?: string;
    }): Promise<FaucetDripResult> => {
      const res = await requestFaucetDrip(params);
      setTimeout(() => {
        void syncChainData();
        void fetchFaucetStatus().then(setFaucetStatus).catch(() => {});
      }, 600);
      return res;
    },
    [syncChainData]
  );

  const handleSignTransaction = useCallback(
    async (params: {
      recipientAddress: string;
      amountSat: bigint;
      sendMax: boolean;
      changeAddress?: string;
      feeRateSatPerByte: number;
      secpMode: Secp256k1SigMode;
      deterministicSlhDsa: boolean;
      crossVerifyWithNoble: boolean;
    }) => {
      setIsSigning(true);
      setSignError(null);
      setBroadcastError(null);
      setSignedTx(null);
      setSignProgress({ stage: "Computing sighash...", fraction: 0.05 });

      try {
        const acctByAddr = new Map(accounts.map((a) => [a.cashAddr, a]));
        const pool =
          selectedUtxoKeys.size > 0
            ? utxos.filter((u) => selectedUtxoKeys.has(u.key))
            : utxos;

        const workerUtxos: SerializableUtxoInput[] = pool.map((u) => {
          const acct = acctByAddr.get(u.address);
          if (!acct) throw new Error(`Missing key for ${u.address}`);
          return {
            txid: u.tx_hash,
            vout: u.tx_pos,
            valueSat: BigInt(u.value).toString(),
            height: u.height,
            address: u.address,
            lockingScriptHex: acct.lockingScriptHex,
            secpPrivKeyHex: acct.secpPrivKeyHex,
            secpPubKeyHex: acct.secpPubKeyHex,
            slhdsaSecKeyHex: acct.slhdsaSecKeyHex,
            slhdsaPubKeyHex: acct.slhdsaPubKeyHex,
            compoundPubKeyHex: acct.compoundPubKeyHex,
            derivationPath: acct.derivationPath,
          };
        });

        const worker = getPqCryptoWorker();
        const result = await worker.signTransaction(
          {
            utxos: workerUtxos,
            recipientAddress: params.recipientAddress,
            amountSat: params.amountSat,
            sendMax: params.sendMax,
            changeAddress: params.changeAddress,
            feeRateSatPerByte: params.feeRateSatPerByte,
            secpMode: params.secpMode,
            slhdsaBackend,
            deterministicSlhDsa: params.deterministicSlhDsa,
            crossVerifyWithNoble: params.crossVerifyWithNoble,
          },
          (p) => setSignProgress(p)
        );
        setSignedTx(result);
      } catch (err) {
        setSignError(err instanceof Error ? err.message : String(err));
      } finally {
        setIsSigning(false);
        setSignProgress(null);
      }
    },
    [accounts, utxos, selectedUtxoKeys, slhdsaBackend]
  );

  const handleBroadcastSignedTx = useCallback(async () => {
    if (!signedTx) return;
    setIsBroadcasting(true);
    setBroadcastError(null);
    try {
      const transport = getSharedFulcrumTransport();
      const returnedTxid = await broadcastRawTransaction(signedTx.rawHex, transport);
      const finalTxid =
        typeof returnedTxid === "string" && returnedTxid.length === 64
          ? returnedTxid
          : signedTx.txid;

      const receipt: BroadcastReceipt = {
        txid: finalTxid,
        explorerUrl: explorerTxUrl(finalTxid),
        broadcastAt: Date.now(),
        sizeBytes: signedTx.sizeBytes,
        feeSat: signedTx.feeSat,
        recipientAddress: signedTx.recipientAddress,
        recipientAmountSat: signedTx.recipientAmountSat,
        confirmedHeight: null,
      };
      setBroadcastReceipts((prev) => [receipt, ...prev.filter((r) => r.txid !== finalTxid)]);
      setSignedTx(null);

      void syncChainData();
      setTimeout(() => void syncChainData(), 1200);
    } catch (err) {
      const msg =
        err && typeof err === "object" && "message" in err
          ? String((err as { message: unknown }).message)
          : String(err);
      setBroadcastError(msg);
    } finally {
      setIsBroadcasting(false);
    }
  }, [signedTx, syncChainData]);

  const totals = useMemo(() => {
    let confirmed = 0n;
    let unconfirmed = 0n;
    for (const bal of Object.values(balancesByAddr)) {
      confirmed += BigInt(bal.confirmed ?? 0);
      unconfirmed += BigInt(bal.unconfirmed ?? 0);
    }
    return { confirmed, unconfirmed, total: confirmed + unconfirmed };
  }, [balancesByAddr]);

  const primaryAddr = accounts.find((a) => a.change === 0)?.cashAddr ?? "";

  const handleQuickDrip = async () => {
    if (!primaryAddr || quickDripping) return;
    setQuickDripping(true);
    try {
      await handleRequestDrip({ address: primaryAddr, amountTbch: 0.1 });
      setActiveTab("send");
    } catch {
      setActiveTab("receive");
    } finally {
      setQuickDripping(false);
    }
  };

  const copyPrimary = async () => {
    if (!primaryAddr) return;
    try {
      await navigator.clipboard.writeText(primaryAddr);
      setCopiedPrimary(true);
      setTimeout(() => setCopiedPrimary(false), 1500);
    } catch {
      // ignore
    }
  };

  return (
    <div className="min-h-screen bg-[#0b101b] text-[#e5edf7]">
      {/* Minimal Header */}
      <header className="border-b border-[#233152]/80 bg-[#0e1526]/90">
        <div className="mx-auto flex max-w-2xl items-center justify-between gap-3 px-4 py-3">
          <div className="flex items-center gap-2">
            <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-gradient-to-br from-[#00d18c] to-[#a78bfa] text-[#050b14]">
              <Shield className="h-4 w-4 stroke-[2.5]" />
            </div>
            <span className="text-sm font-bold text-white">PQ Hybrid Wallet</span>
            <span className="rounded-full bg-[#a78bfa]/20 px-2 py-0.5 text-[10px] font-semibold text-[#ddd6fe]">
              CHIP-2026-06
            </span>
          </div>

          <div className="flex items-center gap-3 text-xs">
            <button
              type="button"
              onClick={() => void (wsStatus === "error" ? connectFulcrum() : syncChainData())}
              title={PQ_TEMPNET.fulcrumWssUrl}
              className="inline-flex items-center gap-1.5 rounded-full border border-[#233152] bg-[#090e1a] px-2.5 py-1 font-mono text-[11px] text-[#cbd5e1] hover:border-[#3b5284]"
            >
              <span
                className={`h-2 w-2 rounded-full ${
                  wsStatus === "connected"
                    ? "bg-[#00d18c]"
                    : wsStatus === "connecting"
                      ? "animate-pulse bg-amber-300"
                      : "bg-red-400"
                }`}
              />
              {blockHeight ? `#${blockHeight.toLocaleString()}` : wsStatus}
            </button>

            <a
              href={PQ_TEMPNET.explorerBaseUrl}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-[#8fa3c7] hover:text-white"
            >
              Explorer
              <ExternalLink className="h-3 w-3" />
            </a>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-2xl px-4 py-8">
        {accounts.length === 0 ? (
          <SeedManager
            activeConfig={walletConfig}
            slhdsaBackend={slhdsaBackend}
            onChangeSlhdsaBackend={setSlhdsaBackend}
            isDeriving={isDeriving}
            deriveProgress={deriveProgress}
            onActivateWallet={handleActivateWallet}
            onResetWallet={handleResetWallet}
          />
        ) : (
          <div className="overflow-hidden rounded-2xl border border-[#233152] bg-[#131b2e] shadow-xl shadow-black/25">
            {/* Compact Balance Hero */}
            <div className="border-b border-[#233152] bg-gradient-to-b from-[#162038] to-[#131b2e] px-6 py-6">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <div className="text-xs font-medium text-[#8fa3c7]">Hybrid Balance</div>
                  <div className="mt-1 flex items-baseline gap-2">
                    <span className="font-mono text-3xl font-extrabold tracking-tight text-white">
                      {formatSatsToTbch(totals.total)}
                    </span>
                    <span className="font-mono text-sm font-semibold text-[#00d18c]">tBCH</span>
                  </div>
                  <div className="mt-1 flex flex-wrap items-center gap-2 font-mono text-xs text-[#8fa3c7]">
                    <span>{totals.total.toLocaleString()} sats</span>
                    {totals.unconfirmed !== 0n && (
                      <span className="text-amber-300">
                        ({totals.unconfirmed > 0n ? "+" : ""}
                        {formatSatsToTbch(totals.unconfirmed, 4)} pending)
                      </span>
                    )}
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  {totals.total === 0n && (
                    <button
                      type="button"
                      disabled={quickDripping}
                      onClick={() => void handleQuickDrip()}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-[#00d18c] px-3 py-1.5 text-xs font-bold text-[#041310] hover:bg-[#1de6a3] disabled:opacity-50"
                    >
                      <Droplets className={`h-3.5 w-3.5 ${quickDripping ? "animate-bounce" : ""}`} />
                      {quickDripping ? "Dripping..." : "+ 0.1 tBCH"}
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => void syncChainData()}
                    disabled={isSyncing}
                    title="Sync with pq-fulcrum.pat.mn"
                    className="rounded-lg border border-[#233152] bg-[#0e1526] p-2 text-[#8fa3c7] hover:text-white disabled:opacity-50"
                  >
                    <RefreshCw className={`h-3.5 w-3.5 ${isSyncing ? "animate-spin" : ""}`} />
                  </button>
                </div>
              </div>

              {/* Active Receive Address Pill */}
              {primaryAddr && (
                <div className="mt-4 flex items-center justify-between gap-2 rounded-lg border border-[#233152]/90 bg-[#090e1a]/75 px-3 py-1.5">
                  <span className="truncate font-mono text-xs text-[#cbd5e1]">
                    {truncateMiddle(primaryAddr, 24, 14)}
                  </span>
                  <button
                    type="button"
                    onClick={() => void copyPrimary()}
                    className="inline-flex shrink-0 items-center gap-1 text-xs font-semibold text-[#00d18c] hover:underline"
                  >
                    {copiedPrimary ? (
                      <>
                        <Check className="h-3.5 w-3.5" /> Copied
                      </>
                    ) : (
                      <>
                        <Copy className="h-3.5 w-3.5" /> Copy
                      </>
                    )}
                  </button>
                </div>
              )}
            </div>

            {/* Clean 4-Tab Bar */}
            <nav className="grid grid-cols-4 border-b border-[#233152] bg-[#0e1526] text-xs font-semibold">
              {(
                [
                  { id: "send", label: "Send" },
                  { id: "receive", label: "Receive & Faucet" },
                  { id: "activity", label: `UTXOs (${utxos.length})` },
                  { id: "seed", label: "Seed" },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveTab(tab.id)}
                  className={`border-b-2 py-3 text-center transition ${
                    activeTab === tab.id
                      ? "border-[#00d18c] text-white"
                      : "border-transparent text-[#8fa3c7] hover:text-white"
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </nav>

            {/* Active Tab Body */}
            <div className="p-6">
              {activeTab === "send" && (
                <SendTab
                  accounts={accounts}
                  utxos={utxos}
                  selectedUtxoKeys={selectedUtxoKeys}
                  isSigning={isSigning}
                  signProgress={signProgress}
                  signedTx={signedTx}
                  onClearSignedTx={() => setSignedTx(null)}
                  onSignTransaction={handleSignTransaction}
                  isBroadcasting={isBroadcasting}
                  onBroadcastSignedTx={handleBroadcastSignedTx}
                  latestReceipt={broadcastReceipts[0] ?? null}
                  signError={signError}
                  broadcastError={broadcastError}
                />
              )}

              {activeTab === "receive" && (
                <ReceiveAndFaucetTab
                  accounts={accounts}
                  balancesByAddr={balancesByAddr}
                  isDeriving={isDeriving}
                  onDeriveNextReceive={handleDeriveNextReceive}
                  faucetStatus={faucetStatus}
                  onRequestDrip={handleRequestDrip}
                />
              )}

              {activeTab === "activity" && (
                <ActivityAndUtxosTab
                  utxos={utxos}
                  selectedUtxoKeys={selectedUtxoKeys}
                  onToggleUtxo={(key) =>
                    setSelectedUtxoKeys((prev) => {
                      const next = new Set(prev);
                      if (next.has(key)) next.delete(key);
                      else next.add(key);
                      return next;
                    })
                  }
                  onClearUtxoSelection={() => setSelectedUtxoKeys(new Set())}
                  history={history}
                />
              )}

              {activeTab === "seed" && (
                <SeedManager
                  activeConfig={walletConfig}
                  slhdsaBackend={slhdsaBackend}
                  onChangeSlhdsaBackend={setSlhdsaBackend}
                  isDeriving={isDeriving}
                  deriveProgress={deriveProgress}
                  onActivateWallet={handleActivateWallet}
                  onResetWallet={handleResetWallet}
                />
              )}
            </div>
          </div>
        )}

        <footer className="mt-6 text-center text-[11px] text-[#64748b]">
          secp256k1 + FIPS 205 SLH-DSA-SHA2-128s · <code>wss://pq-fulcrum.pat.mn</code>
        </footer>
      </main>
    </div>
  );
}
