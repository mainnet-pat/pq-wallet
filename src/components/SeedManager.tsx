"use client";

import React, { useState } from "react";
import {
  Check,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  RefreshCw,
  Trash2,
} from "lucide-react";
import {
  DEFAULT_DERIVATION_PATH,
  type HybridWalletConfig,
  type SeedMode,
  generateBip39Mnemonic,
  generateRandomHexSeed,
  validateWalletConfig,
} from "@/lib/wallet/derivation";
import type { SlhDsaBackend } from "@/lib/crypto/sigschemes";

interface SeedManagerProps {
  activeConfig: HybridWalletConfig | null;
  slhdsaBackend: SlhDsaBackend;
  onChangeSlhdsaBackend: (b: SlhDsaBackend) => void;
  isDeriving: boolean;
  deriveProgress: { stage: string; fraction: number } | null;
  onActivateWallet: (config: HybridWalletConfig) => void;
  onResetWallet: () => void;
}

export function SeedManager({
  activeConfig,
  slhdsaBackend,
  onChangeSlhdsaBackend,
  isDeriving,
  deriveProgress,
  onActivateWallet,
  onResetWallet,
}: SeedManagerProps) {
  const isOnboarding = !activeConfig;
  const [showImport, setShowImport] = useState<boolean>(!isOnboarding);
  const [mode, setMode] = useState<SeedMode>(activeConfig?.mode ?? "unified");
  const [unifiedMnemonic, setUnifiedMnemonic] = useState<string>(
    activeConfig?.mode === "unified" ? activeConfig.mnemonic : ""
  );
  const [secpSeed, setSecpSeed] = useState<string>(
    activeConfig?.mode === "separate" ? activeConfig.secpSeed : ""
  );
  const [slhdsaSeed, setSlhdsaSeed] = useState<string>(
    activeConfig?.mode === "separate" ? activeConfig.slhdsaSeed : ""
  );
  const [passphrase, setPassphrase] = useState<string>(activeConfig?.passphrase ?? "");
  const [derivationPath, setDerivationPath] = useState<string>(
    activeConfig?.derivationPath ?? DEFAULT_DERIVATION_PATH
  );
  const [showSecrets, setShowSecrets] = useState<boolean>(false);
  const [showAdvanced, setShowAdvanced] = useState<boolean>(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const copyText = async (label: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(label);
      setTimeout(() => setCopiedKey(null), 1500);
    } catch {
      // clipboard unavailable
    }
  };

  const handleCreateUnified = (words: 12 | 24 = 12) => {
    const m = generateBip39Mnemonic(words);
    setMode("unified");
    setUnifiedMnemonic(m);
    setError(null);
    onActivateWallet({
      mode: "unified",
      mnemonic: m,
      passphrase,
      derivationPath: derivationPath.trim() || DEFAULT_DERIVATION_PATH,
    });
  };

  const handleCreateSeparate = () => {
    const secp = generateBip39Mnemonic(12);
    const slh = generateRandomHexSeed(48);
    setMode("separate");
    setSecpSeed(secp);
    setSlhdsaSeed(slh);
    setError(null);
    onActivateWallet({
      mode: "separate",
      secpSeed: secp,
      slhdsaSeed: slh,
      passphrase,
      derivationPath: derivationPath.trim() || DEFAULT_DERIVATION_PATH,
    });
  };

  const handleImportSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const cfg: HybridWalletConfig =
      mode === "unified"
        ? {
            mode: "unified",
            mnemonic: unifiedMnemonic.trim(),
            passphrase,
            derivationPath: derivationPath.trim() || DEFAULT_DERIVATION_PATH,
          }
        : {
            mode: "separate",
            secpSeed: secpSeed.trim(),
            slhdsaSeed: slhdsaSeed.trim(),
            passphrase,
            derivationPath: derivationPath.trim() || DEFAULT_DERIVATION_PATH,
          };

    const check = validateWalletConfig(cfg);
    if (!check.valid) {
      setError(check.error ?? "Invalid seed input");
      return;
    }
    setError(null);
    onActivateWallet(cfg);
  };

  // Clean focused onboarding screen when no wallet is active yet
  if (isOnboarding && !showImport) {
    return (
      <div className="mx-auto max-w-md rounded-2xl border border-[#233152] bg-[#131b2e] p-7 text-center shadow-xl shadow-black/25">
        <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl bg-[#a78bfa]/15 text-[#c4b5fd] ring-1 ring-[#a78bfa]/40">
          <KeyRound className="h-6 w-6" />
        </div>
        <h1 className="mt-4 text-xl font-bold text-white">PQ Hybrid Mini-Wallet</h1>
        <p className="mt-2 text-sm text-[#8fa3c7]">
          Pure-TypeScript demonstrator for{" "}
          <span className="text-[#ddd6fe]">secp256k1 + SLH-DSA-SHA2-128s</span> hybrid signatures on
          BCH PQ-Tempnet.
        </p>

        <div className="mt-6 space-y-2.5">
          <button
            type="button"
            disabled={isDeriving}
            onClick={() => handleCreateUnified(12)}
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-[#00d18c] px-4 py-3 text-sm font-bold text-[#041310] transition hover:bg-[#1de6a3] disabled:opacity-50"
          >
            <RefreshCw className={`h-4 w-4 ${isDeriving ? "animate-spin" : ""}`} />
            {isDeriving ? "Deriving Hybrid Keys..." : "Create New Hybrid Wallet"}
          </button>

          <button
            type="button"
            disabled={isDeriving}
            onClick={() => {
              setShowSecrets(true);
              setShowImport(true);
            }}
            className="w-full rounded-xl border border-[#233152] bg-[#0e1526] px-4 py-2.5 text-sm font-semibold text-[#cbd5e1] transition hover:border-[#3b5284] hover:text-white disabled:opacity-50"
          >
            Import or Use Separate Seeds
          </button>
        </div>

        {isDeriving && deriveProgress && (
          <div className="mt-5 text-left">
            <div className="mb-1.5 flex items-center justify-between text-xs text-[#ddd6fe]">
              <span>{deriveProgress.stage}</span>
              <span className="font-mono">{Math.round(deriveProgress.fraction * 100)}%</span>
            </div>
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#090e1a]">
              <div
                className="h-full bg-gradient-to-r from-[#00d18c] to-[#a78bfa] transition-all duration-150"
                style={{ width: `${Math.max(10, Math.round(deriveProgress.fraction * 100))}%` }}
              />
            </div>
          </div>
        )}

        <p className="mt-5 text-[11px] text-[#64748b]">
          Testnet only · Keys stay in your browser and never leave this device.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {isOnboarding && (
        <div className="flex items-center justify-between">
          <h2 className="text-base font-bold text-white">Import or Configure Seeds</h2>
          <button
            type="button"
            onClick={() => setShowImport(false)}
            className="text-xs text-[#8fa3c7] hover:text-white"
          >
            ← Back
          </button>
        </div>
      )}

      {/* Mode Switcher */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="inline-flex rounded-lg border border-[#233152] bg-[#090e1a] p-0.5">
          <button
            type="button"
            onClick={() => {
              setMode("unified");
              setError(null);
            }}
            className={`rounded-md px-3 py-1.5 text-xs font-semibold transition ${
              mode === "unified" ? "bg-[#1f2d4d] text-white" : "text-[#8fa3c7] hover:text-white"
            }`}
          >
            Unified Seed
          </button>
          <button
            type="button"
            onClick={() => {
              setMode("separate");
              setError(null);
            }}
            className={`rounded-md px-3 py-1.5 text-xs font-semibold transition ${
              mode === "separate" ? "bg-[#1f2d4d] text-white" : "text-[#8fa3c7] hover:text-white"
            }`}
          >
            Separate Seeds
          </button>
        </div>

        <button
          type="button"
          onClick={() => setShowSecrets((s) => !s)}
          className="inline-flex items-center gap-1.5 rounded-lg border border-[#233152] bg-[#0e1526] px-2.5 py-1.5 text-xs text-[#8fa3c7] hover:text-white"
        >
          {showSecrets ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
          {showSecrets ? "Hide" : "Reveal"}
        </button>
      </div>

      <form onSubmit={handleImportSubmit} className="space-y-3">
        {mode === "unified" ? (
          <div>
            <div className="mb-1.5 flex items-center justify-between text-xs">
              <span className="text-[#8fa3c7]">BIP-39 Mnemonic (derives both legs)</span>
              <div className="flex items-center gap-2.5">
                <button
                  type="button"
                  onClick={() => setUnifiedMnemonic(generateBip39Mnemonic(12))}
                  className="text-[#8fa3c7] hover:text-white"
                >
                  New 12w
                </button>
                <button
                  type="button"
                  onClick={() => setUnifiedMnemonic(generateBip39Mnemonic(24))}
                  className="text-[#8fa3c7] hover:text-white"
                >
                  New 24w
                </button>
                {unifiedMnemonic && (
                  <button
                    type="button"
                    onClick={() => copyText("unified", unifiedMnemonic)}
                    className="inline-flex items-center gap-1 text-[#00d18c] hover:underline"
                  >
                    {copiedKey === "unified" ? (
                      <>
                        <Check className="h-3 w-3" /> Copied
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" /> Copy
                      </>
                    )}
                  </button>
                )}
              </div>
            </div>
            <textarea
              rows={2}
              value={unifiedMnemonic}
              onChange={(e) => setUnifiedMnemonic(e.target.value)}
              placeholder="12 or 24 BIP-39 words..."
              className={`w-full rounded-xl border border-[#233152] bg-[#090e1a] px-3.5 py-2.5 font-mono text-xs text-white placeholder-[#4b5f85] focus:border-[#00d18c] focus:outline-none ${
                !showSecrets && unifiedMnemonic ? "blur-sm select-none" : ""
              }`}
            />
          </div>
        ) : (
          <div className="space-y-3">
            <div>
              <div className="mb-1 flex items-center justify-between text-xs">
                <span className="text-[#8fa3c7]">secp256k1 Seed (BIP-39 or 32B hex)</span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setSecpSeed(generateBip39Mnemonic(12))}
                    className="text-[#8fa3c7] hover:text-white"
                  >
                    Random BIP-39
                  </button>
                  <button
                    type="button"
                    onClick={() => setSecpSeed(generateRandomHexSeed(32))}
                    className="text-[#8fa3c7] hover:text-white"
                  >
                    32B Hex
                  </button>
                  {secpSeed && (
                    <button
                      type="button"
                      onClick={() => copyText("secp", secpSeed)}
                      className="text-[#00d18c] hover:underline"
                    >
                      {copiedKey === "secp" ? "Copied" : "Copy"}
                    </button>
                  )}
                </div>
              </div>
              <textarea
                rows={2}
                value={secpSeed}
                onChange={(e) => setSecpSeed(e.target.value)}
                placeholder="BIP-39 mnemonic or 64 hex chars"
                className={`w-full rounded-xl border border-[#233152] bg-[#090e1a] px-3 py-2 font-mono text-xs text-white placeholder-[#4b5f85] focus:border-[#00d18c] focus:outline-none ${
                  !showSecrets && secpSeed ? "blur-sm select-none" : ""
                }`}
              />
            </div>

            <div>
              <div className="mb-1 flex items-center justify-between text-xs">
                <span className="text-[#c4b5fd]">SLH-DSA-128s Seed (48B FIPS 205 hex or BIP-39)</span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setSlhdsaSeed(generateRandomHexSeed(48))}
                    className="text-[#c4b5fd] hover:text-white"
                  >
                    48B Hex
                  </button>
                  <button
                    type="button"
                    onClick={() => setSlhdsaSeed(generateBip39Mnemonic(12))}
                    className="text-[#8fa3c7] hover:text-white"
                  >
                    BIP-39
                  </button>
                  {slhdsaSeed && (
                    <button
                      type="button"
                      onClick={() => copyText("slh", slhdsaSeed)}
                      className="text-[#00d18c] hover:underline"
                    >
                      {copiedKey === "slh" ? "Copied" : "Copy"}
                    </button>
                  )}
                </div>
              </div>
              <textarea
                rows={2}
                value={slhdsaSeed}
                onChange={(e) => setSlhdsaSeed(e.target.value)}
                placeholder="96 hex chars (SK.seed || SK.prf || PK.seed) or BIP-39 mnemonic"
                className={`w-full rounded-xl border border-[#a78bfa]/35 bg-[#090e1a] px-3 py-2 font-mono text-xs text-white placeholder-[#4b5f85] focus:border-[#a78bfa] focus:outline-none ${
                  !showSecrets && slhdsaSeed ? "blur-sm select-none" : ""
                }`}
              />
            </div>
          </div>
        )}

        <button
          type="button"
          onClick={() => setShowAdvanced((v) => !v)}
          className="text-xs text-[#8fa3c7] hover:text-white"
        >
          {showAdvanced ? "▾ Hide advanced settings" : "▸ Derivation path, passphrase & PQ engine"}
        </button>

        {showAdvanced && (
          <div className="space-y-3 rounded-xl border border-[#233152] bg-[#0e1526] p-3.5 text-xs">
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-[#8fa3c7]">Derivation Path</label>
                <input
                  type="text"
                  value={derivationPath}
                  onChange={(e) => setDerivationPath(e.target.value)}
                  className="w-full rounded-lg border border-[#233152] bg-[#090e1a] px-2.5 py-1.5 font-mono text-xs text-white"
                />
              </div>
              <div>
                <label className="mb-1 block text-[#8fa3c7]">BIP-39 Passphrase</label>
                <input
                  type="password"
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                  placeholder="Optional"
                  className="w-full rounded-lg border border-[#233152] bg-[#090e1a] px-2.5 py-1.5 font-mono text-xs text-white"
                />
              </div>
            </div>
            <div>
              <label className="mb-1 block text-[#8fa3c7]">SLH-DSA-SHA2-128s Engine</label>
              <select
                value={slhdsaBackend}
                onChange={(e) => onChangeSlhdsaBackend(e.target.value as SlhDsaBackend)}
                className="w-full rounded-lg border border-[#233152] bg-[#090e1a] px-2.5 py-1.5 text-xs text-white"
              >
                <option value="fast">Fast Pure-TS FIPS 205 (~0.9s sign + @noble verify)</option>
                <option value="noble">@noble/post-quantum directly (~38s sign)</option>
              </select>
            </div>
          </div>
        )}

        {error && (
          <div className="rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-200">
            {error}
          </div>
        )}

        {isDeriving && deriveProgress && (
          <div className="rounded-lg border border-[#a78bfa]/40 bg-[#a78bfa]/10 p-3">
            <div className="mb-1.5 flex items-center justify-between text-xs text-[#ddd6fe]">
              <span>{deriveProgress.stage}</span>
              <span className="font-mono">{Math.round(deriveProgress.fraction * 100)}%</span>
            </div>
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#090e1a]">
              <div
                className="h-full bg-gradient-to-r from-[#00d18c] to-[#a78bfa] transition-all duration-150"
                style={{ width: `${Math.max(10, Math.round(deriveProgress.fraction * 100))}%` }}
              />
            </div>
          </div>
        )}

        <div className="flex flex-wrap items-center gap-2 pt-1">
          <button
            type="submit"
            disabled={isDeriving}
            className="flex-1 rounded-xl bg-[#00d18c] px-4 py-2.5 text-xs font-bold text-[#041310] hover:bg-[#1de6a3] disabled:opacity-50"
          >
            {activeConfig ? "Apply & Re-Derive Keys" : "Import & Derive Wallet"}
          </button>

          {mode === "separate" && (
            <button
              type="button"
              disabled={isDeriving}
              onClick={handleCreateSeparate}
              className="rounded-xl border border-[#233152] bg-[#0e1526] px-3.5 py-2.5 text-xs font-semibold text-[#cbd5e1] hover:text-white disabled:opacity-50"
            >
              Generate Fresh Pair
            </button>
          )}

          {activeConfig && (
            <button
              type="button"
              disabled={isDeriving}
              onClick={() => {
                setUnifiedMnemonic("");
                setSecpSeed("");
                setSlhdsaSeed("");
                setError(null);
                onResetWallet();
              }}
              className="inline-flex items-center gap-1.5 rounded-xl border border-red-500/30 bg-red-500/10 px-3.5 py-2.5 text-xs font-semibold text-red-300 hover:bg-red-500/20 disabled:opacity-50"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Reset
            </button>
          )}
        </div>
      </form>
    </div>
  );
}
