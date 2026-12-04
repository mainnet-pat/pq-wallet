/**
 * Satoshi / tBCH and hex display formatting helpers.
 */

export function formatSatsToTbch(sats: bigint | number, decimals = 8): string {
  const n = typeof sats === "bigint" ? sats : BigInt(Math.round(sats));
  const negative = n < 0n;
  const abs = negative ? -n : n;
  const whole = abs / 100_000_000n;
  const frac = (abs % 100_000_000n).toString().padStart(8, "0").slice(0, decimals);
  const trimmedFrac = frac.replace(/0+$/, "").padEnd(Math.min(4, decimals), "0");
  return `${negative ? "-" : ""}${whole.toString()}.${trimmedFrac}`;
}

export function parseTbchToSats(input: string): bigint | null {
  const clean = input.trim();
  if (!/^\d+(\.\d{0,8})?$/.test(clean)) return null;
  const [wholeStr, fracStr = ""] = clean.split(".");
  const paddedFrac = fracStr.padEnd(8, "0").slice(0, 8);
  return BigInt(wholeStr) * 100_000_000n + BigInt(paddedFrac);
}

export function truncateMiddle(str: string, head = 12, tail = 8): string {
  if (str.length <= head + tail + 3) return str;
  return `${str.slice(0, head)}…${str.slice(-tail)}`;
}

export function formatMs(ms: number): string {
  if (ms < 1) return `${ms.toFixed(2)} ms`;
  if (ms < 1000) return `${ms.toFixed(0)} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}
