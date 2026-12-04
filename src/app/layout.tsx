import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "BCH PQ Hybrid Mini-Wallet · CHIP-2026-06",
  description:
    "Pure-TypeScript demonstrator wallet for Bitcoin Cash CHIP-2026-06 hybrid post-quantum signatures (secp256k1 + NIST FIPS 205 SLH-DSA-SHA2-128s) on PQ-Tempnet.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#0b101b] text-[#e5edf7] antialiased">{children}</body>
    </html>
  );
}
