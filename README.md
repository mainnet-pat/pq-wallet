# BCH PQ Hybrid Mini-Wallet Demonstrator (`CHIP-2026-06`)

Pure-TypeScript Next.js mini-wallet demonstrating **CHIP-2026-06** hybrid post-quantum signatures (`secp256k1` + NIST FIPS 205 `SLH-DSA-SHA2-128s`) on **BCH PQ-Tempnet**.

## What It Demonstrates

- **Hybrid Seed Management**:
  - **Unified BIP-39 Seed** (12 or 24 words): derives `secp256k1` via BIP-32 (`m/44'/145'/0'/c/i`) and `SLH-DSA-SHA2-128s` via domain-separated HMAC-SHA512 KDF (compatible with Electron Cash `hybrid-wallets`).
  - **Separate Seeds Mode**: independent BIP-39 mnemonic or raw 32-byte hex for `secp256k1`, plus independent BIP-39 mnemonic or 48-byte (96 hex char) FIPS 205 seed (`SK.seed || SK.prf || PK.seed`) for `SLH-DSA-SHA2-128s`.
- **Standard P2PKH Hybrid Addresses (`bchtest:q...`)**:
  - Builds 66-byte canonical compound public keys (`33 B secp256k1 || 0x08 || 32 B SLH-DSA-SHA2-128s`) committed under ordinary `HASH160` P2PKH CashAddr outputs.
- **Built-in Faucet Integration (`pq-faucet.pat.mn`)**:
  - Queries live faucet status (`GET /api/status`) and requests testnet coins (`POST /api/drip`, optional `X-API-Key`).
- **Live Fulcrum WebSocket Transport (`wss://pq-fulcrum.pat.mn/`)**:
  - Powered by `@rpckit/websocket/electrum-cash` with live `blockchain.headers.subscribe` and `blockchain.address.subscribe` updates for real-time balance, UTXO, and confirmation tracking.
- **Pure-TypeScript Hybrid Signing & Inspection (Web Worker)**:
  - Signs BIP-143/FORKID (`0x41`) sighashes with **both** `secp256k1` (64 B BCH Schnorr 2019-05-15 or strict low-S DER ECDSA via `@noble/curves`) **and** NIST FIPS 205 `SLH-DSA-SHA2-128s` (7,856 B).
  - Runs non-blocking in a Web Worker (~125 ms keygen, ~890 ms sign) and automatically cross-verifies every SLH-DSA leg with audited `@noble/post-quantum` (`slh_dsa_sha2_128s.verify`, with an optional switch to sign directly via `@noble/post-quantum`).
  - Broadcasts raw transactions to `wss://pq-fulcrum.pat.mn/` and presents a direct clickable link to `https://pq-explorer.pat.mn/tx/<txid>`.

## Running Locally

```bash
npm install
npm run dev
```

Open [http://localhost:3000](http://localhost:3000).

## Testing & Verification

```bash
npm run typecheck
npm test
npm run build
```

The Vitest suite verifies:
- Official NIST ACVP v1.1.0.40 FIPS 205 `SLH-DSA-SHA2-128s` vectors (`tcId=1`, `tcId=475`, `tcId=161`)
- Cross-verification against `@noble/post-quantum`
- BCH Schnorr (2019-05-15) & strict low-S DER ECDSA + CHIP-2026-06 compound AND-semantics
- CashAddr (`bchtest:q/p/z/r`, P2SH32, legacy) and offline hybrid transaction build/sign/inspect
- Live on-chain verification of confirmed PQ-Tempnet hybrid transaction `baac3bbb...` over `wss://pq-fulcrum.pat.mn/`
