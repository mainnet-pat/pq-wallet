import { describe, expect, it } from "vitest";
import { sha256 } from "@noble/hashes/sha2.js";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";
import { bytesToHex, hexToBytes } from "../crypto/bytes";
import {
  SLHDSA_PUBKEY_SIZE,
  SLHDSA_SECKEY_SIZE,
  SLHDSA_SIG_SIZE,
  deriveSeed48,
  slhdsaKeygenSeeded,
  slhdsaSignMessage,
  slhdsaVerifyMessage,
} from "../crypto/slhdsa128s";
import {
  secp256k1GetPublicKey,
  signBchEcdsaDer,
  signBchSchnorr,
  verifyBchEcdsaDer,
  verifyBchSchnorr,
} from "../crypto/secp256k1-bch";
import {
  HYBRID_PUBKEY_COMPRESSED_SIZE,
  HYBRID_SIGCHECK_COST,
  makeCompoundPubKey,
  parseCompoundPubKey,
  signHybridDigest,
  verifyHybridSignature,
} from "../crypto/sigschemes";
import { decodeAddress, encodeCashAddr, pubkeyToP2pkhAddress } from "../bch/cashaddr";
import {
  buildAndSignHybridTransaction,
  inspectTransaction,
  parseTransaction,
  verifyHybridTxInput,
} from "../bch/transaction";
import { deriveHybridAccount, generateBip39Mnemonic } from "../wallet/derivation";
import { createFulcrumTransport, fetchRawTransaction } from "../network/fulcrum";

describe("NIST ACVP FIPS 205 SLH-DSA-SHA2-128s conformance", () => {
  it("matches ACVP keyGen tcId=1 (BCHN slhdsa_tests.cpp)", () => {
    const seed = hexToBytes(
      "173D04C938C1C36BF289C3C022D04B14" +
        "63AE23C41AA546DA589774AC20B745C4" +
        "0D794777914C99766827F0F09CA972BE"
    );
    const expectedSk =
      "173d04c938c1c36bf289c3c022d04b1463ae23c41aa546da589774ac20b745c4" +
      "0d794777914c99766827f0f09ca972be0162c10219d422adba1359e6aa65299c";
    const expectedPk =
      "0d794777914c99766827f0f09ca972be0162c10219d422adba1359e6aa65299c";

    const kp = slhdsaKeygenSeeded(seed);
    expect(kp.secretKey.length).toBe(SLHDSA_SECKEY_SIZE);
    expect(kp.publicKey.length).toBe(SLHDSA_PUBKEY_SIZE);
    expect(bytesToHex(kp.secretKey)).toBe(expectedSk);
    expect(bytesToHex(kp.publicKey)).toBe(expectedPk);
  });

  it("matches ACVP sigGen tcId=475 (hedged, 54-byte ctx) and cross-verifies with @noble/post-quantum", () => {
    const sk = hexToBytes(
      "A1CEF86250F022E5B54A0EF13BE1352DDBA6DF5FC3EED3E094D2EB98CAE13AC2" +
        "1F4BA5233F593980B95384F745C672C884825C9037C5C99047186CDB92CAD8BA"
    );
    const pk = sk.subarray(32);
    const msg = hexToBytes("8F");
    const ctx = hexToBytes(
      "67DFC73575C6906087C7C328B1E3BA08C1EDC03B4C75FD05CA9B909A4AB3CE95" +
        "131B639A973CDBC22375AFF89EC1DEE447ACC0F56D78"
    );
    const addrnd = hexToBytes("01E82939FB98F64354AD620D27D76574");

    const sig = slhdsaSignMessage(sk, msg, ctx, addrnd);
    expect(sig.length).toBe(SLHDSA_SIG_SIZE);
    expect(bytesToHex(sha256(sig))).toBe(
      "496c14417e055ee9dea075af8db1301d194134958aa44641ba0ad3efec6455b0"
    );
    expect(slhdsaVerifyMessage(pk, sig, msg, ctx)).toBe(true);
    expect(slhdsaVerifyMessage(pk, sig, msg, new Uint8Array(0))).toBe(false);
    expect(slh_dsa_sha2_128s.verify(sig, msg, pk, { context: ctx })).toBe(true);
  });

  it("matches ACVP sigGen tcId=161 (deterministic, 255-byte ctx)", () => {
    const sk = hexToBytes(
      "9AE2F36B1EB8295ACDAA5589D996788F06977D16AC51524D770152E02DE29C8A" +
        "DB30F66D17E197683997000BC98342AF9B0862379CA9F32EDB1A2EF3A9262207"
    );
    const pk = sk.subarray(32);
    const msg = hexToBytes("20");
    const ctx = hexToBytes(
      "0610D63CCA608F79C617F1C311FB4CF35D63982536A41B2C305A21D56641AD21" +
        "3B9B0253E8518F46642033680F25F91D936C184F78F6170864BE8E59A6F399FA" +
        "7F01E80B19DF5F76B3111C4EAC7FEBBEB4C7C9FF3B2C2324A61B3348C8425781" +
        "6EE0E8FBE3AEE55C6C547C9B1ABE239707569CFD7408DA68FDCCB9FE3BCBCA2F" +
        "AC370CCF17F31551C53E07169520F0601A6E14937204B87BB0FFEFF8FFAB9A73" +
        "6A12BC0B1E3D051CE90F022D848A68ECC5B8AAD63F354269422B0D1D0FFE60C8" +
        "6B8BA0FD0DB518C44454C8B46DFAA7BD1DFEF75F7305FF0B10CAC037024A70B1" +
        "C470282B4885EBBD181EDB3F4052330362106780B0243893B7E983F97230E3"
    );
    expect(ctx.length).toBe(255);

    const sig = slhdsaSignMessage(sk, msg, ctx, null);
    expect(bytesToHex(sha256(sig))).toBe(
      "8ceee1f1b9feeb53f65e63a54c2ef252bfa4307df171ecdc2367923ef63d5223"
    );
    expect(slhdsaVerifyMessage(pk, sig, msg, ctx)).toBe(true);
    expect(slh_dsa_sha2_128s.verify(sig, msg, pk, { context: ctx })).toBe(true);
  });

  it("expands non-48-byte seeds with BCHN KDF without zero-padding PK.seed", () => {
    const shortSeed = new Uint8Array(32).fill(0x42);
    const expanded = deriveSeed48(shortSeed);
    expect(expanded.length).toBe(48);
    expect(expanded.subarray(32).some((b) => b !== 0)).toBe(true);
  });
});

describe("BCH secp256k1 (Schnorr 2019-05-15 & strict DER ECDSA) + CHIP-2026-06 hybrid codec", () => {
  it("signs and verifies BCH Schnorr and DER ECDSA and rejects tampered bytes", () => {
    const priv = hexToBytes("0000000000000000000000000000000000000000000000000000000000000007");
    const pub = secp256k1GetPublicKey(priv, true);
    const msg = sha256(new TextEncoder().encode("chip-2026-06"));

    const schnorr = signBchSchnorr(priv, msg);
    expect(schnorr.length).toBe(64);
    expect(verifyBchSchnorr(pub, schnorr, msg)).toBe(true);
    const badSchnorr = schnorr.slice();
    badSchnorr[10] ^= 0x01;
    expect(verifyBchSchnorr(pub, badSchnorr, msg)).toBe(false);

    const ecdsa = signBchEcdsaDer(priv, msg);
    expect(verifyBchEcdsaDer(pub, ecdsa, msg)).toBe(true);
    const badEcdsa = ecdsa.slice();
    badEcdsa[badEcdsa.length - 1] ^= 0x01;
    expect(verifyBchEcdsaDer(pub, badEcdsa, msg)).toBe(false);
  });

  it("encodes, parses, signs, and AND-verifies compound hybrid keys/signatures", () => {
    const secpPriv = hexToBytes(
      "1111111111111111111111111111111111111111111111111111111111111111"
    );
    const secpPub = secp256k1GetPublicKey(secpPriv, true);
    const slhKp = slhdsaKeygenSeeded(new Uint8Array(48).fill(0x5c));
    const cmpPub = makeCompoundPubKey(secpPub, slhKp.publicKey);

    expect(cmpPub.length).toBe(HYBRID_PUBKEY_COMPRESSED_SIZE);
    const parsed = parseCompoundPubKey(cmpPub);
    expect(parsed).not.toBeNull();
    expect(bytesToHex(parsed!.secpPubKey)).toBe(bytesToHex(secpPub));
    expect(bytesToHex(parsed!.slhdsaNativePubKey)).toBe(bytesToHex(slhKp.publicKey));

    const digest = sha256(new TextEncoder().encode("hybrid-sighash"));
    const signed = signHybridDigest({
      secpPrivKey: secpPriv,
      slhdsaSecKey: slhKp.secretKey,
      digest32: digest,
      secpMode: "schnorr",
      deterministicSlhDsa: true,
    });

    const verified = verifyHybridSignature(cmpPub, signed.compoundSigBody, digest, {
      crossVerifyWithNoble: true,
    });
    expect(verified.valid).toBe(true);
    expect(verified.secpValid).toBe(true);
    expect(verified.slhdsaValid).toBe(true);
    expect(verified.nobleCrossVerified).toBe(true);
    expect(verified.secpAlgorithm).toBe("schnorr");

    // Flip 1 bit in SLH-DSA leg -> AND semantics MUST fail
    const badSlh = signed.compoundSigBody.slice();
    badSlh[badSlh.length - 1] ^= 0x01;
    const resBadSlh = verifyHybridSignature(cmpPub, badSlh, digest);
    expect(resBadSlh.valid).toBe(false);
    expect(resBadSlh.secpValid).toBe(true);
    expect(resBadSlh.slhdsaValid).toBe(false);

    // Flip 1 bit in secp leg -> AND semantics MUST fail
    const badSecp = signed.compoundSigBody.slice();
    badSecp[5] ^= 0x01;
    const resBadSecp = verifyHybridSignature(cmpPub, badSecp, digest);
    expect(resBadSecp.valid).toBe(false);
    expect(resBadSecp.secpValid).toBe(false);
  });
});

describe("CashAddr, hybrid derivation, and offline hybrid transaction build/sign/inspect", () => {
  it("decodes known PQ-Tempnet bchtest CashAddr and legacy testnet addresses", () => {
    const returnAddr = decodeAddress("bchtest:qr2rt0p606kn8zr6esslrhexffgtt4xl6cak8hn3lp");
    expect(returnAddr.prefix).toBe("bchtest");
    expect(returnAddr.type).toBe("p2pkh");
    expect(returnAddr.isTestnet).toBe(true);
    expect(returnAddr.lockingScript.length).toBe(25);
    expect(encodeCashAddr("bchtest", "p2pkh", returnAddr.hash)).toBe(
      "bchtest:qr2rt0p606kn8zr6esslrhexffgtt4xl6cak8hn3lp"
    );

    // Roundtrip P2SH32
    const hash32 = sha256(new TextEncoder().encode("p2sh32-test"));
    const p2sh32 = encodeCashAddr("bchtest", "p2sh", hash32);
    const decoded32 = decodeAddress(p2sh32);
    expect(decoded32.type).toBe("p2sh32");
    expect(decoded32.lockingScript.length).toBe(35);
  });

  it("derives unified and separate-seed hybrid accounts and builds valid Schnorr & ECDSA hybrid txs", () => {
    const mnemonic = generateBip39Mnemonic(12);
    const acct0 = deriveHybridAccount({ mode: "unified", mnemonic }, 0, 0);
    const acct1 = deriveHybridAccount({ mode: "unified", mnemonic }, 0, 1);
    expect(acct0.cashAddr).toMatch(/^bchtest:q/);
    expect(acct0.cashAddr).not.toBe(acct1.cashAddr);
    expect(hexToBytes(acct0.compoundPubKeyHex).length).toBe(66);

    // Separate-seeds mode
    const sep = deriveHybridAccount(
      {
        mode: "separate",
        secpSeed: generateBip39Mnemonic(12),
        slhdsaSeed:
          "173D04C938C1C36BF289C3C022D04B1463AE23C41AA546DA589774AC20B745C40D794777914C99766827F0F09CA972BE",
      },
      0,
      0
    );
    expect(sep.slhdsaPubKeyHex).toBe(
      "0d794777914c99766827f0f09ca972be0162c10219d422adba1359e6aa65299c"
    );

    const fakeUtxo = {
      txid: "aa".repeat(32),
      vout: 0,
      valueSat: 10_000_000n,
      height: 359780,
      address: acct0.cashAddr,
      lockingScript: hexToBytes(acct0.lockingScriptHex),
      secpPrivKey: hexToBytes(acct0.secpPrivKeyHex),
      secpPubKey: hexToBytes(acct0.secpPubKeyHex),
      slhdsaSecKey: hexToBytes(acct0.slhdsaSecKeyHex),
      slhdsaPubKey: hexToBytes(acct0.slhdsaPubKeyHex),
      compoundPubKey: hexToBytes(acct0.compoundPubKeyHex),
      derivationPath: acct0.derivationPath,
    };

    // Build Schnorr hybrid tx (1-in 2-out with change)
    const txSchnorr = buildAndSignHybridTransaction({
      utxos: [fakeUtxo],
      recipientAddress: "bchtest:qr2rt0p606kn8zr6esslrhexffgtt4xl6cak8hn3lp",
      amountSat: 1_000_000n,
      changeAddress: acct1.cashAddr,
      feeRateSatPerByte: 1.05,
      secpMode: "schnorr",
      deterministicSlhDsa: true,
      crossVerifyWithNoble: true,
    });
    expect(txSchnorr.totalSigCheckCost).toBe(HYBRID_SIGCHECK_COST);
    expect(txSchnorr.inputs[0].scriptSigBytes).toBe(7992);
    expect(txSchnorr.inputs[0].selfVerified).toBe(true);
    expect(txSchnorr.inputs[0].nobleCrossVerified).toBe(true);

    const inspected = inspectTransaction(txSchnorr.rawHex);
    expect(inspected.hybridInputCount).toBe(1);
    expect(inspected.inputs[0].secpSigAlgorithm).toBe("schnorr");
    expect(inspected.inputs[0].slhdsaSigBytes).toBe(7856);
    expect(inspected.inputs[0].hashType).toBe(0x41);

    const verifiedTx = verifyHybridTxInput(
      txSchnorr.rawHex,
      0,
      fakeUtxo.lockingScript,
      fakeUtxo.valueSat,
      { crossVerifyWithNoble: true }
    );
    expect(verifiedTx.valid).toBe(true);

    // Build DER ECDSA hybrid tx (sendMax, 1-in 1-out)
    const txEcdsa = buildAndSignHybridTransaction({
      utxos: [fakeUtxo],
      recipientAddress: "bchtest:qr2rt0p606kn8zr6esslrhexffgtt4xl6cak8hn3lp",
      amountSat: 0n,
      sendMax: true,
      feeRateSatPerByte: 1.1,
      secpMode: "ecdsa",
      deterministicSlhDsa: true,
      crossVerifyWithNoble: true,
    });
    expect(txEcdsa.inputs[0].secpAlgorithm).toBe("ecdsa");
    expect(txEcdsa.inputs[0].selfVerified).toBe(true);
    expect(
      verifyHybridTxInput(txEcdsa.rawHex, 0, fakeUtxo.lockingScript, fakeUtxo.valueSat).valid
    ).toBe(true);
  });
});

describe("Live PQ-Tempnet on-chain CHIP-2026-06 transaction verification via rpckit WebSocket", () => {
  it("fetches and cryptographically verifies confirmed hybrid tx baac3bbb... on wss://pq-fulcrum.pat.mn/", async () => {
    const transport = createFulcrumTransport();
    try {
      const spendTxid = "baac3bbbcdb4cb07e1a96cbb8f090927aca9ba5ec94fb03e38f3fe4550894c04";
      const parentTxid = "49c1570b51a2968d7d83e40836d693e9780bbdbc3ecfeecfb2a0d010a20dbe0d";

      const [spendHex, parentHex] = await Promise.all([
        fetchRawTransaction(spendTxid, transport),
        fetchRawTransaction(parentTxid, transport),
      ]);

      const parentTx = parseTransaction(parentHex);
      const prevOut = parentTx.outputs[0];

      const inspected = inspectTransaction(spendHex);
      expect(inspected.txid).toBe(spendTxid);
      expect(inspected.sizeBytes).toBe(8079);
      expect(inspected.hybridInputCount).toBe(1);
      expect(inspected.inputs[0].secpPubKeyHex).toBe(
        "034edf08a74ec6376d4a696e9db1ccb57a5c5b8edf8810ba0c03969248c4fe1268"
      );
      expect(inspected.inputs[0].slhdsaPubKeyHex).toBe(
        "fcd72bbe3895cd99902406d568a85d1c4b5039f404e72b7660cd281be40f565a"
      );

      // Cryptographically verify BOTH Schnorr & SLH-DSA-SHA2-128s legs against real BCH sighash!
      const verified = verifyHybridTxInput(
        spendHex,
        0,
        prevOut.lockingScript,
        prevOut.valueSat,
        { crossVerifyWithNoble: true }
      );
      expect(verified.hash160Matches).toBe(true);
      expect(verified.secpValid).toBe(true);
      expect(verified.slhdsaValid).toBe(true);
      expect(verified.nobleCrossVerified).toBe(true);
      expect(verified.secpAlgorithm).toBe("schnorr");
      expect(verified.hashType).toBe(0x41);
      expect(verified.valid).toBe(true);

      // Verify compound pubkey P2PKH address helper matches parent output
      const addrCheck = pubkeyToP2pkhAddress(
        hexToBytes(
          "034edf08a74ec6376d4a696e9db1ccb57a5c5b8edf8810ba0c03969248c4fe1268" +
            "08" +
            "fcd72bbe3895cd99902406d568a85d1c4b5039f404e72b7660cd281be40f565a"
        ),
        "bchtest"
      );
      expect(bytesToHex(addrCheck.lockingScript)).toBe(bytesToHex(prevOut.lockingScript));
    } finally {
      await transport.close();
    }
  });
});
