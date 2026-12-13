import test from "node:test";
import assert from "node:assert/strict";

import {
  KAWAUSO_NETWORK_REALM,
  attestationSigningDigestForRealm,
  blake3Hash,
  computeNodeWeights,
  createCheckoutFragment,
  deriveHybridKeypair,
  expectedTeeReportData,
  hedgedRace,
  ml_dsa65,
  toBase64Url,
  updatePeerEma,
  verifyCheckoutFragment,
  verifyNodeBeforeUse,
  verifyQuorumConsensus,
  verifyQuoteTamperFree,
  verifyWebhookSignature,
} from "../dist/index.js";

const APPROVED_HASH = "ab".repeat(32);
const TEE_MEASUREMENT = "cc".repeat(48);

function bytesToBase64(bytes) {
  return Buffer.from(bytes).toString("base64");
}

function buildValidSevSnpQuote(reportData32, measurement48, { debug = false, zeroSig = false, version = 2 } = {}) {
  const raw = new Uint8Array(1184);
  const view = new DataView(raw.buffer);
  view.setUint32(0, version, true);
  if (debug) {
    view.setBigUint64(0x08, 1n << 19n, true);
  }
  raw.set(reportData32, 0x50);
  raw.set(measurement48, 0x90);
  if (!zeroSig) {
    raw.fill(0x11, 0x2a0, 0x2e8);
    raw.fill(0x22, 0x2e8, 0x330);
  }
  return bytesToBase64(raw);
}

function buildValidTdxQuote(reportData32, measurement48, { debug = false, zeroSig = false, version = 4, teeType = 0x81 } = {}) {
  const raw = new Uint8Array(1020);
  const view = new DataView(raw.buffer);
  view.setUint16(0, version, true);
  view.setUint32(4, teeType, true);
  if (debug) {
    view.setBigUint64(168, 1n, true);
  }
  raw.set(measurement48, 184);
  raw.set(reportData32, 568);
  view.setUint32(632, 384, true);
  if (!zeroSig) {
    raw.fill(0x33, 636, 636 + 384);
  }
  return bytesToBase64(raw);
}

function toHex(u8) {
  return Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");
}

function fromHex(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

async function createNodeSigner() {
  const edPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const edPub = new Uint8Array(await crypto.subtle.exportKey("raw", edPair.publicKey));
  const mlSeed = new Uint8Array(32).fill(0x42);
  const mlPair = ml_dsa65.keygen(mlSeed);
  return {
    edPub,
    edPriv: edPair.privateKey,
    mlPub: mlPair.publicKey,
    mlPriv: mlPair.secretKey,
    async signAttestation({
      nonceHex,
      releaseVersion = "0.1.0",
      binarySha256 = APPROVED_HASH,
      networkRealm = KAWAUSO_NETWORK_REALM,
      landlockActive = true,
      seccompActive = true,
      ramOnly = true,
      tee = undefined,
    }) {
      const binBytes = fromHex(binarySha256);
      const digest = attestationSigningDigestForRealm(
        networkRealm,
        fromHex(nonceHex),
        releaseVersion,
        binBytes,
        landlockActive,
        seccompActive,
        ramOnly,
        tee,
      );
      const edSig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, edPair.privateKey, digest));
      const mlSig = ml_dsa65.sign(digest, mlPair.secretKey);
      const hybridSig = new Uint8Array(edSig.length + mlSig.length);
      hybridSig.set(edSig, 0);
      hybridSig.set(mlSig, edSig.length);
      return {
        network_realm: networkRealm,
        release_version: releaseVersion,
        binary_sha256: binarySha256,
        landlock_active: landlockActive,
        seccomp_active: seccompActive,
        ram_only: ramOnly,
        nonce: nonceHex,
        pubkey_ed25519: toHex(edPub),
        pubkey_mldsa65: toHex(mlPair.publicKey),
        signature_hybrid: toHex(hybridSig),
        ...(tee !== undefined ? { tee } : {}),
      };
    },
  };
}

function mockFetch(signer, payloadOverrides = {}, extraHeaders = {}) {
  return async (url) => {
    const u = new URL(String(url));
    const nonce = u.searchParams.get("nonce") ?? "";
    const signed = await signer.signAttestation({
      nonceHex: nonce,
      releaseVersion: payloadOverrides.release_version ?? "0.1.0",
      binarySha256: payloadOverrides.binary_sha256 ?? APPROVED_HASH,
      networkRealm: payloadOverrides.network_realm ?? KAWAUSO_NETWORK_REALM,
      landlockActive: payloadOverrides.landlock_active ?? true,
      seccompActive: payloadOverrides.seccomp_active ?? true,
      ramOnly: payloadOverrides.ram_only ?? true,
      tee: payloadOverrides.tee,
    });
    const body = { ...signed, ...payloadOverrides };
    const headers = new Headers({
      "content-type": "application/json",
      "cache-control": "no-store",
      ...extraHeaders,
    });
    return new Response(JSON.stringify(body), { status: 200, headers });
  };
}

test("blake3Hash matches official BLAKE3 empty and multi-chunk test vectors", () => {
  // Official BLAKE3 vector for empty input: af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262
  assert.equal(
    toHex(blake3Hash(new Uint8Array(0))),
    "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
  );
  // Cross-verified against official Rust `blake3 = "1.8.9"` crate for 2048-byte (2-chunk) input
  const input2048 = new Uint8Array(2048);
  for (let i = 0; i < 2048; i++) input2048[i] = i % 251;
  assert.equal(
    toHex(blake3Hash(input2048)),
    "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
  );
});

test("attestationSigningDigestForRealm matches canonical v2 Rust digest vectors", () => {
  const nonce = new Uint8Array(32).fill(0x7f);
  const bin = new Uint8Array(32).fill(0x42);
  assert.equal(
    toHex(attestationSigningDigestForRealm(KAWAUSO_NETWORK_REALM, nonce, "0.1.0", bin, true, true, true, null)),
    "fda3940e9e2fcd3afa77d2b3555fc2628eea2f3d40c3d68b4f6d0ee076ca2c21",
  );
  assert.equal(
    toHex(
      attestationSigningDigestForRealm(KAWAUSO_NETWORK_REALM, nonce, "0.1.0", bin, true, true, true, {
        kind: "amd_sev_snp",
        measurement_hex: "ab".repeat(48),
        quote_b64: "dGVzdC1xdW90ZQ==",
        report_data_hex: "cd".repeat(32),
      }),
    ),
    "5a848367c3a51e89aaaec3d858635dfd74d53d56e77451903c1168737587559b",
  );
  assert.equal(
    toHex(
      attestationSigningDigestForRealm(KAWAUSO_NETWORK_REALM, nonce, "0.1.0", bin, true, true, true, {
        kind: "intel_tdx",
        measurement_hex: "ab".repeat(48),
        quote_b64: "dGVzdC1xdW90ZQ==",
        report_data_hex: "cd".repeat(32),
      }),
    ),
    "91451797acb9be32da2eb47d69c7d2b2c9e6e55bf3250c0830406ac7e2153728",
  );
  assert.equal(
    toHex(
      attestationSigningDigestForRealm(KAWAUSO_NETWORK_REALM, nonce, "0.1.0", bin, true, true, true, {
        kind: "none",
        measurement_hex: "",
        quote_b64: "",
        report_data_hex: "",
      }),
    ),
    "9fdeb039fc3428198d9387bb50f849fac0b20577433006009828213c1746fd25",
  );
  assert.throws(() =>
    attestationSigningDigestForRealm(KAWAUSO_NETWORK_REALM, nonce, "0.1.0", bin, true, true, true, {
      kind: "invalid_tee",
      measurement_hex: "",
      quote_b64: "",
      report_data_hex: "",
    }),
  );
});

test("verifyNodeBeforeUse verifies real Ed25519 + ML-DSA-65 signatures, realm, SEV-SNP & TDX quotes, and teeSignatureVerifier", async () => {
  const signer = await createNodeSigner();
  const reportData = expectedTeeReportData(signer.edPub, signer.mlPub, fromHex(APPROVED_HASH));
  const measurementBytes = fromHex(TEE_MEASUREMENT);
  const sevTee = {
    kind: "amd_sev_snp",
    measurement_hex: TEE_MEASUREMENT,
    quote_b64: buildValidSevSnpQuote(reportData, measurementBytes),
    report_data_hex: toHex(reportData),
  };

  // requireTee=true without teeSignatureVerifier fails closed
  const noTeeVerifier = await verifyNodeBeforeUse("http://node111111111111.onion:8081", {
    approvedBinaryHashes: [APPROVED_HASH],
    requireTee: true,
    approvedTeeMeasurements: [TEE_MEASUREMENT],
    fetchImpl: mockFetch(signer, { tee: sevTee }),
  });
  assert.equal(noTeeVerifier.ok, false);
  assert.ok(noTeeVerifier.reasons.some((r) => r.includes("TEE hardware signature verifier required")));

  // Valid SEV-SNP quote with teeSignatureVerifier succeeds
  let verifiedKind = "";
  const verdict = await verifyNodeBeforeUse("http://node111111111111.onion:8081", {
    approvedBinaryHashes: [APPROVED_HASH],
    requireTee: true,
    approvedTeeMeasurements: [TEE_MEASUREMENT],
    teeSignatureVerifier: (kind, quoteBytes) => {
      verifiedKind = kind;
      return quoteBytes.length === 1184;
    },
    fetchImpl: mockFetch(signer, { tee: sevTee }),
  });
  assert.equal(verdict.ok, true, verdict.reasons.join("; "));
  assert.equal(verifiedKind, "amd_sev_snp");
  assert.deepEqual(verdict.reasons, []);
  assert.deepEqual(verdict.trackingHeadersDetected, []);
  assert.equal(verdict.binarySha256, APPROVED_HASH);

  // Valid TDX quote with teeSignatureVerifier succeeds
  const tdxTee = {
    kind: "intel_tdx",
    measurement_hex: TEE_MEASUREMENT,
    quote_b64: buildValidTdxQuote(reportData, measurementBytes),
    report_data_hex: toHex(reportData),
  };
  const tdxVerdict = await verifyNodeBeforeUse("http://node111111111111.onion:8081", {
    approvedBinaryHashes: [APPROVED_HASH],
    requireTee: true,
    approvedTeeMeasurements: [TEE_MEASUREMENT],
    teeSignatureVerifier: (kind, quoteBytes) => kind === "intel_tdx" && quoteBytes.length >= 1020,
    fetchImpl: mockFetch(signer, { tee: tdxTee }),
  });
  assert.equal(tdxVerdict.ok, true, tdxVerdict.reasons.join("; "));

  // Reject tee.kind == "none" even when requireTee=false
  const kindNone = await verifyNodeBeforeUse("http://kindnone.onion", {
    approvedBinaryHashes: [APPROVED_HASH],
    fetchImpl: mockFetch(signer, {
      tee: { kind: "none", measurement_hex: "", quote_b64: "", report_data_hex: "" },
    }),
  });
  assert.equal(kindNone.ok, false);
  assert.ok(kindNone.reasons.some((r) => r.includes("none")));

  // Reject SEV-SNP with debug policy bit 19 set
  const sevDebug = await verifyNodeBeforeUse("http://sevdebug.onion", {
    approvedBinaryHashes: [APPROVED_HASH],
    fetchImpl: mockFetch(signer, {
      tee: {
        kind: "amd_sev_snp",
        measurement_hex: TEE_MEASUREMENT,
        quote_b64: buildValidSevSnpQuote(reportData, measurementBytes, { debug: true }),
        report_data_hex: toHex(reportData),
      },
    }),
  });
  assert.equal(sevDebug.ok, false);
  assert.ok(sevDebug.reasons.some((r) => r.includes("debug")));

  // Reject TDX with debug bit 0 set
  const tdxDebug = await verifyNodeBeforeUse("http://tdxdebug.onion", {
    approvedBinaryHashes: [APPROVED_HASH],
    fetchImpl: mockFetch(signer, {
      tee: {
        kind: "intel_tdx",
        measurement_hex: TEE_MEASUREMENT,
        quote_b64: buildValidTdxQuote(reportData, measurementBytes, { debug: true }),
        report_data_hex: toHex(reportData),
      },
    }),
  });
  assert.equal(tdxDebug.ok, false);
  assert.ok(tdxDebug.reasons.some((r) => r.includes("debug")));

  // Reject HTTP 3xx redirect
  const redirected = await verifyNodeBeforeUse("http://redir.onion", {
    approvedBinaryHashes: [APPROVED_HASH],
    fetchImpl: async (_url, init) => {
      assert.equal(init?.redirect, "error");
      return new Response("", {
        status: 302,
        headers: { location: "https://evil.example", "cache-control": "no-store" },
      });
    },
  });
  assert.equal(redirected.ok, false);
  assert.ok(redirected.reasons.some((r) => r.includes("redirect")));
});

test("verifyNodeBeforeUse rejects forged signatures, realm mismatch, tampered TEE report_data, and tracking headers", async () => {
  const signer = await createNodeSigner();

  const forgedSig = await verifyNodeBeforeUse("http://forged.onion", {
    approvedBinaryHashes: [APPROVED_HASH],
    fetchImpl: mockFetch(signer, { signature_hybrid: "00".repeat(3373) }),
  });
  assert.equal(forgedSig.ok, false);
  assert.ok(forgedSig.reasons.some((r) => r.includes("Ed25519")));
  assert.ok(forgedSig.reasons.some((r) => r.includes("ML-DSA-65")));

  const wrongRealm = await verifyNodeBeforeUse("http://wrongrealm.onion", {
    approvedBinaryHashes: [APPROVED_HASH],
    fetchImpl: mockFetch(signer, { network_realm: "evil-testnet-v1" }),
  });
  assert.equal(wrongRealm.ok, false);
  assert.ok(wrongRealm.reasons.some((r) => r.includes("network_realm")));

  const badTeeReport = await verifyNodeBeforeUse("http://badtee.onion", {
    approvedBinaryHashes: [APPROVED_HASH],
    fetchImpl: mockFetch(signer, {
      tee: {
        kind: "amd_sev_snp",
        measurement_hex: TEE_MEASUREMENT,
        quote_b64: buildValidSevSnpQuote(new Uint8Array(32), fromHex(TEE_MEASUREMENT)),
        report_data_hex: "00".repeat(32),
      },
    }),
  });
  assert.equal(badTeeReport.ok, false);
  assert.ok(badTeeReport.reasons.some((r) => r.includes("report_data_hex")));

  const tamperedHash = await verifyNodeBeforeUse("http://evil.onion", {
    approvedBinaryHashes: [APPROVED_HASH],
    fetchImpl: mockFetch(signer, { binary_sha256: "ff".repeat(32) }),
  });
  assert.equal(tamperedHash.ok, false);
  assert.ok(tamperedHash.reasons.some((r) => r.includes("binary_sha256")));

  const noSandbox = await verifyNodeBeforeUse("http://nosandbox.onion", {
    approvedBinaryHashes: [APPROVED_HASH],
    fetchImpl: mockFetch(signer, { landlock_active: false, ram_only: false }),
  });
  assert.equal(noSandbox.ok, false);
  assert.ok(noSandbox.reasons.some((r) => r.includes("landlock_active")));
  assert.ok(noSandbox.reasons.some((r) => r.includes("ram_only")));

  const badNonce = await verifyNodeBeforeUse("http://replay.onion", {
    approvedBinaryHashes: [APPROVED_HASH],
    nonceHex: "aa".repeat(32),
    fetchImpl: mockFetch(signer, { nonce: "bb".repeat(32) }),
  });
  assert.equal(badNonce.ok, false);
  assert.ok(badNonce.reasons.some((r) => r.includes("nonce")));

  const tracked = await verifyNodeBeforeUse("http://tracker.onion", {
    approvedBinaryHashes: [APPROVED_HASH],
    fetchImpl: mockFetch(signer, {}, { "set-cookie": "sid=evil", etag: "\"track123\"" }),
  });
  assert.equal(tracked.ok, false);
  assert.deepEqual(tracked.trackingHeadersDetected, ["set-cookie", "etag"]);

  // v2 digest binds release_version and tee: tampering with either after signing must fail signatures
  const tamperedRelease = await verifyNodeBeforeUse("http://tampered-ver.onion", {
    approvedBinaryHashes: [APPROVED_HASH],
    fetchImpl: async (url) => {
      const nonce = new URL(String(url)).searchParams.get("nonce") ?? "";
      const signed = await signer.signAttestation({ nonceHex: nonce });
      signed.release_version = "9.9.9-evil";
      return new Response(JSON.stringify(signed), {
        status: 200,
        headers: { "content-type": "application/json", "cache-control": "no-store" },
      });
    },
  });
  assert.equal(tamperedRelease.ok, false);
  assert.ok(tamperedRelease.reasons.some((r) => r.includes("Ed25519")));
  assert.ok(tamperedRelease.reasons.some((r) => r.includes("ML-DSA-65")));

  const strippedTee = await verifyNodeBeforeUse("http://stripped-tee.onion", {
    approvedBinaryHashes: [APPROVED_HASH],
    fetchImpl: async (url) => {
      const nonce = new URL(String(url)).searchParams.get("nonce") ?? "";
      const rd = expectedTeeReportData(signer.edPub, signer.mlPub, fromHex(APPROVED_HASH));
      const signed = await signer.signAttestation({
        nonceHex: nonce,
        tee: {
          kind: "amd_sev_snp",
          measurement_hex: "cc".repeat(32),
          quote_b64: "dGVzdC1xdW90ZQ==",
          report_data_hex: toHex(rd),
        },
      });
      delete signed.tee;
      return new Response(JSON.stringify(signed), {
        status: 200,
        headers: { "content-type": "application/json", "cache-control": "no-store" },
      });
    },
  });
  assert.equal(strippedTee.ok, false);
  assert.ok(strippedTee.reasons.some((r) => r.includes("Ed25519")));
  assert.ok(strippedTee.reasons.some((r) => r.includes("ML-DSA-65")));
});

test("MED-02 & LOW-03: constant-time webhook replay check, checkout fragment expiry, domain-separated seed KDF, large base64url", async () => {
  // Large payload toBase64Url must not throw RangeError
  const big = new Uint8Array(200_000).fill(0x5a);
  const encodedBig = toBase64Url(big);
  assert.ok(encodedBig.length > 260_000);

  // Domain-separated seed derivation produces distinct seeds from raw seed32
  const seed = new Uint8Array(32).fill(0x11);
  const derived = deriveHybridKeypair(seed);
  const rawMldsa = ml_dsa65.keygen(seed);
  assert.notEqual(toHex(derived.mldsa.publicKey), toHex(rawMldsa.publicKey));

  // Checkout fragment signing, verification, and expiry check
  const edPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const edPub = new Uint8Array(await crypto.subtle.exportKey("raw", edPair.publicKey));
  const hybridPub = new Uint8Array(edPub.length + derived.mldsa.publicKey.length);
  hybridPub.set(edPub, 0);
  hybridPub.set(derived.mldsa.publicKey, edPub.length);

  const now = Math.floor(Date.now() / 1000);
  const { fragment } = await createCheckoutFragment(
    {
      destination: "8YourXmrAddress",
      amount: "1.5",
      settlement_rail: "native_xmr",
      asset: "XMR",
      encrypted_order_ref: "sealed_ref",
      merchant_pubkey_hybrid: toBase64Url(hybridPub),
      mode: "deep_pool",
      expires_at_unix: now + 600,
    },
    edPair.privateKey,
    derived.mldsa.secretKey,
  );
  assert.equal(await verifyCheckoutFragment(fragment, now), true);
  assert.equal(await verifyCheckoutFragment(fragment, now + 601), false);

  // Webhook HMAC: cross-check t= and enforce replay window
  const secret = "whsec_ts_test_secret";
  const body = JSON.stringify({ event_type: "payment_spendable" });
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${now}.${body}`)));
  const sigHex = toHex(mac);
  const hdr = `t=${now},v1=${sigHex}`;

  assert.equal(await verifyWebhookSignature(now, body, hdr, secret, { nowUnix: now }), true);
  assert.equal(await verifyWebhookSignature(now, body, `t=${now + 1},v1=${sigHex}`, secret, { nowUnix: now }), false);
  assert.equal(await verifyWebhookSignature(now, body, hdr, secret, { nowUnix: now + 301 }), false);
  assert.equal(await verifyWebhookSignature(now, body, hdr, secret, { nowUnix: now + 301, maxAgeSecs: 0 }), true);
});

test("verifyQuorumConsensus resolves majority and flags dissenting or equivocating operators", () => {
  const ok = verifyQuorumConsensus([
    { operatorId: "op_1", value: "0xroot_good" },
    { operatorId: "op_2", value: "0xroot_good" },
    { operatorId: "op_evil", value: "0xroot_forged" },
  ]);
  assert.equal(ok.ok, true);
  assert.equal(ok.consensus, "0xroot_good");
  assert.deepEqual(ok.agreeingOperators, ["op_1", "op_2"]);
  assert.deepEqual(ok.dissentingOperators, ["op_evil"]);

  const single = verifyQuorumConsensus([
    { operatorId: "op_1", value: "0xroot_good" },
    { operatorId: "op_1", value: "0xroot_good" },
  ]);
  assert.equal(single.ok, false);

  const equivocating = verifyQuorumConsensus([
    { operatorId: "op_1", value: "0xroot_good" },
    { operatorId: "op_2", value: "0xroot_good" },
    { operatorId: "op_shady", value: "0xroot_good" },
    { operatorId: "op_shady", value: "0xroot_bad" },
  ]);
  assert.equal(equivocating.ok, true);
  assert.deepEqual(equivocating.dissentingOperators, ["op_shady"]);

  // V2-M03: 2 honest + 3 equivocating = 5 unique operators -> 2*2 <= 5 MUST NOT pass quorum
  const majorityEquivocating = verifyQuorumConsensus([
    { operatorId: "op_1", value: "0xroot_good" },
    { operatorId: "op_2", value: "0xroot_good" },
    { operatorId: "op_bad1", value: "a" },
    { operatorId: "op_bad1", value: "b" },
    { operatorId: "op_bad2", value: "a" },
    { operatorId: "op_bad2", value: "b" },
    { operatorId: "op_bad3", value: "a" },
    { operatorId: "op_bad3", value: "b" },
  ]);
  assert.equal(majorityEquivocating.ok, false);
  assert.equal(majorityEquivocating.uniqueOperators, 5);

  // Untrimmed operatorId must be rejected
  const untrimmed = verifyQuorumConsensus([
    { operatorId: " op_1 ", value: "0xroot_good" },
    { operatorId: "op_2", value: "0xroot_good" },
  ]);
  assert.equal(untrimmed.ok, false);
});

test("V2-C11 & V2-H11: computeNodeWeights operator aggregation/cap, updatePeerEma guards, and hedgedRace no double-launch", async () => {
  // 5 unique operators, where op_a runs 4 fast nodes (whitespace padded) -> total weight for op_a capped at <= 0.20
  const peers = [
    { id: "n1", operatorId: " op_a ", url: "http://a1.onion", emaLatencyMs: 5, successRate: 1 },
    { id: "n2", operatorId: "op_a", url: "http://a2.onion", emaLatencyMs: 5, successRate: 1 },
    { id: "n3", operatorId: "op_a", url: "http://a3.onion", emaLatencyMs: 5, successRate: 1 },
    { id: "n4", operatorId: "op_a", url: "http://a4.onion", emaLatencyMs: 5, successRate: 1 },
    { id: "n5", operatorId: "op_b", url: "http://b1.onion", emaLatencyMs: 100, successRate: 0.98 },
    { id: "n6", operatorId: "op_c", url: "http://c1.onion", emaLatencyMs: 100, successRate: 0.98 },
    { id: "n7", operatorId: "op_d", url: "http://d1.onion", emaLatencyMs: 100, successRate: 0.98 },
    { id: "n8", operatorId: "op_e", url: "http://e1.onion", emaLatencyMs: 100, successRate: 0.98 },
  ];
  const weights = computeNodeWeights(peers);
  const opASum = weights[0] + weights[1] + weights[2] + weights[3];
  assert.ok(opASum <= 0.200001, `expected op_a total weight <= 0.20, got ${opASum}`);
  const totalWeight = weights.reduce((a, b) => a + b, 0);
  assert.ok(Math.abs(totalWeight - 1.0) < 1e-6);

  // updatePeerEma: NaN/Infinity ignored, fast failure does NOT lower emaLatencyMs
  const peer = { id: "p1", url: "http://p1.onion", emaLatencyMs: 200, successRate: 1.0 };
  updatePeerEma(peer, true, Number.NaN);
  assert.equal(peer.emaLatencyMs, 200);
  updatePeerEma(peer, false, 5);
  assert.ok(peer.emaLatencyMs >= 200, `expected failure not to lower emaLatencyMs, got ${peer.emaLatencyMs}`);
  updatePeerEma(peer, true, 999_999);
  assert.ok(peer.emaLatencyMs <= 60_000);

  // hedgedRace: fast failure on idx 0 immediately launches idx 1, and timer for idx 1 must NOT double-launch idx 1
  const launches = new Map();
  const outcome = await hedgedRace(
    [
      { id: "p0", url: "http://p0.onion" },
      { id: "p1", url: "http://p1.onion" },
      { id: "p2", url: "http://p2.onion" },
    ],
    async (target) => {
      launches.set(target.id, (launches.get(target.id) ?? 0) + 1);
      if (target.id === "p0") throw new Error("fast fail");
      if (target.id === "p1") {
        await new Promise((r) => setTimeout(r, 40));
        return "ok-p1";
      }
      await new Promise((r) => setTimeout(r, 80));
      return "ok-p2";
    },
    { hedgeDelayMs: 15, maxRacers: 3 },
  );
  assert.equal(outcome.value, "ok-p1");
  assert.equal(launches.get("p0"), 1);
  assert.equal(launches.get("p1"), 1);
});

test("verifyQuoteTamperFree enforces payout address, fee cap, slippage floor, and expiry", () => {
  const recipient = "0x55649E01B5Df198D18D95b5cc5051630cfD45564";
  const good = verifyQuoteTamperFree(
    {
      recipient: recipient.toLowerCase(),
      calldataRecipient: recipient,
      affiliateFeeBps: 75,
      amountOut: "1000000",
      minAmountOut: "995000",
      expiresAtUnix: 2000,
      nowUnix: 1000,
    },
    recipient,
    200,
  );
  assert.equal(good.ok, true);
  assert.deepEqual(good.reasons, []);

  const hijacked = verifyQuoteTamperFree(
    {
      recipient: "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
      affiliateFeeBps: 500,
      amountOut: "1000000",
      minAmountOut: "0",
      expiresAtUnix: 500,
      nowUnix: 1000,
    },
    recipient,
    200,
  );
  assert.equal(hijacked.ok, false);
  assert.equal(hijacked.reasons.length, 4);
});
