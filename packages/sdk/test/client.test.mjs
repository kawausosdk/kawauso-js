import test from "node:test";
import assert from "node:assert/strict";

import {
  KAWAUSO_NETWORK_REALM,
  KawausoClient,
  attestationSigningDigestForRealm,
  ml_dsa65,
} from "../dist/index.js";

const APPROVED_HASH = "ab".repeat(32);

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
  const mlPair = ml_dsa65.keygen(new Uint8Array(32).fill(0x24));
  return async ({ nonce, releaseVersion = "0.1.0", binarySha256 = APPROVED_HASH, landlockActive = true }) => {
    const digest = attestationSigningDigestForRealm(
      KAWAUSO_NETWORK_REALM,
      fromHex(nonce),
      releaseVersion,
      fromHex(binarySha256),
      landlockActive,
      true,
      true,
      null,
    );
    const edSig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, edPair.privateKey, digest));
    const mlSig = ml_dsa65.sign(digest, mlPair.secretKey);
    const hybridSig = new Uint8Array(edSig.length + mlSig.length);
    hybridSig.set(edSig, 0);
    hybridSig.set(mlSig, edSig.length);
    return {
      network_realm: KAWAUSO_NETWORK_REALM,
      release_version: releaseVersion,
      binary_sha256: binarySha256,
      landlock_active: landlockActive,
      seccomp_active: true,
      ram_only: true,
      nonce,
      pubkey_ed25519: toHex(edPub),
      pubkey_mldsa65: toHex(mlPair.publicKey),
      signature_hybrid: toHex(hybridSig),
    };
  };
}

async function createMockFetch(opts = {}) {
  const signAtt = await createNodeSigner();
  const counts = { attestation: 0, quotes: 0, build: 0, status: 0 };
  const attestedHosts = [];
  let lastQuoteBody = null;
  let lastBuildBody = null;
  let lastRelayBody = null;
  let lastRequestHeaders = null;
  let powHeaderValue = null;
  let powSent = false;

  const fetchImpl = async (url, init = {}) => {
    const u = new URL(String(url));
    assert.equal(init.redirect, "error");
    lastRequestHeaders = new Headers(init.headers);
    const headers = new Headers({
      "content-type": "application/json",
      "cache-control": "no-store",
    });

    if (u.pathname === "/v1/node/attestation") {
      counts.attestation += 1;
      attestedHosts.push(u.host);
      if (opts.injectTrackingHeader || (opts.failHost && u.host === opts.failHost)) {
        headers.set("set-cookie", "sid=track");
      }
      const nonce = u.searchParams.get("nonce") ?? "";
      const body = await signAtt({
        nonce,
        binarySha256: opts.binarySha256 ?? APPROVED_HASH,
        landlockActive: opts.landlockActive ?? true,
      });
      return new Response(JSON.stringify(body), { status: 200, headers });
    }

    if (u.pathname === "/v1/quotes") {
      if (opts.failPrimaryQuotes && u.host === "api.kawauso.xyz") {
        return new Response(JSON.stringify({ error: "unavailable" }), { status: 503, headers });
      }
      counts.quotes += 1;
      const reqHeaders = new Headers(init.headers);
      if (opts.requirePow && !reqHeaders.get("x-kawauso-pow")) {
        headers.set("x-kawauso-pow-challenge", "kawauso-pow-v1.ts");
        if (opts.powBits !== undefined) {
          headers.set("x-kawauso-pow-bits", String(opts.powBits));
        }
        return new Response(JSON.stringify({ error: "rate limit" }), { status: 429, headers });
      }
      if (reqHeaders.get("x-kawauso-pow")) {
        powSent = true;
        powHeaderValue = reqHeaders.get("x-kawauso-pow");
      }
      lastQuoteBody = JSON.parse(String(init.body ?? "{}"));
      return new Response(
        JSON.stringify({
          request_id: "req_ts_1",
          pair_class: "xmr",
          best: {
            provider: "trocador",
            route_id: "rt_ts_1",
            pair_class: "xmr",
            amount_out: "0.31",
            min_amount_out: "0.30",
            estimated_duration_secs: 180,
            affiliate_fee_bps: opts.affiliateFeeBps ?? 150,
            positive_slippage_split_bps: 5000,
            requires_tor: true,
          },
          candidates: [],
          expires_at_unix: 1900000300,
        }),
        { status: 200, headers },
      );
    }

    if (u.pathname === "/v1/swap/build") {
      counts.build += 1;
      lastBuildBody = JSON.parse(String(init.body ?? "{}"));
      return new Response(
        JSON.stringify({
          swap_id: "swp_ts_1",
          deposit_address: "bc1qexampledepositaddress",
          deposit_chain: "bitcoin",
          deposit_asset: "BTC",
          expected_amount_in: "0.00052",
          min_amount_out: "0.30",
          expires_at_unix: 1900000900,
        }),
        { status: 200, headers },
      );
    }

    if (u.pathname.startsWith("/v1/status/")) {
      counts.status += 1;
      return new Response(
        JSON.stringify({
          tx_or_request_id: "swp_ts_1",
          status: "completed",
          settlement_rail: "native_xmr",
          mode: "stream",
          confirmations: 10,
          required_confirmations: 10,
          amount_in: "0.00052",
          updated_at_unix: 1900001000,
        }),
        { status: 200, headers },
      );
    }

    if (u.pathname === "/v1/relay/task") {
      lastRelayBody = JSON.parse(String(init.body ?? "{}"));
      return new Response(JSON.stringify({ ok: true, chunk: "0xabc" }), { status: 200, headers });
    }

    return new Response(JSON.stringify({ error: "not found" }), { status: 404, headers });
  };

  return {
    fetchImpl,
    counts,
    attestedHosts,
    getLastQuoteBody: () => lastQuoteBody,
    getLastBuildBody: () => lastBuildBody,
    getLastRelayBody: () => lastRelayBody,
    getLastRequestHeaders: () => lastRequestHeaders,
    getPowHeaderValue: () => powHeaderValue,
    wasPowSent: () => powSent,
  };
}

test("KawausoClient.createPayment auto-verifies once, caches attestation with TTL, solves X-Kawauso-Pow-Bits, and builds swap", async () => {
  const mock = await createMockFetch({ requirePow: true, powBits: 10 });
  const client = new KawausoClient({
    baseUrl: "https://api.kawauso.xyz",
    approvedBinaryHashes: [APPROVED_HASH],
    torSocks5Proxy: "socks5h://127.0.0.1:9050",
    attestationCacheTtlMs: 40,
    fetchImpl: mock.fetchImpl,
  });

  // Lazy: no attestation call made during construction
  assert.equal(mock.counts.attestation, 0);

  const payment = await client.createPayment({
    payCoin: "BTC",
    receiveCoin: "XMR",
    amountIn: "0.00052",
    toAddress: "8YourFreshXmrSubaddress",
  });

  assert.equal(payment.swapId, "swp_ts_1");
  assert.equal(payment.depositAddress, "bc1qexampledepositaddress");
  assert.equal(payment.payCoin, "BTC");
  assert.equal(mock.getLastQuoteBody().amount_in, "0.00052");
  assert.equal(mock.wasPowSent(), true);
  // Verify PoW solution satisfies 10 leading zero bits
  const powDigest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(mock.getPowHeaderValue())),
  );
  assert.equal(powDigest[0], 0);
  assert.equal(powDigest[1] & 0xc0, 0);
  // CRIT-06: X-Kawauso-Tor-Proxy header must NEVER be emitted
  assert.equal(mock.getLastRequestHeaders().get("x-kawauso-tor-proxy"), null);

  // Subsequent API call reuses cached attestation verdict within TTL
  const status = await client.getStatus(payment.swapId);
  assert.equal(status.status, "completed");
  assert.equal(mock.counts.attestation, 1);
  assert.equal(client.getNodeVerdict()?.ok, true);

  // V2-L03: After TTL expires, client re-attests
  await new Promise((r) => setTimeout(r, 50));
  assert.equal(client.getNodeVerdict(), undefined);
  await client.getStatus(payment.swapId);
  assert.equal(mock.counts.attestation, 2);

  // V2-C14: fetchAspStateChunk wraps { task, credit } when WorkCredit is supplied
  await client.fetchAspStateChunk(
    { tree_root: "0xroot", chunk_index: 3, expected_hash: "0xhash" },
    { credit_kind: "blind_voucher", voucher: { id: "v1" } },
  );
  assert.deepEqual(mock.getLastRelayBody(), {
    task: {
      kind: "asp_state_chunk_fetch",
      tree_root: "0xroot",
      chunk_index: 3,
      expected_hash: "0xhash",
    },
    credit: { credit_kind: "blind_voucher", voucher: { id: "v1" } },
  });
});

test("KawausoClient handles unpinned defaults vs explicit requireAttestation, rejects amountUsd for volatile coins, and verifies failover peers", async () => {
  const mock = await createMockFetch();

  // V2-C09: Default unpinned client does NOT crash when approvedBinaryHashes is omitted
  const defaultUnpinned = new KawausoClient({
    baseUrl: "https://api.kawauso.xyz",
    fetchImpl: mock.fetchImpl,
  });
  const okStatus = await defaultUnpinned.getStatus("swp_default");
  assert.equal(okStatus.status, "completed");
  assert.equal(mock.counts.attestation, 0);

  // V2-C09: Explicit requireAttestation=true or autoVerify=true without approvedBinaryHashes fails closed
  const strictUnpinned = new KawausoClient({
    baseUrl: "https://api.kawauso.xyz",
    requireAttestation: true,
    fetchImpl: mock.fetchImpl,
  });
  await assert.rejects(
    () =>
      strictUnpinned.createPayment({
        payCoin: "BTC",
        receiveCoin: "XMR",
        amountIn: "0.001",
        toAddress: "8YourXmrSubaddress",
      }),
    /approvedBinaryHashes allowlist is empty/,
  );

  // V2-C10: amountUsd rejected for volatile assets (ETH/BTC/SOL), allowed for USD stablecoins
  await assert.rejects(
    () =>
      defaultUnpinned.createPayment({
        payCoin: "ETH",
        receiveCoin: "XMR",
        amountUsd: 50,
        toAddress: "8YourXmrSubaddress",
      }),
    /amountUsd is only allowed for USD stablecoins/,
  );
  const stablePay = await defaultUnpinned.createPayment({
    payCoin: "base:USDC",
    receiveCoin: "XMR",
    amountUsd: 50,
    toAddress: "8YourXmrSubaddress",
  });
  assert.equal(stablePay.payCoin, "USDC");
  assert.equal(mock.getLastQuoteBody().amount_in, "50");

  // V2-C10: Default PoW difficulty without X-Kawauso-Pow-Bits header is 16 bits
  const pow16Mock = await createMockFetch({ requirePow: true });
  const pow16Client = new KawausoClient({
    baseUrl: "https://api.kawauso.xyz",
    fetchImpl: pow16Mock.fetchImpl,
  });
  await pow16Client.getQuotes({
    source_chain: "ethereum",
    source_asset: "USDC",
    destination_chain: "monero",
    destination_asset: "XMR",
    amount_in: "10",
    settlement_rail: "native_xmr",
    mode: "stream",
  });
  const pow16Digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(pow16Mock.getPowHeaderValue())),
  );
  assert.equal(pow16Digest[0], 0);
  assert.equal(pow16Digest[1], 0);

  // CRIT-06: non-socks5h proxy rejected; socks5h without custom fetchImpl fails closed
  assert.throws(
    () =>
      new KawausoClient({
        baseUrl: "https://api.kawauso.xyz",
        torSocks5Proxy: "socks5://127.0.0.1:9050",
        fetchImpl: mock.fetchImpl,
      }),
    /socks5h:\/\//,
  );
  assert.throws(
    () =>
      new KawausoClient({
        baseUrl: "https://api.kawauso.xyz",
        torSocks5Proxy: "socks5h://127.0.0.1:9050",
      }),
    /SOCKS5h-capable fetchImpl/,
  );

  // CRIT-05: failover peer in quoteNodes MUST be attested before sending requests
  const failoverMock = await createMockFetch({
    failPrimaryQuotes: true,
    failHost: "rogue-peer.onion",
  });
  const failoverClient = new KawausoClient({
    baseUrl: "https://api.kawauso.xyz",
    approvedBinaryHashes: [APPROVED_HASH],
    quoteNodes: [{ id: "rogue", url: "http://rogue-peer.onion" }],
    hedgeDelayMs: 20,
    fetchImpl: failoverMock.fetchImpl,
  });
  await assert.rejects(
    () =>
      failoverClient.getQuotes({
        source_chain: "bitcoin",
        source_asset: "BTC",
        destination_chain: "monero",
        destination_asset: "XMR",
        amount_in: "10",
        settlement_rail: "native_xmr",
        mode: "deep_pool",
      }),
    /Node attestation failed|503/,
  );
  assert.ok(failoverMock.attestedHosts.includes("rogue-peer.onion"));
  assert.equal(failoverMock.counts.quotes, 0);
});

test("KawausoClient supports autoVerify=false for local mocks and enforces maxFeeBps ceiling", async () => {
  const mockOnly = await createMockFetch({ landlockActive: false });
  const devClient = new KawausoClient({
    baseUrl: "http://127.0.0.1:8080",
    autoVerify: false,
    fetchImpl: mockOnly.fetchImpl,
  });
  const payment = await devClient.createPayment({
    payCoin: "base:USDC",
    receiveCoin: "ZEC",
    amountUsd: 100,
    toAddress: "u1yourunifiedzcashaddress",
    mode: "deep_pool",
  });
  assert.equal(mockOnly.counts.attestation, 0);
  assert.equal(payment.payCoin, "USDC");

  const feeMock = await createMockFetch({ affiliateFeeBps: 750 });
  const feeClient = new KawausoClient({
    baseUrl: "https://api.kawauso.xyz",
    autoVerify: false,
    fetchImpl: feeMock.fetchImpl,
  });
  await assert.rejects(
    () =>
      feeClient.createPayment({
        payCoin: "ETH",
        receiveCoin: "USDC",
        amountIn: "0.05",
        toAddress: "0x55649E01B5Df198D18D95b5cc5051630cfD45564",
        maxFeeBps: 250,
      }),
    /exceeds maxFeeBps/,
  );
  assert.equal(feeMock.counts.build, 0);
});
