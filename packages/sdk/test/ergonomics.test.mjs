import test from "node:test";
import assert from "node:assert/strict";

import {
  DEFAULT_API_URL,
  DeepPoolAcknowledgmentRequiredError,
  KAWAUSO_NETWORK_REALM,
  KawausoClient,
  MAX_WEBHOOK_BODY_BYTES,
  WebhookVerificationError,
  attestationSigningDigestForRealm,
  createCheckoutLink,
  createWebhookHandler,
  decodeCheckoutFragment,
  ml_dsa65,
  verifyWebhookRequest,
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

async function signWebhookHex(timestamp, rawBody, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const mac = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${timestamp}.${rawBody}`)),
  );
  return toHex(mac);
}

async function createAttestedMockFetch(statusSequence = ["completed"]) {
  const edPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const edPub = new Uint8Array(await crypto.subtle.exportKey("raw", edPair.publicKey));
  const mlPair = ml_dsa65.keygen(new Uint8Array(32).fill(0x31));
  let attestationCount = 0;
  let statusIdx = 0;
  let lastBuildDest = "";
  let lastUrl = "";

  const fetchImpl = async (url, init = {}) => {
    const u = new URL(String(url));
    lastUrl = u.origin;
    const headers = new Headers({
      "content-type": "application/json",
      "cache-control": "no-store",
    });

    if (u.pathname === "/v1/node/attestation") {
      attestationCount += 1;
      const nonce = u.searchParams.get("nonce") ?? "";
      const digest = attestationSigningDigestForRealm(
        KAWAUSO_NETWORK_REALM,
        fromHex(nonce),
        "0.1.0",
        fromHex(APPROVED_HASH),
        true,
        true,
        true,
        null,
      );
      const edSig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, edPair.privateKey, digest));
      const mlSig = ml_dsa65.sign(digest, mlPair.secretKey);
      const hybridSig = new Uint8Array(edSig.length + mlSig.length);
      hybridSig.set(edSig, 0);
      hybridSig.set(mlSig, edSig.length);
      return new Response(
        JSON.stringify({
          network_realm: KAWAUSO_NETWORK_REALM,
          release_version: "0.1.0",
          binary_sha256: APPROVED_HASH,
          landlock_active: true,
          seccomp_active: true,
          ram_only: true,
          nonce,
          pubkey_ed25519: toHex(edPub),
          pubkey_mldsa65: toHex(mlPair.publicKey),
          signature_hybrid: toHex(hybridSig),
        }),
        { status: 200, headers },
      );
    }

    if (u.pathname === "/v1/quotes") {
      return new Response(
        JSON.stringify({
          request_id: "req_env_1",
          pair_class: "xmr",
          best: {
            provider: "trocador",
            route_id: "rt_env_1",
            pair_class: "xmr",
            amount_out: "0.5",
            min_amount_out: "0.49",
            estimated_duration_secs: 120,
            affiliate_fee_bps: 100,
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
      const parsed = JSON.parse(String(init.body ?? "{}"));
      lastBuildDest = parsed.destination_address;
      return new Response(
        JSON.stringify({
          swap_id: "swp_env_1",
          deposit_address: "bc1qenvdeposit",
          deposit_chain: "bitcoin",
          deposit_asset: "BTC",
          expected_amount_in: "0.001",
          min_amount_out: "0.49",
          expires_at_unix: 1900000900,
        }),
        { status: 200, headers },
      );
    }

    if (u.pathname.startsWith("/v1/status/")) {
      const nextStatus = statusSequence[Math.min(statusIdx, statusSequence.length - 1)];
      statusIdx += 1;
      return new Response(
        JSON.stringify({
          tx_or_request_id: "swp_env_1",
          status: nextStatus,
          settlement_rail: "native_xmr",
          mode: "stream",
          confirmations: nextStatus === "completed" ? 10 : statusIdx,
          required_confirmations: 10,
          amount_in: "0.001",
          updated_at_unix: 1900001000,
        }),
        { status: 200, headers },
      );
    }

    return new Response(JSON.stringify({ error: "not found" }), { status: 404, headers });
  };

  return {
    fetchImpl,
    getAttestationCount: () => attestationCount,
    getLastBuildDest: () => lastBuildDest,
    getLastUrl: () => lastUrl,
  };
}

test("KawausoClient.fromEnv reads env vars, auto-enables attestation when pinned, resolves payout defaults, and fails closed", async () => {
  const mock = await createAttestedMockFetch();

  // Default URL is https://api.kawauso.cash when KAWAUSO_API_URL is unset
  const defaultClient = KawausoClient.fromEnv({
    env: {
      KAWAUSO_APPROVED_BINARY_HASHES: ` ${APPROVED_HASH} , ${"cd".repeat(32)} `,
      KAWAUSO_TOR_PROXY: "socks5h://127.0.0.1:9050",
      KAWAUSO_PAYOUT_XMR: "8DefaultXmrSubaddressFromEnv",
      KAWAUSO_PAYOUT_ZEC: "u1DefaultZecFromEnv",
      KAWAUSO_PAYOUT_USDC: "0x55649E01B5Df198D18D95b5cc5051630cfD45564",
    },
    fetchImpl: mock.fetchImpl,
  });

  assert.equal(defaultClient.getDefaultPayoutAddress("XMR"), "8DefaultXmrSubaddressFromEnv");
  assert.equal(defaultClient.getDefaultPayoutAddress("zcash:ZEC"), "u1DefaultZecFromEnv");
  assert.equal(defaultClient.getDefaultPayoutAddress("USDC"), "0x55649E01B5Df198D18D95b5cc5051630cfD45564");

  // createPayment omits toAddress and auto-resolves KAWAUSO_PAYOUT_XMR + runs fail-closed attestation
  const payment = await defaultClient.createPayment({
    payCoin: "BTC",
    receiveCoin: "XMR",
    amountIn: "0.001",
  });
  assert.equal(payment.swapId, "swp_env_1");
  assert.equal(mock.getLastUrl(), DEFAULT_API_URL);
  assert.equal(mock.getAttestationCount(), 1);
  assert.equal(mock.getLastBuildDest(), "8DefaultXmrSubaddressFromEnv");

  // Fail closed on invalid KAWAUSO_API_URL
  assert.throws(
    () => KawausoClient.fromEnv({ env: { KAWAUSO_API_URL: "http://insecure.example" } }),
    /http:\/\//,
  );

  // Fail closed on malformed KAWAUSO_APPROVED_BINARY_HASHES
  assert.throws(
    () => KawausoClient.fromEnv({ env: { KAWAUSO_APPROVED_BINARY_HASHES: "not-a-valid-sha256" } }),
    /Invalid SHA-256 hash/,
  );

  // Fail closed when TOR_SOCKS5_PROXY is set without SOCKS5h-capable fetchImpl (no clearnet fallback)
  assert.throws(
    () => KawausoClient.fromEnv({ env: { TOR_SOCKS5_PROXY: "socks5h://127.0.0.1:9050" } }),
    /SOCKS5h-capable fetchImpl/,
  );

  // Fail closed on non-socks5h proxy
  assert.throws(
    () =>
      KawausoClient.fromEnv({
        env: { TOR_SOCKS5_PROXY: "socks5://127.0.0.1:9050" },
        fetchImpl: mock.fetchImpl,
      }),
    /socks5h:\/\//,
  );
});

test("verifyWebhookRequest enforces 2 MiB cap, case-insensitive headers, HMAC + replay window, and typed event parsing", async () => {
  const secret = "whsec_ergonomics_ts";
  const now = 1_750_000_000;
  const sampleEvent = {
    event_id: "evt_123",
    event_type: "payment_spendable",
    swap_id: "swp_456",
    settlement_rail: "native_xmr",
    asset: "XMR",
    amount: "1.25",
    confirmations: 10,
    tx_hash: "0xdeadbeef",
    occurred_at_unix: now,
  };
  const rawBody = JSON.stringify(sampleEvent);
  const sigHex = await signWebhookHex(now, rawBody, secret);

  // Case-insensitive plain object headers (mixed case + array header)
  const verified = await verifyWebhookRequest(
    rawBody,
    {
      "x-privacypay-timestamp": String(now),
      "X-PRIVACYPAY-SIGNATURE": [`t=${now},v1=${sigHex}`],
    },
    secret,
    300,
    { nowUnix: now + 10 },
  );
  assert.deepEqual(verified, sampleEvent);

  // Standard Fetch Headers container
  const hdrs = new Headers({
    "X-PrivacyPay-Timestamp": String(now),
    "X-PrivacyPay-Signature": `t=${now},v1=${sigHex}`,
  });
  const verifiedFromHeaders = await verifyWebhookRequest(
    new TextEncoder().encode(rawBody),
    hdrs,
    secret,
    300,
    { nowUnix: now },
  );
  assert.equal(verifiedFromHeaders.event_id, "evt_123");

  // Rejects oversize (> 2 MiB) payload BEFORE JSON parse or HMAC
  const oversized = "a".repeat(MAX_WEBHOOK_BODY_BYTES + 1);
  await assert.rejects(
    () => verifyWebhookRequest(oversized, hdrs, secret, 300, { nowUnix: now }),
    (err) => err instanceof WebhookVerificationError && err.status === 413 && err.code === "PAYLOAD_TOO_LARGE",
  );

  // Rejects tampered signature (401)
  await assert.rejects(
    () =>
      verifyWebhookRequest(
        rawBody,
        { "x-privacypay-timestamp": String(now), "x-privacypay-signature": `t=${now},v1=${"00".repeat(32)}` },
        secret,
        300,
        { nowUnix: now },
      ),
    (err) => err instanceof WebhookVerificationError && err.status === 401 && err.code === "UNAUTHORIZED",
  );

  // Rejects stale replay (> 300s) (401)
  await assert.rejects(
    () => verifyWebhookRequest(rawBody, hdrs, secret, 300, { nowUnix: now + 301 }),
    (err) => err instanceof WebhookVerificationError && err.status === 401,
  );

  // Rejects malformed JSON even with valid signature (400)
  const badJson = "{not-valid-json";
  const badJsonSig = await signWebhookHex(now, badJson, secret);
  await assert.rejects(
    () =>
      verifyWebhookRequest(
        badJson,
        { "X-PrivacyPay-Timestamp": String(now), "X-PrivacyPay-Signature": `t=${now},v1=${badJsonSig}` },
        secret,
        300,
        { nowUnix: now },
      ),
    (err) => err instanceof WebhookVerificationError && err.status === 400 && err.code === "INVALID_PAYLOAD",
  );
});

test("createWebhookHandler returns 200, 401, 400, and 413 for Web Fetch Requests", async () => {
  const secret = "whsec_handler_ts";
  const now = 1_750_000_000;
  const received = [];
  const handler = createWebhookHandler(
    secret,
    async (evt) => {
      received.push(evt);
    },
    { nowUnix: () => now },
  );

  const event = {
    event_id: "evt_web_1",
    event_type: "payment_confirmed",
    swap_id: "swp_web_1",
    settlement_rail: "private_usdc",
    asset: "USDC",
    amount: "42.50",
    confirmations: 1,
    tx_hash: "0xabc",
    occurred_at_unix: now,
  };
  const body = JSON.stringify(event);
  const sig = await signWebhookHex(now, body, secret);

  // 200 OK
  const okRes = await handler(
    new Request("https://merchant.example/webhook", {
      method: "POST",
      headers: {
        "x-privacypay-timestamp": String(now),
        "x-privacypay-signature": `t=${now},v1=${sig}`,
      },
      body,
    }),
  );
  assert.equal(okRes.status, 200);
  assert.equal(received.length, 1);
  assert.equal(received[0].swap_id, "swp_web_1");

  // 401 Unauthorized on tampered signature
  const badSigRes = await handler(
    new Request("https://merchant.example/webhook", {
      method: "POST",
      headers: {
        "X-PrivacyPay-Timestamp": String(now),
        "X-PrivacyPay-Signature": `t=${now},v1=${"ff".repeat(32)}`,
      },
      body,
    }),
  );
  assert.equal(badSigRes.status, 401);

  // 400 Bad Request on malformed JSON with valid HMAC
  const malformed = "{broken";
  const malformedSig = await signWebhookHex(now, malformed, secret);
  const badJsonRes = await handler(
    new Request("https://merchant.example/webhook", {
      method: "POST",
      headers: {
        "X-PrivacyPay-Timestamp": String(now),
        "X-PrivacyPay-Signature": `t=${now},v1=${malformedSig}`,
      },
      body: malformed,
    }),
  );
  assert.equal(badJsonRes.status, 400);

  // 413 Payload Too Large on > 2 MiB body
  const hugeBody = "x".repeat(MAX_WEBHOOK_BODY_BYTES + 64);
  const tooLargeRes = await handler(
    new Request("https://merchant.example/webhook", {
      method: "POST",
      headers: {
        "X-PrivacyPay-Timestamp": String(now),
        "X-PrivacyPay-Signature": `t=${now},v1=${sig}`,
      },
      body: hugeBody,
    }),
  );
  assert.equal(tooLargeRes.status, 413);
});

test("KawausoClient.waitForPayment invokes onUpdate, resolves on terminal state, and times out cleanly", async () => {
  const mock = await createAttestedMockFetch(["pending", "confirming", "completed"]);
  const client = new KawausoClient({
    baseUrl: "https://api.kawauso.cash",
    fetchImpl: mock.fetchImpl,
  });

  const seen = [];
  const finalStatus = await client.waitForPayment("swp_env_1", {
    pollIntervalMs: 5,
    timeoutMs: 2000,
    onUpdate: (st) => {
      seen.push(st.status);
    },
  });
  assert.equal(finalStatus.status, "completed");
  assert.deepEqual(seen, ["pending", "confirming", "completed"]);

  // Timeout case
  const slowMock = await createAttestedMockFetch(["pending"]);
  const slowClient = new KawausoClient({
    baseUrl: "https://api.kawauso.cash",
    fetchImpl: slowMock.fetchImpl,
  });
  await assert.rejects(
    () => slowClient.waitForPayment("swp_slow", { pollIntervalMs: 10, timeoutMs: 25 }),
    /Timed out waiting for payment swp_slow/,
  );
});

test("createCheckoutLink auto-maps receiveCoin and expiry into a /pay#<b64u> URL", () => {
  const now = 1_750_000_000;
  const xmr = createCheckoutLink({
    baseUrl: "https://pay.kawauso.cash/",
    destination: "8YourFreshXmrSubaddress",
    amount: "1.25",
    receiveCoin: "XMR",
    mode: "deep_pool",
    expiresInSecs: 900,
    nowUnix: now,
  });
  assert.ok(xmr.url.startsWith("https://pay.kawauso.cash/pay#"));
  assert.equal(xmr.fragment.settlement_rail, "native_xmr");
  assert.equal(xmr.fragment.asset, "XMR");
  assert.equal(xmr.fragment.mode, "deep_pool");
  assert.equal(xmr.fragment.expires_at_unix, now + 900);
  const decoded = decodeCheckoutFragment(xmr.url.split("#")[1]);
  assert.deepEqual(decoded, xmr.fragment);

  const zec = createCheckoutLink({
    destination: "u1yourunifiedzcashaddress",
    amount: 25,
    receiveCoin: "ZEC",
    nowUnix: now,
  });
  assert.ok(zec.url.startsWith("/pay#"));
  assert.equal(zec.fragment.settlement_rail, "universal_private");
  assert.equal(zec.fragment.asset, "ZEC");
  assert.equal(zec.fragment.mode, "stream");
  assert.equal(zec.fragment.expires_at_unix, now + 1800);

  const usdc = createCheckoutLink({
    baseUrl: "https://kawauso.cash",
    destination: "0x55649E01B5Df198D18D95b5cc5051630cfD45564",
    amount: "99.50",
    receiveCoin: "USDC",
    merchantPubkeyHybrid: "pk_hybrid",
    merchantSigHybrid: "sig_hybrid",
    nowUnix: now,
  });
  assert.equal(usdc.fragment.settlement_rail, "private_usdc");
  assert.equal(usdc.fragment.merchant_pubkey_hybrid, "pk_hybrid");
  assert.equal(usdc.fragment.merchant_sig_hybrid, "sig_hybrid");

  // Client convenience wrapper uses default payout address from env
  const client = KawausoClient.fromEnv({
    env: { KAWAUSO_PAYOUT_XMR: "8EnvPayoutXmr" },
  });
  const fromClient = client.createCheckoutLink({
    amount: "0.5",
    receiveCoin: "XMR",
    nowUnix: now,
  });
  assert.equal(fromClient.fragment.destination, "8EnvPayoutXmr");
  assert.ok(fromClient.url.startsWith("https://api.kawauso.cash/pay#"));

  // Universal CheckoutTheme mapping into fragment keys
  const themed = createCheckoutLink({
    baseUrl: "https://kawauso.app",
    destination: "8ThemedXmrSubaddress",
    amount: "42.00",
    receiveCoin: "XMR",
    nowUnix: now,
    theme: {
      title: "Acme VPN Pro",
      brand: "Acme Privacy",
      accent: "#38a5ff",
      bgMode: "solid",
      bgColor: "#0f172a",
      bgUrl: "https://cdn.acme.example/bg.webp",
      borderColor: "#2b5680",
      avatarUrl: "https://cdn.acme.example/logo.png",
      successTitle: "License Activated",
      successSubtitle: "Your key is ready.",
    },
  });
  const decodedTheme = decodeCheckoutFragment(themed.url.split("#")[1]);
  assert.equal(decodedTheme.t, "Acme VPN Pro");
  assert.equal(decodedTheme.bn, "Acme Privacy");
  assert.equal(decodedTheme.ac, "#38a5ff");
  assert.equal(decodedTheme.bgMode, "solid");
  assert.equal(decodedTheme.bgColor, "#0f172a");
  assert.equal(decodedTheme.bg, "https://cdn.acme.example/bg.webp");
  assert.equal(decodedTheme.borderColor, "#2b5680");
  assert.equal(decodedTheme.av, "https://cdn.acme.example/logo.png");
  assert.equal(decodedTheme.okTitle, "License Activated");
  assert.equal(decodedTheme.okSub, "Your key is ready.");

  assert.throws(
    () =>
      createCheckoutLink({
        destination: "8ThemedXmrSubaddress",
        amount: "1",
        receiveCoin: "XMR",
        theme: { bgMode: "invalid" },
      }),
    /Unsupported theme\.bgMode/,
  );
});

test("createPayment enforces Deep Pool disclosure acknowledgment and propagates freeze-proof fields", async () => {
  let lastQuoteBody = null;
  let lastBuildBody = null;
  let buildCalls = 0;
  const disclosure = {
    settlement_window: "1-4 hours",
    requires_acknowledgment: true,
    freeze_protection: "Permissionless pool ragequit returns funds to origin if ASP rejects deposit.",
    summary: "Deep Pool settles in 1-4 hours with full self-custodial ragequit protection.",
  };

  const fetchImpl = async (url, init = {}) => {
    const u = new URL(String(url));
    const headers = new Headers({ "content-type": "application/json", "cache-control": "no-store" });
    if (u.pathname === "/v1/quotes") {
      lastQuoteBody = JSON.parse(String(init.body ?? "{}"));
      return new Response(
        JSON.stringify({
          request_id: "req_dp_1",
          pair_class: "same_chain_evm",
          best: {
            provider: "0xbow_v2",
            route_id: "rt_dp_1",
            pair_class: "same_chain_evm",
            amount_out: "98.0",
            min_amount_out: "97.5",
            estimated_duration_secs: 7200,
            affiliate_fee_bps: 200,
            positive_slippage_split_bps: 5000,
            requires_tor: true,
            custody_class: "permissionless",
            refund_guarantee: "pool_ragequit",
          },
          candidates: [],
          deep_pool_disclosure: disclosure,
          expires_at_unix: 1900000300,
        }),
        { status: 200, headers },
      );
    }
    if (u.pathname === "/v1/swap/build") {
      buildCalls += 1;
      lastBuildBody = JSON.parse(String(init.body ?? "{}"));
      return new Response(
        JSON.stringify({
          swap_id: "swp_dp_1",
          deposit_address: "0xPoolDeposit",
          deposit_chain: "ethereum",
          deposit_asset: "USDC",
          expected_amount_in: "100",
          min_amount_out: "97.5",
          expires_at_unix: 1900000900,
        }),
        { status: 200, headers },
      );
    }
    return new Response(JSON.stringify({ error: "not found" }), { status: 404, headers });
  };

  const client = new KawausoClient({ baseUrl: "https://api.kawauso.cash", fetchImpl });

  // Fail-closed when mode === "deep_pool" without acknowledgeDeepPool: true
  await assert.rejects(
    () =>
      client.createPayment({
        payCoin: "USDC",
        receiveCoin: "USDC",
        amountIn: "100",
        toAddress: "0x55649E01B5Df198D18D95b5cc5051630cfD45564",
        mode: "deep_pool",
      }),
    (err) =>
      err instanceof DeepPoolAcknowledgmentRequiredError &&
      err.code === "DEEP_POOL_ACKNOWLEDGMENT_REQUIRED" &&
      err.requestId === "req_dp_1" &&
      err.disclosure.settlement_window === "1-4 hours" &&
      err.message.includes(disclosure.summary),
  );
  assert.equal(buildCalls, 0);
  assert.equal("allow_custodial_exchanges" in lastQuoteBody, false);

  // Succeeds when acknowledgeDeepPool: true and forwards allowCustodialExchanges when requested
  const payment = await client.createPayment({
    payCoin: "USDC",
    receiveCoin: "USDC",
    amountIn: "100",
    toAddress: "0x55649E01B5Df198D18D95b5cc5051630cfD45564",
    mode: "deep_pool",
    allowCustodialExchanges: true,
    acknowledgeDeepPool: true,
  });
  assert.equal(buildCalls, 1);
  assert.equal(lastQuoteBody.allow_custodial_exchanges, true);
  assert.equal(lastBuildBody.acknowledge_deep_pool, true);
  assert.equal(payment.swapId, "swp_dp_1");
  assert.equal(payment.raw.quote.deep_pool_disclosure?.summary, disclosure.summary);
  assert.equal(payment.raw.quote.best?.custody_class, "permissionless");
  assert.equal(payment.raw.quote.best?.refund_guarantee, "pool_ragequit");
});

test("waitForPayment and pollUntilConfirmed resolve immediately on refunded and pool_rejected with recovery fields", async () => {
  for (const [terminalStatus, recoveryAction, recoveryNote] of [
    ["refunded", "protocol_auto_refund", "Returned automatically to refund address."],
    ["pool_rejected", "pool_ragequit", "Invoke permissionless ragequit to reclaim deposit to origin."],
  ]) {
    let calls = 0;
    const fetchImpl = async () => {
      calls += 1;
      return new Response(
        JSON.stringify({
          tx_or_request_id: `swp_${terminalStatus}`,
          status: terminalStatus,
          settlement_rail: "private_usdc",
          mode: "deep_pool",
          confirmations: 1,
          required_confirmations: 1,
          amount_in: "100",
          recovery_action: recoveryAction,
          recovery_note: recoveryNote,
          updated_at_unix: 1900001000,
        }),
        { status: 200, headers: { "content-type": "application/json", "cache-control": "no-store" } },
      );
    };

    const client = new KawausoClient({ baseUrl: "https://api.kawauso.cash", fetchImpl });
    const status = await client.waitForPayment(`swp_${terminalStatus}`, {
      pollIntervalMs: 5,
      timeoutMs: 2000,
    });
    assert.equal(calls, 1);
    assert.equal(status.status, terminalStatus);
    assert.equal(status.recovery_action, recoveryAction);
    assert.equal(status.recovery_note, recoveryNote);

    const polled = await client.pollUntilConfirmed(`swp_${terminalStatus}`, 5, 2000);
    assert.equal(calls, 2);
    assert.equal(polled.status, terminalStatus);
    assert.equal(polled.recovery_action, recoveryAction);
  }
});
