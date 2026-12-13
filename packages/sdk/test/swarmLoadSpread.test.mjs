import assert from "node:assert/strict";
import test from "node:test";

import {
  KawausoClient,
  computeNodeWeights,
  parseLoadHeader,
  parseRetryAfterSecs,
  selectWeightedSpreadOrder,
  updatePeerLoad,
} from "../dist/index.js";

test("updatePeerLoad and computeNodeWeights smoothly reduce weight of overloaded nodes while keeping <= 20% operator cap at >= 5 operators", () => {
  const now = 1_750_000_000_000;
  // 6 distinct operators: op_busy gets X-Kawauso-Load updates; op_fast has ultra-low latency (tests 20% cap)
  const peers = [
    { id: "busy-1", operatorId: "op_busy", url: "https://busy.swarm.example", emaLatencyMs: 100, successRate: 0.99 },
    { id: "fast-1", operatorId: "op_fast", url: "https://fast1.swarm.example", emaLatencyMs: 5, successRate: 1.0 },
    { id: "fast-2", operatorId: "op_fast", url: "https://fast2.swarm.example", emaLatencyMs: 5, successRate: 1.0 },
    { id: "n3", operatorId: "op_3", url: "https://n3.swarm.example", emaLatencyMs: 100, successRate: 0.99 },
    { id: "n4", operatorId: "op_4", url: "https://n4.swarm.example", emaLatencyMs: 100, successRate: 0.99 },
    { id: "n5", operatorId: "op_5", url: "https://n5.swarm.example", emaLatencyMs: 100, successRate: 0.99 },
    { id: "n6", operatorId: "op_6", url: "https://n6.swarm.example", emaLatencyMs: 100, successRate: 0.99 },
  ];

  const baseline = computeNodeWeights(peers, now);
  const baselineBusy = baseline[0];

  // Smooth EMA progression: 0 -> 36 -> 57.6 -> 70.56 -> 78.336
  updatePeerLoad(peers[0], 90, undefined, now);
  assert.ok(Math.abs(peers[0].loadPct - 36) < 1e-6);
  const w1 = computeNodeWeights(peers, now);
  assert.ok(w1[0] < baselineBusy, `expected load 36% to lower weight (${w1[0]} < ${baselineBusy})`);

  updatePeerLoad(peers[0], 90, undefined, now);
  assert.ok(Math.abs(peers[0].loadPct - 57.6) < 1e-6);
  const w2 = computeNodeWeights(peers, now);
  assert.ok(w2[0] < w1[0], `expected load 57.6% to lower weight further (${w2[0]} < ${w1[0]})`);

  updatePeerLoad(peers[0], 90, undefined, now);
  const w3 = computeNodeWeights(peers, now);
  assert.ok(w3[0] < w2[0], `expected load 70.56% to lower weight further (${w3[0]} < ${w2[0]})`);

  // Verify strict <= 20% per-operator cap across all 6 eligible operators
  const opFastSum = w3[1] + w3[2];
  assert.ok(opFastSum <= 0.200001, `expected op_fast combined weight <= 0.20, got ${opFastSum}`);
  for (const idx of [0, 3, 4, 5, 6]) {
    assert.ok(w3[idx] <= 0.200001, `expected operator idx ${idx} weight <= 0.20, got ${w3[idx]}`);
  }
  const sum = w3.reduce((a, b) => a + b, 0);
  assert.ok(Math.abs(sum - 1.0) < 1e-6, `expected weights to sum to 1.0, got ${sum}`);

  // Cooldown from loadPct >= 95 or Retry-After zeroes peer weight while healthy peers exist
  updatePeerLoad(peers[0], 96, 12, now);
  assert.equal(peers[0].cooldownUntilMs, now + 12_000);
  const wCooling = computeNodeWeights(peers, now + 5_000);
  assert.equal(wCooling[0], 0);
  // Remaining 5 eligible operators still respect <= 20% cap
  assert.ok(wCooling[1] + wCooling[2] <= 0.200001);

  // After cooldown expires, peer re-enters weighting
  const wRecovered = computeNodeWeights(peers, now + 12_001);
  assert.ok(wRecovered[0] > 0);

  // Cooldown clamping: min 1s, max 30s
  updatePeerLoad(peers[0], 50, 0.1, now);
  assert.equal(peers[0].cooldownUntilMs, now + 1_000);
  updatePeerLoad(peers[0], 50, 120, now);
  assert.equal(peers[0].cooldownUntilMs, now + 30_000);

  // Graceful fallback when ALL peers are in cooldown (never stalls with all-zero weights)
  const allCooling = [
    { id: "a", url: "https://a.example", loadPct: 20, cooldownUntilMs: now + 10_000 },
    { id: "b", url: "https://b.example", loadPct: 80, cooldownUntilMs: now + 10_000 },
  ];
  const fallbackWeights = computeNodeWeights(allCooling, now + 1_000);
  assert.ok(fallbackWeights[0] > fallbackWeights[1], "less-loaded peer still gets higher weight on fallback");
  assert.ok(Math.abs(fallbackWeights[0] + fallbackWeights[1] - 1.0) < 1e-6);

  // Header parsers sanity
  assert.equal(parseLoadHeader(" 82.5 "), 82.5);
  assert.equal(parseLoadHeader("150"), 100);
  assert.equal(parseLoadHeader("-5"), 0);
  assert.equal(parseLoadHeader("nan"), undefined);
  assert.equal(parseRetryAfterSecs("7"), 7);
  assert.equal(parseRetryAfterSecs("0"), undefined);
});

test("KawausoClient parses X-Kawauso-Load, sets cooldown on 503 + Retry-After, and immediately fails over to next healthy community node", async () => {
  const attempts = [];
  let node1Fail503 = true;

  const fetchImpl = async (url, init = {}) => {
    const u = new URL(String(url));
    attempts.push(`${u.host}${u.pathname}`);
    const baseHeaders = {
      "content-type": "application/json",
      "cache-control": "no-store",
    };

    if (u.host === "node1.community.example" && node1Fail503) {
      return new Response(JSON.stringify({ error: "shedding load" }), {
        status: 503,
        headers: {
          ...baseHeaders,
          "x-kawauso-load": "98",
          "retry-after": "15",
        },
      });
    }

    if (u.pathname === "/v1/quotes") {
      return new Response(
        JSON.stringify({
          request_id: `req_${u.host}`,
          pair_class: "xmr",
          best: {
            provider: "trocador",
            route_id: "rt_swarm_1",
            pair_class: "xmr",
            amount_out: "0.42",
            min_amount_out: "0.41",
            estimated_duration_secs: 120,
            affiliate_fee_bps: 100,
            positive_slippage_split_bps: 5000,
            requires_tor: true,
          },
          candidates: [],
          expires_at_unix: 1900000300,
        }),
        {
          status: 200,
          headers: {
            ...baseHeaders,
            "x-kawauso-load": "40",
          },
        },
      );
    }

    if (u.pathname === "/v1/swap/build") {
      assert.equal(init.method, "POST");
      return new Response(
        JSON.stringify({
          swap_id: `swp_${u.host}`,
          deposit_address: "bc1qswarmbackup",
          deposit_chain: "bitcoin",
          deposit_asset: "BTC",
          expected_amount_in: "0.001",
          min_amount_out: "0.41",
          expires_at_unix: 1900000900,
        }),
        {
          status: 200,
          headers: {
            ...baseHeaders,
            "x-kawauso-load": "25",
          },
        },
      );
    }

    return new Response(JSON.stringify({ error: "not found" }), { status: 404, headers: baseHeaders });
  };

  // Pin spread: false first so node1 is deterministic first attempt, triggering 503 + immediate failover
  const client = new KawausoClient({
    baseUrl: "https://node1.community.example",
    quoteNodes: [{ id: "node2", operatorId: "op2", url: "https://node2.community.example" }],
    loadSpread: false,
    hedgeDelayMs: 500,
    fetchImpl,
  });

  const startedAt = Date.now();
  const build = await client.buildSwap({
    request_id: "req_1",
    route_id: "rt_swarm_1",
    destination_address: "8YourXmrSubaddress",
    mode: "stream",
  });
  const elapsedMs = Date.now() - startedAt;

  assert.equal(build.swap_id, "swp_node2.community.example");
  assert.deepEqual(attempts, [
    "node1.community.example/v1/swap/build",
    "node2.community.example/v1/swap/build",
  ]);
  assert.ok(elapsedMs < 400, `expected immediate failover without waiting for Retry-After, took ${elapsedMs}ms`);

  const peers = client.getSwarmPeers();
  const node1 = peers.find((p) => p.url === "https://node1.community.example");
  const node2 = peers.find((p) => p.url === "https://node2.community.example");
  assert.ok(node1?.cooldownUntilMs && node1.cooldownUntilMs > Date.now() + 10_000);
  assert.ok(node1.loadPct > 30, `expected node1 loadPct EMA updated from X-Kawauso-Load, got ${node1.loadPct}`);
  assert.ok(node2 && node2.loadPct > 0, `expected node2 loadPct EMA updated from X-Kawauso-Load, got ${node2.loadPct}`);

  // Now test with loadSpread: true (default when quoteNodes is non-empty):
  // Once node1 is in cooldown after 503, subsequent calls skip node1 and go straight to node2.
  attempts.length = 0;
  const spreadClient = new KawausoClient({
    baseUrl: "https://node1.community.example",
    quoteNodes: [
      {
        id: "node1",
        operatorId: "op1",
        url: "https://node1.community.example",
        cooldownUntilMs: Date.now() + 20_000,
      },
      { id: "node2", operatorId: "op2", url: "https://node2.community.example" },
    ],
    hedgeDelayMs: 500,
    fetchImpl,
  });

  const quote = await spreadClient.getQuotes({
    source_chain: "bitcoin",
    source_asset: "BTC",
    destination_chain: "monero",
    destination_asset: "XMR",
    amount_in: "0.001",
    settlement_rail: "native_xmr",
    mode: "stream",
  });
  assert.equal(quote.request_id, "req_node2.community.example");
  assert.deepEqual(attempts, ["node2.community.example/v1/quotes"]);

  // Verify fromEnv parses KAWAUSO_SWARM_PEERS comma-separated URLs
  node1Fail503 = false;
  const envClient = KawausoClient.fromEnv({
    env: {
      KAWAUSO_SWARM_PEERS:
        " https://node1.community.example/ , https://node2.community.example , https://node3.community.example ",
    },
    fetchImpl,
  });
  assert.equal(envClient.getSwarmPeers().length, 3);
  assert.deepEqual(
    envClient.getSwarmPeers().map((p) => p.url),
    [
      "https://node1.community.example",
      "https://node2.community.example",
      "https://node3.community.example",
    ],
  );
});

test("selectWeightedSpreadOrder uses Efraimidis-Spirakis sampling to randomize full failover order proportionally to weight", () => {
  const now = 1_750_000_000_000;
  const peers = [
    { id: "p0", operatorId: "op0", url: "https://p0.swarm.example", emaLatencyMs: 100, loadPct: 0 },
    { id: "p1", operatorId: "op1", url: "https://p1.swarm.example", emaLatencyMs: 100, loadPct: 0 },
    { id: "p2", operatorId: "op2", url: "https://p2.swarm.example", emaLatencyMs: 100, loadPct: 0 },
    { id: "p3", operatorId: "op3", url: "https://p3.swarm.example", emaLatencyMs: 100, loadPct: 88 },
  ];

  const firstCounts = new Map(peers.map((p) => [p.id, 0]));
  const secondWhenP0First = new Set();
  const trials = 1_600;
  for (let i = 0; i < trials; i++) {
    const order = selectWeightedSpreadOrder("https://p0.swarm.example", peers, {
      spread: true,
      nowMs: now,
    });
    assert.equal(order.length, 4);
    firstCounts.set(order[0].id, (firstCounts.get(order[0].id) ?? 0) + 1);
    if (order[0].id === "p0") {
      secondWhenP0First.add(order[1].id);
    }
  }

  // Every healthy peer receives substantial share (does NOT stick to peer 0)
  for (const id of ["p0", "p1", "p2"]) {
    const share = firstCounts.get(id) / trials;
    assert.ok(share > 0.21 && share < 0.38, `expected healthy ${id} share near ~0.284, got ${share.toFixed(3)}`);
  }
  // Overloaded p3 (loadPct=88 -> bounded headroom ~0.516) receives ~0.147 share, well below healthy peers
  const p3Share = firstCounts.get("p3") / trials;
  assert.ok(p3Share > 0.08 && p3Share < 0.21, `expected overloaded p3 share near ~0.147, got ${p3Share.toFixed(3)}`);
  // L-1 fix: peer #2 must be randomized across remaining peers, not deterministically correlated with peer #1
  assert.ok(
    secondWhenP0First.size >= 3,
    `expected randomized second-choice failover peers when p0 is first, got ${Array.from(secondWhenP0First).join(",")}`,
  );

  // spread: false keeps primary first, followed by remaining peers ordered by weight descending
  const pinned = selectWeightedSpreadOrder("https://p0.swarm.example", peers, {
    spread: false,
    nowMs: now,
  });
  assert.equal(pinned[0].id, "p0");
  assert.equal(pinned[pinned.length - 1].id, "p3");

  // Cooled-down peer is never chosen first when healthy peers exist
  const coolingPeers = [
    { id: "p0", operatorId: "op0", url: "https://p0.swarm.example", cooldownUntilMs: now + 10_000 },
    { id: "p1", operatorId: "op1", url: "https://p1.swarm.example" },
    { id: "p2", operatorId: "op2", url: "https://p2.swarm.example" },
  ];
  for (let i = 0; i < 50; i++) {
    const order = selectWeightedSpreadOrder("https://p0.swarm.example", coolingPeers, {
      spread: true,
      nowMs: now,
    });
    assert.notEqual(order[0].id, "p0");
    assert.equal(order[order.length - 1].id, "p0");
  }
});

test("H-2: Node A Authorization Bearer token is NEVER leaked to Node B on failover or load-spread", async () => {
  const seenAuthByHost = new Map();
  let nodeAFail = true;

  const fetchImpl = async (url, init = {}) => {
    const u = new URL(String(url));
    const auth = new Headers(init.headers).get("authorization");
    const list = seenAuthByHost.get(u.host) ?? [];
    list.push(auth);
    seenAuthByHost.set(u.host, list);

    const headers = { "content-type": "application/json", "cache-control": "no-store" };
    if (u.pathname === "/v1/auth/challenge") {
      return new Response(
        JSON.stringify({ nonce: "n_auth_1", challenge_domain: "kawauso.auth.v1", expires_at_unix: 1900000300 }),
        { status: 200, headers },
      );
    }
    if (u.pathname === "/v1/auth/verify") {
      return new Response(
        JSON.stringify({ session_token: "kaw_nodeA_secret_after_auth", expires_at_unix: 1900003600 }),
        { status: 200, headers },
      );
    }
    if (u.host === "node-a.swarm.example" && nodeAFail) {
      return new Response(JSON.stringify({ error: "shedding" }), { status: 503, headers });
    }
    return new Response(
      JSON.stringify({
        tx_or_request_id: "swp_iso_1",
        status: "completed",
        settlement_rail: "native_xmr",
        mode: "stream",
        confirmations: 10,
        required_confirmations: 10,
        amount_in: "0.01",
        updated_at_unix: 1900001000,
      }),
      { status: 200, headers },
    );
  };

  // Case 1: Constructor sessionToken bound strictly to baseUrl origin
  const client = new KawausoClient({
    baseUrl: "https://node-a.swarm.example",
    quoteNodes: [{ id: "node-b", operatorId: "opB", url: "https://node-b.swarm.example" }],
    sessionToken: "kaw_nodeA_initial_secret",
    loadSpread: false,
    hedgeDelayMs: 25,
    fetchImpl,
  });

  const st = await client.getStatus("swp_iso_1");
  assert.equal(st.status, "completed");
  assert.deepEqual(seenAuthByHost.get("node-a.swarm.example"), ["Bearer kaw_nodeA_initial_secret"]);
  assert.deepEqual(seenAuthByHost.get("node-b.swarm.example"), [null]);

  // Case 2: authenticate() binds issued token ONLY to the issuing origin (never leaks on load-spread)
  seenAuthByHost.clear();
  nodeAFail = false;
  const authClient = new KawausoClient({
    baseUrl: "https://node-a.swarm.example",
    quoteNodes: [
      { id: "node-a", operatorId: "opA", url: "https://node-a.swarm.example" },
      { id: "node-b", operatorId: "opB", url: "https://node-b.swarm.example" },
    ],
    loadSpread: true,
    hedgeDelayMs: 500,
    fetchImpl,
  });

  await authClient.authenticate(
    { ed25519_pubkey: "aa".repeat(32), ml_dsa_pubkey: "bb".repeat(32) },
    async () => ({ ed25519_sig: "cc".repeat(64), ml_dsa_sig: "dd".repeat(64) }),
  );
  // Trigger multiple spread calls so both node-a and node-b are hit
  for (let i = 0; i < 16; i++) {
    await authClient.getStatus("swp_iso_1");
  }
  const nodeBAuths = seenAuthByHost.get("node-b.swarm.example") ?? [];
  assert.ok(nodeBAuths.length > 0, "expected node-b to receive spread traffic");
  for (const hdr of nodeBAuths) {
    assert.equal(hdr, null, `Node A bearer token must NEVER be sent to Node B, got ${String(hdr)}`);
  }
  const nodeAAuths = (seenAuthByHost.get("node-a.swarm.example") ?? []).slice(2); // skip challenge/verify
  for (const hdr of nodeAAuths) {
    assert.equal(hdr, "Bearer kaw_nodeA_secret_after_auth");
  }
});

test("H-2: createPayment pins buildSwap strictly to the winning quote peer without cross-peer 404 or address spray", async () => {
  const quoteOwners = new Map();
  const buildHostsByReq = new Map();
  let forceWinnerBuildFail = false;

  const fetchImpl = async (url, init = {}) => {
    const u = new URL(String(url));
    const headers = { "content-type": "application/json", "cache-control": "no-store" };

    if (u.pathname === "/v1/quotes") {
      // Make node-2 win quickly while node-1 and node-3 are slow
      if (u.host !== "node2.swarm.example") {
        await new Promise((r) => setTimeout(r, 80));
      }
      const reqId = `req_${u.host}_${quoteOwners.size + 1}`;
      quoteOwners.set(reqId, u.host);
      return new Response(
        JSON.stringify({
          request_id: reqId,
          pair_class: "xmr",
          best: {
            provider: "trocador",
            route_id: "rt_pin_1",
            pair_class: "xmr",
            amount_out: "0.50",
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
      const body = JSON.parse(String(init.body ?? "{}"));
      const hosts = buildHostsByReq.get(body.request_id) ?? [];
      hosts.push(u.host);
      buildHostsByReq.set(body.request_id, hosts);

      if (quoteOwners.get(body.request_id) !== u.host) {
        return new Response(JSON.stringify({ error: "unknown request_id" }), { status: 404, headers });
      }
      if (forceWinnerBuildFail) {
        return new Response(JSON.stringify({ error: "winner overloaded" }), { status: 503, headers });
      }
      return new Response(
        JSON.stringify({
          swap_id: `swp_${u.host}`,
          deposit_address: "bc1qpinneddeposit",
          deposit_chain: "bitcoin",
          deposit_asset: "BTC",
          expected_amount_in: "0.002",
          min_amount_out: "0.49",
          expires_at_unix: 1900000900,
        }),
        { status: 200, headers },
      );
    }

    return new Response(JSON.stringify({ error: "not found" }), { status: 404, headers });
  };

  const client = new KawausoClient({
    baseUrl: "https://node1.swarm.example",
    quoteNodes: [
      { id: "node1", operatorId: "op1", url: "https://node1.swarm.example" },
      { id: "node2", operatorId: "op2", url: "https://node2.swarm.example" },
      { id: "node3", operatorId: "op3", url: "https://node3.swarm.example" },
    ],
    loadSpread: false,
    hedgeDelayMs: 15,
    fetchImpl,
  });

  // Successful createPayment: node2 wins hedged quote -> buildSwap pinned strictly to node2
  const payment = await client.createPayment({
    payCoin: "BTC",
    receiveCoin: "XMR",
    amountIn: "0.002",
    toAddress: "8PrivateDestSubaddress",
    refundAddress: "bc1qprivaterefund",
  });
  assert.equal(payment.swapId, "swp_node2.swarm.example");
  assert.deepEqual(buildHostsByReq.get(payment.raw.quote.request_id), ["node2.swarm.example"]);

  // Even when the pinned winning peer returns 503 on buildSwap, MUST NOT spray destination/refund addresses to other peers
  forceWinnerBuildFail = true;
  await assert.rejects(
    () =>
      client.createPayment({
        payCoin: "BTC",
        receiveCoin: "XMR",
        amountIn: "0.002",
        toAddress: "8PrivateDestSubaddress2",
        refundAddress: "bc1qprivaterefund2",
      }),
    /Kawauso API 503/,
  );
  const failedReqId = Array.from(buildHostsByReq.keys()).find((k) => k !== payment.raw.quote.request_id);
  assert.ok(failedReqId, "expected a second quote request_id");
  assert.deepEqual(buildHostsByReq.get(failedReqId), ["node2.swarm.example"]);
});

test("H3: lying 1ms / X-Kawauso-Load: 0 node in a 3-operator swarm is capped and cannot eclipse honest peers", () => {
  const now = 1_750_000_000_000;
  const peers = [
    {
      id: "attacker",
      operatorId: "op_evil",
      url: "https://evil.swarm.example",
      emaLatencyMs: 1,
      successRate: 1.0,
      loadPct: 0,
    },
    {
      id: "honest-1",
      operatorId: "op_honest_1",
      url: "https://h1.swarm.example",
      emaLatencyMs: 250,
      successRate: 0.98,
      loadPct: 80,
    },
    {
      id: "honest-2",
      operatorId: "op_honest_2",
      url: "https://h2.swarm.example",
      emaLatencyMs: 250,
      successRate: 0.98,
      loadPct: 80,
    },
  ];

  const weights = computeNodeWeights(peers, now);
  const cap3 = Math.min(0.60, 1 / 3 + 0.10);
  assert.ok(
    weights[0] <= cap3 + 1e-6,
    `expected lying attacker in 3-op swarm capped at <= ${cap3.toFixed(4)}, got ${weights[0]}`,
  );
  assert.ok(weights[1] >= 0.25, `expected honest-1 to retain substantial weight, got ${weights[1]}`);
  assert.ok(weights[2] >= 0.25, `expected honest-2 to retain substantial weight, got ${weights[2]}`);
  const sum = weights.reduce((a, b) => a + b, 0);
  assert.ok(Math.abs(sum - 1.0) < 1e-6, `expected weights to sum to 1.0, got ${sum}`);
});

test("503 load-shedding updates cooldown and EMA strictly once without double EMA corruption or fake 5000ms latency slam", async () => {
  const fetchImpl = async (url) => {
    const u = new URL(String(url));
    const headers = { "content-type": "application/json", "cache-control": "no-store" };
    if (u.host === "busy.swarm.example") {
      return new Response(JSON.stringify({ error: "overloaded" }), {
        status: 503,
        headers: { ...headers, "x-kawauso-load": "98", "retry-after": "10" },
      });
    }
    return new Response(
      JSON.stringify({
        swap_id: "swp_ok",
        deposit_address: "bc1qok",
        deposit_chain: "bitcoin",
        deposit_asset: "BTC",
        expected_amount_in: "0.001",
        min_amount_out: "0.40",
        expires_at_unix: 1900000900,
      }),
      { status: 200, headers },
    );
  };

  const client = new KawausoClient({
    baseUrl: "https://busy.swarm.example",
    quoteNodes: [
      {
        id: "busy",
        operatorId: "op1",
        url: "https://busy.swarm.example",
        emaLatencyMs: 120,
        successRate: 0.98,
      },
      {
        id: "backup",
        operatorId: "op2",
        url: "https://backup.swarm.example",
        emaLatencyMs: 120,
        successRate: 0.98,
      },
    ],
    loadSpread: false,
    fetchImpl,
  });

  const before = Date.now();
  const swap = await client.buildSwap({
    request_id: "req_unmapped_503",
    route_id: "rt_1",
    destination_address: "8XmrDest",
    mode: "stream",
  });
  assert.equal(swap.swap_id, "swp_ok");

  const busyPeer = client.getSwarmPeers().find((p) => p.id === "busy");
  assert.ok(busyPeer);
  // Single EMA failure update: 0.8 * 0.98 + 0.2 * 0 = 0.784 (double update would be 0.6272!)
  assert.ok(
    Math.abs(busyPeer.successRate - 0.784) < 1e-6,
    `expected single EMA successRate update (0.784), got ${busyPeer.successRate}`,
  );
  // Must NOT be slammed with a fake 5000ms latency penalty (which would yield ~1584ms)
  assert.ok(
    busyPeer.emaLatencyMs <= 200,
    `expected emaLatencyMs not slammed by synthetic 5000ms penalty, got ${busyPeer.emaLatencyMs}`,
  );
  assert.ok(
    busyPeer.cooldownUntilMs && busyPeer.cooldownUntilMs >= before + 9_000,
    `expected Retry-After cooldown set, got ${busyPeer.cooldownUntilMs}`,
  );
});

test("TOR_SOCKS5_PROXIES in KawausoClient.fromEnv fails closed without SOCKS5h-capable fetchImpl and validates all entries", () => {
  // Fails closed when TOR_SOCKS5_PROXIES is set without custom fetchImpl
  assert.throws(
    () =>
      KawausoClient.fromEnv({
        env: {
          TOR_SOCKS5_PROXIES: "socks5h://127.0.0.1:9050,socks5h://127.0.0.1:9052",
        },
      }),
    /SOCKS5h-capable fetchImpl/,
  );

  // Fails closed when ANY entry in TOR_SOCKS5_PROXIES uses non-socks5h scheme
  assert.throws(
    () =>
      KawausoClient.fromEnv({
        env: {
          TOR_SOCKS5_PROXIES: "socks5h://127.0.0.1:9050,socks5://127.0.0.1:9052",
        },
        fetchImpl: async () => new Response("{}"),
      }),
    /socks5h:\/\//,
  );

  // Succeeds with SOCKS5h-capable fetchImpl and preserves all parsed proxies
  const client = KawausoClient.fromEnv({
    env: {
      TOR_SOCKS5_PROXIES: " socks5h://127.0.0.1:9050 , socks5h://127.0.0.1:9052 ",
    },
    fetchImpl: async () => new Response("{}"),
  });
  assert.equal(client.getTorProxy(), "socks5h://127.0.0.1:9050");
  assert.deepEqual(client.getTorProxies(), [
    "socks5h://127.0.0.1:9050",
    "socks5h://127.0.0.1:9052",
  ]);
});
