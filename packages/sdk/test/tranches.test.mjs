import test from "node:test";
import assert from "node:assert/strict";

import {
  DeepPoolAcknowledgmentRequiredError,
  KawausoClient,
  executeMultiTrancheSwap,
  planMultiTrancheSwap,
} from "../dist/index.js";

function createMockFetch({ planResponse, statusSequence = ["confirming", "completed"] }) {
  const calls = [];
  let quoteSeq = 0;
  let buildSeq = 0;
  const statusIdxBySwap = new Map();

  const fetchImpl = async (url, init = {}) => {
    const u = new URL(String(url));
    const body = init.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ method: init.method ?? "GET", path: u.pathname, body });
    const headers = new Headers({ "content-type": "application/json", "cache-control": "no-store" });

    if (u.pathname === "/v1/swaps/tranches/plan") {
      return new Response(JSON.stringify(planResponse), { status: 200, headers });
    }
    if (u.pathname === "/v1/quotes") {
      quoteSeq += 1;
      const requestId = `req_${quoteSeq}`;
      const resp = {
        request_id: requestId,
        pair_class: "xmr",
        best: {
          provider: "near_1click",
          route_id: `route_best_${quoteSeq}`,
          pair_class: "xmr",
          amount_out: "10.0",
          min_amount_out: "9.8",
          estimated_duration_secs: 60,
          affiliate_fee_bps: 15,
          positive_slippage_split_bps: 5000,
          requires_tor: body.mode === "deep_pool",
        },
        candidates: [
          {
            provider: "thornode",
            route_id: `route_thor_${quoteSeq}`,
            pair_class: "xmr",
            amount_out: "9.9",
            min_amount_out: "9.7",
            estimated_duration_secs: 120,
            affiliate_fee_bps: 15,
            positive_slippage_split_bps: 5000,
            requires_tor: true,
          },
          {
            provider: "near_1click",
            route_id: `route_near_${quoteSeq}`,
            pair_class: "xmr",
            amount_out: "10.0",
            min_amount_out: "9.8",
            estimated_duration_secs: 60,
            affiliate_fee_bps: 15,
            positive_slippage_split_bps: 5000,
            requires_tor: true,
          },
        ],
        expires_at_unix: Math.floor(Date.now() / 1000) + 300,
      };
      return new Response(JSON.stringify(resp), { status: 200, headers });
    }
    if (u.pathname === "/v1/swap/build") {
      buildSeq += 1;
      const resp = {
        swap_id: `swap_${buildSeq}`,
        deposit_address: `0xdeposit_${buildSeq}`,
        deposit_chain: "ethereum",
        deposit_asset: "USDC",
        expected_amount_in: "1000.00",
        min_amount_out: "9.7",
        expires_at_unix: Math.floor(Date.now() / 1000) + 600,
      };
      return new Response(JSON.stringify(resp), { status: 200, headers });
    }
    if (u.pathname.startsWith("/v1/status/")) {
      const swapId = decodeURIComponent(u.pathname.slice("/v1/status/".length));
      const idx = statusIdxBySwap.get(swapId) ?? 0;
      const status = statusSequence[Math.min(idx, statusSequence.length - 1)];
      statusIdxBySwap.set(swapId, idx + 1);
      const resp = {
        tx_or_request_id: swapId,
        status,
        settlement_rail: "native_xmr",
        mode: planResponse.mode,
        confirmations: status === "completed" ? 10 : 1,
        required_confirmations: 10,
        amount_in: "1000.00",
        updated_at_unix: Math.floor(Date.now() / 1000),
      };
      return new Response(JSON.stringify(resp), { status: 200, headers });
    }
    return new Response("not found", { status: 404, headers });
  };

  return { fetchImpl, calls };
}

test("executeMultiTrancheSwap plans, sleeps, builds, invokes onDepositReady, and polls", async () => {
  const planResponse = {
    plan_id: "tranche_abc123",
    mode: "stream",
    total_cents: 250_000,
    tvl_cap_cents: 150_000,
    tranches: [
      { index: 0, amount_cents: 150_000, delay_secs: 120, venue: "thornode", is_remainder: false },
      { index: 1, amount_cents: 100_000, delay_secs: 300, venue: "near_1click", is_remainder: true },
    ],
  };
  const { fetchImpl, calls } = createMockFetch({ planResponse });
  const client = new KawausoClient({ baseUrl: "https://api.kawauso.test", fetchImpl, autoVerify: false });

  const sleeps = [];
  const deposits = [];
  const stages = [];

  const result = await client.executeMultiTrancheSwap({
    planRequest: {
      source_chain: "ethereum",
      source_asset: "USDC",
      destination_chain: "monero",
      destination_asset: "XMR",
      total_amount_usd_cents: 250_000,
      mode: "stream",
    },
    destinationAddress: "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A",
    waitForConfirmation: true,
    pollIntervalMs: 50,
    sleepFn: async (ms) => {
      sleeps.push(ms);
    },
    onDepositReady: async (tranche, built) => {
      deposits.push({ index: tranche.index, swapId: built.swap_id, depositAddress: built.deposit_address });
    },
    onProgress: (ev) => {
      stages.push(`${ev.stage}:${ev.trancheIndex ?? "all"}`);
    },
  });

  assert.equal(result.plan.plan_id, "tranche_abc123");
  assert.deepEqual(result.completedIndices, [0, 1]);
  assert.equal(result.executions.length, 2);
  assert.equal(result.executions[0].status?.status, "completed");
  assert.equal(result.executions[1].status?.status, "completed");
  assert.deepEqual(deposits, [
    { index: 0, swapId: "swap_1", depositAddress: "0xdeposit_1" },
    { index: 1, swapId: "swap_2", depositAddress: "0xdeposit_2" },
  ]);
  // Includes tranche 0 delay (120_000ms), poll sleep (50ms), tranche 1 delay (300_000ms), poll sleep (50ms)
  assert.deepEqual(sleeps, [120_000, 50, 300_000, 50]);
  // Verify venue-matched route selection
  const buildCalls = calls.filter((c) => c.path === "/v1/swap/build");
  assert.equal(buildCalls[0].body.route_id, "route_thor_1");
  assert.equal(buildCalls[1].body.route_id, "route_near_2");
  assert.ok(stages.includes("planned:all"));
  assert.ok(stages.includes("deposit_ready:0"));
  assert.ok(stages.includes("completed:1"));
});

test("executeMultiTrancheSwap supports crash-safe resumption with plan + completedIndices", async () => {
  const plan = {
    plan_id: "tranche_resume",
    mode: "stream",
    total_cents: 200_000,
    tvl_cap_cents: 100_000,
    tranches: [
      { index: 0, amount_cents: 100_000, delay_secs: 60, venue: "thornode", is_remainder: false },
      { index: 1, amount_cents: 100_000, delay_secs: 90, venue: "near_1click", is_remainder: false },
    ],
  };
  const { fetchImpl, calls } = createMockFetch({ planResponse: plan });
  const client = new KawausoClient({ baseUrl: "https://api.kawauso.test", fetchImpl, autoVerify: false });

  const sleeps = [];
  const res = await executeMultiTrancheSwap({
    client,
    plan,
    completedIndices: [0],
    sourceChain: "ethereum",
    sourceAsset: "USDC",
    destinationChain: "monero",
    destinationAsset: "XMR",
    destinationAddress: "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A",
    sleepFn: async (ms) => {
      sleeps.push(ms);
    },
    onDepositReady: () => {},
  });

  assert.equal(calls.filter((c) => c.path === "/v1/swaps/tranches/plan").length, 0);
  assert.equal(calls.filter((c) => c.path === "/v1/quotes").length, 1);
  assert.deepEqual(sleeps, [90_000]);
  assert.deepEqual(res.completedIndices, [0, 1]);
  assert.equal(res.executions.length, 1);
  assert.equal(res.executions[0].tranche.index, 1);
});

test("executeMultiTrancheSwap aborts cleanly via AbortSignal and enforces DeepPool ack", async () => {
  const deepPlan = {
    plan_id: "tranche_deep",
    mode: "deep_pool",
    total_cents: 100_000,
    tvl_cap_cents: 50_000,
    tranches: [{ index: 0, amount_cents: 100_000, delay_secs: 7200, venue: "thornode", is_remainder: false }],
    deep_pool_disclosure: {
      settlement_window: "2h-48h",
      requires_acknowledgment: true,
      freeze_protection: "permissionless",
      summary: "Deep Pool requires acknowledgment",
    },
  };
  const { fetchImpl } = createMockFetch({ planResponse: deepPlan });
  const client = new KawausoClient({ baseUrl: "https://api.kawauso.test", fetchImpl, autoVerify: false });

  const planned = await planMultiTrancheSwap(client, {
    source_chain: "ethereum",
    source_asset: "USDC",
    destination_chain: "monero",
    destination_asset: "XMR",
    total_amount_usd_cents: 100_000,
    mode: "deep_pool",
  });
  assert.equal(planned.plan_id, "tranche_deep");

  await assert.rejects(
    () =>
      client.executeMultiTrancheSwap({
        plan: deepPlan,
        sourceChain: "ethereum",
        sourceAsset: "USDC",
        destinationChain: "monero",
        destinationAsset: "XMR",
        destinationAddress: "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A",
        onDepositReady: () => {},
      }),
    DeepPoolAcknowledgmentRequiredError,
  );

  const ac = new AbortController();
  ac.abort();
  await assert.rejects(
    () =>
      client.executeMultiTrancheSwap({
        plan: deepPlan,
        acknowledgeDeepPool: true,
        sourceChain: "ethereum",
        sourceAsset: "USDC",
        destinationChain: "monero",
        destinationAsset: "XMR",
        destinationAddress: "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A",
        signal: ac.signal,
        onDepositReady: () => {},
      }),
    /aborted/i,
  );
});

test("executeMultiTrancheSwap halts immediately when a tranche ends in pool_rejected or failed", async () => {
  for (const terminalStatus of ["pool_rejected", "failed"]) {
    const plan = {
      plan_id: `tranche_halt_${terminalStatus}`,
      mode: "stream",
      total_cents: 250_000,
      tvl_cap_cents: 150_000,
      tranches: [
        { index: 0, amount_cents: 150_000, delay_secs: 0, venue: "thornode", is_remainder: false },
        { index: 1, amount_cents: 100_000, delay_secs: 60, venue: "near_1click", is_remainder: true },
      ],
    };
    const { fetchImpl, calls } = createMockFetch({
      planResponse: plan,
      statusSequence: ["confirming", terminalStatus],
    });
    const client = new KawausoClient({ baseUrl: "https://api.kawauso.test", fetchImpl, autoVerify: false });

    const deposits = [];
    const stages = [];

    await assert.rejects(
      () =>
        client.executeMultiTrancheSwap({
          plan,
          sourceChain: "ethereum",
          sourceAsset: "USDC",
          destinationChain: "monero",
          destinationAsset: "XMR",
          destinationAddress:
            "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A",
          waitForConfirmation: true,
          pollIntervalMs: 10,
          sleepFn: async () => {},
          onDepositReady: async (tranche, built) => {
            deposits.push({ index: tranche.index, swapId: built.swap_id });
          },
          onProgress: (ev) => {
            stages.push(`${ev.stage}:${ev.trancheIndex ?? "all"}`);
          },
        }),
      new RegExp(terminalStatus),
    );

    // Tranche 1 must never be quoted or built after Tranche 0 fails/is rejected.
    assert.equal(calls.filter((c) => c.path === "/v1/quotes").length, 1);
    assert.equal(calls.filter((c) => c.path === "/v1/swap/build").length, 1);
    assert.deepEqual(deposits, [{ index: 0, swapId: "swap_1" }]);
    assert.ok(!stages.includes("completed:0"));
    assert.ok(!stages.includes("deposit_ready:1"));
  }
});
