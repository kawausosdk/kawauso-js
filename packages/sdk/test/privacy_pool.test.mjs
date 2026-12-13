import test from "node:test";
import assert from "node:assert/strict";

import {
  BN254_FR_MODULUS,
  KawausoClient,
  generateShieldNote,
  planShieldFirstDeposit,
  verifyPrivacyPoolWithdrawal,
} from "../dist/index.js";

test("generateShieldNote produces client-only 31-byte secrets and BN254-Fr precommitmentHash", () => {
  const n1 = generateShieldNote();
  const n2 = generateShieldNote();

  assert.match(n1.nullifier, /^0x[0-9a-f]{62}$/);
  assert.match(n1.secret, /^0x[0-9a-f]{62}$/);
  assert.match(n1.precommitmentHash, /^0x[0-9a-f]{64}$/);
  assert.notEqual(n1.nullifier, n2.nullifier);
  assert.notEqual(n1.secret, n2.secret);
  assert.notEqual(n1.precommitmentHash, n2.precommitmentHash);

  const scalar = BigInt(n1.precommitmentHash);
  assert.ok(scalar > 0n && scalar < BN254_FR_MODULUS);
});

test("planShieldFirstDeposit and verifyPrivacyPoolWithdrawal call API without leaking note secrets", async () => {
  const note = generateShieldNote();
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    const u = new URL(String(url));
    const rawBody = String(init.body ?? "");
    const body = rawBody ? JSON.parse(rawBody) : undefined;
    calls.push({ method: init.method ?? "GET", path: u.pathname, rawBody, body });
    const headers = new Headers({ "content-type": "application/json", "cache-control": "no-store" });

    if (u.pathname === "/v1/privacy-pool/shield-plan") {
      return new Response(
        JSON.stringify({
          provider: body.provider,
          chain: body.chain,
          entrypoint: "0x6818809eefce719e480a7526d76bd3e561526b46",
          token_address: body.token_address,
          amount_atomic: body.amount_atomic,
          scope_id: "0x" + "11".repeat(32),
          approve_calldata: "0x095ea7b3" + "00".repeat(64),
          shield_calldata: "0x0efe6a8b" + "00".repeat(96),
          precommitment_hash: body.precommitment_hash,
        }),
        { status: 200, headers },
      );
    }
    if (u.pathname === "/v1/privacy-pool/verify-withdrawal") {
      return new Response(
        JSON.stringify({
          bundle_digest: "0x" + "ab".repeat(32),
          provider: body.provider,
          chain: body.chain,
          nullifier_hash: body.nullifier_hash,
          recipient: body.recipient,
          net_amount_atomic: "99000000",
          relayer_fee_bps: body.relayer_fee_bps,
          asp_verified: true,
          verified_at_unix: 1_750_000_000,
        }),
        { status: 200, headers },
      );
    }
    return new Response("not found", { status: 404, headers });
  };

  const client = new KawausoClient({ baseUrl: "https://api.kawauso.test", fetchImpl, autoVerify: false });

  const plan = await planShieldFirstDeposit(client, {
    provider: "0xbow_v2",
    chain: "base",
    depositor: "0x1111111111111111111111111111111111111111",
    token_address: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
    amount_atomic: "100000000",
    precommitment_hash: note.precommitmentHash,
  });
  assert.equal(plan.provider, "0xbow_v2");
  assert.ok(plan.approve_calldata.startsWith("0x095ea7b3"));
  assert.equal(calls[0].path, "/v1/privacy-pool/shield-plan");
  assert.ok(!calls[0].rawBody.includes(note.nullifier));
  assert.ok(!calls[0].rawBody.includes(note.secret));

  const verified = await verifyPrivacyPoolWithdrawal(client, {
    provider: "0xbow_v2",
    chain: "base",
    scope_id: plan.scope_id,
    merkle_root: "0x" + "02".repeat(32),
    asp_root: "0x" + "03".repeat(32),
    nullifier_hash: "0x" + "04".repeat(32),
    recipient: "0x2222222222222222222222222222222222222222",
    amount_atomic: "100000000",
    relayer_fee_bps: 100,
    proof: {
      pi_a: ["0x" + "01".repeat(32), "0x" + "02".repeat(32)],
      pi_b: [
        ["0x" + "03".repeat(32), "0x" + "04".repeat(32)],
        ["0x" + "05".repeat(32), "0x" + "06".repeat(32)],
      ],
      pi_c: ["0x" + "07".repeat(32), "0x" + "08".repeat(32)],
    },
  });
  assert.equal(verified.asp_verified, true);
  assert.equal(verified.net_amount_atomic, "99000000");
  assert.equal(calls[1].path, "/v1/privacy-pool/verify-withdrawal");

  const rgPlan = await planShieldFirstDeposit(client, {
    provider: "railgun",
    chain: "polygon",
    depositor: "0x1111111111111111111111111111111111111111",
    token_address: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
    amount_atomic: "100000000",
    precommitment_hash: note.precommitmentHash,
    encrypted_bundle: ["0x" + "11".repeat(32), "0x" + "22".repeat(32), "0x" + "33".repeat(32)],
    shield_key: "0x" + "44".repeat(32),
  });
  assert.equal(rgPlan.provider, "railgun");
  assert.equal(calls[2].body.shield_key, "0x" + "44".repeat(32));
  assert.equal(calls[2].body.encrypted_bundle.length, 3);
});
