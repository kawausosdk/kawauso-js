import test from "node:test";
import assert from "node:assert/strict";

import { KawausoClient, deriveStealthAddress } from "../dist/index.js";

test("deriveStealthAddress dispatches XMR, ERC-5564, and ZEC requests to POST /v1/stealth/derive", async () => {
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    const u = new URL(String(url));
    const body = init.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ method: init.method ?? "GET", path: u.pathname, body });
    const headers = new Headers({
      "content-type": "application/json",
      "cache-control": "no-store",
    });

    if (u.pathname === "/v1/stealth/derive") {
      if (body.kind === "monero_subaddress") {
        return new Response(
          JSON.stringify({
            rail: "native_xmr",
            derived_address: "8".repeat(95),
            subaddress_index: body.subaddress_index,
          }),
          { status: 200, headers },
        );
      }
      if (body.kind === "erc5564") {
        return new Response(
          JSON.stringify({
            rail: "erc5564_evm",
            derived_address: "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            ephemeral_pubkey_hex: `0x02${"ab".repeat(32)}`,
            view_tag: 42,
          }),
          { status: 200, headers },
        );
      }
      if (body.kind === "zcash_diversified") {
        return new Response(
          JSON.stringify({
            rail: "shielded_zec",
            derived_address: body.receivers[1],
            subaddress_index: 1,
          }),
          { status: 200, headers },
        );
      }
    }
    return new Response("not found", { status: 404, headers });
  };

  const client = new KawausoClient({
    baseUrl: "https://api.kawauso.test",
    fetchImpl,
    autoVerify: false,
  });

  const xmr = await deriveStealthAddress(client, {
    kind: "monero_subaddress",
    public_spend_key_hex: "aa".repeat(32),
    private_view_key_hex: "bb".repeat(32),
    account_index: 0,
    subaddress_index: 3,
  });
  assert.equal(xmr.rail, "native_xmr");
  assert.equal(xmr.subaddress_index, 3);
  assert.equal(xmr.derived_address.length, 95);

  const eth = await client.deriveStealthAddress({
    kind: "erc5564",
    stealth_meta_address: `st:eth:0x02${"11".repeat(32)}03${"22".repeat(32)}`,
  });
  assert.equal(eth.rail, "erc5564_evm");
  assert.equal(eth.view_tag, 42);
  assert.ok(eth.ephemeral_pubkey_hex?.startsWith("0x02"));

  const zec = await deriveStealthAddress(client, {
    kind: "zcash_diversified",
    receivers: ["u1pool0", "u1pool1"],
    checkout_nonce_hex: "00112233445566778899aabbccddeeff",
  });
  assert.equal(zec.rail, "shielded_zec");
  assert.equal(zec.derived_address, "u1pool1");
  assert.equal(zec.subaddress_index, 1);

  assert.equal(calls.length, 3);
  assert.ok(calls.every((c) => c.method === "POST" && c.path === "/v1/stealth/derive"));
});
