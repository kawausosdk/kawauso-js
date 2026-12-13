import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import {
  KawausoClient,
  encodeCheckoutFragment,
  validateBaseUrl,
  verifyCheckoutFragment,
  verifyWebhookSignature,
  type CheckoutFragmentPayload,
  type KawausoClientOptions,
  type QuoteRequest,
} from "@kawausosdk/sdk";

export function createKawausoMcpServer(
  baseUrl: string,
  clientOptions: Omit<KawausoClientOptions, "baseUrl"> = {},
) {
  const cleanBase = validateBaseUrl(baseUrl, false);
  const server = new McpServer({ name: "kawauso-mcp", version: "0.1.0" });
  const client = new KawausoClient({ ...clientOptions, baseUrl: cleanBase });

  server.tool(
    "create_checkout_fragment",
    "Create a signed #fragment checkout URL",
    {
      destination: z.string(),
      amount: z.string(),
      settlement_rail: z.enum(["native_xmr", "private_usdc", "universal_private"]),
      asset: z.string(),
      encrypted_order_ref: z.string(),
      merchant_pubkey_hybrid: z.string(),
      merchant_sig_hybrid: z.string(),
      mode: z.enum(["stream", "deep_pool"]),
      expires_at_unix: z.number(),
    },
    async (args) => {
      const fragment: CheckoutFragmentPayload = args;
      const verified = await verifyCheckoutFragment(fragment);
      if (!verified) {
        return {
          isError: true,
          content: [{ type: "text", text: "Invalid or expired checkout fragment hybrid signature" }],
        };
      }
      return { content: [{ type: "text", text: `${cleanBase}/pay#${encodeCheckoutFragment(fragment)}` }] };
    },
  );

  server.tool(
    "get_swap_quote",
    "Fetch a privacy-routed quote across 19 providers",
    {
      source_chain: z.string(),
      source_asset: z.string(),
      destination_chain: z.string(),
      destination_asset: z.string(),
      amount_in: z.string(),
      settlement_rail: z.enum(["native_xmr", "private_usdc", "universal_private"]),
      mode: z.enum(["stream", "deep_pool"]),
      slippage_bps: z.number().optional(),
      privacy_pool: z.enum(["auto", "0xbow_v2", "railgun"]).optional(),
    },
    async (args) => {
      const quote = await client.getQuotes(args as QuoteRequest);
      return { content: [{ type: "text", text: JSON.stringify(quote) }] };
    },
  );

  server.tool(
    "verify_webhook_hmac",
    "Verify X-PrivacyPay-Signature HMAC-SHA256",
    {
      timestamp: z.union([z.string(), z.number()]),
      raw_body: z.string(),
      signature: z.string(),
      secret: z.string(),
    },
    async ({ timestamp, raw_body, signature, secret }) => {
      const valid = await verifyWebhookSignature(timestamp, raw_body, signature, secret);
      return { content: [{ type: "text", text: JSON.stringify({ valid }) }] };
    },
  );

  server.tool(
    "check_payment_status",
    "Check swap/payment status by ID",
    { swap_id: z.string() },
    async ({ swap_id }) => {
      return { content: [{ type: "text", text: JSON.stringify(await client.getStatus(swap_id)) }] };
    },
  );

  server.tool(
    "deploy_kawauso_node",
    "Generate 1-click Docker/Heroku/Render/Fly/DO deploy instructions for a self-hosted uniform community swarm node",
    { target: z.string().optional() },
    async ({ target = "docker" }) => {
      const manifest = target === "heroku" ? "app.json + heroku.yml" : target === "render" ? "render.yaml" : "docker-compose.node.yml / install.sh";
      return { content: [{ type: "text", text: `Deploy uniform all-role Kawauso community node (${target}): use deploy/one-click/ (${manifest}) with TOR_ENABLED=true and KAWAUSO_PRIVACY_DEFAULT=deep_pool (zero gas float, zero subscriptions).` }] };
    },
  );

  server.tool(
    "generate_ai_integration_prompt",
    "Generate an AI integration prompt for a target stack",
    { framework: z.string().optional() },
    async ({ framework = "nextjs" }) => {
      return { content: [{ type: "text", text: `Integrate @kawausosdk/sdk into ${framework} using ${cleanBase}/openapi.json, KawausoClient, #fragment signing, and HMAC webhook verification.` }] };
    },
  );

  return server;
}
