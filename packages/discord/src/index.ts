import { SlashCommandBuilder, type ChatInputCommandInteraction } from "discord.js";
import {
  KawausoClient,
  encodeCheckoutFragment,
  validateBaseUrl,
  type CheckoutFragmentPayload,
  type KawausoClientOptions,
  type PrivacyPoolProvider,
} from "@kawausosdk/sdk";

export function createPaySlashCommand() {
  return new SlashCommandBuilder()
    .setName("pay")
    .setDescription("Generate a non-custodial Kawauso checkout link")
    .addStringOption((opt) =>
      opt.setName("amount").setDescription("Amount in atomic units").setRequired(true),
    )
    .addStringOption((opt) =>
      opt.setName("asset").setDescription("Settlement asset (XMR, USDC, etc.)").setRequired(false),
    )
    .addStringOption((opt) =>
      opt.setName("privacy_pool").setDescription("Shielded pool: auto, 0xbow_v2, or railgun").setRequired(false),
    );
}

export function createDiscordWebhookHandler(
  baseUrl: string,
  buildFragment: (interaction: ChatInputCommandInteraction) => CheckoutFragmentPayload,
) {
  return async (interaction: ChatInputCommandInteraction) => {
    const cleanBase = validateBaseUrl(baseUrl, true);
    const fragment = buildFragment(interaction);
    const url = `${cleanBase}/pay#${encodeCheckoutFragment(fragment)}`;
    await interaction.reply({
      content: `Checkout ready: ${url}`,
      ephemeral: true,
    });
  };
}

export function quoteDiscordPrivateUsdc(
  baseUrl: string,
  chain: string,
  amount: string,
  pool: PrivacyPoolProvider = "auto",
  clientOptions: Omit<KawausoClientOptions, "baseUrl"> = {},
) {
  return new KawausoClient({ ...clientOptions, baseUrl }).getQuotes({ source_chain: chain, source_asset: "USDC", destination_chain: chain, destination_asset: "USDC", amount_in: amount, settlement_rail: "private_usdc", mode: "deep_pool", privacy_pool: pool });
}
