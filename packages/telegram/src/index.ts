import { InlineKeyboard, type Context } from "grammy";
import {
  KawausoClient,
  encodeCheckoutFragment,
  validateBaseUrl,
  type CheckoutFragmentPayload,
  type KawausoClientOptions,
  type PrivacyPoolProvider,
  type ProcessingMode,
} from "@kawausosdk/sdk";

/** Escape special characters for Telegram MarkdownV2 prose text. */
export function escapeMarkdownV2(text: string): string {
  return text.replace(/([_*[\]()~`>#+\-=|{}.!\\])/g, "\\$1");
}

/** Escape backslashes and backticks inside a Telegram MarkdownV2 inline code span. */
export function escapeMarkdownV2Code(text: string): string {
  return text.replace(/([\\`])/g, "\\$1");
}

export function buildCheckoutUrl(baseUrl: string, fragment: CheckoutFragmentPayload): string {
  const cleanBase = validateBaseUrl(baseUrl, true);
  return `${cleanBase}/pay#${encodeCheckoutFragment(fragment)}`;
}

export async function sendChatDeposit(
  ctx: Context,
  address: string,
  amountAtomic: string,
  asset = "XMR",
) {
  const safeAmount = escapeMarkdownV2(amountAtomic);
  const safeAsset = escapeMarkdownV2(asset);
  const safeAddress = escapeMarkdownV2Code(address);
  return ctx.reply(`Deposit ${safeAmount} ${safeAsset} to:\n\`${safeAddress}\``, {
    parse_mode: "MarkdownV2",
  });
}

export async function sendMiniAppCheckout(
  ctx: Context,
  baseUrl: string,
  fragment: CheckoutFragmentPayload,
  label = "Open Kawauso Checkout",
) {
  const url = buildCheckoutUrl(baseUrl, fragment);
  const keyboard = new InlineKeyboard().webApp(label, url);
  return ctx.reply("Complete your non-custodial payment:", { reply_markup: keyboard });
}

export async function sendCheckoutButton(
  ctx: Context,
  baseUrl: string,
  fragment: CheckoutFragmentPayload,
  label = "Pay with Kawauso",
) {
  const url = buildCheckoutUrl(baseUrl, fragment);
  const keyboard = new InlineKeyboard().url(label, url);
  return ctx.reply("Click below to open checkout:", { reply_markup: keyboard });
}

export function quotePrivateUsdcPool(
  baseUrl: string,
  chain: string,
  amount: string,
  pool: PrivacyPoolProvider = "auto",
  mode: ProcessingMode = "deep_pool",
  clientOptions: Omit<KawausoClientOptions, "baseUrl"> = {},
) {
  return new KawausoClient({ ...clientOptions, baseUrl }).getQuotes({ source_chain: chain, source_asset: "USDC", destination_chain: chain, destination_asset: "USDC", amount_in: amount, settlement_rail: "private_usdc", mode, privacy_pool: pool });
}
