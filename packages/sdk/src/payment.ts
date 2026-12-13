/** High-level plug-and-play payment helpers and coin/chain resolvers. */

import type {
  BuildSwapResponse,
  DeepPoolDisclosure,
  PrivacyPoolProvider,
  ProcessingMode,
  SettlementRail,
  SwapStatus,
  UnifiedQuoteResponse,
} from "./generated/types.js";

export const TERMINAL_SWAP_STATUSES: ReadonlySet<SwapStatus> = new Set<SwapStatus>([
  "completed",
  "failed",
  "expired",
  "refunded",
  "pool_rejected",
]);

export function isTerminalSwapStatus(status: string): boolean {
  return TERMINAL_SWAP_STATUSES.has(status as SwapStatus);
}

export class DeepPoolAcknowledgmentRequiredError extends Error {
  readonly code = "DEEP_POOL_ACKNOWLEDGMENT_REQUIRED" as const;
  readonly disclosure: DeepPoolDisclosure;
  readonly requestId: string;

  constructor(disclosure: DeepPoolDisclosure, requestId: string) {
    super(
      `Deep Pool settlement acknowledgment required (set acknowledgeDeepPool: true to proceed): ${disclosure.summary}`,
    );
    this.name = "DeepPoolAcknowledgmentRequiredError";
    this.disclosure = disclosure;
    this.requestId = requestId;
  }
}

export interface CreatePaymentRequest {
  payCoin: string;
  receiveCoin: string;
  /** Source-asset amount in native asset units (e.g. "0.05" for ETH, "0.001" for BTC, "100" for USDC). */
  amountIn?: number | string | undefined;
  /**
   * @deprecated Only permitted when `payCoin` is a USD stablecoin (USDC, USDT, DAI, PYUSD, USDE).
   * Pass `amountIn` in source-asset units for volatile assets such as BTC, ETH, or SOL.
   */
  amountUsd?: number | string | undefined;
  /**
   * Merchant destination address. May be omitted when a default payout address for `receiveCoin`
   * is configured via `KawausoClient.fromEnv()` (`KAWAUSO_PAYOUT_XMR`, `KAWAUSO_PAYOUT_ZEC`, `KAWAUSO_PAYOUT_USDC`)
   * or `defaultPayoutAddresses`.
   */
  toAddress?: string | undefined;
  mode?: ProcessingMode | undefined;
  payChain?: string | undefined;
  receiveChain?: string | undefined;
  refundAddress?: string | undefined;
  stealthMetaAddress?: string | undefined;
  slippageBps?: number | undefined;
  privacyPool?: PrivacyPoolProvider | undefined;
  maxFeeBps?: number | undefined;
  /** Opt in to custodial instant-exchange routes (omitted / false => permissionless routes only). */
  allowCustodialExchanges?: boolean | undefined;
  /** Explicit acknowledgment of the Deep Pool settlement window disclosure when mode is "deep_pool". */
  acknowledgeDeepPool?: boolean | undefined;
}

export interface CreatePaymentResult {
  swapId: string;
  depositAddress: string;
  payCoin: string;
  expectedAmountIn: string;
  minAmountOut: string;
  expiresAtUnix: number;
  raw: {
    quote: UnifiedQuoteResponse;
    swap: BuildSwapResponse;
  };
}

export interface ResolvedCoin {
  chain: string;
  asset: string;
}

const DEFAULT_COIN_CHAINS: Record<string, string> = {
  BTC: "bitcoin",
  XMR: "monero",
  ZEC: "zcash",
  ETH: "ethereum",
  SOL: "solana",
  USDC: "ethereum",
  USDT: "ethereum",
  LTC: "litecoin",
  BCH: "bitcoincash",
  DOGE: "dogecoin",
  BNB: "bsc",
  POL: "polygon",
  MATIC: "polygon",
  AVAX: "avalanche",
  TRX: "tron",
  ARB: "arbitrum",
  OP: "optimism",
};

export function resolveCoinSpec(coin: string, chainOverride?: string): ResolvedCoin {
  const raw = coin.trim();
  if (!raw) throw new Error("Coin ticker must not be empty");
  let chain = chainOverride?.trim().toLowerCase();
  let asset: string;
  const colonIdx = raw.indexOf(":");
  if (colonIdx !== -1) {
    const parsedChain = raw.slice(0, colonIdx).trim().toLowerCase();
    asset = raw.slice(colonIdx + 1).trim().toUpperCase();
    if (!parsedChain || !asset) throw new Error(`Invalid coin specifier: ${coin}`);
    chain = chain || parsedChain;
  } else {
    asset = raw.toUpperCase();
    chain = chain || DEFAULT_COIN_CHAINS[asset] || asset.toLowerCase();
  }
  return { chain, asset };
}

export function inferSettlementRail(receiveAsset: string): SettlementRail {
  const upper = receiveAsset.trim().toUpperCase();
  if (upper === "XMR") return "native_xmr";
  if (upper === "USDC") return "private_usdc";
  return "universal_private";
}

export const USD_STABLECOINS = new Set(["USDC", "USDT", "DAI", "PYUSD", "USDE"]);

export function isUsdStablecoin(asset: string): boolean {
  return USD_STABLECOINS.has(asset.trim().toUpperCase());
}

export function formatPositiveAmount(amount: number | string, fieldName = "amountIn"): string {
  const num = typeof amount === "number" ? amount : Number(amount.trim());
  if (!Number.isFinite(num) || num <= 0) {
    throw new Error(`${fieldName} must be a positive finite number`);
  }
  if (typeof amount === "string") {
    const trimmed = amount.trim();
    if (/^\d+(\.\d+)?$/.test(trimmed)) return trimmed;
  }
  const str = String(num);
  if (!str.includes("e") && !str.includes("E")) return str;
  return num.toFixed(8).replace(/\.?0+$/, "");
}

export function formatAmountUsd(amountUsd: number | string): string {
  return formatPositiveAmount(amountUsd, "amountUsd");
}

export function resolvePaymentAmountIn(
  req: Pick<CreatePaymentRequest, "amountIn" | "amountUsd">,
  payAsset: string,
): string {
  const hasAmountIn = req.amountIn !== undefined;
  const hasAmountUsd = req.amountUsd !== undefined;
  if (hasAmountIn && hasAmountUsd) {
    throw new Error("Provide either amountIn or deprecated amountUsd, not both");
  }
  if (hasAmountIn) {
    return formatPositiveAmount(req.amountIn!, "amountIn");
  }
  if (hasAmountUsd) {
    if (!isUsdStablecoin(payAsset)) {
      throw new Error(
        `amountUsd is only allowed for USD stablecoins (USDC, USDT, DAI, PYUSD, USDE); pass amountIn in source-asset units for ${payAsset}`,
      );
    }
    return formatPositiveAmount(req.amountUsd!, "amountUsd");
  }
  throw new Error("amountIn must be provided in source-asset units");
}

export function isPositiveDecimal(raw: string): boolean {
  const trimmed = raw.trim();
  if (!/^\d+(\.\d+)?$/.test(trimmed)) return false;
  return Number(trimmed) > 0;
}
