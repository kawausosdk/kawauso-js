/** Non-custodial client-side multi-tranche whale and Deep Pool execution runner. */

import type {
  BuildSwapRequest,
  BuildSwapResponse,
  DeepPoolDisclosure,
  PrivacyPoolProvider,
  ProcessingMode,
  QuoteCandidate,
  QuoteRequest,
  SettlementRail,
  SwapStatusResponse,
  UnifiedQuoteResponse,
} from "./generated/types.js";
import {
  DeepPoolAcknowledgmentRequiredError,
  formatPositiveAmount,
  inferSettlementRail,
  isTerminalSwapStatus,
} from "./payment.js";

const DEFAULT_TRANCHE_POLL_INTERVAL_MS = 5_000;
const USD_STABLECOINS = new Set(["USDC", "USDT", "DAI", "PYUSD", "FDUSD", "TUSD"]);
const DEFAULT_TRANCHE_POLL_TIMEOUT_MS = 1_800_000;

export interface TranchePlanRequest {
  source_chain: string;
  source_asset: string;
  destination_chain: string;
  destination_asset: string;
  total_amount_usd_cents: number;
  mode: ProcessingMode;
  pool_tvl_usd_cents?: number | undefined;
  max_tvl_share_bps?: number | undefined;
}

export interface TrancheStep {
  index: number;
  amount_cents: number;
  delay_secs: number;
  venue: string;
  is_remainder: boolean;
}

export interface TranchePlanResponse {
  plan_id: string;
  mode: ProcessingMode;
  total_cents: number;
  tvl_cap_cents: number;
  tranches: TrancheStep[];
  deep_pool_disclosure?: DeepPoolDisclosure | undefined;
}

export interface TrancheExecutionClient {
  planMultiTrancheSwap(req: TranchePlanRequest): Promise<TranchePlanResponse>;
  getQuotes(req: QuoteRequest): Promise<UnifiedQuoteResponse>;
  buildSwap(req: BuildSwapRequest): Promise<BuildSwapResponse>;
  getStatus(id: string): Promise<SwapStatusResponse>;
}

export type TrancheProgressStage =
  | "planned"
  | "skipped"
  | "waiting"
  | "quoted"
  | "deposit_ready"
  | "polling"
  | "completed";

export interface TrancheProgressEvent {
  stage: TrancheProgressStage;
  planId: string;
  totalTranches: number;
  completedCount: number;
  trancheIndex?: number | undefined;
  tranche?: TrancheStep | undefined;
  built?: BuildSwapResponse | undefined;
  status?: SwapStatusResponse | undefined;
}

export interface TrancheExecutionRecord {
  tranche: TrancheStep;
  quote: UnifiedQuoteResponse;
  built: BuildSwapResponse;
  status?: SwapStatusResponse | undefined;
}

export interface ExecuteMultiTrancheSwapOptions {
  client: TrancheExecutionClient;
  /** Existing tranche plan for crash-safe resumption. If omitted, `planRequest` is used to create one. */
  plan?: TranchePlanResponse | undefined;
  /** Parameters for `POST /v1/swaps/tranches/plan` when `plan` is not supplied. */
  planRequest?: TranchePlanRequest | undefined;
  /** Indices already executed in a previous run; skipped on resumption. */
  completedIndices?: Iterable<number> | undefined;
  /** Override source/destination pair when resuming from `plan` without `planRequest`. */
  sourceChain?: string | undefined;
  sourceAsset?: string | undefined;
  destinationChain?: string | undefined;
  destinationAsset?: string | undefined;
  destinationAddress: string;
  settlementRail?: SettlementRail | undefined;
  refundAddress?: string | undefined;
  stealthMetaAddress?: string | undefined;
  slippageBps?: number | undefined;
  privacyPool?: PrivacyPoolProvider | undefined;
  acknowledgeDeepPool?: boolean | undefined;
  allowCustodialExchanges?: boolean | undefined;
  /** Convert a tranche's USD cents into source-asset units (defaults to USD decimal for stablecoins). */
  amountInForTranche?: ((tranche: TrancheStep, plan: TranchePlanResponse) => string | Promise<string>) | undefined;
  /** Non-custodial hook invoked once each tranche's deposit instructions are built. */
  onDepositReady: (
    tranche: TrancheStep,
    built: BuildSwapResponse,
    quote: UnifiedQuoteResponse,
  ) => void | Promise<void>;
  /** When true, polls `GET /v1/status/{swapId}` until each tranche reaches a terminal status. */
  waitForConfirmation?: boolean | undefined;
  pollIntervalMs?: number | undefined;
  pollTimeoutMs?: number | undefined;
  onProgress?: ((event: TrancheProgressEvent) => void | Promise<void>) | undefined;
  signal?: AbortSignal | undefined;
  /** Optional sleep override for deterministic unit testing. */
  sleepFn?: ((ms: number, signal?: AbortSignal) => Promise<void>) | undefined;
}

export interface MultiTrancheExecutionResult {
  plan: TranchePlanResponse;
  completedIndices: number[];
  executions: TrancheExecutionRecord[];
}

export function abortableSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) {
    if (signal?.aborted) return Promise.reject(new Error("Multi-tranche execution aborted"));
    return Promise.resolve();
  }
  return new Promise<void>((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error("Multi-tranche execution aborted"));
      return;
    }
    const onAbort = () => {
      clearTimeout(timer);
      reject(new Error("Multi-tranche execution aborted"));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

function formatCentsAsDecimal(cents: number): string {
  const whole = Math.floor(cents / 100);
  const rem = cents % 100;
  return `${whole}.${String(rem).padStart(2, "0")}`;
}

function selectCandidateForVenue(quote: UnifiedQuoteResponse, venue: string): QuoteCandidate | undefined {
  const target = venue.trim().toLowerCase();
  const matched = quote.candidates.find((c) => {
    const prov = c.provider.trim().toLowerCase();
    return prov === target || prov.startsWith(`${target}:`) || target.startsWith(`${prov}:`);
  });
  return matched ?? quote.best ?? quote.candidates[0];
}

function checkAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw new Error("Multi-tranche execution aborted");
  }
}

/** Request a liquidity-aware multi-tranche execution plan from `POST /v1/swaps/tranches/plan`. */
export function planMultiTrancheSwap(
  client: Pick<TrancheExecutionClient, "planMultiTrancheSwap">,
  req: TranchePlanRequest,
): Promise<TranchePlanResponse> {
  return client.planMultiTrancheSwap(req);
}

/**
 * Non-custodial client-side orchestrator for whale and Deep Pool multi-tranche swaps.
 * Supports crash-safe resumption via `plan` + `completedIndices` and cancellation via `AbortSignal`.
 */
export async function executeMultiTrancheSwap(
  options: ExecuteMultiTrancheSwapOptions,
): Promise<MultiTrancheExecutionResult> {
  checkAborted(options.signal);
  const destinationAddress = options.destinationAddress.trim();
  if (!destinationAddress) {
    throw new Error("destinationAddress must not be empty");
  }
  const plan = options.plan
    ? options.plan
    : await (() => {
        if (!options.planRequest) {
          throw new Error("Either plan or planRequest must be provided");
        }
        return planMultiTrancheSwap(options.client, options.planRequest);
      })();

  const sourceChain = options.sourceChain ?? options.planRequest?.source_chain;
  const sourceAsset = options.sourceAsset ?? options.planRequest?.source_asset;
  const destinationChain = options.destinationChain ?? options.planRequest?.destination_chain;
  const destinationAsset = options.destinationAsset ?? options.planRequest?.destination_asset;
  if (!sourceChain || !sourceAsset || !destinationChain || !destinationAsset) {
    throw new Error("sourceChain, sourceAsset, destinationChain, and destinationAsset are required");
  }

  if (plan.mode === "deep_pool" && !options.acknowledgeDeepPool) {
    const disclosure = plan.deep_pool_disclosure ?? {
      settlement_window: "2h-48h",
      requires_acknowledgment: true,
      freeze_protection: "Permissionless protocol auto-refund",
      summary: "Deep Pool staggers multi-tranche payouts across 2h-48h.",
    };
    throw new DeepPoolAcknowledgmentRequiredError(disclosure, plan.plan_id);
  }
  if (plan.mode === "deep_pool" && options.allowCustodialExchanges) {
    throw new Error("allowCustodialExchanges is forbidden in deep_pool mode");
  }

  const sleep = options.sleepFn ?? abortableSleep;
  const settlementRail = options.settlementRail ?? inferSettlementRail(destinationAsset);
  const completed = new Set<number>(options.completedIndices ?? []);
  const executions: TrancheExecutionRecord[] = [];
  const totalTranches = plan.tranches.length;

  await options.onProgress?.({
    stage: "planned",
    planId: plan.plan_id,
    totalTranches,
    completedCount: completed.size,
  });

  for (const tranche of plan.tranches) {
    checkAborted(options.signal);
    if (completed.has(tranche.index)) {
      await options.onProgress?.({
        stage: "skipped",
        planId: plan.plan_id,
        trancheIndex: tranche.index,
        totalTranches,
        completedCount: completed.size,
        tranche,
      });
      continue;
    }

    if (tranche.delay_secs > 0) {
      await options.onProgress?.({
        stage: "waiting",
        planId: plan.plan_id,
        trancheIndex: tranche.index,
        totalTranches,
        completedCount: completed.size,
        tranche,
      });
      await sleep(tranche.delay_secs * 1000, options.signal);
    }
    checkAborted(options.signal);

    if (!options.amountInForTranche && !USD_STABLECOINS.has(sourceAsset.trim().toUpperCase())) {
      throw new Error(
        `amountInForTranche callback is required for non-stablecoin sourceAsset "${sourceAsset}"`,
      );
    }
    const rawAmountIn = options.amountInForTranche
      ? await options.amountInForTranche(tranche, plan)
      : formatCentsAsDecimal(tranche.amount_cents);
    const amountIn = formatPositiveAmount(rawAmountIn, "amountIn");

    const quoteReq: QuoteRequest = {
      source_chain: sourceChain,
      source_asset: sourceAsset,
      destination_chain: destinationChain,
      destination_asset: destinationAsset,
      amount_in: amountIn,
      settlement_rail: settlementRail,
      mode: plan.mode,
      ...(options.slippageBps !== undefined ? { slippage_bps: options.slippageBps } : {}),
      ...(options.privacyPool !== undefined ? { privacy_pool: options.privacyPool } : {}),
      ...(options.allowCustodialExchanges ? { allow_custodial_exchanges: true } : {}),
    };
    const quote = await options.client.getQuotes(quoteReq);
    checkAborted(options.signal);

    const chosen = selectCandidateForVenue(quote, tranche.venue);
    if (!chosen) {
      throw new Error(`No eligible quote candidate returned for tranche ${tranche.index}`);
    }
    await options.onProgress?.({
      stage: "quoted",
      planId: plan.plan_id,
      trancheIndex: tranche.index,
      totalTranches,
      completedCount: completed.size,
      tranche,
    });

    const buildReq: BuildSwapRequest = {
      request_id: quote.request_id,
      route_id: chosen.route_id,
      destination_address: destinationAddress,
      mode: plan.mode,
      ...(options.refundAddress !== undefined ? { refund_address: options.refundAddress } : {}),
      ...(options.stealthMetaAddress !== undefined ? { stealth_meta_address: options.stealthMetaAddress } : {}),
      ...(options.privacyPool !== undefined ? { privacy_pool: options.privacyPool } : {}),
      ...(options.acknowledgeDeepPool ? { acknowledge_deep_pool: true } : {}),
    };
    const built = await options.client.buildSwap(buildReq);
    checkAborted(options.signal);

    await options.onProgress?.({
      stage: "deposit_ready",
      planId: plan.plan_id,
      trancheIndex: tranche.index,
      totalTranches,
      completedCount: completed.size,
      tranche,
      built,
    });
    await options.onDepositReady(tranche, built, quote);

    let finalStatus: SwapStatusResponse | undefined;
    if (options.waitForConfirmation) {
      finalStatus = await pollTrancheStatus(
        options.client,
        built.swap_id,
        sleep,
        options.pollIntervalMs ?? DEFAULT_TRANCHE_POLL_INTERVAL_MS,
        options.pollTimeoutMs ?? DEFAULT_TRANCHE_POLL_TIMEOUT_MS,
        options.signal,
        async (st) => {
          await options.onProgress?.({
            stage: "polling",
            planId: plan.plan_id,
            trancheIndex: tranche.index,
            totalTranches,
            completedCount: completed.size,
            tranche,
            built,
            status: st,
          });
        },
      );
      if (finalStatus.status !== "completed") {
        throw new Error(
          `Tranche ${tranche.index} swap ${built.swap_id} terminated with status "${finalStatus.status}"; halting remaining tranches`,
        );
      }
    }

    completed.add(tranche.index);
    executions.push({
      tranche,
      quote,
      built,
      ...(finalStatus !== undefined ? { status: finalStatus } : {}),
    });
    await options.onProgress?.({
      stage: "completed",
      planId: plan.plan_id,
      trancheIndex: tranche.index,
      totalTranches,
      completedCount: completed.size,
      tranche,
      built,
      ...(finalStatus !== undefined ? { status: finalStatus } : {}),
    });
  }

  return {
    plan,
    completedIndices: Array.from(completed).sort((a, b) => a - b),
    executions,
  };
}

async function pollTrancheStatus(
  client: Pick<TrancheExecutionClient, "getStatus">,
  swapId: string,
  sleep: (ms: number, signal?: AbortSignal) => Promise<void>,
  pollIntervalMs: number,
  timeoutMs: number,
  signal: AbortSignal | undefined,
  onStatus: (st: SwapStatusResponse) => Promise<void>,
): Promise<SwapStatusResponse> {
  const deadline = Date.now() + timeoutMs;
  while (true) {
    checkAborted(signal);
    const st = await client.getStatus(swapId);
    await onStatus(st);
    if (isTerminalSwapStatus(st.status)) {
      return st;
    }
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      throw new Error(`Timed out waiting for tranche swap ${swapId}`);
    }
    await sleep(Math.min(pollIntervalMs, remaining), signal);
  }
}
