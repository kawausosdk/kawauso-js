/** Constant-time HMAC-SHA256 webhook verification, typed event parsing, and Fetch API handler. */

import type {
  PaymentWebhookEvent,
  SettlementRail,
  WebhookEventType,
} from "./generated/types.js";
import { hexToBytes, MAX_RESPONSE_BYTES } from "./integrity.js";

export const DEFAULT_WEBHOOK_MAX_AGE_SECS = 300;
export const MAX_WEBHOOK_BODY_BYTES = MAX_RESPONSE_BYTES; // 2 MiB

const VALID_EVENT_TYPES = new Set<WebhookEventType>([
  "payment_detected",
  "payment_confirmed",
  "payment_spendable",
]);

const VALID_SETTLEMENT_RAILS = new Set<SettlementRail>([
  "native_xmr",
  "private_usdc",
  "universal_private",
]);

const buf = (u8: Uint8Array): Uint8Array<ArrayBuffer> => new Uint8Array(u8);

export interface VerifyWebhookOptions {
  /** Maximum allowed clock skew / age in seconds (default: 300). Set 0 to disable freshness check. */
  maxAgeSecs?: number | undefined;
  /** Override current Unix timestamp in seconds (useful for deterministic unit tests). */
  nowUnix?: number | undefined;
}

export type WebhookHeaders =
  | Headers
  | Record<string, string | string[] | undefined>;

export type WebhookErrorCode =
  | "PAYLOAD_TOO_LARGE"
  | "UNAUTHORIZED"
  | "INVALID_PAYLOAD";

export class WebhookVerificationError extends Error {
  readonly status: 400 | 401 | 413;
  readonly code: WebhookErrorCode;

  constructor(message: string, status: 400 | 401 | 413, code: WebhookErrorCode) {
    super(message);
    this.name = "WebhookVerificationError";
    this.status = status;
    this.code = code;
  }
}

export async function verifyWebhookSignature(
  timestamp: string | number,
  rawBody: string,
  signatureHeader: string,
  secret: string,
  options: VerifyWebhookOptions = {},
): Promise<boolean> {
  if (!secret || !signatureHeader) return false;
  const tsStr = String(timestamp).trim();
  if (!/^\d+$/.test(tsStr)) return false;
  const tsNum = Number(tsStr);
  if (!Number.isSafeInteger(tsNum) || tsNum <= 0) return false;

  const trimmedHeader = signatureHeader.trim();
  let headerTs: string | null = null;
  let cleanedSig = "";
  if (trimmedHeader.includes("v1=")) {
    for (const part of trimmedHeader.split(",")) {
      const item = part.trim();
      if (item.startsWith("t=")) {
        headerTs = item.slice(2).trim();
      } else if (item.startsWith("v1=")) {
        cleanedSig = item.slice(3).trim().toLowerCase();
      }
    }
  } else {
    cleanedSig = trimmedHeader.toLowerCase();
  }
  if (headerTs !== null && headerTs !== tsStr) return false;

  const maxAgeSecs = options.maxAgeSecs ?? DEFAULT_WEBHOOK_MAX_AGE_SECS;
  if (maxAgeSecs > 0) {
    const now = options.nowUnix ?? Math.floor(Date.now() / 1000);
    if (Math.abs(now - tsNum) > maxAgeSecs) return false;
  }

  const sigBytes = hexToBytes(cleanedSig);
  if (!sigBytes || sigBytes.length !== 32) return false;

  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["verify"],
  );
  return crypto.subtle.verify("HMAC", key, buf(sigBytes), enc.encode(`${tsStr}.${rawBody}`));
}

function getHeaderCaseInsensitive(headers: WebhookHeaders, targetName: string): string | undefined {
  const lower = targetName.toLowerCase();
  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    const val = headers.get(lower);
    return val === null ? undefined : val.trim();
  }
  let found: string | undefined;
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() !== lower) continue;
    if (Array.isArray(v)) {
      if (v.length !== 1 || typeof v[0] !== "string") return undefined;
      if (found !== undefined) return undefined;
      found = v[0].trim();
    } else if (typeof v === "string") {
      if (found !== undefined) return undefined;
      found = v.trim();
    }
  }
  return found;
}

export function validatePaymentWebhookEvent(value: unknown): PaymentWebhookEvent {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new WebhookVerificationError(
      "Webhook payload must be a JSON object",
      400,
      "INVALID_PAYLOAD",
    );
  }
  const obj = value as Record<string, unknown>;
  const reqStr = (field: string, allowEmpty = false): string => {
    const v = obj[field];
    if (typeof v !== "string" || (!allowEmpty && v.trim() === "")) {
      throw new WebhookVerificationError(
        `Webhook event field '${field}' must be a ${allowEmpty ? "" : "non-empty "}string`,
        400,
        "INVALID_PAYLOAD",
      );
    }
    return v;
  };
  const reqNonNegInt = (field: string): number => {
    const v = obj[field];
    if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0) {
      throw new WebhookVerificationError(
        `Webhook event field '${field}' must be a non-negative integer`,
        400,
        "INVALID_PAYLOAD",
      );
    }
    return v;
  };

  const event_id = reqStr("event_id");
  const event_type = reqStr("event_type") as WebhookEventType;
  if (!VALID_EVENT_TYPES.has(event_type)) {
    throw new WebhookVerificationError(
      `Unsupported webhook event_type: ${event_type}`,
      400,
      "INVALID_PAYLOAD",
    );
  }
  const swap_id = reqStr("swap_id");
  const settlement_rail = reqStr("settlement_rail") as SettlementRail;
  if (!VALID_SETTLEMENT_RAILS.has(settlement_rail)) {
    throw new WebhookVerificationError(
      `Unsupported webhook settlement_rail: ${settlement_rail}`,
      400,
      "INVALID_PAYLOAD",
    );
  }
  const asset = reqStr("asset");
  const amount = reqStr("amount");
  const confirmations = reqNonNegInt("confirmations");
  const tx_hash = reqStr("tx_hash", true);
  const occurred_at_unix = reqNonNegInt("occurred_at_unix");

  return {
    event_id,
    event_type,
    swap_id,
    settlement_rail,
    asset,
    amount,
    confirmations,
    tx_hash,
    occurred_at_unix,
  };
}

export async function verifyWebhookRequest(
  rawBody: string | Uint8Array,
  headers: WebhookHeaders,
  secret: string,
  maxAgeSecs = DEFAULT_WEBHOOK_MAX_AGE_SECS,
  options: Pick<VerifyWebhookOptions, "nowUnix"> = {},
): Promise<PaymentWebhookEvent> {
  let rawBytes: Uint8Array;
  let rawText: string;
  if (typeof rawBody === "string") {
    rawBytes = new TextEncoder().encode(rawBody);
    rawText = rawBody;
  } else {
    rawBytes = rawBody;
    rawText = "";
  }
  if (rawBytes.byteLength > MAX_WEBHOOK_BODY_BYTES) {
    throw new WebhookVerificationError(
      `Webhook payload exceeds maximum size of ${MAX_WEBHOOK_BODY_BYTES} bytes`,
      413,
      "PAYLOAD_TOO_LARGE",
    );
  }
  if (typeof rawBody !== "string") {
    try {
      rawText = new TextDecoder("utf-8", { fatal: true }).decode(rawBytes);
    } catch {
      throw new WebhookVerificationError("Webhook body must be valid UTF-8", 400, "INVALID_PAYLOAD");
    }
  }

  const timestamp = getHeaderCaseInsensitive(headers, "x-privacypay-timestamp");
  const signature = getHeaderCaseInsensitive(headers, "x-privacypay-signature");
  if (!timestamp || !signature) {
    throw new WebhookVerificationError(
      "Missing X-PrivacyPay-Timestamp or X-PrivacyPay-Signature header",
      401,
      "UNAUTHORIZED",
    );
  }

  const valid = await verifyWebhookSignature(timestamp, rawText, signature, secret, {
    maxAgeSecs,
    nowUnix: options.nowUnix,
  });
  if (!valid) {
    throw new WebhookVerificationError(
      "Invalid webhook signature or timestamp outside replay window",
      401,
      "UNAUTHORIZED",
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new WebhookVerificationError("Malformed webhook JSON payload", 400, "INVALID_PAYLOAD");
  }
  return validatePaymentWebhookEvent(parsed);
}

async function readRequestBytesBounded(req: Request, maxBytes: number): Promise<Uint8Array> {
  const cl = req.headers.get("content-length");
  if (cl !== null && /^\d+$/.test(cl.trim())) {
    const declared = Number.parseInt(cl.trim(), 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      throw new WebhookVerificationError(
        `Webhook payload exceeds maximum size of ${maxBytes} bytes`,
        413,
        "PAYLOAD_TOO_LARGE",
      );
    }
  }
  if (!req.body) {
    const ab = await req.arrayBuffer();
    if (ab.byteLength > maxBytes) {
      throw new WebhookVerificationError(
        `Webhook payload exceeds maximum size of ${maxBytes} bytes`,
        413,
        "PAYLOAD_TOO_LARGE",
      );
    }
    return new Uint8Array(ab);
  }
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => undefined);
          throw new WebhookVerificationError(
            `Webhook payload exceeds maximum size of ${maxBytes} bytes`,
            413,
            "PAYLOAD_TOO_LARGE",
          );
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const chunk of chunks) {
    out.set(chunk, off);
    off += chunk.byteLength;
  }
  return out;
}

export interface WebhookHandlerOptions {
  maxAgeSecs?: number | undefined;
  nowUnix?: (() => number) | undefined;
}

/**
 * Zero-dependency Web Fetch API webhook handler compatible with Next.js App Router,
 * Cloudflare Workers, Bun, Deno, and Hono.
 */
export function createWebhookHandler(
  secret: string,
  onEvent: (event: PaymentWebhookEvent, req: Request) => void | Promise<void>,
  opts: WebhookHandlerOptions = {},
): (req: Request) => Promise<Response> {
  const jsonResp = (body: Record<string, unknown>, status: number) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { "content-type": "application/json", "cache-control": "no-store" },
    });

  return async (req: Request): Promise<Response> => {
    if (req.method.toUpperCase() !== "POST") {
      return jsonResp({ error: "Method not allowed" }, 405);
    }
    let event: PaymentWebhookEvent;
    try {
      const rawBytes = await readRequestBytesBounded(req, MAX_WEBHOOK_BODY_BYTES);
      event = await verifyWebhookRequest(
        rawBytes,
        req.headers,
        secret,
        opts.maxAgeSecs ?? DEFAULT_WEBHOOK_MAX_AGE_SECS,
        opts.nowUnix ? { nowUnix: opts.nowUnix() } : {},
      );
    } catch (err) {
      if (err instanceof WebhookVerificationError) {
        return jsonResp({ error: err.message, code: err.code }, err.status);
      }
      return jsonResp({ error: "Malformed webhook payload" }, 400);
    }
    try {
      await onEvent(event, req);
    } catch {
      return jsonResp({ error: "Webhook event handler failed" }, 500);
    }
    return jsonResp({ ok: true, event_id: event.event_id }, 200);
  };
}
