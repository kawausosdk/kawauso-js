/** Environment-variable parsing helpers for zero-config KawausoClient initialization. */

import { stripTrailingSlashes, type QuoteNodePeer } from "./failover.js";

export const DEFAULT_API_URL = "https://api.kawauso.cash";

export type EnvRecord = Record<string, string | undefined>;

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

/** Read the host process environment when available without hard-importing Node builtins. */
export function readRuntimeEnv(): EnvRecord {
  const proc = (globalThis as { process?: { env?: EnvRecord } }).process;
  return proc?.env ?? {};
}

/**
 * Parse comma-separated 64-char SHA-256 hex hashes from `KAWAUSO_APPROVED_BINARY_HASHES`.
 * Returns `undefined` when unset or whitespace-only; throws fail-closed on malformed entries.
 */
export function parseApprovedBinaryHashesEnv(raw: string | undefined): string[] | undefined {
  if (raw === undefined || raw.trim() === "") return undefined;
  const parts = raw.split(",");
  const hashes: string[] = [];
  for (const part of parts) {
    const trimmed = part.trim();
    if (trimmed === "") continue;
    const lower = trimmed.toLowerCase();
    const clean = lower.startsWith("0x") ? lower.slice(2) : lower;
    if (!SHA256_HEX_RE.test(clean)) {
      throw new Error(
        `Invalid SHA-256 hash in KAWAUSO_APPROVED_BINARY_HASHES: expected 64 hex chars, got "${trimmed}"`,
      );
    }
    hashes.push(clean);
  }
  if (hashes.length === 0) {
    throw new Error("KAWAUSO_APPROVED_BINARY_HASHES was set but contained no valid SHA-256 hashes");
  }
  return hashes;
}

/** Extract optional `KAWAUSO_PAYOUT_XMR`, `KAWAUSO_PAYOUT_ZEC`, `KAWAUSO_PAYOUT_USDC` defaults. */
export function extractDefaultPayoutAddresses(env: EnvRecord): Record<string, string> {
  const payouts: Record<string, string> = {};
  const mapping: ReadonlyArray<[string, string]> = [
    ["XMR", "KAWAUSO_PAYOUT_XMR"],
    ["ZEC", "KAWAUSO_PAYOUT_ZEC"],
    ["USDC", "KAWAUSO_PAYOUT_USDC"],
  ];
  for (const [coin, key] of mapping) {
    const val = env[key]?.trim();
    if (val) payouts[coin] = val;
  }
  return payouts;
}

export function parseSwarmPeersEnv(raw: string | undefined): QuoteNodePeer[] | undefined {
  if (raw === undefined || raw.trim() === "") return undefined;
  const peers: QuoteNodePeer[] = [];
  const seen = new Set<string>();
  for (const part of raw.split(",")) {
    const trimmed = stripTrailingSlashes(part.trim());
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    const id = `swarm-${peers.length + 1}`;
    let operatorId = id;
    try {
      const host = new URL(trimmed).host.toLowerCase();
      if (host) operatorId = host;
    } catch {
      // Invalid URLs will fail closed inside KawausoClient constructor via validateBaseUrl
    }
    peers.push({ id, operatorId, url: trimmed });
  }
  return peers.length > 0 ? peers : undefined;
}

/**
 * Parse comma-separated `TOR_SOCKS5_PROXIES` list.
 * Returns `undefined` when unset or whitespace-only; fails closed if non-empty input yields zero entries.
 */
export function parseTorProxiesEnv(raw: string | undefined): string[] | undefined {
  if (raw === undefined || raw.trim() === "") return undefined;
  const proxies: string[] = [];
  const seen = new Set<string>();
  for (const part of raw.split(",")) {
    const trimmed = part.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    proxies.push(trimmed);
  }
  if (proxies.length === 0) {
    throw new Error("TOR_SOCKS5_PROXIES was set but contained no valid socks5h:// proxy URLs");
  }
  return proxies;
}

export function normalizePayoutAddresses(
  raw?: Partial<Record<string, string>> | undefined,
): Record<string, string> {
  const out: Record<string, string> = {};
  if (!raw) return out;
  for (const [k, v] of Object.entries(raw)) {
    const coin = k.trim().toUpperCase();
    const addr = v?.trim();
    if (coin && addr) out[coin] = addr;
  }
  return out;
}
