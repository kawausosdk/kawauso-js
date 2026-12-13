import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
export * as privacyPools from "@0xbow/privacy-pools-v2-sdk";
export * from "./generated/types.js";
export * from "./env.js";
export * from "./failover.js";
export * from "./integrity.js";
export * from "./offlineFees.js";
export * from "./payment.js";
export * from "./privacyPool.js";
export * from "./railgun.js";
export * from "./stealth.js";
export * from "./tranches.js";
export * from "./webhooks.js";
import {
  DEFAULT_API_URL,
  extractDefaultPayoutAddresses,
  normalizePayoutAddresses,
  parseApprovedBinaryHashesEnv,
  parseSwarmPeersEnv,
  parseTorProxiesEnv,
  readRuntimeEnv,
  type EnvRecord,
} from "./env.js";
import {
  hedgedRace,
  parseLoadHeader,
  parseRetryAfterSecs,
  selectWeightedSpreadOrder,
  stripTrailingSlashes,
  updatePeerEma,
  updatePeerLoad,
  type HedgedWinnerInfo,
  type QuoteNodePeer,
} from "./failover.js";
import {
  KAWAUSO_NETWORK_REALM,
  MAX_RESPONSE_BYTES,
  readResponseTextBounded,
  validateBaseUrl,
  validateTorSocks5Proxy,
  verifyNodeBeforeUse,
  type NodeIntegrityVerdict,
  type TeeSignatureVerifier,
} from "./integrity.js";
import { blake3Hash, sha256Sync } from "./cryptoPrimitives.js";
import {
  DeepPoolAcknowledgmentRequiredError,
  formatPositiveAmount,
  inferSettlementRail,
  isPositiveDecimal,
  isTerminalSwapStatus,
  resolveCoinSpec,
  resolvePaymentAmountIn,
  type CreatePaymentRequest,
  type CreatePaymentResult,
} from "./payment.js";
import {
  executeMultiTrancheSwap as runMultiTrancheSwap,
  type ExecuteMultiTrancheSwapOptions,
  type MultiTrancheExecutionResult,
  type TranchePlanRequest,
  type TranchePlanResponse,
} from "./tranches.js";
import type {
  ShieldFirstPlan,
  ShieldPlanRequest,
  VerifiedWithdrawalBundle,
  WithdrawalProofRequest,
} from "./privacyPool.js";
import type { StealthDeriveRequest, StealthDeriveResponse } from "./stealth.js";

import type {
  AuthChallengeRequest,
  AuthChallengeResponse,
  AuthVerifyRequest,
  AuthVerifyResponse,
  BuildSwapRequest,
  BuildSwapResponse,
  CheckoutFragmentPayload,
  PrivacyPoolProvider,
  ProcessingMode,
  QuoteRequest,
  RelayWebhookRequest,
  RelayWebhookResponse,
  SwapStatusResponse,
  UnifiedQuoteResponse,
} from "./generated/types.js";

export { ml_dsa65, ml_kem768_x25519, blake3Hash };

const CHECKOUT_DOMAIN = new TextEncoder().encode("kawauso.checkout.v1\0");
const ORDER_REF_AAD = new TextEncoder().encode("kawauso.order_ref.v1");
const MLDSA_SEED_DOMAIN = new TextEncoder().encode("kawauso.mldsa65\0");
const XWING_SEED_DOMAIN = new TextEncoder().encode("kawauso.xwing\0");
const XWING_CT_LEN = 1120;
export const DEFAULT_POW_BITS = 16;
export const DEFAULT_ATTESTATION_CACHE_TTL_MS = 1800 * 1000;
export const DEFAULT_CHECKOUT_EXPIRES_IN_SECS = 1800;
export const DEFAULT_WAIT_POLL_INTERVAL_MS = 3000;
export const DEFAULT_WAIT_TIMEOUT_MS = 1_800_000;

export type WorkCredit =
  | { credit_kind: "blind_voucher"; voucher: Record<string, unknown> }
  | { credit_kind: "probabilistic_ticket"; ticket: Record<string, unknown> };
const buf = (u8: Uint8Array): Uint8Array<ArrayBuffer> => new Uint8Array(u8);

export function toBase64Url(bytes: Uint8Array): string {
  const CHUNK_SIZE = 0x8000;
  let binary = "";
  for (let i = 0; i < bytes.length; i += CHUNK_SIZE) {
    const chunk = bytes.subarray(i, Math.min(i + CHUNK_SIZE, bytes.length));
    let part = "";
    for (let j = 0; j < chunk.length; j++) {
      part += String.fromCharCode(chunk[j]!);
    }
    binary += part;
  }
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

export function fromBase64Url(b64u: string): Uint8Array {
  const padded = b64u.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((b64u.length + 3) % 4);
  const bin = atob(padded);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function deriveDomainSeed(domain: Uint8Array, seed32: Uint8Array): Uint8Array {
  const input = new Uint8Array(domain.length + seed32.length);
  input.set(domain, 0);
  input.set(seed32, domain.length);
  return sha256Sync(input);
}

export function deriveHybridKeypair(seed32: Uint8Array) {
  if (seed32.length !== 32) throw new Error("Expected 32-byte seed");
  const mldsaSeed = deriveDomainSeed(MLDSA_SEED_DOMAIN, seed32);
  const xwingSeed = deriveDomainSeed(XWING_SEED_DOMAIN, seed32);
  return { mldsa: ml_dsa65.keygen(mldsaSeed), xwing: ml_kem768_x25519.keygen(xwingSeed) };
}

/** Matches Rust crates/pqc-kem::canonical_fragment_bytes byte-for-byte. */
export function canonicalFragmentBytes(payload: Omit<CheckoutFragmentPayload, "merchant_sig_hybrid">): Uint8Array {
  const enc = new TextEncoder();
  const fields = [
    payload.destination,
    payload.amount,
    payload.settlement_rail,
    payload.asset,
    payload.encrypted_order_ref,
    payload.merchant_pubkey_hybrid,
    payload.mode,
  ].map((s) => enc.encode(s));
  const totalLen = CHECKOUT_DOMAIN.length + fields.reduce((acc, f) => acc + 4 + f.length, 0) + 8;
  const out = new Uint8Array(totalLen);
  const view = new DataView(out.buffer);
  let off = 0;
  out.set(CHECKOUT_DOMAIN, off);
  off += CHECKOUT_DOMAIN.length;
  for (const f of fields) {
    view.setUint32(off, f.length, false);
    off += 4;
    out.set(f, off);
    off += f.length;
  }
  view.setBigUint64(off, BigInt(payload.expires_at_unix), false);
  return out;
}

export async function sealOrderRef(xwingEncapsulationKey: Uint8Array, plaintext: Uint8Array): Promise<string> {
  const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(xwingEncapsulationKey);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const aesKey = await crypto.subtle.importKey("raw", buf(sharedSecret), "AES-GCM", false, ["encrypt"]);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: buf(ORDER_REF_AAD) }, aesKey, buf(plaintext)));
  const out = new Uint8Array(cipherText.length + nonce.length + ct.length);
  out.set(cipherText, 0);
  out.set(nonce, cipherText.length);
  out.set(ct, cipherText.length + nonce.length);
  return toBase64Url(out);
}

export async function openOrderRef(xwingDecapsulationKey: Uint8Array, encodedOrderRef: string): Promise<Uint8Array> {
  const raw = fromBase64Url(encodedOrderRef);
  if (raw.length < XWING_CT_LEN + 12 + 16) throw new Error("Sealed order_ref too short");
  const xwingCt = raw.slice(0, XWING_CT_LEN);
  const nonce = raw.slice(XWING_CT_LEN, XWING_CT_LEN + 12);
  const aesCt = raw.slice(XWING_CT_LEN + 12);
  const sharedSecret = ml_kem768_x25519.decapsulate(xwingCt, xwingDecapsulationKey);
  const aesKey = await crypto.subtle.importKey("raw", buf(sharedSecret), "AES-GCM", false, ["decrypt"]);
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: buf(ORDER_REF_AAD) }, aesKey, buf(aesCt)));
}

export function encodeCheckoutFragment(fragment: CheckoutFragmentPayload): string {
  return toBase64Url(new TextEncoder().encode(JSON.stringify(fragment)));
}

export function decodeCheckoutFragment(hash: string): CheckoutFragmentPayload {
  const clean = hash.startsWith("#") ? hash.slice(1) : hash;
  return JSON.parse(new TextDecoder().decode(fromBase64Url(clean))) as CheckoutFragmentPayload;
}

export async function createCheckoutFragment(
  payload: Omit<CheckoutFragmentPayload, "merchant_sig_hybrid">,
  ed25519PrivateKey: CryptoKey,
  mldsaSecretKey: Uint8Array,
  baseUrl = "",
): Promise<{ fragment: CheckoutFragmentPayload; url: string }> {
  const msg = canonicalFragmentBytes(payload);
  const edSig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, ed25519PrivateKey, buf(msg)));
  const mlSig = ml_dsa65.sign(msg, mldsaSecretKey);
  const hybridSig = new Uint8Array(edSig.length + mlSig.length);
  hybridSig.set(edSig, 0);
  hybridSig.set(mlSig, edSig.length);
  const fragment: CheckoutFragmentPayload = { ...payload, merchant_sig_hybrid: toBase64Url(hybridSig) };
  const prefix = baseUrl ? `${baseUrl.replace(/\/+$/, "")}/pay` : "/pay";
  return { fragment, url: `${prefix}#${encodeCheckoutFragment(fragment)}` };
}

export async function verifyCheckoutFragment(
  fragment: CheckoutFragmentPayload,
  nowUnix?: number,
): Promise<boolean> {
  if (!fragment.merchant_sig_hybrid || !fragment.merchant_pubkey_hybrid) return false;
  const now = nowUnix ?? Math.floor(Date.now() / 1000);
  if (
    typeof fragment.expires_at_unix !== "number" ||
    !Number.isFinite(fragment.expires_at_unix) ||
    fragment.expires_at_unix <= now
  ) {
    return false;
  }
  try {
    const pkBytes = fromBase64Url(fragment.merchant_pubkey_hybrid);
    const sigBytes = fromBase64Url(fragment.merchant_sig_hybrid);
    if (pkBytes.length !== 1984 || sigBytes.length !== 3373) return false;
    const msg = canonicalFragmentBytes(fragment);
    const edPk = await crypto.subtle.importKey("raw", pkBytes.slice(0, 32), { name: "Ed25519" } as EcKeyImportParams, false, ["verify"]);
    const edOk = await crypto.subtle.verify({ name: "Ed25519" }, edPk, buf(sigBytes.slice(0, 64)), buf(msg));
    const mlOk = ml_dsa65.verify(sigBytes.slice(64), msg, pkBytes.slice(32));
    return edOk && mlOk;
  } catch {
    return false;
  }
}

export function parsePowBitsHeader(raw: string | null | undefined, defaultBits = DEFAULT_POW_BITS): number {
  if (!raw) return defaultBits;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) return defaultBits;
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isFinite(parsed)) return defaultBits;
  return Math.min(24, Math.max(1, parsed));
}

export async function solvePowHeader(challenge: string, difficultyBits = DEFAULT_POW_BITS): Promise<string> {
  const enc = new TextEncoder();
  const fullBytes = Math.floor(difficultyBits / 8);
  const remMask = 0xff << (8 - (difficultyBits % 8));
  for (let nonce = 0; nonce < 5_000_000; nonce++) {
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(`${challenge}:${nonce}`)));
    let ok = true;
    for (let i = 0; i < fullBytes; i++) if (digest[i] !== 0) { ok = false; break; }
    if (ok && (difficultyBits % 8 === 0 || ((digest[fullBytes] ?? 0) & remMask) === 0)) return `${challenge}:${nonce}`;
  }
  throw new Error("PoW budget exhausted");
}

export type CheckoutReceiveCoin = "XMR" | "ZEC" | "USDC";

const CHECKOUT_RECEIVE_COINS = new Set<CheckoutReceiveCoin>(["XMR", "ZEC", "USDC"]);
const CHECKOUT_BG_MODES = new Set(["scenic", "solid", "custom"]);

export interface CheckoutTheme {
  title?: string | undefined;
  brand?: string | undefined;
  accent?: string | undefined;
  bgMode?: "scenic" | "solid" | "custom" | undefined;
  bgColor?: string | undefined;
  bgUrl?: string | undefined;
  borderColor?: string | undefined;
  avatarUrl?: string | undefined;
  successTitle?: string | undefined;
  successSubtitle?: string | undefined;
}

export interface CreateCheckoutLinkOptions {
  baseUrl?: string | undefined;
  destination: string;
  amount: string | number;
  receiveCoin: CheckoutReceiveCoin;
  mode?: ProcessingMode | undefined;
  expiresInSecs?: number | undefined;
  encryptedOrderRef?: string | undefined;
  merchantPubkeyHybrid?: string | undefined;
  merchantSigHybrid?: string | undefined;
  nowUnix?: number | undefined;
  theme?: CheckoutTheme | undefined;
}

export interface CheckoutLinkResult {
  url: string;
  fragment: CheckoutFragmentPayload;
}

function applyCheckoutTheme(fragment: CheckoutFragmentPayload, theme?: CheckoutTheme): void {
  if (!theme) return;
  const setIfNonEmpty = <K extends "t" | "bn" | "ac" | "bgColor" | "bg" | "borderColor" | "av" | "okTitle" | "okSub">(
    key: K,
    val: string | undefined,
  ) => {
    if (typeof val === "string") {
      const trimmed = val.trim();
      if (trimmed) fragment[key] = trimmed;
    }
  };
  setIfNonEmpty("t", theme.title);
  setIfNonEmpty("bn", theme.brand);
  setIfNonEmpty("ac", theme.accent);
  if (theme.bgMode !== undefined) {
    const mode = theme.bgMode.trim();
    if (mode) {
      if (!CHECKOUT_BG_MODES.has(mode)) {
        throw new Error(`Unsupported theme.bgMode: ${String(theme.bgMode)} (expected scenic, solid, or custom)`);
      }
      fragment.bgMode = mode as "scenic" | "solid" | "custom";
    }
  }
  setIfNonEmpty("bgColor", theme.bgColor);
  setIfNonEmpty("bg", theme.bgUrl);
  setIfNonEmpty("borderColor", theme.borderColor);
  setIfNonEmpty("av", theme.avatarUrl);
  setIfNonEmpty("okTitle", theme.successTitle);
  setIfNonEmpty("okSub", theme.successSubtitle);
}

/**
 * Generate a blind `/pay#<b64u>` checkout URL in one call.
 * Auto-maps `receiveCoin` -> (`settlement_rail`, `asset`) and `expires_at_unix = now + expiresInSecs`.
 */
export function createCheckoutLink(options: CreateCheckoutLinkOptions): CheckoutLinkResult {
  const destination = options.destination.trim();
  if (!destination) throw new Error("destination must not be empty");
  const normalizedCoin = options.receiveCoin.trim().toUpperCase() as CheckoutReceiveCoin;
  if (!CHECKOUT_RECEIVE_COINS.has(normalizedCoin)) {
    throw new Error(`Unsupported checkout receiveCoin: ${String(options.receiveCoin)} (expected XMR, ZEC, or USDC)`);
  }
  const amount = formatPositiveAmount(options.amount, "amount");
  const mode: ProcessingMode = options.mode ?? "stream";
  if (mode !== "stream" && mode !== "deep_pool") {
    throw new Error(`Unsupported mode: ${String(mode)}`);
  }
  const expiresInSecs = options.expiresInSecs ?? DEFAULT_CHECKOUT_EXPIRES_IN_SECS;
  if (!Number.isFinite(expiresInSecs) || expiresInSecs <= 0) {
    throw new Error("expiresInSecs must be a positive finite number");
  }
  const nowUnix = options.nowUnix ?? Math.floor(Date.now() / 1000);
  const fragment: CheckoutFragmentPayload = {
    destination,
    amount,
    settlement_rail: inferSettlementRail(normalizedCoin),
    asset: normalizedCoin,
    encrypted_order_ref: options.encryptedOrderRef ?? "",
    merchant_pubkey_hybrid: options.merchantPubkeyHybrid ?? "",
    merchant_sig_hybrid: options.merchantSigHybrid ?? "",
    mode,
    expires_at_unix: Math.floor(nowUnix) + Math.floor(expiresInSecs),
  };
  applyCheckoutTheme(fragment, options.theme);
  const cleanBase = options.baseUrl && options.baseUrl.trim() !== ""
    ? validateBaseUrl(options.baseUrl, true)
    : "";
  const prefix = cleanBase ? `${cleanBase}/pay` : "/pay";
  return { url: `${prefix}#${encodeCheckoutFragment(fragment)}`, fragment };
}

export function createPrivatePoolPaymentRequest(
  asset: string,
  amount: string,
  recipientCommitment: string,
  mode: ProcessingMode = "deep_pool",
  privacyPool: PrivacyPoolProvider = "auto",
) {
  return { pool_version: privacyPool === "railgun" ? ("railgun-0zk" as const) : ("0xbow-v2" as const), privacy_pool: privacyPool, asset, amount, recipient_commitment: recipientCommitment, mode };
}

export interface WaitForPaymentOptions {
  pollIntervalMs?: number | undefined;
  timeoutMs?: number | undefined;
  onUpdate?: ((status: SwapStatusResponse) => void | Promise<void>) | undefined;
  signal?: AbortSignal | undefined;
}

export interface KawausoClientOptions {
  baseUrl: string;
  quoteNodes?: QuoteNodePeer[] | undefined;
  /** Horizontally spread requests across healthy swarm peers via CSPRNG weighted order. Default: true when quoteNodes is non-empty. */
  loadSpread?: boolean | undefined;
  torSocks5Proxy?: string | undefined;
  torSocks5Proxies?: string[] | undefined;
  sessionToken?: string | undefined;
  hedgeDelayMs?: number | undefined;
  maxHedgedRacers?: number | undefined;
  onWinner?: ((winner: HedgedWinnerInfo) => void) | undefined;
  autoVerify?: boolean | undefined;
  requireAttestation?: boolean | undefined;
  approvedBinaryHashes?: Iterable<string> | undefined;
  allowUnpinnedBinaryHash?: boolean | undefined;
  expectedRealm?: string | undefined;
  requireTee?: boolean | undefined;
  approvedTeeMeasurements?: Iterable<string> | undefined;
  teeSignatureVerifier?: TeeSignatureVerifier | undefined;
  allowUnverifiedCrypto?: boolean | undefined;
  attestationCacheTtlMs?: number | undefined;
  requireNoStoreCacheControl?: boolean | undefined;
  fetchImpl?: typeof fetch | undefined;
  /** Optional default merchant payout addresses keyed by coin symbol (e.g. XMR, ZEC, USDC). */
  defaultPayoutAddresses?: Partial<Record<string, string>> | undefined;
}

export interface KawausoFromEnvOptions extends Omit<KawausoClientOptions, "baseUrl"> {
  baseUrl?: string | undefined;
  env?: EnvRecord | undefined;
}

export class KawausoClient {
  private static readonly MAX_QUOTE_ORIGIN_ENTRIES = 512;

  private readonly baseUrl: string;
  private readonly quoteNodes: QuoteNodePeer[];
  private readonly primaryPeer: QuoteNodePeer;
  private readonly peersById = new Map<string, QuoteNodePeer>();
  private readonly peersByUrl = new Map<string, QuoteNodePeer>();
  private readonly loadSpread: boolean;
  private readonly torSocks5Proxy?: string | undefined;
  private readonly torSocks5Proxies: string[] = [];
  private readonly hedgeDelayMs: number;
  private readonly maxHedgedRacers: number;
  private readonly onWinner?: ((winner: HedgedWinnerInfo) => void) | undefined;
  private readonly autoVerify: boolean;
  private readonly approvedBinaryHashes?: string[] | undefined;
  private readonly allowUnpinnedBinaryHash: boolean;
  private readonly expectedRealm: string;
  private readonly requireTee: boolean;
  private readonly approvedTeeMeasurements?: string[] | undefined;
  private readonly teeSignatureVerifier?: TeeSignatureVerifier | undefined;
  private readonly allowUnverifiedCrypto: boolean;
  private readonly attestationCacheTtlMs: number;
  private readonly requireNoStoreCacheControl: boolean;
  private readonly fetchImpl: typeof fetch;
  private readonly defaultPayoutAddresses: Record<string, string>;
  private readonly sessionTokensByOrigin = new Map<string, string>();
  private readonly quoteOriginByRequestId = new Map<string, string>();
  private readonly verifiedVerdicts = new Map<string, { verdict: NodeIntegrityVerdict; expiresAtMs: number }>();
  private readonly verifyInFlightByUrl = new Map<string, Promise<NodeIntegrityVerdict>>();

  static fromEnv(options: KawausoFromEnvOptions = {}): KawausoClient {
    const { env: customEnv, ...overrides } = options;
    const env = customEnv ?? readRuntimeEnv();
    const rawApiUrl = env["KAWAUSO_API_URL"]?.trim();
    const envSwarmPeers = parseSwarmPeersEnv(env["KAWAUSO_SWARM_PEERS"]);
    const quoteNodes = overrides.quoteNodes ?? envSwarmPeers;
    const baseUrl = overrides.baseUrl ?? (rawApiUrl || envSwarmPeers?.[0]?.url || DEFAULT_API_URL);
    const envTorProxies =
      overrides.torSocks5Proxies ??
      (overrides.torSocks5Proxy !== undefined ? undefined : parseTorProxiesEnv(env["TOR_SOCKS5_PROXIES"]));
    const envSingleTorProxy =
      env["TOR_SOCKS5_PROXY"]?.trim() || env["KAWAUSO_TOR_PROXY"]?.trim() || undefined;
    const torSocks5Proxy = overrides.torSocks5Proxy ?? envTorProxies?.[0] ?? envSingleTorProxy;
    const torSocks5Proxies =
      envTorProxies ?? (torSocks5Proxy !== undefined ? [torSocks5Proxy] : undefined);
    const envHashes = parseApprovedBinaryHashesEnv(env["KAWAUSO_APPROVED_BINARY_HASHES"]);
    const approvedBinaryHashes = overrides.approvedBinaryHashes ?? envHashes;
    const envPayouts = extractDefaultPayoutAddresses(env);
    const defaultPayoutAddresses = {
      ...envPayouts,
      ...normalizePayoutAddresses(overrides.defaultPayoutAddresses),
    };
    return new KawausoClient({
      ...overrides,
      baseUrl,
      quoteNodes,
      torSocks5Proxy,
      torSocks5Proxies,
      approvedBinaryHashes,
      defaultPayoutAddresses,
    });
  }

  constructor(options: KawausoClientOptions) {
    this.baseUrl = validateBaseUrl(options.baseUrl, true);
    this.quoteNodes = (options.quoteNodes ?? []).map((peer) => ({
      ...peer,
      url: validateBaseUrl(peer.url, true),
    }));
    this.primaryPeer = this.quoteNodes.find((p) => p.url === this.baseUrl) ?? {
      id: "primary",
      operatorId: "primary",
      url: this.baseUrl,
    };
    for (const peer of this.quoteNodes) {
      if (!this.peersById.has(peer.id)) this.peersById.set(peer.id, peer);
      if (!this.peersByUrl.has(peer.url)) this.peersByUrl.set(peer.url, peer);
    }
    if (!this.peersById.has(this.primaryPeer.id)) {
      this.peersById.set(this.primaryPeer.id, this.primaryPeer);
    }
    if (!this.peersByUrl.has(this.primaryPeer.url)) {
      this.peersByUrl.set(this.primaryPeer.url, this.primaryPeer);
    }
    this.loadSpread = options.loadSpread ?? this.quoteNodes.length > 0;
    const rawProxies: string[] = [];
    if (options.torSocks5Proxies !== undefined) {
      for (const p of options.torSocks5Proxies) {
        if (p.trim() !== "") rawProxies.push(p);
      }
    }
    if (options.torSocks5Proxy !== undefined && options.torSocks5Proxy.trim() !== "") {
      if (!rawProxies.includes(options.torSocks5Proxy)) {
        rawProxies.unshift(options.torSocks5Proxy);
      }
    }
    if (rawProxies.length > 0) {
      for (const rawProxy of rawProxies) {
        this.torSocks5Proxies.push(validateTorSocks5Proxy(rawProxy));
      }
      this.torSocks5Proxy = this.torSocks5Proxies[0];
      if (!options.fetchImpl) {
        throw new Error(
          "torSocks5Proxy requires a SOCKS5h-capable fetchImpl (global fetch cannot route over socks5h://; refusing clearnet fallback)",
        );
      }
    }
    if (options.sessionToken) {
      this.sessionTokensByOrigin.set(new URL(this.baseUrl).origin, options.sessionToken);
    }
    this.hedgeDelayMs = options.hedgeDelayMs ?? 350;
    this.maxHedgedRacers = options.maxHedgedRacers ?? 3;
    this.onWinner = options.onWinner;
    this.approvedBinaryHashes =
      options.approvedBinaryHashes !== undefined ? Array.from(options.approvedBinaryHashes) : undefined;
    this.allowUnpinnedBinaryHash = options.allowUnpinnedBinaryHash ?? false;
    this.expectedRealm = (options.expectedRealm ?? KAWAUSO_NETWORK_REALM).trim();
    this.requireTee = options.requireTee ?? false;
    this.approvedTeeMeasurements =
      options.approvedTeeMeasurements !== undefined ? Array.from(options.approvedTeeMeasurements) : undefined;
    this.teeSignatureVerifier = options.teeSignatureVerifier;
    this.allowUnverifiedCrypto = options.allowUnverifiedCrypto ?? false;
    const ttl = options.attestationCacheTtlMs ?? DEFAULT_ATTESTATION_CACHE_TTL_MS;
    this.attestationCacheTtlMs = Number.isFinite(ttl) && ttl > 0 ? ttl : DEFAULT_ATTESTATION_CACHE_TTL_MS;
    const hasPinned =
      (this.approvedBinaryHashes?.length ?? 0) > 0 || (this.approvedTeeMeasurements?.length ?? 0) > 0;
    this.autoVerify = options.requireAttestation
      ? true
      : (options.autoVerify ?? (hasPinned || this.requireTee));
    this.requireNoStoreCacheControl = options.requireNoStoreCacheControl ?? true;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.defaultPayoutAddresses = normalizePayoutAddresses(options.defaultPayoutAddresses);
  }

  getDefaultPayoutAddress(coin: string): string | undefined {
    const { asset } = resolveCoinSpec(coin);
    return this.defaultPayoutAddresses[asset];
  }

  getTorProxy(): string | undefined {
    return this.torSocks5Proxy;
  }

  getTorProxies(): readonly string[] {
    return this.torSocks5Proxies;
  }

  getNodeVerdict(url?: string): NodeIntegrityVerdict | undefined {
    const key = stripTrailingSlashes(url ?? this.baseUrl);
    const cached = this.verifiedVerdicts.get(key);
    if (!cached || Date.now() >= cached.expiresAtMs) return undefined;
    return cached.verdict;
  }

  async ensureNodeVerified(targetUrl = this.baseUrl): Promise<NodeIntegrityVerdict | undefined> {
    if (!this.autoVerify) return undefined;
    const cleanUrl = validateBaseUrl(targetUrl, true);
    const cached = this.verifiedVerdicts.get(cleanUrl);
    if (cached && Date.now() < cached.expiresAtMs) return cached.verdict;
    const inFlight = this.verifyInFlightByUrl.get(cleanUrl);
    if (inFlight) return inFlight;
    const run = verifyNodeBeforeUse(cleanUrl, {
      approvedBinaryHashes: this.approvedBinaryHashes,
      allowUnpinnedBinaryHash: this.allowUnpinnedBinaryHash,
      expectedRealm: this.expectedRealm,
      requireTee: this.requireTee,
      approvedTeeMeasurements: this.approvedTeeMeasurements,
      teeSignatureVerifier: this.teeSignatureVerifier,
      allowUnverifiedCrypto: this.allowUnverifiedCrypto,
      requireNoStoreCacheControl: this.requireNoStoreCacheControl,
      fetchImpl: this.fetchImpl,
    }).then((verdict) => {
      if (!verdict.ok) {
        throw new Error(`Node attestation failed for ${cleanUrl}: ${verdict.reasons.join("; ")}`);
      }
      this.verifiedVerdicts.set(cleanUrl, {
        verdict,
        expiresAtMs: Date.now() + this.attestationCacheTtlMs,
      });
      return verdict;
    });
    this.verifyInFlightByUrl.set(cleanUrl, run);
    try {
      return await run;
    } finally {
      this.verifyInFlightByUrl.delete(cleanUrl);
    }
  }

  getSwarmPeers(): readonly QuoteNodePeer[] {
    const peers: QuoteNodePeer[] = [this.primaryPeer];
    for (const peer of this.quoteNodes) {
      if (peer !== this.primaryPeer) peers.push(peer);
    }
    return peers;
  }

  private findPeer(peerId: string, url?: string): QuoteNodePeer | undefined {
    if (peerId) {
      const byId = this.peersById.get(peerId);
      if (byId) return byId;
    }
    if (url !== undefined) {
      const byUrl = this.peersByUrl.get(stripTrailingSlashes(url));
      if (byUrl) return byUrl;
    }
    return undefined;
  }

  private rememberQuoteOrigin(requestId: string, endpointUrl: string): void {
    if (!requestId) return;
    if (this.quoteOriginByRequestId.has(requestId)) {
      this.quoteOriginByRequestId.delete(requestId);
    } else if (this.quoteOriginByRequestId.size >= KawausoClient.MAX_QUOTE_ORIGIN_ENTRIES) {
      const oldest = this.quoteOriginByRequestId.keys().next().value;
      if (oldest !== undefined) {
        this.quoteOriginByRequestId.delete(oldest);
      }
    }
    this.quoteOriginByRequestId.set(requestId, endpointUrl);
  }

  private updatePeerStats(peerId: string, ok: boolean, latencyMs: number, url?: string) {
    const peer = this.findPeer(peerId, url);
    if (!peer) return;
    updatePeerEma(peer, ok, latencyMs);
  }

  private recordPeerLoad(peerId: string, url: string, loadPct: number, retryAfterSecs?: number) {
    const peer = this.findPeer(peerId, url);
    if (!peer) return;
    updatePeerLoad(peer, loadPct, retryAfterSecs);
  }

  private async fetchEndpoint<T>(
    url: string,
    peerId: string,
    path: string,
    init: RequestInit,
    powNonce?: string,
    attempt = 0,
    signal?: AbortSignal,
    canFailover = false,
  ): Promise<T> {
    if (attempt === 0) {
      await this.ensureNodeVerified(url);
    }
    const endpointOrigin = new URL(url).origin;
    const originToken = this.sessionTokensByOrigin.get(endpointOrigin);
    const headers: Record<string, string> = {
      "content-type": "application/json",
      ...(originToken ? { authorization: `Bearer ${originToken}` } : {}),
      ...(powNonce ? { "x-kawauso-pow": powNonce } : {}),
    };
    const started = Date.now();
    let res: Response;
    try {
      res = await this.fetchImpl(`${url}${path}`, {
        ...init,
        redirect: "error",
        headers,
        ...(signal ? { signal } : {}),
      });
    } catch (err) {
      if (!signal?.aborted) {
        this.updatePeerStats(peerId, false, Math.max(1, Date.now() - started), url);
      }
      throw err;
    }
    const elapsedMs = Math.max(1, Date.now() - started);
    const reportedLoad = parseLoadHeader(res.headers.get("x-kawauso-load"));
    const retryAfterSecs = parseRetryAfterSecs(res.headers.get("retry-after"));
    if (res.status === 503) {
      this.recordPeerLoad(peerId, url, reportedLoad ?? 100, retryAfterSecs ?? 5);
      this.updatePeerStats(peerId, false, elapsedMs, url);
    } else {
      if (reportedLoad !== undefined) {
        this.recordPeerLoad(peerId, url, reportedLoad);
      }
      const isPowChallengeRetry =
        res.status === 429 && Boolean(res.headers.get("x-kawauso-pow-challenge")) && attempt < 2;
      if (!isPowChallengeRetry) {
        this.updatePeerStats(peerId, res.ok, elapsedMs, url);
      }
    }
    if (res.status >= 300 && res.status < 400) {
      throw new Error(`HTTP redirects are disabled (received HTTP ${res.status})`);
    }
    if (res.status === 429) {
      const challenge = res.headers.get("x-kawauso-pow-challenge");
      if (challenge && attempt < 2) {
        const bits = parsePowBitsHeader(res.headers.get("x-kawauso-pow-bits"));
        return this.fetchEndpoint<T>(
          url,
          peerId,
          path,
          init,
          await solvePowHeader(challenge, bits),
          attempt + 1,
          signal,
          canFailover,
        );
      }
      if (!challenge) {
        this.recordPeerLoad(peerId, url, reportedLoad ?? 95, retryAfterSecs ?? 2);
        if (!canFailover && attempt < 2) {
          const retrySec = retryAfterSecs ?? 1;
          await new Promise((r) => setTimeout(r, Math.min(retrySec, 10) * 1000));
          return this.fetchEndpoint<T>(url, peerId, path, init, undefined, attempt + 1, signal, canFailover);
        }
      }
    }
    const rawBody = await readResponseTextBounded(res, MAX_RESPONSE_BYTES);
    if (!res.ok) throw new Error(`Kawauso API ${res.status}: ${rawBody}`);
    return (rawBody ? JSON.parse(rawBody) : {}) as T;
  }

  private async requestWithOrigin<T>(
    path: string,
    init: RequestInit = {},
    allowFailover = false,
    allowHedgedRace = false,
    pinnedEndpoint?: string,
  ): Promise<{ value: T; endpoint: string }> {
    let targets: { id: string; url: string }[];
    if (pinnedEndpoint !== undefined) {
      const cleanPinned = stripTrailingSlashes(pinnedEndpoint);
      const pinnedPeer = this.findPeer("", cleanPinned);
      targets = [{ id: pinnedPeer?.id ?? "pinned", url: cleanPinned }];
    } else if (allowFailover) {
      targets = selectWeightedSpreadOrder(this.baseUrl, this.quoteNodes, {
        spread: this.loadSpread,
        primaryPeer: this.primaryPeer,
      });
    } else {
      targets = [{ id: this.primaryPeer.id, url: this.baseUrl }];
    }
    const hasBackup = pinnedEndpoint === undefined && targets.length > 1;
    if (allowHedgedRace && hasBackup) {
      const outcome = await hedgedRace<T>(
        targets,
        (target, signal) => this.fetchEndpoint<T>(target.url, target.id, path, init, undefined, 0, signal, true),
        {
          hedgeDelayMs: this.hedgeDelayMs,
          maxRacers: this.maxHedgedRacers,
          onWinner: this.onWinner,
        },
      );
      return { value: outcome.value, endpoint: outcome.winner.url };
    }
    let lastErr: unknown = new Error("No Kawauso endpoints configured");
    for (let i = 0; i < targets.length; i++) {
      const target = targets[i]!;
      try {
        const value = await this.fetchEndpoint<T>(
          target.url,
          target.id,
          path,
          init,
          undefined,
          0,
          undefined,
          i < targets.length - 1,
        );
        return { value, endpoint: target.url };
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr instanceof Error ? lastErr : new Error(String(lastErr));
  }

  private async request<T>(
    path: string,
    init: RequestInit = {},
    allowFailover = false,
    allowHedgedRace = false,
    pinnedEndpoint?: string,
  ): Promise<T> {
    const { value } = await this.requestWithOrigin<T>(
      path,
      init,
      allowFailover,
      allowHedgedRace,
      pinnedEndpoint,
    );
    return value;
  }

  async authenticate(
    req: AuthChallengeRequest,
    signFn: (nonce: string, domain: string) => Promise<{ ed25519_sig: string; ml_dsa_sig: string }>,
  ): Promise<AuthVerifyResponse> {
    const chalRes = await this.requestWithOrigin<AuthChallengeResponse>(
      "/v1/auth/challenge",
      { method: "POST", body: JSON.stringify(req) },
      false,
      false,
    );
    const sigs = await signFn(chalRes.value.nonce, chalRes.value.challenge_domain);
    const body: AuthVerifyRequest = {
      nonce: chalRes.value.nonce,
      ed25519_pubkey: req.ed25519_pubkey,
      ml_dsa_pubkey: req.ml_dsa_pubkey,
      ...sigs,
    };
    const verifiedRes = await this.requestWithOrigin<AuthVerifyResponse>(
      "/v1/auth/verify",
      { method: "POST", body: JSON.stringify(body) },
      false,
      false,
      chalRes.endpoint,
    );
    this.sessionTokensByOrigin.set(new URL(verifiedRes.endpoint).origin, verifiedRes.value.session_token);
    return verifiedRes.value;
  }

  async getQuotes(req: QuoteRequest): Promise<UnifiedQuoteResponse> {
    const { value, endpoint } = await this.requestWithOrigin<UnifiedQuoteResponse>(
      "/v1/quotes",
      { method: "POST", body: JSON.stringify(req) },
      true,
      true,
    );
    this.rememberQuoteOrigin(value.request_id, endpoint);
    return value;
  }

  buildSwap(req: BuildSwapRequest): Promise<BuildSwapResponse> {
    const pinnedEndpoint = this.quoteOriginByRequestId.get(req.request_id);
    if (pinnedEndpoint !== undefined) {
      return this.request<BuildSwapResponse>(
        "/v1/swap/build",
        { method: "POST", body: JSON.stringify(req) },
        false,
        false,
        pinnedEndpoint,
      );
    }
    return this.request<BuildSwapResponse>(
      "/v1/swap/build",
      { method: "POST", body: JSON.stringify(req) },
      true,
      false,
    );
  }

  async createPayment(req: CreatePaymentRequest): Promise<CreatePaymentResult> {
    const pay = resolveCoinSpec(req.payCoin, req.payChain);
    const receive = resolveCoinSpec(req.receiveCoin, req.receiveChain);
    const toAddress = (req.toAddress?.trim() || this.defaultPayoutAddresses[receive.asset] || "").trim();
    if (!toAddress) throw new Error("toAddress must not be empty");
    const mode: ProcessingMode = req.mode ?? "stream";
    if (mode !== "stream" && mode !== "deep_pool") {
      throw new Error(`Unsupported mode: ${String(mode)}`);
    }
    const maxFeeBps = req.maxFeeBps ?? 500;
    if (!Number.isFinite(maxFeeBps) || maxFeeBps < 0) {
      throw new Error("maxFeeBps must be a non-negative finite number");
    }

    const quoteReq: QuoteRequest = {
      source_chain: pay.chain,
      source_asset: pay.asset,
      destination_chain: receive.chain,
      destination_asset: receive.asset,
      amount_in: resolvePaymentAmountIn(req, pay.asset),
      settlement_rail: inferSettlementRail(receive.asset),
      mode,
      ...(req.slippageBps !== undefined ? { slippage_bps: req.slippageBps } : {}),
      ...(req.privacyPool !== undefined ? { privacy_pool: req.privacyPool } : {}),
      ...(req.allowCustodialExchanges ? { allow_custodial_exchanges: true } : {}),
    };

    const quote = await this.getQuotes(quoteReq);
    if (
      mode === "deep_pool" &&
      !req.acknowledgeDeepPool &&
      quote.deep_pool_disclosure &&
      quote.deep_pool_disclosure.requires_acknowledgment !== false
    ) {
      throw new DeepPoolAcknowledgmentRequiredError(quote.deep_pool_disclosure, quote.request_id);
    }
    const best = quote.best ?? quote.candidates[0];
    if (!best) throw new Error("No eligible swap routes returned");

    const totalFeeBps = best.affiliate_fee_bps + (best.pool_protocol_fee_bps ?? 0);
    if (totalFeeBps > maxFeeBps) {
      throw new Error(`Quote total fee (${totalFeeBps} bps) exceeds maxFeeBps (${maxFeeBps})`);
    }
    if (!isPositiveDecimal(best.min_amount_out)) {
      throw new Error("Quote min_amount_out must be positive");
    }

    const buildReq: BuildSwapRequest = {
      request_id: quote.request_id,
      route_id: best.route_id,
      destination_address: toAddress,
      mode,
      ...(req.refundAddress !== undefined ? { refund_address: req.refundAddress } : {}),
      ...(req.stealthMetaAddress !== undefined ? { stealth_meta_address: req.stealthMetaAddress } : {}),
      ...(req.privacyPool !== undefined ? { privacy_pool: req.privacyPool } : {}),
      ...(req.acknowledgeDeepPool ? { acknowledge_deep_pool: true } : {}),
    };
    const swap = await this.buildSwap(buildReq);

    return {
      swapId: swap.swap_id,
      depositAddress: swap.deposit_address,
      payCoin: pay.asset,
      expectedAmountIn: swap.expected_amount_in,
      minAmountOut: swap.min_amount_out,
      expiresAtUnix: swap.expires_at_unix,
      raw: { quote, swap },
    };
  }

  getStatus(id: string): Promise<SwapStatusResponse> {
    return this.request(`/v1/status/${encodeURIComponent(id)}`, { method: "GET" }, true, true);
  }

  planMultiTrancheSwap(req: TranchePlanRequest): Promise<TranchePlanResponse> {
    return this.request<TranchePlanResponse>(
      "/v1/swaps/tranches/plan",
      { method: "POST", body: JSON.stringify(req) },
      true,
      false,
    );
  }

  planShieldFirstDeposit(req: ShieldPlanRequest): Promise<ShieldFirstPlan> {
    return this.request<ShieldFirstPlan>(
      "/v1/privacy-pool/shield-plan",
      { method: "POST", body: JSON.stringify(req) },
      true,
      false,
    );
  }

  verifyPrivacyPoolWithdrawal(req: WithdrawalProofRequest): Promise<VerifiedWithdrawalBundle> {
    return this.request<VerifiedWithdrawalBundle>(
      "/v1/privacy-pool/verify-withdrawal",
      { method: "POST", body: JSON.stringify(req) },
      false,
      false,
    );
  }

  deriveStealthAddress(req: StealthDeriveRequest): Promise<StealthDeriveResponse> {
    return this.request<StealthDeriveResponse>(
      "/v1/stealth/derive",
      { method: "POST", body: JSON.stringify(req) },
      true,
      false,
    );
  }

  executeMultiTrancheSwap(
    options: Omit<ExecuteMultiTrancheSwapOptions, "client">,
  ): Promise<MultiTrancheExecutionResult> {
    return runMultiTrancheSwap({ ...options, client: this });
  }

  relaySidecarWebhook(req: RelayWebhookRequest): Promise<RelayWebhookResponse> {
    return this.request("/v1/sidecar/relay", { method: "POST", body: JSON.stringify(req) }, false, false);
  }

  fetchAspStateChunk(
    params: {
      tree_root: string;
      chunk_index: number;
      expected_hash: string;
      fallback_rpc_url?: string;
      credit?: WorkCredit | undefined;
    },
    credit?: WorkCredit,
  ): Promise<unknown> {
    const { credit: paramsCredit, ...taskFields } = params;
    const resolvedCredit = credit ?? paramsCredit;
    const task = { kind: "asp_state_chunk_fetch", ...taskFields };
    const body = JSON.stringify(resolvedCredit !== undefined ? { task, credit: resolvedCredit } : task);
    return this.request("/v1/relay/task", { method: "POST", body }, true, true);
  }

  createCheckoutLink(
    options: Omit<CreateCheckoutLinkOptions, "destination"> & { destination?: string | undefined },
  ): CheckoutLinkResult {
    const destination =
      options.destination?.trim() ||
      this.defaultPayoutAddresses[options.receiveCoin.trim().toUpperCase()] ||
      "";
    return createCheckoutLink({
      ...options,
      baseUrl: options.baseUrl ?? this.baseUrl,
      destination,
    });
  }

  async waitForPayment(id: string, options: WaitForPaymentOptions = {}): Promise<SwapStatusResponse> {
    const pollIntervalMs =
      options.pollIntervalMs !== undefined && Number.isFinite(options.pollIntervalMs) && options.pollIntervalMs > 0
        ? options.pollIntervalMs
        : DEFAULT_WAIT_POLL_INTERVAL_MS;
    const timeoutMs =
      options.timeoutMs !== undefined && Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
        ? options.timeoutMs
        : DEFAULT_WAIT_TIMEOUT_MS;
    const deadline = Date.now() + timeoutMs;
    while (true) {
      if (options.signal?.aborted) {
        throw new Error(`Aborted waiting for payment ${id}`);
      }
      const st = await this.getStatus(id);
      if (options.onUpdate) {
        await options.onUpdate(st);
      }
      if (isTerminalSwapStatus(st.status)) {
        return st;
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new Error(`Timed out waiting for payment ${id}`);
      }
      const sleepMs = Math.min(pollIntervalMs, remaining);
      await new Promise<void>((resolve, reject) => {
        if (options.signal?.aborted) {
          reject(new Error(`Aborted waiting for payment ${id}`));
          return;
        }
        const onAbort = () => {
          clearTimeout(timer);
          reject(new Error(`Aborted waiting for payment ${id}`));
        };
        const timer = setTimeout(() => {
          options.signal?.removeEventListener("abort", onAbort);
          resolve();
        }, sleepMs);
        options.signal?.addEventListener("abort", onAbort, { once: true });
      });
    }
  }

  async pollUntilConfirmed(id: string, intervalMs = 3000, timeoutMs = 300_000): Promise<SwapStatusResponse> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const st = await this.getStatus(id);
      if (isTerminalSwapStatus(st.status)) return st;
      await new Promise((r) => setTimeout(r, intervalMs));
    }
    throw new Error(`Timed out polling ${id}`);
  }
}
