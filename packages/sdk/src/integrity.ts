/** Built-in node integrity verification, multi-operator quorum consensus, and quote tamper checks. */

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { blake3Hash } from "./cryptoPrimitives.js";

export const KAWAUSO_NETWORK_REALM = "kawauso-mainnet-v1";
export const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;

const NODE_ATTEST_DOMAIN = new TextEncoder().encode("kawauso.node_attest.v2\0");
const REALM_DOMAIN_PREFIX = new TextEncoder().encode("kawauso.realm.v1\0");
const TEE_BIND_DOMAIN = new TextEncoder().encode("kawauso.tee_bind.v1\0");

export type TeeKind = "none" | "amd_sev_snp" | "intel_tdx";

export type ActiveTeeKind = Exclude<TeeKind, "none">;

export type TeeSignatureVerifier = (
  kind: ActiveTeeKind,
  quoteBytes: Uint8Array,
  measurement: Uint8Array,
  reportData: Uint8Array,
) => boolean | Promise<boolean>;

export interface ParsedTeeQuote {
  kind: ActiveTeeKind;
  raw: Uint8Array;
  reportData: Uint8Array;
  measurement: Uint8Array;
}

export interface TeeAttestation {
  kind: TeeKind;
  measurement_hex: string;
  quote_b64: string;
  report_data_hex: string;
}

export interface NodeAttestationResponse {
  network_realm?: string | undefined;
  release_version: string;
  binary_sha256: string;
  landlock_active: boolean;
  seccomp_active: boolean;
  ram_only: boolean;
  nonce: string;
  pubkey_ed25519: string;
  pubkey_mldsa65: string;
  signature_hybrid: string;
  tee?: TeeAttestation | undefined;
}

export interface VerifyNodeOptions {
  approvedBinaryHashes?: Iterable<string> | undefined;
  allowUnpinnedBinaryHash?: boolean | undefined;
  expectedRealm?: string | undefined;
  nonceHex?: string | undefined;
  requireTee?: boolean | undefined;
  approvedTeeMeasurements?: Iterable<string> | undefined;
  teeSignatureVerifier?: TeeSignatureVerifier | undefined;
  allowUnverifiedCrypto?: boolean | undefined;
  requireNoStoreCacheControl?: boolean | undefined;
  fetchImpl?: typeof fetch | undefined;
  timeoutMs?: number | undefined;
}

export interface NodeIntegrityVerdict {
  ok: boolean;
  baseUrl: string;
  nonce: string;
  networkRealm?: string | undefined;
  releaseVersion?: string | undefined;
  binarySha256?: string | undefined;
  trackingHeadersDetected: string[];
  reasons: string[];
  attestation?: NodeAttestationResponse | undefined;
}

export interface QuorumObservation<T> {
  operatorId: string;
  value: T;
}

export interface QuorumConsensusOptions<T> {
  minQuorum?: number | undefined;
  serialize?: ((value: T) => string) | undefined;
}

export interface QuorumConsensusResult<T> {
  ok: boolean;
  consensus?: T | undefined;
  agreeingOperators: string[];
  dissentingOperators: string[];
  uniqueOperators: number;
  reason?: string | undefined;
}

export interface QuoteTamperCheckInput {
  recipient: string;
  affiliateFeeBps: number;
  protocolFeeBps?: number | undefined;
  amountOut?: string | bigint | undefined;
  minAmountOut?: string | bigint | undefined;
  expiresAtUnix?: number | undefined;
  nowUnix?: number | undefined;
  calldataRecipient?: string | undefined;
}

export interface QuoteTamperVerdict {
  ok: boolean;
  reasons: string[];
}

const ED25519_PK_HEX_LEN = 64;
const MLDSA65_PK_HEX_LEN = 3904;
const HYBRID_SIG_HEX_LEN = 6746;
const SHA256_HEX_LEN = 64;
const TEE_MEASUREMENT_HEX_LEN = 96;
const SEV_SNP_REPORT_MIN_LEN = 1184;
const TDX_QUOTE_MIN_LEN = 1020;
const TDX_TEE_TYPE = 0x0000_0081;
const MIN_NONCE_BYTES = 16;
const MAX_NONCE_BYTES = 64;

function normalizeHex(raw: string): string {
  const trimmed = raw.trim().toLowerCase();
  return trimmed.startsWith("0x") ? trimmed.slice(2) : trimmed;
}

function isExactHex(raw: string, expectedLen: number): boolean {
  const clean = normalizeHex(raw);
  return clean.length === expectedLen && /^[0-9a-f]+$/.test(clean);
}

export function hexToBytes(raw: string): Uint8Array | null {
  const clean = normalizeHex(raw);
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-f]+$/.test(clean)) return null;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function constantTimeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

/** Matches Rust `crates/p2p-discovery/src/realm.rs::realm_domain_tag`. */
export function realmDomainTag(scope: string, networkRealm: string): Uint8Array {
  const enc = new TextEncoder();
  return concatBytes([
    REALM_DOMAIN_PREFIX,
    enc.encode(scope),
    new Uint8Array([0]),
    enc.encode(networkRealm.trim()),
    new Uint8Array([0]),
  ]);
}

function encodeLenPrefixed(bytes: Uint8Array): Uint8Array {
  const len = Math.min(bytes.length, 0xffffffff) >>> 0;
  const out = new Uint8Array(4 + bytes.length);
  new DataView(out.buffer).setUint32(0, len, false);
  out.set(bytes, 4);
  return out;
}

function teeKindByte(kind: TeeKind | string): number {
  switch (kind) {
    case "none":
      return 0;
    case "amd_sev_snp":
      return 1;
    case "intel_tdx":
      return 2;
    default:
      throw new Error(`Unsupported TEE kind: ${String(kind)}`);
  }
}

/** Matches Rust `crates/relay-node/src/attestation_digest.rs::attestation_signing_digest_for_realm`. */
export function attestationSigningDigestForRealm(
  networkRealm: string,
  nonceBytes: Uint8Array,
  releaseVersion: string,
  binarySha256Bytes: Uint8Array,
  landlockActive: boolean,
  seccompActive: boolean,
  ramOnly: boolean,
  tee?: TeeAttestation | null,
): Uint8Array {
  if (binarySha256Bytes.length !== 32) {
    throw new Error("binarySha256Bytes must be 32 bytes");
  }
  const enc = new TextEncoder();
  const parts: Uint8Array[] = [
    NODE_ATTEST_DOMAIN,
    encodeLenPrefixed(realmDomainTag("node_attest", networkRealm)),
    encodeLenPrefixed(nonceBytes),
    encodeLenPrefixed(enc.encode(releaseVersion)),
    binarySha256Bytes,
    new Uint8Array([landlockActive ? 1 : 0, seccompActive ? 1 : 0, ramOnly ? 1 : 0]),
  ];
  if (tee !== undefined && tee !== null) {
    parts.push(
      new Uint8Array([1, teeKindByte(tee.kind)]),
      encodeLenPrefixed(enc.encode(tee.measurement_hex)),
      encodeLenPrefixed(enc.encode(tee.quote_b64)),
      encodeLenPrefixed(enc.encode(tee.report_data_hex)),
    );
  } else {
    parts.push(new Uint8Array([0]));
  }
  return blake3Hash(concatBytes(parts));
}

/** Matches Rust `crates/p2p-discovery/src/integrity.rs::expected_tee_report_data`. */
export function expectedTeeReportData(
  ed25519PkBytes: Uint8Array,
  mldsa65PkBytes: Uint8Array,
  binarySha256Bytes: Uint8Array,
): Uint8Array {
  return blake3Hash(concatBytes([TEE_BIND_DOMAIN, ed25519PkBytes, mldsa65PkBytes, binarySha256Bytes]));
}

function decodeStandardBase64Strict(b64: string): Uint8Array | null {
  const clean = b64.trim();
  if (!clean || clean.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(clean)) {
    return null;
  }
  try {
    const bin = atob(clean);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

function hasNonZeroByte(bytes: Uint8Array): boolean {
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] !== 0) return true;
  }
  return false;
}

/**
 * Decode `quote_b64` and validate hardware quote structure, debug policy bits, and non-zero signature bytes
 * for AMD SEV-SNP (`amd_sev_snp`) and Intel TDX DCAP Quote v4 (`intel_tdx`).
 */
export function parseAndValidateTeeQuote(
  kind: string,
  quoteB64: string,
): { ok: true; quote: ParsedTeeQuote } | { ok: false; reason: string } {
  if (kind !== "amd_sev_snp" && kind !== "intel_tdx") {
    return { ok: false, reason: "TEE kind 'none' or unknown is not allowed when tee is present" };
  }
  const raw = decodeStandardBase64Strict(quoteB64);
  if (!raw) {
    return { ok: false, reason: "invalid TEE quote_b64 base64 encoding" };
  }
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);

  if (kind === "amd_sev_snp") {
    if (raw.length < SEV_SNP_REPORT_MIN_LEN) {
      return { ok: false, reason: `invalid AMD SEV-SNP report length (${raw.length} < ${SEV_SNP_REPORT_MIN_LEN})` };
    }
    const version = view.getUint32(0, true);
    if (version !== 2) {
      return { ok: false, reason: `unsupported AMD SEV-SNP report version (${version}, expected 2)` };
    }
    const policy = view.getBigUint64(0x08, true);
    if ((policy & (1n << 19n)) !== 0n) {
      return { ok: false, reason: "AMD SEV-SNP debug policy bit must be 0" };
    }
    const sigR = raw.subarray(0x2a0, 0x2e8);
    const sigS = raw.subarray(0x2e8, 0x330);
    if (!hasNonZeroByte(sigR) || !hasNonZeroByte(sigS)) {
      return { ok: false, reason: "AMD SEV-SNP report signature bytes missing" };
    }
    return {
      ok: true,
      quote: {
        kind,
        raw,
        reportData: raw.slice(0x50, 0x70),
        measurement: raw.slice(0x90, 0xc0),
      },
    };
  }

  // intel_tdx (DCAP Quote v4)
  if (raw.length < TDX_QUOTE_MIN_LEN) {
    return { ok: false, reason: `invalid Intel TDX quote length (${raw.length} < ${TDX_QUOTE_MIN_LEN})` };
  }
  const version = view.getUint16(0, true);
  const teeType = view.getUint32(4, true);
  if (version !== 4 || teeType !== TDX_TEE_TYPE) {
    return { ok: false, reason: "invalid Intel TDX quote header (expected version=4, tee_type=0x81)" };
  }
  const tdAttributes = view.getBigUint64(168, true);
  if ((tdAttributes & 1n) !== 0n) {
    return { ok: false, reason: "Intel TDX debug attribute bit must be 0" };
  }
  const sigLen = view.getUint32(632, true);
  if (sigLen < 64 || raw.length < 636 + sigLen) {
    return { ok: false, reason: "truncated Intel TDX quote signature" };
  }
  const sigBytes = raw.subarray(636, 636 + sigLen);
  if (!hasNonZeroByte(sigBytes)) {
    return { ok: false, reason: "Intel TDX quote signature bytes missing" };
  }
  return {
    ok: true,
    quote: {
      kind,
      raw,
      measurement: raw.slice(184, 232),
      reportData: raw.slice(568, 600),
    },
  };
}

/** Validate API/node base URL scheme: allow `https://`, `http://*.onion`, or explicit loopback `http://`. */
export function validateBaseUrl(baseUrl: string, allowLoopback = true): string {
  const trimmed = baseUrl.trim().replace(/\/+$/, "");
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid baseUrl: ${baseUrl}`);
  }
  const host = parsed.hostname.toLowerCase();
  if (!host) throw new Error(`Invalid baseUrl (missing host): ${baseUrl}`);
  if (parsed.protocol === "https:") return trimmed;
  if (parsed.protocol === "http:") {
    if (host.endsWith(".onion")) return trimmed;
    const isLoopback = host === "127.0.0.1" || host === "localhost" || host === "::1" || host === "[::1]";
    if (allowLoopback && isLoopback) return trimmed;
  }
  throw new Error(`Unsupported baseUrl scheme/host (expected https:// or http://*.onion): ${baseUrl}`);
}

/** Validate Tor SOCKS5h proxy URL: requires `socks5h://` to prevent local DNS leaks. */
export function validateTorSocks5Proxy(proxyUrl: string): string {
  const trimmed = proxyUrl.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid torSocks5Proxy URL: ${proxyUrl}`);
  }
  if (parsed.protocol !== "socks5h:") {
    throw new Error("torSocks5Proxy must use socks5h:// scheme to prevent DNS leaks");
  }
  if (!parsed.hostname) {
    throw new Error("torSocks5Proxy must include a proxy host");
  }
  return trimmed;
}

/** Read an HTTP response body as UTF-8 text while enforcing a strict byte-size ceiling. */
export async function readResponseTextBounded(res: Response, maxBytes = MAX_RESPONSE_BYTES): Promise<string> {
  const contentLen = res.headers.get("content-length");
  if (contentLen !== null) {
    const parsed = Number(contentLen);
    if (Number.isFinite(parsed) && parsed > maxBytes) {
      throw new Error(`HTTP response exceeds maximum allowed size (${maxBytes} bytes)`);
    }
  }
  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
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
            throw new Error(`HTTP response exceeds maximum allowed size (${maxBytes} bytes)`);
          }
          chunks.push(value);
        }
      }
    } finally {
      reader.releaseLock();
    }
    return new TextDecoder().decode(concatBytes(chunks));
  }
  const ab = await res.arrayBuffer();
  if (ab.byteLength > maxBytes) {
    throw new Error(`HTTP response exceeds maximum allowed size (${maxBytes} bytes)`);
  }
  return new TextDecoder().decode(ab);
}

function randomNonceHex(byteLen = 32): string {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function normalizeAddress(addr: string): string {
  const trimmed = addr.trim();
  return /^0x[0-9a-fA-F]{40}$/.test(trimmed) ? trimmed.toLowerCase() : trimmed;
}

function parsePositiveBigInt(value: string | bigint): bigint | null {
  try {
    if (typeof value === "bigint") return value;
    const trimmed = value.trim();
    if (!/^\d+$/.test(trimmed)) return null;
    return BigInt(trimmed);
  } catch {
    return null;
  }
}

async function verifyEd25519(edPk: Uint8Array, digest: Uint8Array, edSig: Uint8Array): Promise<boolean> {
  try {
    const key = await crypto.subtle.importKey(
      "raw",
      new Uint8Array(edPk),
      { name: "Ed25519" } as EcKeyImportParams,
      false,
      ["verify"],
    );
    return await crypto.subtle.verify(
      { name: "Ed25519" },
      key,
      new Uint8Array(edSig),
      new Uint8Array(digest),
    );
  } catch {
    return false;
  }
}

/**
 * Challenge a community node at `GET /v1/node/attestation?nonce=<random>` before trusting it.
 * Verifies network_realm, nonce echo, approved reproducible-build SHA-256 hash, active
 * Landlock/seccomp/RAM-only flags, real Ed25519 + ML-DSA-65 cryptographic signatures over the
 * realm-bound BLAKE3 digest, TEE report_data binding, and absence of tracking headers.
 */
export async function verifyNodeBeforeUse(
  baseUrl: string,
  options: VerifyNodeOptions,
): Promise<NodeIntegrityVerdict> {
  const nonce = normalizeHex(options.nonceHex ?? randomNonceHex(32));
  const expectedRealm = (options.expectedRealm ?? KAWAUSO_NETWORK_REALM).trim();
  const reasons: string[] = [];
  const trackingHeadersDetected: string[] = [];

  let cleanBase: string;
  try {
    cleanBase = validateBaseUrl(baseUrl, true);
  } catch (err) {
    return {
      ok: false,
      baseUrl: baseUrl.replace(/\/+$/, ""),
      nonce,
      trackingHeadersDetected,
      reasons: [err instanceof Error ? err.message : String(err)],
    };
  }

  const nonceBytes = hexToBytes(nonce);
  if (!nonceBytes || nonceBytes.length < MIN_NONCE_BYTES || nonceBytes.length > MAX_NONCE_BYTES) {
    return {
      ok: false,
      baseUrl: cleanBase,
      nonce,
      trackingHeadersDetected,
      reasons: ["nonce must be 16..=64 bytes of hex"],
    };
  }

  const hasAllowlist = options.approvedBinaryHashes !== undefined;
  const approvedSet = new Set(
    hasAllowlist ? Array.from(options.approvedBinaryHashes ?? [], (h) => normalizeHex(h)).filter(Boolean) : [],
  );
  if (approvedSet.size === 0 && (!options.allowUnpinnedBinaryHash || hasAllowlist)) {
    return {
      ok: false,
      baseUrl: cleanBase,
      nonce,
      trackingHeadersDetected,
      reasons: ["approvedBinaryHashes allowlist is empty"],
    };
  }

  const doFetch = options.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs ?? 8000);
  let res: Response;
  try {
    res = await doFetch(`${cleanBase}/v1/node/attestation?nonce=${encodeURIComponent(nonce)}`, {
      method: "GET",
      cache: "no-store",
      redirect: "error",
      headers: { accept: "application/json" },
      signal: controller.signal,
    });
  } catch (err) {
    clearTimeout(timer);
    return {
      ok: false,
      baseUrl: cleanBase,
      nonce,
      trackingHeadersDetected,
      reasons: [`attestation request failed: ${err instanceof Error ? err.message : String(err)}`],
    };
  }
  clearTimeout(timer);

  for (const forbidden of ["set-cookie", "etag"]) {
    if (res.headers.get(forbidden) !== null) {
      trackingHeadersDetected.push(forbidden);
      reasons.push(`forbidden tracking header present: ${forbidden}`);
    }
  }
  if (options.requireNoStoreCacheControl !== false) {
    const cc = (res.headers.get("cache-control") ?? "").toLowerCase();
    if (!cc.includes("no-store")) {
      reasons.push("missing Cache-Control: no-store header");
    }
  }
  if (res.status >= 300 && res.status < 400) {
    reasons.push(`HTTP redirects are disabled (attestation endpoint returned HTTP ${res.status})`);
    return { ok: false, baseUrl: cleanBase, nonce, trackingHeadersDetected, reasons };
  }
  if (!res.ok) {
    reasons.push(`attestation endpoint returned HTTP ${res.status}`);
    return { ok: false, baseUrl: cleanBase, nonce, trackingHeadersDetected, reasons };
  }

  let att: NodeAttestationResponse;
  try {
    const rawBody = await readResponseTextBounded(res, MAX_RESPONSE_BYTES);
    att = JSON.parse(rawBody) as NodeAttestationResponse;
  } catch (err) {
    reasons.push(
      err instanceof Error && err.message.includes("maximum allowed size")
        ? err.message
        : "invalid JSON attestation body",
    );
    return { ok: false, baseUrl: cleanBase, nonce, trackingHeadersDetected, reasons };
  }

  const claimedRealm = typeof att.network_realm === "string" ? att.network_realm.trim() : "";
  if (!claimedRealm || !expectedRealm || claimedRealm !== expectedRealm) {
    reasons.push(`network_realm mismatch (expected ${expectedRealm}, got ${claimedRealm || "<missing>"})`);
  }
  if (!att.nonce || normalizeHex(att.nonce) !== nonce) {
    reasons.push("attestation nonce echo mismatch");
  }
  const binarySha256 = typeof att.binary_sha256 === "string" ? normalizeHex(att.binary_sha256) : "";
  const binBytes = isExactHex(binarySha256, SHA256_HEX_LEN) ? hexToBytes(binarySha256) : null;
  if (!binBytes) {
    reasons.push("invalid binary_sha256 hex");
  } else if (approvedSet.size > 0 && !approvedSet.has(binarySha256)) {
    reasons.push("binary_sha256 is not in the approved release allowlist");
  }
  if (att.landlock_active !== true) reasons.push("landlock_active must be true");
  if (att.seccomp_active !== true) reasons.push("seccomp_active must be true");
  if (att.ram_only !== true) reasons.push("ram_only must be true");

  const edPkBytes =
    typeof att.pubkey_ed25519 === "string" && isExactHex(att.pubkey_ed25519, ED25519_PK_HEX_LEN)
      ? hexToBytes(att.pubkey_ed25519)
      : null;
  if (!edPkBytes) reasons.push("invalid pubkey_ed25519 hex");

  const mlPkBytes =
    typeof att.pubkey_mldsa65 === "string" && isExactHex(att.pubkey_mldsa65, MLDSA65_PK_HEX_LEN)
      ? hexToBytes(att.pubkey_mldsa65)
      : null;
  if (!mlPkBytes) reasons.push("invalid pubkey_mldsa65 hex");

  const sigBytes =
    typeof att.signature_hybrid === "string" && isExactHex(att.signature_hybrid, HYBRID_SIG_HEX_LEN)
      ? hexToBytes(att.signature_hybrid)
      : null;
  if (!sigBytes) reasons.push("invalid signature_hybrid hex");

  const releaseVersion = typeof att.release_version === "string" ? att.release_version : null;
  if (releaseVersion === null) {
    reasons.push("invalid release_version");
  }

  let teeForDigest: TeeAttestation | null = null;
  let teeValidForDigest = true;
  if (att.tee !== undefined && att.tee !== null) {
    const rawTee = att.tee as unknown;
    if (
      typeof rawTee !== "object" ||
      typeof (rawTee as TeeAttestation).kind !== "string" ||
      typeof (rawTee as TeeAttestation).measurement_hex !== "string" ||
      typeof (rawTee as TeeAttestation).quote_b64 !== "string" ||
      typeof (rawTee as TeeAttestation).report_data_hex !== "string"
    ) {
      teeValidForDigest = false;
      reasons.push("invalid tee attestation object");
    } else {
      teeForDigest = rawTee as TeeAttestation;
    }
  }

  if (
    claimedRealm &&
    releaseVersion !== null &&
    binBytes &&
    edPkBytes &&
    mlPkBytes &&
    sigBytes &&
    teeValidForDigest
  ) {
    let digest: Uint8Array | null = null;
    try {
      digest = attestationSigningDigestForRealm(
        claimedRealm,
        nonceBytes,
        releaseVersion,
        binBytes,
        att.landlock_active === true,
        att.seccomp_active === true,
        att.ram_only === true,
        teeForDigest,
      );
    } catch (err) {
      reasons.push(err instanceof Error ? err.message : String(err));
    }
    if (digest) {
      const edOk = await verifyEd25519(edPkBytes, digest, sigBytes.subarray(0, 64));
      if (!edOk) {
        reasons.push("invalid Ed25519 attestation signature");
      }
      let mlOk = false;
      try {
        mlOk = ml_dsa65.verify(sigBytes.subarray(64), digest, mlPkBytes);
      } catch {
        mlOk = false;
      }
      if (!mlOk) {
        reasons.push("invalid ML-DSA-65 attestation signature");
      }
    }
  }

  if (att.tee === undefined || att.tee === null) {
    if (options.requireTee) {
      reasons.push("hardware TEE attestation required");
    }
  } else if (teeForDigest !== null) {
    const parsedQuote = parseAndValidateTeeQuote(teeForDigest.kind, teeForDigest.quote_b64);
    if (!parsedQuote.ok) {
      reasons.push(parsedQuote.reason);
    } else {
      const { quote } = parsedQuote;
      const reportDataBytes = isExactHex(teeForDigest.report_data_hex, SHA256_HEX_LEN)
        ? hexToBytes(teeForDigest.report_data_hex)
        : null;
      if (!reportDataBytes) {
        reasons.push("invalid TEE report_data_hex");
      } else {
        if (!constantTimeEqualBytes(reportDataBytes, quote.reportData)) {
          reasons.push("TEE quote embedded report_data does not match report_data_hex");
        }
        if (edPkBytes && mlPkBytes && binBytes) {
          const expectedReport = expectedTeeReportData(edPkBytes, mlPkBytes, binBytes);
          if (
            !constantTimeEqualBytes(reportDataBytes, expectedReport) ||
            !constantTimeEqualBytes(quote.reportData, expectedReport)
          ) {
            reasons.push("TEE report_data_hex binding mismatch");
          }
        }
      }

      const measurementBytes = isExactHex(teeForDigest.measurement_hex, TEE_MEASUREMENT_HEX_LEN)
        ? hexToBytes(teeForDigest.measurement_hex)
        : null;
      if (!measurementBytes) {
        reasons.push("invalid TEE measurement_hex (expected 48 bytes)");
      } else if (!constantTimeEqualBytes(measurementBytes, quote.measurement)) {
        reasons.push("TEE quote embedded measurement does not match measurement_hex");
      }

      if (options.approvedTeeMeasurements !== undefined) {
        const teeSet = new Set(Array.from(options.approvedTeeMeasurements, (m) => normalizeHex(m)).filter(Boolean));
        if (!teeSet.has(normalizeHex(teeForDigest.measurement_hex))) {
          reasons.push("TEE measurement_hex is not allowlisted");
        }
      }

      if (options.teeSignatureVerifier) {
        let teeSigOk = false;
        try {
          teeSigOk = await options.teeSignatureVerifier(
            quote.kind,
            quote.raw,
            quote.measurement,
            quote.reportData,
          );
        } catch {
          teeSigOk = false;
        }
        if (!teeSigOk) {
          reasons.push("invalid TEE hardware quote signature");
        }
      } else if (options.requireTee && !options.allowUnverifiedCrypto) {
        reasons.push("TEE hardware signature verifier required when requireTee=true");
      }
    }
  }

  return {
    ok: reasons.length === 0,
    baseUrl: cleanBase,
    nonce,
    networkRealm: claimedRealm || undefined,
    releaseVersion: att.release_version,
    binarySha256,
    trackingHeadersDetected,
    reasons,
    attestation: att,
  };
}

/**
 * Require >= 2 disjoint operators to reach strict majority consensus on ASP roots, chunk hashes,
 * or quotes, and return any dissenting or equivocating operator IDs for local quarantine.
 */
export function verifyQuorumConsensus<T>(
  results: readonly QuorumObservation<T>[],
  options: QuorumConsensusOptions<T> = {},
): QuorumConsensusResult<T> {
  const minQuorum = Math.max(2, options.minQuorum ?? 2);
  const serialize = options.serialize ?? ((v: T) => JSON.stringify(v));
  const byOperator = new Map<string, { key: string; value: T } | null>();

  for (const item of results) {
    if (typeof item.operatorId !== "string") {
      return {
        ok: false,
        agreeingOperators: [],
        dissentingOperators: Array.from(byOperator.keys()).sort(),
        uniqueOperators: byOperator.size,
        reason: "invalid empty or untrimmed operatorId",
      };
    }
    const op = item.operatorId.trim();
    if (!op || op !== item.operatorId) {
      return {
        ok: false,
        agreeingOperators: [],
        dissentingOperators: Array.from(byOperator.keys()).sort(),
        uniqueOperators: byOperator.size,
        reason: "invalid empty or untrimmed operatorId",
      };
    }
    const key = serialize(item.value);
    if (!byOperator.has(op)) {
      byOperator.set(op, { key, value: item.value });
    } else {
      const existing = byOperator.get(op);
      if (existing !== null && existing !== undefined && existing.key !== key) {
        byOperator.set(op, null); // equivocation -> quarantine
      }
    }
  }

  const uniqueOperators = byOperator.size;
  if (uniqueOperators < minQuorum) {
    return {
      ok: false,
      agreeingOperators: [],
      dissentingOperators: Array.from(byOperator.keys()).sort(),
      uniqueOperators,
      reason: `insufficient disjoint operators: need ${minQuorum}, got ${uniqueOperators}`,
    };
  }

  const counts = new Map<string, { count: number; value: T }>();
  for (const entry of byOperator.values()) {
    if (!entry) continue;
    const prev = counts.get(entry.key);
    if (prev) {
      prev.count += 1;
    } else {
      counts.set(entry.key, { count: 1, value: entry.value });
    }
  }

  let bestKey: string | undefined;
  let bestCount = 0;
  let bestValue: T | undefined;
  for (const [k, info] of counts.entries()) {
    if (info.count > bestCount) {
      bestKey = k;
      bestCount = info.count;
      bestValue = info.value;
    }
  }

  if (bestKey === undefined || bestCount < minQuorum || bestCount * 2 <= uniqueOperators) {
    return {
      ok: false,
      agreeingOperators: [],
      dissentingOperators: Array.from(byOperator.keys()).sort(),
      uniqueOperators,
      reason: "no strict majority consensus across disjoint operators",
    };
  }

  const agreeingOperators: string[] = [];
  const dissentingOperators: string[] = [];
  for (const [op, entry] of byOperator.entries()) {
    if (entry && entry.key === bestKey) {
      agreeingOperators.push(op);
    } else {
      dissentingOperators.push(op);
    }
  }
  agreeingOperators.sort();
  dissentingOperators.sort();

  return {
    ok: true,
    consensus: bestValue,
    agreeingOperators,
    dissentingOperators,
    uniqueOperators,
  };
}

/**
 * Client-side payout-address and fee-cap tamper check executed locally before signing any swap.
 */
export function verifyQuoteTamperFree(
  quote: QuoteTamperCheckInput,
  expectedRecipient: string,
  maxFeeBps: number,
): QuoteTamperVerdict {
  const reasons: string[] = [];
  const want = normalizeAddress(expectedRecipient);
  const got = normalizeAddress(quote.recipient);
  if (!want) {
    reasons.push("expectedRecipient is empty");
  } else if (got !== want) {
    reasons.push("quote recipient does not match expectedRecipient");
  }
  if (quote.calldataRecipient !== undefined && normalizeAddress(quote.calldataRecipient) !== want) {
    reasons.push("calldata recipient does not match expectedRecipient");
  }
  if (!Number.isFinite(maxFeeBps) || maxFeeBps < 0) {
    reasons.push("maxFeeBps must be a non-negative finite number");
  } else if (!Number.isFinite(quote.affiliateFeeBps) || quote.affiliateFeeBps < 0) {
    reasons.push("affiliateFeeBps must be a non-negative finite number");
  } else if (quote.affiliateFeeBps > maxFeeBps) {
    reasons.push(`affiliateFeeBps (${quote.affiliateFeeBps}) exceeds maxFeeBps (${maxFeeBps})`);
  }
  if (quote.protocolFeeBps !== undefined) {
    if (!Number.isFinite(quote.protocolFeeBps) || quote.protocolFeeBps < 0) {
      reasons.push("protocolFeeBps must be a non-negative finite number");
    } else if (quote.affiliateFeeBps + quote.protocolFeeBps > maxFeeBps) {
      reasons.push(
        `total fee (${quote.affiliateFeeBps + quote.protocolFeeBps} bps) exceeds maxFeeBps (${maxFeeBps})`,
      );
    }
  }
  if (quote.minAmountOut !== undefined) {
    const minOut = parsePositiveBigInt(quote.minAmountOut);
    if (minOut === null || minOut <= 0n) {
      reasons.push("minAmountOut must be a positive integer");
    } else if (quote.amountOut !== undefined) {
      const out = parsePositiveBigInt(quote.amountOut);
      if (out === null || minOut > out) {
        reasons.push("minAmountOut exceeds amountOut");
      }
    }
  }
  if (quote.expiresAtUnix !== undefined) {
    const now = quote.nowUnix ?? Math.floor(Date.now() / 1000);
    if (quote.expiresAtUnix <= now) {
      reasons.push("quote has already expired");
    }
  }
  return { ok: reasons.length === 0, reasons };
}
