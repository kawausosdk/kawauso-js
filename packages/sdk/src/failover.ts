export interface QuoteNodePeer {
  id: string;
  /** Cryptographic operator identifier used to guarantee per-payment role isolation. */
  operatorId?: string | undefined;
  url: string;
  uptimeBps?: number | undefined;
  successRate?: number | undefined;
  emaLatencyMs?: number | undefined;
  /** Reported node load percentage (0..100) from X-Kawauso-Load response headers. */
  loadPct?: number | undefined;
  /** Temporary backoff deadline (epoch ms) after 503 / 429 load shedding. */
  cooldownUntilMs?: number | undefined;
  /** Fresh one-time ERC-5564 stealth address or XMR subaddress for winner payouts. */
  payoutAddress?: string | undefined;
}

export interface WeightedSpreadEndpoint {
  id: string;
  url: string;
  operatorId?: string | undefined;
}

export interface WeightedSpreadOptions {
  /** When true (default), pick the starting peer via CSPRNG weighted by computeNodeWeights. */
  spread?: boolean | undefined;
  /** Optional current epoch ms for cooldown checks. */
  nowMs?: number | undefined;
  /** Optional peer telemetry for primaryBaseUrl when not already listed in peers. */
  primaryPeer?: QuoteNodePeer | undefined;
}

export interface HedgedWinnerInfo {
  peerId: string;
  url: string;
  latencyMs: number;
  hedgedRacerCount: number;
}

export interface HedgedRaceOptions<T> {
  /** Milliseconds to wait on primary peer before speculatively racing backup peer(s). */
  hedgeDelayMs?: number | undefined;
  /** Maximum concurrent speculative racers (including primary). Default: 3. */
  maxRacers?: number | undefined;
  /** Optional response validator; invalid responses are rejected without paying the peer. */
  validate?: ((result: T) => boolean) | undefined;
  /** Invoked strictly ONCE for the winning peer (e.g., to issue work voucher / HOPR ticket credit). */
  onWinner?: ((winner: HedgedWinnerInfo) => void) | undefined;
  /** Invoked for peers that fail, time out, or lose the race. */
  onPeerResult?: ((peerId: string, ok: boolean, latencyMs: number) => void) | undefined;
}

export interface HedgedRaceOutcome<T> {
  value: T;
  winner: HedgedWinnerInfo;
}

export interface DeepPoolTranche<P = unknown> {
  trancheId: string;
  nullifierHash: string;
  amountUnits: bigint;
  proof: P;
}

export interface TrancheFailoverResult {
  trancheId: string;
  settled: boolean;
  alreadySpentOnChain: boolean;
  winningPeerId?: string | undefined;
  winningOperatorId?: string | undefined;
  reprovedCount: number;
  txHash?: string | undefined;
}

const MAX_NODE_WEIGHT = 0.20;
const MIN_UPTIME_BPS = 9500;
const MIN_EMA_LATENCY_MS = 1;
const MIN_WEIGHT_LATENCY_MS = 50;
const MAX_EMA_LATENCY_MS = 60_000;
const MIN_COOLDOWN_MS = 1_000;
const MAX_COOLDOWN_MS = 30_000;
const LOAD_COOLDOWN_THRESHOLD = 95;
const LOAD_HEADROOM_MIN = 0.45;
const LOAD_HEADROOM_SPAN = 0.55;
const CSPRNG_OPEN_DENOM = 4294967297; // 2^32 + 1 -> strictly in (0, 1), zero modulo bias

const _csprngBuf = new Uint32Array(1);

export function stripTrailingSlashes(url: string): string {
  let end = url.length;
  while (end > 0 && url.charCodeAt(end - 1) === 47) {
    end -= 1;
  }
  return end === url.length ? url : url.slice(0, end);
}

function csprngOpenUnitFloat(): number {
  crypto.getRandomValues(_csprngBuf);
  return ((_csprngBuf[0] ?? 0) + 1) / CSPRNG_OPEN_DENOM;
}

export function parseLoadHeader(raw: string | null | undefined): number | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  const parsed = Number.parseFloat(trimmed);
  if (!Number.isFinite(parsed)) return undefined;
  return Math.min(100, Math.max(0, parsed));
}

export function parseRetryAfterSecs(
  raw: string | null | undefined,
  nowMs = Date.now(),
): number | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
    const secs = Number.parseFloat(trimmed);
    return Number.isFinite(secs) && secs > 0 ? secs : undefined;
  }
  const parsedDateMs = Date.parse(trimmed);
  if (!Number.isFinite(parsedDateMs)) return undefined;
  const diffSecs = (parsedDateMs - nowMs) / 1000;
  return diffSecs > 0 ? diffSecs : undefined;
}

export function updatePeerLoad(
  peer: QuoteNodePeer,
  loadPct: number,
  retryAfterSecs?: number,
  nowMs = Date.now(),
): void {
  const now = Number.isFinite(nowMs) ? nowMs : Date.now();
  const hasValidLoad = Number.isFinite(loadPct);
  const clampedNext = hasValidLoad ? Math.min(100, Math.max(0, loadPct)) : undefined;
  if (clampedNext !== undefined) {
    const prev =
      peer.loadPct !== undefined && Number.isFinite(peer.loadPct)
        ? Math.min(100, Math.max(0, peer.loadPct))
        : 0;
    peer.loadPct = 0.6 * prev + 0.4 * clampedNext;
  }
  const hasRetryAfter =
    retryAfterSecs !== undefined && Number.isFinite(retryAfterSecs) && retryAfterSecs > 0;
  if (hasRetryAfter || (clampedNext !== undefined && clampedNext >= LOAD_COOLDOWN_THRESHOLD)) {
    const effectiveSecs = hasRetryAfter ? retryAfterSecs : 1;
    const backoffMs = Math.min(MAX_COOLDOWN_MS, Math.max(MIN_COOLDOWN_MS, effectiveSecs * 1000));
    peer.cooldownUntilMs = now + backoffMs;
  }
}

export function updatePeerEma(peer: QuoteNodePeer, ok: boolean, latencyMs: number): void {
  const prevSr =
    peer.successRate !== undefined && Number.isFinite(peer.successRate) ? peer.successRate : 0.98;
  const prevLat =
    peer.emaLatencyMs !== undefined && Number.isFinite(peer.emaLatencyMs)
      ? Math.min(MAX_EMA_LATENCY_MS, Math.max(MIN_EMA_LATENCY_MS, peer.emaLatencyMs))
      : 120;
  peer.successRate = 0.8 * prevSr + 0.2 * (ok ? 1 : 0);
  if (!Number.isFinite(latencyMs)) {
    peer.emaLatencyMs = prevLat;
    return;
  }
  const clamped = Math.min(MAX_EMA_LATENCY_MS, Math.max(MIN_EMA_LATENCY_MS, latencyMs));
  const nextLat = 0.7 * prevLat + 0.3 * clamped;
  // Never reward failed requests by lowering emaLatencyMs (e.g. fast 5ms 503 error).
  peer.emaLatencyMs = ok ? nextLat : Math.max(prevLat, nextLat);
}

export function computeNodeWeights(peers: QuoteNodePeer[], nowMs = Date.now()): number[] {
  const n = peers.length;
  if (n === 0) return [];
  const now = Number.isFinite(nowMs) ? nowMs : Date.now();
  const opKeys = new Array<string>(n);
  const baseRaw = new Float64Array(n);
  const activeRaw = new Float64Array(n);
  let hasActive = false;

  for (let i = 0; i < n; i++) {
    const p = peers[i]!;
    const rawOp = p.operatorId !== undefined ? p.operatorId.trim() : "";
    if (rawOp) {
      opKeys[i] = rawOp;
    } else {
      const rawId = p.id.trim();
      opKeys[i] = rawId || `__peer_${i}`;
    }

    const uptime = p.uptimeBps !== undefined && Number.isFinite(p.uptimeBps) ? p.uptimeBps : 9900;
    let score = 0;
    if (uptime >= MIN_UPTIME_BPS) {
      const srRaw = p.successRate !== undefined && Number.isFinite(p.successRate) ? p.successRate : 0.98;
      const sr = Math.min(1, Math.max(0.01, srRaw));
      const latRaw = p.emaLatencyMs !== undefined && Number.isFinite(p.emaLatencyMs) ? p.emaLatencyMs : 120;
      const lat = Math.min(MAX_EMA_LATENCY_MS, Math.max(MIN_WEIGHT_LATENCY_MS, latRaw));
      const loadRaw = p.loadPct !== undefined && Number.isFinite(p.loadPct) ? p.loadPct : 0;
      const clampedLoad = Math.min(100, Math.max(0, loadRaw));
      const loadHeadroom = Math.max(LOAD_HEADROOM_MIN, Math.min(1, 1 - (clampedLoad / 100) * LOAD_HEADROOM_SPAN));
      score = ((sr * sr * sr) / lat) * loadHeadroom;
    }
    baseRaw[i] = score;
    const inCooldown =
      p.cooldownUntilMs !== undefined &&
      Number.isFinite(p.cooldownUntilMs) &&
      p.cooldownUntilMs > now;
    if (!inCooldown && score > 0) {
      activeRaw[i] = score;
      hasActive = true;
    }
  }

  const raw = hasActive ? activeRaw : baseRaw;
  const opRaw = new Map<string, number>();
  let total = 0;
  for (let i = 0; i < n; i++) {
    const score = raw[i]!;
    if (score <= 0) continue;
    const key = opKeys[i]!;
    opRaw.set(key, (opRaw.get(key) ?? 0) + score);
    total += score;
  }
  if (total <= 0) return new Array<number>(n).fill(0);

  const opWeights = new Map<string, number>();
  for (const [k, score] of opRaw) {
    if (score > 0) {
      opWeights.set(k, score / total);
    }
  }
  const eligibleOps = opWeights.size;

  if (eligibleOps >= 2) {
    const cap = eligibleOps >= 5 ? MAX_NODE_WEIGHT : Math.min(0.60, 1 / eligibleOps + 0.10);
    for (let iter = 0; iter < eligibleOps; iter++) {
      let excess = 0;
      let uncapped = 0;
      for (const [k, w] of opWeights) {
        if (w > cap) {
          excess += w - cap;
          opWeights.set(k, cap);
        } else if (w < cap) {
          uncapped += w;
        }
      }
      if (excess <= 1e-9 || uncapped <= 0) break;
      for (const [k, w] of opWeights) {
        if (w < cap) {
          opWeights.set(k, w + excess * (w / uncapped));
        }
      }
    }
  }

  const weights = new Array<number>(n);
  for (let i = 0; i < n; i++) {
    const score = raw[i]!;
    if (score <= 0) {
      weights[i] = 0;
      continue;
    }
    const key = opKeys[i]!;
    const groupScore = opRaw.get(key) ?? 0;
    const groupWeight = opWeights.get(key) ?? 0;
    weights[i] = groupScore > 0 ? groupWeight * (score / groupScore) : 0;
  }
  return weights;
}

export function orderEndpointsForFailover(
  primaryBaseUrl: string,
  peers: QuoteNodePeer[],
  nowMs = Date.now(),
): WeightedSpreadEndpoint[] {
  const cleanPrimary = stripTrailingSlashes(primaryBaseUrl);
  const weights = computeNodeWeights(peers, nowMs);
  const ranked: Array<{ id: string; url: string; operatorId: string; key: number }> = [];
  for (let i = 0; i < peers.length; i++) {
    const p = peers[i]!;
    const url = stripTrailingSlashes(p.url);
    if (!url || url === cleanPrimary) continue;
    const w = Math.max(weights[i] ?? 0, 1e-6);
    ranked.push({
      id: p.id,
      operatorId: p.operatorId ?? p.id,
      url,
      key: Math.log(csprngOpenUnitFloat()) / w,
    });
  }
  ranked.sort((a, b) => b.key - a.key);
  const offset = cleanPrimary ? 1 : 0;
  const out = new Array<WeightedSpreadEndpoint>(ranked.length + offset);
  if (cleanPrimary) {
    out[0] = { id: "primary", url: cleanPrimary, operatorId: "primary" };
  }
  for (let i = 0; i < ranked.length; i++) {
    const item = ranked[i]!;
    out[i + offset] = { id: item.id, url: item.url, operatorId: item.operatorId };
  }
  return out;
}

/**
 * Selects an endpoint order that spreads requests horizontally across healthy community swarm nodes.
 * When `spread` is true (default), uses Efraimidis-Spirakis weighted sampling without replacement
 * (`Math.log(u) / weight`) to randomize the full failover order cleanly with zero modulo bias.
 */
export function selectWeightedSpreadOrder(
  primaryBaseUrl: string,
  peers: QuoteNodePeer[],
  options: WeightedSpreadOptions = {},
): WeightedSpreadEndpoint[] {
  const cleanPrimary = stripTrailingSlashes(primaryBaseUrl);
  const spread = options.spread ?? true;
  const nowMs = options.nowMs ?? Date.now();

  const candidates: QuoteNodePeer[] = [];
  const seenUrls = new Set<string>();

  if (cleanPrimary) {
    let existingPrimary: QuoteNodePeer | undefined;
    for (let i = 0; i < peers.length; i++) {
      const p = peers[i]!;
      if (stripTrailingSlashes(p.url) === cleanPrimary) {
        existingPrimary = p;
        break;
      }
    }
    if (existingPrimary) {
      candidates.push(existingPrimary.url === cleanPrimary ? existingPrimary : { ...existingPrimary, url: cleanPrimary });
    } else if (options.primaryPeer) {
      candidates.push(
        options.primaryPeer.url === cleanPrimary ? options.primaryPeer : { ...options.primaryPeer, url: cleanPrimary },
      );
    } else {
      candidates.push({ id: "primary", operatorId: "primary", url: cleanPrimary });
    }
    seenUrls.add(cleanPrimary);
  }

  for (let i = 0; i < peers.length; i++) {
    const peer = peers[i]!;
    const cleanUrl = stripTrailingSlashes(peer.url);
    if (!cleanUrl || seenUrls.has(cleanUrl)) continue;
    seenUrls.add(cleanUrl);
    candidates.push(peer.url === cleanUrl ? peer : { ...peer, url: cleanUrl });
  }

  const count = candidates.length;
  if (count === 0) return [];
  const weights = computeNodeWeights(candidates, nowMs);

  if (!spread) {
    let primaryEndpoint: WeightedSpreadEndpoint | undefined;
    const rest: Array<{ id: string; url: string; operatorId: string; weight: number }> = [];
    for (let i = 0; i < count; i++) {
      const peer = candidates[i]!;
      const operatorId = peer.operatorId ?? peer.id;
      if (cleanPrimary && peer.url === cleanPrimary) {
        primaryEndpoint = { id: peer.id, url: peer.url, operatorId };
      } else {
        rest.push({ id: peer.id, url: peer.url, operatorId, weight: weights[i] ?? 0 });
      }
    }
    rest.sort((a, b) => b.weight - a.weight);
    const offset = primaryEndpoint ? 1 : 0;
    const out = new Array<WeightedSpreadEndpoint>(rest.length + offset);
    if (primaryEndpoint) out[0] = primaryEndpoint;
    for (let i = 0; i < rest.length; i++) {
      const item = rest[i]!;
      out[i + offset] = { id: item.id, url: item.url, operatorId: item.operatorId };
    }
    return out;
  }

  const scored = new Array<{ id: string; url: string; operatorId: string; positive: number; key: number }>(count);
  for (let i = 0; i < count; i++) {
    const peer = candidates[i]!;
    const w = weights[i] ?? 0;
    const u = csprngOpenUnitFloat();
    scored[i] = {
      id: peer.id,
      url: peer.url,
      operatorId: peer.operatorId ?? peer.id,
      positive: w > 0 ? 1 : 0,
      key: w > 0 ? Math.log(u) / w : Math.log(u),
    };
  }
  scored.sort((a, b) => (b.positive !== a.positive ? b.positive - a.positive : b.key - a.key));
  const out = new Array<WeightedSpreadEndpoint>(count);
  for (let i = 0; i < count; i++) {
    const item = scored[i]!;
    out[i] = { id: item.id, url: item.url, operatorId: item.operatorId };
  }
  return out;
}

/**
 * BitTorrent Endgame / Hedged Racing dispatcher for stateless reads, quotes, and ASP state chunks.
 * Dispatches to primary peer first; if slower than `hedgeDelayMs`, speculatively races backup peers
 * concurrently, accepts the first verified valid response, cancels slower racers, and credits ONLY the winner.
 */
export async function hedgedRace<T>(
  targets: { id: string; url: string }[],
  runAttempt: (target: { id: string; url: string }, signal: AbortSignal) => Promise<T>,
  options: HedgedRaceOptions<T> = {},
): Promise<HedgedRaceOutcome<T>> {
  if (targets.length === 0) throw new Error("No Kawauso endpoints configured");
  const hedgeDelayMs = Math.max(10, options.hedgeDelayMs ?? 350);
  const maxRacers = Math.max(1, Math.min(targets.length, options.maxRacers ?? 3));
  const racers = targets.slice(0, maxRacers);
  const controllers = racers.map(() => new AbortController());
  const timers: ReturnType<typeof setTimeout>[] = [];

  return new Promise<HedgedRaceOutcome<T>>((resolve, reject) => {
    let settled = false;
    const started = new Set<number>();
    let failed = 0;
    let lastErr: unknown = new Error("All hedged peers failed");

    const cancelAllExcept = (winnerIdx: number) => {
      for (const t of timers) clearTimeout(t);
      controllers.forEach((ctrl, idx) => {
        if (idx !== winnerIdx) ctrl.abort();
      });
    };

    const launch = (idx: number) => {
      if (settled || idx < 0 || idx >= racers.length || started.has(idx)) return;
      started.add(idx);
      const target = racers[idx]!;
      const ctrl = controllers[idx]!;
      const launchedAt = Date.now();
      void runAttempt(target, ctrl.signal)
        .then((value) => {
          const latencyMs = Math.max(1, Date.now() - launchedAt);
          if (settled) return;
          if (options.validate && !options.validate(value)) {
            options.onPeerResult?.(target.id, false, latencyMs);
            throw new Error(`Peer ${target.id} returned invalid/unverified payload`);
          }
          settled = true;
          cancelAllExcept(idx);
          options.onPeerResult?.(target.id, true, latencyMs);
          const winner: HedgedWinnerInfo = {
            peerId: target.id,
            url: target.url,
            latencyMs,
            hedgedRacerCount: started.size,
          };
          options.onWinner?.(winner);
          resolve({ value, winner });
        })
        .catch((err: unknown) => {
          if (settled) return;
          const latencyMs = Math.max(1, Date.now() - launchedAt);
          options.onPeerResult?.(target.id, false, latencyMs);
          lastErr = err;
          failed += 1;
          // Immediately trigger next unstarted backup racer on fast failure instead of waiting for hedgeDelayMs
          for (let next = 0; next < racers.length; next++) {
            if (!started.has(next)) {
              launch(next);
              break;
            }
          }
          if (failed >= racers.length) {
            for (const t of timers) clearTimeout(t);
            reject(lastErr instanceof Error ? lastErr : new Error(String(lastErr)));
          }
        });
    };

    launch(0);
    for (let i = 1; i < racers.length; i++) {
      timers.push(setTimeout(() => launch(i), hedgeDelayMs * i));
    }
  });
}

/**
 * Parallel multi-tranche Deep Pool ZK exit with nullifier-checked sequential failover.
 * Fans tranches across distinct uniform operators; on any Tor circuit failure, checks the on-chain
 * nullifier over a separate read circuit before re-proving bound to the backup node's fresh stealth address.
 */
export async function executeParallelTranchesWithNullifierFailover<P>(
  tranches: DeepPoolTranche<P>[],
  swarmPeers: QuoteNodePeer[],
  handlers: {
    checkNullifierSpentOverReadCircuit: (nullifierHash: string, excludeOperatorIds: Set<string>) => Promise<boolean>;
    reproveForBackupNode: (tranche: DeepPoolTranche<P>, backupPeer: QuoteNodePeer) => Promise<P>;
    relayTrancheOverTor: (peer: QuoteNodePeer, proof: P) => Promise<{ txHash: string }>;
    onWinner?: ((peer: QuoteNodePeer, trancheId: string) => void) | undefined;
  },
): Promise<TrancheFailoverResult[]> {
  if (swarmPeers.length === 0) throw new Error("No uniform community nodes available");
  const weights = computeNodeWeights(swarmPeers);
  const sorted = swarmPeers
    .map((peer, idx) => ({ peer, w: weights[idx] ?? 0 }))
    .sort((a, b) => b.w - a.w)
    .map((x) => x.peer);

  return Promise.all(
    tranches.map(async (tranche, tIdx): Promise<TrancheFailoverResult> => {
      const triedOperators = new Set<string>();
      let currentProof = tranche.proof;
      let reprovedCount = 0;
      const rotated = [...sorted.slice(tIdx % sorted.length), ...sorted.slice(0, tIdx % sorted.length)];

      for (let attempt = 0; attempt < rotated.length; attempt++) {
        const peer = rotated[attempt]!;
        const opId = peer.operatorId ?? peer.id;
        if (triedOperators.has(opId)) continue;
        triedOperators.add(opId);

        if (attempt > 0) {
          const alreadySpent = await handlers.checkNullifierSpentOverReadCircuit(
            tranche.nullifierHash,
            triedOperators,
          );
          if (alreadySpent) {
            return {
              trancheId: tranche.trancheId,
              settled: true,
              alreadySpentOnChain: true,
              reprovedCount,
            };
          }
          currentProof = await handlers.reproveForBackupNode(tranche, peer);
          reprovedCount += 1;
        }

        const started = Date.now();
        try {
          const res = await handlers.relayTrancheOverTor(peer, currentProof);
          updatePeerEma(peer, true, Date.now() - started);
          handlers.onWinner?.(peer, tranche.trancheId);
          return {
            trancheId: tranche.trancheId,
            settled: true,
            alreadySpentOnChain: false,
            winningPeerId: peer.id,
            winningOperatorId: opId,
            reprovedCount,
            txHash: res.txHash,
          };
        } catch {
          updatePeerEma(peer, false, Math.max(5000, Date.now() - started));
        }
      }
      return {
        trancheId: tranche.trancheId,
        settled: false,
        alreadySpentOnChain: false,
        reprovedCount,
      };
    }),
  );
}
