import type { NetworkName, RailgunERC20AmountRecipient } from "@railgun-community/shared-models";
import type { PrivacyPoolProvider, ProcessingMode } from "./generated/types.js";

export const RAILGUN_SHIELD_FEE_BPS = 25;
export const RAILGUN_UNSHIELD_FEE_BPS = 25;
export const RAILGUN_TOTAL_FEE_BPS = 50;
export const RAILGUN_PPOI_STANDBY_MS = 3_600_000;

export interface RailgunClientSession {
  walletId: string;
  railgunAddress0zk: string;
  ppoiEnabled: boolean;
  torWakuProxy?: string | undefined;
}

export interface RailgunUnshieldPlan {
  network: NetworkName;
  effectiveDwellDelayMs: number;
  shieldFeeBps: number;
  unshieldFeeBps: number;
  ppoiRequired: boolean;
  broadcasterWakuOverTor: boolean;
  torSocks5Proxy?: string | undefined;
}

export function resolveRailgunNetworkName(chain: string): NetworkName | null {
  const c = chain.trim().toLowerCase();
  if (c === "ethereum" || c === "eth" || c === "1") return "Ethereum" as NetworkName;
  if (c === "arbitrum" || c === "arb" || c === "42161") return "Arbitrum" as NetworkName;
  if (c === "polygon" || c === "matic" || c === "137") return "Polygon" as NetworkName;
  if (c === "bsc" || c === "bnb" || c === "bnb chain" || c === "56") return "BNB_Chain" as NetworkName;
  return null;
}

export function enforceRailgunStandbyDelay(
  shieldedAtUnixMs: number,
  nowUnixMs: number,
  deepPoolDwellMs: number,
): number {
  const elapsed = Math.max(0, nowUnixMs - shieldedAtUnixMs);
  const remainingStandby = Math.max(0, RAILGUN_PPOI_STANDBY_MS - elapsed);
  return Math.max(remainingStandby, deepPoolDwellMs);
}

export function computeRailgunNetAmount(grossUnits: bigint): bigint {
  const afterShield = (grossUnits * BigInt(10_000 - RAILGUN_SHIELD_FEE_BPS)) / 10_000n;
  return (afterShield * BigInt(10_000 - RAILGUN_UNSHIELD_FEE_BPS)) / 10_000n;
}

/** Initialize client-side RAILGUN wallet engine with PPOI nodes enabled (zero server key custody). */
export async function initClientRailgunEngine(
  db: unknown,
  artifactStore: unknown,
  ppoiNodes: string[] = ["https://ppoi.fyi"],
): Promise<void> {
  const walletSdk = await import("@railgun-community/wallet");
  await walletSdk.startRailgunEngine(
    "kawauso",
    db as never,
    false,
    artifactStore as never,
    false,
    false,
    ppoiNodes,
  );
}

/** Derive a client-only 0zk RAILGUN wallet locally in RAM/encrypted client store. */
export async function deriveClientRailgunWallet(
  encryptionKeyHex: string,
  mnemonic: string,
  torWakuProxy?: string,
): Promise<RailgunClientSession> {
  const walletSdk = await import("@railgun-community/wallet");
  const info = await walletSdk.createRailgunWallet(encryptionKeyHex, mnemonic, undefined);
  return {
    walletId: info.id,
    railgunAddress0zk: info.railgunAddress,
    ppoiEnabled: true,
    torWakuProxy,
  };
}

/** Plan & prove a RAILGUN unshield respecting PPOI + 1-hour standby + Tor Waku isolation. */
export async function prepareRailgunUnshieldExecution(opts: {
  session: RailgunClientSession;
  chain: string;
  mode: ProcessingMode;
  encryptionKeyHex: string;
  tokenAddress: string;
  recipientAddress: string;
  amountUnits: bigint;
  shieldedAtUnixMs: number;
  deepPoolDwellMs: number;
}): Promise<{ plan: RailgunUnshieldPlan; tx?: unknown }> {
  const network = resolveRailgunNetworkName(opts.chain);
  if (!network) throw new Error(`RAILGUN unsupported on chain: ${opts.chain}`);
  if (opts.mode === "deep_pool" && (!opts.session.torWakuProxy || !opts.session.torWakuProxy.startsWith("socks5h://"))) {
    throw new Error("Deep Pool RAILGUN broadcast requires socks5h:// Tor Waku isolation");
  }
  const nowMs = Date.now();
  const effectiveDwellDelayMs = enforceRailgunStandbyDelay(opts.shieldedAtUnixMs, nowMs, opts.deepPoolDwellMs);
  const plan: RailgunUnshieldPlan = {
    network,
    effectiveDwellDelayMs,
    shieldFeeBps: RAILGUN_SHIELD_FEE_BPS,
    unshieldFeeBps: RAILGUN_UNSHIELD_FEE_BPS,
    ppoiRequired: opts.session.ppoiEnabled,
    broadcasterWakuOverTor: opts.mode === "deep_pool",
    torSocks5Proxy: opts.session.torWakuProxy,
  };
  const models = await import("@railgun-community/shared-models");
  const walletSdk = await import("@railgun-community/wallet");
  await walletSdk.refreshReceivePOIsForWallet(models.TXIDVersion.V2_PoseidonMerkle, network, opts.session.walletId);
  const recipients: RailgunERC20AmountRecipient[] = [{
    tokenAddress: opts.tokenAddress,
    amount: opts.amountUnits,
    recipientAddress: opts.recipientAddress,
  }];
  await walletSdk.generateUnshieldProof(
    models.TXIDVersion.V2_PoseidonMerkle,
    network,
    opts.session.walletId,
    opts.encryptionKeyHex,
    recipients,
    [],
    undefined,
    true,
    undefined,
    () => {},
  );
  const populated = await walletSdk.populateProvedUnshield(
    models.TXIDVersion.V2_PoseidonMerkle,
    network,
    opts.session.walletId,
    recipients,
    [],
    undefined,
    true,
    undefined,
    { evmGasType: models.EVMGasType.Type2, gasEstimate: 300_000n, maxFeePerGas: 30_000_000_000n, maxPriorityFeePerGas: 2_000_000_000n },
  );
  return { plan, tx: populated.transaction };
}

export function selectClientPoolAdapter(pool: PrivacyPoolProvider = "auto"): "0xbow_v2" | "railgun" {
  return pool === "railgun" ? "railgun" : "0xbow_v2";
}
