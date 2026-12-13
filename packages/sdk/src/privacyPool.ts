/** Client-side shield-first note generation & privacy pool API helpers (zero secret custody). */

import { blake3Hash } from "./cryptoPrimitives.js";
import type { PrivacyPoolProvider } from "./generated/types.js";

export const BN254_FR_MODULUS =
  0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001n;

const PRECOMMIT_DOMAIN = new TextEncoder().encode("kawauso.privacy_pool.precommitment.v1\0");

export interface ShieldNote {
  /** 31-byte client-only CSPRNG nullifier (`0x` + 62 hex chars). Never sent to server. */
  nullifier: string;
  /** 31-byte client-only CSPRNG secret (`0x` + 62 hex chars). Never sent to server. */
  secret: string;
  /** 32-byte BN254 scalar field precommitment hash (`0x` + 64 hex chars, strictly < Fr). */
  precommitmentHash: string;
}

export interface ShieldPlanRequest {
  provider: PrivacyPoolProvider;
  chain: string;
  depositor: string;
  token_address: string;
  amount_atomic: string;
  precommitment_hash: string;
  encrypted_bundle?: [string, string, string];
  shield_key?: string;
}

export interface ShieldFirstPlan {
  provider: PrivacyPoolProvider;
  chain: string;
  entrypoint: string;
  token_address: string;
  amount_atomic: string;
  scope_id: string;
  approve_calldata: string;
  shield_calldata: string;
  precommitment_hash: string;
}

export interface Groth16ProofEnvelope {
  pi_a: [string, string];
  pi_b: [[string, string], [string, string]];
  pi_c: [string, string];
}

export interface WithdrawalProofRequest {
  provider: PrivacyPoolProvider;
  chain: string;
  scope_id: string;
  merkle_root: string;
  asp_root: string;
  nullifier_hash: string;
  recipient: string;
  amount_atomic: string;
  relayer_fee_bps: number;
  proof: Groth16ProofEnvelope;
}

export interface VerifiedWithdrawalBundle {
  bundle_digest: string;
  provider: PrivacyPoolProvider;
  chain: string;
  nullifier_hash: string;
  recipient: string;
  net_amount_atomic: string;
  relayer_fee_bps: number;
  asp_verified: boolean;
  verified_at_unix: number;
}

export interface PrivacyPoolClient {
  planShieldFirstDeposit(req: ShieldPlanRequest): Promise<ShieldFirstPlan>;
  verifyPrivacyPoolWithdrawal(req: WithdrawalProofRequest): Promise<VerifiedWithdrawalBundle>;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return `0x${out}`;
}

function randomNonZero31(): Uint8Array {
  const buf = new Uint8Array(31);
  crypto.getRandomValues(buf);
  if (buf.every((b) => b === 0)) {
    buf[30] = 1;
  }
  return buf;
}

/**
 * Generate a 31-byte CSPRNG `nullifier` + `secret` strictly client-side and derive
 * a BN254-Fr-valid `precommitmentHash`. Secrets never leave the client.
 */
export function generateShieldNote(): ShieldNote {
  const nullifierBytes = randomNonZero31();
  const secretBytes = randomNonZero31();
  const preimage = new Uint8Array(
    PRECOMMIT_DOMAIN.length + nullifierBytes.length + secretBytes.length,
  );
  try {
    preimage.set(PRECOMMIT_DOMAIN, 0);
    preimage.set(nullifierBytes, PRECOMMIT_DOMAIN.length);
    preimage.set(secretBytes, PRECOMMIT_DOMAIN.length + nullifierBytes.length);

    const digest = blake3Hash(preimage);
    let scalar = BigInt(bytesToHex(digest)) % BN254_FR_MODULUS;
    if (scalar === 0n) scalar = 1n;

    return {
      nullifier: bytesToHex(nullifierBytes),
      secret: bytesToHex(secretBytes),
      precommitmentHash: `0x${scalar.toString(16).padStart(64, "0")}`,
    };
  } finally {
    nullifierBytes.fill(0);
    secretBytes.fill(0);
    preimage.fill(0);
  }
}

/** Request shield-first ERC-20 approve + 0xbow v2 / RAILGUN deposit calldata from the API. */
export function planShieldFirstDeposit(
  client: PrivacyPoolClient,
  req: ShieldPlanRequest,
): Promise<ShieldFirstPlan> {
  return client.planShieldFirstDeposit(req);
}

/** Submit a Groth16 withdrawal proof & ASP root for fail-closed verification + nullifier guard. */
export function verifyPrivacyPoolWithdrawal(
  client: PrivacyPoolClient,
  req: WithdrawalProofRequest,
): Promise<VerifiedWithdrawalBundle> {
  return client.verifyPrivacyPoolWithdrawal(req);
}
