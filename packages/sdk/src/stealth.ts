/** Stateless per-checkout ephemeral stealth and subaddress derivation helpers (`POST /v1/stealth/derive`). */

export interface MoneroSubaddressDeriveRequest {
  kind: "monero_subaddress";
  public_spend_key_hex: string;
  private_view_key_hex: string;
  account_index: number;
  subaddress_index: number;
}

export interface Erc5564DeriveRequest {
  kind: "erc5564";
  stealth_meta_address: string;
}

export interface ZcashDiversifiedDeriveRequest {
  kind: "zcash_diversified";
  receivers: string[];
  checkout_nonce_hex: string;
}

export type StealthDeriveRequest =
  | MoneroSubaddressDeriveRequest
  | Erc5564DeriveRequest
  | ZcashDiversifiedDeriveRequest;

export interface StealthDeriveResponse {
  rail: string;
  derived_address: string;
  ephemeral_pubkey_hex?: string | undefined;
  view_tag?: number | undefined;
  subaddress_index?: number | undefined;
}

export interface StealthDeriveClient {
  deriveStealthAddress(req: StealthDeriveRequest): Promise<StealthDeriveResponse>;
}

/**
 * Derive an ephemeral stealth address (`ERC-5564`), Monero subaddress (`8...`),
 * or diversified Zcash shielded receiver (`u1...`/`zs1...`) via `POST /v1/stealth/derive`.
 */
export function deriveStealthAddress(
  client: StealthDeriveClient,
  req: StealthDeriveRequest,
): Promise<StealthDeriveResponse> {
  return client.deriveStealthAddress(req);
}
