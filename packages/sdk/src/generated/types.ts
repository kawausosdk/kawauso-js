// Generated mirror of crates/types (typeshare compatible, snake_case serde)

export type ProcessingMode = "stream" | "deep_pool";
export type SettlementRail = "native_xmr" | "private_usdc" | "universal_private";
export type PrivacyPoolProvider = "auto" | "0xbow_v2" | "railgun";
export type PairClass = "xmr" | "cross_chain" | "same_chain_evm" | "same_chain_solana";
export type CustodyClass = "permissionless" | "instant_exchange";
export type RefundGuarantee =
  | "protocol_auto_refund"
  | "pool_ragequit"
  | "unshield_to_origin"
  | "partner_no_kyc_a";

export interface DeepPoolDisclosure {
  settlement_window: string;
  requires_acknowledgment: boolean;
  freeze_protection: string;
  summary: string;
}

export interface AuthChallengeRequest {
  ed25519_pubkey: string;
  ml_dsa_pubkey: string;
}

export interface AuthChallengeResponse {
  nonce: string;
  challenge_domain: string;
  expires_at_unix: number;
}

export interface AuthVerifyRequest {
  nonce: string;
  ed25519_pubkey: string;
  ml_dsa_pubkey: string;
  ed25519_sig: string;
  ml_dsa_sig: string;
}

export interface AuthVerifyResponse {
  session_token: string;
  expires_at_unix: number;
}

export type CheckoutBgMode = "scenic" | "solid" | "custom";

export interface CheckoutFragmentPayload {
  destination: string;
  amount: string;
  settlement_rail: SettlementRail;
  asset: string;
  encrypted_order_ref: string;
  merchant_pubkey_hybrid: string;
  merchant_sig_hybrid: string;
  mode: ProcessingMode;
  expires_at_unix: number;
  t?: string;
  bn?: string;
  ac?: string;
  bgMode?: CheckoutBgMode;
  bgColor?: string;
  bg?: string;
  borderColor?: string;
  av?: string;
  okTitle?: string;
  okSub?: string;
}

export interface QuoteRequest {
  source_chain: string;
  source_asset: string;
  destination_chain: string;
  destination_asset: string;
  amount_in: string;
  settlement_rail: SettlementRail;
  mode: ProcessingMode;
  slippage_bps?: number;
  privacy_pool?: PrivacyPoolProvider;
  allow_custodial_exchanges?: boolean;
}

export interface QuoteCandidate {
  provider: string;
  route_id: string;
  pair_class: PairClass;
  amount_out: string;
  min_amount_out: string;
  estimated_duration_secs: number;
  affiliate_fee_bps: number;
  positive_slippage_split_bps: number;
  gas_estimate_usd?: string;
  requires_tor: boolean;
  selected_pool?: PrivacyPoolProvider;
  pool_tvl_usd?: string;
  pool_protocol_fee_bps?: number;
  overflow_reason?: string;
  custody_class?: CustodyClass;
  refund_guarantee?: RefundGuarantee;
}

export interface UnifiedQuoteResponse {
  request_id: string;
  pair_class: PairClass;
  best?: QuoteCandidate;
  candidates: QuoteCandidate[];
  deep_pool_disclosure?: DeepPoolDisclosure;
  expires_at_unix: number;
}

export interface BuildSwapRequest {
  request_id: string;
  route_id: string;
  destination_address: string;
  refund_address?: string;
  stealth_meta_address?: string;
  mode: ProcessingMode;
  privacy_pool?: PrivacyPoolProvider;
  acknowledge_deep_pool?: boolean;
}

export interface BuildSwapResponse {
  swap_id: string;
  deposit_address: string;
  deposit_chain: string;
  deposit_asset: string;
  expected_amount_in: string;
  min_amount_out: string;
  tx_calldata?: string;
  expires_at_unix: number;
}

export type SwapStatus =
  | "pending"
  | "confirming"
  | "routing"
  | "completed"
  | "failed"
  | "expired"
  | "refunded"
  | "pool_rejected";

export interface SwapStatusResponse {
  tx_or_request_id: string;
  status: SwapStatus;
  settlement_rail: SettlementRail;
  mode: ProcessingMode;
  confirmations: number;
  required_confirmations: number;
  amount_in: string;
  amount_out?: string;
  tx_hash?: string;
  recovery_action?: string;
  recovery_note?: string;
  updated_at_unix: number;
}

export type WebhookEventType = "payment_detected" | "payment_confirmed" | "payment_spendable";

export interface PaymentWebhookEvent {
  event_id: string;
  event_type: WebhookEventType;
  swap_id: string;
  settlement_rail: SettlementRail;
  asset: string;
  amount: string;
  confirmations: number;
  tx_hash: string;
  occurred_at_unix: number;
}

export interface RelayWebhookRequest {
  target_url: string;
  event: PaymentWebhookEvent;
  hmac_timestamp_unix: number;
  hmac_signature: string;
}

export interface RelayWebhookResponse {
  relayed: boolean;
  event_id: string;
  status_code?: number;
  buffered_in_ram: boolean;
}
