// AUTO-GENERATED from engine/app/models.py via scripts/gen-types.ts.
// Do not edit by hand.

export const ENGINE_CONTRACT_MODELS = {
  Asset: {
    properties: ["head_b64","id","kind","mime","sha256","size","value"] as const,
    required: ["id","kind","value"] as const,
  },
  AssetVerdict: {
    properties: ["asset_id","attack_type","findings","intel_pending","score","severity"] as const,
    required: ["asset_id","score","severity"] as const,
  },
  Context: {
    properties: ["allowlisted_domains","allowlisted_hashes","author_account_id","author_is_external","container_key","location","product","protected_brands","suspicious_tlds","target_account_ids"] as const,
    required: ["author_account_id","container_key","location","product"] as const,
  },
  Finding: {
    properties: ["agent","asset_id","evidence","floor","plain_english","signal","weight"] as const,
    required: ["agent","asset_id","plain_english","signal","weight"] as const,
  },
  Impact: {
    properties: ["at_stake","attack_type","confidence","headline","if_clicked_steps","staff_message"] as const,
    required: ["attack_type","confidence","headline","if_clicked_steps","staff_message"] as const,
  },
  ImpactRequest: {
    properties: ["context","findings","threat"] as const,
    required: ["context","findings","threat"] as const,
  },
  ProtectedBrand: {
    properties: ["domains","name","tokens"] as const,
    required: ["name"] as const,
  },
  ScanRequest: {
    properties: ["assets","context","mode","scan_id"] as const,
    required: ["assets","context","scan_id"] as const,
  },
  ScanResponse: {
    properties: ["duration_ms","scan_id","verdicts"] as const,
    required: ["duration_ms","scan_id","verdicts"] as const,
  },
} as const;

export type EngineContractModelName = keyof typeof ENGINE_CONTRACT_MODELS;
