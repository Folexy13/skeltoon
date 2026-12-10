import { getCachedVerdict, setCachedVerdict } from '../store/kvs';
import type { Asset, AssetVerdict } from '../shared/types';

export interface DedupeResult {
  cached: Map<string, AssetVerdict>;
  toScan: Asset[];
}

export async function partitionCachedAssets(assets: Asset[]): Promise<DedupeResult> {
  const unique = new Map<string, Asset>();
  for (const asset of assets) {
    if (!unique.has(asset.id)) {
      unique.set(asset.id, asset);
    }
  }

  const cached = new Map<string, AssetVerdict>();
  const toScan: Asset[] = [];

  for (const asset of unique.values()) {
    const hit = await getCachedVerdict(asset.id);
    if (hit) {
      cached.set(asset.id, hit);
    } else {
      toScan.push(asset);
    }
  }

  return { cached, toScan };
}

export async function cacheFreshVerdicts(verdicts: AssetVerdict[]): Promise<void> {
  await Promise.all(verdicts.map((v) => setCachedVerdict(v.asset_id, v)));
}
