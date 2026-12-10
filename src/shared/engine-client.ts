import { invokeRemote, invokeService } from '@forge/api';
import type { Impact, ImpactRequest, ScanRequest, ScanResponse } from './types';

const SERVICE_KEY = 'skeltoon-engine';
const REMOTE_KEY = process.env.SKELTOON_REMOTE_KEY ?? '';
const LOCAL_URL = process.env.SKELTOON_ENGINE_LOCAL_URL ?? '';

async function postEngine<TReq, TRes>(path: '/scan' | '/impact', payload: TReq): Promise<TRes> {
  const body = JSON.stringify(payload);
  const headers = { 'Content-Type': 'application/json' };

  if (LOCAL_URL) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 20_000);
    try {
      const resp = await globalThis.fetch(`${LOCAL_URL.replace(/\/$/, '')}${path}`, {
        method: 'POST',
        headers,
        body,
        signal: controller.signal,
      });
      if (!resp.ok) {
        const text = await resp.text();
        throw new Error(`Engine ${path} failed (${resp.status}): ${text}`);
      }
      return (await resp.json()) as TRes;
    } finally {
      clearTimeout(timeout);
    }
  }

  const resp = REMOTE_KEY
    ? await invokeRemote(REMOTE_KEY, { path, method: 'POST', headers, body })
    : await invokeService(SERVICE_KEY, { path, method: 'POST', headers, body });

  if (!resp.ok) {
    const text = await resp.text();
    throw new Error(`Engine service ${path} returned ${resp.status}: ${text}`);
  }
  return (await resp.json()) as TRes;
}

export async function callEngineScan(request: ScanRequest): Promise<ScanResponse> {
  return postEngine<ScanRequest, ScanResponse>('/scan', request);
}

export async function callEngineImpact(request: ImpactRequest): Promise<Impact> {
  return postEngine<ImpactRequest, Impact>('/impact', request);
}
