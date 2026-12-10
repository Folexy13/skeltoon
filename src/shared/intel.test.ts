import assert from 'node:assert/strict';
import test from 'node:test';
import { mergeIntelIntoVerdict } from './intel';
import type { AssetVerdict } from './types';

test('mergeIntelIntoVerdict upgrades clean verdict to critical on VirusTotal intel_hit', () => {
  const base: AssetVerdict = {
    asset_id: 'u1',
    score: 0,
    severity: 'clean',
    attack_type: 'other',
    findings: [],
  };

  const upgraded = mergeIntelIntoVerdict(
    base,
    [
      {
        asset_id: 'u1',
        agent: 'link_inspector',
        signal: 'intel_hit',
        weight: 40,
        floor: 'critical',
        evidence: { virustotal: { malicious: 11, total: 93 } },
        plain_english: 'Known-malicious URL: flagged by VirusTotal (11 security vendors).',
      },
    ],
    false,
  );

  assert.equal(upgraded.severity, 'critical');
  assert.equal(upgraded.score, 9.0);
  assert.equal(upgraded.attack_type, 'known_malicious_link');
  assert.equal(upgraded.findings.length, 1);
});

test('mergeIntelIntoVerdict applies new_domain + credential_bait combo floor to high', () => {
  const base: AssetVerdict = {
    asset_id: 'u2',
    score: 0.8,
    severity: 'low',
    attack_type: 'credential_phishing',
    findings: [
      {
        asset_id: 'u2',
        agent: 'link_inspector',
        signal: 'credential_bait_path',
        weight: 8,
        evidence: {},
        plain_english: 'Credential bait',
      },
    ],
  };

  const upgraded = mergeIntelIntoVerdict(
    base,
    [
      {
        asset_id: 'u2',
        agent: 'link_inspector',
        signal: 'new_domain',
        weight: 25,
        evidence: { age_days: 2 },
        plain_english: 'Newly registered: created 2 days ago.',
      },
    ],
    true,
  );

  assert.equal(upgraded.severity, 'high');
  assert.equal(upgraded.score, 7.0);
});
