import { migrationRunner } from '@forge/sql';

let initialized = false;

const MIGRATIONS: Array<{ name: string; statement: string }> = [
  {
    name: 'v001_create_threats_v3',
    statement: `CREATE TABLE IF NOT EXISTS threats (
      seq BIGINT AUTO_INCREMENT PRIMARY KEY,
      created_at DATETIME(3) NOT NULL,
      product VARCHAR(16) NOT NULL,
      container_key VARCHAR(64) NOT NULL,
      location VARCHAR(64) NOT NULL,
      target_id VARCHAR(128),
      author_id VARCHAR(128),
      author_external BOOLEAN NOT NULL DEFAULT FALSE,
      kind VARCHAR(8) NOT NULL,
      display_value VARCHAR(512) NOT NULL,
      asset_id CHAR(64) NOT NULL,
      score DECIMAL(3,1) NOT NULL,
      severity VARCHAR(8) NOT NULL,
      attack_type VARCHAR(24),
      status VARCHAR(16) NOT NULL,
      check_ms INT,
      sec_issue_key VARCHAR(32),
      impact_json TEXT,
      is_demo BOOLEAN NOT NULL DEFAULT FALSE,
      decided_by VARCHAR(128),
      decided_at DATETIME(3),
      UNIQUE KEY uq_threat_location (container_key, location, asset_id)
    )`,
  },
  {
    name: 'v002_create_findings_v3',
    statement: `CREATE TABLE IF NOT EXISTS findings (
      threat_seq BIGINT NOT NULL,
      agent VARCHAR(24) NOT NULL,
      signal VARCHAR(48) NOT NULL,
      weight INT NOT NULL,
      floor VARCHAR(8),
      plain_english VARCHAR(280) NOT NULL,
      evidence_json TEXT
    )`,
  },
  {
    name: 'v003_index_threats_created',
    statement: 'CREATE INDEX idx_threats_created ON threats(created_at)',
  },
  {
    name: 'v004_index_threats_target',
    statement: 'CREATE INDEX idx_threats_target ON threats(target_id)',
  },
  {
    name: 'v005_index_threats_container',
    statement: 'CREATE INDEX idx_threats_container ON threats(container_key)',
  },
  {
    name: 'v006_index_findings_threat',
    statement: 'CREATE INDEX idx_findings_threat ON findings(threat_seq)',
  },
];

export async function ensureSchema(): Promise<void> {
  if (initialized) {
    return;
  }
  const runner = MIGRATIONS.reduce(
    (acc, m) => acc.enqueue(m.name, m.statement),
    migrationRunner,
  );
  await runner.run();
  initialized = true;
}
