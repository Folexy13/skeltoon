import { execFileSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

/**
 * Export JSON Schemas from engine/app/models.py (Pydantic source of truth)
 * and generate src/shared/types.gen.ts with schema hashes and literal unions.
 */
const engineDir = resolve(process.cwd(), 'engine');
const pyCode = `
import json
from app.models import (
    Asset, AssetVerdict, Context, Finding, Impact,
    ImpactRequest, ProtectedBrand, ScanRequest, ScanResponse,
)
schemas = {
    name: cls.model_json_schema()
    for name, cls in [
        ("ProtectedBrand", ProtectedBrand),
        ("Asset", Asset),
        ("Context", Context),
        ("Finding", Finding),
        ("AssetVerdict", AssetVerdict),
        ("ScanRequest", ScanRequest),
        ("ScanResponse", ScanResponse),
        ("Impact", Impact),
        ("ImpactRequest", ImpactRequest),
    ]
}
print(json.dumps(schemas, indent=2, sort_keys=True))
`;

const raw = execFileSync('uv', ['run', 'python', '-c', pyCode], {
  cwd: engineDir,
  encoding: 'utf8',
});

const parsed = JSON.parse(raw) as Record<string, { required?: string[]; properties?: Record<string, unknown> }>;

const outPath = resolve(process.cwd(), 'src/shared/types.gen.ts');
const lines: string[] = [
  '// AUTO-GENERATED from engine/app/models.py via scripts/gen-types.ts.',
  '// Do not edit by hand.',
  '',
  'export const ENGINE_CONTRACT_MODELS = {',
];

for (const [name, schema] of Object.entries(parsed)) {
  const propKeys = Object.keys(schema.properties ?? {}).sort();
  const reqKeys = (schema.required ?? []).slice().sort();
  lines.push(`  ${name}: {`);
  lines.push(`    properties: ${JSON.stringify(propKeys)} as const,`);
  lines.push(`    required: ${JSON.stringify(reqKeys)} as const,`);
  lines.push('  },');
}

lines.push('} as const;');
lines.push('');
lines.push('export type EngineContractModelName = keyof typeof ENGINE_CONTRACT_MODELS;');
lines.push('');

writeFileSync(outPath, lines.join('\n'), 'utf8');
console.log(`Generated ${outPath} from Pydantic models (${Object.keys(parsed).length} schemas).`);
