import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

import type { HunterRunResult } from '../src/agents/coordinator.js';
import { buildLaneCoverageMatrix, repairLaneNames, type ComparisonArm } from '../src/metrics/lane-coverage.js';

interface MetricsInput {
  hunterRuns?: HunterRunResult[];
  source_bundle_identity?: { sha256?: string };
}

const specs = process.argv.slice(2);
if (specs.length < 2) {
  throw new Error('usage: node --import tsx scripts/compare-audit-arms.ts <arm-id=metrics.json> <arm-id=metrics.json> [...]');
}

const arms: ComparisonArm[] = [];
for (const spec of specs) {
  const separator = spec.indexOf('=');
  if (separator <= 0 || separator === spec.length - 1) {
    throw new Error(`invalid arm specification: ${spec}`);
  }
  const armId = spec.slice(0, separator);
  const path = resolve(spec.slice(separator + 1));
  const metrics = JSON.parse(await readFile(path, 'utf8')) as MetricsInput;
  const sourceBundleSha256 = metrics.source_bundle_identity?.sha256;
  if (!sourceBundleSha256 || !Array.isArray(metrics.hunterRuns)) {
    throw new Error(`${armId} metrics lack source_bundle_identity.sha256 or hunterRuns`);
  }
  arms.push({
    armId,
    kind: armId.toLowerCase().includes('manual') ? 'manual-control' : 'provider',
    sourceBundleSha256,
    hunterRuns: metrics.hunterRuns,
  });
}

const matrix = buildLaneCoverageMatrix(arms);
process.stdout.write(`${JSON.stringify({
  sourceBundleSha256: arms[0].sourceBundleSha256,
  arms: arms.map((arm) => ({ armId: arm.armId, kind: arm.kind, lanes: arm.hunterRuns.length })),
  matrix,
  repairLanes: repairLaneNames(matrix),
}, null, 2)}\n`);
