import { mkdtemp, readFile, rm } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { afterEach, describe, expect, it } from 'vitest';

import type { ProtocolMatch } from '../../src/context/protocol-context.js';
import type { InvariantTarget } from '../../src/invariants/targets.js';
import { runVerificationPreflight } from '../../src/phases/verification-preflight.js';

const target: InvariantTarget = {
  id: 'protocol-asset-conservation-1',
  source: 'protocol',
  property: 'Contract token balance must cover total user liabilities.',
  type: 'vault',
  critical: true,
  components: ['Vault'],
  assets: ['token'],
  accountingVariables: ['totalLiabilities'],
  entrypoints: ['contracts/Vault.sol:withdraw'],
  expectedProbeType: 'invariant',
  breakSignals: ['accounting-drift'],
};

function protocolMatch(command: string[]): ProtocolMatch {
  return {
    entry: {
      id: 'unit-protocol',
      displayName: 'Unit Protocol',
      type: 'vault',
      fingerprint: {},
      trustModel: 'test',
      invariants: [target.property],
      historicalExploitClasses: [],
      notABug: [],
      auditorHeuristics: [],
      executableProbes: [{
        name: 'asset conservation command',
        command,
        reason: 'Exercises asset conservation invariant.',
        invariantKeywords: ['asset conservation', 'liabilities'],
      }],
    },
    genericEntry: null,
    confidence: 1,
    matchReason: 'unit fixture',
    relevantExploits: [],
    overflowChecksEnabled: null,
    readmeSnippet: '',
  };
}

describe('verification preflight phase', () => {
  const tempRoots: string[] = [];

  afterEach(async () => {
    for (const root of tempRoots.splice(0)) {
      await rm(root, { recursive: true, force: true });
    }
  });

  async function tempDir(prefix: string): Promise<string> {
    const dir = await mkdtemp(join(tmpdir(), prefix));
    tempRoots.push(dir);
    return dir;
  }

  it('plans probes but refuses execution without a fully bound sandbox request', async () => {
    const repo = await tempDir('argus-verification-preflight-');
    const messages: string[] = [];

    const result = await runVerificationPreflight({
      auditId: 'unit-audit',
      repoPath: repo,
      chain: 'evm',
      invariantTargets: [target],
      protocolMatch: protocolMatch([process.execPath, '-e', 'console.log("invariant ok")']),
      allowTargetExecution: true,
      logger: (message) => messages.push(message),
    });

    expect(result.executionProbe.status).toBe('skipped');
    expect(result.executionProbe.reason).toContain('sandbox backend unavailable');
    expect(result.invariantProbeRun.results).toHaveLength(0);
    expect(result.invariantProbeRun.executionSkippedReason).toContain('sandbox backend unavailable');
    expect(result.materializedProbeSet).toBeNull();
    expect(messages.some((message) => message.includes('Running bounded repository execution probe'))).toBe(true);
    expect(messages.some((message) => message.includes('sandbox backend unavailable'))).toBe(true);
  });

  it('materializes non-executable recipe probes into the requested output dir', async () => {
    const repo = await tempDir('argus-verification-preflight-');
    const outputDir = await tempDir('argus-generated-probes-');

    const result = await runVerificationPreflight({
      auditId: 'unit-audit',
      repoPath: repo,
      chain: 'evm',
      invariantTargets: [target],
      generatedProbeOutputDir: outputDir,
    });

    expect(result.invariantProbeRun.results).toHaveLength(0);
    expect(result.materializedProbeSet?.dir).toBe(outputDir);
    expect(result.materializedProbeSet?.artifacts.length).toBeGreaterThan(0);

    const manifest = await readFile(join(outputDir, 'manifest.json'), 'utf-8');
    expect(manifest).toContain('unit-audit');
    expect(manifest).toContain(target.id);
  });
});
