import { describe, expect, it } from 'vitest';
import {
  createArgusToolDefinitions,
  createArgusToolServer,
  createFindingsCollector,
} from '../../src/engine/tools.js';

describe('provider-agnostic Argus tool definitions', () => {
  it('marks every reporting handler as non-idempotent', () => {
    const tools = createArgusToolDefinitions(createFindingsCollector());
    expect(tools.map((tool) => [tool.name, tool.effect])).toEqual([
      ['report_finding', 'non-idempotent'],
      ['report_candidate', 'non-idempotent'],
      ['reject_hypothesis', 'non-idempotent'],
    ]);
  });

  it('advertises every collector-mutating MCP tool as non-read-only and non-idempotent', () => {
    const server = createArgusToolServer(createFindingsCollector()) as unknown as {
      instance: {
        _registeredTools: Record<string, {
          annotations?: {
            readOnlyHint?: boolean;
            destructiveHint?: boolean;
            idempotentHint?: boolean;
          };
        }>;
      };
    };
    const registered = server.instance._registeredTools;

    for (const name of ['report_finding', 'report_candidate', 'reject_hypothesis']) {
      expect(registered[name]?.annotations).toEqual({
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
      });
    }
  });

  it('records enriched candidate ledger entries through direct tool handlers', async () => {
    const collector = createFindingsCollector();
    const tools = createArgusToolDefinitions(collector);
    const reportCandidate = tools.find((tool) => tool.name === 'report_candidate');

    expect(reportCandidate).toBeDefined();

    await reportCandidate!.handler({
      id: 'CAND-001',
      type: 'oracle-rate-drift',
      status: 'needs-poc',
      severityGuess: 'medium',
      location: {
        file: 'src/ZapIn.sol',
        function: 'zapIn',
        line: 42,
      },
      hypothesis: 'A caller-sensitive rate oracle may make quote and execution disagree.',
      evidence: 'Quote and execution read the rate through different callers.',
      nextProbe: 'Implement a malicious oracle that returns different rates per msg.sender.',
      blocker: 'Needs executable proof of user loss or fund freeze.',
      rootCause: 'Quote and execution read oracle context through different callers.',
      invariant: 'Quote min-out should be computed under the same economically relevant context as execution.',
      actor: 'factory-valid pool deployer',
      controlledVariables: ['oracle return by caller', 'pool configuration'],
      impactAsset: 'zap user output tokens',
      falsificationCondition: 'Execution always uses the same rate context as quote or reverts before taking funds.',
      probeType: 'unit',
      severityRationale: 'Likely medium only if a non-toxic factory-valid pool can harm third-party users.',
      duplicateRisk: 'Must distinguish from generic malicious oracle configuration.',
    });

    expect(collector.getCandidates()).toHaveLength(1);
    expect(collector.getCandidates()[0].rootCause).toContain('Quote');
    expect(collector.getCandidates()[0].controlledVariables).toContain('oracle return by caller');
  });
});
