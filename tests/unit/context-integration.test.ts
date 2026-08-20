import { mkdtemp, rm } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { afterEach, describe, expect, it } from 'vitest';

import { buildHunterPayload } from '../../src/agents/coordinator.js';
import { buildPathHunterPreamble, buildValidatorContextBlock } from '../../src/context/hunter-preamble.js';
import type { ProtocolMatch } from '../../src/context/protocol-context.js';
import { planInvariantProbes } from '../../src/invariants/probe-planner.js';
import { buildInvariantTargets } from '../../src/invariants/targets.js';
import type { AuditContext, CodebaseProfile, FileContent } from '../../src/types/index.js';

const profile: CodebaseProfile = {
  chain: 'evm',
  language: 'solidity',
  framework: 'hardhat',
  entryPoints: [{
    file: 'contracts/Registry.sol',
    line: 44,
    name: 'setRecord',
    visibility: 'external',
    modifiers: [],
    parameters: [{ name: 'node', type: 'bytes32' }],
    stateChanges: ['records[node] = value'],
    externalCalls: [],
  }],
  contracts: [{
    name: 'Registry',
    path: 'contracts/Registry.sol',
    isProxy: false,
    inherits: [],
  }],
  externalIntegrations: [],
  accessControlModel: { type: 'custom', roles: ['owner', 'delegate'] },
  upgradeability: { upgradeable: false },
  securityMechanisms: {
    reentrancyGuard: false,
    pausable: false,
    rateLimit: false,
    slippageProtection: false,
  },
  riskIndicators: [],
};

function protocolMatch(): ProtocolMatch {
  return {
    entry: {
      id: 'registry-unit',
      displayName: 'Registry Unit',
      type: 'registry',
      fingerprint: {},
      trustModel: 'Only the current owner or current delegate may mutate records.',
      invariants: [],
      historicalExploitClasses: ['stale delegated authority'],
      notABug: [],
      auditorHeuristics: ['Trace delegation, revocation, and record-setting sinks end to end.'],
      researchReferences: [{
        title: 'Prior delegated auth incident',
        source: 'https://example.com/postmortem',
        takeaway: 'cached authorization can survive ownership changes',
        offensiveUse: 'mutate the old exploit across adjacent sinks and revocation paths',
      }],
      fixRegressionChecks: [{
        issue: 'stale delegated authority after ownership transfer',
        lesson: 'patch one sink, then attack a sibling sink or stale cache path',
        attackerObjective: 'reuse a once-valid delegate after transfer',
        targets: ['contracts/Registry.sol:setRecord'],
        probeIdeas: ['transfer ownership then replay an old delegated setRecord call'],
        falsifiesIf: ['every privileged sink rederives authority from current canonical state'],
      }],
      criticalBugPatterns: [{
        pattern: 'stale delegated authority',
        whyCritical: 'old delegates can mutate protected records after transfer',
        attackerGoal: 'change records without current ownership',
        mustTrace: ['delegate grant', 'ownership transfer', 'setRecord sink'],
        invariantsToBreak: ['Only the current owner or current delegate may mutate records.'],
        skepticalChecks: ['setRecord must recompute authority from current storage'],
      }],
      postMortemAttackPlaybook: [{
        incident: 'delegate cache replay',
        attackLesson: 'revocation bugs often reappear on neighboring state-changing sinks',
        waysToBreak: ['transfer ownership then replay delegated mutation'],
        entryPoints: ['setRecord'],
        validImpactShape: 'unauthorized state modification',
      }],
      hunterAssignments: [{
        hunter: 'access-control',
        goal: 'trace revocation and stale authority reuse to a record mutation sink',
      }],
    },
    genericEntry: null,
    confidence: 0.92,
    matchReason: 'unit integration fixture',
    relevantExploits: [],
    overflowChecksEnabled: null,
    readmeSnippet: '',
  };
}

describe('protocol context integration', () => {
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

  it('reaches final hunter payload once without duplicated research/regression sections', () => {
    const match = protocolMatch();
    const preamble = buildPathHunterPreamble(
      match,
      { edges: [], stateAccesses: [], functions: [], guards: [] },
      [], [], [], [], 'evm',
    );
    const context: AuditContext = {
      auditId: 'unit-audit',
      targetDir: '/tmp/registry',
      repoPath: '/tmp/registry',
      files: [],
      sourceCode: '',
      profile,
      protocolMatch: match,
      recon: {
        chain: 'evm',
        framework: 'hardhat',
        language: 'solidity',
        programs: [{ name: 'Registry', entryPoints: ['setRecord'] }],
        hunters: ['access-control'],
      },
    };

    const payload = buildHunterPayload(preamble, context, 'access-control' as never, '');

    // buildHunterPayload returns { prompt, cacheablePrefix, variableTail }
    // after the 2026-06-02 prompt-caching restructure. .prompt holds the
    // full joined content the model sees — what the original test asserted
    // against. Switching to .prompt preserves the assertion's intent.
    expect(payload.prompt.match(/<research_context>/g)?.length ?? 0).toBe(1);
    expect(payload.prompt.match(/<fix_regression_checks>/g)?.length ?? 0).toBe(1);
    expect(payload.prompt.match(/<critical_bug_patterns>/g)?.length ?? 0).toBe(1);
    expect(payload.prompt).not.toContain('<research_references>');
    // Storage-derived/post-mortem memory is not re-injected. Curated protocol
    // context above remains part of the explicit profile itself.
    expect(payload.prompt).not.toContain('<attack_playbook>');
    expect(payload.prompt).not.toContain('<hunter_assignments>');
  });

  it('exposes the same compact protocol memory to validator context', () => {
    const text = buildValidatorContextBlock(protocolMatch());

    expect(text).toContain('<critical_bug_patterns>');
    expect(text).toContain('<fix_regression_checks>');
    expect(text).toContain('<research_context>');
  });

  it('turns fix-regression checks into invariant targets and probe-planning work items', async () => {
    const repo = await tempDir('argus-context-integration-');
    const files: FileContent[] = [];
    const targets = buildInvariantTargets({
      protocolMatch: protocolMatch(),
      profile,
    });
    const regressionTarget = targets.find((target) => target.source === 'regression');

    expect(regressionTarget).toBeDefined();
    expect(regressionTarget?.property).toContain('reuse a once-valid delegate after transfer');

    const plans = planInvariantProbes({
      repoPath: repo,
      chain: 'evm',
      framework: 'hardhat',
      files,
      allRepoFiles: [],
      targets,
      protocolMatch: protocolMatch(),
    });
    const regressionPlan = plans.find((plan) => plan.targetIds.includes(regressionTarget!.id));

    expect(regressionPlan).toBeDefined();
    expect(regressionPlan?.reason).toContain('Fix-regression check');
  });
});
